package netconftest

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/wiretest"
)

const (
	formalCfg0 = `<c xmlns="urn:cfg" v="0"/>`
	formalCfg1 = `<c xmlns="urn:cfg" v="1"/>`
	formalEv   = `<ev xmlns="urn:ex"/>`
)

const (
	phaseUnopened uint8 = iota
	phaseActive
	phaseEnded
)

const (
	termNone uint8 = iota
	termClosedOK
	termRawAborted
)

type sessSnap struct {
	phase      uint8
	subscribed bool
	notifQ     uint8
	sawSubOK   bool
	terminal   uint8
}

type netconfModelState struct {
	running  uint8
	cand     uint8
	lockRun  uint8
	lockCand uint8
	closed   bool
	sess     [2]sessSnap
}

type parentStep struct {
	prev   netconfModelState
	action formalAction
	has    bool
}

type formalActionKind uint8

const (
	actOpenSession formalActionKind = iota
	actLockRunning
	actLockCandidate
	actUnlockRunning
	actUnlockCandidate
	actEditRunning
	actEditCandidate
	actCopyInlineRunning1
	actCopyInlineCand1
	actCopyCandToRunning
	actCommit
	actDiscardChanges
	actCreateSubscription
	actCloseSession
	actKillSession
	actMalformedRPC
	actDeadSessionRPC
	actHandlerDisconnect
	actHandlerSendRaw
	actClientDisconnect
	actServerNotify
	actDeliverOneNotif
	actServerClose
)

type formalAction struct {
	kind   formalActionKind
	slot   int
	target uint32
}

func (a formalAction) String() string {
	sid := a.slot + 1
	switch a.kind {
	case actOpenSession:
		return fmt.Sprintf("openSession(s%d)", sid)
	case actLockRunning:
		return fmt.Sprintf("lock(s%d,running)", sid)
	case actLockCandidate:
		return fmt.Sprintf("lock(s%d,candidate)", sid)
	case actUnlockRunning:
		return fmt.Sprintf("unlock(s%d,running)", sid)
	case actUnlockCandidate:
		return fmt.Sprintf("unlock(s%d,candidate)", sid)
	case actEditRunning:
		return fmt.Sprintf("editConfig(s%d,running)", sid)
	case actEditCandidate:
		return fmt.Sprintf("editConfig(s%d,candidate)", sid)
	case actCopyInlineRunning1:
		return fmt.Sprintf("copyConfigInline(s%d,running,v1)", sid)
	case actCopyInlineCand1:
		return fmt.Sprintf("copyConfigInline(s%d,candidate,v1)", sid)
	case actCopyCandToRunning:
		return fmt.Sprintf("copyConfigCandToRunning(s%d)", sid)
	case actCommit:
		return fmt.Sprintf("commit(s%d)", sid)
	case actDiscardChanges:
		return fmt.Sprintf("discardChanges(s%d)", sid)
	case actCreateSubscription:
		return fmt.Sprintf("createSubscription(s%d)", sid)
	case actCloseSession:
		return fmt.Sprintf("closeSession(s%d)", sid)
	case actKillSession:
		return fmt.Sprintf("killSession(s%d,target=%d)", sid, a.target)
	case actMalformedRPC:
		return fmt.Sprintf("malformedRPC(s%d)", sid)
	case actDeadSessionRPC:
		return fmt.Sprintf("deadSessionRPC(s%d)", sid)
	case actHandlerDisconnect:
		return fmt.Sprintf("handlerDisconnect(s%d)", sid)
	case actHandlerSendRaw:
		return fmt.Sprintf("handlerSendRaw(s%d)", sid)
	case actClientDisconnect:
		return fmt.Sprintf("clientDisconnect(s%d)", sid)
	case actServerNotify:
		return "serverNotify()"
	case actDeliverOneNotif:
		return fmt.Sprintf("deliverOneNotif(s%d)", sid)
	case actServerClose:
		return "serverClose()"
	default:
		return fmt.Sprintf("unknown(%d)", a.kind)
	}
}

func (a formalAction) isValidRPC() bool {
	switch a.kind {
	case actLockRunning, actLockCandidate,
		actUnlockRunning, actUnlockCandidate,
		actEditRunning, actEditCandidate,
		actCopyInlineRunning1, actCopyInlineCand1, actCopyCandToRunning,
		actCommit, actDiscardChanges,
		actCreateSubscription, actCloseSession, actKillSession,
		actHandlerDisconnect, actHandlerSendRaw, actDeadSessionRPC:
		return true
	default:
		return false
	}
}

var (
	rpcLockRunning        = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><lock><target><running/></target></lock></rpc>`)
	rpcLockCandidate      = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><lock><target><candidate/></target></lock></rpc>`)
	rpcUnlockRunning      = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><unlock><target><running/></target></unlock></rpc>`)
	rpcUnlockCandidate    = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><unlock><target><candidate/></target></unlock></rpc>`)
	rpcEditRunning        = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><edit-config><target><running/></target><config>` + formalCfg1 + `</config></edit-config></rpc>`)
	rpcEditCandidate      = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><edit-config><target><candidate/></target><config>` + formalCfg1 + `</config></edit-config></rpc>`)
	rpcCopyInlineRunning1 = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><copy-config><target><running/></target><source><config>` + formalCfg1 + `</config></source></copy-config></rpc>`)
	rpcCopyInlineCand1    = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><copy-config><target><candidate/></target><source><config>` + formalCfg1 + `</config></source></copy-config></rpc>`)
	rpcCopyCandToRunning  = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><copy-config><target><running/></target><source><candidate/></source></copy-config></rpc>`)
	rpcCommit             = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><commit/></rpc>`)
	rpcDiscardChanges     = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><discard-changes/></rpc>`)
	rpcCreateSubscription = []byte(`<rpc xmlns="` + baseNS + `" message-id="sub"><create-subscription xmlns="` + notifNS + `"/></rpc>`)
	rpcCloseSession       = []byte(`<rpc xmlns="` + baseNS + `" message-id="close"><close-session/></rpc>`)
	rpcKill1              = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><kill-session><session-id>1</session-id></kill-session></rpc>`)
	rpcKill2              = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><kill-session><session-id>2</session-id></kill-session></rpc>`)
	rpcKill99             = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><kill-session><session-id>99</session-id></kill-session></rpc>`)
	rpcGet                = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><get/></rpc>`)
	rpcGetConfigRunning   = []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><get-config><source><running/></source></get-config></rpc>`)
	rpcMalformed          = []byte(`<rpc xmlns="` + baseNS + `"><broken`)
	rawClientHelloBoth    = []byte(`<hello xmlns="` + baseNS + `"><capabilities><capability>` + CapBase10 + `</capability><capability>` + CapBase11 + `</capability></capabilities></hello>`)
	rawAbortPayload       = []byte("RAW-ABORT")
)

type noopAddr string

func (a noopAddr) Network() string { return string(a) }
func (a noopAddr) String() string  { return string(a) }

type noopListener struct{}

func (noopListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (noopListener) Close() error              { return nil }
func (noopListener) Addr() net.Addr            { return noopAddr("mem") }

type memConn struct {
	net.Conn
	srv    *Server
	se     *session
	ch     io.Closer
	closed atomic.Bool
}

func (c *memConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.ch != nil {
		_ = c.ch.Close()
	}
	if c.se != nil {
		c.srv.endSession(c.se)
	}
	c.srv.mu.Lock()
	delete(c.srv.conns, c)
	c.srv.mu.Unlock()
	return nil
}

func (c *memConn) LocalAddr() net.Addr  { return noopAddr("mem-local") }
func (c *memConn) RemoteAddr() net.Addr { return noopAddr("mem-remote") }

type formalFrame struct {
	kind     string
	msgID    string
	hasOK    bool
	data     string
	errorTag string
	raw      []byte
}

func extractXMLTagValue(b []byte, openTag, closeTag string) (string, bool) {
	i := bytes.Index(b, []byte(openTag))
	if i < 0 {
		return "", false
	}
	rest := b[i+len(openTag):]
	j := bytes.Index(rest, []byte(closeTag))
	if j < 0 {
		return "", false
	}
	return string(rest[:j]), true
}

func extractMessageIDAttr(openTag []byte) string {
	const key = `message-id="`
	i := bytes.Index(openTag, []byte(key))
	if i < 0 {
		return ""
	}
	rest := openTag[i+len(key):]
	j := bytes.IndexByte(rest, '"')
	if j < 0 {
		return ""
	}
	return string(rest[:j])
}

func parseFormalPayload(payload []byte) (formalFrame, error) {
	trimmed := bytes.TrimSpace(payload)
	if bytes.HasPrefix(trimmed, []byte("<?xml")) {
		if end := bytes.Index(trimmed, []byte("?>")); end >= 0 {
			trimmed = bytes.TrimSpace(trimmed[end+2:])
		}
	}
	switch {
	case bytes.HasPrefix(trimmed, []byte(`<hello xmlns="`+baseNS+`">`)):
		if !bytes.HasSuffix(trimmed, []byte("</hello>")) {
			return formalFrame{}, errors.New("unclosed <hello>")
		}
		sid, ok := extractXMLTagValue(trimmed, "<session-id>", "</session-id>")
		if !ok {
			return formalFrame{}, errors.New("missing <session-id> in <hello>")
		}
		return formalFrame{kind: "hello", data: sid}, nil
	case bytes.HasPrefix(trimmed, []byte(`<notification xmlns="`+notifNS+`">`)):
		if !bytes.HasSuffix(trimmed, []byte("</notification>")) {
			return formalFrame{}, errors.New("unclosed <notification>")
		}
		return formalFrame{kind: "notification"}, nil
	case bytes.HasPrefix(trimmed, []byte("<rpc-reply")):
		if !bytes.HasSuffix(trimmed, []byte("</rpc-reply>")) {
			return formalFrame{}, errors.New("unclosed <rpc-reply>")
		}
		gt := bytes.IndexByte(trimmed, '>')
		if gt < 0 {
			return formalFrame{}, errors.New("malformed <rpc-reply> open tag")
		}
		openElem := trimmed[:gt+1]
		if !bytes.Contains(openElem, []byte(`xmlns="`+baseNS+`"`)) {
			return formalFrame{}, errors.New("missing base namespace on <rpc-reply>")
		}
		body := trimmed[gt+1 : len(trimmed)-len("</rpc-reply>")]
		fr := formalFrame{
			kind:  "rpc-reply",
			msgID: extractMessageIDAttr(openElem),
			hasOK: bytes.Equal(body, []byte("<ok/>")) || bytes.HasPrefix(body, []byte("<ok ")),
		}
		if data, ok := extractXMLTagValue(body, "<data>", "</data>"); ok {
			fr.data = data
		}
		if tag, ok := extractXMLTagValue(body, "<error-tag>", "</error-tag>"); ok {
			fr.errorTag = tag
		}
		return fr, nil
	default:
		var doc struct {
			XMLName xml.Name
		}
		if err := xml.Unmarshal(payload, &doc); err != nil {
			return formalFrame{}, err
		}
		return formalFrame{}, fmt.Errorf("unexpected root element {%s}%s", doc.XMLName.Space, doc.XMLName.Local)
	}
}

var formalBufioReaderPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, 512) },
}

func decodeFramedWire(chunked bool, p []byte) ([]byte, error) {
	br := formalBufioReaderPool.Get().(*bufio.Reader)
	br.Reset(bytes.NewReader(p))
	defer func() {
		br.Reset(nil)
		formalBufioReaderPool.Put(br)
	}()
	if chunked {
		return readChunked(br)
	}
	return readEOM(br)
}

type memSSHChannel struct {
	ssh.Channel
	mu                 sync.Mutex
	chunked            bool
	closed             bool
	sawSubOK           bool
	terminal           uint8
	notifBeforeSubOK   bool
	wroteAfterTerminal bool
	frameErr           error
	stepFrames         []formalFrame
	wroteCh            chan struct{}
}

func newMemSSHChannel() *memSSHChannel {
	return &memSSHChannel{wroteCh: make(chan struct{}, 2)}
}

func (ch *memSSHChannel) Read([]byte) (int, error) { return 0, io.EOF }

func (ch *memSSHChannel) Write(p []byte) (int, error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.terminal != termNone {
		ch.wroteAfterTerminal = true
	}
	if bytes.Equal(p, rawAbortPayload) {
		ch.terminal = termRawAborted
		ch.stepFrames = append(ch.stepFrames, formalFrame{kind: "raw", raw: slices.Clone(p)})
		ch.notifyWriteLocked()
		return len(p), nil
	}
	payload, err := decodeFramedWire(ch.chunked, p)
	if err != nil {
		if ch.frameErr == nil {
			ch.frameErr = err
		}
		ch.notifyWriteLocked()
		return len(p), nil
	}
	fr, err := parseFormalPayload(payload)
	if err != nil {
		if ch.frameErr == nil {
			ch.frameErr = err
		}
		ch.notifyWriteLocked()
		return len(p), nil
	}
	switch fr.kind {
	case "notification":
		if !ch.sawSubOK {
			ch.notifBeforeSubOK = true
		}
	case "rpc-reply":
		if fr.hasOK && fr.errorTag == "" {
			switch fr.msgID {
			case "sub":
				ch.sawSubOK = true
			case "close":
				ch.terminal = termClosedOK
			}
		}
	}
	ch.stepFrames = append(ch.stepFrames, fr)
	ch.notifyWriteLocked()
	return len(p), nil
}

func (ch *memSSHChannel) notifyWriteLocked() {
	select {
	case ch.wroteCh <- struct{}{}:
	default:
	}
}

func (ch *memSSHChannel) resetStepFrames() {
	ch.mu.Lock()
	ch.stepFrames = ch.stepFrames[:0]
	for len(ch.wroteCh) > 0 {
		<-ch.wroteCh
	}
	ch.mu.Unlock()
}

func (ch *memSSHChannel) snapshotFrames() (frames []formalFrame, sawSubOK bool, terminal uint8, notifBeforeSubOK, wroteAfterTerminal bool, frameErr error) {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	return slices.Clone(ch.stepFrames), ch.sawSubOK, ch.terminal, ch.notifBeforeSubOK, ch.wroteAfterTerminal, ch.frameErr
}

func (ch *memSSHChannel) Close() error {
	ch.mu.Lock()
	ch.closed = true
	ch.mu.Unlock()
	return nil
}

func (ch *memSSHChannel) CloseWrite() error { return nil }

func (ch *memSSHChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }

func (ch *memSSHChannel) Stderr() io.ReadWriter { return &bytes.Buffer{} }

func modelIndexToCfg(idx uint8) string {
	switch idx {
	case 0:
		return formalCfg0
	case 1:
		return formalCfg1
	default:
		panic(fmt.Sprintf("invalid config index %d", idx))
	}
}

func cfgToModelIndex(cfg string) (uint8, error) {
	switch cfg {
	case formalCfg0:
		return 0, nil
	case formalCfg1:
		return 1, nil
	default:
		return 0, fmt.Errorf("unexpected datastore XML %q", cfg)
	}
}

func newEmptyFormalServer(caps []string) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		Listener:     noopListener{},
		Capabilities: caps,
		started:      true,
		ctx:          ctx,
		cancel:       cancel,
		conns:        make(map[net.Conn]struct{}, 2),
		caps:         caps,
		running:      formalCfg0,
		locks:        make(map[Datastore]uint32, 2),
		live:         make(map[uint32]*session, 2),
	}
}

func openFormalSession(srv *Server, sess *[2]*session, slot int) error {
	srv.mu.Lock()
	if srv.closed {
		srv.mu.Unlock()
		return nil
	}
	srv.sessionSeq++
	id := srv.sessionSeq
	if id != uint32(slot+1) {
		srv.mu.Unlock()
		return fmt.Errorf("openFormalSession slot %d got session id %d, want %d", slot, id, slot+1)
	}
	ch := newMemSSHChannel()
	mc := &memConn{srv: srv, ch: ch}
	ctx, cancel := context.WithCancel(srv.ctx)
	se := &session{
		srv: srv, id: id,
		conn: mc, ch: ch, fr: &framer{w: ch},
		ctx: ctx, cancel: cancel,
		wmu:       make(chanMutex, 1),
		notifWake: make(chan struct{}, 1),
	}
	mc.se = se
	srv.conns[mc] = struct{}{}
	srv.live[id] = se
	caps := srv.caps
	srv.mu.Unlock()

	if err := se.write(serverHello(caps, se.id)); err != nil {
		return fmt.Errorf("serverHello write failed: %w", err)
	}
	frames, _, _, _, _, frameErr := ch.snapshotFrames()
	if frameErr != nil || len(frames) != 1 || frames[0].kind != "hello" || frames[0].data != strconv.FormatUint(uint64(id), 10) {
		return fmt.Errorf("serverHello frame mismatch: frames=%+v err=%v", frames, frameErr)
	}
	clientCaps, err := parseClientHello(rawClientHelloBoth)
	if err != nil {
		return fmt.Errorf("parseClientHello: %w", err)
	}
	chunked := hasBase(caps, CapBase11) && hasBase(clientCaps, CapBase11)
	se.fr.chunked = chunked
	ch.mu.Lock()
	ch.chunked = chunked
	ch.stepFrames = ch.stepFrames[:0]
	for len(ch.wroteCh) > 0 {
		<-ch.wroteCh
	}
	ch.mu.Unlock()

	srv.mu.Lock()
	srv.sessions = append(srv.sessions, Session{
		ID: se.id, User: "admin", RemoteAddr: "mem",
		Capabilities: clientCaps, Chunked: chunked,
	})
	srv.mu.Unlock()
	sess[slot] = se
	return nil
}

func hydrateFormalState(caps []string, st netconfModelState) (*Server, [2]*session, error) {
	srv := newEmptyFormalServer(caps)
	srv.running = modelIndexToCfg(st.running)
	if st.cand != 0 {
		c := modelIndexToCfg(st.cand - 1)
		srv.candidate = &c
	}
	if st.lockRun != 0 {
		srv.locks[Running] = uint32(st.lockRun)
	}
	if st.lockCand != 0 {
		srv.locks[Candidate] = uint32(st.lockCand)
	}

	var sess [2]*session
	chunked := hasBase(caps, CapBase11)
	for slot := range 2 {
		sn := st.sess[slot]
		if sn.phase == phaseUnopened {
			continue
		}
		id := uint32(slot + 1)
		srv.sessionSeq = id
		ch := newMemSSHChannel()
		ch.chunked = chunked
		ch.sawSubOK = sn.sawSubOK
		ch.terminal = sn.terminal
		mc := &memConn{srv: srv, ch: ch}
		ctx, cancel := context.WithCancel(srv.ctx)
		se := &session{
			srv: srv, id: id,
			conn: mc, ch: ch, fr: &framer{w: ch, chunked: chunked},
			ctx: ctx, cancel: cancel,
			wmu:        make(chanMutex, 1),
			subscribed: sn.subscribed,
			notifWake:  make(chan struct{}, 1),
		}
		mc.se = se
		srv.sessions = append(srv.sessions, Session{
			ID: id, User: "admin", RemoteAddr: "mem",
			Capabilities: []string{CapBase10, CapBase11}, Chunked: chunked,
		})
		if sn.phase == phaseActive {
			srv.conns[mc] = struct{}{}
			srv.live[id] = se
			if sn.notifQ > 0 {
				msg := notification(time.Unix(0, 0), formalEv)
				for range sn.notifQ {
					se.notifQ = append(se.notifQ, msg)
				}
				se.notifWake <- struct{}{}
			}
		} else {
			cancel()
			ch.closed = true
			mc.closed.Store(true)
		}
		sess[slot] = se
	}
	if st.closed {
		srv.closed = true
		done := make(chan struct{})
		close(done)
		srv.closeDone = done
		srv.cancel()
	}
	got, err := snapshotFormalState(srv, sess)
	if err != nil {
		return nil, sess, err
	}
	if got != st {
		return nil, sess, fmt.Errorf("lossless hydrate failed: snapshot=%+v want=%+v", got, st)
	}
	return srv, sess, nil
}

func snapshotFormalState(srv *Server, sess [2]*session) (netconfModelState, error) {
	srv.mu.Lock()
	defer srv.mu.Unlock()

	var st netconfModelState
	var err error
	st.running, err = cfgToModelIndex(srv.running)
	if err != nil {
		return st, err
	}
	if srv.candidate == nil {
		st.cand = 0
	} else {
		idx, err := cfgToModelIndex(*srv.candidate)
		if err != nil {
			return st, err
		}
		st.cand = idx + 1
	}
	st.lockRun = uint8(srv.locks[Running])
	st.lockCand = uint8(srv.locks[Candidate])
	st.closed = srv.closed

	for slot := range 2 {
		se := sess[slot]
		if se == nil {
			st.sess[slot] = sessSnap{phase: phaseUnopened}
			continue
		}
		ch := se.ch.(*memSSHChannel)
		_, sawSubOK, terminal, _, _, _ := ch.snapshotFrames()
		_, inLive := srv.live[se.id]
		phase := phaseEnded
		if inLive && se.ctx.Err() == nil {
			phase = phaseActive
		}
		st.sess[slot] = sessSnap{
			phase:      phase,
			subscribed: se.subscribed,
			notifQ:     uint8(len(se.notifQ)),
			sawSubOK:   sawSubOK,
			terminal:   terminal,
		}
	}
	return st, nil
}

func enabledFormalActions(st netconfModelState) []formalAction {
	actions := make([]formalAction, 0, 36)
	for slot := range 2 {
		sn := st.sess[slot]
		switch sn.phase {
		case phaseUnopened:
			if !st.closed && (slot == 0 || st.sess[0].phase != phaseUnopened) {
				actions = append(actions, formalAction{kind: actOpenSession, slot: slot})
			}
		case phaseActive:
			actions = append(actions,
				formalAction{kind: actLockRunning, slot: slot},
				formalAction{kind: actLockCandidate, slot: slot},
				formalAction{kind: actUnlockRunning, slot: slot},
				formalAction{kind: actUnlockCandidate, slot: slot},
				formalAction{kind: actEditRunning, slot: slot},
				formalAction{kind: actEditCandidate, slot: slot},
				formalAction{kind: actCopyInlineRunning1, slot: slot},
				formalAction{kind: actCopyInlineCand1, slot: slot},
				formalAction{kind: actCopyCandToRunning, slot: slot},
				formalAction{kind: actCommit, slot: slot},
				formalAction{kind: actDiscardChanges, slot: slot},
				formalAction{kind: actCreateSubscription, slot: slot},
				formalAction{kind: actCloseSession, slot: slot},
				formalAction{kind: actKillSession, slot: slot, target: 1},
				formalAction{kind: actKillSession, slot: slot, target: 2},
				formalAction{kind: actKillSession, slot: slot, target: 99},
				formalAction{kind: actMalformedRPC, slot: slot},
				formalAction{kind: actHandlerDisconnect, slot: slot},
				formalAction{kind: actHandlerSendRaw, slot: slot},
				formalAction{kind: actClientDisconnect, slot: slot},
			)
			if sn.notifQ > 0 {
				actions = append(actions, formalAction{kind: actDeliverOneNotif, slot: slot})
			}
		case phaseEnded:
			actions = append(actions,
				formalAction{kind: actDeadSessionRPC, slot: slot},
				formalAction{kind: actDeliverOneNotif, slot: slot},
			)
		}
	}
	if !st.closed && (st.sess[0].notifQ+st.sess[1].notifQ) < 1 {
		actions = append(actions, formalAction{kind: actServerNotify})
	}
	if !st.closed {
		actions = append(actions, formalAction{kind: actServerClose})
	}
	return actions
}

func executeFormalAction(srv *Server, sess *[2]*session, act formalAction) error {
	for slot := range 2 {
		if sess[slot] != nil {
			sess[slot].ch.(*memSSHChannel).resetStepFrames()
		}
	}
	switch act.kind {
	case actOpenSession:
		return openFormalSession(srv, sess, act.slot)
	case actLockRunning:
		sess[act.slot].handleMessage(rpcLockRunning)
	case actLockCandidate:
		sess[act.slot].handleMessage(rpcLockCandidate)
	case actUnlockRunning:
		sess[act.slot].handleMessage(rpcUnlockRunning)
	case actUnlockCandidate:
		sess[act.slot].handleMessage(rpcUnlockCandidate)
	case actEditRunning:
		sess[act.slot].handleMessage(rpcEditRunning)
	case actEditCandidate:
		sess[act.slot].handleMessage(rpcEditCandidate)
	case actCopyInlineRunning1:
		sess[act.slot].handleMessage(rpcCopyInlineRunning1)
	case actCopyInlineCand1:
		sess[act.slot].handleMessage(rpcCopyInlineCand1)
	case actCopyCandToRunning:
		sess[act.slot].handleMessage(rpcCopyCandToRunning)
	case actCommit:
		sess[act.slot].handleMessage(rpcCommit)
	case actDiscardChanges:
		sess[act.slot].handleMessage(rpcDiscardChanges)
	case actCreateSubscription:
		sess[act.slot].handleMessage(rpcCreateSubscription)
	case actCloseSession:
		sess[act.slot].handleMessage(rpcCloseSession)
	case actKillSession:
		switch act.target {
		case 1:
			sess[act.slot].handleMessage(rpcKill1)
		case 2:
			sess[act.slot].handleMessage(rpcKill2)
		default:
			sess[act.slot].handleMessage(rpcKill99)
		}
		srv.wg.Wait()
	case actMalformedRPC:
		sess[act.slot].handleMessage(rpcMalformed)
	case actDeadSessionRPC:
		if st := sess[act.slot].handleMessage(rpcLockRunning); st != sessionAborted {
			return fmt.Errorf("dead session handleMessage returned %v, want sessionAborted", st)
		}
	case actHandlerDisconnect:
		srv.SetOnRPC(func(r *Request) { r.Disconnect() })
		sess[act.slot].handleMessage(rpcGet)
		srv.SetOnRPC(nil)
	case actHandlerSendRaw:
		srv.SetOnRPC(func(r *Request) { r.SendRaw(rawAbortPayload) })
		sess[act.slot].handleMessage(rpcGet)
		srv.SetOnRPC(nil)
	case actClientDisconnect:
		se := sess[act.slot]
		if mc, ok := se.conn.(*memConn); ok {
			_ = mc.Close()
		} else {
			srv.endSession(se)
		}
	case actServerNotify:
		srv.Notify(formalEv)
	case actDeliverOneNotif:
		se := sess[act.slot]
		if se.ctx.Err() != nil {
			select {
			case se.notifWake <- struct{}{}:
			default:
			}
			se.deliverNotifications()
			return nil
		}
		ch := se.ch.(*memSSHChannel)
		srv.wg.Go(se.deliverNotifications)
		<-ch.wroteCh
		se.wmu.Lock()
		se.wmu.Unlock()
		srv.mu.Lock()
		srv.mu.Unlock()
	case actServerClose:
		srv.Close()
	}
	return nil
}

func reconstructTrace(parents map[netconfModelState]parentStep, st netconfModelState, last formalAction) string {
	var steps []string
	steps = append(steps, last.String())
	cur := st
	for {
		p, ok := parents[cur]
		if !ok || !p.has {
			break
		}
		steps = append(steps, p.action.String())
		cur = p.prev
	}
	slices.Reverse(steps)
	return strings.Join(steps, " -> ")
}

func verifyFormalInvariants(
	profile string,
	hasInterleave bool,
	parents map[netconfModelState]parentStep,
	pre netconfModelState,
	preRPCCount int,
	act formalAction,
	srv *Server,
	sess [2]*session,
) error {
	fail := func(inv, detail string) error {
		return fmt.Errorf("[%s] invariant %s violated: %s\nshortest trace: %s", profile, inv, detail, reconstructTrace(parents, pre, act))
	}

	srv.mu.Lock()
	postRPCCount := len(srv.rpcs)
	postRunningStr := srv.running
	var postCandPtr *string
	if srv.candidate != nil {
		c := *srv.candidate
		postCandPtr = &c
	}
	postLockRun := srv.locks[Running]
	postLockCand := srv.locks[Candidate]
	postLocks := make(map[Datastore]uint32, len(srv.locks))
	for ds, owner := range srv.locks {
		postLocks[ds] = owner
	}
	var liveIDs [2]bool
	var ctxDead [2]bool
	var subFlag [2]bool
	var qLen [2]int
	for slot := range 2 {
		id := uint32(slot + 1)
		_, liveIDs[slot] = srv.live[id]
		if se := sess[slot]; se != nil {
			ctxDead[slot] = se.ctx.Err() != nil
			subFlag[slot] = se.subscribed
			qLen[slot] = len(se.notifQ)
		}
	}
	for ds, owner := range srv.locks {
		holder, ok := srv.live[owner]
		if !ok || holder == nil || holder.ctx.Err() != nil {
			srv.mu.Unlock()
			return fail("NoDeadSessionHoldsLock", fmt.Sprintf("datastore %s locked by non-live session %d (inLive=%v)", ds, owner, ok))
		}
	}
	srv.mu.Unlock()

	for slot := range 2 {
		se := sess[slot]
		id := uint32(slot + 1)
		if se == nil {
			if liveIDs[slot] {
				return fail("NoDeadSessionHoldsLock", fmt.Sprintf("unopened session %d present in srv.live", id))
			}
			continue
		}
		if ctxDead[slot] {
			if liveIDs[slot] {
				return fail("NoDeadSessionHoldsLock", fmt.Sprintf("ended session %d still present in srv.live", id))
			}
			if subFlag[slot] {
				return fail("NoDeadSessionHoldsLock", fmt.Sprintf("ended session %d still subscribed", id))
			}
			if qLen[slot] != 0 {
				return fail("NoDeadSessionHoldsLock", fmt.Sprintf("ended session %d has notifQ len %d, want 0", id, qLen[slot]))
			}
			for ds, owner := range postLocks {
				if owner == id {
					return fail("NoDeadSessionHoldsLock", fmt.Sprintf("ended session %d still owns lock on %s", id, ds))
				}
			}
		} else if !liveIDs[slot] {
			return fail("NoDeadSessionHoldsLock", fmt.Sprintf("uncancelled session %d missing from srv.live", id))
		}
	}

	var actorFrames []formalFrame
	if act.slot >= 0 && act.slot < 2 && sess[act.slot] != nil {
		actorFrames, _, _, _, _, _ = sess[act.slot].ch.(*memSSHChannel).snapshotFrames()
	}

	for slot := range 2 {
		if sess[slot] == nil {
			continue
		}
		frames, _, _, notifBeforeSubOK, wroteAfterTerminal, frameErr := sess[slot].ch.(*memSSHChannel).snapshotFrames()
		if frameErr != nil {
			return fail("NotificationFramingOrder", fmt.Sprintf("session %d emitted malformed wire frame: %v", slot+1, frameErr))
		}
		if notifBeforeSubOK {
			return fail("NotificationFramingOrder", fmt.Sprintf("session %d wrote <notification> before create-subscription <ok/>", slot+1))
		}
		if wroteAfterTerminal || (pre.sess[slot].terminal != termNone && len(frames) > 0) {
			return fail("NotificationFramingOrder", fmt.Sprintf("session %d wrote frame after terminal state %d", slot+1, pre.sess[slot].terminal))
		}
	}

	interleaveRefused := !hasInterleave && act.isValidRPC() && pre.sess[act.slot].phase == phaseActive && pre.sess[act.slot].subscribed && act.kind != actCloseSession

	if act.kind == actLockCandidate && pre.sess[act.slot].phase == phaseActive && !interleaveRefused && pre.cand != 0 {
		if len(actorFrames) != 1 || actorFrames[0].kind != "rpc-reply" || actorFrames[0].errorTag != string(ErrorTagLockDenied) {
			return fail("CandidateLockAndRollbackSafety", fmt.Sprintf("lock on dirty candidate got frames %+v, want lock-denied", actorFrames))
		}
		if postLockCand != uint32(pre.lockCand) {
			return fail("CandidateLockAndRollbackSafety", fmt.Sprintf("lock on dirty candidate changed lockCand from %d to %d", pre.lockCand, postLockCand))
		}
	}
	if pre.lockCand != 0 && postLockCand == 0 {
		if postCandPtr != nil || srv.Config(Candidate) != srv.Config(Running) {
			return fail("CandidateLockAndRollbackSafety", fmt.Sprintf("releasing candidate lock left candidate=%v (Config(Candidate)=%q, Config(Running)=%q), want nil matching running", postCandPtr, srv.Config(Candidate), srv.Config(Running)))
		}
	}

	if act.isValidRPC() && pre.sess[act.slot].phase == phaseActive {
		actorID := uint8(act.slot + 1)
		foreignRun := pre.lockRun != 0 && pre.lockRun != actorID
		foreignCand := pre.lockCand != 0 && pre.lockCand != actorID
		touchesRun := false
		touchesCand := false
		switch act.kind {
		case actLockRunning, actUnlockRunning, actEditRunning, actCopyInlineRunning1, actCopyCandToRunning:
			touchesRun = true
		case actLockCandidate, actUnlockCandidate, actEditCandidate, actCopyInlineCand1, actDiscardChanges:
			touchesCand = true
		case actCommit:
			touchesRun = true
			touchesCand = true
		}
		if (touchesRun && foreignRun) || (touchesCand && foreignCand) {
			if len(actorFrames) != 1 || actorFrames[0].kind != "rpc-reply" || actorFrames[0].errorTag == "" || actorFrames[0].hasOK {
				return fail("ForeignLockProtectsDatastore", fmt.Sprintf("%s against foreign lock (lockRun=%d, lockCand=%d) returned %+v, want rpc-error", act, pre.lockRun, pre.lockCand, actorFrames))
			}
			postCandIdx := uint8(0)
			if postCandPtr != nil {
				idx, err := cfgToModelIndex(*postCandPtr)
				if err != nil {
					return err
				}
				postCandIdx = idx + 1
			}
			postRunIdx, err := cfgToModelIndex(postRunningStr)
			if err != nil {
				return err
			}
			if postRunIdx != pre.running || postCandIdx != pre.cand || uint8(postLockRun) != pre.lockRun || uint8(postLockCand) != pre.lockCand {
				return fail("ForeignLockProtectsDatastore", fmt.Sprintf("%s mutated state despite foreign lock (pre=%+v, postRun=%q, postCand=%v, postLocks=%v)", act, pre, postRunningStr, postCandPtr, postLocks))
			}
		}
	}

	if !hasInterleave && act.isValidRPC() && pre.sess[act.slot].phase == phaseActive && pre.sess[act.slot].subscribed {
		if act.kind != actCloseSession {
			if len(actorFrames) != 1 || actorFrames[0].kind != "rpc-reply" || actorFrames[0].errorTag != string(ErrorTagResourceDenied) {
				return fail("InterleaveCompliance", fmt.Sprintf("%s on subscribed session without :interleave got %+v, want resource-denied", act, actorFrames))
			}
			if postRPCCount != preRPCCount+1 {
				return fail("InterleaveCompliance", fmt.Sprintf("refused RPC %s did not increment srv.rpcs (%d -> %d)", act, preRPCCount, postRPCCount))
			}
		} else {
			if len(actorFrames) != 1 || actorFrames[0].kind != "rpc-reply" || !actorFrames[0].hasOK || actorFrames[0].errorTag != "" {
				return fail("InterleaveCompliance", fmt.Sprintf("close-session on subscribed session without :interleave got %+v, want <ok/>", actorFrames))
			}
			if liveIDs[act.slot] || subFlag[act.slot] || !ctxDead[act.slot] {
				return fail("InterleaveCompliance", "close-session on subscribed session did not tear down session")
			}
		}
	}

	wantRPCGrow := act.isValidRPC() && pre.sess[act.slot].phase == phaseActive
	if wantRPCGrow {
		if postRPCCount != preRPCCount+1 {
			return fail("RPCEffectAtomicity", fmt.Sprintf("valid active RPC %s changed len(rpcs) from %d to %d, want +1", act, preRPCCount, postRPCCount))
		}
		teardownRPC := act.kind == actCloseSession || ((act.kind == actHandlerDisconnect || act.kind == actHandlerSendRaw) && !interleaveRefused)
		if teardownRPC {
			id := uint32(act.slot + 1)
			if liveIDs[act.slot] || postLockRun == id || postLockCand == id {
				return fail("RPCEffectAtomicity", fmt.Sprintf("teardown RPC %s left session %d live=%v lockRun=%d lockCand=%d when recorded", act, id, liveIDs[act.slot], postLockRun, postLockCand))
			}
		}
	} else if postRPCCount != preRPCCount {
		return fail("RPCEffectAtomicity", fmt.Sprintf("non-recorded action %s changed len(rpcs) from %d to %d", act, preRPCCount, postRPCCount))
	}
	return nil
}

func TestFormalMultiSessionProtocolBFS(t *testing.T) {
	profiles := []struct {
		name string
		caps []string
	}{
		{
			name: "with_interleave",
			caps: DefaultCapabilities(),
		},
		{
			name: "without_interleave",
			caps: []string{CapBase10, CapBase11, CapWritableRunning, CapCandidate, CapStartup, CapNotification},
		},
	}

	for _, prof := range profiles {
		t.Run(prof.name, func(t *testing.T) {
			hasInterleave := slices.Contains(prof.caps, CapInterleave)
			var init netconfModelState
			parents := map[netconfModelState]parentStep{init: {has: false}}
			depth := map[netconfModelState]int{init: 0}
			queue := []netconfModelState{init}
			transitions := 0
			maxDepth := 0

			type stepJob struct {
				st  netconfModelState
				act formalAction
			}
			type stepOutcome struct {
				next netconfModelState
				err  error
			}
			workers := max(1, min(runtime.GOMAXPROCS(0), 12))

			for levelStart := 0; levelStart < len(queue); {
				levelEnd := len(queue)
				d := depth[queue[levelStart]]
				if d > maxDepth {
					maxDepth = d
				}

				var jobs []stepJob
				for i := levelStart; i < levelEnd; i++ {
					st := queue[i]
					for _, act := range enabledFormalActions(st) {
						jobs = append(jobs, stepJob{st: st, act: act})
					}
				}
				levelStart = levelEnd
				if len(jobs) == 0 {
					continue
				}

				outcomes := make([]stepOutcome, len(jobs))
				var nextIdx atomic.Int64
				var wg sync.WaitGroup
				workerCount := min(workers, len(jobs))
				for range workerCount {
					wg.Go(func() {
						for {
							idx := int(nextIdx.Add(1) - 1)
							if idx >= len(jobs) {
								return
							}
							job := jobs[idx]
							srv, sess, err := hydrateFormalState(prof.caps, job.st)
							if err != nil {
								outcomes[idx] = stepOutcome{err: err}
								continue
							}
							preRPCCount := len(srv.rpcs)
							if err := executeFormalAction(srv, &sess, job.act); err != nil {
								srv.cancel()
								srv.wg.Wait()
								outcomes[idx] = stepOutcome{err: err}
								continue
							}
							invErr := verifyFormalInvariants(prof.name, hasInterleave, parents, job.st, preRPCCount, job.act, srv, sess)
							var next netconfModelState
							if invErr == nil {
								next, invErr = snapshotFormalState(srv, sess)
							}
							srv.cancel()
							srv.wg.Wait()
							outcomes[idx] = stepOutcome{next: next, err: invErr}
						}
					})
				}
				wg.Wait()

				transitions += len(jobs)
				for i, out := range outcomes {
					if out.err != nil {
						t.Fatal(out.err)
					}
					if _, seen := parents[out.next]; !seen {
						parents[out.next] = parentStep{prev: jobs[i].st, action: jobs[i].act, has: true}
						depth[out.next] = d + 1
						queue = append(queue, out.next)
					}
				}
			}

			type frontierItem struct {
				st    netconfModelState
				depth int
				trace string
			}
			frontier := make([]frontierItem, 0, 32)
			for i := len(queue) - 1; i >= 0 && len(frontier) < 24; i-- {
				st := queue[i]
				p := parents[st]
				if !p.has {
					continue
				}
				frontier = append(frontier, frontierItem{
					st:    st,
					depth: depth[st],
					trace: reconstructTrace(parents, p.prev, p.action),
				})
			}
			slices.SortFunc(frontier, func(a, b frontierItem) int {
				if c := cmp.Compare(b.depth, a.depth); c != 0 {
					return c
				}
				return cmp.Compare(a.trace, b.trace)
			})
			if len(frontier) > 12 {
				frontier = frontier[:12]
			}
			for _, item := range frontier {
				var actions []formalAction
				cur := item.st
				for {
					p := parents[cur]
					if !p.has {
						break
					}
					actions = append(actions, p.action)
					cur = p.prev
				}
				slices.Reverse(actions)

				srv := newEmptyFormalServer(prof.caps)
				var sess [2]*session
				for _, act := range actions {
					pre, err := snapshotFormalState(srv, sess)
					if err != nil {
						t.Fatal(err)
					}
					preRPCCount := len(srv.RPCs())
					if err := executeFormalAction(srv, &sess, act); err != nil {
						t.Fatal(err)
					}
					if err := verifyFormalInvariants(prof.name+"/replay", hasInterleave, parents, pre, preRPCCount, act, srv, sess); err != nil {
						t.Fatal(err)
					}
				}
				finalSnap, err := snapshotFormalState(srv, sess)
				if err != nil {
					t.Fatal(err)
				}
				srv.Close()
				if finalSnap != item.st {
					t.Fatalf("end-to-end replay final state=%+v, want %+v (trace: %s)", finalSnap, item.st, item.trace)
				}
			}

			t.Logf("profile=%s states=%d transitions=%d maxDepth=%d replayed=%d", prof.name, len(parents), transitions, maxDepth, len(frontier))
		})
	}
}

type stallSSHChannel struct {
	ssh.Channel
	mu                  sync.Mutex
	br                  bufio.Reader
	gate                chan struct{}
	closedCh            chan struct{}
	notifStallTriggered bool
	notifStalled        chan struct{}
	interruptArmed      bool
	frames              []formalFrame
	postInterruptFrames []formalFrame
	closed              bool
}

func newStallSSHChannel() *stallSSHChannel {
	return &stallSSHChannel{
		gate:         make(chan struct{}),
		closedCh:     make(chan struct{}),
		notifStalled: make(chan struct{}),
	}
}

func (ch *stallSSHChannel) Read([]byte) (int, error) { return 0, io.EOF }

func (ch *stallSSHChannel) Write(p []byte) (int, error) {
	ch.mu.Lock()
	ch.br.Reset(bytes.NewReader(p))
	payload, err := readChunked(&ch.br)
	var fr formalFrame
	if err == nil {
		fr, err = parseFormalPayload(payload)
	}
	shouldStall := err == nil && fr.kind == "notification" && !ch.notifStallTriggered
	if shouldStall {
		ch.notifStallTriggered = true
		close(ch.notifStalled)
	}
	ch.mu.Unlock()

	if shouldStall {
		select {
		case <-ch.gate:
		case <-ch.closedCh:
			return 0, net.ErrClosed
		}
	}

	ch.mu.Lock()
	defer ch.mu.Unlock()
	if err == nil {
		ch.frames = append(ch.frames, fr)
		if ch.interruptArmed {
			ch.postInterruptFrames = append(ch.postInterruptFrames, fr)
		}
	}
	if ch.closed {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (ch *stallSSHChannel) armInterrupt() {
	ch.mu.Lock()
	ch.interruptArmed = true
	ch.mu.Unlock()
}

func (ch *stallSSHChannel) releaseGate() {
	ch.mu.Lock()
	select {
	case <-ch.gate:
	default:
		close(ch.gate)
	}
	ch.mu.Unlock()
}

func (ch *stallSSHChannel) Close() error {
	ch.mu.Lock()
	if !ch.closed {
		ch.closed = true
		close(ch.closedCh)
	}
	ch.mu.Unlock()
	return nil
}

func (ch *stallSSHChannel) CloseWrite() error                              { return nil }
func (ch *stallSSHChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }
func (ch *stallSSHChannel) Stderr() io.ReadWriter                          { return &bytes.Buffer{} }

func newStalledSessionPair(t testing.TB) (*Server, *session, *stallSSHChannel, *session) {
	t.Helper()
	srv := newEmptyFormalServer(DefaultCapabilities())
	var sess [2]*session
	if err := openFormalSession(srv, &sess, 0); err != nil {
		t.Fatal(err)
	}
	if err := openFormalSession(srv, &sess, 1); err != nil {
		t.Fatal(err)
	}

	stallCh := newStallSSHChannel()
	se1 := sess[0]
	mc1 := se1.conn.(*memConn)
	mc1.ch = stallCh
	se1.ch = stallCh
	se1.fr = &framer{w: stallCh, chunked: true}
	return srv, se1, stallCh, sess[1]
}

type virtualDelayChannel struct {
	ssh.Channel
	delay        time.Duration
	firstEntered chan struct{}
	once         sync.Once
	mu           sync.Mutex
	br           bufio.Reader
	frames       []formalFrame
}

func (ch *virtualDelayChannel) Read([]byte) (int, error) { return 0, io.EOF }

func (ch *virtualDelayChannel) Write(p []byte) (int, error) {
	ch.once.Do(func() { close(ch.firstEntered) })
	time.Sleep(ch.delay)
	ch.mu.Lock()
	defer ch.mu.Unlock()
	ch.br.Reset(bytes.NewReader(p))
	payload, err := readChunked(&ch.br)
	if err != nil {
		return 0, err
	}
	fr, err := parseFormalPayload(payload)
	if err != nil {
		return 0, err
	}
	ch.frames = append(ch.frames, fr)
	return len(p), nil
}

func (ch *virtualDelayChannel) Close() error                                   { return nil }
func (ch *virtualDelayChannel) CloseWrite() error                              { return nil }
func (ch *virtualDelayChannel) SendRequest(string, bool, []byte) (bool, error) { return false, nil }
func (ch *virtualDelayChannel) Stderr() io.ReadWriter                          { return &bytes.Buffer{} }

type deferredFaultListener struct {
	*wiretest.PipeListener
	accepted chan *wiretest.FaultConn
}

func newDeferredFaultListener() *deferredFaultListener {
	return &deferredFaultListener{
		PipeListener: wiretest.NewPipeListener(),
		accepted:     make(chan *wiretest.FaultConn, 1),
	}
}

func (l *deferredFaultListener) Accept() (net.Conn, error) {
	c, err := l.PipeListener.Accept()
	if err != nil {
		return nil, err
	}
	fc := wiretest.WrapConn(c, wiretest.StreamFault{})
	l.accepted <- fc
	return fc, nil
}

func dialSynctestNETCONF(t *testing.T, ln *deferredFaultListener, srv *Server) (ssh.Channel, *framer, *wiretest.FaultConn) {
	t.Helper()
	rawConn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatalf("dial pipe: %v", err)
	}
	sc, chans, reqs, err := ssh.NewClientConn(rawConn, srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		t.Fatalf("ssh client handshake: %v", err)
	}
	sshClient := ssh.NewClient(sc, chans, reqs)
	t.Cleanup(func() { _ = sshClient.Close() })

	ch, chReqs, err := sshClient.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open session channel: %v", err)
	}
	go ssh.DiscardRequests(chReqs)
	if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); err != nil || !ok {
		t.Fatalf("request netconf subsystem: ok=%v err=%v", ok, err)
	}
	fr := newFramer(ch, ch)
	helloBytes, err := fr.readMsg()
	if err != nil {
		t.Fatalf("read server hello: %v", err)
	}
	if _, err := parseFormalPayload(helloBytes); err != nil {
		t.Fatalf("parse server hello: %v", err)
	}
	if err := fr.writeMsg(rawClientHelloBoth); err != nil {
		t.Fatalf("send client hello: %v", err)
	}
	fr.chunked = true
	fc := <-ln.accepted
	return ch, fr, fc
}

func TestFormalSessionConcurrencyInvariants(t *testing.T) {
	t.Run("NoLockOrderCycle", func(t *testing.T) {
		for _, subcase := range []string{"valid_get_config", "malformed_xml", "server_close_while_stalled"} {
			t.Run(subcase, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					srv, se1, stallCh, se2 := newStalledSessionPair(t)
					defer srv.Close()

					se1.handleMessage(rpcCreateSubscription)
					srv.wg.Go(se1.deliverNotifications)
					if n := srv.Notify(formalEv); n != 1 {
						t.Fatalf("first Notify = %d, want 1", n)
					}
					<-stallCh.notifStalled
					if n := srv.Notify(formalEv); n != 1 {
						t.Fatalf("second Notify = %d, want 1", n)
					}

					msgDone := make(chan sessionState, 1)
					srv.wg.Go(func() {
						if subcase == "malformed_xml" {
							msgDone <- se1.handleMessage(rpcMalformed)
						} else {
							msgDone <- se1.handleMessage(rpcGetConfigRunning)
						}
					})
					synctest.Wait()

					if !srv.mu.TryLock() {
						stallCh.releaseGate()
						t.Fatalf("srv.mu is held while session 1 is durably blocked waiting for se1.wmu")
					}
					srv.mu.Unlock()

					if subcase == "server_close_while_stalled" {
						srv.Close()
						synctest.Wait()
						if got := <-msgDone; got != sessionAborted {
							t.Fatalf("stalled handleMessage on Server.Close = %v, want sessionAborted", got)
						}
						if len(srv.RPCs()) != 1 {
							t.Fatalf("Server.Close recorded stalled RPC: RPCs=%+v", srv.RPCs())
						}
						return
					}

					se2.handleMessage(rpcLockRunning)
					se2.handleMessage(rpcCopyInlineCand1)
					se2.handleMessage(rpcCommit)
					se2.handleMessage(rpcUnlockRunning)
					if got := srv.Config(Running); got != formalCfg1 {
						t.Fatalf("se2 commit while se1 stalled: running = %q, want %q", got, formalCfg1)
					}
					if n := srv.Notify(formalEv); n != 1 {
						t.Fatalf("third Notify while se1 stalled = %d, want 1", n)
					}

					stallCh.releaseGate()
					if got := <-msgDone; got != sessionOpen {
						t.Fatalf("se1 handleMessage after gate release = %v, want sessionOpen", got)
					}
					synctest.Wait()

					stallCh.mu.Lock()
					frames := slices.Clone(stallCh.frames)
					stallCh.mu.Unlock()

					notifs := 0
					replies := 0
					for i, fr := range frames {
						if i == 0 && (fr.kind != "rpc-reply" || !fr.hasOK) {
							t.Fatalf("frame 0 = %+v, want create-subscription <ok/>", fr)
						}
						if i == 1 && fr.kind != "notification" {
							t.Fatalf("frame 1 = %+v, want stalled <notification>", fr)
						}
						switch fr.kind {
						case "notification":
							notifs++
						case "rpc-reply":
							replies++
							if i > 0 {
								if subcase == "malformed_xml" && fr.errorTag != string(ErrorTagMalformedMessage) {
									t.Fatalf("malformed reply = %+v, want malformed-message", fr)
								}
								if subcase == "valid_get_config" && fr.data != formalCfg1 {
									t.Fatalf("get-config reply data = %q, want %q", fr.data, formalCfg1)
								}
							}
						}
					}
					if notifs != 3 || replies != 2 {
						t.Fatalf("completed frames: notifs=%d replies=%d (frames=%+v), want 3 and 2", notifs, replies, frames)
					}
				})
			})
		}
	})

	t.Run("RPCEffectAtomicity", func(t *testing.T) {
		type opSpec struct {
			name string
			raw  []byte
		}
		ops := []opSpec{
			{name: "lockRunning", raw: rpcLockRunning},
			{name: "lockCandidate", raw: rpcLockCandidate},
			{name: "copyConfigRunning", raw: rpcCopyInlineRunning1},
			{name: "copyConfigCandidate", raw: rpcCopyInlineCand1},
			{name: "commitCandidate", raw: rpcCommit},
			{name: "createSubscription", raw: rpcCreateSubscription},
		}
		stallPoints := []string{"inHandlerDelay", "blockedOnWmuByStalledNotif"}
		interrupts := []string{"peerKillSession", "clientEndSession", "serverClose"}

		casesRun := 0
		for _, stall := range stallPoints {
			for _, intr := range interrupts {
				for _, op := range ops {
					casesRun++
					name := stall + "/" + intr + "/" + op.name
					t.Run(name, func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							srv, se1, stallCh, se2 := newStalledSessionPair(t)
							defer srv.Close()

							wantCand := formalCfg0
							if op.name == "commitCandidate" {
								srv.SetConfig(Candidate, formalCfg1)
								wantCand = formalCfg1
							}

							if stall == "inHandlerDelay" {
								srv.SetOnRPC(func(r *Request) {
									if r.SessionID == se1.id {
										r.Delay = time.Hour
									}
								})
							} else {
								se1.handleMessage(rpcCreateSubscription)
								srv.wg.Go(se1.deliverNotifications)
								if n := srv.Notify(formalEv); n != 1 {
									t.Fatalf("Notify = %d, want 1", n)
								}
								<-stallCh.notifStalled
							}

							baseRPCCount := len(srv.RPCs())
							rpcDone := make(chan sessionState, 1)
							srv.wg.Go(func() {
								rpcDone <- se1.handleMessage([]byte(strings.Replace(string(op.raw), `message-id="op"`, `message-id="interrupted"`, 1)))
							})
							synctest.Wait()

							if !srv.mu.TryLock() {
								stallCh.releaseGate()
								t.Fatalf("interrupted %s: srv.mu held while se1 is durably blocked on se1.wmu", name)
							}
							srv.mu.Unlock()

							stallCh.armInterrupt()
							wantRPCCount := baseRPCCount
							switch intr {
							case "peerKillSession":
								se2.handleMessage(rpcKill1)
								wantRPCCount = baseRPCCount + 1
							case "clientEndSession":
								srv.endSession(se1)
							case "serverClose":
								srv.Close()
							}

							stallCh.releaseGate()
							if stall == "inHandlerDelay" {
								time.Sleep(2 * time.Hour)
							}
							synctest.Wait()

							if got := <-rpcDone; got != sessionAborted {
								t.Fatalf("interrupted %s returned %v, want sessionAborted", name, got)
							}

							if got := srv.Config(Running); got != formalCfg0 {
								t.Fatalf("interrupted %s mutated running to %q, want %q", name, got, formalCfg0)
							}
							if got := srv.Config(Candidate); got != wantCand {
								t.Fatalf("interrupted %s mutated candidate to %q, want %q", name, got, wantCand)
							}

							srv.mu.Lock()
							lockRun := srv.locks[Running]
							lockCand := srv.locks[Candidate]
							sub := se1.subscribed
							_, stillLive := srv.live[se1.id]
							srv.mu.Unlock()

							if lockRun != 0 || lockCand != 0 {
								t.Fatalf("interrupted %s left locks=(run:%d, cand:%d), want (0, 0)", name, lockRun, lockCand)
							}
							if sub || stillLive {
								t.Fatalf("interrupted %s left se1 subscribed=%v live=%v, want false/false", name, sub, stillLive)
							}

							rpcs := srv.RPCs()
							if len(rpcs) != wantRPCCount {
								t.Fatalf("interrupted %s RPC count = %d (%+v), want %d", name, len(rpcs), rpcs, wantRPCCount)
							}
							for _, r := range rpcs[baseRPCCount:] {
								if r.SessionID == se1.id {
									t.Fatalf("interrupted %s recorded victim RPC %+v", name, r)
								}
							}

							stallCh.mu.Lock()
							postFrames := slices.Clone(stallCh.postInterruptFrames)
							stallCh.mu.Unlock()
							for _, fr := range postFrames {
								if fr.kind == "rpc-reply" {
									t.Fatalf("interrupted %s wrote rpc-reply after interrupt: %+v", name, fr)
								}
							}
						})
					})
				}
			}
		}
		if casesRun != 36 {
			t.Fatalf("concurrency cancellation matrix ran %d cases, want 36", casesRun)
		}
	})

	t.Run("NotificationFramingOrder", func(t *testing.T) {
		t.Run("sub_ok_strictly_precedes_notification", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fln := newDeferredFaultListener()
				srv := NewUnstartedServer(t)
				srv.Listener = fln
				srv.Start()
				defer srv.Close()

				_, fr, fc := dialSynctestNETCONF(t, fln, srv)
				synctest.Wait()

				notified := make(chan struct{})
				go func() {
					defer close(notified)
					if _, err := srv.WaitForRPC(t.Context(), func(r RPC) bool {
						return r.Operation == "create-subscription"
					}); err == nil {
						srv.Notify(formalEv)
					}
				}()
				synctest.Wait()

				fc.SetFault(wiretest.StreamFault{
					Delay:     5 * time.Millisecond,
					Direction: wiretest.DirOutbound,
				})
				start := time.Now()

				if err := fr.writeMsg(rpcCreateSubscription); err != nil {
					t.Fatalf("send create-subscription: %v", err)
				}

				firstRaw, err := fr.readMsg()
				if err != nil {
					t.Fatalf("read first frame: %v", err)
				}
				firstFrame, err := parseFormalPayload(firstRaw)
				if err != nil {
					t.Fatalf("parse first frame: %v", err)
				}
				if firstFrame.kind != "rpc-reply" || !firstFrame.hasOK || firstFrame.msgID != "sub" {
					t.Fatalf("first frame after create-subscription = %+v (%q), want create-subscription <ok/> before any <notification>", firstFrame, firstRaw)
				}

				secondRaw, err := fr.readMsg()
				if err != nil {
					t.Fatalf("read second frame: %v", err)
				}
				secondFrame, err := parseFormalPayload(secondRaw)
				if err != nil {
					t.Fatalf("parse second frame: %v", err)
				}
				if secondFrame.kind != "notification" {
					t.Fatalf("second frame = %+v (%q), want <notification>", secondFrame, secondRaw)
				}
				<-notified
				if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
					t.Fatalf("virtual elapsed = %v, want >= 10ms", elapsed)
				}
			})
		})

		t.Run("no_notification_after_close_session_ok", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fln := newDeferredFaultListener()
				srv := NewUnstartedServer(t)
				srv.Listener = fln
				srv.Start()
				defer srv.Close()

				_, fr, fc := dialSynctestNETCONF(t, fln, srv)
				if err := fr.writeMsg(rpcCreateSubscription); err != nil {
					t.Fatal(err)
				}
				subReply, err := fr.readMsg()
				if err != nil {
					t.Fatal(err)
				}
				if parsed, err := parseFormalPayload(subReply); err != nil || !parsed.hasOK {
					t.Fatalf("subscribe reply = %+v, %v", parsed, err)
				}

				watcherDone := make(chan struct{})
				go func() {
					defer close(watcherDone)
					if _, err := srv.WaitForRPC(t.Context(), func(r RPC) bool {
						return r.Operation == "close-session"
					}); err == nil {
						srv.Notify(formalEv)
					}
				}()
				synctest.Wait()

				fc.SetFault(wiretest.StreamFault{
					Delay:     5 * time.Millisecond,
					Direction: wiretest.DirOutbound,
				})
				start := time.Now()

				for range 4 {
					srv.Notify(formalEv)
				}
				if err := fr.writeMsg(rpcCloseSession); err != nil {
					t.Fatal(err)
				}

				for {
					raw, err := fr.readMsg()
					if err != nil {
						t.Fatalf("stream ended before close-session <ok/>: %v", err)
					}
					parsed, err := parseFormalPayload(raw)
					if err != nil {
						t.Fatalf("parse frame: %v", err)
					}
					if parsed.kind == "rpc-reply" {
						if parsed.msgID != "close" || !parsed.hasOK {
							t.Fatalf("unexpected rpc-reply %+v", parsed)
						}
						break
					}
				}
				if extra, err := fr.readMsg(); !errors.Is(err, io.EOF) {
					t.Fatalf("frame arrived after close-session <ok/>: %q (err=%v), want io.EOF", extra, err)
				}
				<-watcherDone
				if elapsed := time.Since(start); elapsed < 5*time.Millisecond {
					t.Fatalf("virtual elapsed = %v, want >= 5ms", elapsed)
				}
			})
		})

		t.Run("no_notification_after_send_raw_abort", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fln := newDeferredFaultListener()
				srv := NewUnstartedServer(t)
				srv.Listener = fln
				srv.SetOnRPC(func(r *Request) {
					if r.Operation == "get" {
						r.SendRaw(rawAbortPayload)
					}
				})
				srv.Start()
				defer srv.Close()

				ch, fr, fc := dialSynctestNETCONF(t, fln, srv)
				if err := fr.writeMsg(rpcCreateSubscription); err != nil {
					t.Fatal(err)
				}
				if _, err := fr.readMsg(); err != nil {
					t.Fatal(err)
				}

				watcherDone := make(chan struct{})
				go func() {
					defer close(watcherDone)
					if _, err := srv.WaitForRPC(t.Context(), func(r RPC) bool {
						return r.Operation == "get"
					}); err == nil {
						srv.Notify(formalEv)
					}
				}()
				synctest.Wait()

				fc.SetFault(wiretest.StreamFault{
					Delay:     5 * time.Millisecond,
					Direction: wiretest.DirOutbound,
				})
				start := time.Now()

				for range 4 {
					srv.Notify(formalEv)
				}
				if err := fr.writeMsg(rpcGet); err != nil {
					t.Fatal(err)
				}

				rest, err := io.ReadAll(fr.r)
				if err != nil {
					t.Fatalf("read remaining stream: %v", err)
				}
				_ = ch.Close()
				<-watcherDone
				if elapsed := time.Since(start); elapsed < 5*time.Millisecond {
					t.Fatalf("virtual elapsed = %v, want >= 5ms", elapsed)
				}
				if !bytes.HasSuffix(rest, rawAbortPayload) {
					t.Fatalf("wire bytes after SendRaw = %q, want trailing %q with no frames following it", rest, rawAbortPayload)
				}
			})
		})
	})

	t.Run("SynctestWmuDurableBlocking", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv := newEmptyFormalServer(DefaultCapabilities())
			defer srv.Close()
			var sess [2]*session
			if err := openFormalSession(srv, &sess, 0); err != nil {
				t.Fatal(err)
			}

			se := sess[0]
			vch := &virtualDelayChannel{
				delay:        20 * time.Millisecond,
				firstEntered: make(chan struct{}),
			}
			se.conn.(*memConn).ch = vch
			se.ch = vch
			se.fr = &framer{w: vch, chunked: true}
			se.subscribed = true

			start := time.Now()
			if n := srv.Notify(formalEv); n != 1 {
				t.Fatalf("Notify = %d, want 1", n)
			}
			srv.wg.Go(se.deliverNotifications)
			<-vch.firstEntered

			respondDone := make(chan sessionState, 1)
			parseErrDone := make(chan sessionState, 1)
			go func() { respondDone <- se.handleMessage(rpcGetConfigRunning) }()
			go func() { parseErrDone <- se.handleMessage(rpcMalformed) }()

			if st := <-respondDone; st != sessionOpen {
				t.Fatalf("respond returned %v, want sessionOpen", st)
			}
			if st := <-parseErrDone; st != sessionOpen {
				t.Fatalf("handleParseError returned %v, want sessionOpen", st)
			}
			if elapsed := time.Since(start); elapsed != 60*time.Millisecond {
				t.Fatalf("virtual elapsed = %v, want 60ms", elapsed)
			}

			vch.mu.Lock()
			frames := slices.Clone(vch.frames)
			vch.mu.Unlock()
			if len(frames) != 3 || frames[0].kind != "notification" {
				t.Fatalf("frames = %+v, want 3 serialized frames starting with notification", frames)
			}
		})
	})

	t.Run("ConfirmedCommitSafety", func(t *testing.T) {
		rpcConfirmed := []byte(`<rpc xmlns="` + baseNS + `" message-id="cc"><commit><confirmed/></commit></rpc>`)
		rpcConfirmedPersist := []byte(`<rpc xmlns="` + baseNS + `" message-id="ccp"><commit><confirmed/><persist>p1</persist></commit></rpc>`)
		rpcCancelPersist := []byte(`<rpc xmlns="` + baseNS + `" message-id="can"><cancel-commit><persist-id>p1</persist-id></cancel-commit></rpc>`)

		t.Run("dead_non_persistent_owner_never_retains_confirmed_commit", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newEmptyFormalServer(DefaultCapabilities())
				defer srv.Close()
				var sess [2]*session
				if err := openFormalSession(srv, &sess, 0); err != nil {
					t.Fatal(err)
				}
				if err := openFormalSession(srv, &sess, 1); err != nil {
					t.Fatal(err)
				}

				sess[0].handleMessage(rpcCopyInlineCand1)
				sess[0].handleMessage(rpcConfirmed)
				if got := srv.Config(Running); got != formalCfg1 {
					t.Fatalf("running after confirmed commit = %q, want %q", got, formalCfg1)
				}

				sess[1].handleMessage(rpcKill1)
				srv.wg.Wait()
				synctest.Wait()

				srv.mu.Lock()
				cc := srv.confirmed
				run := srv.running
				srv.mu.Unlock()
				if cc != nil || run != formalCfg0 {
					t.Fatalf("ConfirmedCommitSafety violated after kill-session: confirmed=%+v running=%q", cc, run)
				}
			})
		})

		t.Run("foreign_lock_blocks_persistent_cancel_and_timeout_restores", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := newEmptyFormalServer(DefaultCapabilities())
				defer srv.Close()
				var sess [2]*session
				if err := openFormalSession(srv, &sess, 0); err != nil {
					t.Fatal(err)
				}
				if err := openFormalSession(srv, &sess, 1); err != nil {
					t.Fatal(err)
				}

				sess[0].handleMessage(rpcCopyInlineCand1)
				sess[0].handleMessage(rpcConfirmedPersist)
				sess[0].handleMessage(rpcLockRunning)

				sess[1].ch.(*memSSHChannel).resetStepFrames()
				sess[1].handleMessage(rpcCancelPersist)
				frames, _, _, _, _, _ := sess[1].ch.(*memSSHChannel).snapshotFrames()
				if len(frames) != 1 || frames[0].errorTag != string(ErrorTagInUse) {
					t.Fatalf("foreign-locked cancel-commit frames = %+v, want in-use", frames)
				}
				if got := srv.Config(Running); got != formalCfg1 {
					t.Fatalf("foreign-locked cancel-commit mutated running to %q", got)
				}

				time.Sleep(defaultConfirmTimeout)
				synctest.Wait()
				if got := srv.Config(Running); got != formalCfg0 {
					t.Fatalf("timeout rollback running = %q, want %q", got, formalCfg0)
				}
			})
		})
	})
}
