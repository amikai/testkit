package netconf_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/wiretest"
)

const (
	ncBaseNS  = "urn:ietf:params:xml:ns:netconf:base:1.0"
	ncNotifNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	propCfgNS = "urn:example:rapid"
)

type ncReplyDoc struct {
	XMLName xml.Name
	Attrs   []xml.Attr `xml:",any,attr"`
	OK      *struct{}  `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 ok"`
	Data    *struct {
		Inner string `xml:",innerxml"`
	} `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 data"`
	Errors []struct {
		Type string `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 error-type"`
		Tag  string `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 error-tag"`
	} `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 rpc-error"`
	raw string
}

type ncNotifDoc struct {
	XMLName   xml.Name
	EventTime string `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 eventTime"`
	Inner     string `xml:",innerxml"`
}

func (r ncReplyDoc) isOK() bool  { return r.OK != nil && len(r.Errors) == 0 }
func (r ncReplyDoc) isErr() bool { return len(r.Errors) > 0 }

func (r ncReplyDoc) attr(local string) string {
	for _, a := range r.Attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

type rapidSession struct {
	id            uint32
	ch            ssh.Channel
	r             *bufio.Reader
	chunked       bool
	subscribed    bool
	alive         bool
	nextMsgID     int
	pendingNotifs []string
	delayedDone   chan error
}

func (s *rapidSession) sendFrame(msg string) error {
	return s.sendFrameChunked(msg, 0)
}

func (s *rapidSession) sendFrameChunked(msg string, maxChunk int) error {
	if !s.chunked {
		_, err := io.WriteString(s.ch, msg+"]]>]]>")
		return err
	}
	if maxChunk <= 0 || maxChunk >= len(msg) {
		_, err := fmt.Fprintf(s.ch, "\n#%d\n%s\n##\n", len(msg), msg)
		return err
	}
	var buf strings.Builder
	for off := 0; off < len(msg); {
		n := min(maxChunk, len(msg)-off)
		fmt.Fprintf(&buf, "\n#%d\n%s", n, msg[off:off+n])
		off += n
	}
	buf.WriteString("\n##\n")
	_, err := io.WriteString(s.ch, buf.String())
	return err
}

func (s *rapidSession) recvFrame() (string, error) {
	if !s.chunked {
		var buf []byte
		for {
			b, err := s.r.ReadByte()
			if err != nil {
				return string(buf), err
			}
			buf = append(buf, b)
			if bytes.HasSuffix(buf, []byte("]]>]]>")) {
				return string(buf[:len(buf)-6]), nil
			}
		}
	}
	var msg []byte
	for {
		hdr, err := s.r.ReadString('\n')
		if err != nil {
			return string(msg), err
		}
		if hdr != "\n" {
			return "", fmt.Errorf("chunk header starts with %q", hdr)
		}
		hdr, err = s.r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if hdr == "##\n" {
			return string(msg), nil
		}
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(hdr, "#"), "\n"))
		if err != nil {
			return "", fmt.Errorf("chunk size %q: %v", hdr, err)
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(s.r, chunk); err != nil {
			return "", err
		}
		msg = append(msg, chunk...)
	}
}

func isNotificationFrame(raw string) bool {
	var root struct{ XMLName xml.Name }
	return xml.Unmarshal([]byte(raw), &root) == nil &&
		root.XMLName.Space == ncNotifNS && root.XMLName.Local == "notification"
}

func extractNotificationEvent(raw string) (string, error) {
	var doc ncNotifDoc
	if err := xml.Unmarshal([]byte(raw), &doc); err != nil {
		return "", err
	}
	if doc.XMLName.Space != ncNotifNS || doc.XMLName.Local != "notification" {
		return "", fmt.Errorf("unexpected root %v", doc.XMLName)
	}
	if _, err := time.Parse(time.RFC3339Nano, doc.EventTime); err != nil {
		return "", fmt.Errorf("invalid notification eventTime %q: %w", doc.EventTime, err)
	}
	const closeTag = "</eventTime>"
	idx := strings.Index(doc.Inner, closeTag)
	if idx < 0 {
		return "", fmt.Errorf("missing %s in notification %q", closeTag, raw)
	}
	return doc.Inner[idx+len(closeTag):], nil
}

func parseNCReply(raw string) (ncReplyDoc, error) {
	var r ncReplyDoc
	if err := xml.Unmarshal([]byte(raw), &r); err != nil {
		return ncReplyDoc{}, fmt.Errorf("parse reply %q: %w", raw, err)
	}
	if r.XMLName.Space != ncBaseNS || r.XMLName.Local != "rpc-reply" {
		return ncReplyDoc{}, fmt.Errorf("reply root = %v in %q", r.XMLName, raw)
	}
	r.raw = raw
	return r, nil
}

func dialPipeSSH(rt *rapid.T, srv *netconftest.Server, ln *wiretest.PipeListener) *ssh.Client {
	rawConn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		rt.Fatalf("pipe dial: %v", err)
	}
	sc, chans, reqs, err := ssh.NewClientConn(rawConn, srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		_ = rawConn.Close()
		rt.Fatalf("ssh handshake: %v", err)
	}
	return ssh.NewClient(sc, chans, reqs)
}

func openNetconfSession(rt *rapid.T, cli *ssh.Client, capURI string) *rapidSession {
	ch, chReqs, err := cli.OpenChannel("session", nil)
	if err != nil {
		rt.Fatalf("OpenChannel: %v", err)
	}
	go ssh.DiscardRequests(chReqs)
	if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); err != nil || !ok {
		_ = ch.Close()
		rt.Fatalf("subsystem: ok=%v err=%v", ok, err)
	}
	s := &rapidSession{ch: ch, r: bufio.NewReader(ch), alive: true, nextMsgID: 1}
	rawHello, err := s.recvFrame()
	if err != nil {
		_ = ch.Close()
		rt.Fatalf("read server hello: %v", err)
	}
	var h struct {
		SessionID string `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 session-id"`
	}
	if err := xml.Unmarshal([]byte(rawHello), &h); err != nil {
		_ = ch.Close()
		rt.Fatalf("parse server hello: %v", err)
	}
	id64, err := strconv.ParseUint(h.SessionID, 10, 32)
	if err != nil || id64 == 0 {
		_ = ch.Close()
		rt.Fatalf("invalid session-id %q", h.SessionID)
	}
	s.id = uint32(id64)
	if err := s.sendFrame(`<hello xmlns="` + ncBaseNS + `"><capabilities><capability>` + capURI + `</capability></capabilities></hello>`); err != nil {
		_ = ch.Close()
		rt.Fatalf("send client hello: %v", err)
	}
	s.chunked = capURI == netconftest.CapBase11
	synctest.Wait()
	return s
}

// --- 1. Black-box RFC invariants: error atomicity, lock exclusivity, teardown cleanup, notification FIFO ---

type invariantMachine struct {
	srv     *netconftest.Server
	cli     *ssh.Client
	useSkip bool

	sessions []*rapidSession
	locks    map[netconftest.Datastore]uint32
	dirty    bool

	cfgSeq   int
	notifSeq int

	delayMu      sync.Mutex
	delayNext    bool
	delayEntered chan struct{}
}

func newInvariantMachine(rt *rapid.T, useSkip bool) *invariantMachine {
	ln := wiretest.NewPipeListener()
	srv := netconftest.NewUnstartedServer(nil)
	srv.Listener = ln
	srv.Start()
	srv.SetConfig(netconftest.Running, `<cfg xmlns="`+propCfgNS+`"><v>0</v></cfg>`)
	srv.SetConfig(netconftest.Startup, `<cfg xmlns="`+propCfgNS+`"><v>0</v></cfg>`)

	m := &invariantMachine{
		srv:     srv,
		cli:     dialPipeSSH(rt, srv, ln),
		useSkip: useSkip,
		locks:   make(map[netconftest.Datastore]uint32),
	}
	srv.SetOnRPC(func(r *netconftest.Request) {
		m.delayMu.Lock()
		delay := m.delayNext
		entered := m.delayEntered
		if delay {
			m.delayNext = false
			m.delayEntered = nil
		}
		m.delayMu.Unlock()
		if delay {
			r.Delay = time.Hour
			if entered != nil {
				close(entered)
			}
		}
	})
	m.sessions = append(m.sessions,
		openNetconfSession(rt, m.cli, netconftest.CapBase11),
		openNetconfSession(rt, m.cli, netconftest.CapBase10),
	)
	return m
}

func (m *invariantMachine) teardown() {
	for _, s := range m.sessions {
		_ = s.ch.Close()
	}
	_ = m.cli.Close()
	m.srv.Close()
	for _, s := range m.sessions {
		if s.delayedDone != nil {
			<-s.delayedDone
			s.delayedDone = nil
		}
	}
}

func (m *invariantMachine) snapshotDS() [3]string {
	return [3]string{
		m.srv.Config(netconftest.Running),
		m.srv.Config(netconftest.Candidate),
		m.srv.Config(netconftest.Startup),
	}
}

func (m *invariantMachine) liveSessions() []*rapidSession {
	var out []*rapidSession
	for _, s := range m.sessions {
		if s.alive {
			out = append(out, s)
		}
	}
	return out
}

func (m *invariantMachine) pickReady(rt *rapid.T) *rapidSession {
	var ready []*rapidSession
	for _, s := range m.sessions {
		if s.alive && s.delayedDone == nil {
			ready = append(ready, s)
		}
	}
	if len(ready) == 0 {
		capURI := rapid.SampledFrom([]string{netconftest.CapBase10, netconftest.CapBase11}).Draw(rt, "reopenBase")
		s := openNetconfSession(rt, m.cli, capURI)
		m.sessions = append(m.sessions, s)
		return s
	}
	return ready[rapid.IntRange(0, len(ready)-1).Draw(rt, "sessIdx")]
}

func (m *invariantMachine) rpc(rt *rapid.T, s *rapidSession, opXML string) ncReplyDoc {
	id := strconv.Itoa(s.nextMsgID)
	s.nextMsgID++
	msg := `<rpc xmlns="` + ncBaseNS + `" message-id="` + id + `">` + opXML + `</rpc>`
	maxChunk := 0
	if s.chunked && rapid.IntRange(0, 3).Draw(rt, "split") == 0 {
		maxChunk = rapid.SampledFrom([]int{1, 11}).Draw(rt, "chunkSz")
	}
	if err := s.sendFrameChunked(msg, maxChunk); err != nil {
		rt.Fatalf("send: %v", err)
	}
	for {
		raw, err := s.recvFrame()
		if err != nil {
			rt.Fatalf("recv: %v", err)
		}
		if isNotificationFrame(raw) {
			ev, err := extractNotificationEvent(raw)
			if err != nil || len(s.pendingNotifs) == 0 || s.pendingNotifs[0] != ev {
				rt.Fatalf("session %d notification FIFO violated: got %q err=%v pending=%v", s.id, ev, err, s.pendingNotifs)
			}
			s.pendingNotifs = s.pendingNotifs[1:]
			continue
		}
		rep, err := parseNCReply(raw)
		if err != nil {
			rt.Fatalf("parse reply: %v", err)
		}
		if rep.attr("message-id") != id {
			rt.Fatalf("reply message-id = %q, want %q", rep.attr("message-id"), id)
		}
		return rep
	}
}

func (m *invariantMachine) assertNoDSSideEffect(rt *rapid.T, label string, before [3]string) {
	if after := m.snapshotDS(); after != before {
		rt.Fatalf("%s returned rpc-error but mutated datastores: before=%v after=%v", label, before, after)
	}
}

func (m *invariantMachine) releaseSessionLocks(s *rapidSession) {
	s.alive = false
	s.subscribed = false
	s.pendingNotifs = nil
	for ds, owner := range m.locks {
		if owner == s.id {
			delete(m.locks, ds)
			if ds == netconftest.Candidate {
				m.dirty = false
			}
		}
	}
}

func (m *invariantMachine) drawDS(rt *rapid.T, name string) netconftest.Datastore {
	return rapid.SampledFrom([]netconftest.Datastore{
		netconftest.Running, netconftest.Candidate, netconftest.Startup,
	}).Draw(rt, name)
}

func (m *invariantMachine) OpenSession(rt *rapid.T) {
	if len(m.liveSessions()) >= 3 {
		if m.useSkip {
			rt.Skip("max sessions")
		}
		return
	}
	capURI := rapid.SampledFrom([]string{netconftest.CapBase10, netconftest.CapBase11}).Draw(rt, "base")
	m.sessions = append(m.sessions, openNetconfSession(rt, m.cli, capURI))
}

func (m *invariantMachine) LockUnlock(rt *rapid.T) {
	s := m.pickReady(rt)
	ds := m.drawDS(rt, "ds")
	before := m.snapshotDS()
	if rapid.Bool().Draw(rt, "doLock") {
		rep := m.rpc(rt, s, fmt.Sprintf("<lock><target><%s/></target></lock>", ds))
		owner, held := m.locks[ds]
		if held || (ds == netconftest.Candidate && m.dirty) {
			if !rep.isErr() || rep.Errors[0].Tag != string(netconftest.ErrorTagLockDenied) {
				rt.Fatalf("lock(%s) by s%d while held=%v(s%d) dirty=%v: want lock-denied, got %s", ds, s.id, held, owner, m.dirty, rep.raw)
			}
			m.assertNoDSSideEffect(rt, "lock", before)
			return
		}
		if !rep.isOK() {
			rt.Fatalf("lock(%s) on free datastore failed: %s", ds, rep.raw)
		}
		m.locks[ds] = s.id
		return
	}

	rep := m.rpc(rt, s, fmt.Sprintf("<unlock><target><%s/></target></unlock>", ds))
	if m.locks[ds] != s.id {
		if !rep.isErr() {
			rt.Fatalf("unlock(%s) by non-owner s%d succeeded: %s", ds, s.id, rep.raw)
		}
		m.assertNoDSSideEffect(rt, "unlock", before)
		return
	}
	if !rep.isOK() {
		rt.Fatalf("unlock(%s) by owner s%d failed: %s", ds, s.id, rep.raw)
	}
	delete(m.locks, ds)
	if ds == netconftest.Candidate {
		m.dirty = false
		if m.srv.Config(netconftest.Candidate) != m.srv.Config(netconftest.Running) {
			rt.Fatalf("unlock(candidate) did not discard uncommitted changes")
		}
	}
}

func (m *invariantMachine) MutateDatastore(rt *rapid.T) {
	s := m.pickReady(rt)
	before := m.snapshotDS()
	switch rapid.IntRange(0, 4).Draw(rt, "op") {
	case 0: // copy-config inline
		target := m.drawDS(rt, "target")
		m.cfgSeq++
		cfg := fmt.Sprintf(`<cfg xmlns="%s"><v>%d</v></cfg>`, propCfgNS, m.cfgSeq)
		rep := m.rpc(rt, s, fmt.Sprintf("<copy-config><target><%s/></target><source><config>%s</config></source></copy-config>", target, cfg))
		if owner, held := m.locks[target]; held && owner != s.id {
			if !rep.isErr() {
				rt.Fatalf("copy-config(%s) succeeded despite lock held by s%d", target, owner)
			}
			m.assertNoDSSideEffect(rt, "copy-config", before)
			return
		}
		if !rep.isOK() {
			rt.Fatalf("copy-config(%s) failed unexpectedly: %s", target, rep.raw)
		}
		if m.srv.Config(target) != cfg {
			rt.Fatalf("Config(%s) = %q, want %q", target, m.srv.Config(target), cfg)
		}
		if target == netconftest.Candidate {
			m.dirty = true
		}

	case 1: // commit
		rep := m.rpc(rt, s, "<commit/>")
		runLocked := m.locks[netconftest.Running] != 0 && m.locks[netconftest.Running] != s.id
		candLocked := m.locks[netconftest.Candidate] != 0 && m.locks[netconftest.Candidate] != s.id
		if runLocked || candLocked {
			if !rep.isErr() {
				rt.Fatalf("commit succeeded while locked by another session")
			}
			m.assertNoDSSideEffect(rt, "commit", before)
			return
		}
		if !rep.isOK() {
			rt.Fatalf("commit failed unexpectedly: %s", rep.raw)
		}
		m.dirty = false
		if m.srv.Config(netconftest.Running) != before[1] {
			rt.Fatalf("commit running = %q, want prior candidate %q", m.srv.Config(netconftest.Running), before[1])
		}

	case 2: // discard-changes
		rep := m.rpc(rt, s, "<discard-changes/>")
		if owner := m.locks[netconftest.Candidate]; owner != 0 && owner != s.id {
			if !rep.isErr() {
				rt.Fatalf("discard-changes succeeded while candidate locked by s%d", owner)
			}
			m.assertNoDSSideEffect(rt, "discard-changes", before)
			return
		}
		if !rep.isOK() {
			rt.Fatalf("discard-changes failed: %s", rep.raw)
		}
		m.dirty = false
		if m.srv.Config(netconftest.Candidate) != m.srv.Config(netconftest.Running) {
			rt.Fatalf("discard-changes left candidate != running")
		}

	case 3: // delete-config (running must fail; startup succeeds unless locked by other)
		target := m.drawDS(rt, "delTarget")
		rep := m.rpc(rt, s, fmt.Sprintf("<delete-config><target><%s/></target></delete-config>", target))
		if rep.isErr() {
			m.assertNoDSSideEffect(rt, "delete-config", before)
			return
		}
		if target != netconftest.Startup || m.srv.Config(netconftest.Startup) != "" {
			rt.Fatalf("delete-config(%s) unexpected OK; startup=%q", target, m.srv.Config(netconftest.Startup))
		}

	default: // invalid requests (url / duplicate source) must error with zero side effects
		var opXML string
		switch rapid.IntRange(0, 2).Draw(rt, "invalidKind") {
		case 0:
			opXML = `<get-config><source><url>file:///x</url></source></get-config>`
		case 1:
			opXML = `<copy-config><target><candidate/></target><source><running/></source><source><startup/></source></copy-config>`
		default:
			opXML = `<copy-config><target><running/></target><source><running/></source></copy-config>`
		}
		rep := m.rpc(rt, s, opXML)
		if !rep.isErr() {
			rt.Fatalf("invalid op %s succeeded: %s", opXML, rep.raw)
		}
		m.assertNoDSSideEffect(rt, "invalid op", before)
	}
}

func (m *invariantMachine) SubscribeAndNotify(rt *rapid.T) {
	s := m.pickReady(rt)
	if !s.subscribed {
		rep := m.rpc(rt, s, `<create-subscription xmlns="`+ncNotifNS+`"/>`)
		if !rep.isOK() {
			rt.Fatalf("create-subscription failed: %s", rep.raw)
		}
		s.subscribed = true
	}
	m.notifSeq++
	ev := fmt.Sprintf(`<ev xmlns="%s"><n>%d</n></ev>`, propCfgNS, m.notifSeq)
	got := m.srv.Notify(ev)
	synctest.Wait()

	want := 0
	for _, sess := range m.sessions {
		if sess.alive && sess.subscribed {
			want++
			sess.pendingNotifs = append(sess.pendingNotifs, ev)
		}
	}
	if got != want {
		rt.Fatalf("Notify returned %d, want %d", got, want)
	}
	// Independently read one notification half the time; leave it buffered for next RPC otherwise.
	if s.delayedDone == nil && len(s.pendingNotifs) > 0 && rapid.Bool().Draw(rt, "readNow") {
		raw, err := s.recvFrame()
		if err != nil {
			rt.Fatalf("read notification: %v", err)
		}
		gotEv, err := extractNotificationEvent(raw)
		if err != nil || gotEv != s.pendingNotifs[0] {
			rt.Fatalf("notification = (%q, %v), want %q", gotEv, err, s.pendingNotifs[0])
		}
		s.pendingNotifs = s.pendingNotifs[1:]
	}
}

func (m *invariantMachine) InterruptOrCloseSession(rt *rapid.T) {
	live := m.liveSessions()
	if len(live) < 2 {
		if m.useSkip {
			rt.Skip("need >=2 sessions")
		}
		return
	}
	victim := live[rapid.IntRange(0, len(live)-1).Draw(rt, "victimIdx")]
	var other *rapidSession
	for _, s := range live {
		if s.id != victim.id && s.delayedDone == nil {
			other = s
			break
		}
	}

	// Optionally park a delayed <commit/> on victim before terminating it to prove
	// interrupted RPCs never apply state changes or get recorded.
	parkedDelayed := false
	rpcsBefore := len(m.srv.RPCs())
	dsBefore := m.snapshotDS()
	if victim.delayedDone == nil && rapid.Bool().Draw(rt, "parkDelayedCommit") {
		entered := make(chan struct{})
		m.delayMu.Lock()
		m.delayNext = true
		m.delayEntered = entered
		m.delayMu.Unlock()

		id := strconv.Itoa(victim.nextMsgID)
		victim.nextMsgID++
		if err := victim.sendFrame(`<rpc xmlns="` + ncBaseNS + `" message-id="` + id + `"><commit/></rpc>`); err != nil {
			rt.Fatalf("send delayed commit: %v", err)
		}
		<-entered
		synctest.Wait()
		done := make(chan error, 1)
		victim.delayedDone = done
		parkedDelayed = true
		go func() {
			for {
				raw, err := victim.recvFrame()
				if err != nil {
					done <- err
					return
				}
				if !isNotificationFrame(raw) {
					done <- fmt.Errorf("unexpected reply after interrupt: %s", raw)
					return
				}
			}
		}()
	}

	heldCandidateLock := m.locks[netconftest.Candidate] == victim.id
	mode := rapid.IntRange(0, 2).Draw(rt, "endMode")
	switch {
	case mode == 0 && !parkedDelayed: // close-session: must get <ok/> then immediate EOF
		rep := m.rpc(rt, victim, "<close-session/>")
		if !rep.isOK() {
			rt.Fatalf("close-session failed: %s", rep.raw)
		}
		if len(victim.pendingNotifs) != 0 {
			rt.Fatalf("missed notifications before close-session: %v", victim.pendingNotifs)
		}
		synctest.Wait()
		if raw, err := victim.recvFrame(); !errors.Is(err, io.EOF) {
			rt.Fatalf("frame after close-session <ok/>: (%q, %v)", raw, err)
		}
		_ = victim.ch.Close()

	case mode == 1 && other != nil: // kill-session from another session
		rep := m.rpc(rt, other, fmt.Sprintf("<kill-session><session-id>%d</session-id></kill-session>", victim.id))
		if !rep.isOK() {
			rt.Fatalf("kill-session(%d) failed: %s", victim.id, rep.raw)
		}
		synctest.Wait()
		_ = victim.ch.Close()

	default: // abrupt client disconnect
		_ = victim.ch.Close()
		synctest.Wait()
	}

	if victim.delayedDone != nil {
		if err := <-victim.delayedDone; err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, netErrClosedOrEOF(err)) {
			rt.Fatalf("interrupted delayed RPC error: %v", err)
		}
		victim.delayedDone = nil
	}
	m.releaseSessionLocks(victim)

	if parkedDelayed {
		// Interrupted commit must not have mutated Running or been recorded.
		if m.srv.Config(netconftest.Running) != dsBefore[0] {
			rt.Fatalf("interrupted commit mutated running: %q -> %q", dsBefore[0], m.srv.Config(netconftest.Running))
		}
		wantRPCs := rpcsBefore
		if mode == 1 && other != nil {
			wantRPCs++ // the kill-session itself
		}
		if got := len(m.srv.RPCs()); got != wantRPCs {
			rt.Fatalf("interrupted commit was recorded: RPCs len=%d, want %d", got, wantRPCs)
		}
	}
	if heldCandidateLock && m.srv.Config(netconftest.Candidate) != m.srv.Config(netconftest.Running) {
		rt.Fatalf("ending session holding candidate lock did not discard candidate changes")
	}
}

func netErrClosedOrEOF(err error) error {
	if errors.Is(err, io.EOF) || strings.Contains(err.Error(), "closed") {
		return err
	}
	return nil
}

func (m *invariantMachine) Check(rt *rapid.T) {
	synctest.Wait()
	live := make(map[uint32]bool)
	for _, s := range m.sessions {
		if s.alive {
			live[s.id] = true
		}
	}
	for ds, owner := range m.locks {
		if !live[owner] {
			rt.Fatalf("lock on %s held by dead session %d", ds, owner)
		}
	}
	if !m.dirty && m.srv.Config(netconftest.Candidate) != m.srv.Config(netconftest.Running) {
		rt.Fatalf("clean candidate diverged from running: cand=%q run=%q",
			m.srv.Config(netconftest.Candidate), m.srv.Config(netconftest.Running))
	}
}

func runInvariantProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newInvariantMachine(rt, useSkip)
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

func TestRapidLockAndTeardownInvariants(t *testing.T) {
	rapid.Check(t, runInvariantProp(true))
}

func FuzzRapidLockAndTeardownInvariants(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runInvariantProp(false)))
}

// --- 2. base:1.0 unframable ("]]>]]>") isolation vs base:1.1 ---

func TestRapidBase10UnframableIsolation(t *testing.T) {
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })

	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			ln := wiretest.NewPipeListener()
			srv := netconftest.NewUnstartedServer(nil)
			srv.Listener = ln
			srv.Start()
			defer srv.Close()

			cli := dialPipeSSH(rt, srv, ln)
			defer cli.Close()

			s10 := openNetconfSession(rt, cli, netconftest.CapBase10)
			defer s10.ch.Close()
			s11 := openNetconfSession(rt, cli, netconftest.CapBase11)
			defer s11.ch.Close()

			for _, s := range []*rapidSession{s10, s11} {
				if err := s.sendFrame(`<rpc xmlns="` + ncBaseNS + `" message-id="sub"><create-subscription xmlns="` + ncNotifNS + `"/></rpc>`); err != nil {
					rt.Fatalf("send sub: %v", err)
				}
				raw, err := s.recvFrame()
				if err != nil {
					rt.Fatalf("recv sub: %v", err)
				}
				if rep, err := parseNCReply(raw); err != nil || !rep.isOK() {
					rt.Fatalf("sub failed: (%v, %s)", err, raw)
				}
			}

			count := rapid.IntRange(2, 8).Draw(rt, "notifCount")
			var want11, want10 []string
			for i := range count {
				var ev string
				if rapid.Bool().Draw(rt, fmt.Sprintf("hasEOM_%d", i)) {
					ev = fmt.Sprintf(`<ev xmlns="%s"><!-- ]]>]]> --><n>%d</n></ev>`, propCfgNS, i)
				} else {
					ev = fmt.Sprintf(`<ev xmlns="%s"><n>%d</n></ev>`, propCfgNS, i)
					want10 = append(want10, ev)
				}
				want11 = append(want11, ev)
				if got := srv.Notify(ev); got != 2 {
					rt.Fatalf("Notify = %d, want 2", got)
				}
			}
			synctest.Wait()

			for i, want := range want11 {
				raw, err := s11.recvFrame()
				if err != nil {
					rt.Fatalf("s11 recv[%d]: %v", i, err)
				}
				if ev, err := extractNotificationEvent(raw); err != nil || ev != want {
					rt.Fatalf("s11 notif[%d] = (%q, %v), want %q", i, ev, err, want)
				}
			}
			for i, want := range want10 {
				raw, err := s10.recvFrame()
				if err != nil {
					rt.Fatalf("s10 recv[%d]: %v", i, err)
				}
				if ev, err := extractNotificationEvent(raw); err != nil || ev != want {
					rt.Fatalf("s10 notif[%d] = (%q, %v), want %q", i, ev, err, want)
				}
			}

			// Store config containing "]]>]]>" via base:1.1; base:1.0 reading it must abort
			// and release its lock so base:1.1 can lock running and read it back intact.
			eomCfg := fmt.Sprintf(`<cfg xmlns="%s"><!-- ]]>]]> --><v>1</v></cfg>`, propCfgNS)
			mustOK := func(s *rapidSession, id, op string) {
				if err := s.sendFrame(`<rpc xmlns="` + ncBaseNS + `" message-id="` + id + `">` + op + `</rpc>`); err != nil {
					rt.Fatalf("send %s: %v", id, err)
				}
				raw, err := s.recvFrame()
				if err != nil {
					rt.Fatalf("recv %s: %v", id, err)
				}
				if rep, err := parseNCReply(raw); err != nil || !rep.isOK() {
					rt.Fatalf("%s failed: (%v, %s)", id, err, raw)
				}
			}
			mustOK(s11, "c1", `<copy-config><target><running/></target><source><config>`+eomCfg+`</config></source></copy-config>`)
			mustOK(s10, "l1", `<lock><target><running/></target></lock>`)

			if err := s10.sendFrame(`<rpc xmlns="` + ncBaseNS + `" message-id="g1"><get-config><source><running/></source></get-config></rpc>`); err != nil {
				rt.Fatalf("s10 get-config: %v", err)
			}
			synctest.Wait()
			if msg, err := s10.recvFrame(); !errors.Is(err, io.EOF) {
				rt.Fatalf("s10 unframable reply expected EOF, got (%q, %v)", msg, err)
			}

			mustOK(s11, "l2", `<lock><target><running/></target></lock>`)
			if err := s11.sendFrame(`<rpc xmlns="` + ncBaseNS + `" message-id="g2"><get-config><source><running/></source></get-config></rpc>`); err != nil {
				rt.Fatalf("s11 get-config: %v", err)
			}
			raw, err := s11.recvFrame()
			if err != nil {
				rt.Fatalf("s11 get-config recv: %v", err)
			}
			if rep, err := parseNCReply(raw); err != nil || rep.Data == nil || rep.Data.Inner != eomCfg {
				rt.Fatalf("s11 get-config = (%v, %s), want %q", err, raw, eomCfg)
			}
		})
	})
}

// --- 3. XML namespace semantics preservation through copy-config -> get-config / get ---

type resolvedNode struct {
	name     xml.Name
	attrs    []resolvedAttr
	text     string
	children []resolvedNode
}

type resolvedAttr struct {
	name  xml.Name
	value string
}

func parseResolvedFragment(fragment string) ([]resolvedNode, error) {
	d := xml.NewDecoder(strings.NewReader("<_root_>" + fragment + "</_root_>"))
	tok, err := d.Token()
	if err != nil {
		return nil, err
	}
	if _, ok := tok.(xml.StartElement); !ok {
		return nil, fmt.Errorf("expected root start, got %T", tok)
	}
	return readResolvedChildren(d)
}

func readResolvedChildren(d *xml.Decoder) ([]resolvedNode, error) {
	var nodes []resolvedNode
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			node, err := decodeResolvedStart(d, t)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, node)
		case xml.EndElement:
			return nodes, nil
		}
	}
}

func decodeResolvedStart(d *xml.Decoder, t xml.StartElement) (resolvedNode, error) {
	node := resolvedNode{name: t.Name}
	for _, a := range t.Attr {
		if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
			continue
		}
		node.attrs = append(node.attrs, resolvedAttr{name: a.Name, value: a.Value})
	}
	slices.SortFunc(node.attrs, func(a, b resolvedAttr) int {
		if a.name.Space != b.name.Space {
			return strings.Compare(a.name.Space, b.name.Space)
		}
		return strings.Compare(a.name.Local, b.name.Local)
	})
	var text strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return resolvedNode{}, err
		}
		switch c := tok.(type) {
		case xml.StartElement:
			child, err := decodeResolvedStart(d, c)
			if err != nil {
				return resolvedNode{}, err
			}
			node.children = append(node.children, child)
		case xml.CharData:
			text.Write(c)
		case xml.EndElement:
			node.text = text.String()
			return node, nil
		}
	}
}

func equalResolvedNodes(a, b []resolvedNode) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].name != b[i].name || a[i].text != b[i].text || !slices.Equal(a[i].attrs, b[i].attrs) {
			return false
		}
		if !equalResolvedNodes(a[i].children, b[i].children) {
			return false
		}
	}
	return true
}

func extractElementResolved(doc, wantLocal string) ([]resolvedNode, error) {
	d := xml.NewDecoder(strings.NewReader(doc))
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Space == ncBaseNS && se.Name.Local == wantLocal {
			return readResolvedChildren(d)
		}
	}
}

func drawConfigTree(rt *rapid.T, depth int, activePrefixes []string) string {
	elemName := rapid.SampledFrom([]string{"item", "leaf", "node", "cfg"}).Draw(rt, "elemName")
	var decls []string
	nextPrefixes := slices.Clone(activePrefixes)

	if rapid.Bool().Draw(rt, "addDecl") {
		uri := rapid.SampledFrom([]string{"urn:ns:a", "urn:ns:b", "urn:ns:c"}).Draw(rt, "declURI")
		switch rapid.IntRange(0, 2).Draw(rt, "declKind") {
		case 0:
			decls = append(decls, `xmlns="`+uri+`"`)
		case 1:
			decls = append(decls, `xmlns=""`)
		default:
			p := rapid.SampledFrom([]string{"p1", "p2", "nc"}).Draw(rt, "declPrefix")
			decls = append(decls, `xmlns:`+p+`="`+uri+`"`)
			if !slices.Contains(nextPrefixes, p) {
				nextPrefixes = append(nextPrefixes, p)
			}
		}
	}

	qname := elemName
	if len(nextPrefixes) > 0 && rapid.Bool().Draw(rt, "usePrefix") {
		qname = rapid.SampledFrom(nextPrefixes).Draw(rt, "elemPrefix") + ":" + elemName
	}

	attrs := append([]string(nil), decls...)
	if rapid.Bool().Draw(rt, "addAttr") {
		var esc bytes.Buffer
		_ = xml.EscapeText(&esc, []byte(rapid.SampledFrom([]string{"v1", "a&b", "x<y>z"}).Draw(rt, "attrVal")))
		if len(nextPrefixes) > 0 && rapid.Bool().Draw(rt, "prefixedAttr") {
			attrs = append(attrs, rapid.SampledFrom(nextPrefixes).Draw(rt, "attrPrefix")+`:k="`+esc.String()+`"`)
		} else {
			attrs = append(attrs, `k="`+esc.String()+`"`)
		}
	}

	openTag := "<" + qname
	if len(attrs) > 0 {
		openTag += " " + strings.Join(attrs, " ")
	}
	if depth == 0 || rapid.Bool().Draw(rt, "isLeaf") {
		if rapid.Bool().Draw(rt, "selfClose") {
			return openTag + "/>"
		}
		var esc bytes.Buffer
		_ = xml.EscapeText(&esc, []byte(rapid.SampledFrom([]string{"", "hello", "a&b<c>"}).Draw(rt, "leafText")))
		return openTag + ">" + esc.String() + "</" + qname + ">"
	}
	var body strings.Builder
	for range rapid.IntRange(1, 2).Draw(rt, "nChildren") {
		body.WriteString(drawConfigTree(rt, depth-1, nextPrefixes))
	}
	return openTag + ">" + body.String() + "</" + qname + ">"
}

func TestRapidCopyConfigNamespacePreservation(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			ln := wiretest.NewPipeListener()
			srv := netconftest.NewUnstartedServer(nil)
			srv.Listener = ln
			srv.Start()
			defer srv.Close()

			cli := dialPipeSSH(rt, srv, ln)
			defer cli.Close()
			sess := openNetconfSession(rt, cli, netconftest.CapBase11)
			defer sess.ch.Close()

			for round := range rapid.IntRange(1, 5).Draw(rt, "rounds") {
				target := rapid.SampledFrom([]netconftest.Datastore{
					netconftest.Running, netconftest.Candidate, netconftest.Startup,
				}).Draw(rt, "targetDS")

				usePrefixed := rapid.Bool().Draw(rt, "prefixedRPC")
				var activePrefixes, rpcDecls, ccDecls, srcDecls, cfgDecls []string
				if usePrefixed {
					rpcDecls = append(rpcDecls, `xmlns:nc="`+ncBaseNS+`"`)
					activePrefixes = append(activePrefixes, "nc")
					if rapid.Bool().Draw(rt, "nonBaseDefaultOnRPC") {
						rpcDecls = append(rpcDecls, `xmlns="urn:rpc:default"`)
					}
				} else {
					rpcDecls = append(rpcDecls, `xmlns="`+ncBaseNS+`"`)
				}
				if rapid.Bool().Draw(rt, "p1OnRPC") {
					rpcDecls = append(rpcDecls, `xmlns:p1="`+rapid.SampledFrom([]string{"urn:rpc:1", "urn:rpc:2"}).Draw(rt, "rpcP1URI")+`"`)
					activePrefixes = append(activePrefixes, "p1")
				}
				if rapid.Bool().Draw(rt, "declOnCopyConfig") {
					ccDecls = append(ccDecls, `xmlns:p3="`+rapid.SampledFrom([]string{"urn:cc:1", "urn:cc:2"}).Draw(rt, "ccP3URI")+`"`)
					activePrefixes = append(activePrefixes, "p3")
				}
				if rapid.Bool().Draw(rt, "shadowP1OnSource") {
					srcDecls = append(srcDecls, `xmlns:p1="`+rapid.SampledFrom([]string{"urn:src:1", "urn:src:2"}).Draw(rt, "srcP1URI")+`"`)
					if !slices.Contains(activePrefixes, "p1") {
						activePrefixes = append(activePrefixes, "p1")
					}
				}
				if rapid.Bool().Draw(rt, "p2OnConfig") {
					cfgDecls = append(cfgDecls, `xmlns:p2="`+rapid.SampledFrom([]string{"urn:cfg:1", "urn:cfg:2"}).Draw(rt, "cfgP2URI")+`"`)
					activePrefixes = append(activePrefixes, "p2")
				}
				if usePrefixed && rapid.Bool().Draw(rt, "rebindDefaultOnConfig") {
					cfgDecls = append(cfgDecls, `xmlns="`+rapid.SampledFrom([]string{"", "urn:default:cfg"}).Draw(rt, "cfgDefaultURI")+`"`)
				}

				emptyConfig := rapid.IntRange(0, 6).Draw(rt, "emptyConfig") == 0
				betweenComment := rapid.Bool().Draw(rt, "betweenComment")
				var inner strings.Builder
				if !emptyConfig {
					for i := range rapid.IntRange(1, 2).Draw(rt, "nRoots") {
						if betweenComment {
							if i == 0 {
								inner.WriteString("<!-- lead --> ")
							} else {
								inner.WriteString("<?pi data?>")
							}
						}
						inner.WriteString(drawConfigTree(rt, 2, activePrefixes))
					}
				}

				tag := func(local string) string {
					if usePrefixed {
						return "nc:" + local
					}
					return local
				}
				openWith := func(local string, decls []string) string {
					if len(decls) == 0 {
						return "<" + tag(local) + ">"
					}
					return "<" + tag(local) + " " + strings.Join(decls, " ") + ">"
				}
				var cfgElem string
				if emptyConfig {
					if len(cfgDecls) == 0 {
						cfgElem = "<" + tag("config") + "/>"
					} else {
						cfgElem = "<" + tag("config") + " " + strings.Join(cfgDecls, " ") + "/>"
					}
				} else {
					cfgElem = openWith("config", cfgDecls) + inner.String() + "</" + tag("config") + ">"
				}

				msgID := strconv.Itoa(round + 1)
				rpcXML := fmt.Sprintf(
					`<%s %s message-id="%s">%s<%s><%s/></%s>%s%s</%s></%s></%s>`,
					tag("rpc"), strings.Join(rpcDecls, " "), msgID,
					openWith("copy-config", ccDecls),
					tag("target"), tag(string(target)), tag("target"),
					openWith("source", srcDecls), cfgElem, tag("source"),
					tag("copy-config"), tag("rpc"),
				)

				wantNodes, err := extractElementResolved(rpcXML, "config")
				if err != nil {
					rt.Fatalf("extractElementResolved: %v", err)
				}
				if err := sess.sendFrame(rpcXML); err != nil {
					rt.Fatalf("send copy-config: %v", err)
				}
				rawRep, err := sess.recvFrame()
				if err != nil {
					rt.Fatalf("recv copy-config: %v", err)
				}
				if rep, err := parseNCReply(rawRep); err != nil || !rep.isOK() {
					rt.Fatalf("copy-config failed: (%v, %s)", err, rawRep)
				}

				stored := srv.Config(target)
				gotNodes, err := parseResolvedFragment(stored)
				if err != nil || !equalResolvedNodes(gotNodes, wantNodes) {
					rt.Fatalf("stored %s diverged!\nrpc:    %s\nstored: %s\nerr:    %v", target, rpcXML, stored, err)
				}

				getPrefixed := rapid.Bool().Draw(rt, "getPrefixed")
				useGet := target == netconftest.Running && rapid.Bool().Draw(rt, "useGetOp")
				var getXML string
				switch {
				case useGet && getPrefixed:
					getXML = fmt.Sprintf(`<nc:rpc xmlns:nc="%s" message-id="g-%s"><nc:get/></nc:rpc>`, ncBaseNS, msgID)
				case useGet:
					getXML = fmt.Sprintf(`<rpc xmlns="%s" message-id="g-%s"><get/></rpc>`, ncBaseNS, msgID)
				case getPrefixed:
					getXML = fmt.Sprintf(`<nc:rpc xmlns:nc="%s" message-id="g-%s"><nc:get-config><nc:source><nc:%s/></nc:source></nc:get-config></nc:rpc>`, ncBaseNS, msgID, target)
				default:
					getXML = fmt.Sprintf(`<rpc xmlns="%s" message-id="g-%s"><get-config><source><%s/></source></get-config></rpc>`, ncBaseNS, msgID, target)
				}
				if err := sess.sendFrame(getXML); err != nil {
					rt.Fatalf("send get: %v", err)
				}
				rawGet, err := sess.recvFrame()
				if err != nil {
					rt.Fatalf("recv get: %v", err)
				}
				wireNodes, err := extractElementResolved(rawGet, "data")
				if err != nil || !equalResolvedNodes(wireNodes, wantNodes) {
					rt.Fatalf("get reply diverged!\nrpc:   %s\nreply: %s\nerr:   %v", rpcXML, rawGet, err)
				}
			}
		})
	})
}
