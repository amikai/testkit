package smtptest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

type smtpPolicyRegime struct {
	name        string
	hasTLS      bool
	implicitTLS bool
	hasUsers    bool
	requireTLS  bool
}

type smtpModelState struct {
	open        bool
	phase       phase
	hasHelo     bool
	esmtp       bool
	tlsActive   bool
	authed      bool
	authOffered bool
	smtputf8    bool
	inBDAT      bool
	bdatTooBig  bool
	rcptCount   uint8
	quarantined bool
	msgs        uint8
}

func (s smtpModelState) String() string {
	phaseName := "unknown"
	switch s.phase {
	case phaseInit:
		phaseName = "init"
	case phaseReady:
		phaseName = "ready"
	case phaseMail:
		phaseName = "mail"
	case phaseRcpt:
		phaseName = "rcpt"
	}
	return fmt.Sprintf(
		"{open:%v phase:%s helo:%v esmtp:%v tls:%v authed:%v authOffered:%v utf8:%v bdat:%v/%v rcpt:%d quarantined:%v msgs:%d}",
		s.open, phaseName, s.hasHelo, s.esmtp, s.tlsActive, s.authed, s.authOffered, s.smtputf8, s.inBDAT, s.bdatTooBig, s.rcptCount, s.quarantined, s.msgs,
	)
}

type smtpParentEdge struct {
	prev  smtpModelState
	input string
	has   bool
}

type smtpInputKind uint8

const (
	inputEHLO smtpInputKind = iota + 1
	inputHELO
	inputSTARTTLS
	inputAuthValid
	inputAuthWrong
	inputAuthTab
	inputAuthLoginOK
	inputAuthLoginCancel
	inputMail
	inputMailSizeOK
	inputMailSizeBig
	inputMailAuthNull
	inputMailAuthSecret
	inputMailUTF8Param
	inputMailUTF8NoParam
	inputRcpt
	inputRcptUTF8
	inputDataOK
	inputDataOverlongLine
	inputDataOversizedBody
	inputBDATChunk
	inputBDATLast
	inputBDATOversized
	inputBDATBadSyntax
	inputRset
	inputNoop
	inputVrfy
	inputHelp
	inputExpn
	inputFrob
	inputSpaceData
	inputOverlongCmd
	inputOverlongRead
	inputQuit
)

type smtpClientInput struct {
	kind          smtpInputKind
	label         string
	wire          string
	verb          string
	hasMailParams bool
	overlong      bool
}

type preHandshakedConn struct {
	net.Conn
	sink atomic.Bool
}

func (p *preHandshakedConn) Write(b []byte) (int, error) {
	if p.sink.Load() {
		return len(b), nil
	}
	return p.Conn.Write(b)
}

func (p *preHandshakedConn) SetReadDeadline(t time.Time) error {
	if p.sink.Load() {
		return errors.ErrUnsupported
	}
	return p.Conn.SetReadDeadline(t)
}

type dummyAddr string

func (a dummyAddr) Network() string { return "tcp" }
func (a dummyAddr) String() string  { return string(a) }

type noopNetConn struct{}

func (noopNetConn) Read([]byte) (int, error)         { return 0, errors.New("eof") }
func (noopNetConn) Write(b []byte) (int, error)      { return len(b), nil }
func (noopNetConn) Close() error                     { return nil }
func (noopNetConn) LocalAddr() net.Addr              { return dummyAddr("127.0.0.1:25") }
func (noopNetConn) RemoteAddr() net.Addr             { return dummyAddr("192.0.2.1:2525") }
func (noopNetConn) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (noopNetConn) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (noopNetConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

type formalTLSFixture struct {
	serverCfg       *tls.Config
	clientCfg       *tls.Config
	activeServerTLS *tls.Conn
	activeRaw       *preHandshakedConn
}

func newFormalTLSFixture(t *testing.T) *formalTLSFixture {
	t.Helper()
	tlsCert, leaf, err := tlstest.GenerateLoopbackCert("smtptest")
	if err != nil {
		t.Fatalf("generateLoopbackCert: %v", err)
	}
	serverCfg := &tls.Config{
		Certificates:           []tls.Certificate{tlsCert},
		SessionTicketsDisabled: true,
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	clientCfg := &tls.Config{
		RootCAs:    pool,
		ServerName: "localhost",
	}

	rawSrv, rawCli := net.Pipe()
	wrappedSrv := &preHandshakedConn{Conn: rawSrv}
	srvTLS := tls.Server(wrappedSrv, serverCfg)
	cliTLS := tls.Client(rawCli, clientCfg)

	errCh := make(chan error, 1)
	go func() {
		errCh <- cliTLS.Handshake()
	}()
	if err := srvTLS.Handshake(); err != nil {
		_ = rawSrv.Close()
		_ = rawCli.Close()
		t.Fatalf("server TLS fixture handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		_ = rawSrv.Close()
		_ = rawCli.Close()
		t.Fatalf("client TLS fixture handshake: %v", err)
	}
	wrappedSrv.sink.Store(true)
	_ = rawSrv.Close()
	_ = rawCli.Close()

	if !srvTLS.ConnectionState().HandshakeComplete {
		t.Fatal("pre-handshaked server TLS connection lacks HandshakeComplete")
	}
	return &formalTLSFixture{
		serverCfg:       serverCfg,
		clientCfg:       clientCfg,
		activeServerTLS: srvTLS,
		activeRaw:       wrappedSrv,
	}
}

func formalClientInputs() []smtpClientInput {
	return []smtpClientInput{
		{kind: inputEHLO, label: "EHLO client.test", wire: "EHLO client.test\r\n", verb: "EHLO"},
		{kind: inputHELO, label: "HELO client.test", wire: "HELO client.test\r\n", verb: "HELO"},
		{kind: inputSTARTTLS, label: "STARTTLS", wire: "STARTTLS\r\n", verb: "STARTTLS"},
		{kind: inputAuthValid, label: "AUTH PLAIN <valid>", wire: "AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n", verb: "AUTH"},
		{kind: inputAuthWrong, label: "AUTH PLAIN <wrong>", wire: "AUTH PLAIN AGFsaWNlAHdyb25n\r\n", verb: "AUTH"},
		{kind: inputAuthTab, label: "AUTH\\tPLAIN <valid>", wire: "AUTH\tPLAIN AGFsaWNlAHNlY3JldA==\r\n", verb: "AUTH"},
		{kind: inputAuthLoginOK, label: "AUTH LOGIN <2-step valid>", wire: "AUTH LOGIN\r\nYWxpY2U=\r\nc2VjcmV0\r\n", verb: "AUTH"},
		{kind: inputAuthLoginCancel, label: "AUTH LOGIN [*]", wire: "AUTH LOGIN\r\n*\r\n", verb: "AUTH"},
		{kind: inputMail, label: "MAIL FROM:<a@example.com>", wire: "MAIL FROM:<a@example.com>\r\n", verb: "MAIL"},
		{kind: inputMailSizeOK, label: "MAIL FROM:<a@example.com> SIZE=10", wire: "MAIL FROM:<a@example.com> SIZE=10\r\n", verb: "MAIL", hasMailParams: true},
		{kind: inputMailSizeBig, label: "MAIL FROM:<a@example.com> SIZE=999", wire: "MAIL FROM:<a@example.com> SIZE=999\r\n", verb: "MAIL", hasMailParams: true},
		{kind: inputMailAuthNull, label: "MAIL FROM:<a@example.com> AUTH=<>", wire: "MAIL FROM:<a@example.com> AUTH=<>\r\n", verb: "MAIL", hasMailParams: true},
		{kind: inputMailAuthSecret, label: "MAIL FROM:<a@example.com> AUTH=secret", wire: "MAIL FROM:<a@example.com> AUTH=secret\r\n", verb: "MAIL", hasMailParams: true},
		{kind: inputMailUTF8Param, label: "MAIL FROM:<寄件者@例子.測試> SMTPUTF8", wire: "MAIL FROM:<寄件者@例子.測試> SMTPUTF8\r\n", verb: "MAIL", hasMailParams: true},
		{kind: inputMailUTF8NoParam, label: "MAIL FROM:<寄件者@例子.測試>", wire: "MAIL FROM:<寄件者@例子.測試>\r\n", verb: "MAIL"},
		{kind: inputRcpt, label: "RCPT TO:<b@example.com>", wire: "RCPT TO:<b@example.com>\r\n", verb: "RCPT"},
		{kind: inputRcptUTF8, label: "RCPT TO:<收件者@例子.測試>", wire: "RCPT TO:<收件者@例子.測試>\r\n", verb: "RCPT"},
		{kind: inputDataOK, label: "DATA [valid 7B body]", wire: "DATA\r\nhello\r\n.\r\n", verb: "DATA"},
		{kind: inputDataOverlongLine, label: "DATA [overlong line]", wire: "DATA\r\n" + strings.Repeat("x", maxTextLine+5) + "\r\n.\r\n", verb: "DATA"},
		{kind: inputDataOversizedBody, label: "DATA [oversized 80B body]", wire: "DATA\r\n" + strings.Repeat("01234567\r\n", 8) + ".\r\n", verb: "DATA"},
		{kind: inputBDATChunk, label: "BDAT 5 [chunk]", wire: "BDAT 5\r\nhello", verb: "BDAT"},
		{kind: inputBDATLast, label: "BDAT 7 LAST", wire: "BDAT 7 LAST\r\nhello\r\n", verb: "BDAT"},
		{kind: inputBDATOversized, label: "BDAT 80 [oversized]", wire: "BDAT 80\r\n" + strings.Repeat("secret01", 10), verb: "BDAT"},
		{kind: inputBDATBadSyntax, label: "BDAT bad", wire: "BDAT bad\r\n", verb: "BDAT"},
		{kind: inputRset, label: "RSET", wire: "RSET\r\n", verb: "RSET"},
		{kind: inputNoop, label: "NOOP", wire: "NOOP\r\n", verb: "NOOP"},
		{kind: inputVrfy, label: "VRFY user", wire: "VRFY user\r\n", verb: "VRFY"},
		{kind: inputHelp, label: "HELP", wire: "HELP\r\n", verb: "HELP"},
		{kind: inputExpn, label: "EXPN list", wire: "EXPN list\r\n", verb: "EXPN"},
		{kind: inputFrob, label: "FROB", wire: "FROB\r\n", verb: "FROB"},
		{kind: inputSpaceData, label: `" DATA"`, wire: " DATA\r\n", verb: ""},
		{kind: inputOverlongCmd, label: "OVERLONG_CMD(550B AUTH)", wire: "AUTH PLAIN AGFsaWNlAHNlY3JldA== " + strings.Repeat("x", maxCommandLine) + "\r\n", verb: "AUTH", overlong: true},
		{kind: inputOverlongRead, label: "OVERLONG_READ(1100B AUTH)", wire: "AUTH PLAIN secret " + strings.Repeat("x", maxReadLine) + "\r\n", verb: "AUTH", overlong: true},
		{kind: inputQuit, label: "QUIT", wire: "QUIT\r\n", verb: "QUIT"},
	}
}

func formalPolicyRegimes() []smtpPolicyRegime {
	return []smtpPolicyRegime{
		{name: "plain", hasTLS: false, implicitTLS: false, hasUsers: false, requireTLS: false},
		{name: "plain_auth", hasTLS: false, implicitTLS: false, hasUsers: true, requireTLS: false},
		{name: "plain_requireTLS_auth", hasTLS: false, implicitTLS: false, hasUsers: true, requireTLS: true},
		{name: "optionalTLS", hasTLS: true, implicitTLS: false, hasUsers: false, requireTLS: false},
		{name: "optionalTLS_auth", hasTLS: true, implicitTLS: false, hasUsers: true, requireTLS: false},
		{name: "requireTLS_noAuth", hasTLS: true, implicitTLS: false, hasUsers: false, requireTLS: true},
		{name: "requireTLS_auth", hasTLS: true, implicitTLS: false, hasUsers: true, requireTLS: true},
		{name: "implicitTLS_auth", hasTLS: true, implicitTLS: true, hasUsers: true, requireTLS: true},
	}
}

func snapshotModelState(srv *Server, sess *session, open bool) smtpModelState {
	rcpt := len(sess.to)
	if rcpt > 2 {
		rcpt = 2
	}
	msgs := srv.Count()
	if msgs > 2 {
		msgs = 2
	}
	return smtpModelState{
		open:        open,
		phase:       sess.phase,
		hasHelo:     sess.helo != "",
		esmtp:       sess.esmtp,
		tlsActive:   sess.tls != nil,
		authed:      sess.authUser != "",
		authOffered: sess.authOffered,
		smtputf8:    sess.smtputf8,
		inBDAT:      sess.inBDAT,
		bdatTooBig:  sess.bdatTooBig,
		rcptCount:   uint8(rcpt),
		quarantined: sess.quarantine != "",
		msgs:        uint8(msgs),
	}
}

func hydrateModelState(regime smtpPolicyRegime, st smtpModelState, fix *formalTLSFixture) (*Server, *session, *transcriptStore, *bytes.Buffer) {
	ts := &transcriptStore{}
	ts.admit(1, "192.0.2.1:2525")

	srv := &Server{
		hostname:    "mail.test",
		maxSize:     64,
		transcripts: ts,
		requireTLS:  regime.requireTLS,
		implicitTLS: regime.implicitTLS,
	}
	if regime.hasTLS {
		srv.tlsConfig = fix.serverCfg
	}
	if regime.hasUsers {
		srv.SetUser("alice", "secret")
	}

	var baselineTLS *tls.ConnectionState
	if regime.requireTLS || regime.implicitTLS {
		cs := fix.activeServerTLS.ConnectionState()
		baselineTLS = tlstest.CloneConnectionState(&cs)
	}
	baselineAuth := ""
	if regime.hasUsers {
		baselineAuth = "alice"
	}
	for range st.msgs {
		srv.record(Message{
			ConnID:     1,
			ReceivedAt: time.Unix(0, 0).UTC(),
			RemoteAddr: "192.0.2.1:2525",
			Helo:       "client.test",
			ESMTP:      true,
			AuthUser:   baselineAuth,
			TLS:        baselineTLS,
			From:       "a@example.com",
			To:         []string{"b@example.com"},
			Data:       []byte("hello\r\n"),
		})
	}

	var replyBuf bytes.Buffer
	sess := &session{
		srv:         srv,
		id:          1,
		ctx:         context.Background(),
		raw:         noopNetConn{},
		bw:          bufio.NewWriter(&replyBuf),
		remote:      "192.0.2.1:2525",
		phase:       st.phase,
		esmtp:       st.esmtp,
		authOffered: st.authOffered,
		smtputf8:    st.smtputf8,
		inBDAT:      st.inBDAT,
		bdatTooBig:  st.bdatTooBig,
	}
	if st.hasHelo {
		sess.helo = "client.test"
	}
	if st.tlsActive {
		sess.tls = fix.activeServerTLS
		sess.raw = fix.activeRaw
	}
	if st.authed {
		sess.authUser = "alice"
	}
	if st.quarantined {
		sess.quarantine = "prior quarantine"
	}
	if st.phase == phaseMail || st.phase == phaseRcpt {
		sess.from = "a@example.com"
		if st.smtputf8 {
			sess.from = "寄件者@例子.測試"
			sess.mailParams = []string{"SMTPUTF8"}
		}
	}
	if st.rcptCount > 0 {
		sess.to = make([]string, st.rcptCount)
		for i := range sess.to {
			sess.to[i] = "b@example.com"
		}
	}
	if st.inBDAT && !st.bdatTooBig {
		sess.bdatData = []byte("ok:")
		sess.bdatSize = 3
	}
	return srv, sess, ts, &replyBuf
}

func parseSMTPReplyCodes(t *testing.T, raw string) ([]int, []string) {
	t.Helper()
	if raw == "" {
		t.Fatal("empty SMTP server output")
	}
	if !strings.HasSuffix(raw, "\r\n") {
		t.Fatalf("SMTP reply lacks CRLF terminator: %q", raw)
	}
	trimmed := strings.TrimSuffix(raw, "\r\n")
	lines := strings.Split(trimmed, "\r\n")
	var codes []int
	inMulti := false
	multiCode := 0
	for _, line := range lines {
		if len(line) < 4 {
			t.Fatalf("malformed SMTP reply line %q in %q", line, raw)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			t.Fatalf("invalid SMTP reply code in %q: %v", line, err)
		}
		sep := line[3]
		switch sep {
		case '-':
			if inMulti && code != multiCode {
				t.Fatalf("mismatched multiline reply code %d vs %d in %q", code, multiCode, raw)
			}
			inMulti = true
			multiCode = code
		case ' ':
			if inMulti && code != multiCode {
				t.Fatalf("mismatched final multiline reply code %d vs %d in %q", code, multiCode, raw)
			}
			inMulti = false
			codes = append(codes, code)
		default:
			t.Fatalf("invalid SMTP reply separator %q in %q", sep, line)
		}
	}
	if inMulti {
		t.Fatalf("unterminated multiline SMTP reply: %q", raw)
	}
	return codes, lines
}

func reconstructTrace(parent map[smtpModelState]smtpParentEdge, st smtpModelState, lastInput string) string {
	var steps []string
	cur := st
	for {
		edge, ok := parent[cur]
		if !ok || !edge.has {
			break
		}
		steps = append(steps, edge.input)
		cur = edge.prev
	}
	slices.Reverse(steps)
	steps = append(steps, lastInput)
	var b strings.Builder
	for i, s := range steps {
		if i > 0 {
			b.WriteString(" -> ")
		}
		fmt.Fprintf(&b, "[%d] %s", i+1, s)
	}
	return b.String()
}

func TestFormalSMTPSessionStateMachineBFS(t *testing.T) {
	fix := newFormalTLSFixture(t)
	inputs := formalClientInputs()
	regimes := formalPolicyRegimes()

	totalStates := 0
	totalTransitions := 0

	for _, regime := range regimes {
		t.Run(regime.name, func(t *testing.T) {
			initState := smtpModelState{
				open:      true,
				phase:     phaseInit,
				tlsActive: regime.implicitTLS,
			}
			visited := map[smtpModelState]bool{initState: true}
			parent := map[smtpModelState]smtpParentEdge{initState: {}}
			queue := []smtpModelState{initState}
			regimeTransitions := 0

			fail := func(st, next smtpModelState, in smtpClientInput, replies []int, transcript, reason string) {
				t.Helper()
				trace := reconstructTrace(parent, st, in.label)
				t.Fatalf(
					"invariant violation in regime %q: %s\nshortest trace: %s\npre-state:  %s\npost-state: %s\nreplies:    %v\ntranscript:\n%s",
					regime.name, reason, trace, st, next, replies, strings.TrimSuffix(transcript, "\n"),
				)
			}

			for len(queue) > 0 {
				st := queue[0]
				queue = queue[1:]
				if !st.open {
					continue
				}

				for _, in := range inputs {
					regimeTransitions++
					totalTransitions++

					srv, sess, ts, replyBuf := hydrateModelState(regime, st, fix)
					sess.br = bufio.NewReader(strings.NewReader(in.wire))
					if gotSnap := snapshotModelState(srv, sess, true); gotSnap != st {
						t.Fatalf("hydration bijection mismatch in regime %q: got %s, want %s", regime.name, gotSnap, st)
					}

					prevMsgCount := srv.Count()

					var srvPipe, cliPipe net.Conn
					var cliDone chan struct{}
					if in.kind == inputSTARTTLS && regime.hasTLS && !st.tlsActive {
						srvPipe, cliPipe = net.Pipe()
						sess.raw = srvPipe
						cliCfg := fix.clientCfg.Clone()
						cliDone = make(chan struct{})
						go func() {
							defer close(cliDone)
							cliTLS := tls.Client(cliPipe, cliCfg)
							_ = cliTLS.Handshake()
							_ = cliPipe.Close()
						}()
					}

					line, n, err := readLine(sess.br, maxReadLine)
					var open bool
					switch {
					case errors.Is(err, errLineTooLong):
						open = sess.rejectOverlong(n, "5.5.2 Line too long")
					case err != nil:
						t.Fatalf("unexpected readLine error on %q: %v", in.label, err)
					default:
						open = sess.command(string(line))
					}

					if srvPipe != nil {
						_ = srvPipe.Close()
						<-cliDone
					}

					replies, replyLines := parseSMTPReplyCodes(t, replyBuf.String())
					transcript := string(ts.slots[0].buf)
					next := snapshotModelState(srv, sess, open)

					verifyTransitionInvariants(
						t, regime, st, next, in, srv, sess, prevMsgCount, replies, replyLines, transcript, fail,
					)

					if !visited[next] {
						visited[next] = true
						parent[next] = smtpParentEdge{prev: st, input: in.label, has: true}
						queue = append(queue, next)
					}
				}
			}

			totalStates += len(visited)
			t.Logf("regime=%s states=%d transitions=%d", regime.name, len(visited), regimeTransitions)
		})
	}

	t.Logf("BFS complete: regimes=%d distinct_states=%d transitions=%d", len(regimes), totalStates, totalTransitions)
}

func verifyTransitionInvariants(
	t *testing.T,
	regime smtpPolicyRegime,
	st, next smtpModelState,
	in smtpClientInput,
	srv *Server,
	sess *session,
	prevMsgCount int,
	replies []int,
	replyLines []string,
	transcript string,
	fail func(st, next smtpModelState, in smtpClientInput, replies []int, transcript, reason string),
) {
	t.Helper()

	if (sess.phase == phaseRcpt) != (len(sess.to) > 0) {
		fail(st, next, in, replies, transcript, fmt.Sprintf("phase=%d out of sync with len(to)=%d", sess.phase, len(sess.to)))
	}
	if (sess.phase == phaseMail || sess.phase == phaseRcpt) != (sess.from != "") {
		fail(st, next, in, replies, transcript, fmt.Sprintf("phase=%d out of sync with from=%q", sess.phase, sess.from))
	}
	if sess.phase <= phaseReady && (sess.from != "" || len(sess.mailParams) != 0 || sess.smtputf8 || len(sess.to) != 0 || sess.inBDAT || sess.bdatFailed || sess.bdatTooBig || len(sess.bdatData) != 0 || sess.bdatSize != 0) {
		fail(st, next, in, replies, transcript, "stale transaction state retained outside mail transaction")
	}
	if sess.inBDAT && sess.phase != phaseRcpt {
		fail(st, next, in, replies, transcript, "inBDAT=true outside phaseRcpt")
	}
	if (sess.helo != "") != (sess.phase != phaseInit) {
		fail(st, next, in, replies, transcript, fmt.Sprintf("helo=%q out of sync with phase=%d", sess.helo, sess.phase))
	}
	if !sess.esmtp && sess.authOffered {
		fail(st, next, in, replies, transcript, "authOffered=true while esmtp=false")
	}
	validMultiReply := (in.verb == "DATA" && len(replies) == 2 && replies[0] == 354) ||
		(in.kind == inputAuthLoginOK && len(replies) == 3 && replies[0] == 334 && replies[1] == 334) ||
		(in.kind == inputAuthLoginCancel && len(replies) == 2 && replies[0] == 334)
	if len(replies) != 1 && !validMultiReply {
		fail(st, next, in, replies, transcript, "unexpected reply count for single step")
	}

	isTLSExempt := !in.overlong && (in.verb == "EHLO" || in.verb == "HELO" || in.verb == "STARTTLS" || in.verb == "RSET" || in.verb == "NOOP" || in.verb == "QUIT")
	if regime.requireTLS && !st.tlsActive && !isTLSExempt {
		for _, code := range replies {
			if code >= 200 && code < 400 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 3207 §4 RequireTLS gate permitted %d reply before STARTTLS", code))
			}
		}
		if next.phase != st.phase || next.hasHelo != st.hasHelo || next.esmtp != st.esmtp ||
			next.tlsActive != st.tlsActive || next.authed != st.authed || next.authOffered != st.authOffered ||
			next.smtputf8 != st.smtputf8 || next.inBDAT != st.inBDAT || next.bdatTooBig != st.bdatTooBig ||
			next.rcptCount != st.rcptCount {
			fail(st, next, in, replies, transcript, "RFC 3207 §4 RequireTLS gate mutated session state before STARTTLS")
		}
		if srv.Count() != prevMsgCount {
			fail(st, next, in, replies, transcript, "RFC 3207 §4 RequireTLS gate recorded message before STARTTLS")
		}
	}

	if in.kind == inputEHLO {
		wantOffer := regime.hasUsers && (st.tlsActive || (!regime.hasTLS && !regime.requireTLS))
		if replies[0] != 250 {
			fail(st, next, in, replies, transcript, fmt.Sprintf("EHLO returned %d, want 250", replies[0]))
		}
		if next.authOffered != wantOffer {
			fail(st, next, in, replies, transcript, fmt.Sprintf("EHLO authOffered=%v, want %v", next.authOffered, wantOffer))
		}
		for _, ext := range []string{"PIPELINING", "8BITMIME", "SMTPUTF8", "CHUNKING"} {
			hasExt := slices.ContainsFunc(replyLines, func(l string) bool {
				return l == "250-"+ext || l == "250 "+ext
			})
			if !hasExt {
				fail(st, next, in, replies, transcript, fmt.Sprintf("EHLO missing %s advertisement", ext))
			}
		}
		hasAuthLine := slices.ContainsFunc(replyLines, func(l string) bool {
			return strings.HasPrefix(l, "250-AUTH ") || strings.HasPrefix(l, "250 AUTH ")
		})
		if hasAuthLine != wantOffer {
			fail(st, next, in, replies, transcript, fmt.Sprintf("EHLO AUTH advertisement=%v, want %v", hasAuthLine, wantOffer))
		}
		wantSTARTTLSAdvert := regime.hasTLS && !regime.implicitTLS && !st.tlsActive
		hasSTARTTLSLine := slices.ContainsFunc(replyLines, func(l string) bool {
			return l == "250-STARTTLS" || l == "250 STARTTLS"
		})
		if hasSTARTTLSLine != wantSTARTTLSAdvert {
			fail(st, next, in, replies, transcript, fmt.Sprintf("EHLO STARTTLS advertisement=%v, want %v", hasSTARTTLSLine, wantSTARTTLSAdvert))
		}
	}

	if in.kind == inputSTARTTLS {
		canUpgrade := regime.hasTLS && !regime.implicitTLS && !st.tlsActive && st.phase <= phaseReady
		switch {
		case !regime.hasTLS || regime.implicitTLS:
			if replies[0] != 502 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 3207 STARTTLS returned %d when unavailable, want 502", replies[0]))
			}
			if next.tlsActive != st.tlsActive || next.phase != st.phase {
				fail(st, next, in, replies, transcript, "rejected 502 STARTTLS mutated state")
			}
		case st.tlsActive || st.phase == phaseMail || st.phase == phaseRcpt:
			if replies[0] != 503 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 3207 STARTTLS returned %d in active TLS or transaction, want 503", replies[0]))
			}
			if next.tlsActive != st.tlsActive || next.phase != st.phase {
				fail(st, next, in, replies, transcript, "rejected 503 STARTTLS mutated state")
			}
		case canUpgrade:
			if replies[0] != 220 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 3207 STARTTLS returned %d, want 220", replies[0]))
			}
			if !next.open || !next.tlsActive || sess.tls == nil || !sess.tls.ConnectionState().HandshakeComplete {
				fail(st, next, in, replies, transcript, "STARTTLS 220 failed to establish active TLS session")
			}
			if next.phase != phaseInit || next.hasHelo || sess.helo != "" || next.esmtp || next.authed || sess.authUser != "" || next.authOffered || next.rcptCount != 0 {
				fail(st, next, in, replies, transcript, "RFC 3207 §4.2 STARTTLS failed to wipe pre-TLS session knowledge")
			}
		}
	}

	if in.kind == inputAuthValid || in.kind == inputAuthWrong || in.kind == inputAuthTab || in.kind == inputAuthLoginOK || in.kind == inputAuthLoginCancel {
		code := replies[0]
		finalCode := replies[len(replies)-1]
		switch {
		case st.authed || st.phase == phaseMail || st.phase == phaseRcpt:
			if len(replies) != 1 || code != 503 || next.authed != st.authed {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 §4 AUTH while authed/in-transaction returned %v, want [503]", replies))
			}
		case !st.tlsActive && regime.requireTLS:
			if len(replies) != 1 || code != 530 || next.authed {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 §4 / RFC 3207 AUTH before required STARTTLS returned %v, want [530]", replies))
			}
		case !st.tlsActive && regime.hasTLS:
			if len(replies) != 1 || code != 504 || next.authed {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 §4 plaintext AUTH on STARTTLS server returned %v, want [504]", replies))
			}
		case st.phase == phaseInit:
			if len(replies) != 1 || code != 503 || next.authed {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 §4 AUTH before EHLO returned %v, want [503]", replies))
			}
		case !st.authOffered:
			if len(replies) != 1 || code != 502 || next.authed {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 §4 unadvertised AUTH returned %v, want [502]", replies))
			}
		case in.kind == inputAuthWrong:
			if len(replies) != 1 || code != 535 || next.authed {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 AUTH with invalid password returned %v (authed=%v), want [535]", replies, next.authed))
			}
		case in.kind == inputAuthLoginCancel:
			if len(replies) != 2 || code != 334 || finalCode != 501 || next.authed {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 canceled AUTH LOGIN returned %v (authed=%v), want [334, 501]", replies, next.authed))
			}
		default:
			if finalCode != 235 || !next.authed || sess.authUser != "alice" {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 valid AUTH returned %v (authUser=%q), want final 235 and alice", replies, sess.authUser))
			}
		}
	}

	if in.verb == "MAIL" && !in.overlong {
		code := replies[0]
		switch {
		case regime.requireTLS && !st.tlsActive:
			if code != 530 || next.phase != st.phase {
				fail(st, next, in, replies, transcript, fmt.Sprintf("MAIL before required STARTTLS returned %d, want 530", code))
			}
		case st.phase != phaseReady:
			if code != 503 || next.phase != st.phase {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 5321 MAIL outside phaseReady returned %d, want 503", code))
			}
		case regime.hasUsers && !st.authed:
			if code != 530 || next.phase != phaseReady {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 unauthenticated MAIL returned %d, want 530", code))
			}
		case in.hasMailParams && !st.esmtp:
			if code != 555 || next.phase != phaseReady {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 5321 MAIL parameters without EHLO returned %d (phase=%d), want 555 in phaseReady", code, next.phase))
			}
		case in.kind == inputMailUTF8NoParam:
			if code != 553 || next.phase != phaseReady {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 6531 non-ASCII MAIL without SMTPUTF8 returned %d, want 553", code))
			}
		case in.kind == inputMailSizeBig:
			if code != 552 || next.phase != phaseReady {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 1870 oversized MAIL SIZE=999 returned %d, want 552", code))
			}
		case (in.kind == inputMailAuthNull || in.kind == inputMailAuthSecret) && !st.authOffered:
			if code != 555 || next.phase != phaseReady {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 4954 MAIL AUTH= without offered AUTH returned %d, want 555", code))
			}
		default:
			wantUTF8 := in.kind == inputMailUTF8Param
			if code != 250 || next.phase != phaseMail || next.smtputf8 != wantUTF8 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 5321 valid MAIL returned %d (phase=%d utf8=%v), want 250 and phaseMail", code, next.phase, next.smtputf8))
			}
		}
	}

	if in.kind == inputRcpt || in.kind == inputRcptUTF8 {
		code := replies[0]
		switch {
		case regime.requireTLS && !st.tlsActive:
			if code != 530 || next.phase != st.phase || next.rcptCount != st.rcptCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RCPT before required STARTTLS returned %d, want 530", code))
			}
		case st.phase != phaseMail && st.phase != phaseRcpt:
			if code != 503 || next.phase != st.phase || next.rcptCount != st.rcptCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 5321 RCPT outside transaction returned %d, want 503", code))
			}
		case st.inBDAT:
			if code != 503 || next.rcptCount != st.rcptCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 3030 RCPT after BDAT returned %d, want 503", code))
			}
		case in.kind == inputRcptUTF8 && !st.smtputf8:
			if code != 553 || next.rcptCount != st.rcptCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 6531 non-ASCII RCPT without SMTPUTF8 returned %d, want 553", code))
			}
		default:
			wantRcpt := min(st.rcptCount+1, 2)
			if code != 250 || next.phase != phaseRcpt || next.rcptCount != wantRcpt || len(sess.to) != int(st.rcptCount)+1 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 5321 valid RCPT returned %d (phase=%d rcpt=%d), want 250 and phaseRcpt", code, next.phase, len(sess.to)))
			}
		}
	}

	if in.kind == inputDataOK || in.kind == inputDataOverlongLine || in.kind == inputDataOversizedBody {
		switch {
		case regime.requireTLS && !st.tlsActive:
			if len(replies) != 1 || replies[0] != 530 || next.phase != st.phase || srv.Count() != prevMsgCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("DATA before required STARTTLS returned %v, want [530]", replies))
			}
		case st.phase != phaseRcpt || st.inBDAT:
			if len(replies) != 1 || replies[0] != 503 || next.phase != st.phase || srv.Count() != prevMsgCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 5321/3030 DATA before RCPT or in BDAT returned %v, want [503]", replies))
			}
		default:
			if len(replies) != 2 || replies[0] != 354 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 5321 DATA in phaseRcpt returned %v, want [354, ...]", replies))
			}
			if sess.phase != phaseReady || sess.from != "" || len(sess.to) != 0 || next.phase != phaseReady || next.rcptCount != 0 {
				fail(st, next, in, replies, transcript, "RFC 5321 receiveData failed to reset envelope back to phaseReady")
			}
			switch in.kind {
			case inputDataOK:
				if replies[1] != 250 || srv.Count() != prevMsgCount+1 {
					fail(st, next, in, replies, transcript, fmt.Sprintf("valid DATA body returned %v (count=%d->%d), want [354, 250]", replies, prevMsgCount, srv.Count()))
				}
			case inputDataOverlongLine:
				if replies[1] != 554 || srv.Count() != prevMsgCount {
					fail(st, next, in, replies, transcript, fmt.Sprintf("overlong DATA line returned %v, want [354, 554]", replies))
				}
			case inputDataOversizedBody:
				if replies[1] != 552 || srv.Count() != prevMsgCount {
					fail(st, next, in, replies, transcript, fmt.Sprintf("oversized DATA body returned %v, want [354, 552]", replies))
				}
			}
		}
	}

	if in.verb == "BDAT" {
		code := replies[0]
		switch {
		case regime.requireTLS && !st.tlsActive:
			if code != 530 || srv.Count() != prevMsgCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("BDAT before required STARTTLS returned %d, want 530", code))
			}
		case in.kind == inputBDATBadSyntax:
			if code != 501 || !next.quarantined || srv.Count() != prevMsgCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("malformed BDAT returned %d (quarantined=%v), want 501 and quarantined", code, next.quarantined))
			}
		case st.phase != phaseRcpt || !st.esmtp:
			if code != 503 || next.phase != st.phase || srv.Count() != prevMsgCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("RFC 3030 BDAT outside ESMTP phaseRcpt returned %d, want 503", code))
			}
		case in.kind == inputBDATChunk:
			if st.bdatTooBig {
				if code != 552 || !next.inBDAT || !next.bdatTooBig || srv.Count() != prevMsgCount {
					fail(st, next, in, replies, transcript, fmt.Sprintf("BDAT chunk after oversized failure returned %d, want 552", code))
				}
			} else if code != 250 || !next.inBDAT || next.bdatTooBig || srv.Count() != prevMsgCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("valid non-LAST BDAT returned %d, want 250", code))
			}
		case in.kind == inputBDATOversized:
			if code != 552 || !next.inBDAT || !next.bdatTooBig || srv.Count() != prevMsgCount {
				fail(st, next, in, replies, transcript, fmt.Sprintf("oversized BDAT chunk returned %d, want 552", code))
			}
		case in.kind == inputBDATLast:
			if next.phase != phaseReady || next.inBDAT || next.bdatTooBig || next.rcptCount != 0 {
				fail(st, next, in, replies, transcript, "BDAT LAST failed to reset transaction back to phaseReady")
			}
			if st.bdatTooBig {
				if code != 552 || srv.Count() != prevMsgCount {
					fail(st, next, in, replies, transcript, fmt.Sprintf("BDAT LAST after oversized chunk returned %d, want 552", code))
				}
			} else if code != 250 || srv.Count() != prevMsgCount+1 {
				fail(st, next, in, replies, transcript, fmt.Sprintf("valid BDAT LAST returned %d (count=%d->%d), want 250", code, prevMsgCount, srv.Count()))
			}
		}
	}

	msgs := srv.Messages()
	for _, m := range msgs {
		if regime.hasUsers && m.AuthUser == "" {
			fail(st, next, in, replies, transcript, "RFC 4954 recorded message has empty AuthUser when authentication is required")
		}
		if regime.requireTLS && (m.TLS == nil || !m.TLS.HandshakeComplete) {
			fail(st, next, in, replies, transcript, "RFC 3207 recorded message lacks completed TLS state when RequireTLS is enabled")
		}
	}
	if srv.Count() == prevMsgCount+1 {
		m := msgs[len(msgs)-1]
		if (m.TLS != nil) != st.tlsActive || (st.tlsActive && !m.TLS.HandshakeComplete) {
			fail(st, next, in, replies, transcript, "recorded message TLS state does not match session TLS state")
		}
		if (m.AuthUser != "") != st.authed {
			fail(st, next, in, replies, transcript, "recorded message AuthUser does not match session auth state")
		}
		wantFrom := "a@example.com"
		if st.smtputf8 {
			wantFrom = "寄件者@例子.測試"
		}
		wantData := "hello\r\n"
		if in.kind == inputBDATLast && st.inBDAT {
			wantData = "ok:hello\r\n"
		}
		if m.ESMTP != st.esmtp || m.Helo != "client.test" || m.From != wantFrom || len(m.To) != int(st.rcptCount) || string(m.Data) != wantData {
			fail(st, next, in, replies, transcript, fmt.Sprintf("recorded message metadata mismatch: %+v (want from=%q data=%q)", m, wantFrom, wantData))
		}
	}

	if st.quarantined && !next.quarantined {
		fail(st, next, in, replies, transcript, "transcript quarantine monotonicity violated: quarantine was cleared")
	}

	rejectedAuth := (in.kind == inputAuthValid || in.kind == inputAuthWrong || in.kind == inputAuthTab || in.kind == inputAuthLoginOK || in.kind == inputAuthLoginCancel) && replies[len(replies)-1] != 235
	rejectedData := (in.kind == inputDataOK || in.kind == inputDataOverlongLine || in.kind == inputDataOversizedBody || in.kind == inputSpaceData) && replies[0] >= 400
	rejectedMalformedBDAT := in.kind == inputBDATBadSyntax && replies[0] >= 400
	overlongTriggered := in.overlong || (in.kind == inputDataOverlongLine && len(replies) == 2 && replies[1] == 554)
	if (rejectedAuth || rejectedData || rejectedMalformedBDAT || overlongTriggered) && !next.quarantined {
		fail(st, next, in, replies, transcript, "transcript quarantine trigger missed on rejected AUTH/DATA, malformed BDAT, or overlong line")
	}

	for _, secret := range []string{"secret", "AGFsaWNlAHNlY3JldA==", "AGFsaWNlAHdyb25n", "YWxpY2U=", "c2VjcmV0", "hello"} {
		if strings.Contains(transcript, secret) {
			fail(st, next, in, replies, transcript, fmt.Sprintf("secret or body payload %q leaked into transcript", secret))
		}
	}

	if st.quarantined {
		tLines := strings.Split(strings.TrimSuffix(transcript, "\n"), "\n")
		sawClientEntry := false
		for _, tl := range tLines {
			if strings.HasPrefix(tl, "C: ") {
				sawClientEntry = true
				if tl == "C: <redacted>" {
					continue
				}
				if !strings.HasPrefix(tl, "C: [") || !strings.HasSuffix(tl, "]") {
					fail(st, next, in, replies, transcript, fmt.Sprintf("quarantined client line %q was not redacted to bracketed metadata", tl))
				}
				if !in.overlong && !strings.Contains(tl, "bytes, redacted after ") &&
					!strings.HasPrefix(tl, "C: [message data:") &&
					!strings.HasPrefix(tl, "C: [bdat chunk:") {
					fail(st, next, in, replies, transcript, fmt.Sprintf("quarantined client command %q lacks byte-length quarantine redaction", tl))
				}
			}
			if strings.HasPrefix(tl, "S: ") && !strings.HasSuffix(tl, " [text redacted]") {
				fail(st, next, in, replies, transcript, fmt.Sprintf("quarantined server reply %q lacks [text redacted]", tl))
			}
		}
		if !sawClientEntry {
			fail(st, next, in, replies, transcript, "quarantined transition logged no client entry")
		}
	}
}

func TestFormalSTARTTLSRealUpgradeWipesAllSessionKnowledge(t *testing.T) {
	fix := newFormalTLSFixture(t)

	type preTLSState struct {
		name        string
		phase       phase
		helo        string
		esmtp       bool
		authOffered bool
		authUser    string
		quarantine  string
	}

	states := []preTLSState{
		{name: "phaseInit", phase: phaseInit},
		{name: "HELO", phase: phaseReady, helo: "client.test", esmtp: false},
	}
	for _, offer := range []bool{false, true} {
		for _, user := range []string{"", "alice"} {
			for _, q := range []string{"", "rejected AUTH"} {
				name := fmt.Sprintf("EHLO_offer=%v_user=%q_quarantined=%v", offer, user, q != "")
				states = append(states, preTLSState{
					name:        name,
					phase:       phaseReady,
					helo:        "client.test",
					esmtp:       true,
					authOffered: offer,
					authUser:    user,
					quarantine:  q,
				})
			}
		}
	}

	for _, tc := range states {
		t.Run(tc.name, func(t *testing.T) {
			ts := &transcriptStore{}
			ts.admit(1, "192.0.2.1:2525")
			srv := &Server{
				hostname:    "mail.test",
				maxSize:     64,
				tlsConfig:   fix.serverCfg,
				transcripts: ts,
			}
			srv.SetUser("alice", "secret")

			srvPipe, cliPipe := net.Pipe()
			defer srvPipe.Close()
			defer cliPipe.Close()

			sess := &session{
				srv:         srv,
				id:          1,
				ctx:         context.Background(),
				raw:         srvPipe,
				br:          bufio.NewReader(srvPipe),
				bw:          bufio.NewWriter(srvPipe),
				remote:      "192.0.2.1:2525",
				phase:       tc.phase,
				helo:        tc.helo,
				esmtp:       tc.esmtp,
				authOffered: tc.authOffered,
				authUser:    tc.authUser,
				quarantine:  tc.quarantine,
			}

			cliCfg := fix.clientCfg.Clone()
			cliErr := make(chan error, 1)
			go func() {
				br := bufio.NewReader(cliPipe)
				line, err := br.ReadString('\n')
				if err != nil {
					cliErr <- fmt.Errorf("read 220 STARTTLS reply: %w", err)
					return
				}
				if !strings.HasPrefix(line, "220 ") {
					cliErr <- fmt.Errorf("STARTTLS reply = %q, want 220", line)
					return
				}
				cliTLS := tls.Client(cliPipe, cliCfg)
				if err := cliTLS.Handshake(); err != nil {
					cliErr <- fmt.Errorf("client TLS handshake: %w", err)
					return
				}
				tbr := bufio.NewReader(cliTLS)
				checkCmd := func(cmd, wantPrefix string) error {
					if _, err := io.WriteString(cliTLS, cmd+"\r\n"); err != nil {
						return err
					}
					resp, err := tbr.ReadString('\n')
					if err != nil {
						return err
					}
					if !strings.HasPrefix(resp, wantPrefix) {
						return fmt.Errorf("post-STARTTLS %q -> %q, want prefix %q", cmd, resp, wantPrefix)
					}
					return nil
				}
				if err := checkCmd("MAIL FROM:<a@example.com>", "503 "); err != nil {
					cliErr <- err
					return
				}
				if err := checkCmd("AUTH PLAIN AGFsaWNlAHNlY3JldA==", "503 "); err != nil {
					cliErr <- err
					return
				}
				if err := checkCmd("HELO posttls.test", "250 "); err != nil {
					cliErr <- err
					return
				}
				if err := checkCmd("MAIL FROM:<a@example.com>", "530 "); err != nil {
					cliErr <- err
					return
				}
				if err := checkCmd("QUIT", "221 "); err != nil {
					cliErr <- err
					return
				}
				_, _ = io.Copy(io.Discard, tbr)
				_ = cliTLS.Close()
				cliErr <- nil
			}()

			if !sess.command("STARTTLS") {
				t.Fatalf("STARTTLS upgrade returned open=false from pre-TLS state %+v", tc)
			}
			if sess.tls == nil || !sess.tls.ConnectionState().HandshakeComplete {
				t.Fatalf("STARTTLS upgrade did not establish completed TLS state from %+v", tc)
			}
			if sess.phase != phaseInit || sess.helo != "" || sess.esmtp || sess.authUser != "" || sess.authOffered || sess.from != "" || len(sess.to) != 0 {
				t.Fatalf(
					"RFC 3207 §4.2 STARTTLS upgrade leaked pre-TLS knowledge from %+v -> post-upgrade(phase=%d helo=%q esmtp=%v authUser=%q authOffered=%v)",
					tc, sess.phase, sess.helo, sess.esmtp, sess.authUser, sess.authOffered,
				)
			}
			if (sess.quarantine != "") != (tc.quarantine != "") {
				t.Fatalf("STARTTLS upgrade altered quarantine from %q to %q", tc.quarantine, sess.quarantine)
			}

			for range 5 {
				line, _, err := readLine(sess.br, maxReadLine)
				if err != nil {
					t.Fatalf("post-STARTTLS readLine: %v", err)
				}
				open := sess.command(string(line))
				if string(line) == "QUIT" && open {
					t.Fatal("QUIT left session open")
				}
			}
			if err := <-cliErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}
