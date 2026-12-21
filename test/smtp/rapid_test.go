package smtp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

type tlsMode uint8

const (
	modePlaintext tlsMode = iota
	modeSTARTTLS
	modeSTARTTLSRequired
	modeImplicitTLS
)

type smtpPhase uint8

const (
	phaseInit smtpPhase = iota
	phaseReady
	phaseMail
	phaseRcpt
)

type expectedMessage struct {
	seq        int
	connID     int
	helo       string
	esmtp      bool
	authUser   string
	tlsActive  bool
	from       string
	mailParams []string
	to         []string
	data       []byte
}

type smtpModel struct {
	mode           tlsMode
	tlsActive      bool
	requireTLS     bool
	phase          smtpPhase
	helo           string
	esmtp          bool
	authOffered    bool
	authedUser     string
	users          map[string]string
	maxSize        int
	from           string
	mailParams     []string
	smtputf8       bool
	rcpts          []string
	committed      []expectedMessage
	nextSeq        int
	connID         int
	quarantined    bool
	secretCanaries []string
}

type hookVetoKind uint8

const (
	vetoNone hookVetoKind = iota
	vetoRcpt
	vetoDataEnd
)

type rapidFakeTB struct {
	testing.TB
	mu       sync.Mutex
	logs     []string
	errors   []string
	failed   bool
	cleanups []func()
}

func newRapidFakeTB(tb testing.TB) *rapidFakeTB {
	return &rapidFakeTB{TB: tb}
}

func (f *rapidFakeTB) Helper() {}

func (f *rapidFakeTB) Logf(format string, args ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func (f *rapidFakeTB) Errorf(format string, args ...any) {
	f.mu.Lock()
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
	f.failed = true
	f.mu.Unlock()
}

func (f *rapidFakeTB) Fail() {
	f.mu.Lock()
	f.failed = true
	f.mu.Unlock()
}

func (f *rapidFakeTB) Failed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed
}

func (f *rapidFakeTB) Cleanup(fn func()) {
	f.mu.Lock()
	f.cleanups = append(f.cleanups, fn)
	f.mu.Unlock()
}

func (f *rapidFakeTB) runCleanups() {
	for {
		f.mu.Lock()
		if len(f.cleanups) == 0 {
			f.mu.Unlock()
			return
		}
		fn := f.cleanups[len(f.cleanups)-1]
		f.cleanups = f.cleanups[:len(f.cleanups)-1]
		f.mu.Unlock()
		fn()
	}
}

type smtpSessionMachine struct {
	useSkip bool
	model   smtpModel

	srv          *smtptest.Server
	clientTLS    *tls.Config
	maxSeg       int
	dialRaw      func() (net.Conn, error)
	ft           *rapidFakeTB
	canarySeq    int
	allForbidden []string

	conn net.Conn
	tp   *textproto.Conn

	vetoMu   sync.Mutex
	nextVeto hookVetoKind
	vetoCode int

	exMu          sync.Mutex
	authExchanges []string
}

func newPipeSMTPSessionMachine(rt *rapid.T, useSkip bool) *smtpSessionMachine {
	mode := tlsMode(rapid.IntRange(0, 3).Draw(rt, "tlsMode"))
	maxSize := rapid.SampledFrom([]int{256, 512, 1500, 4096}).Draw(rt, "maxSize")
	maxSeg := rapid.SampledFrom([]int{0, 1, 3, 11, 37, 128}).Draw(rt, "maxSeg")
	seedInitialUser := rapid.Bool().Draw(rt, "seedInitialUser")

	pipeLn := wiretest.NewPipeListener()
	srv := smtptest.NewUnstartedServer()
	srv.MaxMessageSize = int64(maxSize)

	var dialRaw func() (net.Conn, error)
	if maxSeg > 0 {
		fln := wiretest.WrapListener(pipeLn, wiretest.StreamFault{MaxSegment: maxSeg})
		srv.Listener = fln
		dialRaw = func() (net.Conn, error) {
			return fln.DialContext(context.Background(), "tcp", srv.Addr)
		}
	} else {
		srv.Listener = pipeLn
		dialRaw = func() (net.Conn, error) {
			return pipeLn.DialContext(context.Background(), "tcp", srv.Addr)
		}
	}

	requireTLS := mode == modeSTARTTLSRequired
	if requireTLS {
		srv.SetRequireTLS(true)
	}

	switch mode {
	case modePlaintext:
		srv.Start()
	case modeSTARTTLS, modeSTARTTLSRequired:
		srv.TLS = &tls.Config{}
		srv.Start()
	case modeImplicitTLS:
		srv.StartTLS()
	}

	m := &smtpSessionMachine{
		useSkip:   useSkip,
		srv:       srv,
		clientTLS: srv.ClientTLSConfig(),
		maxSeg:    maxSeg,
		dialRaw:   dialRaw,
		model: smtpModel{
			mode:       mode,
			requireTLS: requireTLS,
			users:      make(map[string]string),
			maxSize:    maxSize,
		},
	}
	m.installHook()
	if seedInitialUser {
		m.registerUser("alice", m.freshCanary("initpw"))
	}
	m.openConn(rt)
	return m
}

func newLoopbackTranscriptMachine(tb testing.TB, rt *rapid.T) *smtpSessionMachine {
	mode := tlsMode(rapid.IntRange(0, 3).Draw(rt, "tlsMode"))
	maxSeg := rapid.SampledFrom([]int{0, 2, 13, 64}).Draw(rt, "maxSeg")
	ft := newRapidFakeTB(tb)

	var srv *smtptest.Server
	switch mode {
	case modePlaintext:
		srv = smtptest.NewTestServer(ft)
	case modeSTARTTLS, modeSTARTTLSRequired:
		srv = smtptest.NewTestSTARTTLSServer(ft)
	case modeImplicitTLS:
		srv = smtptest.NewTestTLSServer(ft)
	}
	requireTLS := mode == modeSTARTTLSRequired
	if requireTLS {
		srv.SetRequireTLS(true)
	}

	dialRaw := func() (net.Conn, error) {
		c, err := net.Dial("tcp", srv.Addr)
		if err != nil {
			return nil, err
		}
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if maxSeg > 0 {
			return wiretest.WrapConn(c, wiretest.StreamFault{MaxSegment: maxSeg}), nil
		}
		return c, nil
	}

	m := &smtpSessionMachine{
		useSkip:   true,
		srv:       srv,
		clientTLS: srv.ClientTLSConfig(),
		maxSeg:    maxSeg,
		dialRaw:   dialRaw,
		ft:        ft,
		model: smtpModel{
			mode:       mode,
			requireTLS: requireTLS,
			users:      make(map[string]string),
			maxSize:    10 << 20,
		},
	}
	m.installHook()
	m.registerUser("alice", m.freshCanary("initpw"))
	m.openConn(rt)
	return m
}

func (m *smtpSessionMachine) installHook() {
	m.srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "AUTH" || ex.Stage == smtptest.StageAuth {
			m.exMu.Lock()
			m.authExchanges = append(m.authExchanges, ex.Stage.String()+"|"+ex.Verb+"|"+ex.Arg+"|"+ex.Line)
			m.exMu.Unlock()
		}

		m.vetoMu.Lock()
		vk := m.nextVeto
		vc := m.vetoCode
		if (vk == vetoRcpt && ex.Stage == smtptest.StageCommand && ex.Verb == "RCPT") ||
			(vk == vetoDataEnd && ex.Stage == smtptest.StageDataEnd) {
			m.nextVeto = vetoNone
			m.vetoCode = 0
			m.vetoMu.Unlock()
			ex.Respond(vc, "vetoed by model")
			return
		}
		m.vetoMu.Unlock()
	})
}

func (m *smtpSessionMachine) freshCanary(tag string) string {
	m.canarySeq++
	c := fmt.Sprintf("SecretCanary_%s_%04d_x9z", tag, m.canarySeq)
	m.model.secretCanaries = append(m.model.secretCanaries, c)
	m.allForbidden = append(m.allForbidden,
		c,
		base64.StdEncoding.EncodeToString([]byte(c)),
	)
	return c
}

func (m *smtpSessionMachine) registerUser(user, pass string) {
	m.srv.SetUser(user, pass)
	m.model.users[user] = pass
	m.allForbidden = append(m.allForbidden,
		base64.StdEncoding.EncodeToString([]byte("\x00"+user+"\x00"+pass)),
		base64.StdEncoding.EncodeToString([]byte(user+"\x00"+user+"\x00"+pass)),
	)
}

func (m *smtpSessionMachine) openConn(rt *rapid.T) {
	if m.conn != nil {
		_ = m.conn.Close()
		m.conn = nil
		m.tp = nil
	}
	raw, err := m.dialRaw()
	if err != nil {
		rt.Fatalf("dial server: %v", err)
	}
	conn := raw
	tlsActive := false
	if m.model.mode == modeImplicitTLS {
		tc := tls.Client(raw, m.clientTLS.Clone())
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			rt.Fatalf("implicit TLS handshake: %v", err)
		}
		conn = tc
		tlsActive = true
	}
	tp := textproto.NewConn(conn)
	code, _, err := tp.ReadResponse(0)
	if err != nil || code != 220 {
		_ = conn.Close()
		rt.Fatalf("greeting = (%d, %v), want 220", code, err)
	}

	m.conn = conn
	m.tp = tp
	m.model.connID++
	m.model.tlsActive = tlsActive
	m.model.phase = phaseInit
	m.model.helo = ""
	m.model.esmtp = false
	m.model.authOffered = false
	m.model.authedUser = ""
	m.model.from = ""
	m.model.mailParams = nil
	m.model.smtputf8 = false
	m.model.rcpts = nil
	m.model.quarantined = false
}

func (m *smtpSessionMachine) teardown(rt *rapid.T) {
	if m.conn != nil {
		_ = m.conn.Close()
		m.conn = nil
		m.tp = nil
	}
	if m.ft != nil {
		m.ft.Fail()
		m.ft.runCleanups()
		m.verifyTranscriptLogs(rt)
		return
	}
	m.srv.Close()
}

func (m *smtpSessionMachine) verifyTranscriptLogs(rt *rapid.T) {
	m.ft.mu.Lock()
	logs := append([]string(nil), m.ft.logs...)
	errs := append([]string(nil), m.ft.errors...)
	m.ft.mu.Unlock()

	if len(errs) > 0 {
		rt.Fatalf("unexpected server errors logged: %v", errs)
	}
	transcriptCount := 0
	for _, l := range logs {
		if strings.HasPrefix(l, "smtptest: transcript of connection ") {
			transcriptCount++
		}
		for _, secret := range m.allForbidden {
			if strings.Contains(l, secret) {
				rt.Fatalf("secret canary %q leaked in failure transcript:\n%s", secret, l)
			}
		}
	}
	if transcriptCount == 0 {
		rt.Fatalf("expected at least 1 logged connection transcript, got 0 (logs=%v)", logs)
	}
}

func (m *smtpSessionMachine) refreshDeadline() {
	if m.ft != nil && m.conn != nil {
		_ = m.conn.SetDeadline(time.Now().Add(15 * time.Second))
	}
}

func (m *smtpSessionMachine) sendCmd(rt *rapid.T, line string) (int, string) {
	m.refreshDeadline()
	if _, err := io.WriteString(m.conn, line+"\r\n"); err != nil {
		rt.Fatalf("write %q: %v", line, err)
	}
	code, msg, err := m.tp.ReadResponse(0)
	if err != nil {
		rt.Fatalf("read reply to %q: %v", line, err)
	}
	return code, msg
}

func (m *smtpSessionMachine) expectCode(rt *rapid.T, line string, want int) string {
	got, msg := m.sendCmd(rt, line)
	if got != want {
		rt.Fatalf("command %q -> %d %q, model expected %d (mode=%d tls=%v reqTLS=%v phase=%d auth=%q users=%d)",
			line, got, msg, want, m.model.mode, m.model.tlsActive, m.model.requireTLS, m.model.phase, m.model.authedUser, len(m.model.users))
	}
	return msg
}

func (m *smtpSessionMachine) serverTLSNeeded() bool {
	return m.model.mode != modePlaintext || m.model.requireTLS
}

func (m *smtpSessionMachine) resetModelTx() {
	m.model.from = ""
	m.model.mailParams = nil
	m.model.smtputf8 = false
	m.model.rcpts = nil
	if m.model.phase > phaseReady {
		m.model.phase = phaseReady
	}
}

func (m *smtpSessionMachine) Greet(rt *rapid.T) {
	useEHLO := rapid.IntRange(0, 4).Draw(rt, "ehloWeight") > 0
	badSyntax := rapid.IntRange(0, 7).Draw(rt, "badGreet") == 0
	verb := "EHLO"
	if !useEHLO {
		verb = "HELO"
	}
	if badSyntax {
		arg := rapid.SampledFrom([]string{"", "two words"}).Draw(rt, "badGreetArg")
		line := verb
		if arg != "" {
			line += " " + arg
		}
		m.expectCode(rt, line, 501)
		return
	}

	domain := rapid.SampledFrom([]string{"client.test", "mx.example.org", "[127.0.0.1]"}).Draw(rt, "domain")
	if m.model.quarantined && rapid.Bool().Draw(rt, "echoCanaryAfterQuarantine") {
		domain = m.freshCanary("ehlo") + ".test"
	}
	msg := m.expectCode(rt, verb+" "+domain, 250)

	m.model.phase = phaseReady
	m.model.helo = domain
	m.resetModelTx()

	if useEHLO {
		m.model.esmtp = true
		offer := len(m.model.users) > 0 && (!m.serverTLSNeeded() || m.model.tlsActive)
		m.model.authOffered = offer

		wantStartTLS := (m.model.mode == modeSTARTTLS || m.model.mode == modeSTARTTLSRequired) && !m.model.tlsActive
		if hasLineInReply(msg, "STARTTLS") != wantStartTLS {
			rt.Fatalf("EHLO STARTTLS advertised = %v, want %v in %q", !wantStartTLS, wantStartTLS, msg)
		}
		if hasPrefixLineInReply(msg, "AUTH ") != offer {
			rt.Fatalf("EHLO AUTH advertised = %v, want %v in %q", !offer, offer, msg)
		}
		if !hasLineInReply(msg, "SIZE "+strconv.Itoa(m.model.maxSize)) {
			rt.Fatalf("EHLO missing SIZE %d in %q", m.model.maxSize, msg)
		}
		for _, ext := range []string{"PIPELINING", "8BITMIME", "SMTPUTF8", "CHUNKING"} {
			if !hasLineInReply(msg, ext) {
				rt.Fatalf("EHLO missing %s in %q", ext, msg)
			}
		}
	} else {
		m.model.esmtp = false
		m.model.authOffered = false
	}
}

func (m *smtpSessionMachine) StartTLS(rt *rapid.T) {
	withArg := rapid.IntRange(0, 9).Draw(rt, "starttlsArg") == 0
	if withArg {
		m.expectCode(rt, "STARTTLS bogus", 501)
		return
	}

	switch {
	case m.model.mode == modePlaintext || m.model.mode == modeImplicitTLS:
		m.expectCode(rt, "STARTTLS", 502)
		return
	case m.model.tlsActive:
		m.expectCode(rt, "STARTTLS", 503)
		return
	case m.model.phase == phaseMail || m.model.phase == phaseRcpt:
		m.expectCode(rt, "STARTTLS", 503)
		return
	}

	if (m.maxSeg == 0 || m.maxSeg >= 16) && rapid.IntRange(0, 4).Draw(rt, "pipelinedAttack") == 0 {
		if _, err := io.WriteString(m.conn, "STARTTLS\r\nNOOP\r\n"); err != nil {
			rt.Fatalf("write pipelined STARTTLS: %v", err)
		}
		code, _, err := m.tp.ReadResponse(0)
		if err != nil || code != 554 {
			rt.Fatalf("pipelined STARTTLS = (%d, %v), want 554", code, err)
		}
		if line, err := m.tp.ReadLine(); err == nil {
			rt.Fatalf("connection remained open after 554 pipelined STARTTLS, read %q", line)
		}
		m.openConn(rt)
		return
	}

	m.expectCode(rt, "STARTTLS", 220)
	tc := tls.Client(m.conn, m.clientTLS.Clone())
	if err := tc.Handshake(); err != nil {
		rt.Fatalf("STARTTLS handshake: %v", err)
	}
	m.conn = tc
	m.tp = textproto.NewConn(tc)

	m.model.tlsActive = true
	m.model.phase = phaseInit
	m.model.helo = ""
	m.model.esmtp = false
	m.model.authOffered = false
	m.model.authedUser = ""
	m.model.from = ""
	m.model.mailParams = nil
	m.model.smtputf8 = false
	m.model.rcpts = nil
}

func (m *smtpSessionMachine) SetOrDeleteUser(rt *rapid.T) {
	user := rapid.SampledFrom([]string{"alice", "bob"}).Draw(rt, "targetUser")
	if _, exists := m.model.users[user]; exists && rapid.Bool().Draw(rt, "deleteUser") {
		m.srv.DeleteUser(user)
		delete(m.model.users, user)
		return
	}
	m.registerUser(user, m.freshCanary("userpw"))
}

func (m *smtpSessionMachine) Auth(rt *rapid.T) {
	mech := rapid.SampledFrom([]string{"PLAIN", "LOGIN", "CRAM-MD5", "XOAUTH2"}).Draw(rt, "mech")
	if mech == "CRAM-MD5" && fips140.Enforced() {
		mech = "PLAIN"
	}

	targetUser := rapid.SampledFrom([]string{"alice", "bob", "ghost"}).Draw(rt, "authUser")
	validCreds := rapid.IntRange(0, 3).Draw(rt, "credOutcome") > 0
	realPass, userExists := m.model.users[targetUser]
	chosenPass := m.freshCanary("wrongpw")
	if validCreds && userExists {
		chosenPass = realPass
	}

	preReject := 0
	switch {
	case m.model.authedUser != "":
		preReject = 503
	case m.model.phase == phaseMail || m.model.phase == phaseRcpt:
		preReject = 503
	case !m.model.tlsActive && m.model.requireTLS:
		preReject = 530
	case !m.model.tlsActive && (m.model.mode == modeSTARTTLS || m.model.mode == modeSTARTTLSRequired):
		preReject = 504
	case m.model.phase == phaseInit:
		preReject = 503
	case !m.model.authOffered:
		preReject = 502
	}

	if preReject != 0 {
		line := "AUTH " + mech
		if rapid.Bool().Draw(rt, "includeIR") {
			ir := base64.StdEncoding.EncodeToString([]byte("\x00" + targetUser + "\x00" + chosenPass))
			sep := rapid.SampledFrom([]string{" ", "\t"}).Draw(rt, "authSep")
			line = "AUTH" + sep + mech + sep + ir
		}
		m.expectCode(rt, line, preReject)
		m.model.quarantined = true
		return
	}

	if mech == "XOAUTH2" {
		tok := m.freshCanary("xoauth")
		m.expectCode(rt, "AUTH XOAUTH2 "+tok, 504)
		m.model.quarantined = true
		return
	}

	wantFinal := 535
	if validCreds && userExists {
		wantFinal = 235
	}

	switch mech {
	case "PLAIN":
		ir := base64.StdEncoding.EncodeToString([]byte("\x00" + targetUser + "\x00" + chosenPass))
		m.allForbidden = append(m.allForbidden, ir)
		if rapid.Bool().Draw(rt, "plainWithIR") {
			m.expectCode(rt, "AUTH PLAIN "+ir, wantFinal)
		} else {
			m.expectCode(rt, "AUTH PLAIN", 334)
			m.expectCode(rt, ir, wantFinal)
		}

	case "LOGIN":
		u64 := base64.StdEncoding.EncodeToString([]byte(targetUser))
		p64 := base64.StdEncoding.EncodeToString([]byte(chosenPass))
		if rapid.Bool().Draw(rt, "loginWithIR") {
			m.expectCode(rt, "AUTH LOGIN "+u64, 334)
		} else {
			m.expectCode(rt, "AUTH LOGIN", 334)
			if rapid.IntRange(0, 7).Draw(rt, "cancelAuth") == 0 {
				m.expectCode(rt, "*", 501)
				m.model.quarantined = true
				return
			}
			m.expectCode(rt, u64, 334)
		}
		m.expectCode(rt, p64, wantFinal)

	case "CRAM-MD5":
		if rapid.IntRange(0, 7).Draw(rt, "cramWithIllegalIR") == 0 {
			m.expectCode(rt, "AUTH CRAM-MD5 "+base64.StdEncoding.EncodeToString([]byte(chosenPass)), 501)
			m.model.quarantined = true
			return
		}
		chalB64 := m.expectCode(rt, "AUTH CRAM-MD5", 334)
		chal, err := base64.StdEncoding.DecodeString(chalB64)
		if err != nil {
			rt.Fatalf("decode CRAM-MD5 challenge %q: %v", chalB64, err)
		}
		mac := hmac.New(md5.New, []byte(chosenPass))
		mac.Write(chal)
		resp := base64.StdEncoding.EncodeToString([]byte(targetUser + " " + hex.EncodeToString(mac.Sum(nil))))
		m.expectCode(rt, resp, wantFinal)
	}

	if wantFinal == 235 {
		m.model.authedUser = targetUser
	} else {
		m.model.quarantined = true
	}
}

func (m *smtpSessionMachine) Mail(rt *rapid.T) {
	nullSender := rapid.IntRange(0, 3).Draw(rt, "nullSender") == 0
	nonASCIISender := !nullSender && rapid.IntRange(0, 4).Draw(rt, "utf8Sender") == 0
	senderAddr := "sender@example.com"
	if nonASCIISender {
		senderAddr = "寄件者@例子.測試"
	}
	wirePath := "<" + senderAddr + ">"
	if nullSender {
		senderAddr = ""
		wirePath = "<>"
	} else if rapid.IntRange(0, 4).Draw(rt, "sourceRoute") == 0 {
		wirePath = "<@hop.example:" + senderAddr + ">"
	}

	var params []string
	sizeOver := false
	authUnsupported := false
	smtputf8 := false

	switch rapid.IntRange(0, 3).Draw(rt, "sizeChoice") {
	case 1:
		sz := rapid.IntRange(0, m.model.maxSize).Draw(rt, "okSize")
		params = append(params, "SIZE="+strconv.Itoa(sz))
	case 2:
		sz := m.model.maxSize + rapid.IntRange(1, 500).Draw(rt, "overSize")
		params = append(params, "SIZE="+strconv.Itoa(sz))
		sizeOver = true
	}

	if rapid.IntRange(0, 2).Draw(rt, "bodyChoice") == 0 {
		bodyVal := rapid.SampledFrom([]string{"BODY=7BIT", "BODY=8BITMIME"}).Draw(rt, "bodyVal")
		params = append(params, bodyVal)
	}

	if rapid.IntRange(0, 2).Draw(rt, "mailAuthParam") == 0 {
		authVal := m.freshCanary("mailauth")
		params = append(params, "AUTH="+authVal)
		if !m.model.authOffered {
			authUnsupported = true
		}
	}

	if rapid.IntRange(0, 2).Draw(rt, "smtputf8Choice") == 0 {
		smtputf8 = true
		params = append(params, "SMTPUTF8")
	}

	line := "MAIL FROM:" + wirePath
	if len(params) > 0 {
		line += " " + strings.Join(params, " ")
	}

	switch {
	case !m.model.tlsActive && m.model.requireTLS:
		m.expectCode(rt, line, 530)
	case m.model.phase == phaseInit:
		m.expectCode(rt, line, 503)
	case m.model.phase == phaseMail || m.model.phase == phaseRcpt:
		m.expectCode(rt, line, 503)
	case m.model.authedUser == "" && len(m.model.users) > 0:
		m.expectCode(rt, line, 530)
	case len(params) > 0 && !m.model.esmtp:
		m.expectCode(rt, line, 555)
	case sizeOver:
		m.expectCode(rt, line, 552)
	case authUnsupported:
		m.expectCode(rt, line, 555)
	case nonASCIISender && !smtputf8:
		m.expectCode(rt, line, 553)
	default:
		m.expectCode(rt, line, 250)
		m.model.phase = phaseMail
		m.model.from = senderAddr
		m.model.mailParams = params
		m.model.smtputf8 = smtputf8
		m.model.rcpts = nil
	}
}

func (m *smtpSessionMachine) Rcpt(rt *rapid.T) {
	addr := rapid.SampledFrom([]string{
		"rcpt1@example.com",
		"rcpt2@example.com",
		"Postmaster",
		"收件者@例子.測試",
	}).Draw(rt, "rcptAddr")
	line := "RCPT TO:<" + addr + ">"

	if !m.model.tlsActive && m.model.requireTLS {
		m.expectCode(rt, line, 530)
		return
	}
	if m.model.phase != phaseMail && m.model.phase != phaseRcpt {
		m.expectCode(rt, line, 503)
		return
	}
	if addr == "收件者@例子.測試" && !m.model.smtputf8 {
		m.expectCode(rt, line, 553)
		return
	}

	if rapid.IntRange(0, 4).Draw(rt, "vetoRcpt") == 0 {
		code := rapid.SampledFrom([]int{450, 550}).Draw(rt, "rcptVetoCode")
		m.vetoMu.Lock()
		m.nextVeto = vetoRcpt
		m.vetoCode = code
		m.vetoMu.Unlock()
		m.expectCode(rt, line, code)
		return
	}

	m.expectCode(rt, line, 250)
	m.model.rcpts = append(m.model.rcpts, addr)
	m.model.phase = phaseRcpt
}

func (m *smtpSessionMachine) Data(rt *rapid.T) {
	if rapid.IntRange(0, 12).Draw(rt, "dataWithArg") == 0 {
		if !m.model.tlsActive && m.model.requireTLS {
			m.expectCode(rt, "DATA badarg", 530)
		} else {
			m.expectCode(rt, "DATA badarg", 501)
		}
		m.model.quarantined = true
		return
	}

	switch {
	case !m.model.tlsActive && m.model.requireTLS:
		m.expectCode(rt, "DATA", 530)
		m.model.quarantined = true
		return
	case m.model.phase != phaseRcpt:
		m.expectCode(rt, "DATA", 503)
		m.model.quarantined = true
		return
	}

	kind := rapid.IntRange(0, 6).Draw(rt, "dataKind")
	if kind == 3 && m.model.maxSize > 64<<10 && m.maxSeg > 0 && m.maxSeg < 64 {
		kind = 4
	}
	var unstuffed strings.Builder
	var wire strings.Builder
	expectEndCode := 250
	overlongLine := false

	appendDataLine := func(s string) {
		unstuffed.WriteString(s)
		unstuffed.WriteString("\r\n")
		if strings.HasPrefix(s, ".") {
			wire.WriteByte('.')
		}
		wire.WriteString(s)
		wire.WriteString("\r\n")
	}

	switch kind {
	case 0:
	case 1:
		canary := m.freshCanary("databody")
		lines := rapid.SliceOfN(rapid.SampledFrom([]string{
			"",
			".",
			"..",
			"...triple",
			".leading-dot",
			"normal line",
			"Subject: " + canary,
			"." + strings.Repeat("d", 997),
		}), 1, 5).Draw(rt, "dotLines")
		for _, l := range lines {
			if unstuffed.Len()+len(l)+2 <= m.model.maxSize {
				appendDataLine(l)
			}
		}
	case 2:
		overLen := rapid.SampledFrom([]int{999, 1005, 1300}).Draw(rt, "overLineLen")
		wire.WriteString(strings.Repeat("L", overLen) + "\r\n")
		expectEndCode = 554
		overlongLine = true
	case 3:
		chunk := strings.Repeat("B", 120)
		written := 0
		for written <= m.model.maxSize {
			wire.WriteString(chunk + "\r\n")
			written += len(chunk) + 2
		}
		expectEndCode = 552
	default:
		canary := m.freshCanary("msg")
		candidates := []string{
			"Subject: rapid test",
			"",
			"body token " + canary,
			".stuffed",
			"..double",
		}
		for _, l := range candidates {
			if unstuffed.Len()+len(l)+2 <= m.model.maxSize {
				appendDataLine(l)
			}
		}
	}
	wire.WriteString(".\r\n")

	vetoEnd := false
	if expectEndCode == 250 && rapid.IntRange(0, 4).Draw(rt, "vetoDataEnd") == 0 {
		vetoEnd = true
		expectEndCode = rapid.SampledFrom([]int{451, 550}).Draw(rt, "dataVetoCode")
		m.vetoMu.Lock()
		m.nextVeto = vetoDataEnd
		m.vetoCode = expectEndCode
		m.vetoMu.Unlock()
	}

	m.expectCode(rt, "DATA", 354)
	m.refreshDeadline()
	if _, err := io.WriteString(m.conn, wire.String()); err != nil {
		rt.Fatalf("write DATA body: %v", err)
	}
	gotCode, msg, err := m.tp.ReadResponse(0)
	if err != nil || gotCode != expectEndCode {
		rt.Fatalf("StageDataEnd = (%d %q, %v), want %d", gotCode, msg, err, expectEndCode)
	}

	if overlongLine {
		m.model.quarantined = true
	}
	if expectEndCode == 250 && !vetoEnd {
		m.model.nextSeq++
		m.model.committed = append(m.model.committed, expectedMessage{
			seq:        m.model.nextSeq,
			connID:     m.model.connID,
			helo:       m.model.helo,
			esmtp:      m.model.esmtp,
			authUser:   m.model.authedUser,
			tlsActive:  m.model.tlsActive,
			from:       m.model.from,
			mailParams: slices.Clone(m.model.mailParams),
			to:         slices.Clone(m.model.rcpts),
			data:       []byte(unstuffed.String()),
		})
	}
	m.resetModelTx()
}

func (m *smtpSessionMachine) Bdat(rt *rapid.T) {
	if rapid.IntRange(0, 12).Draw(rt, "bdatBadSyntax") == 0 {
		bad := rapid.SampledFrom([]string{"BDAT", "BDAT -1", "BDAT 5 EXTRA", "BDAT 5\tLAST"}).Draw(rt, "badBdatCmd")
		if !m.model.tlsActive && m.model.requireTLS {
			m.expectCode(rt, bad, 530)
		} else {
			m.expectCode(rt, bad, 501)
		}
		m.model.quarantined = true
		return
	}

	sendChunk := func(payload string, last bool, want int) {
		cmd := fmt.Sprintf("BDAT %d", len(payload))
		if last {
			cmd += " LAST"
		}
		m.refreshDeadline()
		if _, err := io.WriteString(m.conn, cmd+"\r\n"+payload); err != nil {
			rt.Fatalf("write %q: %v", cmd, err)
		}
		got, msg, err := m.tp.ReadResponse(0)
		if err != nil || got != want {
			rt.Fatalf("%q -> (%d %q, %v), want %d", cmd, got, msg, err, want)
		}
	}

	switch {
	case !m.model.tlsActive && m.model.requireTLS:
		sendChunk(m.freshCanary("bdatpre"), true, 530)
		return
	case m.model.phase != phaseRcpt || !m.model.esmtp:
		sendChunk(m.freshCanary("bdatseq"), true, 503)
		return
	}

	kind := rapid.IntRange(0, 3).Draw(rt, "bdatKind")
	if kind == 2 && m.model.maxSize > 64<<10 {
		kind = 1
	}

	switch kind {
	case 0:
		sendChunk("", true, 250)
		m.model.nextSeq++
		m.model.committed = append(m.model.committed, expectedMessage{
			seq:        m.model.nextSeq,
			connID:     m.model.connID,
			helo:       m.model.helo,
			esmtp:      m.model.esmtp,
			authUser:   m.model.authedUser,
			tlsActive:  m.model.tlsActive,
			from:       m.model.from,
			mailParams: slices.Clone(m.model.mailParams),
			to:         slices.Clone(m.model.rcpts),
			data:       nil,
		})
		m.resetModelTx()

	case 2:
		over := strings.Repeat("B", m.model.maxSize+16)
		sendChunk(over, true, 552)
		m.resetModelTx()

	default:
		canary := m.freshCanary("bdatbody")
		nChunks := rapid.IntRange(1, 3).Draw(rt, "nBdatChunks")
		var full bytes.Buffer
		chunks := make([]string, 0, nChunks)
		for i := range nChunks {
			piece := rapid.SampledFrom([]string{
				"",
				"..raw-dot\r\n.\r\n",
				"bare\nlf-allowed\n",
				"Subject: " + canary + "\r\n\r\n",
			}).Draw(rt, fmt.Sprintf("bdatPiece_%d", i))
			if full.Len()+len(piece) > m.model.maxSize {
				piece = ""
			}
			full.WriteString(piece)
			chunks = append(chunks, piece)
		}
		for i := 0; i < len(chunks)-1; i++ {
			sendChunk(chunks[i], false, 250)
		}
		expectEnd := 250
		vetoEnd := false
		if rapid.IntRange(0, 4).Draw(rt, "vetoBdatEnd") == 0 {
			vetoEnd = true
			expectEnd = rapid.SampledFrom([]int{451, 550}).Draw(rt, "bdatVetoCode")
			m.vetoMu.Lock()
			m.nextVeto = vetoDataEnd
			m.vetoCode = expectEnd
			m.vetoMu.Unlock()
		}
		sendChunk(chunks[len(chunks)-1], true, expectEnd)
		if expectEnd == 250 && !vetoEnd {
			m.model.nextSeq++
			var data []byte
			if full.Len() > 0 {
				data = append([]byte(nil), full.Bytes()...)
			}
			m.model.committed = append(m.model.committed, expectedMessage{
				seq:        m.model.nextSeq,
				connID:     m.model.connID,
				helo:       m.model.helo,
				esmtp:      m.model.esmtp,
				authUser:   m.model.authedUser,
				tlsActive:  m.model.tlsActive,
				from:       m.model.from,
				mailParams: slices.Clone(m.model.mailParams),
				to:         slices.Clone(m.model.rcpts),
				data:       data,
			})
		}
		m.resetModelTx()
	}
}

func (m *smtpSessionMachine) RsetNoopAndAuxVerbs(rt *rapid.T) {
	switch rapid.IntRange(0, 4).Draw(rt, "auxKind") {
	case 0:
		if rapid.IntRange(0, 6).Draw(rt, "rsetBadArg") == 0 {
			m.expectCode(rt, "RSET unexpected", 501)
			return
		}
		m.expectCode(rt, "RSET", 250)
		m.resetModelTx()

	case 1:
		line := "NOOP"
		if m.model.quarantined {
			line = "NOOP " + m.freshCanary("postquarantine")
		}
		m.expectCode(rt, line, 250)

	case 2:
		want := 252
		line := "VRFY user@example.com"
		if rapid.IntRange(0, 4).Draw(rt, "vrfyEmpty") == 0 {
			line = "VRFY"
			want = 501
		}
		if !m.model.tlsActive && m.model.requireTLS {
			want = 530
		}
		m.expectCode(rt, line, want)

	case 3:
		want := 214
		if !m.model.tlsActive && m.model.requireTLS {
			want = 530
		}
		m.expectCode(rt, "HELP", want)

	case 4:
		verb := rapid.SampledFrom([]string{"EXPN", "TURN", "ETRN", "SEND", "SOML", "SAML"}).Draw(rt, "unimplVerb")
		canary := m.freshCanary("unimpl")
		m.expectCode(rt, verb+" "+canary, 502)
	}
}

func (m *smtpSessionMachine) TriggerQuarantineAndProbeCanary(rt *rapid.T) {
	trigger := rapid.IntRange(0, 3).Draw(rt, "quarantineTrigger")
	switch trigger {
	case 0:
		raw := rapid.SampledFrom([]string{" DATA", "\tDATA", "DATA\t"}).Draw(rt, "malformedData")
		m.expectCode(rt, raw, 500)
	case 1:
		raw := rapid.SampledFrom([]string{" AUTH\t", " AUTH LOGIN", "AUTHX"}).Draw(rt, "malformedAuth")
		m.expectCode(rt, raw, 500)
	case 2:
		overLen := rapid.SampledFrom([]int{520, 1200}).Draw(rt, "overCmdLen")
		m.expectCode(rt, "NOOP "+strings.Repeat("Q", overLen), 500)
	case 3:
		raw := rapid.SampledFrom([]string{" BDAT", "BDAT\t", "bdatX"}).Draw(rt, "malformedBdat")
		m.expectCode(rt, raw, 500)
	}
	m.model.quarantined = true
	probeCanary := m.freshCanary("quarantineprobe")
	m.expectCode(rt, "NOOP "+probeCanary, 250)
}

func (m *smtpSessionMachine) ServerReset(rt *rapid.T) {
	m.srv.Reset()
	m.model.committed = nil
	if got := m.srv.Count(); got != 0 {
		rt.Fatalf("Count() after Reset() = %d, want 0", got)
	}
}

func (m *smtpSessionMachine) QuitAndReconnect(rt *rapid.T) {
	m.expectCode(rt, "QUIT", 221)
	m.openConn(rt)
}

func (m *smtpSessionMachine) Check(rt *rapid.T) {
	if got, want := m.srv.Count(), len(m.model.committed); got != want {
		rt.Fatalf("srv.Count() = %d, want %d", got, want)
	}
	msgs := m.srv.Messages()
	if len(msgs) != len(m.model.committed) {
		rt.Fatalf("len(srv.Messages()) = %d, want %d", len(msgs), len(m.model.committed))
	}
	for i, want := range m.model.committed {
		got := msgs[i]
		if i > 0 && got.Seq <= msgs[i-1].Seq {
			rt.Fatalf("non-monotonic Seq at %d: %d <= %d", i, got.Seq, msgs[i-1].Seq)
		}
		if got.Seq != want.seq || got.ConnID != want.connID {
			rt.Fatalf("msg[%d] (Seq=%d ConnID=%d), want (Seq=%d ConnID=%d)", i, got.Seq, got.ConnID, want.seq, want.connID)
		}
		if got.Helo != want.helo || got.ESMTP != want.esmtp || got.AuthUser != want.authUser {
			rt.Fatalf("msg[%d] session = (Helo=%q ESMTP=%v AuthUser=%q), want (%q %v %q)",
				i, got.Helo, got.ESMTP, got.AuthUser, want.helo, want.esmtp, want.authUser)
		}
		if (got.TLS != nil) != want.tlsActive {
			rt.Fatalf("msg[%d] TLS != nil is %v, want %v", i, got.TLS != nil, want.tlsActive)
		}
		if got.From != want.from || !slices.Equal(got.MailParams, want.mailParams) || !slices.Equal(got.To, want.to) {
			rt.Fatalf("msg[%d] envelope = (From=%q Params=%q To=%q), want (%q %q %q)",
				i, got.From, got.MailParams, got.To, want.from, want.mailParams, want.to)
		}
		if !bytes.Equal(got.Data, want.data) {
			rt.Fatalf("msg[%d] Data = %q, want %q", i, got.Data, want.data)
		}
	}

	m.exMu.Lock()
	exSnap := append([]string(nil), m.authExchanges...)
	m.exMu.Unlock()
	for _, exLine := range exSnap {
		for _, secret := range m.allForbidden {
			if strings.Contains(exLine, secret) {
				rt.Fatalf("secret canary %q leaked in AUTH Exchange: %q", secret, exLine)
			}
		}
	}
}

func hasLineInReply(msg, target string) bool {
	for l := range strings.SplitSeq(msg, "\n") {
		if l == target {
			return true
		}
	}
	return false
}

func hasPrefixLineInReply(msg, prefix string) bool {
	for l := range strings.SplitSeq(msg, "\n") {
		if strings.HasPrefix(l, prefix) {
			return true
		}
	}
	return false
}

func runSMTPSessionProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newPipeSMTPSessionMachine(rt, useSkip)
			defer m.teardown(rt)
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

func TestRapidSMTPSessionStateMachine(t *testing.T) {
	t.Run("SyncTestPipeStateMachine", func(t *testing.T) {
		rapid.Check(t, runSMTPSessionProp(true))
	})

	t.Run("TranscriptRedactionAndQuarantine", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			m := newLoopbackTranscriptMachine(t, rt)
			defer m.teardown(rt)
			rt.Repeat(rapid.StateMachineActions(m))
		})
	})

	t.Run("STARTTLSPipeliningCVE20110411", func(t *testing.T) {
		rapid.Check(t, runSTARTTLSPipeliningProp())
	})
}

func runSTARTTLSPipeliningProp() func(*rapid.T) {
	return func(rt *rapid.T) {
		requireTLS := rapid.Bool().Draw(rt, "requireTLS")
		preGreet := rapid.Bool().Draw(rt, "preGreet")
		smuggledCmd := rapid.SampledFrom([]string{
			"NOOP\r\n",
			"EHLO attacker.example\r\nMAIL FROM:<a@example.com>\r\n",
			"RSET\r\n",
			"X",
		}).Draw(rt, "smuggledCmd")

		rapid.SyncTest(rt, func(rt *rapid.T) {
			ln := wiretest.NewPipeListener()
			srv := smtptest.NewUnstartedServer()
			srv.Listener = ln
			srv.TLS = &tls.Config{}
			srv.SetRequireTLS(requireTLS)

			var mu sync.Mutex
			var verbs []string
			srv.SetOnExchange(func(ex *smtptest.Exchange) {
				if ex.Verb != "" {
					mu.Lock()
					verbs = append(verbs, ex.Verb)
					mu.Unlock()
				}
			})
			srv.Start()
			defer srv.Close()

			conn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
			if err != nil {
				rt.Fatalf("dial: %v", err)
			}
			defer conn.Close()
			tp := textproto.NewConn(conn)
			if code, _, err := tp.ReadResponse(0); err != nil || code != 220 {
				rt.Fatalf("greeting = (%d, %v), want 220", code, err)
			}
			if preGreet {
				if _, err := io.WriteString(conn, "EHLO client.test\r\n"); err != nil {
					rt.Fatalf("write EHLO: %v", err)
				}
				if code, _, err := tp.ReadResponse(0); err != nil || code != 250 {
					rt.Fatalf("EHLO = (%d, %v), want 250", code, err)
				}
			}

			if _, err := io.WriteString(conn, "STARTTLS\r\n"+smuggledCmd); err != nil {
				rt.Fatalf("write pipelined STARTTLS: %v", err)
			}
			code, _, err := tp.ReadResponse(0)
			if err != nil || code != 554 {
				rt.Fatalf("pipelined STARTTLS reply = (%d, %v), want 554", code, err)
			}
			if extra, err := tp.ReadLine(); !errors.Is(err, io.EOF) {
				rt.Fatalf("after 554 read = (%q, %v), want io.EOF", extra, err)
			}

			mu.Lock()
			defer mu.Unlock()
			for _, v := range verbs {
				if v != "EHLO" {
					rt.Fatalf("hook saw unexpected verb %q on pipelined STARTTLS (verbs=%v)", v, verbs)
				}
			}
		})
	}
}

func FuzzRapidSMTPSessionStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runSMTPSessionProp(false)))
}
