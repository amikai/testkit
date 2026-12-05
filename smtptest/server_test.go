package smtptest_test

import (
	"crypto/tls"
	"errors"
	"net"
	"net/smtp"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func TestNetSMTPSendMail(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	body := "Subject: hi\r\n\r\nhello\r\n.dot line\r\n"
	if err := smtp.SendMail(srv.Addr, nil, "a@example.com", []string{"b@example.com", "c@example.com"}, []byte(body)); err != nil {
		t.Fatal(err)
	}
	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	m := msgs[0]
	if string(m.Data) != body {
		t.Fatalf("Data = %q, want %q", m.Data, body)
	}
	if m.From != "a@example.com" || !slices.Equal(m.To, []string{"b@example.com", "c@example.com"}) {
		t.Fatalf("envelope = %q -> %q", m.From, m.To)
	}
	if !slices.Equal(m.MailParams, []string{"BODY=8BITMIME"}) || m.Helo != "localhost" || !m.ESMTP {
		t.Fatalf("session = %+v", m)
	}
}

func TestNetSMTPPlainAuth(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "s3cret")

	bad := smtp.PlainAuth("", "alice", "wrong", "127.0.0.1")
	err := smtp.SendMail(srv.Addr, bad, "a@example.com", []string{"b@example.com"}, []byte("x\r\n"))
	var tpErr *textproto.Error
	if !errors.As(err, &tpErr) || tpErr.Code != 535 {
		t.Fatalf("wrong password err = %v, want 535", err)
	}

	good := smtp.PlainAuth("", "alice", "s3cret", "127.0.0.1")
	if err := smtp.SendMail(srv.Addr, good, "a@example.com", []string{"b@example.com"}, []byte("x\r\n")); err != nil {
		t.Fatal(err)
	}
	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if msgs[0].AuthUser != "alice" {
		t.Fatalf("AuthUser = %q", msgs[0].AuthUser)
	}
}

func TestNetSMTPCRAMMD5Auth(t *testing.T) {
	skipCRAMMD5UnderFIPS(t)
	srv := smtptest.NewTestServer(t)
	srv.SetUser("bob", "hunter2")
	auth := smtp.CRAMMD5Auth("bob", "hunter2")
	if err := smtp.SendMail(srv.Addr, auth, "bob@example.com", []string{"c@example.com"}, []byte("x\r\n")); err != nil {
		t.Fatal(err)
	}
	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if msgs[0].AuthUser != "bob" {
		t.Fatalf("AuthUser = %q", msgs[0].AuthUser)
	}
}

func deliver(t *testing.T, c *smtp.Client, from, to, body string) {
	t.Helper()
	if err := c.Mail(from); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt(to); err != nil {
		t.Fatal(err)
	}
	wc, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wc.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNetSMTPStartTLS(t *testing.T) {
	srv := smtptest.NewTestSTARTTLSServer(t)
	c, err := smtp.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); !ok {
		t.Fatal("STARTTLS not advertised")
	}
	if err := c.StartTLS(srv.ClientTLSConfig()); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Extension("STARTTLS"); ok {
		t.Fatal("STARTTLS advertised again after the upgrade")
	}
	deliver(t, c, "a@example.com", "b@example.com", "over tls\r\n")
	if err := c.Quit(); err != nil {
		t.Fatal(err)
	}

	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if st := msgs[0].TLS; st == nil || !st.HandshakeComplete {
		t.Fatalf("Message.TLS = %+v", st)
	}
}

func TestNetSMTPImplicitTLS(t *testing.T) {
	srv := smtptest.NewTestTLSServer(t)
	srv.SetUser("alice", "s3cret")
	conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	c, err := smtp.NewClient(conn, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(smtp.PlainAuth("", "alice", "s3cret", "localhost")); err != nil {
		t.Fatal(err)
	}
	deliver(t, c, "a@example.com", "b@example.com", "smtps\r\n")
	if err := c.Quit(); err != nil {
		t.Fatal(err)
	}

	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if msgs[0].TLS == nil || msgs[0].AuthUser != "alice" {
		t.Fatalf("TLS=%v AuthUser=%q", msgs[0].TLS != nil, msgs[0].AuthUser)
	}
}

func TestMessageTLSSnapshotIsDetached(t *testing.T) {
	srv := smtptest.NewTestTLSServer(t)
	sendOverTLS := func() {
		t.Helper()
		conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
		if err != nil {
			t.Fatalf("verified TLS dial: %v", err)
		}
		c, err := smtp.NewClient(conn, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		deliver(t, c, "a@example.com", "b@example.com", "x\r\n")
	}
	sendOverTLS()
	if _, err := srv.Wait(waitCtx(t), 1); err != nil {
		t.Fatal(err)
	}

	want := srv.Certificate().Raw
	local := srv.Messages()[0].TLS.LocalCertificate
	if len(local) != 1 || !slices.Equal(local[0], want) {
		t.Fatalf("LocalCertificate does not hold the server certificate")
	}
	clear(local[0])
	local[0] = nil

	if got := srv.Messages()[0].TLS.LocalCertificate; len(got) != 1 || !slices.Equal(got[0], want) {
		t.Fatal("mutating a snapshot's LocalCertificate changed later snapshots")
	}
	sendOverTLS()
}

func TestHookGreetingReject(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Stage == smtptest.StageGreeting {
			ex.Respond(554, "5.3.2 No service")
		}
	})
	w := dialWire(t, srv)
	if msg := w.expect(554); msg != "5.3.2 No service" {
		t.Fatalf("greeting = %q", msg)
	}
	w.expectClosed()
}

func TestHookRejectOneRecipient(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "RCPT" && strings.Contains(ex.Arg, "bad@") {
			ex.Respond(550, "5.1.1 No such user")
		}
	})
	c, err := smtp.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Mail("a@example.com"); err != nil {
		t.Fatal(err)
	}
	var tpErr *textproto.Error
	if err := c.Rcpt("bad@example.com"); !errors.As(err, &tpErr) || tpErr.Code != 550 {
		t.Fatalf("Rcpt(bad) = %v, want 550", err)
	}
	finishTransaction(t, c, "good@example.com", "x\r\n")

	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(msgs[0].To, []string{"good@example.com"}) {
		t.Fatalf("To = %q", msgs[0].To)
	}
}

func finishTransaction(t *testing.T, c *smtp.Client, to, body string) {
	t.Helper()
	if err := c.Rcpt(to); err != nil {
		t.Fatal(err)
	}
	wc, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wc.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHookDataEndTempFail(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	var mu sync.Mutex
	var seen *smtptest.Exchange
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Stage == smtptest.StageDataEnd {
			mu.Lock()
			cp := *ex
			seen = &cp
			mu.Unlock()
			ex.Respond(451, "4.3.0 Try again later")
		}
	})
	w := greet(t, srv)
	w.sendMessage("a@example.com", "b@example.com", "Subject: x\r\n\r\nbody\r\n.\r\n", 451)
	w.cmd("RCPT TO:<b@example.com>", 503)
	if srv.Count() != 0 {
		t.Fatalf("Count = %d after 451, want 0", srv.Count())
	}

	mu.Lock()
	defer mu.Unlock()
	if seen == nil || string(seen.Data) != "Subject: x\r\n\r\nbody\r\n" {
		t.Fatalf("DataEnd exchange = %+v", seen)
	}
	if seen.Reply.Code != 250 || seen.From != "a@example.com" || !slices.Equal(seen.To, []string{"b@example.com"}) || seen.Helo != "client.test" {
		t.Fatalf("DataEnd snapshot = %+v", seen)
	}
}

func TestHookVetoKeepsState(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "MAIL" && strings.Contains(ex.Arg, "busy@") {
			ex.Respond(451, "4.7.1 Greylisted")
		}
	})
	w := greet(t, srv)
	w.cmd("MAIL FROM:<busy@example.com>", 451)
	w.cmd("RCPT TO:<b@example.com>", 503)
	w.cmd("MAIL FROM:<ok@example.com>", 250)
}

func TestHookConnectionFaults(t *testing.T) {
	cases := map[string]struct {
		hook  func(*smtptest.Exchange)
		line  string
		reply int
		raw   string
	}{
		"421Closes": {
			hook:  func(ex *smtptest.Exchange) { ex.Respond(421, "4.3.2 Shutting down") },
			line:  "NOOP",
			reply: 421,
		},
		"Disconnect": {
			hook: func(ex *smtptest.Exchange) { ex.Disconnect() },
			line: "NOOP",
		},
		"SendRaw": {
			hook: func(ex *smtptest.Exchange) { ex.SendRaw([]byte("250-unterminated\r\n")) },
			line: "NOOP",
			raw:  "250-unterminated",
		},
		"LastActionWins": {
			hook: func(ex *smtptest.Exchange) {
				ex.Disconnect()
				ex.Respond(421)
			},
			line:  "NOOP",
			reply: 421,
		},
		"PositiveMismatch": {
			hook:  func(ex *smtptest.Exchange) { ex.Respond(354) },
			line:  "NOOP",
			reply: 354,
		},
		"PositiveOnFailedValidation": {
			hook:  func(ex *smtptest.Exchange) { ex.Respond(250) },
			line:  "DATA",
			reply: 250,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			w := greet(t, srv)
			srv.SetOnExchange(tc.hook)
			w.send(tc.line + "\r\n")
			switch {
			case tc.reply != 0:
				w.expect(tc.reply)
			case tc.raw != "":
				if got, err := w.tp.ReadLine(); err != nil || got != tc.raw {
					t.Fatalf("raw = (%q, %v), want %q", got, err, tc.raw)
				}
			}
			w.expectClosed()
		})
	}
}

func TestHookMultilineReply(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "HELP" {
			ex.Respond(214, "first", "second")
		}
	})
	w := greet(t, srv)
	if msg := w.cmd("HELP", 214); msg != "first\nsecond" {
		t.Fatalf("HELP = %q", msg)
	}
}

func TestHookInvalidReplyReported(t *testing.T) {
	ft := newFakeTB(t)
	srv := smtptest.NewTestServer(ft)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "NOOP" {
			ex.Respond(99)
		}
	})
	w := greet(t, srv)
	w.send("NOOP\r\n")
	w.expectClosed()
	if !ft.hasError("invalid reply code 99") {
		t.Fatalf("errors = %q", ft.errors)
	}
}

func TestHookPanicReported(t *testing.T) {
	ft := newFakeTB(t)
	srv := smtptest.NewTestServer(ft)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "NOOP" {
			panic("boom")
		}
	})
	w := greet(t, srv)
	w.send("NOOP\r\n")
	w.expectClosed()
	if !ft.hasError("panic in OnExchange: boom") {
		t.Fatalf("errors = %q", ft.errors)
	}

	w = greet(t, srv)
	w.cmd("RSET", 250)
}

func TestHookAuthRedactionAndStageAuth(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "s3cret")
	var mu sync.Mutex
	var got []smtptest.Exchange
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		mu.Lock()
		got = append(got, *ex)
		mu.Unlock()
		if ex.Stage == smtptest.StageAuth && ex.AuthUser == "" && ex.Reply.Code == 334 {
			ex.Respond(454, "4.7.0 Temporary authentication failure")
		}
	})
	w := greet(t, srv)
	ir := b64("\x00alice\x00s3cret")
	w.cmd("AUTH LOGIN", 334)
	w.cmd(b64("alice"), 454)
	w.cmd("NOOP", 250)
	w.cmd("auth plain "+ir, 235)

	mu.Lock()
	defer mu.Unlock()
	var lines []string
	for _, ex := range got {
		lines = append(lines, ex.Stage.String()+"|"+ex.Verb+"|"+ex.Arg+"|"+ex.Line)
		if strings.Contains(ex.Line, ir) || strings.Contains(ex.Arg, ir) || strings.Contains(ex.Line, b64("alice")) {
			t.Fatalf("credential leaked in %+v", ex)
		}
	}
	want := []string{
		"Greeting|||",
		"Command|EHLO|client.test|EHLO client.test",
		"Command|AUTH|LOGIN|AUTH LOGIN",
		"Auth|AUTH|<redacted>|<redacted>",
		"Command|NOOP||NOOP",
		"Command|AUTH|plain <redacted>|auth plain <redacted>",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("exchanges:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestHookAuthRedactionSeparators(t *testing.T) {
	const secret = "AHUAcA=="
	cases := map[string]struct {
		line       string
		beforeEHLO bool
		want       int
		wantVerb   string
		wantArg    string
	}{
		"TabSeparator":       {line: "AUTH PLAIN\t" + secret, want: 535, wantVerb: "AUTH", wantArg: "PLAIN <redacted>"},
		"SpaceThenTab":       {line: "AUTH PLAIN \t" + secret, want: 535, wantVerb: "AUTH", wantArg: "PLAIN <redacted>"},
		"TabAfterVerb":       {line: "AUTH\tPLAIN\t" + secret, want: 535, wantVerb: "AUTH", wantArg: "PLAIN <redacted>"},
		"VerticalTabs":       {line: "AUTH\vPLAIN\v" + secret, want: 535, wantVerb: "AUTH", wantArg: "PLAIN <redacted>"},
		"TrailingArgs":       {line: "AUTH PLAIN " + secret + "\textra", want: 501, wantVerb: "AUTH", wantArg: "PLAIN <redacted>"},
		"RejectedBeforeEHLO": {line: "AUTH PLAIN\t" + secret, beforeEHLO: true, want: 503, wantVerb: "AUTH", wantArg: "PLAIN <redacted>"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			srv.SetUser("alice", "s3cret")
			var mu sync.Mutex
			var got []smtptest.Exchange
			srv.SetOnExchange(func(ex *smtptest.Exchange) {
				mu.Lock()
				got = append(got, *ex)
				mu.Unlock()
			})
			w := dialWire(t, srv)
			w.expect(220)
			if !tc.beforeEHLO {
				w.cmd("EHLO client.test", 250)
			}
			w.cmd(tc.line, tc.want)

			mu.Lock()
			defer mu.Unlock()
			last := got[len(got)-1]
			if strings.Contains(last.Verb+last.Arg+last.Line, secret) {
				t.Fatalf("payload leaked: Verb=%q Arg=%q Line=%q", last.Verb, last.Arg, last.Line)
			}
			if last.Verb != tc.wantVerb || last.Arg != tc.wantArg || last.Line != "AUTH "+tc.wantArg {
				t.Fatalf("Verb=%q Arg=%q Line=%q, want %q %q", last.Verb, last.Arg, last.Line, tc.wantVerb, tc.wantArg)
			}
		})
	}
}

func TestExchangeSeqAndConnID(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	var mu sync.Mutex
	var seqs []int
	connIDs := map[int]bool{}
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		mu.Lock()
		seqs = append(seqs, ex.Seq)
		connIDs[ex.ConnID] = true
		mu.Unlock()
	})
	const conns, exchangesPerConn = 2, 7 // greeting, EHLO, MAIL, RCPT, DATA, DataEnd, QUIT
	for range conns {
		w := greet(t, srv)
		w.sendMessage("a@example.com", "b@example.com", "x\r\n.\r\n", 250)
		w.cmd("QUIT", 221)
	}
	msgs, err := srv.Wait(waitCtx(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	if msgs[0].ConnID != 1 || msgs[1].ConnID != 2 || msgs[0].Seq != 1 || msgs[1].Seq != 2 {
		t.Fatalf("messages = (seq %d conn %d), (seq %d conn %d)", msgs[0].Seq, msgs[0].ConnID, msgs[1].Seq, msgs[1].ConnID)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seqs) != conns*exchangesPerConn || !connIDs[1] || !connIDs[2] {
		t.Fatalf("seqs = %v conns = %v", seqs, connIDs)
	}
	for i, s := range seqs {
		if s != i+1 {
			t.Fatalf("seqs = %v, want 1..%d", seqs, conns*exchangesPerConn)
		}
	}
}

func TestWaitResetAndClose(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	send := func(subject string) {
		t.Helper()
		body := "Subject: " + subject + "\r\n\r\nx\r\n"
		if err := smtp.SendMail(srv.Addr, nil, "a@example.com", []string{"b@example.com"}, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	waitDone := make(chan error, 1)
	go func() {
		_, err := srv.Wait(waitCtx(t), 1)
		waitDone <- err
	}()
	send("first")
	if err := <-waitDone; err != nil {
		t.Fatal(err)
	}

	msgs := srv.Messages()
	msgs[0].Data[0] = 'X'
	msgs[0].To[0] = "mutated"
	if again := srv.Messages(); again[0].Data[0] != 'S' || again[0].To[0] != "b@example.com" {
		t.Fatal("Messages returned an aliased copy")
	}

	srv.Reset()
	if srv.Count() != 0 {
		t.Fatalf("Count after Reset = %d", srv.Count())
	}
	send("second")
	m, err := srv.WaitFor(waitCtx(t), func(m smtptest.Message) bool {
		return strings.Contains(string(m.Data), "Subject: second")
	})
	if err != nil || m.Seq != 2 {
		t.Fatalf("WaitFor after Reset = (seq %d, %v)", m.Seq, err)
	}

	closeErr := make(chan error, 2)
	go func() {
		_, err := srv.Wait(t.Context(), 5)
		closeErr <- err
	}()
	go func() {
		_, err := srv.WaitFor(t.Context(), func(smtptest.Message) bool { return false })
		closeErr <- err
	}()
	srv.Close()
	for range 2 {
		if err := <-closeErr; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("wait on Close = %v, want net.ErrClosed", err)
		}
	}
}

func TestCloseIdempotentAndConcurrent(t *testing.T) {
	smtptest.NewUnstartedServer().Close()

	srv := smtptest.NewServer()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(srv.Close)
	}
	wg.Wait()
	srv.Close()
	if _, err := net.Dial("tcp", srv.Addr); err == nil {
		t.Fatal("listener still accepting after Close")
	}
}

func TestCloseInterruptsDelay(t *testing.T) {
	srv := smtptest.NewServer()
	entered := make(chan struct{})
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		ex.Delay = time.Hour
		close(entered)
	})
	w := dialWire(t, srv)
	<-entered
	start := time.Now()
	srv.Close()
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Close took %v", d)
	}
	w.expectClosed()
}

func TestStartPanics(t *testing.T) {
	cases := map[string]func(*smtptest.Server){
		"NegativeMaxMessageSize": func(s *smtptest.Server) { s.MaxMessageSize = -1 },
		"HostnameWithSpace":      func(s *smtptest.Server) { s.Hostname = "bad host" },
		"HostnameNonASCII":       func(s *smtptest.Server) { s.Hostname = "héllo.test" },
		"AlreadyStarted":         func(s *smtptest.Server) { s.Start() },
		"AlreadyClosed":          func(s *smtptest.Server) { s.Close() },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			s := smtptest.NewUnstartedServer()
			t.Cleanup(s.Close)
			setup(s)
			defer func() {
				if recover() == nil {
					t.Fatal("Start did not panic")
				}
			}()
			s.Start()
		})
	}
}

func TestCertificateOnlyForGeneratedTLS(t *testing.T) {
	if c := smtptest.NewTestServer(t).ClientTLSConfig(); c != nil {
		t.Fatal("plaintext server returned a ClientTLSConfig")
	}
	srv := smtptest.NewTestTLSServer(t)
	cert := srv.Certificate()
	if cert == nil || cert.VerifyHostname("127.0.0.1") != nil || cert.VerifyHostname("localhost") != nil {
		t.Fatalf("Certificate = %v", cert)
	}
}

type unhashableConn struct {
	net.Conn
	_ []byte
}

type unhashableListener struct{ *wiretest.PipeListener }

func (l unhashableListener) Accept() (net.Conn, error) {
	c, err := l.PipeListener.Accept()
	if err != nil {
		return nil, err
	}
	return unhashableConn{Conn: c}, nil
}

func TestListenerWithUnhashableConn(t *testing.T) {
	ln := wiretest.NewPipeListener()
	srv := smtptest.NewUnstartedServer()
	srv.Listener = unhashableListener{ln}
	srv.Start()
	t.Cleanup(srv.Close)

	conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	w := newWire(t, conn)
	w.expect(220)
	w.cmd("NOOP", 250)
}
