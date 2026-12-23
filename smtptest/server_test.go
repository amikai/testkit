package smtptest_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log"
	"math/big"
	"net"
	"net/smtp"
	"net/textproto"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
	if !slices.Equal(m.MailParams, []string{"BODY=8BITMIME", "SMTPUTF8"}) || m.Helo != "localhost" || !m.ESMTP {
		t.Fatalf("session = %+v", m)
	}
}

func TestNetSMTPSendMailUTF8(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	const (
		from = "寄件者@例子.測試"
		to   = "收件者@例子.測試"
		body = "Subject: UTF-8 測試\r\n\r\n你好，世界\r\n"
	)
	if err := smtp.SendMail(srv.Addr, nil, from, []string{to}, []byte(body)); err != nil {
		t.Fatal(err)
	}
	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	m := msgs[0]
	if m.From != from || !slices.Equal(m.To, []string{to}) || string(m.Data) != body {
		t.Fatalf("UTF-8 message = %+v", m)
	}
	if !slices.Equal(m.MailParams, []string{"BODY=8BITMIME", "SMTPUTF8"}) {
		t.Fatalf("MailParams = %q", m.MailParams)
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
	host, _, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.ClientTLSConfig().ServerName; got != host {
		t.Fatalf("ClientTLSConfig().ServerName = %q, want %q", got, host)
	}

	customCert, _ := makeSelfSignedCert(t)
	for name, cfg := range map[string]*tls.Config{
		"Certificates": {Certificates: []tls.Certificate{customCert}},
		"GetCertificate": {GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &customCert, nil
		}},
		"GetConfigForClient": {GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{Certificates: []tls.Certificate{customCert}}, nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s := smtptest.NewUnstartedServer()
			s.Listener = wiretest.NewPipeListener()
			s.TLS = cfg
			s.StartTLS()
			defer s.Close()
			if s.Certificate() != nil || s.ClientTLSConfig() != nil {
				t.Fatalf("caller-supplied %s produced generated Certificate/ClientTLSConfig", name)
			}
		})
	}
}

func makeSelfSignedCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2084, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, leaf
}

func TestMTLSMessagePeerCertsSnapshotDetached(t *testing.T) {
	srvCert, srvLeaf := makeSelfSignedCert(t)
	cliCert, cliLeaf := makeSelfSignedCert(t)

	clientCAPool := x509.NewCertPool()
	clientCAPool.AddCert(cliLeaf)
	serverRootPool := x509.NewCertPool()
	serverRootPool.AddCert(srvLeaf)

	ln := wiretest.NewPipeListener()
	srv := smtptest.NewUnstartedServer()
	srv.Listener = ln
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    clientCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	defer srv.Close()

	raw, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		RootCAs:      serverRootPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{cliCert},
	})
	c, err := smtp.NewClient(tc, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, c, "a@example.com", "b@example.com", "mtls\r\n")
	_ = c.Quit()

	snap := srv.Messages()
	if len(snap) != 1 || len(snap[0].TLS.PeerCertificates) == 0 || len(snap[0].TLS.VerifiedChains) == 0 {
		t.Fatalf("missing mTLS PeerCertificates/VerifiedChains: %+v", snap)
	}
	snap[0].TLS.PeerCertificates[0] = nil
	snap[0].TLS.VerifiedChains[0][0] = nil

	again := srv.Messages()
	if again[0].TLS.PeerCertificates[0] == nil || again[0].TLS.VerifiedChains[0][0] == nil {
		t.Fatal("mutating PeerCertificates/VerifiedChains mutated later snapshots")
	}
}

func TestHookReplyBoundariesGenericTextAndExchangeTLS(t *testing.T) {
	t.Run("ValidBoundariesAndGenericText", func(t *testing.T) {
		for _, tc := range []struct {
			code       int
			wantText   string
			wantCloses bool
		}{
			{200, "OK", true},
			{354, "Continue", true},
			{451, "Temporary failure", false},
			{599, "Permanent failure", false},
		} {
			srv := smtptest.NewTestServer(t)
			srv.SetOnExchange(func(ex *smtptest.Exchange) {
				if ex.Verb == "NOOP" {
					ex.Respond(tc.code)
				}
			})
			w := greet(t, srv)
			if got := w.cmd("NOOP", tc.code); got != tc.wantText {
				t.Fatalf("Respond(%d) text = %q, want %q", tc.code, got, tc.wantText)
			}
			if tc.wantCloses {
				w.expectClosed()
			} else {
				w.cmd("RSET", 250)
			}
		}
	})

	t.Run("InvalidBoundaries", func(t *testing.T) {
		for _, tc := range []struct {
			fn      func(*smtptest.Exchange)
			wantErr string
		}{
			{func(ex *smtptest.Exchange) { ex.Respond(199) }, "invalid reply code 199"},
			{func(ex *smtptest.Exchange) { ex.Respond(600) }, "invalid reply code 600"},
			{func(ex *smtptest.Exchange) { ex.Respond(250, "bad\nline") }, "contains CR or LF"},
		} {
			ft := newFakeTB(t)
			srv := smtptest.NewTestServer(ft)
			srv.SetOnExchange(func(ex *smtptest.Exchange) {
				if ex.Verb == "NOOP" {
					tc.fn(ex)
				}
			})
			w := greet(t, srv)
			w.send("NOOP\r\n")
			w.expectClosed()
			srv.Close()
			if !ft.hasError(tc.wantErr) {
				t.Fatalf("missing validation error %q on fakeTB", tc.wantErr)
			}
		}
	})

	t.Run("ExchangeTLSAcrossSTARTTLS", func(t *testing.T) {
		srv := smtptest.NewTestSTARTTLSServer(t)
		var mu sync.Mutex
		var tlsFlags []bool
		srv.SetOnExchange(func(ex *smtptest.Exchange) {
			mu.Lock()
			tlsFlags = append(tlsFlags, ex.TLS != nil)
			mu.Unlock()
		})
		w := greet(t, srv)
		w.cmd("STARTTLS", 220)
		w.startTLS(srv.ClientTLSConfig())
		w.cmd("EHLO secure.test", 250)
		w.cmd("QUIT", 221)

		mu.Lock()
		defer mu.Unlock()
		want := []bool{false, false, false, true, true}
		if !slices.Equal(tlsFlags, want) {
			t.Fatalf("Exchange.TLS sequence = %v, want %v", tlsFlags, want)
		}
	})

	t.Run("RequireTLSStartupField", func(t *testing.T) {
		srv := smtptest.NewUnstartedServer()
		srv.TLS = &tls.Config{}
		srv.RequireTLS = true
		srv.Start()
		t.Cleanup(srv.Close)

		w := greet(t, srv)
		w.cmd("MAIL FROM:<a@example.com>", 530)
		w.cmd("STARTTLS", 220)
		w.startTLS(srv.ClientTLSConfig())
		w.cmd("EHLO secure.test", 250)
		w.cmd("MAIL FROM:<a@example.com>", 250)
		w.cmd("QUIT", 221)

		// Pre-Start SetRequireTLS(false) must override RequireTLS = true.
		srv2 := smtptest.NewUnstartedServer()
		srv2.RequireTLS = true
		srv2.SetRequireTLS(false)
		srv2.Start()
		t.Cleanup(srv2.Close)

		w2 := greet(t, srv2)
		w2.cmd("MAIL FROM:<a@example.com>", 250)
		w2.cmd("QUIT", 221)
	})
}

func TestWaitAndWaitForEdgeCases(t *testing.T) {
	t.Run("ZeroValueServerAndWaitCancellation", func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := &smtptest.Server{Listener: ln}
		preCtx, preCancel := context.WithCancel(t.Context())
		preCancel()
		if msgs, err := srv.Wait(preCtx, 1); !errors.Is(err, context.Canceled) || len(msgs) != 0 {
			t.Fatalf("pre-Start Wait = (%v, %v), want (empty, Canceled)", msgs, err)
		}

		srv.Start()
		defer srv.Close()

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		w := newWire(t, conn)
		w.expect(220)
		w.cmd("EHLO client.test", 250)
		w.sendMessage("a@example.com", "b@example.com", "one\r\n.\r\n", 250)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		msgs, err := srv.Wait(ctx, 2)
		if !errors.Is(err, context.Canceled) || len(msgs) != 1 {
			t.Fatalf("Wait(2) on canceled ctx = (len %d, %v), want (1, Canceled)", len(msgs), err)
		}

		ln2 := wiretest.NewPipeListener()
		srv2 := smtptest.NewUnstartedServer()
		srv2.Listener = ln2
		waitErrs := make(chan error, 2)
		ready := make(chan struct{}, 2)
		for range 2 {
			go func() {
				ready <- struct{}{}
				got, err := srv2.Wait(waitCtx(t), 1)
				if err == nil && len(got) != 1 {
					err = errors.New("unexpected message count")
				}
				waitErrs <- err
			}()
		}
		<-ready
		<-ready
		time.Sleep(5 * time.Millisecond)
		srv2.Start()
		defer srv2.Close()

		conn2, err := ln2.DialContext(t.Context(), "tcp", srv2.Addr)
		if err != nil {
			t.Fatal(err)
		}
		w2 := newWire(t, conn2)
		w2.expect(220)
		w2.cmd("EHLO client.test", 250)
		w2.sendMessage("a@example.com", "b@example.com", "wake\r\n.\r\n", 250)
		for range 2 {
			if err := <-waitErrs; err != nil {
				t.Fatalf("concurrent pre-Start Wait failed: %v", err)
			}
		}
	})

	t.Run("WaitForIncrementalBatchesAndConcurrentReset", func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := smtptest.NewUnstartedServer()
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		w := newWire(t, conn)
		w.expect(220)
		w.cmd("EHLO client.test", 250)
		w.sendMessage("first@example.com", "b@example.com", "1\r\n.\r\n", 250)

		firstScanned := make(chan struct{})
		resCh := make(chan smtptest.Message, 1)
		errCh := make(chan error, 1)
		var calls atomic.Int32
		go func() {
			m, err := srv.WaitFor(waitCtx(t), func(m smtptest.Message) bool {
				if calls.Add(1) == 1 {
					close(firstScanned)
				}
				return m.From == ""
			})
			if err != nil {
				errCh <- err
				return
			}
			resCh <- m
		}()

		<-firstScanned
		w.sendMessage("second@example.com", "b@example.com", "2\r\n.\r\n", 250)
		for calls.Load() < 2 {
			time.Sleep(time.Millisecond)
		}
		srv.Reset()
		w.cmd("MAIL FROM:<>", 250)
		w.cmd("RCPT TO:<b@example.com>", 250)
		w.cmd("DATA", 354)
		w.send("bounce\r\n.\r\n")
		w.expect(250)

		select {
		case err := <-errCh:
			t.Fatal(err)
		case got := <-resCh:
			if got.Seq != 3 || got.From != "" || string(got.Data) != "bounce\r\n" {
				t.Fatalf("WaitFor = %+v, want Seq=3 bounce", got)
			}
		}
	})

	t.Run("ConcurrentCloseWaitsForInFlightSession", func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := smtptest.NewUnstartedServer()
		srv.Listener = ln
		inHook := make(chan struct{})
		releaseHook := make(chan struct{})
		var hookDone atomic.Bool
		srv.SetOnExchange(func(ex *smtptest.Exchange) {
			if ex.Stage == smtptest.StageGreeting {
				close(inHook)
				<-releaseHook
				hookDone.Store(true)
			}
		})
		srv.Start()

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		<-inHook

		firstCloseStarted := make(chan struct{})
		go func() {
			close(firstCloseStarted)
			srv.Close()
		}()
		<-firstCloseStarted
		time.Sleep(5 * time.Millisecond)

		secondCloseDone := make(chan bool, 1)
		go func() {
			srv.Close()
			secondCloseDone <- hookDone.Load()
		}()

		select {
		case <-secondCloseDone:
			t.Fatal("second Close returned while OnExchange goroutine was still running")
		case <-time.After(10 * time.Millisecond):
		}
		close(releaseHook)
		if finished := <-secondCloseDone; !finished {
			t.Fatal("second Close returned before hook completed")
		}
	})

	t.Run("AcceptFailureAbortsWaitAndWaitFor", func(t *testing.T) {
		errAccept := errors.New("synthetic accept failure")
		fl := &failingAcceptListener{err: errAccept, addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2525}}
		s2 := smtptest.NewUnstartedServer()
		s2.Listener = fl
		s2.Start()
		defer s2.Close()

		if _, err := s2.Wait(waitCtx(t), 1); !errors.Is(err, errAccept) {
			t.Fatalf("Wait on accept failure = %v, want %v", err, errAccept)
		}
		if _, err := s2.WaitFor(waitCtx(t), func(smtptest.Message) bool { return true }); !errors.Is(err, errAccept) {
			t.Fatalf("WaitFor on accept failure = %v, want %v", err, errAccept)
		}
	})
}

type failingAcceptListener struct {
	err  error
	addr net.Addr
}

func (l *failingAcceptListener) Accept() (net.Conn, error) { return nil, l.err }
func (l *failingAcceptListener) Close() error              { return nil }
func (l *failingAcceptListener) Addr() net.Addr            { return l.addr }

type stringAddr string

func (a stringAddr) Network() string { return "custom" }
func (a stringAddr) String() string  { return string(a) }

type customAddrListener struct {
	*wiretest.PipeListener
	localAddr  net.Addr
	remoteAddr net.Addr
}

func (l customAddrListener) Addr() net.Addr { return l.localAddr }

func (l customAddrListener) Accept() (net.Conn, error) {
	c, err := l.PipeListener.Accept()
	if err != nil {
		return nil, err
	}
	return customAddrConn{Conn: c, remote: l.remoteAddr}, nil
}

type customAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c customAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestUnspecifiedListenerAddrRewritingAndNilRemoteAddr(t *testing.T) {
	for _, tc := range []struct {
		name     string
		local    net.Addr
		remote   net.Addr
		wantAddr string
	}{
		{"TCPv4Unspecified", &net.TCPAddr{IP: net.IPv4zero, Port: 2525}, nil, "127.0.0.1:2525"},
		{"TCPv6Unspecified", &net.TCPAddr{IP: net.IPv6unspecified, Port: 2526}, (*net.TCPAddr)(nil), "[::1]:2526"},
		{"CustomStringUnspecified", stringAddr("0.0.0.0:2527"), stringAddr("custom-peer"), "127.0.0.1:2527"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipeLn := wiretest.NewPipeListener()
			srv := smtptest.NewUnstartedServer()
			srv.Listener = customAddrListener{PipeListener: pipeLn, localAddr: tc.local, remoteAddr: tc.remote}
			srv.Start()
			defer srv.Close()

			if srv.Addr != tc.wantAddr {
				t.Fatalf("Server.Addr = %q, want %q", srv.Addr, tc.wantAddr)
			}
			conn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			w := newWire(t, conn)
			w.expect(220)
			w.cmd("EHLO client.test", 250)
			w.sendMessage("a@example.com", "b@example.com", "x\r\n.\r\n", 250)
			if srv.Count() != 1 {
				t.Fatalf("Count = %d, want 1", srv.Count())
			}
		})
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

type smtpSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *smtpSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *smtpSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHookGoexitAndStandalonePanicRecovery(t *testing.T) {
	ft := newFakeTB(t)
	tbSrv := smtptest.NewTestServer(ft)
	tbSrv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "NOOP" {
			runtime.Goexit()
		}
	})
	w := greet(t, tbSrv)
	w.send("NOOP\r\n")
	w.expectClosed()
	tbSrv.Close()
	if !ft.hasError("OnExchange exited via runtime.Goexit") {
		t.Fatalf("missing Goexit error on fakeTB: %q", ft.errors)
	}

	origOut := log.Writer()
	var logBuf smtpSyncBuf
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := smtptest.NewUnstartedServer()
		srv.Listener = ln
		srv.SetOnExchange(func(ex *smtptest.Exchange) {
			switch ex.Verb {
			case "NOOP":
				panic("standalone-smtp-panic")
			case "HELP":
				runtime.Goexit()
			}
		})
		srv.Start()

		for _, cmd := range []string{"NOOP", "HELP"} {
			c, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			wc := newWire(t, c)
			wc.expect(220)
			wc.send(cmd + "\r\n")
			wc.expectClosed()
		}

		cOK, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		wOK := newWire(t, cOK)
		wOK.expect(220)
		wOK.cmd("RSET", 250)
		wOK.cmd("QUIT", 221)
		srv.Close()
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnExchange: standalone-smtp-panic") || !strings.Contains(logged, "OnExchange exited via runtime.Goexit") {
		t.Fatalf("missing standalone SMTP panic/Goexit logs: %q", logged)
	}
}
