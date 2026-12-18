package smtptest_test

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func TestCommandSequencing(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := dialWire(t, srv)
	w.expect(220)

	w.cmd("MAIL FROM:<a@example.com>", 503)
	w.cmd("RCPT TO:<b@example.com>", 503)
	w.cmd("DATA", 503)
	w.cmd("AUTH PLAIN", 503)
	w.cmd("NOOP", 250)
	w.cmd("VRFY someone", 252)
	w.cmd("HELP", 214)

	w.cmd("EHLO client.test", 250)
	w.cmd("RCPT TO:<b@example.com>", 503)
	w.cmd("DATA", 503)
	w.cmd("MAIL FROM:<a@example.com>", 250)
	w.cmd("MAIL FROM:<a@example.com>", 503)
	w.cmd("DATA", 503)
	w.cmd("RCPT TO:<b@example.com>", 250)
	w.cmd("DATA", 354)
	w.send("hi\r\n.\r\n")
	w.expect(250)
	w.cmd("QUIT", 221)
	w.expectClosed()
}

func TestUnknownAndUnimplementedCommands(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.cmd("FROB", 500)
	w.cmd("", 500)
	w.cmd("EXPN staff", 502)
	w.cmd("BDAT 10 LAST", 502)
	w.cmd("EHLO", 501)
	w.cmd("HELO two words", 501)
	w.cmd("RSET now", 501)
	w.cmd("DATA now", 501)
	w.cmd("VRFY", 501)
	w.cmd("NOOP", 250)
}

func TestTabIsNotACommandSeparator(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.cmd("NOOP\tx", 500)
	w.cmd("EHLO host\t", 501)
	w.cmd("MAIL FROM:<a@example.com> SIZE=1\t", 501)
	w.cmd("MAIL FROM:<a@example.com> SIZE=1", 250)
}

func TestRSETClearsTransaction(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.cmd("MAIL FROM:<old@example.com>", 250)
	w.cmd("RCPT TO:<dropped@example.com>", 250)
	w.cmd("RSET", 250)
	w.cmd("DATA", 503)
	w.sendMessage("new@example.com", "kept@example.com", "body\r\n.\r\n", 250)

	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if m := msgs[0]; m.From != "new@example.com" || len(m.To) != 1 || m.To[0] != "kept@example.com" {
		t.Fatalf("envelope = %q -> %q", m.From, m.To)
	}
}

func TestRecipientLimit(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.cmd("MAIL FROM:<a@example.com>", 250)
	for i := range 1000 {
		w.cmd(fmt.Sprintf("RCPT TO:<r%d@example.com>", i), 250)
	}
	if msg := w.cmd("RCPT TO:<over@example.com>", 452); msg != "4.5.3 Too many recipients" {
		t.Fatalf("over-limit RCPT reply = %q", msg)
	}
	w.cmd("DATA", 354)
	w.send("body\r\n.\r\n")
	w.expect(250)

	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(msgs[0].To); n != 1000 || msgs[0].To[999] != "r999@example.com" {
		t.Fatalf("captured %d recipients, want 1000", n)
	}
}

func TestMessageCapture(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.cmd("MAIL FROM:<> BODY=8BITMIME", 250)
	w.cmd("RCPT TO:<one@example.com>", 250)
	w.cmd("RCPT TO:<Postmaster>", 250)
	w.cmd("RCPT TO:<@relay.example,@other.example:two@example.com>", 250)
	w.cmd("DATA", 354)
	w.send("Subject: hi\r\n\r\n..leading dot\r\n\xe4\xf6\xfc 8-bit\r\n\r\n.\r\n")
	w.expect(250)

	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	m := msgs[0]
	wantData := "Subject: hi\r\n\r\n.leading dot\r\n\xe4\xf6\xfc 8-bit\r\n\r\n"
	if string(m.Data) != wantData {
		t.Fatalf("Data = %q, want %q", m.Data, wantData)
	}
	if m.From != "" || strings.Join(m.To, ",") != "one@example.com,Postmaster,two@example.com" {
		t.Fatalf("envelope = %q -> %q", m.From, m.To)
	}
	if len(m.MailParams) != 1 || m.MailParams[0] != "BODY=8BITMIME" {
		t.Fatalf("MailParams = %q", m.MailParams)
	}
	if m.Seq != 1 || m.ConnID != 1 || m.Helo != "client.test" || !m.ESMTP || m.TLS != nil || m.AuthUser != "" {
		t.Fatalf("metadata = %+v", m)
	}
	if m.RemoteAddr == "" || m.ReceivedAt.IsZero() {
		t.Fatalf("missing RemoteAddr/ReceivedAt: %+v", m)
	}
}

func TestEmptyBody(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.sendMessage("a@example.com", "b@example.com", ".\r\n", 250)
	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs[0].Data) != 0 {
		t.Fatalf("Data = %q, want empty", msgs[0].Data)
	}
}

func TestHELOSession(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := dialWire(t, srv)
	w.expect(220)
	if msg := w.cmd("HELO old.client", 250); msg != "localhost" {
		t.Fatalf("HELO reply = %q", msg)
	}
	w.cmd("MAIL FROM:<a@example.com> BODY=7BIT", 555)
	w.sendMessage("a@example.com", "b@example.com", "x\r\n.\r\n", 250)
	m, err := srv.WaitFor(waitCtx(t), func(smtptest.Message) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if m.ESMTP || m.Helo != "old.client" {
		t.Fatalf("Helo=%q ESMTP=%v", m.Helo, m.ESMTP)
	}
}

func TestHeloArgumentSyntax(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := dialWire(t, srv)
	w.expect(220)
	for _, verb := range []string{"EHLO", "HELO"} {
		w.cmd(verb+" bad\x01host", 501)
		w.cmd(verb+" bad\x7fhost", 501)
		w.cmd(verb+" café.test", 501)
		w.cmd(verb+" two words", 501)
	}
	w.cmd("EHLO [127.0.0.1]", 250)
}

func TestEHLOAdvertisement(t *testing.T) {
	srv := smtptest.NewUnstartedServer()
	srv.Hostname = "mx.test"
	srv.MaxMessageSize = 4096
	srv.Start()
	t.Cleanup(srv.Close)

	w := dialWire(t, srv)
	if msg := w.expect(220); msg != "mx.test ESMTP smtptest ready" {
		t.Fatalf("greeting = %q", msg)
	}
	msg := w.cmd("EHLO client.test", 250)
	for _, want := range []string{"mx.test greets client.test", "SIZE 4096", "8BITMIME"} {
		if !hasLine(msg, want) {
			t.Fatalf("EHLO reply %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "STARTTLS") || strings.Contains(msg, "AUTH") {
		t.Fatalf("plaintext server without users advertised %q", msg)
	}
}

func TestBareNewlineClosesConnection(t *testing.T) {
	cases := map[string]struct {
		before func(*wire)
		raw    string
		want   int
	}{
		"LFInCommand": {raw: "NOOP\n", want: 500},
		"CRInCommand": {raw: "NO\rOP\r\n", want: 500},
		"LFInData": {
			before: func(w *wire) {
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				w.cmd("DATA", 354)
			},
			raw:  "line one\nline two\r\n.\r\n",
			want: 554,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			w := greet(t, srv)
			if tc.before != nil {
				tc.before(w)
			}
			w.send(tc.raw)
			w.expect(tc.want)
			w.expectClosed()
			if srv.Count() != 0 {
				t.Fatalf("Count = %d, want 0", srv.Count())
			}
		})
	}
}

func TestPendingCRAtEOF(t *testing.T) {
	cases := map[string]struct {
		users  bool
		before func(*wire)
		want   int
	}{
		"Command": {want: 500},
		"Data": {
			before: func(w *wire) {
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				w.cmd("DATA", 354)
			},
			want: 554,
		},
		"AuthContinuation": {
			users:  true,
			before: func(w *wire) { w.cmd("AUTH LOGIN", 334) },
			want:   500,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			if tc.users {
				srv.SetUser("alice", "s3cret")
			}
			w := greet(t, srv)
			if tc.before != nil {
				tc.before(w)
			}
			w.send("NOOP\r")
			if err := w.conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			w.expect(tc.want)
			w.expectClosed()
		})
	}
}

func TestCommandLineTooLongContinues(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.cmd("NOOP "+strings.Repeat("x", 600), 500)
	w.cmd("NOOP "+strings.Repeat("x", 5000), 500)
	w.cmd("NOOP", 250)

	w.cmd("VRFY "+strings.Repeat("x", 512-2-5), 252)
	w.cmd("VRFY "+strings.Repeat("x", 512-2-5+1), 500)

	mail := func(n int) string {
		const frame = len("MAIL FROM:<a@> SIZE=1\r\n")
		return "MAIL FROM:<a@" + strings.Repeat("x", n-frame) + "> SIZE=1"
	}
	w.cmd(mail(512+26+1), 500)
	w.cmd(mail(512+26), 250)
	w.cmd("RSET", 250)

	srv.SetUser("alice", "pw")
	w.cmd("EHLO client.test", 250)
	w.cmd("AUTH PLAIN "+b64("\x00alice\x00pw"), 235)

	mailAuth := func(n int) string {
		const frame = len("MAIL FROM:<a@> AUTH=<>\r\n")
		return "MAIL FROM:<a@" + strings.Repeat("x", n-frame) + "> AUTH=<>"
	}
	w.cmd(mailAuth(512+500+1), 500)
	w.cmd(mailAuth(512+500), 250)
	w.cmd("RSET", 250)

	mailBoth := func(n int) string {
		const frame = len("MAIL FROM:<a@> SIZE=1 AUTH=<>\r\n")
		return "MAIL FROM:<a@" + strings.Repeat("x", n-frame) + "> SIZE=1 AUTH=<>"
	}
	w.cmd(mailBoth(512+26+500+1), 500)
	w.cmd(mailBoth(512+26+500), 250)
}

func TestMailParameterAllowanceIgnoresQuotedLocalPart(t *testing.T) {
	for _, tc := range []struct {
		param  string
		octets int
	}{
		{" AUTH=x", 554},
		{" SIZE=1", 530},
	} {
		t.Run(strings.TrimSpace(tc.param), func(t *testing.T) {
			var mailExchanges atomic.Int32
			srv := smtptest.NewTestServer(t)
			srv.SetOnExchange(func(ex *smtptest.Exchange) {
				if ex.Verb == "MAIL" {
					mailExchanges.Add(1)
				}
			})
			w := greet(t, srv)
			head, tail := `MAIL FROM:<"a`+tc.param+`"@`, ">"
			line := head + strings.Repeat("x", tc.octets-2-len(head)-len(tail)) + tail
			if got := len(line) + 2; got != tc.octets {
				t.Fatalf("test line is %d octets, want %d", got, tc.octets)
			}
			if msg := w.cmd(line, 500); !strings.HasPrefix(msg, "5.5.2") {
				t.Fatalf("reply = %q, want 5.5.2", msg)
			}
			if n := mailExchanges.Load(); n != 0 {
				t.Fatalf("hook saw %d MAIL exchanges, want 0", n)
			}
		})
	}
}

func TestDataLineLength(t *testing.T) {
	line998 := strings.Repeat("a", 998)
	cases := map[string]struct {
		body     string
		want     int
		wantData string
	}{
		"1000OctetsAccepted":   {body: line998 + "\r\n.\r\n", want: 250, wantData: line998 + "\r\n"},
		"1001OctetsRejected":   {body: line998 + "b\r\n.\r\n", want: 554},
		"StuffedDotNotCounted": {body: "." + line998 + "\r\n.\r\n", want: 250, wantData: line998 + "\r\n"},
		"HugeLineRejected":     {body: strings.Repeat("c", 70000) + "\r\n.\r\n", want: 554},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			w := greet(t, srv)
			w.sendMessage("a@example.com", "b@example.com", tc.body, tc.want)
			w.cmd("NOOP", 250)
			if tc.want != 250 {
				if srv.Count() != 0 {
					t.Fatalf("Count = %d, want 0", srv.Count())
				}
				return
			}
			msgs := srv.Messages()
			if len(msgs) != 1 || string(msgs[0].Data) != tc.wantData {
				t.Fatalf("captured %d messages, data len %d", len(msgs), len(msgs[0].Data))
			}
		})
	}
}

func TestMessageSizeLimit(t *testing.T) {
	srv := smtptest.NewUnstartedServer()
	srv.MaxMessageSize = 100
	srv.Start()
	t.Cleanup(srv.Close)
	w := greet(t, srv)

	w.cmd("MAIL FROM:<a@example.com> SIZE=101", 552)
	w.cmd("MAIL FROM:<a@example.com> SIZE=99999999999999999999", 552)
	w.cmd("MAIL FROM:<a@example.com> SIZE=999999999999999999999", 501)
	w.cmd("MAIL FROM:<a@example.com> SIZE=", 501)
	w.cmd("MAIL FROM:<a@example.com> SIZE=12a", 501)

	w.sendMessage("a@example.com", "b@example.com", strings.Repeat("01234567\r\n", 9)+"012345678\r\n.\r\n", 552)
	w.cmd("RCPT TO:<b@example.com>", 503)
	if srv.Count() != 0 {
		t.Fatalf("oversized 101-byte message captured")
	}

	w.cmd("MAIL FROM:<a@example.com> SIZE=100", 250)
	w.cmd("RCPT TO:<b@example.com>", 250)
	w.cmd("DATA", 354)
	w.send(strings.Repeat("01234567\r\n", 10) + ".\r\n")
	w.expect(250)
	if srv.Count() != 1 || len(srv.Messages()[0].Data) != 100 {
		t.Fatalf("Count = %d, len = %d, want 1 and 100", srv.Count(), len(srv.Messages()[0].Data))
	}
}

func TestMailParameters(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	w := greet(t, srv)
	w.cmd("MAIL FROM:<a@example.com> FROB=1", 555)
	w.cmd("MAIL FROM:<a@example.com> BODY=7BIT BODY=7BIT", 501)
	w.cmd("MAIL FROM:<a@example.com> body=binarymime", 501)
	w.cmd("MAIL FROM:<a@example.com> AUTH=<>", 555)
	w.cmd("MAIL X", 501)
	w.cmd("MAIL FROM:", 501)
	w.cmd("MAIL FROM:   ", 501)
	w.cmd("MAIL FROM:<", 501)
	w.cmd("MAIL FROM:< ", 501)
	w.cmd("MAIL FROM:<unclosed@example.com", 501)
	w.cmd(`MAIL FROM:<"unclosed\"@example.com>`, 501)
	w.cmd("MAIL FROM:a@example.com", 501)
	w.cmd("MAIL FROM:<no-at-sign>", 501)
	w.cmd("MAIL FROM:<a@example.com>junk", 501)
	w.cmd("MAIL FROM:<@relay.test:>", 501)
	w.cmd("MAIL FROM:<@relay.test,@hop.test:>", 501)
	w.cmd("MAIL FROM:<a@example.com> SIZE=1\tBODY=7BIT", 501)
	w.cmd("MAIL FROM:<a@example.com>  SIZE=1   BODY=7BIT ", 250)
	w.cmd("RSET", 250)
	w.cmd("MAIL FROM:<@relay.test:a@example.com>", 250)
	w.cmd("RSET", 250)
	w.cmd("mail from: <a@example.com> body=8bitmime", 250)
	w.cmd("RCPT TO:<b@example.com> NOTIFY=NEVER", 555)
	w.cmd("RCPT TO:<>", 501)
	w.cmd("RCPT TO:<not-an-address>", 501)
	w.cmd(`RCPT TO:<"odd>local"@example.com>`, 250)
	w.cmd(`RCPT TO:<"esc\"quote"@example.com>`, 250)
}

func TestMailAuthParameterWhenOffered(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "pw")
	w := greet(t, srv)
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 235)
	for _, bad := range []string{
		"",
		"not=xtext",
		"+",
		"+0",
		"+0/",
		"+:0",
		"+@A",
		"+G0",
		"+0G",
		"+af",
		"a\x1fb",
		"a\x7fb",
	} {
		w.cmd("MAIL FROM:<a@example.com> AUTH="+bad, 501)
	}
	for _, good := range []string{
		"alice+40example.com",
		"!~",
		"+00+09+AF",
		"<>",
	} {
		w.cmd("MAIL FROM:<a@example.com> AUTH="+good, 250)
		w.cmd("RSET", 250)
	}
}

func TestSTARTTLSInjectionDefense(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := smtptest.NewUnstartedServer()
		srv.Listener = ln
		srv.TLS = &tls.Config{}
		srv.Start()
		defer srv.Close()

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		w := newWire(t, conn)
		w.expect(220)
		w.cmd("EHLO client.test", 250)
		w.send("STARTTLS\r\nNOOP\r\n")
		w.expect(554)
		w.expectClosed()
	})
}

func TestSTARTTLSRules(t *testing.T) {
	plain := smtptest.NewTestServer(t)
	w := greet(t, plain)
	w.cmd("STARTTLS", 502)

	srv := smtptest.NewTestSTARTTLSServer(t)
	w = greet(t, srv)
	w.cmd("STARTTLS now", 501)
	w.cmd("MAIL FROM:<a@example.com>", 250)
	w.cmd("STARTTLS", 503)
	w.cmd("RSET", 250)
	w.cmd("STARTTLS", 220)

	w.startTLS(srv.ClientTLSConfig())
	w.cmd("MAIL FROM:<a@example.com>", 503)
	msg := w.cmd("EHLO client.test", 250)
	if strings.Contains(msg, "STARTTLS") {
		t.Fatalf("STARTTLS re-advertised over TLS: %q", msg)
	}
	w.cmd("STARTTLS", 503)

	implicit := smtptest.NewTestTLSServer(t)
	conn, err := tls.Dial("tcp", implicit.Addr, implicit.ClientTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	w = newWire(t, conn)
	w.expect(220)
	if msg := w.cmd("EHLO client.test", 250); strings.Contains(msg, "STARTTLS") {
		t.Fatalf("implicit TLS advertised STARTTLS: %q", msg)
	}
	w.cmd("STARTTLS", 502)
}

func TestRequireTLS(t *testing.T) {
	srv := smtptest.NewTestSTARTTLSServer(t)
	srv.SetUser("alice", "pw")
	srv.SetRequireTLS(true)

	w := dialWire(t, srv)
	w.expect(220)
	w.cmd("NOOP", 250)
	w.cmd("RSET", 250)
	w.cmd("VRFY a", 530)
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 530)
	msg := w.cmd("EHLO client.test", 250)
	if strings.Contains(msg, "AUTH") {
		t.Fatalf("AUTH advertised before TLS: %q", msg)
	}
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 530)
	w.cmd("MAIL FROM:<a@example.com>", 530)
	w.cmd("STARTTLS", 220)

	w.startTLS(srv.ClientTLSConfig())
	if msg := w.cmd("EHLO client.test", 250); !hasLine(msg, authAdvert()) {
		t.Fatalf("AUTH not advertised after TLS: %q", msg)
	}
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 235)
	w.sendMessage("a@example.com", "b@example.com", "secure\r\n.\r\n", 250)

	m, err := srv.WaitFor(waitCtx(t), func(smtptest.Message) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if m.TLS == nil || m.AuthUser != "alice" {
		t.Fatalf("TLS=%v AuthUser=%q", m.TLS != nil, m.AuthUser)
	}
}

func TestRequireTLSWithoutTLSConfigWithholdsAuth(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "pw")
	srv.SetRequireTLS(true)

	w := greet(t, srv)
	if msg := w.cmd("EHLO client.test", 250); strings.Contains(msg, "AUTH") {
		t.Fatalf("AUTH advertised while TLS is required but unavailable: %q", msg)
	}
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 530)
}

func TestAuthRequiredWhileUsersExist(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "pw")
	w := greet(t, srv)
	if msg := w.cmd("MAIL FROM:<a@example.com>", 530); msg != "5.7.0 Authentication required" {
		t.Fatalf("unauthenticated MAIL reply = %q", msg)
	}
	w.cmd("MAIL FROM:<a@example.com> AUTH=alice", 530)
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 235)
	w.cmd("MAIL FROM:<a@example.com>", 250)

	anon := greet(t, srv)
	srv.DeleteUser("alice")
	w.cmd("RSET", 250)
	w.cmd("MAIL FROM:<a@example.com>", 250)
	anon.sendMessage("anon@example.com", "b@example.com", "x\r\n.\r\n", 250)
}

func TestNetSMTPWithoutAuthRejected(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "s3cret")
	err := smtp.SendMail(srv.Addr, nil, "a@example.com", []string{"b@example.com"}, []byte("x\r\n"))
	var tpErr *textproto.Error
	if !errors.As(err, &tpErr) || tpErr.Code != 530 {
		t.Fatalf("SendMail without auth = %v, want 530", err)
	}
	if srv.Count() != 0 {
		t.Fatalf("Count = %d, want 0", srv.Count())
	}
}

func TestAuthOnlyAfterSTARTTLS(t *testing.T) {
	srv := smtptest.NewTestSTARTTLSServer(t)
	srv.SetUser("alice", "pw")

	w := greet(t, srv)
	if msg := w.cmd("EHLO client.test", 250); strings.Contains(msg, "AUTH") {
		t.Fatalf("AUTH advertised before STARTTLS: %q", msg)
	}
	if msg := w.cmd("AUTH PLAIN AGFsaWNlAHB3", 504); msg != "5.5.4 Must issue a STARTTLS command first" {
		t.Fatalf("AUTH before STARTTLS reply = %q", msg)
	}
	w.cmd("AUTH LOGIN", 504)
	w.cmd("MAIL FROM:<a@example.com>", 530)
	w.cmd("STARTTLS", 220)
	w.startTLS(srv.ClientTLSConfig())
	if msg := w.cmd("EHLO client.test", 250); !hasLine(msg, authAdvert()) {
		t.Fatalf("AUTH not advertised after STARTTLS: %q", msg)
	}
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 235)
	w.cmd("MAIL FROM:<a@example.com>", 250)

	helo := dialWire(t, srv)
	helo.expect(220)
	helo.cmd("HELO client.test", 250)
	helo.cmd("AUTH PLAIN AGFsaWNlAHB3", 504)

	c, err := smtp.Dial(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(smtp.PlainAuth("", "alice", "pw", "127.0.0.1")); err == nil {
		t.Fatal("net/smtp authenticated over plaintext on a STARTTLS server")
	}
}

func TestAuthInTransactionBeforeRequireTLSGate(t *testing.T) {
	srv := smtptest.NewTestSTARTTLSServer(t)
	w := greet(t, srv)
	w.cmd("MAIL FROM:<a@example.com>", 250)
	srv.SetUser("alice", "pw")
	srv.SetRequireTLS(true)
	w.cmd("AUTH PLAIN AGFsaWNlAHB3", 503)
	w.cmd("RCPT TO:<b@example.com>", 530)
}

func TestTLSHandshakeFailureCloses(t *testing.T) {
	t.Run("Implicit", func(t *testing.T) {
		ft := newFakeTB(t)
		srv := smtptest.NewTestTLSServer(ft)
		w := dialWire(t, srv)
		w.send("EHLO client.test\r\n")
		w.expectClosed()
		srv.Close()
		if !slicesContainsSubstr(ft.logged(), "TLS handshake failed on connection") {
			t.Fatalf("missing TLS handshake failure log in %q", ft.logged())
		}
	})
	t.Run("STARTTLS", func(t *testing.T) {
		ft := newFakeTB(t)
		srv := smtptest.NewTestSTARTTLSServer(ft)
		w := greet(t, srv)
		w.cmd("STARTTLS", 220)
		w.send("EHLO client.test\r\n")
		w.expectClosed()
		srv.Close()
		if !slicesContainsSubstr(ft.logged(), "TLS handshake failed on connection") {
			t.Fatalf("missing TLS handshake failure log in %q", ft.logged())
		}
	})
}

func slicesContainsSubstr(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}
