package smtptest_test

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/amikai/testkit/smtptest"
)

func failAndCollect(ft *fakeTB, fail bool) (map[int]string, []int) {
	if fail {
		ft.Fail()
	}
	ft.runCleanups()
	byID := map[int]string{}
	var order []int
	for _, l := range ft.logged() {
		var id int
		if _, err := fmt.Sscanf(l, "smtptest: transcript of connection %d", &id); err != nil {
			continue
		}
		_, body, _ := strings.Cut(l, "\n")
		byID[id] = body
		order = append(order, id)
	}
	return byID, order
}

func assertEntries(t *testing.T, transcript string, want ...string) {
	t.Helper()
	lines := strings.Split(transcript, "\n")
	i := 0
	for _, w := range want {
		for i < len(lines) && !strings.HasPrefix(lines[i], w) {
			i++
		}
		if i == len(lines) {
			t.Fatalf("transcript lacks %q in order:\n%s", w, transcript)
		}
		i++
	}
}

func TestTranscriptLoggedOnFailure(t *testing.T) {
	ir := b64("\x00alice\x00s3cret")
	cases := map[string]struct {
		newServer func(testing.TB) *smtptest.Server
		drive     func(*testing.T, *smtptest.Server)
		want      []string
		forbidden []string
	}{
		"Session": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH PLAIN "+ir, 235)
				w.cmd("MAIL FROM:<a@example.com> AUTH=alice+40example.com", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				w.cmd("DATA", 354)
				w.send("Subject: private body\r\n\r\n.\r\n")
				w.expect(250)
				w.cmd("VRFY a\x01b\x7fc", 252)
				w.send("NO\rOP\r\n")
				w.expect(500)
				w.expectClosed()
			},
			want: []string{
				"S: 220 localhost ESMTP smtptest ready",
				"C: EHLO client.test",
				"S: 250-localhost greets client.test",
				"C: AUTH PLAIN <redacted>",
				"S: 235 2.7.0 Authentication successful",
				"C: MAIL FROM:<a@example.com> AUTH=<redacted>",
				"S: 250 2.1.0 OK",
				"C: RCPT TO:<b@example.com>",
				"S: 250 2.1.5 OK",
				"C: DATA",
				"S: 354 ",
				"C: [message data: 2 lines, 25 bytes]",
				"S: 250 2.0.0 Ok: queued",
				`C: VRFY a\x01b\x7fc`,
				"S: 252 ",
				"C: [bare CR or LF]",
				"S: 500 5.5.2 Bare CR or LF not allowed",
				"[connection closed]",
			},
			forbidden: []string{ir, "s3cret", "alice+40example.com", "private body"},
		},
		"AuthContinuation": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH LOGIN", 334)
				w.cmd(b64("alice"), 334)
				w.cmd(b64("s3cret"), 235)
				w.cmd("AUTH XTOKEN dG9rZW4=", 503)
			},
			want: []string{
				"C: AUTH LOGIN",
				"S: 334 " + b64("Username:"),
				"C: <redacted>",
				"S: 334 " + b64("Password:"),
				"C: <redacted>",
				"S: 235 ",
				"C: AUTH <redacted>",
				"S: 503 ",
			},
			forbidden: []string{b64("alice"), b64("s3cret"), "XTOKEN", "dG9rZW4="},
		},
		"QuarantineAfterRejectedAuth": {
			newServer: smtptest.NewTestSTARTTLSServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH LOGIN", 504)
				w.cmd(b64("alice"), 500)
				w.cmd(b64("yzg"), 502)
				w.cmd(b64("xyh"), 501)
			},
			want: []string{
				"C: AUTH LOGIN",
				"S: 504 5.5.4 Must issue a STARTTLS command first",
				"C: [8 bytes, redacted after rejected AUTH]",
				"S: 500 ",
				"C: [4 bytes, redacted after rejected AUTH]",
				"S: 502 ",
				"C: [4 bytes, redacted after rejected AUTH]",
				"S: 501 ",
			},
			forbidden: []string{b64("alice"), b64("yzg"), b64("xyh")},
		},
		"QuarantineAfterOverlongAuthLine": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH LOGIN", 334)
				w.cmd(strings.Repeat("A", 13000), 500)
				w.cmd(b64("yzg"), 502)
			},
			want: []string{
				"C: [line too long, 13002 bytes]",
				"S: 500 5.5.6 ",
				"C: [4 bytes, redacted after over-long line]",
				"S: 502 ",
			},
			forbidden: []string{b64("yzg")},
		},
		"QuarantineAfterRejectedData": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH PLAIN "+ir, 235)
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.send("DATA\r\nNOOP review-sentinel\r\n.\r\n")
				w.expect(503)
				w.expect(250)
				w.expect(500)
			},
			want: []string{
				"C: DATA",
				"S: 503 5.5.1 Need RCPT command",
				"C: [20 bytes, redacted after rejected DATA]",
				"S: 250 ",
				"C: [1 bytes, redacted after rejected DATA]",
				"S: 500 ",
			},
			forbidden: []string{"review-sentinel"},
		},
		"BDATChunkRedaction": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH PLAIN "+ir, 235)
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				const c1 = "Subject: bdat-secret-1\r\n\r\n"
				const c2 = "bdat-secret-2\r\n"
				w.send(fmt.Sprintf("BDAT %d\r\n%s", len(c1), c1))
				w.expect(250)
				w.send(fmt.Sprintf("BDAT %d LAST\r\n%s", len(c2), c2))
				w.expect(250)
				w.cmd("NOOP", 250)
			},
			want: []string{
				"C: BDAT 26",
				"C: [bdat chunk: 26 bytes]",
				"S: 250 2.0.0 26 octets received",
				"C: BDAT 15 LAST",
				"C: [bdat chunk: 15 bytes]",
				"S: 250 2.0.0 Ok: queued",
				"C: NOOP",
			},
			forbidden: []string{"bdat-secret-1", "bdat-secret-2"},
		},
		"QuarantineAfterMalformedBDAT": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH PLAIN "+ir, 235)
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				w.send("BDAT badsize\r\nNOOP bdat-sentinel\r\n")
				w.expect(501)
				w.expect(250)
			},
			want: []string{
				"C: BDAT badsize",
				"S: 501 5.5.4 Syntax: BDAT <chunk-size> [LAST]",
				"C: [18 bytes, redacted after rejected BDAT]",
				"S: 250 [text redacted]",
			},
			forbidden: []string{"bdat-sentinel"},
		},
		"UnimplementedVerb": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("EXPN review-sentinel", 502)
				w.cmd("NOOP", 250)
			},
			want:      []string{"C: [unrecognized command, 20 bytes]", "S: 502 ", "C: NOOP"},
			forbidden: []string{"review-sentinel"},
		},
		"STARTTLS": {
			newServer: smtptest.NewTestSTARTTLSServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("STARTTLS", 220)
				w.startTLS(srv.ClientTLSConfig())
				w.cmd("EHLO secure.test", 250)
			},
			want: []string{
				"C: STARTTLS",
				"S: 220 2.0.0 Ready to start TLS",
				"[TLS handshake complete: TLS 1.3]",
				"C: EHLO secure.test",
			},
		},
		"ImplicitTLSHandshakeFailure": {
			newServer: smtptest.NewTestTLSServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := dialWire(t, srv)
				w.send("EHLO client.test\r\n")
				w.expectClosed()
			},
			want: []string{"[TLS handshake failed: ", "[connection closed]"},
		},
		"HookSendRaw": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				srv.SetOnExchange(func(ex *smtptest.Exchange) {
					if ex.Verb == "NOOP" {
						ex.SendRaw([]byte("250-unterminated\r\n"))
					}
				})
				w := greet(t, srv)
				w.send("NOOP\r\n")
				if _, err := w.tp.ReadLine(); err != nil {
					t.Fatal(err)
				}
				w.expectClosed()
			},
			want:      []string{"C: NOOP", "S: [raw 18 bytes]", "[connection closed]"},
			forbidden: []string{"unterminated"},
		},
		"HookDisconnect": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				srv.SetOnExchange(func(ex *smtptest.Exchange) {
					if ex.Verb == "RSET" {
						ex.Disconnect()
					}
				})
				w := greet(t, srv)
				w.send("RSET\r\n")
				w.expectClosed()
			},
			want: []string{"C: RSET", "[hook disconnect]", "[connection closed]"},
		},
		"AbortedData": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH PLAIN "+ir, 235)
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				w.cmd("DATA", 354)
				w.send("partial\r\n")
				if err := w.conn.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				w.expectClosed()
			},
			want:      []string{"S: 354 ", "C: [message data aborted: 1 lines, 9 bytes]", "[connection closed]"},
			forbidden: []string{"partial"},
		},
		"AbortedDataPartialLine": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH PLAIN "+ir, 235)
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				w.cmd("DATA", 354)
				w.send("partial line")
				if err := w.conn.(*net.TCPConn).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				w.expectClosed()
			},
			want:      []string{"S: 354 ", "C: [message data aborted: 0 lines, 12 bytes]", "[connection closed]"},
			forbidden: []string{"partial"},
		},
		"BareNewlineInData": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("AUTH PLAIN "+ir, 235)
				w.cmd("MAIL FROM:<a@example.com>", 250)
				w.cmd("RCPT TO:<b@example.com>", 250)
				w.cmd("DATA", 354)
				w.send("first\r\nsec\rond\r\n")
				w.expect(554)
				w.expectClosed()
			},
			want: []string{
				"S: 354 ",
				"C: [message data: 1 lines, 16 bytes, then a bare CR or LF]",
				"S: 554 5.6.0 Bare CR or LF in message",
			},
			forbidden: []string{"first", "sec"},
		},
		"LineTooLong": {
			newServer: smtptest.NewTestServer,
			drive: func(t *testing.T, srv *smtptest.Server) {
				w := greet(t, srv)
				w.cmd("NOOP "+strings.Repeat("x", 600), 500)
				w.cmd("NOOP "+strings.Repeat("y", 5000), 500)
			},
			want: []string{
				"C: [line too long, 607 bytes]",
				"S: 500 5.5.2 Line too long",
				"C: [line too long, 5007 bytes]",
				"S: 500 [text redacted]",
			},
			forbidden: []string{"xxxx", "yyyy"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ft := newFakeTB(t)
			srv := tc.newServer(ft)
			srv.SetUser("alice", "s3cret")
			tc.drive(t, srv)

			got, order := failAndCollect(ft, true)
			if !slices.Equal(order, []int{1}) {
				t.Fatalf("logged transcripts for connections %v, want [1]", order)
			}
			assertEntries(t, got[1], tc.want...)
			for _, f := range tc.forbidden {
				if strings.Contains(got[1], f) {
					t.Fatalf("transcript contains %q:\n%s", f, got[1])
				}
			}
		})
	}
}

func TestTranscriptNotLoggedWhenPassing(t *testing.T) {
	ft := newFakeTB(t)
	srv := smtptest.NewTestServer(ft)
	w := greet(t, srv)
	w.sendMessage("a@example.com", "b@example.com", "x\r\n.\r\n", 250)
	w.cmd("QUIT", 221)

	if got, _ := failAndCollect(ft, false); len(got) != 0 {
		t.Fatalf("passing test logged transcripts: %v", got)
	}
}

func TestTranscriptTruncated(t *testing.T) {
	const (
		limit    = 64 << 10
		marker   = "[transcript truncated]"
		greeting = "S: 220 localhost ESMTP smtptest ready\n"
		ok       = "S: 250 2.0.0 OK\n"
	)
	ft := newFakeTB(t)
	srv := smtptest.NewTestServer(ft)
	w := dialWire(t, srv)
	w.expect(220)

	// Fill the transcript so that the last NOOP's entries end exactly where
	// the marker still fits, then overflow it by one entry.
	pair := func(arg string) int { return len("C: NOOP "+arg+"\n") + len(ok) }
	room := limit - len(marker+"\n") - len(greeting)
	full := strings.Repeat("z", 400)
	for room-pair(full) > pair("z") {
		w.cmd("NOOP "+full, 250)
		room -= pair(full)
	}
	last := strings.Repeat("y", room-pair(""))
	w.cmd("NOOP "+last, 250)
	w.cmd("NOOP", 250)
	w.cmd("QUIT", 221)

	got, _ := failAndCollect(ft, true)
	tr := got[1] + "\n"
	if len(tr) != limit {
		t.Fatalf("stored transcript is %d bytes, want exactly %d", len(tr), limit)
	}
	if want := "C: NOOP " + last + "\n" + ok + marker + "\n"; !strings.HasSuffix(tr, want) {
		t.Fatalf("transcript does not end with the last fitting NOOP and the marker: ...%q", tr[max(0, len(tr)-80):])
	}

	ft2 := newFakeTB(t)
	srv2 := smtptest.NewTestServer(ft2)
	w2 := dialWire(t, srv2)
	w2.expect(220)
	room2 := limit - len(marker+"\n") - len(greeting)
	for room2-pair(full) > pair("z") {
		w2.cmd("NOOP "+full, 250)
		room2 -= pair(full)
	}
	overByOne := strings.Repeat("y", room2-pair("")+1)
	w2.cmd("NOOP "+overByOne, 250)
	w2.cmd("QUIT", 221)

	got2, _ := failAndCollect(ft2, true)
	tr2 := got2[1] + "\n"
	if wantLen := limit - len(ok) + 1; len(tr2) != wantLen {
		t.Fatalf("1-byte overflow transcript is %d bytes, want %d", len(tr2), wantLen)
	}
	if want := "C: NOOP " + overByOne + "\n" + marker + "\n"; !strings.HasSuffix(tr2, want) {
		t.Fatalf("1-byte overflow transcript suffix = ...%q", tr2[max(0, len(tr2)-80):])
	}
}

func TestTranscriptKeepsRecentConnections(t *testing.T) {
	ft := newFakeTB(t)
	srv := smtptest.NewTestServer(ft)
	first := greet(t, srv)
	for range 32 {
		w := greet(t, srv)
		w.cmd("QUIT", 221)
		w.expectClosed()
	}
	first.cmd("NOOP", 250)
	first.cmd("QUIT", 221)
	first.expectClosed()

	got, order := failAndCollect(ft, true)
	want := make([]int, 0, 32)
	for id := 2; id <= 33; id++ {
		want = append(want, id)
	}
	if !slices.Equal(order, want) {
		t.Fatalf("logged connections %v, want 2..33 in order", order)
	}
	assertEntries(t, got[33], "C: EHLO client.test", "C: QUIT", "[connection closed]")
}

func TestTranscriptMasksMailAuthValues(t *testing.T) {
	ft := newFakeTB(t)
	srv := smtptest.NewTestServer(ft)
	w := greet(t, srv)
	w.cmd(`MAIL FROM:<"x  AUTH=quoted-sentinel"@example.com> auth=alice+40example.com`, 501)
	w.cmd("MAIL FROM:<a@example.com>\tAUTH=review-sentinel", 501)
	w.cmd("MAIL FROM:<a@example.com>\tx=y,aUtH=other-sentinel z", 501)
	w.cmd("MAIL FROM:<a@example.com AUTH=bracket-sentinel>", 501)
	w.cmd("MAIL FROM:<a@example.com\tAUTH=tab-sentinel>", 501)
	w.cmd("MAIL FROM:<a@example.com> AUTH=", 555)
	w.cmd("QUIT", 221)

	tr := failAndAssertHidden(t, ft, "quoted-sentinel", "alice", "review-sentinel", "other-sentinel", "bracket-sentinel", "tab-sentinel")
	assertEntries(t, tr,
		`C: MAIL FROM:<"x  AUTH=<redacted> AUTH=<redacted>`,
		`C: MAIL FROM:<a@example.com>\x09AUTH=<redacted>`,
		`C: MAIL FROM:<a@example.com>\x09x=y,AUTH=<redacted> z`,
		`C: MAIL FROM:<a@example.com AUTH=<redacted>`,
		`C: MAIL FROM:<a@example.com\x09AUTH=<redacted>`,
		`C: MAIL FROM:<a@example.com> AUTH=<redacted>`,
	)
}

// failAndAssertHidden fails ft and checks that no logged text contains any
// secret, then returns the transcript of connection 1.
func failAndAssertHidden(t *testing.T, ft *fakeTB, secrets ...string) string {
	t.Helper()
	got, _ := failAndCollect(ft, true)
	for _, l := range ft.logged() {
		for _, s := range secrets {
			if strings.Contains(l, s) {
				t.Fatalf("logged text contains %q:\n%s", s, l)
			}
		}
	}
	return got[1]
}

func TestTranscriptQuarantineRedactsReplyText(t *testing.T) {
	t.Run("HookRejectedData", func(t *testing.T) {
		ft := newFakeTB(t)
		srv := smtptest.NewTestServer(ft)
		srv.SetOnExchange(func(ex *smtptest.Exchange) {
			if ex.Stage == smtptest.StageCommand && ex.Verb == "DATA" {
				ex.Respond(451, "4.3.0 try later")
			}
		})
		w := greet(t, srv)
		w.cmd("MAIL FROM:<a@example.com>", 250)
		w.cmd("RCPT TO:<b@example.com>", 250)
		w.send("DATA\r\nEHLO pipelined-body.test\r\nMAIL FROM:<a@example.com> X-BODY-SENTINEL=1\r\n.\r\n")
		for _, code := range []int{451, 250, 555, 500} {
			w.expect(code)
		}
		tr := failAndAssertHidden(t, ft, "pipelined-body.test", "BODY-SENTINEL")
		assertEntries(t, tr, "S: 451 4.3.0 try later", "S: 250 [text redacted]", "S: 555 [text redacted]", "S: 500 [text redacted]")
	})
	t.Run("HookRejectedAuth", func(t *testing.T) {
		ft := newFakeTB(t)
		srv := smtptest.NewTestServer(ft)
		srv.SetUser("alice", "s3cret")
		srv.SetOnExchange(func(ex *smtptest.Exchange) {
			if ex.Stage == smtptest.StageAuth {
				ex.Respond(454, "4.7.0 auth unavailable")
			}
		})
		w := greet(t, srv)
		w.cmd("AUTH LOGIN", 334)
		w.cmd(b64("alice"), 454)
		w.cmd("EHLO auth-veto-sentinel.test", 250)
		tr := failAndAssertHidden(t, ft, "auth-veto-sentinel")
		assertEntries(t, tr, "S: 454 4.7.0 auth unavailable", "S: 250 [text redacted]")
	})
	t.Run("AcrossSTARTTLS", func(t *testing.T) {
		ft := newFakeTB(t)
		srv := smtptest.NewTestSTARTTLSServer(ft)
		w := greet(t, srv)
		w.cmd("AUTH LOGIN", 504)
		w.cmd("STARTTLS", 220)
		w.startTLS(srv.ClientTLSConfig())
		w.cmd("EHLO after-tls-sentinel.test", 250)
		w.cmd("MAIL FROM:<a@example.com> X-TLS-SENTINEL=1", 555)
		tr := failAndAssertHidden(t, ft, "after-tls-sentinel", "TLS-SENTINEL")
		assertEntries(t, tr, "[TLS handshake complete", "S: 250 [text redacted]", "S: 555 [text redacted]")
	})
}

func TestTranscriptQuarantineAfterOverlongLine(t *testing.T) {
	// 550 bytes exceeds the command limit; 4500 also exceeds the read limit.
	for _, n := range []int{550, 4500} {
		t.Run(fmt.Sprintf("AUTH/%d", n), func(t *testing.T) {
			ft := newFakeTB(t)
			srv := smtptest.NewTestServer(ft)
			srv.SetUser("alice", "s3cret")
			w := greet(t, srv)
			w.cmd("AUTH LOGIN "+strings.Repeat("A", n), 500)
			// The base64 of "xyh" parses as an EHLO verb.
			w.cmd(b64("xyh"), 501)
			tr := failAndAssertHidden(t, ft, b64("xyh"))
			assertEntries(t, tr, "C: [line too long", "C: [4 bytes, redacted after over-long line]")
		})
		t.Run(fmt.Sprintf("DATA/%d", n), func(t *testing.T) {
			ft := newFakeTB(t)
			srv := smtptest.NewTestServer(ft)
			w := greet(t, srv)
			w.send("DATA " + strings.Repeat("a", n) + "\r\nNOOP overlong-sentinel\r\n")
			w.expect(500)
			w.expect(250)
			failAndAssertHidden(t, ft, "overlong-sentinel")
		})
	}
}

func TestTranscriptQuarantineIgnoresHookVerbRewrite(t *testing.T) {
	ft := newFakeTB(t)
	srv := smtptest.NewTestServer(ft)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "DATA" {
			ex.Verb = ""
			ex.Respond(451, "4.3.0 try later")
		}
	})
	w := greet(t, srv)
	w.cmd("MAIL FROM:<a@example.com>", 250)
	w.cmd("RCPT TO:<b@example.com>", 250)
	w.send("DATA\r\nNOOP rewrite-sentinel\r\n.\r\n")
	for _, code := range []int{451, 250, 500} {
		w.expect(code)
	}
	failAndAssertHidden(t, ft, "rewrite-sentinel")
}

func TestTranscriptQuarantineMalformedAuthAndData(t *testing.T) {
	for _, verb := range []string{"DATA\t", "DATA\t ", "dataX", "DATA\u00a0", "AUTHX", " DATA", "\tDATA", " AUTH", " AUTH LOGIN", " BDAT", "BDAT\t", "bdatX"} {
		t.Run(fmt.Sprintf("%q", verb), func(t *testing.T) {
			ft := newFakeTB(t)
			srv := smtptest.NewTestServer(ft)
			w := greet(t, srv)
			w.cmd("MAIL FROM:<a@example.com>", 250)
			w.cmd("RCPT TO:<b@example.com>", 250)
			w.send(verb + "\r\nEHLO synthetic-malformed.test\r\n.\r\n")
			for _, code := range []int{500, 250, 500} {
				w.expect(code)
			}
			tr := failAndAssertHidden(t, ft, "synthetic-malformed.test")
			upper := strings.ToUpper(strings.TrimSpace(verb))
			want := "rejected DATA"
			switch {
			case strings.HasPrefix(upper, "AUTH"):
				want = "rejected AUTH"
			case strings.HasPrefix(upper, "BDAT"):
				want = "rejected BDAT"
			}
			if !strings.Contains(tr, "redacted after "+want) {
				t.Fatalf("transcript lacks quarantine reason %q:\n%s", want, tr)
			}
			assertEntries(t, tr, "S: 250 [text redacted]")
		})
	}
}

func TestTranscriptQuarantineOverlongMessageLine(t *testing.T) {
	for name, body := range map[string]string{
		"ReaderLimit":    strings.Repeat("x", 1200),
		"AfterUnstuffed": "." + strings.Repeat("x", 1000),
	} {
		t.Run(name, func(t *testing.T) {
			ft := newFakeTB(t)
			srv := smtptest.NewTestServer(ft)
			w := greet(t, srv)
			w.cmd("MAIL FROM:<a@example.com>", 250)
			w.cmd("RCPT TO:<b@example.com>", 250)
			w.cmd("DATA", 354)
			w.send(body + "\r\n.\r\nEHLO sentinel.test\r\n")
			w.expect(554)
			w.expect(250)
			tr := failAndAssertHidden(t, ft, "sentinel.test")
			wantDataEntry := "C: [message data: 1 lines, 1202 bytes]"
			if name == "AfterUnstuffed" {
				wantDataEntry = "C: [message data: 1 lines, 1003 bytes]"
			}
			assertEntries(t, tr, wantDataEntry, "S: 554 5.6.0 Message line too long", "C: [", "S: 250 [text redacted]")
			if !strings.Contains(tr, "redacted after over-long line") {
				t.Fatalf("transcript lacks quarantine reason:\n%s", tr)
			}
		})
	}
}
