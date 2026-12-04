package test_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"maps"
	"net"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/testkit/smtptest"
)

const (
	user     = "alice"
	pass     = "s3cret"
	sender   = "sender@example.com"
	rcpt     = "rcpt@example.com"
	goneRcpt = "gone@example.com"

	// body has a line starting with '.', so the client must dot-stuff it on
	// the wire and the server must unstuff it.
	body = "hello\r\n.leading dot\r\n"
)

var fixedDate = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type mode struct {
	name      string
	newServer func(testing.TB) *smtptest.Server
}

var modes = []mode{
	{"plain", smtptest.NewTestServer},
	{"starttls", smtptest.NewTestSTARTTLSServer},
	{"smtps", smtptest.NewTestTLSServer},
}

func newServer(t *testing.T, newSrv func(testing.TB) *smtptest.Server) *smtptest.Server {
	t.Helper()
	srv := newSrv(t)
	srv.SetUser(user, pass)
	return srv
}

func hostPort(t *testing.T, srv *smtptest.Server) (string, int) {
	t.Helper()
	host, p, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

// localhostPort is hostPort for clients that join host and port without
// brackets, which breaks when srv.Addr holds an IPv6 literal. The generated
// certificate covers "localhost", so TLS verification still applies.
func localhostPort(t *testing.T, srv *smtptest.Server) (string, int) {
	t.Helper()
	_, port := hostPort(t, srv)
	return "localhost", port
}

// localhostTLSConfig is srv.ClientTLSConfig pinned to the "localhost" name
// that localhostPort dials, or nil for a plaintext server.
func localhostTLSConfig(srv *smtptest.Server) *tls.Config {
	cfg := srv.ClientTLSConfig()
	if cfg != nil {
		cfg.ServerName = "localhost"
	}
	return cfg
}

// onlyMessage waits for the single message on srv and checks the session and
// envelope every client scenario shares.
func onlyMessage(t *testing.T, srv *smtptest.Server) smtptest.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("captured %d messages, want 1", len(msgs))
	}
	m := msgs[0]
	if m.AuthUser != user || m.From != sender || !slices.Equal(m.To, []string{rcpt}) {
		t.Fatalf("AuthUser=%q From=%q To=%q", m.AuthUser, m.From, m.To)
	}
	if (m.TLS != nil) != (srv.Certificate() != nil) {
		t.Fatalf("TLS = %v, server TLS = %v", m.TLS != nil, srv.Certificate() != nil)
	}
	if !bytes.Contains(m.Data, []byte("\r\n.leading dot\r\n")) {
		t.Fatalf("Data lost the leading-dot line: %q", m.Data)
	}
	return m
}

// assertSameMIME compares two messages whose header order is not
// deterministic: the header sets must match and the bodies must be identical.
func assertSameMIME(t *testing.T, got, want []byte) {
	t.Helper()
	gm, err := mail.ReadMessage(bytes.NewReader(got))
	if err != nil {
		t.Fatalf("parse captured data: %v\n%q", err, got)
	}
	wm, err := mail.ReadMessage(bytes.NewReader(want))
	if err != nil {
		t.Fatalf("parse rendered message: %v\n%q", err, want)
	}
	if !maps.EqualFunc(gm.Header, wm.Header, slices.Equal) {
		t.Fatalf("headers = %q, want %q", gm.Header, wm.Header)
	}
	gb, _ := io.ReadAll(gm.Body)
	wb, _ := io.ReadAll(wm.Body)
	if !bytes.Equal(gb, wb) {
		t.Fatalf("body = %q, want %q", gb, wb)
	}
}

// The veto hooks return a counter of the exchanges they rejected, so a test
// can prove the rejection happened at the intended point.
func rejectRcpt(srv *smtptest.Server) *atomic.Int32 {
	var fired atomic.Int32
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "RCPT" && strings.Contains(ex.Arg, "<"+goneRcpt+">") {
			fired.Add(1)
			ex.Respond(550, "5.1.1 Mailbox unavailable")
		}
	})
	return &fired
}

func rejectDataEnd(srv *smtptest.Server) *atomic.Int32 {
	var fired atomic.Int32
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Stage == smtptest.StageDataEnd && len(ex.Data) > 0 {
			fired.Add(1)
			ex.Respond(451, "4.3.0 Try again later")
		}
	})
	return &fired
}

// assertVetoed checks that the intended hook rejected exactly one exchange,
// that the client surfaced the rejection, and that srv recorded nothing. The
// server records a message before it sends the final reply, so the count is
// settled once the client has returned.
func assertVetoed(t *testing.T, srv *smtptest.Server, fired *atomic.Int32, err error, gotCode, wantCode int) {
	t.Helper()
	if err == nil {
		t.Fatal("send succeeded, want an error")
	}
	if n := fired.Load(); n != 1 {
		t.Fatalf("veto fired %d times, want 1 (err: %v)", n, err)
	}
	if gotCode != wantCode {
		t.Fatalf("reply code = %d, want %d (err: %v)", gotCode, wantCode, err)
	}
	if n := srv.Count(); n != 0 {
		t.Fatalf("server recorded %d messages, want 0", n)
	}
}

var vetoes = []struct {
	name   string
	code   int
	to     []string
	inject func(*smtptest.Server) *atomic.Int32
}{
	{"rcpt-550", 550, []string{rcpt, goneRcpt}, rejectRcpt},
	{"dataend-451", 451, []string{rcpt}, rejectDataEnd},
}
