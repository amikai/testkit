package smtp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	require.NoError(t, err)
	port, err := strconv.Atoi(p)
	require.NoError(t, err)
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
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	m := msgs[0]
	assert.Equal(t, user, m.AuthUser)
	assert.Equal(t, sender, m.From)
	assert.Equal(t, []string{rcpt}, m.To)
	assert.Equal(t, srv.Certificate() != nil, m.TLS != nil, "session TLS state")
	assert.Contains(t, string(m.Data), "\r\n.leading dot\r\n", "Data lost the leading-dot line")
	return m
}

// assertSameMIME compares two messages whose header order is not
// deterministic: the header sets must match and the bodies must be identical.
func assertSameMIME(t *testing.T, got, want []byte) {
	t.Helper()
	gm, err := mail.ReadMessage(bytes.NewReader(got))
	require.NoError(t, err, "parse captured data %q", got)
	wm, err := mail.ReadMessage(bytes.NewReader(want))
	require.NoError(t, err, "parse rendered message %q", want)
	assert.Equal(t, wm.Header, gm.Header)
	gb, _ := io.ReadAll(gm.Body)
	wb, _ := io.ReadAll(wm.Body)
	assert.Equal(t, string(wb), string(gb), "body")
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

// assertVetoed checks that the client surfaced an error, that the intended
// hook rejected exactly one exchange, and that srv recorded nothing. The
// server records a message before it sends the final reply, so the count is
// settled once the client has returned. The caller still checks the reply
// code, which each client exposes through its own error type.
func assertVetoed(t *testing.T, srv *smtptest.Server, fired *atomic.Int32, err error) {
	t.Helper()
	require.Error(t, err, "send succeeded")
	assert.EqualValues(t, 1, fired.Load(), "veto fired count (err: %v)", err)
	assert.Zero(t, srv.Count(), "server recorded messages")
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
