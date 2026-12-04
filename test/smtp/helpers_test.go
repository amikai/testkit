package smtp_test

import (
	"bytes"
	"context"
	"crypto/fips140"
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

	body = "hello\r\n.leading dot\r\n"
)

var fixedDate = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

type byMode[T any] struct {
	plain    T
	starttls T
	smtps    T
}

func forEachMode[T any](t *testing.T, cases byMode[T], fn func(t *testing.T, srv *smtptest.Server, tc T)) {
	t.Helper()
	modes := []struct {
		name      string
		newServer func(testing.TB) *smtptest.Server
		tc        T
	}{
		{"plain", smtptest.NewTestServer, cases.plain},
		{"starttls", smtptest.NewTestSTARTTLSServer, cases.starttls},
		{"smtps", smtptest.NewTestTLSServer, cases.smtps},
	}
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			fn(t, newServer(t, md.newServer), md.tc)
		})
	}
}

func newServer(t *testing.T, newSrv func(testing.TB) *smtptest.Server) *smtptest.Server {
	t.Helper()
	srv := newSrv(t)
	srv.SetUser(user, pass)
	return srv
}

func splitAddr(t *testing.T, srv *smtptest.Server) (host, port string) {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)
	return host, port
}

func hostPort(t *testing.T, srv *smtptest.Server) (string, int) {
	t.Helper()
	host, p := splitAddr(t, srv)
	port, err := strconv.Atoi(p)
	require.NoError(t, err)
	return host, port
}

// go-simple-mail/v2 joins host and port without brackets, which breaks IPv6 literals.
func localhostPort(t *testing.T, srv *smtptest.Server) (string, int) {
	t.Helper()
	_, port := hostPort(t, srv)
	return "localhost", port
}

func localhostTLSConfig(srv *smtptest.Server) *tls.Config {
	cfg := srv.ClientTLSConfig()
	if cfg != nil {
		cfg.ServerName = "localhost"
	}
	return cfg
}

func skipCRAMMD5UnderFIPS(t testing.TB) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("CRAM-MD5 is not offered under fips140=only")
	}
}

func waitMessages(t *testing.T, srv *smtptest.Server, n int) []smtptest.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, n)
	require.NoError(t, err)
	require.Len(t, msgs, n)
	return msgs
}

func onlyMessage(t *testing.T, srv *smtptest.Server) smtptest.Message {
	t.Helper()
	m := waitMessages(t, srv, 1)[0]
	assert.Equal(t, user, m.AuthUser)
	assert.Equal(t, sender, m.From)
	assert.Equal(t, []string{rcpt}, m.To)
	assert.Equal(t, srv.Certificate() != nil, m.TLS != nil, "session TLS state")
	assert.Contains(t, string(m.Data), "\r\n.leading dot\r\n", "Data lost the leading-dot line")
	return m
}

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

type veto struct {
	name     string
	code     int
	to       []string
	singleTo string
	match    func(*smtptest.Exchange) bool
}

const vetoText = "x.0.0 vetoed by test"

var vetoes = []veto{
	{"rcpt-550", 550, []string{rcpt, goneRcpt}, goneRcpt, func(ex *smtptest.Exchange) bool {
		return ex.Verb == "RCPT" && strings.Contains(ex.Arg, "<"+goneRcpt+">")
	}},
	{"dataend-451", 451, []string{rcpt}, rcpt, func(ex *smtptest.Exchange) bool {
		return ex.Stage == smtptest.StageDataEnd && len(ex.Data) > 0
	}},
}

func (v veto) arm(srv *smtptest.Server) *atomic.Int32 {
	var fired atomic.Int32
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if v.match(ex) {
			fired.Add(1)
			ex.Respond(v.code, vetoText)
		}
	})
	return &fired
}

func assertVetoed(t *testing.T, srv *smtptest.Server, fired *atomic.Int32, err error) {
	t.Helper()
	require.Error(t, err, "send succeeded")
	assert.EqualValues(t, 1, fired.Load(), "veto fired count (err: %v)", err)
	assert.Zero(t, srv.Count(), "server recorded messages")
}
