package smtp_test

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
)

const (
	user   = "alice"
	pass   = "s3cret"
	sender = "sender@example.com"
	rcpt   = "rcpt@example.com"

	body = "hello\r\n.leading dot\r\n"
)

var fixedDate = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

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

func waitMessages(t *testing.T, srv *smtptest.Server, n int) []smtptest.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, n)
	require.NoError(t, err)
	require.Len(t, msgs, n)
	return msgs
}
