package smtp_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"testing"
	"testing/iotest"
	"time"

	"github.com/domodwyer/mailyak/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
)

// newMailyak returns a message bound to srv. mailyak.New upgrades with STARTTLS
// if it is offered but takes no TLS config, so only implicit TLS can trust the
// server's certificate.
func newMailyak(t *testing.T, srv *smtptest.Server, implicitTLS bool, to ...string) *mailyak.MailYak {
	t.Helper()
	host, port := localhostPort(t, srv)
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	auth := smtp.PlainAuth("", user, pass, host)
	m := mailyak.New(addr, auth)
	if implicitTLS {
		var err error
		m, err = mailyak.NewWithTLS(addr, auth, localhostTLSConfig(srv))
		require.NoError(t, err)
	}
	m.From(sender)
	m.To(to...)
	m.Subject("from mailyak")
	m.Plain().Set(body)
	return m
}

// Send reports the attachment's read error, so the server must not have
// accepted a message: a caller that retries would deliver a second one.
func TestMailyakAttachmentReadError(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/domodwyer/mailyak/issues/93")
	}
	srv := newServer(t, smtptest.NewServer)
	m := newMailyak(t, srv, false, rcpt)
	errRead := errors.New("disk error")
	// Larger than the buffers in between, so part of the message is on the wire
	// before the read fails.
	m.Attach("big.bin", io.MultiReader(bytes.NewReader(make([]byte, 20000)), iotest.ErrReader(errRead)))

	err := m.Send()

	require.ErrorIs(t, err, errRead)
	assert.Never(t, func() bool { return srv.Count() > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"server accepted a truncated message")
}
