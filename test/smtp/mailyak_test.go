package smtp_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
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

// mailyakText returns the text/plain part of a captured message. mailyak picks
// new multipart boundaries for every rendering, so the raw bytes of two
// renderings cannot be compared.
func mailyakText(t *testing.T, h textproto.MIMEHeader, r io.Reader) string {
	t.Helper()
	mt, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	require.NoError(t, err)
	if mt == "text/plain" {
		if h.Get("Content-Transfer-Encoding") == "quoted-printable" {
			r = quotedprintable.NewReader(r)
		}
		b, err := io.ReadAll(r)
		require.NoError(t, err)
		return string(b)
	}
	require.Contains(t, mt, "multipart/")
	p, err := multipart.NewReader(r, params["boundary"]).NextRawPart()
	require.NoError(t, err)
	return mailyakText(t, p.Header, p)
}

func TestMailyak(t *testing.T) {
	for _, tc := range []struct {
		name      string
		newServer func(testing.TB) *smtptest.Server
		tls       bool
	}{
		{"plain", smtptest.NewServer, false},
		{"smtps", smtptest.NewTLSServer, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, tc.newServer)

			require.NoError(t, newMailyak(t, srv, tc.tls, rcpt).Send())

			m := onlyMessage(t, srv)
			got, err := mail.ReadMessage(bytes.NewReader(m.Data))
			require.NoError(t, err)
			assert.Equal(t, "from mailyak", got.Header.Get("Subject"))
			assert.Equal(t, body, mailyakText(t, textproto.MIMEHeader(got.Header), got.Body))
		})
	}
}

// mailyak must not fall back to plaintext when the STARTTLS certificate is not
// trusted, or it would send the password in the clear.
func TestMailyakSTARTTLSUntrustedCertificate(t *testing.T) {
	srv := newServer(t, smtptest.NewSTARTTLSServer)

	err := newMailyak(t, srv, false, rcpt).Send()

	var unknown x509.UnknownAuthorityError
	require.ErrorAs(t, err, &unknown)
	assert.Zero(t, srv.Count(), "server recorded messages")
}

func TestMailyakRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewServer)
			fired := v.arm(srv)

			err := newMailyak(t, srv, false, v.to...).Send()

			assertVetoed(t, srv, fired, err)
			var tpe *textproto.Error
			require.ErrorAs(t, err, &tpe)
			assert.Equal(t, v.code, tpe.Code)
		})
	}
}

// Send reports the attachment's read error, so the server must not have
// accepted a message: a caller that retries would deliver a second one.
func TestMailyakAttachmentReadError(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug, not reported yet: mailyak v3.6.2 delivers a truncated message when reading an attachment fails")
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
