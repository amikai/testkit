package smtp_test

import (
	"bytes"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jordan-wright/email"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
)

func newJordanWrightMsg(to ...string) *email.Email {
	e := email.NewEmail()
	e.From = sender
	e.To = to
	e.Subject = "from jordan-wright/email"
	e.Text = []byte(body)
	// Bytes generates these two on every call unless they are set.
	e.Headers.Set("Date", fixedDate.Format(time.RFC1123Z))
	e.Headers.Set("Message-Id", "<jordan-wright@example.com>")
	return e
}

func jordanWrightTarget(t *testing.T, srv *smtptest.Server) (string, smtp.Auth) {
	t.Helper()
	host, port := localhostPort(t, srv)
	return net.JoinHostPort(host, strconv.Itoa(port)), smtp.PlainAuth("", user, pass, host)
}

// GoDoc of Email.Sender: "override From as SMTP envelope sender (optional)".
func TestJordanWrightEmailPoolSender(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/jordan-wright/email/issues/171")
	}
	srv := newServer(t, smtptest.NewSTARTTLSServer)
	addr, auth := jordanWrightTarget(t, srv)
	p, err := email.NewPool(addr, 1, auth, localhostTLSConfig(srv))
	require.NoError(t, err)
	t.Cleanup(p.Close)
	e := newJordanWrightMsg(rcpt)
	e.Sender = "bounce@example.com"

	require.NoError(t, p.Send(e, 5*time.Second))

	// onlyMessage expects sender as the envelope sender.
	m := waitMessages(t, srv, 1)[0]
	assert.Equal(t, "bounce@example.com", m.From)
	got, err := mail.ReadMessage(bytes.NewReader(m.Data))
	require.NoError(t, err)
	from, err := got.Header.AddressList("From")
	require.NoError(t, err)
	require.Len(t, from, 1)
	assert.Equal(t, sender, from[0].Address)
}

// GoDoc of SendWithStartTLS: "sends an email over TLS using STARTTLS". A server
// without STARTTLS is also what a client sees when someone on the path strips
// the extension.
func TestJordanWrightEmailStartTLSNotOffered(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in jordan-wright/email 943e75f, not reported yet: SendWithStartTLS sends in plaintext when the server does not offer STARTTLS")
	}
	srv := smtptest.NewServer(t)

	err := newJordanWrightMsg(rcpt).SendWithStartTLS(srv.Addr, nil, localhostTLSConfig(srv))

	require.Error(t, err)
	assert.Zero(t, srv.Count(), "message sent in plaintext")
}
