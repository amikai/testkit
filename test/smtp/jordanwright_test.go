package smtp_test

import (
	"bytes"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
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

func TestJordanWrightEmail(t *testing.T) {
	type sendFunc func(e *email.Email, srv *smtptest.Server, addr string, auth smtp.Auth) error
	cases := byMode[sendFunc]{
		plain: func(e *email.Email, _ *smtptest.Server, addr string, auth smtp.Auth) error {
			return e.Send(addr, auth)
		},
		starttls: func(e *email.Email, srv *smtptest.Server, addr string, auth smtp.Auth) error {
			return e.SendWithStartTLS(addr, auth, localhostTLSConfig(srv))
		},
		smtps: func(e *email.Email, srv *smtptest.Server, addr string, auth smtp.Auth) error {
			return e.SendWithTLS(addr, auth, localhostTLSConfig(srv))
		},
	}
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, send sendFunc) {
		addr, auth := jordanWrightTarget(t, srv)
		e := newJordanWrightMsg(rcpt)
		want, err := e.Bytes()
		require.NoError(t, err)

		require.NoError(t, send(e, srv, addr, auth))

		m := onlyMessage(t, srv)
		assertSameMIME(t, m.Data, want)
	})
}

func TestJordanWrightEmailRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewServer)
			fired := v.arm(srv)
			addr, auth := jordanWrightTarget(t, srv)

			err := newJordanWrightMsg(v.to...).Send(addr, auth)

			assertVetoed(t, srv, fired, err)
			var tpe *textproto.Error
			require.ErrorAs(t, err, &tpe)
			assert.Equal(t, v.code, tpe.Code)
		})
	}
}

// A rejected message must not cost the pool its only connection: the pool
// resets the session and sends the next message on it.
func TestJordanWrightEmailPoolReusesConnectionAfterReject(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewSTARTTLSServer)
			fired := v.arm(srv)
			addr, auth := jordanWrightTarget(t, srv)
			p, err := email.NewPool(addr, 1, auth, localhostTLSConfig(srv))
			require.NoError(t, err)
			t.Cleanup(p.Close)

			err = p.Send(newJordanWrightMsg(v.to...), 5*time.Second)
			assertVetoed(t, srv, fired, err)

			srv.SetOnExchange(nil)
			require.NoError(t, p.Send(newJordanWrightMsg(rcpt), 5*time.Second))
			m := onlyMessage(t, srv)
			assert.EqualValues(t, 1, m.ConnID, "sent on a new connection")
		})
	}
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
