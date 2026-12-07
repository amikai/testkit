package smtp_test

import (
	"context"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

const emersionData = "Subject: from go-smtp\r\n\r\n" + body

func TestEmersionGoSMTP(t *testing.T) {
	type modeCase struct {
		dial func(srv *smtptest.Server) (*smtp.Client, error)
		auth sasl.Client
	}
	cases := byMode[modeCase]{
		plain: modeCase{
			dial: func(srv *smtptest.Server) (*smtp.Client, error) { return smtp.Dial(srv.Addr) },
			auth: sasl.NewPlainClient("", user, pass),
		},
		starttls: modeCase{
			dial: func(srv *smtptest.Server) (*smtp.Client, error) {
				return smtp.DialStartTLS(srv.Addr, srv.ClientTLSConfig())
			},
			auth: sasl.NewLoginClient(user, pass),
		},
		smtps: modeCase{
			dial: func(srv *smtptest.Server) (*smtp.Client, error) {
				return smtp.DialTLS(srv.Addr, srv.ClientTLSConfig())
			},
			auth: sasl.NewPlainClient("", user, pass),
		},
	}
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, tc modeCase) {
		c, err := tc.dial(srv)
		require.NoError(t, err)
		defer c.Close()
		require.NoError(t, c.Auth(tc.auth))
		require.NoError(t, c.SendMail(sender, []string{rcpt}, strings.NewReader(emersionData)))
		require.NoError(t, c.Quit())

		m := onlyMessage(t, srv)
		assert.Equal(t, emersionData, string(m.Data))
	})
}

func TestEmersionGoSMTPRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			// The package-level smtp.SendMail requires STARTTLS, so drive the
			// client directly over plaintext.
			c, err := smtp.Dial(srv.Addr)
			require.NoError(t, err)
			defer c.Close()
			require.NoError(t, c.Auth(sasl.NewPlainClient("", user, pass)))

			err = c.SendMail(sender, v.to, strings.NewReader(emersionData))

			assertVetoed(t, srv, fired, err)
			var se *smtp.SMTPError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, v.code, se.Code)
		})
	}
}

func TestEmersionGoSMTPResetOnDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
			DisconnectAfterBytes: 64,
			ResetOnDisconnect:    true,
			Direction:            wiretest.DirInbound,
		})
		srv := smtptest.NewUnstartedServer()
		srv.Listener = ln
		srv.SetUser(user, pass)
		srv.Start()
		defer srv.Close()

		conn, err := ln.DialContext(context.Background(), "pipe", srv.Addr)
		require.NoError(t, err)
		c := smtp.NewClient(conn)
		defer c.Close()

		require.NoError(t, c.Hello("localhost"))
		require.NoError(t, c.Auth(sasl.NewPlainClient("", user, pass)))

		// Sending a message body past the inbound DisconnectAfterBytes cutoff
		// triggers a TCP RST on the server PipeConn, which go-smtp surfaces as
		// syscall.ECONNRESET rather than a clean io.EOF or SMTP error.
		bigBody := strings.Repeat("A", 512) + "\r\n"
		err = c.SendMail(sender, []string{rcpt}, strings.NewReader(bigBody))
		require.ErrorIs(t, err, syscall.ECONNRESET)
	})
}
