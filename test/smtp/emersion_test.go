package smtp_test

import (
	"strings"
	"testing"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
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
