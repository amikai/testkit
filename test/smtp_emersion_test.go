package test_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"github.com/amikai/testkit/smtptest"
)

const emersionData = "Subject: from go-smtp\r\n\r\n" + body

func TestEmersionGoSMTP(t *testing.T) {
	cases := map[string]struct {
		dial func(srv *smtptest.Server) (*smtp.Client, error)
		auth sasl.Client
	}{
		"plain": {
			dial: func(srv *smtptest.Server) (*smtp.Client, error) { return smtp.Dial(srv.Addr) },
			auth: sasl.NewPlainClient("", user, pass),
		},
		"starttls": {
			dial: func(srv *smtptest.Server) (*smtp.Client, error) {
				return smtp.DialStartTLS(srv.Addr, srv.ClientTLSConfig())
			},
			auth: sasl.NewLoginClient(user, pass),
		},
		"smtps": {
			dial: func(srv *smtptest.Server) (*smtp.Client, error) {
				return smtp.DialTLS(srv.Addr, srv.ClientTLSConfig())
			},
			auth: sasl.NewPlainClient("", user, pass),
		},
	}
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			srv := newServer(t, md.newServer)
			tc := cases[md.name]
			c, err := tc.dial(srv)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Auth(tc.auth); err != nil {
				t.Fatal(err)
			}
			if err := c.SendMail(sender, []string{rcpt}, strings.NewReader(emersionData)); err != nil {
				t.Fatal(err)
			}
			if err := c.Quit(); err != nil {
				t.Fatal(err)
			}

			m := onlyMessage(t, srv)
			if string(m.Data) != emersionData {
				t.Fatalf("Data = %q, want %q", m.Data, emersionData)
			}
		})
	}
}

func TestEmersionGoSMTPRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.inject(srv)
			// The package-level smtp.SendMail requires STARTTLS, so drive the
			// client directly over plaintext.
			c, err := smtp.Dial(srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Auth(sasl.NewPlainClient("", user, pass)); err != nil {
				t.Fatal(err)
			}

			err = c.SendMail(sender, v.to, strings.NewReader(emersionData))

			code := 0
			if se, ok := errors.AsType[*smtp.SMTPError](err); ok {
				code = se.Code
			}
			assertVetoed(t, srv, fired, err, code, v.code)
		})
	}
}
