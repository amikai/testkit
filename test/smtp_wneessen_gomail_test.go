package test_test

import (
	"bytes"
	"errors"
	"testing"

	gomail "github.com/wneessen/go-mail"

	"github.com/amikai/testkit/smtptest"
)

func newGoMailMsg(t *testing.T, to ...string) *gomail.Msg {
	t.Helper()
	m := gomail.NewMsg()
	if err := m.From(sender); err != nil {
		t.Fatal(err)
	}
	if err := m.To(to...); err != nil {
		t.Fatal(err)
	}
	m.Subject("from go-mail")
	m.SetDateWithValue(fixedDate)
	m.SetMessageIDWithValue("go-mail@example.com")
	m.SetBodyString(gomail.TypeTextPlain, body)
	return m
}

func newGoMailClient(t *testing.T, srv *smtptest.Server, opts ...gomail.Option) *gomail.Client {
	t.Helper()
	host, port := hostPort(t, srv)
	opts = append([]gomail.Option{
		gomail.WithPort(port),
		gomail.WithUsername(user),
		gomail.WithPassword(pass),
	}, opts...)
	c, err := gomail.NewClient(host, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWneessenGoMail(t *testing.T) {
	cases := map[string][]gomail.Option{
		"plain":    {gomail.WithTLSPolicy(gomail.NoTLS), gomail.WithSMTPAuth(gomail.SMTPAuthPlainNoEnc)},
		"starttls": {gomail.WithTLSPolicy(gomail.TLSMandatory), gomail.WithSMTPAuth(gomail.SMTPAuthLogin)},
		"smtps":    {gomail.WithSSL(), gomail.WithSMTPAuth(gomail.SMTPAuthPlain)},
	}
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			srv := newServer(t, md.newServer)
			opts := cases[md.name]
			if cfg := srv.ClientTLSConfig(); cfg != nil {
				opts = append(opts, gomail.WithTLSConfig(cfg))
			}
			msg := newGoMailMsg(t, rcpt)
			var want bytes.Buffer
			if _, err := msg.WriteTo(&want); err != nil {
				t.Fatal(err)
			}

			if err := newGoMailClient(t, srv, opts...).DialAndSend(msg); err != nil {
				t.Fatal(err)
			}

			m := onlyMessage(t, srv)
			if !bytes.Equal(m.Data, want.Bytes()) {
				t.Fatalf("Data = %q, want %q", m.Data, want.Bytes())
			}
		})
	}
}

func TestWneessenGoMailRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.inject(srv)
			c := newGoMailClient(t, srv, gomail.WithTLSPolicy(gomail.NoTLS), gomail.WithSMTPAuth(gomail.SMTPAuthPlainNoEnc))

			err := c.DialAndSend(newGoMailMsg(t, v.to...))

			code := 0
			if se, ok := errors.AsType[*gomail.SendError](err); ok {
				code = se.ErrorCode()
			}
			assertVetoed(t, srv, fired, err, code, v.code)
		})
	}
}
