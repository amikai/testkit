package test_test

import (
	"errors"
	"net/textproto"
	"testing"
	"time"

	simplemail "github.com/xhit/go-simple-mail/v2"

	"github.com/amikai/testkit/smtptest"
)

func newGoSimpleMailMsg(to ...string) *simplemail.Email {
	return simplemail.NewMSG().
		SetFrom(sender).
		AddTo(to...).
		SetSubject("from go-simple-mail").
		SetDate(fixedDate.Format("2006-01-02 15:04:05 MST")).
		SetBody(simplemail.TextPlain, body)
}

func connectGoSimpleMail(t *testing.T, srv *smtptest.Server, enc simplemail.Encryption, auth simplemail.AuthType) *simplemail.SMTPClient {
	t.Helper()
	host, port := localhostPort(t, srv)
	s := simplemail.NewSMTPClient()
	s.Host, s.Port = host, port
	s.Username, s.Password = user, pass
	s.Encryption, s.Authentication = enc, auth
	s.RequireSTARTTLS = enc == simplemail.EncryptionSTARTTLS
	s.TLSConfig = localhostTLSConfig(srv)
	s.ConnectTimeout, s.SendTimeout = 5*time.Second, 5*time.Second
	c, err := s.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestGoSimpleMail(t *testing.T) {
	cases := map[string]struct {
		enc  simplemail.Encryption
		auth simplemail.AuthType
	}{
		"plain":    {simplemail.EncryptionNone, simplemail.AuthPlain},
		"starttls": {simplemail.EncryptionSTARTTLS, simplemail.AuthLogin},
		"smtps":    {simplemail.EncryptionSSLTLS, simplemail.AuthPlain},
	}
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			srv := newServer(t, md.newServer)
			tc := cases[md.name]
			c := connectGoSimpleMail(t, srv, tc.enc, tc.auth)
			msg := newGoSimpleMailMsg(rcpt)
			if err := msg.GetError(); err != nil {
				t.Fatal(err)
			}

			if err := msg.Send(c); err != nil {
				t.Fatal(err)
			}

			m := onlyMessage(t, srv)
			assertSameMIME(t, m.Data, []byte(msg.GetMessage()))
		})
	}
}

func TestGoSimpleMailRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.inject(srv)
			c := connectGoSimpleMail(t, srv, simplemail.EncryptionNone, simplemail.AuthPlain)

			err := newGoSimpleMailMsg(v.to...).Send(c)

			code := 0
			if tpe, ok := errors.AsType[*textproto.Error](err); ok {
				code = tpe.Code
			}
			assertVetoed(t, srv, fired, err, code, v.code)
		})
	}
}
