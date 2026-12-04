package test_test

import (
	"bytes"
	"errors"
	"net/smtp"
	"net/textproto"
	"testing"

	"gopkg.in/gomail.v2"

	"github.com/amikai/testkit/smtptest"
)

func newGomailV2Msg(to ...string) *gomail.Message {
	m := gomail.NewMessage()
	m.SetHeader("From", sender)
	m.SetHeader("To", to...)
	m.SetHeader("Subject", "from gomail.v2")
	m.SetDateHeader("Date", fixedDate)
	m.SetBody("text/plain", body)
	return m
}

func TestGomailV2(t *testing.T) {
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			srv := newServer(t, md.newServer)
			host, port := localhostPort(t, srv)
			d := gomail.NewDialer(host, port, user, pass)
			d.TLSConfig = localhostTLSConfig(srv)
			d.SSL = md.name == "smtps"
			if md.name == "plain" {
				// With Auth unset, gomail picks CRAM-MD5 whenever it is
				// advertised; the TLS modes cover that default.
				d.Auth = smtp.PlainAuth("", user, pass, host)
			}
			msg := newGomailV2Msg(rcpt)
			var want bytes.Buffer
			if _, err := msg.WriteTo(&want); err != nil {
				t.Fatal(err)
			}

			if err := d.DialAndSend(msg); err != nil {
				t.Fatal(err)
			}

			m := onlyMessage(t, srv)
			assertSameMIME(t, m.Data, want.Bytes())
		})
	}
}

func TestGomailV2Rejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.inject(srv)
			host, port := localhostPort(t, srv)
			s, err := gomail.NewDialer(host, port, user, pass).Dial()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()

			// gomail.Send flattens the error with %v; SendCloser.Send keeps
			// the *textproto.Error from net/smtp.
			err = s.Send(sender, v.to, newGomailV2Msg(v.to...))

			code := 0
			if tpe, ok := errors.AsType[*textproto.Error](err); ok {
				code = tpe.Code
			}
			assertVetoed(t, srv, fired, err, code, v.code)
		})
	}
}
