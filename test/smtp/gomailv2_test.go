package smtp_test

import (
	"bytes"
	"net/smtp"
	"net/textproto"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	type modeCase struct {
		ssl       bool
		plainAuth bool
	}
	cases := byMode[modeCase]{
		plain:    modeCase{plainAuth: true},
		starttls: modeCase{},
		smtps:    modeCase{ssl: true},
	}
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, tc modeCase) {
		host, port := localhostPort(t, srv)
		d := gomail.NewDialer(host, port, user, pass)
		d.TLSConfig = localhostTLSConfig(srv)
		d.SSL = tc.ssl
		if tc.plainAuth {
			// With Auth unset, gomail picks CRAM-MD5 whenever it is
			// advertised; the TLS modes cover that default.
			d.Auth = smtp.PlainAuth("", user, pass, host)
		}
		msg := newGomailV2Msg(rcpt)
		var want bytes.Buffer
		_, err := msg.WriteTo(&want)
		require.NoError(t, err)

		require.NoError(t, d.DialAndSend(msg))

		m := onlyMessage(t, srv)
		assertSameMIME(t, m.Data, want.Bytes())
	})
}

func TestGomailV2Rejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			host, port := localhostPort(t, srv)
			s, err := gomail.NewDialer(host, port, user, pass).Dial()
			require.NoError(t, err)
			defer s.Close()

			// gomail.Send flattens the error with %v; SendCloser.Send keeps
			// the *textproto.Error from net/smtp.
			err = s.Send(sender, v.to, newGomailV2Msg(v.to...))

			assertVetoed(t, srv, fired, err)
			var tpe *textproto.Error
			require.ErrorAs(t, err, &tpe)
			assert.Equal(t, v.code, tpe.Code)
		})
	}
}
