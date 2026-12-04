package smtp_test

import (
	"net/textproto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	return c
}

func TestGoSimpleMail(t *testing.T) {
	type modeCase struct {
		enc  simplemail.Encryption
		auth simplemail.AuthType
	}
	cases := byMode[modeCase]{
		plain:    modeCase{simplemail.EncryptionNone, simplemail.AuthPlain},
		starttls: modeCase{simplemail.EncryptionSTARTTLS, simplemail.AuthLogin},
		smtps:    modeCase{simplemail.EncryptionSSLTLS, simplemail.AuthPlain},
	}
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, tc modeCase) {
		c := connectGoSimpleMail(t, srv, tc.enc, tc.auth)
		msg := newGoSimpleMailMsg(rcpt)
		require.NoError(t, msg.GetError())

		require.NoError(t, msg.Send(c))

		m := onlyMessage(t, srv)
		assertSameMIME(t, m.Data, []byte(msg.GetMessage()))
	})
}

func TestGoSimpleMailRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			c := connectGoSimpleMail(t, srv, simplemail.EncryptionNone, simplemail.AuthPlain)

			err := newGoSimpleMailMsg(v.to...).Send(c)

			assertVetoed(t, srv, fired, err)
			var tpe *textproto.Error
			require.ErrorAs(t, err, &tpe)
			require.Equal(t, v.code, tpe.Code)
		})
	}
}
