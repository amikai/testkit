package smtp_test

import (
	"os"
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

func TestGoSimpleMailSendTimeout(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/xhit/go-simple-mail/issues/128")
	}
	srv := newServer(t, smtptest.NewServer)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Stage == smtptest.StageCommand && ex.Verb == "MAIL" {
			ex.Delay = 1500 * time.Millisecond
		}
	})

	host, port := localhostPort(t, srv)
	s := simplemail.NewSMTPClient()
	s.Host, s.Port = host, port
	s.Username, s.Password = user, pass
	s.Encryption, s.Authentication = simplemail.EncryptionNone, simplemail.AuthPlain
	s.ConnectTimeout, s.SendTimeout = 2*time.Second, 200*time.Millisecond
	c, err := s.Connect()
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	t.Cleanup(srv.Close)

	msg := newGoSimpleMailMsg(rcpt)
	require.NoError(t, msg.GetError())

	start := time.Now()
	err = msg.Send(c)
	elapsed := time.Since(start)

	require.Error(t, err)
	require.Less(t, elapsed, 600*time.Millisecond, "SendTimeout=%v blocked for %v", s.SendTimeout, elapsed)
}
