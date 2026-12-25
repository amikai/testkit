package smtp_test

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	gomail "github.com/wneessen/go-mail"

	"github.com/amikai/testkit/smtptest"
)

func newGoMailMsg(t *testing.T, to ...string) *gomail.Msg {
	t.Helper()
	m := gomail.NewMsg()
	require.NoError(t, m.From(sender))
	require.NoError(t, m.To(to...))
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
	require.NoError(t, err)
	return c
}

func TestWneessenGoMailOpportunisticAuthConcurrent(t *testing.T) {
	srv := newServer(t, smtptest.NewSTARTTLSServer)
	c := newGoMailClient(t, srv,
		gomail.WithTLSPolicy(gomail.TLSMandatory),
		gomail.WithTLSConfig(srv.ClientTLSConfig()),
		gomail.WithOpportunisticSMTPAuth(gomail.SMTPAuthSCRAMSHA256),
	)

	const workers = 4
	msgs := make([]*gomail.Msg, workers)
	for i := range workers {
		msgs[i] = newGoMailMsg(t, rcpt)
	}

	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			errs[i] = c.DialAndSend(msgs[i])
		})
	}
	wg.Wait()

	for _, err := range errs {
		require.NoError(t, err)
	}
	waitMessages(t, srv, workers)
}
