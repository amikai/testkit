package smtp_test

import (
	"bytes"
	"os"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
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

func TestWneessenGoMail(t *testing.T) {
	cases := byMode[[]gomail.Option]{
		plain:    []gomail.Option{gomail.WithTLSPolicy(gomail.NoTLS), gomail.WithSMTPAuth(gomail.SMTPAuthPlainNoEnc)},
		starttls: []gomail.Option{gomail.WithTLSPolicy(gomail.TLSMandatory), gomail.WithSMTPAuth(gomail.SMTPAuthLogin)},
		smtps:    []gomail.Option{gomail.WithSSL(), gomail.WithSMTPAuth(gomail.SMTPAuthPlain)},
	}
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, opts []gomail.Option) {
		if cfg := srv.ClientTLSConfig(); cfg != nil {
			opts = append(opts, gomail.WithTLSConfig(cfg))
		}
		msg := newGoMailMsg(t, rcpt)
		var want bytes.Buffer
		_, err := msg.WriteTo(&want)
		require.NoError(t, err)

		require.NoError(t, newGoMailClient(t, srv, opts...).DialAndSend(msg))

		m := onlyMessage(t, srv)
		assert.Equal(t, want.String(), string(m.Data))
	})
}

func TestWneessenGoMailRejected(t *testing.T) {
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			c := newGoMailClient(t, srv, gomail.WithTLSPolicy(gomail.NoTLS), gomail.WithSMTPAuth(gomail.SMTPAuthPlainNoEnc))

			err := c.DialAndSend(newGoMailMsg(t, v.to...))

			assertVetoed(t, srv, fired, err)
			var se *gomail.SendError
			require.ErrorAs(t, err, &se)
			assert.Equal(t, v.code, se.ErrorCode())
		})
	}
}

func TestWneessenGoMailOpportunisticAuthConcurrent(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/wneessen/go-mail/issues/691")
	}
	srv := newServer(t, smtptest.NewTestSTARTTLSServer)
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
