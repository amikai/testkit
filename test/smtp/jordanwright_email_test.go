package smtp_test

import (
	"crypto/tls"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jordan-wright/email"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func newJordanWrightEmail(t *testing.T, to ...string) *email.Email {
	t.Helper()
	e := email.NewEmail()
	e.From = sender
	e.To = to
	e.Subject = "from jordan-wright/email"
	e.Text = []byte(body)
	_, err := e.Attach(strings.NewReader("attachment-bytes"), "report.txt", "text/plain")
	require.NoError(t, err)
	return e
}

func TestJordanWrightEmailInterop(t *testing.T) {
	skipUnlessClientHuntSMTP(t)

	t.Run("plain_starttls_and_smtps", func(t *testing.T) {
		forEachMode(t, byMode[string]{
			plain:    "plain",
			starttls: "starttls",
			smtps:    "smtps",
		}, func(t *testing.T, srv *smtptest.Server, mode string) {
			host, _ := splitAddr(t, srv)
			auth := smtp.PlainAuth("", user, pass, host)
			e := newJordanWrightEmail(t, rcpt)

			var err error
			switch mode {
			case "plain":
				err = e.Send(srv.Addr, auth)
			case "starttls":
				err = e.SendWithStartTLS(srv.Addr, auth, localhostTLSConfig(srv))
			case "smtps":
				// SendWithTLS passes tlsCfg.ServerName rather than host from addr into
				// smtp.NewClient, so ServerName must match auth's host.
				tlsCfg := srv.ClientTLSConfig()
				tlsCfg.ServerName = host
				err = e.SendWithTLS(srv.Addr, auth, tlsCfg)
			}
			require.NoError(t, err)

			m := onlyMessage(t, srv)
			assert.Contains(t, string(m.Data), "report.txt")
		})
	})

	t.Run("single_worker_pool_reuse_and_segmented_stream", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		segLn := wiretest.WrapListener(rawLn, wiretest.StreamFault{
			MaxSegment: 7,
			Delay:      time.Millisecond,
		})

		srv := smtptest.NewUnstartedServer()
		srv.Listener = segLn
		srv.SetUser(user, pass)
		srv.Start()
		t.Cleanup(srv.Close)

		host, _ := splitAddr(t, srv)
		pool, err := email.NewPool(srv.Addr, 1, smtp.PlainAuth("", user, pass, host))
		require.NoError(t, err)
		t.Cleanup(pool.Close)

		for range 3 {
			require.NoError(t, pool.Send(newJordanWrightEmail(t, rcpt), 3*time.Second))
		}
		msgs := waitMessages(t, srv, 3)
		assert.Len(t, msgs, 3)
	})

	t.Run("veto_errors", func(t *testing.T) {
		for _, v := range vetoes {
			t.Run(v.name, func(t *testing.T) {
				srv := newServer(t, smtptest.NewTestServer)
				fired := v.arm(srv)
				host, _ := splitAddr(t, srv)
				err := newJordanWrightEmail(t, v.to...).Send(srv.Addr, smtp.PlainAuth("", user, pass, host))
				assertVetoed(t, srv, fired, err)
			})
		}
	})

	t.Run("upstream_bug_silent_starttls_downgrade_to_plaintext", func(t *testing.T) {
		skipUpstreamSMTPBug(t, "jordan-wright/email@v4.0.0 email.go:663 SendWithStartTLS silently falls back to plaintext when server omits 250-STARTTLS")

		plainSrv := newServer(t, smtptest.NewTestServer)
		tlsRef := smtptest.NewTestSTARTTLSServer(t)
		host, _ := splitAddr(t, plainSrv)

		err := newJordanWrightEmail(t, rcpt).SendWithStartTLS(
			plainSrv.Addr,
			smtp.PlainAuth("", user, pass, host),
			localhostTLSConfig(tlsRef),
		)
		require.Error(t, err, "SendWithStartTLS must reject a plaintext server that does not advertise STARTTLS")
	})

	t.Run("upstream_bug_sendwithtls_empty_servername_breaks_auth", func(t *testing.T) {
		skipUpstreamSMTPBug(t, "jordan-wright/email@v4.0.0 email.go:585 passes t.ServerName (empty when omitted) instead of addr host to smtp.NewClient, causing PlainAuth 'wrong host name'")

		tlsSrv := newServer(t, smtptest.NewTestTLSServer)
		_, port := splitAddr(t, tlsSrv)
		dialAddr := net.JoinHostPort("localhost", port)

		err := newJordanWrightEmail(t, rcpt).SendWithTLS(
			dialAddr,
			smtp.PlainAuth("", user, pass, "localhost"),
			&tls.Config{RootCAs: tlsSrv.CertPool()},
		)
		require.NoError(t, err)
	})

	t.Run("upstream_bug_pool_concurrent_data_race", func(t *testing.T) {
		skipUpstreamSMTPBug(t, "jordan-wright/email@v4.0.0 pool.go:87,145,176,270,362 unsynchronized p.created and p.lastBuildErr accesses trigger -race")

		srv := newServer(t, smtptest.NewTestServer)
		host, _ := splitAddr(t, srv)
		pool, err := email.NewPool(srv.Addr, 4, smtp.PlainAuth("", user, pass, host))
		require.NoError(t, err)

		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = pool.Send(newJordanWrightEmail(t, rcpt), 2*time.Second)
			}()
		}
		wg.Wait()
		pool.Close()
	})
}
