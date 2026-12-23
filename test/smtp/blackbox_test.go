package smtp_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	bbconfig "github.com/prometheus/blackbox_exporter/config"
	"github.com/prometheus/blackbox_exporter/prober"
	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func TestBlackboxExporterProbeTCPSMTPInterop(t *testing.T) {
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("starttls_upgrade_over_segmented_stream", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		segLn := wiretest.WrapListener(rawLn, wiretest.StreamFault{
			MaxSegment: 4,
			Delay:      time.Millisecond,
		})

		srv := smtptest.NewUnstartedServer()
		srv.Listener = segLn
		srv.TLS = &tls.Config{}
		srv.Start()
		t.Cleanup(srv.Close)

		cert := srv.Certificate()
		require.NotNil(t, cert)
		caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))

		// Note: blackbox_exporter prober/query_response.go appends only '\n' to Send,
		// so strict RFC 5321 SMTP probes require trailing '\r' in each Send step.
		mod := bbconfig.Module{
			Prober:  "tcp",
			Timeout: 3 * time.Second,
			TCP: bbconfig.TCPProbe{
				IPProtocol: "ip4",
				TLSConfig: pconfig.TLSConfig{
					CA:         caPEM,
					ServerName: "localhost",
				},
				QueryResponse: []bbconfig.QueryResponse{
					{Expect: bbconfig.MustNewRegexp(`^220 `)},
					{Send: "EHLO blackbox.example.com\r"},
					{Expect: bbconfig.MustNewRegexp(`^250[- ]STARTTLS`)},
					{Send: "STARTTLS\r"},
					{Expect: bbconfig.MustNewRegexp(`^220 `), StartTLS: true},
					{Send: "EHLO blackbox.example.com\r"},
					{Expect: bbconfig.MustNewRegexp(`^250 `)},
					{Send: "QUIT\r"},
					{Expect: bbconfig.MustNewRegexp(`^221 `)},
				},
			},
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		ok := prober.ProbeTCP(ctx, srv.Addr, mod, prometheus.NewRegistry(), discardLogger)
		assert.True(t, ok)
	})

}
