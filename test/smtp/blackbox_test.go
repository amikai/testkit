package smtp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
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

func skipUnlessClientHuntSMTP(t *testing.T) {
	t.Helper()
	if os.Getenv("TESTKIT_CLIENT_HUNT") == "" {
		t.Skip("pending client-hunt enablement; set TESTKIT_CLIENT_HUNT=1 to run")
	}
}

func skipUpstreamSMTPBug(t *testing.T, bug string) {
	t.Helper()
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("known upstream bug: " + bug + " (set TESTKIT_UPSTREAM_BUGS=1 to reproduce)")
	}
}

func generateLoopbackCertForBlackbox(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, caPEM
}

func TestBlackboxExporterProbeTCPSMTPInterop(t *testing.T) {
	skipUnlessClientHuntSMTP(t)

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

	t.Run("upstream_bug_tls_and_starttls_duplicate_mustregister_panic", func(t *testing.T) {
		skipUpstreamSMTPBug(t, "prometheus/blackbox_exporter@v0.30.0 prober/query_response.go:209 calls registry.MustRegister twice and panics when TCP.TLS and QueryResponse.StartTLS both complete")

		tlsCert, caPEM := generateLoopbackCertForBlackbox(t)
		tlsCfg := &tls.Config{Certificates: []tls.Certificate{tlsCert}}

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		srv := smtptest.NewUnstartedServer()
		srv.Listener = tls.NewListener(rawLn, tlsCfg)
		srv.TLS = tlsCfg
		srv.Start()
		t.Cleanup(srv.Close)

		mod := bbconfig.Module{
			Prober:  "tcp",
			Timeout: 2 * time.Second,
			TCP: bbconfig.TCPProbe{
				IPProtocol: "ip4",
				TLS:        true,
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
				},
			},
		}

		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		assert.NotPanics(t, func() {
			_ = prober.ProbeTCP(ctx, srv.Addr, mod, prometheus.NewRegistry(), discardLogger)
		})
	})
}
