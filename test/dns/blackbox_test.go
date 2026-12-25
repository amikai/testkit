package dns_test

import (
	"context"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	bbconfig "github.com/prometheus/blackbox_exporter/config"
	"github.com/prometheus/blackbox_exporter/prober"
	"github.com/prometheus/client_golang/prometheus"
	pconfig "github.com/prometheus/common/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
)

func TestBlackboxExporterProbeDNSInterop(t *testing.T) {
	discardLogger := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("udp_and_tcp_answer_validation", func(t *testing.T) {
		srv := dnstest.NewServer(t)
		srv.AddRecord(dnstest.RecordA("probe.example.com", "192.0.2.55", 60))

		for _, proto := range []string{"udp", "tcp"} {
			t.Run(proto, func(t *testing.T) {
				mod := bbconfig.Module{
					Prober:  "dns",
					Timeout: 2 * time.Second,
					DNS: bbconfig.DNSProbe{
						IPProtocol:        "ip4",
						TransportProtocol: proto,
						QueryName:         "probe.example.com",
						QueryType:         "A",
						Recursion:         true,
						ValidateAnswer: bbconfig.DNSRRValidator{
							FailIfNoneMatchesRegexp: []string{`192\.0\.2\.55`},
						},
					},
				}

				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()

				ok := prober.ProbeDNS(ctx, srv.Addr, mod, prometheus.NewRegistry(), discardLogger)
				assert.True(t, ok)
			})
		}
	})

	t.Run("dot_tls_and_nxdomain_rcode", func(t *testing.T) {
		srv := dnstest.NewTLSServer(t)
		srv.AddRecord(dnstest.RecordA("secure.example.com", "192.0.2.88", 60))

		cert := srv.Certificate()
		require.NotNil(t, cert)
		caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))

		okMod := bbconfig.Module{
			Prober:  "dns",
			Timeout: 2 * time.Second,
			DNS: bbconfig.DNSProbe{
				IPProtocol:        "ip4",
				TransportProtocol: "tcp",
				DNSOverTLS:        true,
				TLSConfig: pconfig.TLSConfig{
					CA:         caPEM,
					ServerName: "localhost",
				},
				QueryName: "secure.example.com",
				QueryType: "A",
				Recursion: true,
			},
		}

		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		assert.True(t, prober.ProbeDNS(ctx, srv.Addr, okMod, prometheus.NewRegistry(), discardLogger))

		// Unlisted NXDOMAIN fails when ValidRcodes defaults to NOERROR.
		failMod := okMod
		failMod.DNS.QueryName = "missing.example.com"
		assert.False(t, prober.ProbeDNS(ctx, srv.Addr, failMod, prometheus.NewRegistry(), discardLogger))

		// Explicit ValidRcodes=["NXDOMAIN"] succeeds.
		nxMod := failMod
		nxMod.DNS.ValidRcodes = []string{"NXDOMAIN"}
		assert.True(t, prober.ProbeDNS(ctx, srv.Addr, nxMod, prometheus.NewRegistry(), discardLogger))
	})
}

func TestBlackboxExporterDNSOtherQuestion(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in prometheus/blackbox_exporter v0.30.0, not reported yet: the DNS probe succeeds on a response to another question")
	}
	srv := dnstest.NewServer(t)
	answerOtherName(t, srv)
	mod := bbconfig.Module{
		Prober: "dns",
		DNS: bbconfig.DNSProbe{
			IPProtocol:        "ip4",
			TransportProtocol: "udp",
			QueryName:         "api.example.com",
			QueryType:         "A",
			Recursion:         true,
		},
	}
	// A client that ignores the response keeps waiting until this deadline.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	ok := prober.ProbeDNS(ctx, srv.Addr, mod, prometheus.NewRegistry(), slog.New(slog.DiscardHandler))

	require.NotEmpty(t, srv.Queries())
	assert.False(t, ok, "probe succeeded")
}
