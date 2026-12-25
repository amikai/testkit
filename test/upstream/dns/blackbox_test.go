package dns_test

import (
	"context"
	"log/slog"
	"os"
	"testing"
	"time"

	bbconfig "github.com/prometheus/blackbox_exporter/config"
	"github.com/prometheus/blackbox_exporter/prober"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
)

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
