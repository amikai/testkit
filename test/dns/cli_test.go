//go:build !windows

package dns_test

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func TestDigInterop(t *testing.T) {
	dig := clitest.LookPath(t, "dig")

	srv := dnstest.NewTestServer(t)
	srv.AddRecord(dnstest.RecordA("svc.example.com", "192.0.2.55", 60))
	srv.AddRecord(dnstest.RecordTXT("svc.example.com", 60, "dnstest-ok"))

	host, port, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)

	// 1. UDP A query.
	out, err := (clitest.Cmd{}).Output(t, dig, "+short", "+time=3", "+tries=1", "@"+host, "-p", port, "svc.example.com", "A")
	require.NoError(t, err, "dig UDP A failed:\n%s", out)
	assert.Contains(t, string(out), "192.0.2.55")

	// 2. TCP TXT query.
	out, err = (clitest.Cmd{}).Output(t, dig, "+short", "+tcp", "+time=3", "+tries=1", "@"+host, "-p", port, "svc.example.com", "TXT")
	require.NoError(t, err, "dig TCP TXT failed:\n%s", out)
	assert.Contains(t, string(out), `"dnstest-ok"`)

	// 3. UDP truncation (TC=1) triggers dig's automatic TCP retry!
	srv.ResetQueries()
	srv.SetUDPSizeLimit(32)
	out, err = (clitest.Cmd{}).Output(t, dig, "+short", "+time=3", "+tries=1", "@"+host, "-p", port, "svc.example.com", "TXT")
	require.NoError(t, err, "dig TC=1 fallback failed:\n%s", out)
	assert.Contains(t, string(out), `"dnstest-ok"`)

	sawUDPTrunc := false
	sawTCP := false
	for _, q := range srv.Queries() {
		if q.Network == "udp" && q.Truncated {
			sawUDPTrunc = true
		}
		if q.Network == "tcp" && !q.Truncated {
			sawTCP = true
		}
	}
	assert.True(t, sawUDPTrunc, "expected truncated UDP query")
	assert.True(t, sawTCP, "expected automatic TCP fallback query")
}
