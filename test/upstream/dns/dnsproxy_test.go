package dns_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
)

func TestAdguardDNSProxyDoTZeroTimeoutDisablesDeadline(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/AdguardTeam/dnsproxy/issues/564")
	}
	srv := dnstest.NewTLSServer(t)
	srv.AddRecord(dnstest.RecordA("slow-dot.example", "192.0.2.123", 60))
	srv.SetDelay(11 * time.Second)

	u, err := upstream.AddressToUpstream("tls://"+srv.Addr, &upstream.Options{
		RootCAs: srv.CertPool(),
		Timeout: 0, // GoDoc: "Zero value disables the timeout."
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.Close() })
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	req := new(dns.Msg)
	req.SetQuestion("slow-dot.example.", dns.TypeA)
	resp, err := u.Exchange(ctx, req)
	require.NoError(t, err)
	require.Len(t, resp.Answer, 1)
	assert.Equal(t, "192.0.2.123", resp.Answer[0].(*dns.A).A.String())
}

func TestAdguardDNSProxyDoTOtherQuestion(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in AdguardTeam/dnsproxy v0.87.1, not reported yet: DoT accepts a response to another question")
	}
	for _, tc := range []struct {
		name   string
		scheme string
		server func(testing.TB) *dnstest.Server
	}{
		{"tcp", "tcp://", dnstest.NewServer}, // already rejects the response
		{"dot", "tls://", dnstest.NewTLSServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.server(t)
			answerOtherName(t, srv)
			opts := &upstream.Options{Timeout: 2 * time.Second}
			if tc.scheme == "tls://" {
				opts.RootCAs = srv.CertPool()
			}
			u, err := upstream.AddressToUpstream(tc.scheme+srv.Addr, opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = u.Close() })

			_, err = u.Exchange(t.Context(), new(dns.Msg).SetQuestion("api.example.com.", dns.TypeA))

			require.NotEmpty(t, srv.Queries())
			assert.Error(t, err)
		})
	}
}
