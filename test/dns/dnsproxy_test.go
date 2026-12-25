package dns_test

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/wiretest"
)

func TestAdguardDNSProxyUpstreamInterop(t *testing.T) {
	t.Run("plain_udp_and_tc1_tcp_fallback", func(t *testing.T) {
		srv := dnstest.NewServer(t)
		srv.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
		srv.AddRecord(dnstest.RecordTXT("big.example.com", 60,
			"chunk-1-abcdefghijklmnopqrstuvwxyz",
			"chunk-2-abcdefghijklmnopqrstuvwxyz",
		))

		u, err := upstream.AddressToUpstream(srv.Addr, &upstream.Options{
			Timeout: 2 * time.Second,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = u.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		qA := new(dns.Msg)
		qA.SetQuestion("api.example.com.", dns.TypeA)
		respA, err := u.Exchange(ctx, qA)
		require.NoError(t, err)
		assert.Equal(t, dns.RcodeSuccess, respA.Rcode)
		require.Len(t, respA.Answer, 1)
		assert.Equal(t, "192.0.2.10", respA.Answer[0].(*dns.A).A.String())

		// Force UDP TC=1 truncation and verify dnsproxy transparently retries over TCP.
		srv.SetUDPSizeLimit(32)
		srv.ResetQueries()

		qTXT := new(dns.Msg)
		qTXT.SetQuestion("big.example.com.", dns.TypeTXT)
		respTXT, err := u.Exchange(ctx, qTXT)
		require.NoError(t, err)
		assert.False(t, respTXT.Truncated)
		require.Len(t, respTXT.Answer, 1)
		assert.Equal(t, []string{
			"chunk-1-abcdefghijklmnopqrstuvwxyz",
			"chunk-2-abcdefghijklmnopqrstuvwxyz",
		}, respTXT.Answer[0].(*dns.TXT).Txt)

		queries := srv.Queries()
		require.GreaterOrEqual(t, len(queries), 2)
		assert.Equal(t, "udp", queries[0].Network)
		assert.Equal(t, "tcp", queries[len(queries)-1].Network)
	})

	t.Run("dot_pool_over_segmented_stream", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		segLn := wiretest.WrapListener(rawLn, wiretest.StreamFault{
			MaxSegment: 5,
			Delay:      time.Millisecond,
		})

		srv := dnstest.NewUnstartedServer(t)
		srv.Listener = segLn
		srv.TLS = &tls.Config{}
		srv.AddRecord(dnstest.RecordA("dot.example.com", "192.0.2.77", 60))
		srv.AddRecord(dnstest.RecordAAAA("dot.example.com", "2001:db8::77", 60))
		srv.Start()

		u, err := upstream.AddressToUpstream("tls://"+srv.Addr, &upstream.Options{
			RootCAs: srv.CertPool(),
			Timeout: 2 * time.Second,
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = u.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeA} {
			req := new(dns.Msg)
			req.SetQuestion("dot.example.com.", qtype)
			resp, exchErr := u.Exchange(ctx, req)
			require.NoError(t, exchErr)
			assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
			require.Len(t, resp.Answer, 1)
		}
	})

	t.Run("doh_http2_and_http11", func(t *testing.T) {
		srv := dnstest.NewDoHServer(t)
		srv.AddRecord(dnstest.RecordA("doh.example.com", "192.0.2.99", 60))

		for _, ver := range []upstream.HTTPVersion{upstream.HTTPVersion2, upstream.HTTPVersion11} {
			t.Run(string(ver), func(t *testing.T) {
				u, err := upstream.AddressToUpstream(srv.URL, &upstream.Options{
					RootCAs:      srv.CertPool(),
					HTTPVersions: []upstream.HTTPVersion{ver},
					Timeout:      2 * time.Second,
				})
				require.NoError(t, err)
				t.Cleanup(func() { _ = u.Close() })

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()

				req := new(dns.Msg)
				req.SetQuestion("doh.example.com.", dns.TypeA)
				resp, err := u.Exchange(ctx, req)
				require.NoError(t, err)
				assert.Equal(t, dns.RcodeSuccess, resp.Rcode)
				require.Len(t, resp.Answer, 1)
				assert.Equal(t, "192.0.2.99", resp.Answer[0].(*dns.A).A.String())
			})
		}
	})

	t.Run("exchange_parallel_and_all", func(t *testing.T) {
		slowSrv := dnstest.NewServer(t)
		slowSrv.SetDelay(120 * time.Millisecond)
		slowSrv.AddRecord(dnstest.RecordA("race.example.com", "192.0.2.1", 60))

		fastSrv := dnstest.NewServer(t)
		fastSrv.AddRecord(dnstest.RecordA("race.example.com", "192.0.2.2", 60))

		uSlow, err := upstream.AddressToUpstream(slowSrv.Addr, &upstream.Options{Timeout: 2 * time.Second})
		require.NoError(t, err)
		t.Cleanup(func() { _ = uSlow.Close() })

		uFast, err := upstream.AddressToUpstream(fastSrv.Addr, &upstream.Options{Timeout: 2 * time.Second})
		require.NoError(t, err)
		t.Cleanup(func() { _ = uFast.Close() })

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		req := new(dns.Msg)
		req.SetQuestion("race.example.com.", dns.TypeA)

		reply, winner, err := upstream.ExchangeParallel(ctx, []upstream.Upstream{uSlow, uFast}, req)
		require.NoError(t, err)
		require.NotNil(t, reply)
		assert.Equal(t, uFast.Address(), winner.Address())

		allRes, err := upstream.ExchangeAll(ctx, []upstream.Upstream{uSlow, uFast}, req)
		require.NoError(t, err)
		assert.Len(t, allRes, 2)
	})
}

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
