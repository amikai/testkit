package dns_test

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
)

func TestMiekgDNSInteropUDPAndTCP(t *testing.T) {
	srv := dnstest.NewTestServer(t)
	srv.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
	srv.AddRecord(dnstest.RecordAAAA("api.example.com", "2001:db8::10", 60))
	srv.AddRecord(dnstest.RecordCNAME("www.example.com", "api.example.com", 60))
	srv.AddRecord(dnstest.RecordSRV("_https._tcp.example.com", "api.example.com", 10, 20, 443, 60))
	srv.AddRecord(dnstest.RecordTXT("txt.example.com", 60, "v=test1", "k=v"))
	srv.AddRecord(dnstest.RecordMX("example.com", "mail.example.com", 10, 60))
	srv.AddRecord(dnstest.RecordSOA("example.com", "ns1.example.com", "admin.example.com", 1, 3600, 600, 86400, 60, 60))

	for _, netName := range []string{"udp", "tcp"} {
		t.Run(netName, func(t *testing.T) {
			c := &dns.Client{Net: netName}

			// 1. CNAME chase for A with EDNS0.
			m := new(dns.Msg)
			m.SetQuestion("www.example.com.", dns.TypeA)
			m.SetEdns0(1232, false)
			r, _, err := c.Exchange(m, srv.Addr)
			require.NoError(t, err)
			assert.Equal(t, dns.RcodeSuccess, r.Rcode)
			require.Len(t, r.Answer, 2)
			assert.IsType(t, &dns.CNAME{}, r.Answer[0])
			aRec, ok := r.Answer[1].(*dns.A)
			require.True(t, ok)
			assert.Equal(t, "192.0.2.10", aRec.A.String())
			assert.NotNil(t, r.IsEdns0())

			// 2. SRV record.
			m = new(dns.Msg)
			m.SetQuestion("_https._tcp.example.com.", dns.TypeSRV)
			r, _, err = c.Exchange(m, srv.Addr)
			require.NoError(t, err)
			require.Len(t, r.Answer, 1)
			srvRec, ok := r.Answer[0].(*dns.SRV)
			require.True(t, ok)
			assert.Equal(t, uint16(443), srvRec.Port)
			assert.Equal(t, "api.example.com.", srvRec.Target)

			// 3. NODATA vs NXDOMAIN.
			m = new(dns.Msg)
			m.SetQuestion("txt.example.com.", dns.TypeA)
			r, _, err = c.Exchange(m, srv.Addr)
			require.NoError(t, err)
			assert.Equal(t, dns.RcodeSuccess, r.Rcode)
			assert.Empty(t, r.Answer)

			m = new(dns.Msg)
			m.SetQuestion("nope.example.com.", dns.TypeA)
			r, _, err = c.Exchange(m, srv.Addr)
			require.NoError(t, err)
			assert.Equal(t, dns.RcodeNameError, r.Rcode)
		})
	}

	// 4. UDP truncation (TC=1) -> manual TCP retry on same srv.Addr.
	srv.SetUDPSizeLimit(32)
	udpClient := &dns.Client{Net: "udp"}
	m := new(dns.Msg)
	m.SetQuestion("txt.example.com.", dns.TypeTXT)
	r, _, err := udpClient.Exchange(m, srv.Addr)
	require.NoError(t, err)
	assert.True(t, r.Truncated)

	tcpClient := &dns.Client{Net: "tcp"}
	r, _, err = tcpClient.Exchange(m, srv.Addr)
	require.NoError(t, err)
	assert.False(t, r.Truncated)
	require.Len(t, r.Answer, 1)
	txtRec, ok := r.Answer[0].(*dns.TXT)
	require.True(t, ok)
	assert.Equal(t, []string{"v=test1", "k=v"}, txtRec.Txt)
}

func TestMiekgDNSInteropDoT(t *testing.T) {
	srv := dnstest.NewTestTLSServer(t)
	srv.AddRecord(dnstest.RecordA("dot.example.com", "192.0.2.88", 60))

	c := &dns.Client{
		Net:       "tcp-tls",
		TLSConfig: srv.ClientTLSConfig(),
	}
	m := new(dns.Msg)
	m.SetQuestion("dot.example.com.", dns.TypeA)
	r, _, err := c.Exchange(m, srv.Addr)
	require.NoError(t, err)
	assert.Equal(t, dns.RcodeSuccess, r.Rcode)
	require.Len(t, r.Answer, 1)
	aRec, ok := r.Answer[0].(*dns.A)
	require.True(t, ok)
	assert.Equal(t, "192.0.2.88", aRec.A.String())
}
