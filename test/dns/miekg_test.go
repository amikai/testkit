package dns_test

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
)

func TestMiekgDNSInteropUDPAndTCP(t *testing.T) {
	srv := dnstest.NewServer(t)
	srv.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
	srv.AddRecord(dnstest.RecordAAAA("api.example.com", "2001:db8::10", 60))
	srv.AddRecord(dnstest.RecordCNAME("www.example.com", "api.example.com", 60))
	srv.AddRecord(dnstest.RecordSRV("_https._tcp.example.com", dnstest.SRV{Target: "api.example.com", Priority: 10, Weight: 20, Port: 443}, 60))
	srv.AddRecord(dnstest.RecordTXT("txt.example.com", 60, "v=test1", "k=v"))
	srv.AddRecord(dnstest.RecordMX("example.com", "mail.example.com", 10, 60))
	srv.AddRecord(dnstest.RecordSOA("example.com", dnstest.SOA{MName: "ns1.example.com", RName: "admin.example.com", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}, 60))
	srv.AddRecord(dnstest.RecordCAA("example.com", dnstest.CAAFlagIssuerCritical, "issue", "letsencrypt.org", 300))
	srv.AddRecord(dnstest.RecordSVCB("alias.example.com", 0, "svc.example.com", 120))
	srv.AddRecord(dnstest.RecordHTTPS(
		"svc.example.com",
		1,
		".",
		60,
		dnstest.SvcMandatory(dnstest.SvcParamALPN, dnstest.SvcParamPort),
		dnstest.SvcALPN("h3", "h2"),
		dnstest.SvcNoDefaultALPN(),
		dnstest.SvcPort(8443),
		dnstest.SvcIPv4Hint("192.0.2.10"),
		dnstest.SvcECH([]byte{0xfe, 0x0d, 0x00, 0x02, 0xaa, 0xbb}),
		dnstest.SvcIPv6Hint("2001:db8::10"),
	))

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

			// 3. CAA record (RFC 8659).
			m = new(dns.Msg)
			m.SetQuestion("example.com.", dns.TypeCAA)
			r, _, err = c.Exchange(m, srv.Addr)
			require.NoError(t, err)
			require.Len(t, r.Answer, 1)
			caaRec, ok := r.Answer[0].(*dns.CAA)
			require.True(t, ok)
			assert.Equal(t, uint8(0x80), caaRec.Flag)
			assert.Equal(t, "issue", caaRec.Tag)
			assert.Equal(t, "letsencrypt.org", caaRec.Value)

			// 4. SVCB AliasMode & HTTPS ServiceMode (RFC 9460).
			m = new(dns.Msg)
			m.SetQuestion("alias.example.com.", dns.TypeSVCB)
			r, _, err = c.Exchange(m, srv.Addr)
			require.NoError(t, err)
			require.Len(t, r.Answer, 1)
			svcbRec, ok := r.Answer[0].(*dns.SVCB)
			require.True(t, ok)
			assert.Equal(t, uint16(0), svcbRec.Priority)
			assert.Equal(t, "svc.example.com.", svcbRec.Target)
			assert.Empty(t, svcbRec.Value)

			m = new(dns.Msg)
			m.SetQuestion("svc.example.com.", dns.TypeHTTPS)
			r, _, err = c.Exchange(m, srv.Addr)
			require.NoError(t, err)
			require.Len(t, r.Answer, 1)
			httpsRec, ok := r.Answer[0].(*dns.HTTPS)
			require.True(t, ok)
			assert.Equal(t, uint16(1), httpsRec.Priority)
			assert.Equal(t, ".", httpsRec.Target)
			require.Len(t, httpsRec.Value, 7)

			// 5. NODATA vs NXDOMAIN.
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

	// 6. UDP truncation (TC=1) -> manual TCP retry on same srv.Addr.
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
	srv := dnstest.NewTLSServer(t)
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

func TestMiekgDNSInteropDoH(t *testing.T) {
	srv := dnstest.NewDoHServer(t)
	srv.AddRecord(dnstest.RecordHTTPS(
		"app.example.com",
		1,
		".",
		60,
		dnstest.SvcALPN("h3", "h2"),
		dnstest.SvcIPv4Hint("192.0.2.44"),
	))
	srv.AddRecord(dnstest.RecordCAA("app.example.com", 0, "issuewild", "ca.example.net", 60))

	cli := srv.HTTPClient()

	// 1. DoH POST with miekg/dns packed message (ID=0 per RFC 8484 §4.1).
	q := new(dns.Msg)
	q.SetQuestion("app.example.com.", dns.TypeHTTPS)
	q.Id = 0
	rawQ, err := q.Pack()
	require.NoError(t, err)

	resp, err := cli.Post(srv.URL, dnstest.MediaTypeDNSMessage, bytes.NewReader(rawQ))
	require.NoError(t, err)
	rawResp, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "HTTP/2.0", resp.Proto)

	parsed := new(dns.Msg)
	require.NoError(t, parsed.Unpack(rawResp))
	require.Len(t, parsed.Answer, 1)
	httpsRR, ok := parsed.Answer[0].(*dns.HTTPS)
	require.True(t, ok)
	assert.Equal(t, uint16(1), httpsRR.Priority)
	assert.Equal(t, ".", httpsRR.Target)

	// 2. DoH GET with base64url unpadded miekg/dns query for CAA.
	qCAA := new(dns.Msg)
	qCAA.SetQuestion("app.example.com.", dns.TypeCAA)
	qCAA.Id = 0
	rawCAA, err := qCAA.Pack()
	require.NoError(t, err)

	respCAA, err := cli.Get(srv.URL + "?dns=" + base64.RawURLEncoding.EncodeToString(rawCAA))
	require.NoError(t, err)
	rawCAAResp, err := io.ReadAll(respCAA.Body)
	_ = respCAA.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, respCAA.StatusCode)

	parsedCAA := new(dns.Msg)
	require.NoError(t, parsedCAA.Unpack(rawCAAResp))
	require.Len(t, parsedCAA.Answer, 1)
	caaRR, ok := parsedCAA.Answer[0].(*dns.CAA)
	require.True(t, ok)
	assert.Equal(t, "issuewild", caaRR.Tag)
	assert.Equal(t, "ca.example.net", caaRR.Value)
}
