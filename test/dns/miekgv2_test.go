package dns_test

import (
	"net/http"
	"net/netip"
	"testing"
	"time"

	dnsv2 "codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/dnstest"
)

// These tests cover codeberg.org/miekg/dns, the successor of
// github.com/miekg/dns. It shares no code path with v1: it packs, unpacks, and
// dials on its own.

func newMiekgV2Client(srv *dnstest.Server) *dnsv2.Client {
	tr := dnsv2.NewTransport()
	tr.ReadTimeout, tr.WriteTimeout = 5*time.Second, 5*time.Second
	tr.TLSConfig = srv.ClientTLSConfig()
	return &dnsv2.Client{Transport: tr}
}

func exchangeMiekgV2(t *testing.T, srv *dnstest.Server, network, name string, qtype uint16) *dnsv2.Msg {
	t.Helper()
	m := dnsv2.NewMsg(name, qtype)
	m.UDPSize = 1232
	r, _, err := newMiekgV2Client(srv).Exchange(t.Context(), m, network, srv.Addr)
	require.NoError(t, err)
	return r
}

func onlyAnswerV2[T dnsv2.RR](t *testing.T, r *dnsv2.Msg) T {
	t.Helper()
	assert.EqualValues(t, dnsv2.RcodeSuccess, r.Rcode)
	require.Len(t, r.Answer, 1)
	rr, ok := r.Answer[0].(T)
	require.True(t, ok, "answer is %T", r.Answer[0])
	return rr
}

func TestMiekgDNSV2InteropUDPAndTCP(t *testing.T) {
	srv := dnstest.NewServer(t)
	srv.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
	srv.AddRecord(dnstest.RecordCNAME("www.example.com", "api.example.com", 60))
	srv.AddRecord(dnstest.RecordSRV("_https._tcp.example.com", dnstest.SRV{Target: "api.example.com", Priority: 10, Weight: 20, Port: 443}, 60))
	srv.AddRecord(dnstest.RecordCAA("example.com", dnstest.CAAFlagIssuerCritical, "issue", "letsencrypt.org", 300))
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

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			r := exchangeMiekgV2(t, srv, network, "www.example.com", dnsv2.TypeA)
			assert.EqualValues(t, dnsv2.RcodeSuccess, r.Rcode)
			assert.NotZero(t, r.UDPSize, "reply has no OPT record")
			require.Len(t, r.Answer, 2)
			assert.IsType(t, &dnsv2.CNAME{}, r.Answer[0])
			a, ok := r.Answer[1].(*dnsv2.A)
			require.True(t, ok)
			assert.Equal(t, netip.MustParseAddr("192.0.2.10"), a.Addr)

			srvRR := onlyAnswerV2[*dnsv2.SRV](t, exchangeMiekgV2(t, srv, network, "_https._tcp.example.com", dnsv2.TypeSRV))
			assert.Equal(t, uint16(443), srvRR.Port)
			assert.Equal(t, "api.example.com.", srvRR.Target)

			caa := onlyAnswerV2[*dnsv2.CAA](t, exchangeMiekgV2(t, srv, network, "example.com", dnsv2.TypeCAA))
			assert.Equal(t, uint8(0x80), caa.Flag)
			assert.Equal(t, "issue", caa.Tag)
			assert.Equal(t, "letsencrypt.org", caa.Value)

			https := onlyAnswerV2[*dnsv2.HTTPS](t, exchangeMiekgV2(t, srv, network, "svc.example.com", dnsv2.TypeHTTPS))
			assert.Equal(t, uint16(1), https.Priority)
			assert.Equal(t, ".", https.Target)
			assert.Len(t, https.Value, 7)

			nodata := exchangeMiekgV2(t, srv, network, "api.example.com", dnsv2.TypeTXT)
			assert.EqualValues(t, dnsv2.RcodeSuccess, nodata.Rcode)
			assert.Empty(t, nodata.Answer)

			nx := exchangeMiekgV2(t, srv, network, "nope.example.com", dnsv2.TypeA)
			assert.EqualValues(t, dnsv2.RcodeNameError, nx.Rcode)
		})
	}
}

func TestMiekgDNSV2InteropTruncation(t *testing.T) {
	srv := dnstest.NewServer(t)
	srv.AddRecord(dnstest.RecordTXT("txt.example.com", 60, "v=test1", "k=v"))
	srv.SetUDPSizeLimit(32)

	assert.True(t, exchangeMiekgV2(t, srv, "udp", "txt.example.com", dnsv2.TypeTXT).Truncated)

	r := exchangeMiekgV2(t, srv, "tcp", "txt.example.com", dnsv2.TypeTXT)
	assert.False(t, r.Truncated)
	assert.Equal(t, []string{"v=test1", "k=v"}, onlyAnswerV2[*dnsv2.TXT](t, r).Txt)
}

func TestMiekgDNSV2InteropDoT(t *testing.T) {
	srv := dnstest.NewTLSServer(t)
	srv.AddRecord(dnstest.RecordA("dot.example.com", "192.0.2.88", 60))

	a := onlyAnswerV2[*dnsv2.A](t, exchangeMiekgV2(t, srv, "tcp", "dot.example.com", dnsv2.TypeA))
	assert.Equal(t, netip.MustParseAddr("192.0.2.88"), a.Addr)
}

func TestMiekgDNSV2InteropDoH(t *testing.T) {
	srv := dnstest.NewDoHServer(t)
	srv.AddRecord(dnstest.RecordA("doh.example.com", "192.0.2.99", 60))

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			// dnshttp appends /dns-query to the URL it is given.
			req, err := dnshttp.NewRequest(method, srv.URL[:len(srv.URL)-len(dnshttp.Path)], dnsv2.NewMsg("doh.example.com", dnsv2.TypeA))
			require.NoError(t, err)
			resp, err := srv.HTTPClient().Do(req.WithContext(t.Context()))
			require.NoError(t, err)
			defer resp.Body.Close()
			r, err := dnshttp.Response(resp)
			require.NoError(t, err)

			a := onlyAnswerV2[*dnsv2.A](t, r)
			assert.Equal(t, netip.MustParseAddr("192.0.2.99"), a.Addr)
		})
	}
}
