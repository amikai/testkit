//go:build !windows

package dns_test

import (
	"encoding/base64"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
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
	srv.AddRecord(dnstest.RecordCAA("svc.example.com", 0, "issue", "letsencrypt.org", 60))

	host, port, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)

	// 1. UDP A query.
	out, err := (clitest.Cmd{}).Output(t, dig, "+short", "+time=3", "+tries=1", "@"+host, "-p", port, "svc.example.com", "A")
	require.NoError(t, err, "dig UDP A failed:\n%s", out)
	assert.Contains(t, string(out), "192.0.2.55")

	// 2. TCP TXT & CAA query.
	out, err = (clitest.Cmd{}).Output(t, dig, "+short", "+tcp", "+time=3", "+tries=1", "@"+host, "-p", port, "svc.example.com", "TXT")
	require.NoError(t, err, "dig TCP TXT failed:\n%s", out)
	assert.Contains(t, string(out), `"dnstest-ok"`)

	out, err = (clitest.Cmd{}).Output(t, dig, "+tcp", "+time=3", "+tries=1", "@"+host, "-p", port, "svc.example.com", "TYPE257")
	require.NoError(t, err, "dig TCP CAA (TYPE257) failed:\n%s", out)
	assert.Contains(t, string(out), "status: NOERROR")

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

	// 4. dig +http-plain (BIND 9.18+ DoH over h2c) when supported by installed dig binary.
	t.Run("dig_doh_plus_http_plain", func(t *testing.T) {
		helpRes := (clitest.Cmd{}).Exec(t, dig, "-h")
		if !strings.Contains(helpRes.Output, "+http-plain") {
			t.Skipf("installed dig does not support +http-plain")
		}
		dohSrv := dnstest.NewUnstartedServer()
		dohSrv.DoH = true
		dohSrv.Start()
		t.Cleanup(dohSrv.Close)
		dohSrv.AddRecord(dnstest.RecordA("doh.example.com", "192.0.2.77", 60))

		dHost, dPort, err := net.SplitHostPort(dohSrv.Addr)
		require.NoError(t, err)
		dohOut, err := (clitest.Cmd{}).Output(t, dig, "+short", "+http-plain", "+time=3", "+tries=1", "@"+dHost, "-p", dPort, "doh.example.com", "A")
		require.NoError(t, err, "dig +http-plain failed:\n%s", dohOut)
		assert.Contains(t, string(dohOut), "192.0.2.77")
	})
}

func TestCurlDoHInterop(t *testing.T) {
	curl := clitest.LookPath(t, "curl")

	doh := dnstest.NewTestDoHServer(t)
	doh.AddRecord(dnstest.RecordA("web.example.test", "127.0.0.1", 60))
	doh.AddRecord(dnstest.RecordCAA("web.example.test", 0, "issue", "letsencrypt.org", 60))
	doh.AddRecord(dnstest.RecordHTTPS("web.example.test", 1, ".", 60, dnstest.SvcALPN("h2")))

	cert := doh.Certificate()
	require.NotNil(t, cert)
	caFile := filepath.Join(t.TempDir(), "doh-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	require.NoError(t, os.WriteFile(caFile, pemBytes, 0o600))

	// 1. Direct RFC 8484 GET & POST over HTTP/2 via curl.
	q := new(dns.Msg)
	q.SetQuestion("web.example.test.", dns.TypeHTTPS)
	q.Id = 0
	rawQ, err := q.Pack()
	require.NoError(t, err)

	qFile := filepath.Join(t.TempDir(), "query.dns")
	require.NoError(t, os.WriteFile(qFile, rawQ, 0o600))

	postOut, err := (clitest.Cmd{}).Output(t, curl,
		"--silent", "--show-error", "--fail",
		"--http2",
		"--cacert", caFile,
		"-H", "Content-Type: "+dnstest.MediaTypeDNSMessage,
		"-H", "Accept: "+dnstest.MediaTypeDNSMessage,
		"--data-binary", "@"+qFile,
		doh.URL,
	)
	require.NoError(t, err, "curl DoH POST failed")
	parsedPost := new(dns.Msg)
	require.NoError(t, parsedPost.Unpack(postOut))
	require.Len(t, parsedPost.Answer, 1)
	assert.IsType(t, &dns.HTTPS{}, parsedPost.Answer[0])

	getOut, err := (clitest.Cmd{}).Output(t, curl,
		"--silent", "--show-error", "--fail",
		"--http2",
		"--cacert", caFile,
		"-H", "Accept: "+dnstest.MediaTypeDNSMessage,
		doh.URL+"?dns="+base64.RawURLEncoding.EncodeToString(rawQ),
	)
	require.NoError(t, err, "curl DoH GET failed")
	parsedGet := new(dns.Msg)
	require.NoError(t, parsedGet.Unpack(getOut))
	require.Len(t, parsedGet.Answer, 1)

	// 2. End-to-end curl --doh-url resolving a real local HTTP server via dnstest!
	helpRes := (clitest.Cmd{}).Exec(t, curl, "--help", "dns")
	if strings.Contains(helpRes.Output, "--doh-url") {
		appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("resolved-via-dnstest-doh"))
		}))
		defer appSrv.Close()
		_, appPort, err := net.SplitHostPort(appSrv.Listener.Addr().String())
		require.NoError(t, err)

		targetURL := "http" + "://web.example.test:" + appPort + "/hello"
		// Note: macOS SecureTransport curl uses system keychain for --doh-url unless --doh-insecure is passed.
		dohArgs := []string{"--silent", "--show-error", "--fail", "--doh-url", doh.URL}
		if strings.Contains(helpRes.Output, "--doh-insecure") {
			dohArgs = append(dohArgs, "--doh-insecure")
		} else {
			dohArgs = append(dohArgs, "--cacert", caFile)
		}
		dohArgs = append(dohArgs, targetURL)

		appOut, err := (clitest.Cmd{}).Output(t, curl, dohArgs...)
		require.NoError(t, err, "curl --doh-url failed:\n%s", appOut)
		assert.Equal(t, "resolved-via-dnstest-doh", string(appOut))
	}
}
