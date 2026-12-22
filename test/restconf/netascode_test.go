package restconf_test

import (
	"crypto/tls"
	"net/http"
	"os"
	"testing"
	"time"

	restconf "github.com/netascode/go-restconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
)

func skipUnlessClientHuntRESTCONF(t *testing.T) {
	t.Helper()
	if os.Getenv("TESTKIT_CLIENT_HUNT") == "" {
		t.Skip("pending client-hunt enablement; set TESTKIT_CLIENT_HUNT=1 to run")
	}
}

func skipUpstreamRESTCONFBug(t *testing.T, bug string) {
	t.Helper()
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("known upstream bug: " + bug + " (set TESTKIT_UPSTREAM_BUGS=1 to reproduce)")
	}
}

func TestNetAsCodeGoRestconfInterop(t *testing.T) {
	skipUnlessClientHuntRESTCONF(t)

	t.Run("crud_query_and_rfc8072_yang_patch", func(t *testing.T) {
		srv := restconftest.NewTestTLSServer(t)
		srv.SetUser("admin", "s3cr3t")
		srv.SetConfigResource("ietf-interfaces:interfaces/interface=eth0", []byte(`{"name":"eth0","mtu":1500,"enabled":true}`))

		cli, err := restconf.NewClient(srv.URL, "admin", "s3cr3t", false,
			restconf.MaxRetries(0),
			restconf.SkipDiscovery("/restconf", true),
		)
		require.NoError(t, err)
		cli.HttpClient.Transport = &http.Transport{
			TLSClientConfig: srv.ClientTLSConfig(),
		}
		t.Cleanup(cli.HttpClient.CloseIdleConnections)

		// 1. GET with query parameter content=config.
		getRes, err := cli.GetData("ietf-interfaces:interfaces/interface=eth0", restconf.Query("content", "config"))
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, getRes.StatusCode)
		assert.Equal(t, int64(1500), getRes.Res.Get("mtu").Int())

		// 2. Plain JSON PATCH & RFC 8072 YANG Patch.
		patchBody := restconf.Body{}.Set("description", "wan-uplink").Str
		patchRes, err := cli.PatchData("ietf-interfaces:interfaces/interface=eth0", patchBody)
		require.NoError(t, err)
		assert.Equal(t, http.StatusNoContent, patchRes.StatusCode)

		edit := restconf.NewYangPatchEdit("merge", "/", restconf.Body{}.Set("mtu", 9000))
		ypRes, err := cli.YangPatchData("ietf-interfaces:interfaces/interface=eth0", "patch-1", "raise mtu", []restconf.YangPatchEdit{edit})
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, ypRes.StatusCode)

		afterRes, err := cli.GetData("ietf-interfaces:interfaces/interface=eth0")
		require.NoError(t, err)
		assert.Equal(t, int64(9000), afterRes.Res.Get("mtu").Int())
		assert.Equal(t, "wan-uplink", afterRes.Res.Get("description").String())

		// 3. PUT new resource & DELETE.
		putBody := restconf.Body{}.Set("name", "eth1").Set("mtu", 1400).Str
		putRes, err := cli.PutData("ietf-interfaces:interfaces/interface=eth1", putBody)
		require.NoError(t, err)
		assert.Equal(t, http.StatusCreated, putRes.StatusCode)

		delRes, err := cli.DeleteData("ietf-interfaces:interfaces/interface=eth1")
		require.NoError(t, err)
		assert.Equal(t, http.StatusNoContent, delRes.StatusCode)
	})

	t.Run("rfc8040_mtls_client_certificate_auth", func(t *testing.T) {
		srv := restconftest.NewTestMTLSServer(t)
		srv.SetClientCertUser("netops-automation")
		srv.SetResource("ietf-system:system", []byte(`{"hostname":"core-rtr-01"}`))

		tlsCfg := srv.ClientTLSConfig()
		tlsCfg.Certificates = []tls.Certificate{srv.IssueClientCert("netops-automation")}

		cli, err := restconf.NewClient(srv.URL, "", "", false,
			restconf.MaxRetries(0),
			restconf.SkipDiscovery("/restconf", true),
		)
		require.NoError(t, err)
		cli.HttpClient.Transport = &http.Transport{TLSClientConfig: tlsCfg}
		t.Cleanup(cli.HttpClient.CloseIdleConnections)

		res, err := cli.GetData("ietf-system:system")
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, res.StatusCode)
		assert.Equal(t, "core-rtr-01", res.Res.Get("hostname").String())
	})

	t.Run("upstream_bug_discovery_xrd_double_quote_xml_rejected", func(t *testing.T) {
		skipUpstreamRESTCONFBug(t, "netascode/go-restconf@v0.1.18 client.go:540 regex Link rel='restconf' href='(.+)' rejects standard RFC 8040 §3.1 double-quoted XRD XML")

		srv := restconftest.NewTestServer(t)
		cli, err := restconf.NewClient(srv.URL, "", "", true, restconf.MaxRetries(0))
		require.NoError(t, err)

		require.NoError(t, cli.Discovery())
		assert.Equal(t, "/restconf", cli.RestconfEndpoint)
	})

	t.Run("upstream_bug_newclient_ignores_insecure_false", func(t *testing.T) {
		skipUpstreamRESTCONFBug(t, "netascode/go-restconf@v0.1.18 client.go:126 ignores insecure=false and unconditionally sets InsecureSkipVerify: true")

		srv := restconftest.NewTestTLSServer(t)
		srv.SetResource("ietf-system:system", []byte(`{"hostname":"untrusted-self-signed"}`))

		// Do NOT inject srv.CertPool(); with insecure=false, TLS verification must reject the self-signed cert.
		cli, err := restconf.NewClient(srv.URL, "", "", false,
			restconf.MaxRetries(0),
			restconf.SkipDiscovery("/restconf", false),
		)
		require.NoError(t, err)
		t.Cleanup(cli.HttpClient.CloseIdleConnections)

		_, err = cli.GetData("ietf-system:system")
		require.Error(t, err, "NewClient(..., insecure=false) must fail TLS verification against an untrusted self-signed server certificate")
	})

	t.Run("upstream_bug_request_timeout_multiplies_duration_by_second", func(t *testing.T) {
		skipUpstreamRESTCONFBug(t, "netascode/go-restconf@v0.1.18 client.go:157 multiplies time.Duration argument by time.Second again (~158 years for 5s)")

		srv := restconftest.NewTestServer(t)
		cli, err := restconf.NewClient(srv.URL, "", "", true, restconf.RequestTimeout(2*time.Second))
		require.NoError(t, err)
		assert.Equal(t, 2*time.Second, cli.HttpClient.Timeout)
	})
}
