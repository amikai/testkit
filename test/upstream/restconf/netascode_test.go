package restconf_test

import (
	"net/http"
	"os"
	"testing"
	"time"

	netascode "github.com/netascode/go-restconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
)

func TestNetascodeNewClientInsecureFalseVerifiesTLS(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/netascode/go-restconf/issues/32")
	}

	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"example:config":{"hostname":"edge-1"}}`))
	}))

	cli, err := netascode.NewClient(
		srv.URL,
		"",
		"",
		false,
		netascode.MaxRetries(0),
		netascode.SkipDiscovery("/restconf", false),
	)
	require.NoError(t, err)
	t.Cleanup(cli.HttpClient.CloseIdleConnections)

	_, err = cli.GetData("example:config")
	require.Error(t, err, "NewClient(..., insecure=false) must verify TLS certificates instead of hardcoding InsecureSkipVerify: true")
}

func TestNetascodeDiscoveryAcceptsDoubleQuotedXRDXML(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/netascode/go-restconf v0.1.18, not reported yet: discoverRestconfEndpoint regex requires single-quoted XRD XML attributes")
	}

	srv := restconftest.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeHostMeta)
		_, _ = w.Write([]byte(`<XRD xmlns="http://docs.oasis-open.org/ns/xri/xrd-1.0"><Link rel="restconf" href="/restconf"/></XRD>`))
	}))
	cli, err := netascode.NewClient(srv.URL, "", "", false, netascode.MaxRetries(0))
	require.NoError(t, err)
	t.Cleanup(cli.HttpClient.CloseIdleConnections)

	err = cli.Discovery()
	require.NoError(t, err, "Discovery should parse RFC 8040 §3.1 double-quoted XRD XML")
	assert.Equal(t, "/restconf", cli.RestconfEndpoint)
}

func TestNetascodeRequestTimeoutRespectsDuration(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/netascode/go-restconf v0.1.18, not reported yet: RequestTimeout multiplies time.Duration by time.Second again")
	}

	cli, err := netascode.NewClient(
		"https://127.0.0.1",
		"",
		"",
		false,
		netascode.RequestTimeout(2*time.Second),
	)
	require.NoError(t, err)
	assert.Equal(t, 2*time.Second, cli.HttpClient.Timeout)
}
