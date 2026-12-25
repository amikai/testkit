package restconf_test

import (
	"crypto/tls"
	"net/http"
	"strings"
	"sync"
	"testing"

	netascode "github.com/netascode/go-restconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
)

// headerCaptureTransport wraps an *http.Transport so tests can assert wire
// response headers (such as Location on POST 201) that netascode.Res does not
// surface.
type headerCaptureTransport struct {
	base *http.Transport

	mu          sync.Mutex
	lastHeaders http.Header
}

func (h *headerCaptureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := h.base.RoundTrip(req)
	if resp != nil {
		h.mu.Lock()
		h.lastHeaders = resp.Header.Clone()
		h.mu.Unlock()
	}
	return resp, err
}

func (h *headerCaptureTransport) LastHeader(key string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.lastHeaders == nil {
		return ""
	}
	return h.lastHeaders.Get(key)
}

func newNetascodeClient(t *testing.T, srv *restconftest.Server, user, pass string, tlsCfg *tls.Config) (*netascode.Client, *headerCaptureTransport) {
	t.Helper()
	cli, err := netascode.NewClient(
		srv.URL,
		user,
		pass,
		false,
		netascode.SkipDiscovery("/restconf", true),
		netascode.MaxRetries(0),
	)
	require.NoError(t, err)

	tr := &http.Transport{TLSClientConfig: tlsCfg}
	t.Cleanup(tr.CloseIdleConnections)
	capture := &headerCaptureTransport{base: tr}
	cli.HttpClient.Transport = capture
	return cli, capture
}

func TestNetascodeCRUDAndYANGPatch(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewTLSServer(t)
	srv.SetUser("admin", "s3cret")
	srv.SetConfigResource("example:config-node", []byte(`{"example:config-node":{"hostname":"edge-1"}}`))
	srv.SetStateResource("example:state-node", []byte(`{"example:state-node":{"uptime":12345}}`))
	srv.SetResource("ietf-interfaces:interfaces", []byte(`{"ietf-interfaces:interfaces":{}}`))

	cli, capture := newNetascodeClient(t, srv, "admin", "s3cret", srv.ClientTLSConfig())

	res, err := cli.GetData("example:config-node", netascode.Query("content", "config"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "edge-1", res.Res.Get(`example\:config-node.hostname`).String())

	reqs := srv.Requests()
	require.NotEmpty(t, reqs)
	assert.Equal(t, "content=config", reqs[len(reqs)-1].RawQuery)

	res, err = cli.GetData("example:state-node", netascode.Query("content", "config"))
	require.Error(t, err)
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "data-missing", res.Errors.Error[0].ErrorTag)

	res, err = cli.GetData("example:state-node", netascode.Query("content", "nonconfig"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, int64(12345), res.Res.Get(`example\:state-node.uptime`).Int())

	childBody := netascode.Body{}.SetRaw(
		`ietf-interfaces\:interface`,
		`[{"name":"eth0","enabled":false,"mtu":1500}]`,
	).Str
	res, err = cli.PostData("ietf-interfaces:interfaces", childBody)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, res.StatusCode)

	loc := capture.LastHeader("Location")
	assert.Equal(t, "/restconf/data/ietf-interfaces:interfaces/interface=eth0", loc)

	childPath := strings.TrimPrefix(loc, "/restconf/data/")
	res, err = cli.GetData(childPath)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "eth0", res.Res.Get(`ietf-interfaces\:interface.0.name`).String())
	assert.False(t, res.Res.Get(`ietf-interfaces\:interface.0.enabled`).Bool())
	assert.Equal(t, int64(1500), res.Res.Get(`ietf-interfaces\:interface.0.mtu`).Int())

	res, err = cli.PostData("ietf-interfaces:interfaces", childBody)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "data-exists", res.Errors.Error[0].ErrorTag)

	ipv4Body := `{"ipv4":{"enabled":true,"mtu":1500}}`
	res, err = cli.PostData(childPath, ipv4Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, res.StatusCode)
	ipv4Loc := capture.LastHeader("Location")
	assert.Equal(t, "/restconf/data/ietf-interfaces:interfaces/interface=eth0/ipv4", ipv4Loc)

	res, err = cli.GetData(strings.TrimPrefix(ipv4Loc, "/restconf/data/"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.True(t, res.Res.Get(`ietf-interfaces\:ipv4.enabled`).Bool())

	patchBody := `{"ietf-interfaces:interface":[{"name":"eth0","enabled":true}]}`
	res, err = cli.PatchData(childPath, patchBody)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, res.StatusCode)

	res, err = cli.GetData(childPath)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.True(t, res.Res.Get(`ietf-interfaces\:interface.0.enabled`).Bool())
	assert.Equal(t, int64(1500), res.Res.Get(`ietf-interfaces\:interface.0.mtu`).Int())

	eth1Val := netascode.Body{}.
		Set("name", "eth1").
		Set("enabled", true).
		Set("mtu", 9000)
	edits := []netascode.YangPatchEdit{
		netascode.NewYangPatchEdit("create", "/interface=eth1", eth1Val),
		netascode.NewYangPatchEdit("replace", "/interface=eth0/mtu", netascode.Body{Str: "1600"}),
	}
	res, err = cli.YangPatchData("ietf-interfaces:interfaces", "patch-1", "add eth1 and update eth0 mtu", edits)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "patch-1", res.Res.Get(`ietf-yang-patch\:yang-patch-status.patch-id`).String())
	assert.True(t, res.Res.Get(`ietf-yang-patch\:yang-patch-status.ok`).Exists())

	res, err = cli.GetData("ietf-interfaces:interfaces/interface=eth0")
	require.NoError(t, err)
	assert.Equal(t, int64(1600), res.Res.Get(`ietf-interfaces\:interface.0.mtu`).Int())

	res, err = cli.GetData("ietf-interfaces:interfaces/interface=eth1")
	require.NoError(t, err)
	assert.Equal(t, "eth1", res.Res.Get(`ietf-interfaces\:interface.0.name`).String())
	assert.True(t, res.Res.Get(`ietf-interfaces\:interface.0.enabled`).Bool())
	assert.Equal(t, int64(9000), res.Res.Get(`ietf-interfaces\:interface.0.mtu`).Int())

	res, err = cli.PutData("example:banner", `{"example:banner":{"motd":"welcome"}}`)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, res.StatusCode)

	res, err = cli.GetData("example:banner")
	require.NoError(t, err)
	assert.Equal(t, "welcome", res.Res.Get(`example\:banner.motd`).String())

	res, err = cli.PutData("example:banner", `{"example:banner":{"motd":"updated"}}`)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, res.StatusCode)

	res, err = cli.GetData("example:banner")
	require.NoError(t, err)
	assert.Equal(t, "updated", res.Res.Get(`example\:banner.motd`).String())

	res, err = cli.DeleteData("example:banner")
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, res.StatusCode)

	res, err = cli.GetData("example:banner")
	require.Error(t, err)
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
}

func TestNetascodeMTLSClientCertAuth(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewMTLSServer(t)
	srv.SetClientCertUser("netascode-ops")
	srv.SetResource("ietf-system:system", []byte(`{"ietf-system:system":{"hostname":"mtls-edge"}}`))

	stripBasicAuth := func(r *netascode.Req) {
		r.HttpReq.Header.Del("Authorization")
	}

	unauthTLS := srv.ClientTLSConfig()
	unauthTLS.Certificates = []tls.Certificate{srv.IssueClientCert("other-user")}
	unauthCli, _ := newNetascodeClient(t, srv, "", "", unauthTLS)

	res, err := unauthCli.GetData("ietf-system:system", stripBasicAuth)
	require.Error(t, err)
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "access-denied", res.Errors.Error[0].ErrorTag)

	authTLS := srv.ClientTLSConfig()
	authTLS.Certificates = []tls.Certificate{srv.IssueClientCert("netascode-ops")}
	authCli, _ := newNetascodeClient(t, srv, "", "", authTLS)

	res, err = authCli.GetData("ietf-system:system", stripBasicAuth)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "mtls-edge", res.Res.Get(`ietf-system\:system.hostname`).String())

	reqs := srv.Requests()
	require.Len(t, reqs, 2)

	assert.False(t, reqs[0].Authenticated)
	assert.Equal(t, http.StatusUnauthorized, reqs[0].StatusCode)
	require.NotNil(t, reqs[0].TLS)
	assert.True(t, reqs[0].TLS.HandshakeComplete)
	require.NotEmpty(t, reqs[0].TLS.PeerCertificates)
	assert.Equal(t, "other-user", reqs[0].TLS.PeerCertificates[0].Subject.CommonName)
	assert.NotEmpty(t, reqs[0].TLS.VerifiedChains)

	assert.True(t, reqs[1].Authenticated)
	assert.Equal(t, http.StatusOK, reqs[1].StatusCode)
	require.NotNil(t, reqs[1].TLS)
	assert.True(t, reqs[1].TLS.HandshakeComplete)
	require.NotEmpty(t, reqs[1].TLS.PeerCertificates)
	assert.Equal(t, "netascode-ops", reqs[1].TLS.PeerCertificates[0].Subject.CommonName)
	assert.NotEmpty(t, reqs[1].TLS.VerifiedChains)
}

func TestNetascodeErrorHandling(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewTLSServer(t)
	srv.SetUser("admin", "s3cret")
	srv.SetDatastoreResource(
		restconftest.DatastoreOperational,
		"ietf-system:system-state",
		[]byte(`{"ietf-system:system-state":{"clock":"utc"}}`),
	)

	badAuthCli, _ := newNetascodeClient(t, srv, "admin", "wrong-pass", srv.ClientTLSConfig())
	res, err := badAuthCli.GetData("ietf-system:system-state")
	require.Error(t, err)
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "access-denied", res.Errors.Error[0].ErrorTag)

	cli, _ := newNetascodeClient(t, srv, "admin", "s3cret", srv.ClientTLSConfig())
	res, err = cli.GetData("example:missing")
	require.Error(t, err)
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "data-missing", res.Errors.Error[0].ErrorTag)

	getOpReq := cli.NewReq("GET", "/ds/ietf-datastores:operational/ietf-system:system-state", nil)
	res, err = cli.Do(getOpReq)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "utc", res.Res.Get(`ietf-system\:system-state.clock`).String())

	putOpReq := cli.NewReq(
		"PUT",
		"/ds/ietf-datastores:operational/ietf-system:system-state",
		strings.NewReader(`{"ietf-system:system-state":{"clock":"bad"}}`),
	)
	res, err = cli.Do(putOpReq)
	require.Error(t, err)
	assert.Equal(t, http.StatusMethodNotAllowed, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "operation-not-supported", res.Errors.Error[0].ErrorTag)
}
