package restconf_test

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	netascode "github.com/netascode/go-restconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
)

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

func writeRFC8040Error(w http.ResponseWriter, status int, tag, msg string) {
	w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ietf-restconf:errors": map[string]any{
			"error": []restconftest.Error{{
				ErrorType:    "protocol",
				ErrorTag:     tag,
				ErrorMessage: msg,
			}},
		},
	})
}

func TestNetascodeCRUDWithHandler(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	store := map[string][]byte{
		"/restconf/data/example:config-node": []byte(`{"example:config-node":{"hostname":"edge-1"}}`),
	}

	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		switch r.Method {
		case http.MethodGet:
			data, ok := store[r.URL.Path]
			if !ok {
				writeRFC8040Error(w, http.StatusNotFound, "data-missing", "resource not found")
				return
			}
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			_, _ = w.Write(data)
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			loc := r.URL.Path + "/interface=eth0"
			if _, exists := store[loc]; exists {
				writeRFC8040Error(w, http.StatusConflict, "data-exists", "resource already exists")
				return
			}
			store[loc] = body
			w.Header().Set("Location", loc)
			w.WriteHeader(http.StatusCreated)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			_, existed := store[r.URL.Path]
			store[r.URL.Path] = body
			if existed {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusCreated)
			}
		case http.MethodDelete:
			if _, ok := store[r.URL.Path]; !ok {
				writeRFC8040Error(w, http.StatusNotFound, "data-missing", "resource not found")
				return
			}
			delete(store, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			writeRFC8040Error(w, http.StatusMethodNotAllowed, "operation-not-supported", "method not allowed")
		}
	}))
	srv.SetUser("admin", "s3cret")

	cli, capture := newNetascodeClient(t, srv, "admin", "s3cret", srv.ClientTLSConfig())

	res, err := cli.GetData("example:config-node", netascode.Query("content", "config"))
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "edge-1", res.Res.Get(`example\:config-node.hostname`).String())

	reqs := srv.Requests()
	require.NotEmpty(t, reqs)
	assert.Equal(t, "content=config", reqs[len(reqs)-1].RawQuery)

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
	assert.Equal(t, "eth0", res.Res.Get(`ietf-interfaces\:interface.0.name`).String())

	res, err = cli.PostData("ietf-interfaces:interfaces", childBody)
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "data-exists", res.Errors.Error[0].ErrorTag)

	res, err = cli.PutData("example:banner", `{"example:banner":{"motd":"updated"}}`)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, res.StatusCode)

	res, err = cli.DeleteData("example:banner")
	require.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, res.StatusCode)

	res, err = cli.GetData("example:banner")
	require.Error(t, err)
	assert.Equal(t, http.StatusNotFound, res.StatusCode)
}

func TestNetascodeMTLSClientCertAuth(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewMTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"ietf-system:system":{"hostname":"mtls-edge"}}`))
	}))
	srv.SetClientCertUser("netascode-ops")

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

func TestNetascodeAuthAndErrorHandling(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/restconf/ds/ietf-datastores:operational/ietf-system:system-state" {
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
				_, _ = w.Write([]byte(`{"ietf-system:system-state":{"clock":"utc"}}`))
				return
			}
			writeRFC8040Error(w, http.StatusMethodNotAllowed, "operation-not-supported", "datastore is read-only")
			return
		}
		writeRFC8040Error(w, http.StatusNotFound, "data-missing", "resource not found")
	}))
	srv.SetUser("admin", "s3cret")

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

	getOpReq := cli.NewReq(http.MethodGet, "/ds/ietf-datastores:operational/ietf-system:system-state", nil)
	res, err = cli.Do(getOpReq)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, "utc", res.Res.Get(`ietf-system\:system-state.clock`).String())

	putOpReq := cli.NewReq(
		http.MethodPut,
		"/ds/ietf-datastores:operational/ietf-system:system-state",
		strings.NewReader(`{"ietf-system:system-state":{"clock":"bad"}}`),
	)
	res, err = cli.Do(putOpReq)
	require.Error(t, err)
	assert.Equal(t, http.StatusMethodNotAllowed, res.StatusCode)
	require.NotEmpty(t, res.Errors.Error)
	assert.Equal(t, "operation-not-supported", res.Errors.Error[0].ErrorTag)
}
