//go:build !windows

package restconf_test

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func TestCurlRestconfInterop(t *testing.T) {
	curl := clitest.LookPath(t, "curl")

	var mu sync.Mutex
	var stored []byte

	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/host-meta":
			w.Header().Set("Content-Type", restconftest.MediaTypeHostMeta)
			_, _ = w.Write([]byte(`<XRD xmlns="http://docs.oasis-open.org/ns/xri/xrd-1.0"><Link rel="restconf" href="/restconf"/></XRD>`))
		case r.Method == http.MethodPut && r.URL.Path == "/restconf/data/example:item":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			stored = body
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && r.URL.Path == "/restconf/data/example:item":
			mu.Lock()
			data := stored
			mu.Unlock()
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			_, _ = w.Write(data)
		case r.Method == http.MethodGet && r.URL.Path == "/restconf/streams/NETCONF":
			w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"example:alarm\":{\"id\":\"psu-1\"}}\n\n"))
			w.(http.Flusher).Flush()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.SetUser("admin", "s3cret")
	srv.SetToken("tok-xyz")
	caFile := clitest.WriteCAFile(t, srv.Certificate())

	runCurl := func(args ...string) string {
		t.Helper()
		full := append([]string{"-sS", "--cacert", caFile, "-w", "\n%{http_code}"}, args...)
		out, err := (clitest.Cmd{}).Output(t, curl, full...)
		require.NoError(t, err, "curl %v failed:\n%s", args, out)
		return string(out)
	}

	// 1. Discovery (host-meta, unauthenticated per RFC 8040 §3.1).
	hm := runCurl(srv.URL + "/.well-known/host-meta")
	assert.Contains(t, hm, `href="/restconf"`)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(hm), "200"))

	// 2. Unauthenticated GET -> 401.
	unauth := runCurl(srv.URL + "/restconf/data/example:item")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(unauth), "401"))

	// 3. PUT with Basic auth -> 201, GET with Bearer auth -> 200.
	put := runCurl("-u", "admin:s3cret",
		"-X", "PUT",
		"-H", "Content-Type: "+restconftest.MediaTypeJSON,
		"-d", `{"name":"eth0","enabled":true}`,
		srv.URL+"/restconf/data/example:item",
	)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(put), "201"), "PUT out:\n%s", put)

	get := runCurl("-H", "Authorization: Bearer tok-xyz",
		"-H", "Accept: "+restconftest.MediaTypeJSON,
		srv.URL+"/restconf/data/example:item",
	)
	assert.Contains(t, get, `"enabled":true`)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(get), "200"))

	// 4. Streaming SSE over curl -N.
	sseOut := runCurl("-N",
		"-H", "Authorization: Bearer tok-xyz",
		"-H", "Accept: "+restconftest.MediaTypeEventStream,
		srv.URL+"/restconf/streams/NETCONF",
	)
	assert.Contains(t, sseOut, `"psu-1"`)
}

const pythonRestconfScript = `
import json, ssl, sys, urllib.error, urllib.request

base, cafile, token = sys.argv[1:4]
ctx = ssl.create_default_context(cafile=cafile)

def req(method, path, body=None, headers=None):
    h = {"Authorization": f"Bearer {token}"}
    if headers:
        h.update(headers)
    r = urllib.request.Request(base + path, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()

st, _, body = req("PUT", "/restconf/data/example:item", b'{"v":1}', {"Content-Type": "application/yang-data+json"})
assert st == 201, (st, body)
st, _, body = req("GET", "/restconf/data/example:item")
assert st == 200 and json.loads(body)["v"] == 1, (st, body)
print("python-restconf-ok")
`

func TestPythonUrllibRestconfInterop(t *testing.T) {
	py := clitest.LookPath(t, "python3")

	var mu sync.Mutex
	var stored []byte
	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			stored = b
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			mu.Lock()
			b := stored
			mu.Unlock()
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			_, _ = w.Write(b)
		}
	}))
	srv.SetToken("py-tok")
	caFile := clitest.WriteCAFile(t, srv.Certificate())

	out, err := (clitest.Cmd{}).Output(t, py, "-I", "-c", pythonRestconfScript, srv.URL, caFile, "py-tok")
	require.NoError(t, err, "python3 restconf failed:\n%s", out)
	assert.Contains(t, string(out), "python-restconf-ok")
}
