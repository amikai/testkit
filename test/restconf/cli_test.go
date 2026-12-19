//go:build !windows

package restconf_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func TestCurlRestconfInterop(t *testing.T) {
	curl := clitest.LookPath(t, "curl")

	srv := restconftest.NewTestTLSServer(t)
	srv.SetUser("admin", "s3cret")
	srv.SetToken("tok-xyz")
	srv.SetDatastoreResource(restconftest.DatastoreOperational, "ietf-system:system-state", []byte(`{"clock":"utc"}`))
	srv.SetOperation("example:ping", func(body []byte) ([]byte, int, *restconftest.Error) {
		return []byte(`{"example:pong":true}`), 200, nil
	})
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
	unauth := runCurl(srv.URL + "/restconf/data")
	assert.True(t, strings.HasSuffix(strings.TrimSpace(unauth), "401"))

	// 3. POST create with Basic auth -> 201.
	post := runCurl("-u", "admin:s3cret",
		"-X", "POST",
		"-H", "Content-Type: "+restconftest.MediaTypeJSON,
		"-d", `{"name":"eth0","enabled":false}`,
		srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0",
	)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(post), "201"), "POST out:\n%s", post)

	// 4. PATCH merge with Bearer auth -> 204, then GET -> 200.
	patch := runCurl("-H", "Authorization: Bearer tok-xyz",
		"-X", "PATCH",
		"-H", "Content-Type: "+restconftest.MediaTypeJSON,
		"-d", `{"enabled":true}`,
		srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0",
	)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(patch), "204"), "PATCH out:\n%s", patch)

	get := runCurl("-H", "Authorization: Bearer tok-xyz",
		"-H", "Accept: "+restconftest.MediaTypeJSON,
		srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0",
	)
	lines := strings.Split(strings.TrimSpace(get), "\n")
	require.GreaterOrEqual(t, len(lines), 2)
	assert.Equal(t, "200", lines[len(lines)-1])
	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &obj))
	assert.Equal(t, "eth0", obj["name"])
	assert.Equal(t, true, obj["enabled"])

	// 5. Operational NMDA datastore is read-only -> 405.
	ro := runCurl("-H", "Authorization: Bearer tok-xyz",
		"-X", "PUT",
		"-H", "Content-Type: "+restconftest.MediaTypeJSON,
		"-d", `{"clock":"bad"}`,
		srv.URL+"/restconf/ds/ietf-datastores:operational/ietf-system:system-state",
	)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(ro), "405"), "PUT operational:\n%s", ro)

	// 6. RPC operation -> 200.
	rpcOut := runCurl("-H", "Authorization: Bearer tok-xyz",
		"-X", "POST",
		srv.URL+"/restconf/operations/example:ping",
	)
	assert.Contains(t, rpcOut, `"example:pong":true`)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(rpcOut), "200"))

	// 7. DELETE -> 204.
	del := runCurl("-u", "admin:s3cret",
		"-X", "DELETE",
		srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0",
	)
	assert.True(t, strings.HasSuffix(strings.TrimSpace(del), "204"))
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

# PUT create -> 201 + ETag
st, hdrs, _ = req("PUT", "/restconf/data/example:item=1", b'{"v":1}', {"Content-Type": "application/yang-data+json"})
assert st == 201, st
etag = hdrs.get("ETag") or hdrs.get("Etag")
assert etag, hdrs

# GET with If-None-Match -> 304
st, _, _ = req("GET", "/restconf/data/example:item=1", headers={"If-None-Match": etag})
assert st == 304, st

# PUT with If-None-Match: * -> 412 (RFC 9110 §13.1.2)
st, _, body = req("PUT", "/restconf/data/example:item=1", b'{"v":2}', {"Content-Type": "application/yang-data+json", "If-None-Match": "*"})
assert st == 412 and "operation-failed" in body, (st, body)

# GET XML yang-library-version -> 200
st, _, xml_body = req("GET", "/restconf/yang-library-version", headers={"Accept": "application/yang-data+xml"})
assert st == 200 and "<yang-library-version" in xml_body, (st, xml_body)

print("python-restconf-ok")
`

func TestPythonUrllibRestconfInterop(t *testing.T) {
	py := clitest.LookPath(t, "python3")

	srv := restconftest.NewTestTLSServer(t)
	srv.SetToken("py-tok")
	caFile := clitest.WriteCAFile(t, srv.Certificate())

	out, err := (clitest.Cmd{}).Output(t, py, "-I", "-c", pythonRestconfScript, srv.URL, caFile, "py-tok")
	require.NoError(t, err, "python3 restconf failed:\n%s", out)
	assert.Contains(t, string(out), "python-restconf-ok")
}
