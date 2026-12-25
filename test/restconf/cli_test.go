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

	srv := restconftest.NewTLSServer(t)
	srv.SetUser("admin", "s3cret")
	srv.SetToken("tok-xyz")
	srv.SetDatastoreResource(restconftest.DatastoreOperational, "ietf-system:system-state", []byte(`{"clock":"utc"}`))
	srv.SetOperation("example:ping", func(body []byte) ([]byte, error) {
		return []byte(`{"example:pong":true}`), nil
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
	srv.SetResource("ietf-interfaces:interfaces", []byte(`{"ietf-interfaces:interfaces":{}}`))
	post := runCurl("-u", "admin:s3cret",
		"-i", "-X", "POST",
		"-H", "Content-Type: "+restconftest.MediaTypeJSON,
		"-d", `{"ietf-interfaces:interface":[{"name":"eth0","enabled":false}]}`,
		srv.URL+"/restconf/data/ietf-interfaces:interfaces",
	)
	assert.Contains(t, strings.ToLower(post), "location: /restconf/data/ietf-interfaces:interfaces/interface=eth0")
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
	var obj map[string][]map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &obj))
	require.Len(t, obj["ietf-interfaces:interface"], 1)
	assert.Equal(t, "eth0", obj["ietf-interfaces:interface"][0]["name"])
	assert.Equal(t, true, obj["ietf-interfaces:interface"][0]["enabled"])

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

# PUT nested JSON resource -> 201, then YANG Patch (RFC 8072) -> 200
nested = b'{"hostname":"sw1","interfaces":{"interface":[{"name":"eth0","mtu":1500,"enabled":true}]}}'
st, _, _ = req("PUT", "/restconf/data/example:device", nested, {"Content-Type": "application/yang-data+json"})
assert st == 201, st

yp = json.dumps({
    "ietf-yang-patch:yang-patch": {
        "patch-id": "py-yp-1",
        "edit": [
            {"edit-id": "e1", "operation": "replace", "target": "/hostname", "value": "sw2"},
            {"edit-id": "e2", "operation": "create", "target": "/interfaces/interface=eth1", "value": {"name": "eth1", "mtu": 9000, "enabled": False}},
        ],
    }
}).encode()
st, _, yp_resp = req("PATCH", "/restconf/data/example:device", yp, {"Content-Type": "application/yang-patch+json"})
assert st == 200 and '"ok"' in yp_resp, (st, yp_resp)

# fields & depth query filtering (RFC 8040 §4.8)
st, _, fields_resp = req("GET", "/restconf/data/example:device?fields=interfaces/interface(name;mtu)")
assert st == 200 and "eth1" in fields_resp and "enabled" not in fields_resp and "hostname" not in fields_resp, (st, fields_resp)

st, _, depth_resp = req("GET", "/restconf/data/example:device?depth=2")
d2 = json.loads(depth_resp)
assert st == 200 and d2["hostname"] == "sw2" and d2["interfaces"] == {}, (st, d2)

print("python-restconf-ok")
`

func TestPythonUrllibRestconfInterop(t *testing.T) {
	py := clitest.LookPath(t, "python3")

	srv := restconftest.NewTLSServer(t)
	srv.SetToken("py-tok")
	caFile := clitest.WriteCAFile(t, srv.Certificate())

	out, err := (clitest.Cmd{}).Output(t, py, "-I", "-c", pythonRestconfScript, srv.URL, caFile, "py-tok")
	require.NoError(t, err, "python3 restconf failed:\n%s", out)
	assert.Contains(t, string(out), "python-restconf-ok")
}

func TestCurlYANGPatchQueryAndSSEInterop(t *testing.T) {
	curl := clitest.LookPath(t, "curl")

	srv := restconftest.NewTLSServer(t)
	srv.SetToken("tok-w3")
	srv.SetResource("ietf-interfaces:interfaces", []byte(`{"interface":[{"name":"eth0","mtu":1500,"enabled":true}]}`))
	caFile := clitest.WriteCAFile(t, srv.Certificate())

	runCurl := func(args ...string) string {
		t.Helper()
		full := append([]string{"-sS", "--cacert", caFile, "-H", "Authorization: Bearer tok-w3"}, args...)
		out, err := (clitest.Cmd{}).Output(t, curl, full...)
		require.NoError(t, err, "curl %v failed:\n%s", args, out)
		return string(out)
	}

	// 1. YANG Patch over curl -> 200 yang-patch-status.
	ypOut := runCurl(
		"-X", "PATCH",
		"-H", "Content-Type: "+restconftest.MediaTypeYANGPatchJSON,
		"-d", `{"ietf-yang-patch:yang-patch":{"patch-id":"curl-p1","edit":[{"edit-id":"1","operation":"create","target":"/interface=eth1","value":{"name":"eth1","mtu":9000,"enabled":false}}]}}`,
		srv.URL+"/restconf/data/ietf-interfaces:interfaces",
	)
	assert.Contains(t, ypOut, `"patch-id":"curl-p1"`)
	assert.Contains(t, ypOut, `"ok":[null]`)

	// 2. fields query over curl.
	fOut := runCurl(srv.URL + "/restconf/data/ietf-interfaces:interfaces?fields=interface(name;mtu)")
	assert.Contains(t, fOut, `"eth1"`)
	assert.Contains(t, fOut, `9000`)
	assert.NotContains(t, fOut, `"enabled"`)

	// 3. Stream discovery + SSE replay and live stream over curl -N.
	srv.Notify([]byte(`{"example:alarm":{"id":"psu-1","state":"ok"}}`))
	discOut := runCurl(srv.URL + "/restconf/data/ietf-restconf-monitoring:restconf-state/streams")
	assert.Contains(t, discOut, "/restconf/streams/NETCONF/json")

	reqs := srv.Requests()
	require.NotEmpty(t, reqs)
	stopTS := reqs[len(reqs)-1].ReceivedAt.Format("2006-01-02T15:04:05.999999999Z")

	sseOut := runCurl("-N",
		"-H", "Accept: "+restconftest.MediaTypeEventStream,
		srv.URL+"/restconf/streams/NETCONF?start-time=1970-01-01T00:00:00Z&stop-time="+stopTS,
	)
	assert.Contains(t, sseOut, "data: ")
	assert.Contains(t, sseOut, `"psu-1"`)
	assert.Contains(t, sseOut, `"ietf-restconf:notification"`)
}
