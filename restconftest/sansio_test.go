package restconftest

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSansIOCoreHasNoIOOrClockDependencies(t *testing.T) {
	t.Parallel()

	coreFiles := []string{
		"core.go",
		"document.go",
		"error.go",
		"media.go",
		"patch_apply.go",
		"patch_codec.go",
		"path.go",
		"post.go",
		"query.go",
		"sse_format.go",
	}

	forbiddenImports := map[string]bool{
		"crypto/rand": true,
		"net":         true,
		"net/http":    true,
		"context":     true,
		"os":          true,
		"io":          true,
		"log":         true,
		"testing":     true,
		"sync":        true,
	}

	forbiddenTimeCalls := map[string]bool{
		"Now":       true,
		"Since":     true,
		"Until":     true,
		"Sleep":     true,
		"After":     true,
		"AfterFunc": true,
		"NewTimer":  true,
		"NewTicker": true,
		"Tick":      true,
	}

	fset := token.NewFileSet()
	for _, filename := range coreFiles {
		file, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", filename, err)
		}

		timeAliases := map[string]bool{}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: unquote import %s: %v", filename, imp.Path.Value, err)
			}
			if forbiddenImports[path] {
				t.Errorf("%s imports forbidden package %q", filename, path)
			}
			if path == "time" {
				if imp.Name != nil {
					timeAliases[imp.Name.Name] = true
				} else {
					timeAliases["time"] = true
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if timeAliases[ident.Name] && forbiddenTimeCalls[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls wall-clock/timer function %s.%s", filename, pos.Line, ident.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestServerCoreSansIOEndpoints(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("discovery_and_negotiation", func(t *testing.T) {
		core := newServerCore("/restconf")
		hm := core.step(now, coreRequest{Method: "GET", Path: "/.well-known/host-meta"})
		if hm.StatusCode != 200 || !strings.Contains(string(hm.Body), `href="/restconf"`) {
			t.Fatalf("host-meta = %+v", hm)
		}

		ylvJSON := core.step(now, coreRequest{Method: "GET", Path: "/restconf/yang-library-version"})
		if ylvJSON.StatusCode != 200 || firstHeader(ylvJSON.Headers, "Content-Type") != MediaTypeJSON {
			t.Fatalf("yang-library-version JSON = %+v", ylvJSON)
		}

		ylvXML := core.step(now, coreRequest{
			Method:  "GET",
			Path:    "/restconf/yang-library-version",
			Headers: map[string][]string{"Accept": {MediaTypeXML}},
		})
		if ylvXML.StatusCode != 200 || firstHeader(ylvXML.Headers, "Content-Type") != MediaTypeXML || !strings.Contains(string(ylvXML.Body), "<yang-library-version") {
			t.Fatalf("yang-library-version XML = %+v", ylvXML)
		}

		badAccept := core.step(now, coreRequest{
			Method:  "GET",
			Path:    "/restconf/data",
			Headers: map[string][]string{"Accept": {"text/plain"}},
		})
		if badAccept.StatusCode != 406 {
			t.Fatalf("unsupported Accept status = %d, want 406", badAccept.StatusCode)
		}
	})

	t.Run("auth_basic_and_bearer", func(t *testing.T) {
		core := newServerCore("/restconf")
		core.setUser("admin", "secret")
		core.setToken("tok-123")

		unauth := core.step(now, coreRequest{Method: "GET", Path: "/restconf/data"})
		if unauth.StatusCode != 401 {
			t.Fatalf("unauth status = %d, want 401", unauth.StatusCode)
		}

		basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret"))
		okBasic := core.step(now, coreRequest{
			Method:  "GET",
			Path:    "/restconf/data",
			Headers: map[string][]string{"Authorization": {basic}},
		})
		if okBasic.StatusCode != 200 {
			t.Fatalf("basic auth status = %d, want 200", okBasic.StatusCode)
		}

		okBearer := core.step(now, coreRequest{
			Method:  "GET",
			Path:    "/restconf/data",
			Headers: map[string][]string{"Authorization": {"Bearer tok-123"}},
		})
		if okBearer.StatusCode != 200 {
			t.Fatalf("bearer auth status = %d, want 200", okBearer.StatusCode)
		}

		// Case-insensitive auth schemes (RFC 9110 §11.1).
		lowerBasic := core.step(now, coreRequest{
			Method:  "GET",
			Path:    "/restconf/data",
			Headers: map[string][]string{"Authorization": {"basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret"))}},
		})
		if lowerBasic.StatusCode != 200 {
			t.Fatalf("lowercase basic auth status = %d, want 200", lowerBasic.StatusCode)
		}
		lowerBearer := core.step(now, coreRequest{
			Method:  "GET",
			Path:    "/restconf/data",
			Headers: map[string][]string{"Authorization": {"bearer tok-123"}},
		})
		if lowerBearer.StatusCode != 200 {
			t.Fatalf("lowercase bearer auth status = %d, want 200", lowerBearer.StatusCode)
		}
	})

	t.Run("xml_write_validation", func(t *testing.T) {
		core := newServerCore("/restconf")
		badXML := core.step(now, coreRequest{
			Method:  "PUT",
			Path:    "/restconf/data/example:cfg",
			Headers: map[string][]string{"Content-Type": {MediaTypeXML}},
			Body:    []byte(`<broken`),
		})
		if badXML.StatusCode != 400 {
			t.Fatalf("malformed XML PUT status = %d, want 400", badXML.StatusCode)
		}
		goodXML := core.step(now, coreRequest{
			Method:  "PUT",
			Path:    "/restconf/data/example:cfg",
			Headers: map[string][]string{"Content-Type": {MediaTypeXML}},
			Body:    []byte(`<cfg xmlns="urn:example"><enabled>true</enabled></cfg>`),
		})
		if goodXML.StatusCode != 201 {
			t.Fatalf("valid XML PUT status = %d, want 201", goodXML.StatusCode)
		}
	})

	t.Run("crud_patch_nmda_and_operations", func(t *testing.T) {
		core := newServerCore("/restconf")
		core.setResource(DatastoreOperational, "ietf-system:system-state", []byte(`{"clock":"utc"}`), formatJSON, now)
		core.setOperation("example:reboot", func(body []byte) ([]byte, error) {
			return []byte(`{"example:output":{"ok":true}}`), nil
		})

		// Operation errors: *Error anywhere in the chain keeps its status, and any
		// other error is reported as operation-failed.
		for _, tc := range []struct {
			err    error
			status int
			body   string
		}{
			{fmt.Errorf("wrapped: %w", &Error{Status: 409, ErrorType: "application", ErrorTag: "in-use"}), 409,
				`{"ietf-restconf:errors":{"error":[{"error-type":"application","error-tag":"in-use"}]}}`},
			{&Error{ErrorType: "protocol", ErrorTag: "invalid-value"}, 500,
				`{"ietf-restconf:errors":{"error":[{"error-type":"protocol","error-tag":"invalid-value"}]}}`},
			{errors.New("fan stuck"), 500,
				`{"ietf-restconf:errors":{"error":[{"error-type":"application","error-tag":"operation-failed","error-message":"fan stuck"}]}}`},
		} {
			core.setOperation("example:fail", func([]byte) ([]byte, error) { return nil, tc.err })
			got := core.step(now, coreRequest{Method: "POST", Path: "/restconf/operations/example:fail"})
			if got.StatusCode != tc.status || string(got.Body) != tc.body {
				t.Errorf("operation error %v = %d %s, want %d %s", tc.err, got.StatusCode, got.Body, tc.status, tc.body)
			}
		}

		// Operational datastore is read-only (RFC 8527).
		roPut := core.step(now, coreRequest{
			Method: "PUT",
			Path:   "/restconf/ds/ietf-datastores:operational/ietf-system:system-state",
			Body:   []byte(`{"clock":"bad"}`),
		})
		if roPut.StatusCode != 405 {
			t.Fatalf("PUT operational status = %d, want 405", roPut.StatusCode)
		}

		// POST creates resource -> 201 + ETag.
		core.setResource(DatastoreRunning, "ietf-interfaces:interfaces", []byte(`{"ietf-interfaces:interfaces":{}}`), formatJSON, now)
		created := core.step(now, coreRequest{
			Method: "POST",
			Path:   "/restconf/data/ietf-interfaces:interfaces",
			Body:   []byte(`{"ietf-interfaces:interface":[{"name":"eth0","enabled":false}]}`),
		})
		if created.StatusCode != 201 {
			t.Fatalf("POST status = %d, want 201", created.StatusCode)
		}
		etag1 := firstHeader(created.Headers, "ETag")
		if etag1 == "" {
			t.Fatalf("POST missing ETag")
		}

		// PATCH merges JSON object with matching If-Match.
		patched := core.step(now.Add(time.Second), coreRequest{
			Method:  "PATCH",
			Path:    "/restconf/data/ietf-interfaces:interfaces/interface=eth0",
			Headers: map[string][]string{"If-Match": {etag1}},
			Body:    []byte(`{"enabled":true}`),
		})
		if patched.StatusCode != 204 {
			t.Fatalf("PATCH status = %d, want 204", patched.StatusCode)
		}

		got := core.step(now.Add(2*time.Second), coreRequest{
			Method: "GET",
			Path:   "/restconf/data/ietf-interfaces:interfaces/interface=eth0",
		})
		var obj map[string][]map[string]any
		if err := json.Unmarshal(got.Body, &obj); err != nil || len(obj["ietf-interfaces:interface"]) != 1 || obj["ietf-interfaces:interface"][0]["name"] != "eth0" || obj["ietf-interfaces:interface"][0]["enabled"] != true {
			t.Fatalf("GET after PATCH = (%s, %v)", got.Body, err)
		}

		// RPC operation.
		rpcRes := core.step(now, coreRequest{Method: "POST", Path: "/restconf/operations/example:reboot"})
		if rpcRes.StatusCode != 200 || !bytes.Contains(rpcRes.Body, []byte(`"ok":true`)) {
			t.Fatalf("RPC response = %+v", rpcRes)
		}

		// Delay saturation guard.
		if got := responseDelay(time.Duration(math.MaxInt64), 10*time.Millisecond); got != time.Duration(math.MaxInt64) {
			t.Fatalf("responseDelay overflow = %v, want MaxInt64", got)
		}
	})

	t.Run("root_path_slash_and_prefix_boundary", func(t *testing.T) {
		slashCore := newServerCore("/")
		slashCore.setResource(DatastoreRunning, "example:top", []byte(`{"ok":1}`), formatJSON, now)

		hm := slashCore.step(now, coreRequest{Method: "GET", Path: "/.well-known/host-meta"})
		if hm.StatusCode != 200 || !strings.Contains(string(hm.Body), `href="/"`) {
			t.Fatalf("slash host-meta = (%d, %q)", hm.StatusCode, hm.Body)
		}
		got := slashCore.step(now, coreRequest{Method: "GET", Path: "/data/example:top"})
		if got.StatusCode != 200 || string(got.Body) != `{"ok":1}` {
			t.Fatalf("slash GET /data/example:top = (%d, %q)", got.StatusCode, got.Body)
		}
		yl := slashCore.step(now, coreRequest{Method: "GET", Path: "/yang-library-version"})
		if yl.StatusCode != 200 {
			t.Fatalf("slash GET /yang-library-version status = %d", yl.StatusCode)
		}

		// Ensure /restconf does not match /restconf2/data.
		defaultCore := newServerCore("/restconf")
		badPrefix := defaultCore.step(now, coreRequest{Method: "GET", Path: "/restconf2/data"})
		if badPrefix.StatusCode != 404 {
			t.Fatalf("GET /restconf2/data status = %d, want 404", badPrefix.StatusCode)
		}
	})
}

func TestRestconfCoreStepAllocBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc bound check in short mode")
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	core := newServerCore("/restconf")
	core.setResource(DatastoreRunning, "ietf-interfaces:interfaces", []byte(`{"interface":[]}`), formatJSON, now)

	req := coreRequest{Method: "GET", Path: "/restconf/data/ietf-interfaces:interfaces"}
	allocs := testing.AllocsPerRun(200, func() {
		core.requests = core.requests[:0]
		res := core.step(now, req)
		if res.StatusCode != 200 {
			t.Fatalf("status=%d", res.StatusCode)
		}
	})
	if allocs > 35 {
		t.Fatalf("GET restconf core.step allocs = %.1f, want <= 35", allocs)
	}
}

func BenchmarkRestconfCoreStepGET(b *testing.B) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	core := newServerCore("/restconf")
	core.setResource(DatastoreRunning, "ietf-interfaces:interfaces", []byte(`{"interface":[]}`), formatJSON, now)
	req := coreRequest{Method: "GET", Path: "/restconf/data/ietf-interfaces:interfaces"}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		core.requests = core.requests[:0]
		_ = core.step(now, req)
	}
}
