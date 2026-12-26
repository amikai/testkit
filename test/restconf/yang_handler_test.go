package restconf_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/freeconf/restconf"
	"github.com/freeconf/restconf/device"
	"github.com/freeconf/yang/node"
	"github.com/freeconf/yang/nodeutil"
	"github.com/freeconf/yang/parser"
	"github.com/freeconf/yang/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
)

const routerYANG = `module example-router {
  namespace "urn:example:router";
  prefix er;
  revision 2026-01-01;

  container router {
    leaf hostname {
      type string {
        pattern "[a-z][a-z0-9-]*";
      }
    }
    leaf mtu {
      type uint16 {
        range "68..9000";
      }
    }
    leaf uptime {
      type uint32;
      config false;
    }
    list route {
      key "vrf prefix";
      leaf vrf {
        type string;
      }
      leaf prefix {
        type string;
      }
      leaf next-hop {
        type string;
      }
    }
  }

  rpc ping {
    input {
      leaf target {
        type string;
      }
    }
    output {
      leaf ok {
        type boolean;
      }
    }
  }
}
`

type routerModel struct {
	Router *routerConfig
}

type routerConfig struct {
	Hostname string
	Mtu      uint16
	Uptime   uint32
	Route    []*routeEntry
}

type routeEntry struct {
	Vrf     string
	Prefix  string
	NextHop string
}

func routerYPath() source.Opener {
	inline := func(name, ext string) (io.Reader, error) {
		if name == "example-router" && ext == ".yang" {
			return strings.NewReader(routerYANG), nil
		}
		return nil, nil
	}
	return source.Any(inline, restconf.InternalYPath)
}

func newRouterNode(m *routerModel) node.Node {
	return &nodeutil.Node{
		Object: m,
		OnAction: func(_ *nodeutil.Node, r node.ActionRequest) (node.Node, error) {
			if r.Meta.Ident() != "ping" {
				return nil, nil
			}
			var in struct{ Target string }
			if r.Input != nil {
				if err := r.Input.UpsertInto(&nodeutil.Node{Object: &in}); err != nil {
					return nil, err
				}
			}
			out := struct{ Ok bool }{Ok: in.Target != ""}
			return &nodeutil.Node{Object: &out}, nil
		},
	}
}

// TestFreeconfRestconfServerViaSetHandler verifies that a full YANG-backed
// freeconf/restconf server plugs directly into restconftest.NewTLSServer while
// retaining TLS, Bearer auth, WaitForRequest, and fault injection.
//
// Note: freeconf/yang's meta.Builder.Uses mutates package-global state during
// parser.LoadModule, so tests calling it do not use t.Parallel().
func TestFreeconfRestconfServerViaSetHandler(t *testing.T) {
	model := &routerModel{
		Router: &routerConfig{
			Hostname: "core-1",
			Mtu:      1500,
			Uptime:   9001,
			Route: []*routeEntry{
				{Vrf: "blue", Prefix: "10.0.0.0/24", NextHop: "192.0.2.1"},
			},
		},
	}

	dev := device.New(routerYPath())
	require.NoError(t, dev.Add("example-router", newRouterNode(model)))
	fcSrv := restconf.NewHttpServe(dev)

	srv := restconftest.NewTLSServer(t, fcSrv)
	srv.SetToken("yang-secret")

	cli := srv.Client()
	do := func(method, path, token, body string) (*http.Response, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		require.NoError(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Accept", restconftest.MediaTypeJSON)
		if body != "" {
			req.Header.Set("Content-Type", restconftest.MediaTypeJSON)
		}
		resp, err := cli.Do(req)
		require.NoError(t, err)
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		resp.Body.Close()
		return resp, string(b)
	}

	// Auth enforced by restconftest before freeconf/restconf runs.
	resp, _ := do(http.MethodGet, "/restconf/data/example-router:router", "", "")
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Schema-driven content=config filtering strips config-false "uptime".
	resp, body := do(http.MethodGet, "/restconf/data/example-router:router?content=config", "yang-secret", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, `"hostname":"core-1"`)
	assert.Contains(t, body, `"mtu":1500`)
	assert.NotContains(t, body, `"uptime"`)

	// Schema-driven range constraint (68..9000) rejects out-of-range mtu.
	resp, _ = do(http.MethodPatch, "/restconf/data/example-router:router", "yang-secret", `{"hostname":"core-1","mtu":50}`)
	assert.GreaterOrEqual(t, resp.StatusCode, 400)
	resp, body = do(http.MethodGet, "/restconf/data/example-router:router?content=config", "yang-secret", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, `"mtu":1500`)

	// Valid schema-compliant edit updates the model.
	resp, _ = do(http.MethodPatch, "/restconf/data/example-router:router", "yang-secret", `{"hostname":"core-2","mtu":4096}`)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	resp, body = do(http.MethodGet, "/restconf/data/example-router:router?content=config", "yang-secret", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, `"hostname":"core-2"`)
	assert.Contains(t, body, `"mtu":4096`)

	// Schema-validated RPC handled by freeconf/restconf (RFC 8040 input/output envelopes).
	resp, body = do(http.MethodPost, "/restconf/operations/example-router:ping", "yang-secret", `{"example-router:input":{"target":"192.0.2.1"}}`)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.JSONEq(t, `{"example-router:output":{"ok":true}}`, body)

	// Fault injection via SetOnRequest still composes on top of the handler.
	srv.SetOnRequest(func(ex *restconftest.Exchange) {
		if ex.Method == http.MethodDelete {
			ex.RespondError(http.StatusServiceUnavailable, restconftest.Error{
				ErrorType:    "application",
				ErrorTag:     "resource-denied",
				ErrorMessage: "maintenance window",
			})
		}
	})
	resp, body = do(http.MethodDelete, "/restconf/data/example-router:router", "yang-secret", "")
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Contains(t, body, "maintenance window")

	// WaitForRequest sees recorded requests with original paths.
	rec, err := srv.WaitForRequest(t.Context(), func(r restconftest.RecordedRequest) bool {
		return r.Method == http.MethodPost && r.Path == "/restconf/operations/example-router:ping"
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.StatusCode)
}

// TestFreeconfYangParserOnlyHandler verifies plugging only
// github.com/freeconf/yang (without freeconf/restconf) into restconftest,
// including host-meta discovery, composite percent-encoded list keys, JSON/XML
// encoding, YANG range/pattern validation, and SSE streaming via http.Flusher.
func TestFreeconfYangParserOnlyHandler(t *testing.T) {
	mod, err := parser.LoadModuleFromString(nil, routerYANG)
	require.NoError(t, err)

	var modelMu sync.Mutex
	model := &routerModel{
		Router: &routerConfig{
			Hostname: "edge-1",
			Mtu:      1500,
			Uptime:   1234,
			Route: []*routeEntry{
				{Vrf: "blue", Prefix: "10.0.0.0/24", NextHop: "192.0.2.1"},
				{Vrf: "red", Prefix: "10.1.0.0/24", NextHop: "192.0.2.2"},
			},
		},
	}
	sseEvents := make(chan string, 1)

	writeYANGError := func(w http.ResponseWriter, status int, tag, msg string) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ietf-restconf:errors": map[string]any{
				"error": []restconftest.Error{{
					ErrorType:    "application",
					ErrorTag:     tag,
					ErrorMessage: msg,
				}},
			},
		})
	}

	yangHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/host-meta":
			w.Header().Set("Content-Type", restconftest.MediaTypeHostMeta)
			_, _ = w.Write([]byte(`<XRD xmlns="http://docs.oasis-open.org/ns/xri/xrd-1.0"><Link rel="restconf" href="/restconf"/></XRD>`))
			return
		case "/restconf/streams/NETCONF":
			w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case ev := <-sseEvents:
				_, _ = w.Write([]byte("data: " + ev + "\n\n"))
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
			}
			return
		}

		rel := strings.TrimPrefix(r.URL.EscapedPath(), "/restconf/data/example-router:")
		if rel == r.URL.EscapedPath() {
			writeYANGError(w, http.StatusNotFound, "data-missing", "unknown module")
			return
		}
		if r.URL.RawQuery != "" {
			rel += "?" + r.URL.RawQuery
		}

		modelMu.Lock()
		defer modelMu.Unlock()

		b := node.NewBrowser(mod, newRouterNode(model))
		sel, err := b.Root().Find(rel)
		if err != nil {
			writeYANGError(w, http.StatusBadRequest, "invalid-value", err.Error())
			return
		}
		if sel == nil {
			writeYANGError(w, http.StatusNotFound, "data-missing", "resource not found")
			return
		}
		defer sel.Release()

		switch r.Method {
		case http.MethodGet:
			if strings.Contains(r.Header.Get("Accept"), "xml") {
				var buf bytes.Buffer
				if err := sel.InsertInto(nodeutil.NewXMLWtr(&buf).Node()); err != nil {
					writeYANGError(w, http.StatusInternalServerError, "operation-failed", err.Error())
					return
				}
				w.Header().Set("Content-Type", restconftest.MediaTypeXML)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(buf.Bytes())
				return
			}
			var buf bytes.Buffer
			wtr := nodeutil.NewJSONWtr(&buf)
			wtr.QualifyNamespace = true
			if err := sel.InsertInto(wtr.Node()); err != nil {
				writeYANGError(w, http.StatusInternalServerError, "operation-failed", err.Error())
				return
			}
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(buf.Bytes())

		case http.MethodPatch:
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				writeYANGError(w, http.StatusBadRequest, "malformed-message", err.Error())
				return
			}
			inNode, err := nodeutil.ReadJSON(string(raw))
			if err != nil {
				writeYANGError(w, http.StatusBadRequest, "malformed-message", err.Error())
				return
			}
			if err := sel.UpdateFrom(inNode); err != nil {
				writeYANGError(w, http.StatusBadRequest, "invalid-value", err.Error())
				return
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			writeYANGError(w, http.StatusMethodNotAllowed, "operation-not-supported", "method not allowed")
		}
	})

	srv := restconftest.NewTLSServer(t, yangHandler)
	srv.SetToken("parser-tok")

	cli := srv.Client()
	do := func(method, path, accept, body string) (*http.Response, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		require.NoError(t, err)
		if path != "/.well-known/host-meta" {
			req.Header.Set("Authorization", "Bearer parser-tok")
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if body != "" {
			req.Header.Set("Content-Type", restconftest.MediaTypeJSON)
		}
		resp, err := cli.Do(req)
		require.NoError(t, err)
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		resp.Body.Close()
		return resp, string(b)
	}

	// host-meta discovery bypasses auth per RFC 8040 §3.1.
	resp, body := do(http.MethodGet, "/.well-known/host-meta", "", "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, `href="/restconf"`)

	// Composite percent-encoded list key ("blue", "10.0.0.0/24") resolved by freeconf/yang.
	resp, body = do(http.MethodGet, "/restconf/data/example-router:router/route=blue,10.0.0.0%2F24", restconftest.MediaTypeJSON, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body, `"next-hop":"192.0.2.1"`)

	// Same YANG tree served as XML when requested via Accept header.
	resp, body = do(http.MethodGet, "/restconf/data/example-router:router?content=config", restconftest.MediaTypeXML, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, restconftest.MediaTypeXML, resp.Header.Get("Content-Type"))
	assert.Contains(t, body, "<hostname>edge-1</hostname>")
	assert.NotContains(t, body, "<uptime>")

	// YANG range constraint ("68..9000") rejects mtu=10000 via freeconf/yang.
	resp, body = do(http.MethodPatch, "/restconf/data/example-router:router", restconftest.MediaTypeJSON, `{"mtu":10000}`)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, body, "invalid-value")

	// YANG pattern constraint ("[a-z][a-z0-9-]*") rejects uppercase hostname via freeconf/yang.
	resp, body = do(http.MethodPatch, "/restconf/data/example-router:router", restconftest.MediaTypeJSON, `{"hostname":"BAD_HOST"}`)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, body, "invalid-value")

	// Valid PATCH passes YANG validation and updates model.
	resp, _ = do(http.MethodPatch, "/restconf/data/example-router:router", restconftest.MediaTypeJSON, `{"hostname":"edge-2","mtu":2000}`)
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)

	// Streaming SSE through restconftest's http.Flusher capture.
	sseCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/restconf/streams/NETCONF", nil)
	require.NoError(t, err)
	sseReq.Header.Set("Authorization", "Bearer parser-tok")
	sseReq.Header.Set("Accept", restconftest.MediaTypeEventStream)
	sseResp, err := cli.Do(sseReq)
	require.NoError(t, err)
	defer sseResp.Body.Close()
	require.Equal(t, http.StatusOK, sseResp.StatusCode)

	_, err = srv.WaitForRequest(t.Context(), func(r restconftest.RecordedRequest) bool {
		return r.Path == "/restconf/streams/NETCONF"
	})
	require.NoError(t, err)
	sseEvents <- `{"event":"route-changed"}`

	sc := bufio.NewScanner(sseResp.Body)
	var sseLine string
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "data:") {
			sseLine = sc.Text()
			break
		}
	}
	cancel()
	assert.Contains(t, sseLine, "route-changed")
}
