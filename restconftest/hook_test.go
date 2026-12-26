package restconftest

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// doRequest sends one request and returns the response with its body read.
func doRequest(t *testing.T, srv *Server, method, path, contentType, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(raw)
}

func TestHookClearsResponseHeaders(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetOnRequest(func(ex *Exchange) { ex.ResponseHeaders = nil })

	resp, _ := doRequest(t, srv, "PUT", "/restconf/data/example:box", MediaTypeJSON, `{"example:box":{"v":1}}`)
	if resp.StatusCode != 201 || resp.Header.Get("ETag") == "" {
		t.Fatalf("PUT = %d, ETag %q, want 201 with an ETag", resp.StatusCode, resp.Header.Get("ETag"))
	}
	if got, ok := srv.Resource("example:box"); !ok || string(got) != `{"example:box":{"v":1}}` {
		t.Fatalf("Resource = %s, %v", got, ok)
	}
}

func TestHookResponseSurvivesUnrelatedWrite(t *testing.T) {
	t.Parallel()
	const body = `{"injected":true}`
	for _, sideWrite := range []bool{false, true} {
		srv := NewServer(t)
		srv.SetOnRequest(func(ex *Exchange) {
			if sideWrite {
				srv.SetResource("example:side", []byte(`{}`))
			}
			ex.StatusCode = 503
			ex.ResponseHeaders["Content-Type"] = []string{"text/plain"}
			ex.ResponseBody = []byte(body)
		})
		resp, got := doRequest(t, srv, "DELETE", "/restconf/data/example:missing", "", "")
		if resp.StatusCode != 503 || got != body || resp.Header.Get("Content-Type") != "text/plain" {
			t.Errorf("side write %v: DELETE = %d %q %s, want the hook's 503", sideWrite, resp.StatusCode, resp.Header.Get("Content-Type"), got)
		}
	}
}

func TestHookErrorResponseReplacedByNewError(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetResource("example:box", []byte(`{"example:box":{}}`))
	srv.SetOnRequest(func(ex *Exchange) {
		srv.SetResource("example:box", []byte(`{"example:box":{"child":1}}`))
		ex.StatusCode = 503
	})
	// 400 before the hook, 409 once the hook has created the child.
	resp, body := doRequest(t, srv, "POST", "/restconf/data/example:box", MediaTypeXML, `<child xmlns="urn:example">1</child>`)
	if resp.StatusCode != 409 {
		t.Fatalf("POST = %d %s, want 409", resp.StatusCode, body)
	}
}
