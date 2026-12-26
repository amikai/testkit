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
