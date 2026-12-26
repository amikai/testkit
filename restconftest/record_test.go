package restconftest

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type nilPanicError struct{ msg string }

func (e *nilPanicError) Error() string { return e.msg }

func TestRecordOversizedRequest(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetToken("tok")
	big := strings.Repeat("a", maxRequestBodyBytes+1)
	resp, body := doRequest(t, srv, "PUT", "/restconf/data/example:big?x=1", MediaTypeJSON, big)
	if resp.StatusCode != 413 || !strings.Contains(body, `"too-big"`) {
		t.Errorf("PUT = %d %s, want 413 too-big", resp.StatusCode, body)
	}
	doRequest(t, srv, "GET", "/restconf/data", "", "")
	reqs := srv.Requests()
	if len(reqs) != 2 {
		t.Fatalf("recorded %d requests, want 2", len(reqs))
	}
	got := reqs[0]
	if got.Seq != 1 || got.Method != "PUT" || got.Path != "/restconf/data/example:big" || got.RawQuery != "x=1" ||
		got.StatusCode != 413 || got.Authenticated || got.Body != nil || http.Header(got.Headers).Get("Content-Type") != MediaTypeJSON {
		t.Errorf("record = %+v", got)
	}
}

func TestRecordDroppedRequest(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetOnRequest(func(ex *Exchange) { ex.Drop() })
	for _, path := range []string{"/restconf/data/example:box", "/restconf/streams/NETCONF"} {
		req, err := http.NewRequestWithContext(t.Context(), "POST", srv.URL+path, strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := srv.Client().Do(req); err == nil {
			resp.Body.Close()
			t.Fatalf("%s: got status %d, want a closed connection", path, resp.StatusCode)
		}
	}
	for _, got := range srv.Requests() {
		if !got.Dropped || got.StatusCode != 0 {
			t.Errorf("%s: Dropped = %v, StatusCode = %d, want true and 0", got.Path, got.Dropped, got.StatusCode)
		}
	}
	srv.SetOnRequest(nil)
	doRequest(t, srv, "GET", "/restconf/data", "", "")
	reqs := srv.Requests()
	if got := reqs[len(reqs)-1]; got.Dropped || got.StatusCode != 200 {
		t.Errorf("GET recorded as %+v", got)
	}
}

func TestOperationReturnsTypedNilError(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetOperation("example:op", func([]byte) ([]byte, error) {
		var err *Error
		return []byte(`{}`), err
	})
	resp, body := doRequest(t, srv, "POST", "/restconf/operations/example:op", MediaTypeJSON, `{}`)
	if resp.StatusCode != 500 || !strings.Contains(body, "nil *restconftest.Error") {
		t.Fatalf("POST = %d %s, want 500 that names the nil error", resp.StatusCode, body)
	}
	if reqs := srv.Requests(); len(reqs) != 1 || reqs[0].StatusCode != 500 {
		t.Errorf("Requests = %+v", reqs)
	}
}

func TestOperationErrorMethodPanics(t *testing.T) {
	t.Parallel()
	tb := &fakeTB{TB: t}
	srv := NewUnstartedServer(tb)
	srv.Start()
	srv.SetOperation("example:op", func([]byte) ([]byte, error) {
		return nil, errors.Join((*nilPanicError)(nil))
	})
	req, err := http.NewRequestWithContext(t.Context(), "POST", srv.URL+"/restconf/operations/example:op", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := srv.Client().Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("got status %d, want a closed connection", resp.StatusCode)
	}
	srv.Close()
	if len(tb.errors) != 1 || !strings.Contains(tb.errors[0], "panic in Operation") {
		t.Errorf("reported errors = %q", tb.errors)
	}
}

func TestRequestDuringCloseGetsNoResponse(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	client := srv.Client()
	send := func(method string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+"/restconf/data/example:box", strings.NewReader(`{"v":1}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body) // Keep the connection alive.
			resp.Body.Close()
		}
		return resp, err
	}
	if _, err := send("PUT"); err != nil {
		t.Fatal(err)
	}

	setClosed := func(v bool) {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		srv.closed = v
	}
	// The state between Close marking the server and closing its connections.
	setClosed(true)
	defer setClosed(false)
	if resp, err := send("PUT"); err == nil {
		t.Errorf("got status %d, want a closed connection", resp.StatusCode)
	}
}

func TestUnsupportedMethodHasAllow(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	for path, want := range map[string]string{
		"/restconf/data/example:box":                "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE",
		"/restconf/ds/ietf-datastores:operational/": "GET, HEAD, OPTIONS",
	} {
		resp, _ := doRequest(t, srv, "TRACE", path, "", "")
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != want {
			t.Errorf("TRACE %s = %d, Allow %q, want 405 with %q", path, resp.StatusCode, resp.Header.Get("Allow"), want)
		}
	}
}

func TestWaitForRequestPrefersStoredRecord(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	// Recording a request and canceling ctx make both select cases ready, and
	// select then picks at random. Repeat so that a wrong pick shows up.
	for range 64 {
		srv.ResetRequests()
		doRequest(t, srv, "GET", "/restconf/data/example:first", "", "")
		ctx, cancel := context.WithCancel(t.Context())
		_, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			if r.Path == "/restconf/data/example:second" {
				return true
			}
			doRequest(t, srv, "GET", "/restconf/data/example:second", "", "")
			cancel()
			return false
		})
		cancel()
		if err != nil {
			t.Fatalf("WaitForRequest = %v, but the request is recorded", err)
		}
	}
}
