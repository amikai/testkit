package restconftest_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

func TestSetHandlerRawBytesAndEscapedPath(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewTLSServer(t)

	var (
		mu          sync.Mutex
		gotEscaped  string
		gotRawQuery string
		gotBody     string
		gotCT       string
	)
	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		mu.Lock()
		gotEscaped = r.URL.EscapedPath()
		gotRawQuery = r.URL.RawQuery
		gotBody = string(body)
		gotCT = r.Header.Get("Content-Type")
		mu.Unlock()

		// Mutate r.URL like third-party routers (e.g. freeconf/restconf) do;
		// RecordedRequest must preserve the original path.
		r.URL.Path = "/mutated-by-handler"

		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		w.Header().Set("X-Parser", "external")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"parsed":true}`))
	}))

	req, err := http.NewRequest(
		http.MethodPost,
		srv.URL+"/restconf/data/example:interfaces/interface=ge-0%2F0%2F1?with-defaults=report-all",
		strings.NewReader(`{"example:mtu":9000}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", restconftest.MediaTypeJSON)

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Parser"); got != "external" {
		t.Fatalf("X-Parser = %q, want external", got)
	}
	if string(respBody) != `{"parsed":true}` {
		t.Fatalf("body = %q, want {\"parsed\":true}", string(respBody))
	}

	mu.Lock()
	defer mu.Unlock()
	if gotEscaped != "/restconf/data/example:interfaces/interface=ge-0%2F0%2F1" {
		t.Fatalf("EscapedPath = %q", gotEscaped)
	}
	if gotRawQuery != "with-defaults=report-all" {
		t.Fatalf("RawQuery = %q", gotRawQuery)
	}
	if gotBody != `{"example:mtu":9000}` {
		t.Fatalf("body = %q", gotBody)
	}
	if gotCT != restconftest.MediaTypeJSON {
		t.Fatalf("Content-Type = %q", gotCT)
	}

	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("len(Requests) = %d, want 1", len(reqs))
	}
	if reqs[0].Seq != 1 || reqs[0].StatusCode != http.StatusCreated {
		t.Fatalf("recorded = %+v", reqs[0])
	}
	if reqs[0].Path != "/restconf/data/example:interfaces/interface=ge-0/0/1" {
		t.Fatalf("recorded Path = %q, want original unmutated path", reqs[0].Path)
	}
	if string(reqs[0].Body) != `{"example:mtu":9000}` {
		t.Fatalf("recorded Body = %q", string(reqs[0].Body))
	}
}

func TestSetHandlerPartialDelegationWithDefaultHandler(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewTLSServer(t)
	srv.SetToken("tok")
	srv.SetResource("ietf-yang-library:modules-state", []byte(`{"ietf-yang-library:modules-state":{"module-set-id":"1"}}`))
	srv.SetOperation("example:echo", func(body []byte) ([]byte, error) {
		return body, nil
	})

	builtin := srv.DefaultHandler()
	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, srv.RootPath+"/data/example:") {
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"example:handled":"by-yang"}`))
			return
		}
		w.Header().Set("X-Delegated", "1")
		builtin.ServeHTTP(w, r)
	}))

	cli := srv.Client()
	do := func(method, path, token, body string) (*http.Response, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != "" {
			req.Header.Set("Content-Type", restconftest.MediaTypeJSON)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// 1. Discovery bypasses auth per RFC 8040 §3.1 and delegates to DefaultHandler.
	resp, body := do(http.MethodGet, "/.well-known/host-meta", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `href="/restconf"`) {
		t.Fatalf("host-meta: status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Delegated") != "1" {
		t.Fatalf("host-meta missing X-Delegated header")
	}

	// 2. Unauthenticated data request is rejected by Server auth before reaching Handler.
	resp, _ = do(http.MethodGet, "/restconf/data/example:device", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", resp.StatusCode)
	}

	// 3. Authenticated custom path handled by external handler.
	resp, body = do(http.MethodGet, "/restconf/data/example:device", "tok", "")
	if resp.StatusCode != http.StatusOK || body != `{"example:handled":"by-yang"}` {
		t.Fatalf("custom path: status=%d body=%q", resp.StatusCode, body)
	}

	// 4. Authenticated fixture path delegated to DefaultHandler.
	resp, body = do(http.MethodGet, "/restconf/data/ietf-yang-library:modules-state", "tok", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"module-set-id":"1"`) {
		t.Fatalf("fixture path: status=%d body=%q", resp.StatusCode, body)
	}

	// 5. Authenticated RPC delegated to DefaultHandler.
	resp, body = do(http.MethodPost, "/restconf/operations/example:echo", "tok", `{"ok":1}`)
	if resp.StatusCode != http.StatusOK || body != `{"ok":1}` {
		t.Fatalf("rpc path: status=%d body=%q", resp.StatusCode, body)
	}

	// 6. SSE stream delegated to DefaultHandler still streams live events.
	sseCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/restconf/streams/NETCONF", nil)
	if err != nil {
		t.Fatal(err)
	}
	sseReq.Header.Set("Authorization", "Bearer tok")
	sseReq.Header.Set("Accept", restconftest.MediaTypeEventStream)
	sseResp, err := cli.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("sse status = %d, want 200", sseResp.StatusCode)
	}
	if _, err := srv.WaitForRequest(t.Context(), func(r restconftest.RecordedRequest) bool {
		return r.Path == "/restconf/streams/NETCONF"
	}); err != nil {
		t.Fatal(err)
	}
	if n := srv.Notify([]byte(`{"event":"link-up"}`)); n != 1 {
		t.Fatalf("Notify delivered to %d, want 1", n)
	}
	sc := bufio.NewScanner(sseResp.Body)
	var gotEvent string
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data:") {
			gotEvent = line
			break
		}
	}
	cancel()
	if !strings.Contains(gotEvent, "link-up") {
		t.Fatalf("sse event = %q, want link-up", gotEvent)
	}

	// Verify monotonic Seq without gaps or duplicate recordings across all 6 requests.
	reqs := srv.Requests()
	if len(reqs) != 6 {
		t.Fatalf("len(Requests) = %d, want 6", len(reqs))
	}
	for i, r := range reqs {
		if r.Seq != i+1 {
			t.Fatalf("Requests[%d].Seq = %d, want %d", i, r.Seq, i+1)
		}
	}
}

func TestSetHandlerFaultInjectionAndStreamingFlush(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t)

	streamReady := make(chan struct{})
	streamRelease := make(chan struct{})
	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/restconf/streams/custom" {
			w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: first\n\n"))
			w.(http.Flusher).Flush()
			close(streamReady)
			<-streamRelease
			_, _ = w.Write([]byte("data: second\n\n"))
			w.(http.Flusher).Flush()
			return
		}
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	// Fault injection: RespondError replaces custom handler output.
	srv.SetOnRequest(func(ex *restconftest.Exchange) {
		if ex.Path == "/restconf/data/fault" {
			ex.RespondError(http.StatusServiceUnavailable, restconftest.Error{
				ErrorType:    "application",
				ErrorTag:     "resource-denied",
				ErrorMessage: "injected fault",
			})
			return
		}
		if ex.Path == "/restconf/data/drop" {
			ex.Drop()
			return
		}
		ex.ResponseHeaders["X-Hooked"] = []string{"yes"}
	})

	cli := srv.Client()

	resp, err := cli.Get(srv.URL + "/restconf/data/fault")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "injected fault") {
		t.Fatalf("fault resp: status=%d body=%q", resp.StatusCode, string(body))
	}

	if _, err := cli.Get(srv.URL + "/restconf/data/drop"); err == nil {
		t.Fatal("expected connection error on Drop")
	}

	// Streaming handler flushes first chunk and wakes WaitForRequest before returning.
	streamResp, err := cli.Get(srv.URL + "/restconf/streams/custom")
	if err != nil {
		t.Fatal(err)
	}
	defer streamResp.Body.Close()
	if streamResp.Header.Get("X-Hooked") != "yes" {
		t.Fatalf("X-Hooked = %q, want yes", streamResp.Header.Get("X-Hooked"))
	}
	<-streamReady
	if _, err := srv.WaitForRequest(t.Context(), func(r restconftest.RecordedRequest) bool {
		return r.Path == "/restconf/streams/custom" && r.StatusCode == http.StatusOK
	}); err != nil {
		t.Fatalf("WaitForRequest on streaming handler: %v", err)
	}
	close(streamRelease)
	allStream, _ := io.ReadAll(streamResp.Body)
	if !strings.Contains(string(allStream), "data: first") || !strings.Contains(string(allStream), "data: second") {
		t.Fatalf("stream body = %q", string(allStream))
	}
}

func TestSetHandlerRestoreAndNoRecursionAndStandaloneDefault(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t)
	srv.SetResource("example:a", []byte(`{"example:a":1}`))

	// SetHandler(srv.DefaultHandler()) must not recurse infinitely.
	srv.SetHandler(srv.DefaultHandler())
	resp, err := srv.Client().Get(srv.URL + "/restconf/data/example:a")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"example:a":1}` {
		t.Fatalf("DefaultHandler self-install: status=%d body=%q", resp.StatusCode, string(body))
	}

	// SetHandler(nil) restores built-in path.
	srv.SetHandler(nil)
	resp, err = srv.Client().Get(srv.URL + "/restconf/data/example:a")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"example:a":1}` {
		t.Fatalf("SetHandler(nil): status=%d body=%q", resp.StatusCode, string(body))
	}

	// Standalone DefaultHandler works with httptest.NewRecorder.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/restconf/data/example:a", nil)
	srv.DefaultHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"example:a":1}` {
		t.Fatalf("standalone DefaultHandler: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

type spyTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
}

func (s *spyTB) Errorf(format string, args ...any) {
	s.mu.Lock()
	s.errors = append(s.errors, format)
	s.mu.Unlock()
}

func (s *spyTB) Cleanup(fn func()) { s.TB.Cleanup(fn) }

func TestSetHandlerPanicAndGoexitRecovery(t *testing.T) {
	t.Parallel()

	spy := &spyTB{TB: t}
	srv := restconftest.NewServer(spy)

	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic("boom")
		}
		runtime.Goexit()
	}))

	if _, err := srv.Client().Get(srv.URL + "/panic"); err == nil {
		t.Fatal("expected error after handler panic")
	}
	if _, err := srv.Client().Get(srv.URL + "/goexit"); err == nil {
		t.Fatal("expected error after handler runtime.Goexit")
	}

	spy.mu.Lock()
	got := len(spy.errors)
	spy.mu.Unlock()
	if got != 2 {
		t.Fatalf("reported errors = %d, want 2", got)
	}
}

func TestSetHandlerSynctestWiretest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()

		srv := restconftest.NewUnstartedServer(t)
		srv.TLS = &tls.Config{}
		srv.Listener = vnet.MustListen("tcp", "10.0.0.2:8443")
		srv.SetDelay(200 * time.Millisecond)
		srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			_, _ = w.Write([]byte(`{"virtual":true}`))
		}))
		srv.Start()
		defer srv.Close()

		start := time.Now()
		resp, err := srv.Client().Get(srv.URL + "/restconf/data/example:virtual")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
			t.Fatalf("elapsed = %v, want >= 200ms", elapsed)
		}
		if string(body) != `{"virtual":true}` {
			t.Fatalf("body = %q", string(body))
		}
	})
}
