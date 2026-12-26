package restconftest_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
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
	s.errors = append(s.errors, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *spyTB) Cleanup(fn func()) { s.TB.Cleanup(fn) }

func TestSetHandlerPanicGoexitAbortAndInvalidStatus(t *testing.T) {
	t.Parallel()

	spy := &spyTB{TB: t}
	srv := restconftest.NewServer(spy)

	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/panic":
			panic("boom")
		case "/goexit":
			runtime.Goexit()
		case "/abort":
			panic(http.ErrAbortHandler)
		case "/bad-status":
			w.WriteHeader(9999)
		}
	}))

	for _, p := range []string{"/panic", "/goexit", "/abort", "/bad-status"} {
		if _, err := srv.Client().Get(srv.URL + p); err == nil {
			t.Fatalf("expected connection error on %s", p)
		}
	}

	spy.mu.Lock()
	errs := append([]string(nil), spy.errors...)
	spy.mu.Unlock()
	if len(errs) != 3 {
		t.Fatalf("reported errors = %q (len %d), want 3 (panic, goexit, invalid status; not ErrAbortHandler)", errs, len(errs))
	}
	joined := strings.Join(errs, "\n")
	for _, want := range []string{"boom", "runtime.Goexit", "invalid WriteHeader code 9999"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("reported errors %q missing %q", joined, want)
		}
	}
}

func TestSetHandlerDefaultHandlerEdgeCases(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t)
	srv.SetResource("example:item", []byte(`{"example:item":"ok"}`))
	builtin := srv.DefaultHandler()

	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/capture-builtin":
			// Calling DefaultHandler with a ResponseRecorder must write into rec,
			// not hijack the live connection.
			rec := httptest.NewRecorder()
			innerReq := httptest.NewRequest(http.MethodGet, "/restconf/data/example:item", nil)
			innerReq = innerReq.WithContext(r.Context())
			builtin.ServeHTTP(rec, innerReq)
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"captured":` + rec.Body.String() + `}`))
		case "/double-delegate":
			innerReq := r.Clone(r.Context())
			innerReq.URL.Path = "/restconf/data/example:item"
			builtin.ServeHTTP(w, innerReq)
			// Second delegation on the same request must be a no-op.
			builtin.ServeHTTP(w, innerReq)
		case "/after-commit":
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"committed":true}`))
			// Delegating after WriteHeader must not fall through or duplicate records.
			builtin.ServeHTTP(w, r)
		}
	}))

	cli := srv.Client()

	resp, err := cli.Get(srv.URL + "/capture-builtin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"captured":{"example:item":"ok"}}` {
		t.Fatalf("capture-builtin: status=%d body=%q", resp.StatusCode, string(body))
	}

	srv.ResetRequests()

	resp, err = cli.Get(srv.URL + "/double-delegate")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"example:item":"ok"}` {
		t.Fatalf("double-delegate: status=%d body=%q", resp.StatusCode, string(body))
	}
	if reqs := srv.Requests(); len(reqs) != 1 {
		t.Fatalf("double-delegate recorded %d requests, want 1", len(reqs))
	}

	srv.ResetRequests()

	resp, err = cli.Get(srv.URL + "/after-commit")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || string(body) != `{"committed":true}` {
		t.Fatalf("after-commit: status=%d body=%q", resp.StatusCode, string(body))
	}
	if reqs := srv.Requests(); len(reqs) != 1 {
		t.Fatalf("after-commit recorded %d requests, want 1", len(reqs))
	}

	// Standalone DefaultHandler on an unstarted server honors custom RootPath.
	unstarted := restconftest.NewUnstartedServer(t)
	unstarted.RootPath = "/api"
	unstarted.SetResource("example:a", []byte(`{"example:a":1}`))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/data/example:a", nil)
	unstarted.DefaultHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != `{"example:a":1}` {
		t.Fatalf("unstarted custom RootPath: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestSetHandlerContentLengthOverrideByOnRequest(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t)
	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := []byte(`{"ok":true}`)
		if r.URL.Path == "/long" {
			payload = bytes.Repeat([]byte("a"), 512)
		}
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))

	srv.SetOnRequest(func(ex *restconftest.Exchange) {
		switch ex.Path {
		case "/short":
			// Replacement is longer than original Content-Length (11 bytes).
			ex.RespondError(http.StatusBadGateway, restconftest.Error{
				ErrorType:    "application",
				ErrorTag:     "operation-failed",
				ErrorMessage: "replacement error body much longer than eleven bytes",
			})
		case "/long":
			// Replacement is shorter than original Content-Length (512 bytes).
			ex.SendRaw(http.StatusTeapot, restconftest.MediaTypeJSON, []byte(`{"x":1}`))
		}
	})

	cli := srv.Client()

	resp, err := cli.Get(srv.URL + "/short")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /short: %v", err)
	}
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "much longer than eleven bytes") {
		t.Fatalf("/short: status=%d body=%q", resp.StatusCode, string(body))
	}

	resp, err = cli.Get(srv.URL + "/long")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /long: %v", err)
	}
	if resp.StatusCode != http.StatusTeapot || string(body) != `{"x":1}` {
		t.Fatalf("/long: status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestSetHandlerHeadAndFlushOverrides(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t)
	secondWriteFailed := make(chan bool, 3)

	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/buffered":
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"hello":"world"}`))
		case "/stream-head":
			w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: one\n\n"))
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte("data: two\n\n"))
			w.(http.Flusher).Flush()
		case "/stream-status-override", "/stream-error-override", "/stream-drop":
			w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, err := w.Write([]byte("data: should-not-send\n\n"))
			secondWriteFailed <- (err != nil)
		}
	}))

	srv.SetOnRequest(func(ex *restconftest.Exchange) {
		switch ex.Path {
		case "/stream-status-override":
			ex.StatusCode = http.StatusForbidden
			ex.ResponseBody = []byte(`{"denied":true}`)
		case "/stream-error-override":
			ex.RespondError(http.StatusServiceUnavailable, restconftest.Error{
				ErrorType:    "application",
				ErrorTag:     "resource-denied",
				ErrorMessage: "stream unavailable",
			})
		case "/stream-drop":
			ex.Drop()
		}
	})

	cli := srv.Client()

	for _, p := range []string{"/buffered", "/stream-head"} {
		resp, err := cli.Head(srv.URL + p)
		if err != nil {
			t.Fatalf("HEAD %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) != 0 {
			t.Fatalf("HEAD %s: status=%d body=%q", p, resp.StatusCode, string(body))
		}
	}

	resp, err := cli.Get(srv.URL + "/stream-status-override")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || string(body) != `{"denied":true}` {
		t.Fatalf("stream-status-override: status=%d body=%q", resp.StatusCode, string(body))
	}
	if !<-secondWriteFailed {
		t.Fatal("expected subsequent Write after status override during Flush to fail")
	}

	resp, err = cli.Get(srv.URL + "/stream-error-override")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "stream unavailable") {
		t.Fatalf("stream-error-override: status=%d body=%q", resp.StatusCode, string(body))
	}
	if !<-secondWriteFailed {
		t.Fatal("expected subsequent Write after RespondError during Flush to fail")
	}

	if _, err := cli.Get(srv.URL + "/stream-drop"); err == nil {
		t.Fatal("expected connection error on Drop during Flush")
	}
	if !<-secondWriteFailed {
		t.Fatal("expected subsequent Write after Drop during Flush to fail")
	}
}

func TestSetHandlerConcurrentSwapAndClose(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t)
	srv.SetResource("example:a", []byte(`{"example:a":1}`))
	cli := srv.Client()

	custom := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"example:a":2}`))
	})

	var wg sync.WaitGroup
	stop := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			switch i % 3 {
			case 0:
				srv.SetHandler(custom)
			case 1:
				srv.SetHandler(srv.DefaultHandler())
			default:
				srv.SetHandler(nil)
			}
		}
	}()

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 15 {
				resp, err := cli.Get(srv.URL + "/restconf/data/example:a")
				if err != nil {
					return
				}
				_, _ = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
		}()
	}

	time.Sleep(15 * time.Millisecond)
	close(stop)
	srv.Close()
	wg.Wait()
}

func TestSetHandlerMTLSAndBodyLimit(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewMTLSServer(t)
	srv.SetClientCertUser("ops-admin")

	var handlerCalls int
	var mu sync.Mutex
	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		handlerCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"user":"ops-admin"}`))
	}))

	makeClient := func(cn string) *http.Client {
		cfg := srv.ClientTLSConfig()
		cfg.Certificates = []tls.Certificate{srv.IssueClientCert(cn)}
		tr := &http.Transport{TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr}
	}

	// Untrusted CN gets 401 before handler runs.
	resp, err := makeClient("guest").Get(srv.URL + "/restconf/data/example:x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("guest status = %d, want 401", resp.StatusCode)
	}

	// Authorized CN reaches handler and records TLS state.
	adminCli := makeClient("ops-admin")
	resp, err = adminCli.Get(srv.URL + "/restconf/data/example:x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"user":"ops-admin"}` {
		t.Fatalf("admin resp: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Body > 10 MiB is rejected with 413 before handler runs.
	oversized := bytes.NewReader(bytes.Repeat([]byte("x"), (10<<20)+1))
	resp, err = adminCli.Post(srv.URL+"/restconf/data/example:x", restconftest.MediaTypeJSON, oversized)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", resp.StatusCode)
	}

	mu.Lock()
	calls := handlerCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatalf("handlerCalls = %d, want 1", calls)
	}

	reqs := srv.Requests()
	if len(reqs) < 2 || reqs[1].TLS == nil || len(reqs[1].TLS.PeerCertificates) == 0 ||
		reqs[1].TLS.PeerCertificates[0].Subject.CommonName != "ops-admin" {
		t.Fatalf("recorded TLS state missing ops-admin peer cert: %+v", reqs)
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
