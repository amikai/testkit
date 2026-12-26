package restconftest_test

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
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

func TestHandlerRawBytesAndEscapedPath(t *testing.T) {
	t.Parallel()

	var (
		mu          sync.Mutex
		gotEscaped  string
		gotRawQuery string
		gotBody     string
		gotCT       string
	)
	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

		// Mutate r.URL like external routers (e.g. freeconf/restconf) do;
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

func TestHandlerNilReturns501AndSetHandlerReplaces(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t, nil)
	cli := srv.Client()

	resp, err := cli.Get(srv.URL + "/restconf/data/example:a")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented || !strings.Contains(string(body), "operation-not-supported") {
		t.Fatalf("nil handler JSON: status=%d body=%q", resp.StatusCode, string(body))
	}

	xmlReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/restconf/data/example:a", nil)
	xmlReq.Header.Set("Accept", restconftest.MediaTypeXML)
	resp, err = cli.Do(xmlReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented || resp.Header.Get("Content-Type") != restconftest.MediaTypeXML || !strings.Contains(string(body), "<error-tag>operation-not-supported</error-tag>") {
		t.Fatalf("nil handler XML: status=%d ct=%q body=%q", resp.StatusCode, resp.Header.Get("Content-Type"), string(body))
	}

	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"example:a":1}`))
	}))
	resp, err = cli.Get(srv.URL + "/restconf/data/example:a")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"example:a":1}` {
		t.Fatalf("after SetHandler: status=%d body=%q", resp.StatusCode, string(body))
	}

	srv.SetHandler(nil)
	resp, err = cli.Get(srv.URL + "/restconf/data/example:a")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("after SetHandler(nil): status=%d, want 501", resp.StatusCode)
	}
}

func TestHandlerFaultInjectionAndStreamingFlush(t *testing.T) {
	t.Parallel()

	streamReady := make(chan struct{})
	streamRelease := make(chan struct{})
	srv := restconftest.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/restconf/streams/custom" {
			w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: first\n\n"))
			w.(http.Flusher).Flush()
			close(streamReady)
			select {
			case <-streamRelease:
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte("data: second\n\n"))
			w.(http.Flusher).Flush()
			return
		}
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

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

func TestHandlerPanicGoexitAbortAndInvalidStatus(t *testing.T) {
	t.Parallel()

	spy := &spyTB{TB: t}
	srv := restconftest.NewServer(spy, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

func TestHandlerContentLengthOverrideByOnRequest(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			ex.RespondError(http.StatusBadGateway, restconftest.Error{
				ErrorType:    "application",
				ErrorTag:     "operation-failed",
				ErrorMessage: "replacement error body much longer than eleven bytes",
			})
		case "/long":
			ex.SendRaw(http.StatusTeapot, restconftest.MediaTypeJSON, []byte(`{"x":1}`))
		case "/direct-body":
			// Direct ResponseBody mutation must also strip stale handler Content-Length.
			ex.ResponseBody = []byte(`{"replaced":"direct mutation much longer than eleven bytes"}`)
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

	resp, err = cli.Get(srv.URL + "/direct-body")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read /direct-body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "direct mutation much longer than eleven bytes") {
		t.Fatalf("/direct-body: status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestHandlerHeadAndFlushOverrides(t *testing.T) {
	t.Parallel()

	secondWriteFailed := make(chan bool, 3)
	srv := restconftest.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

func TestHandlerBlockingStreamOverrideCancelsContextAndExitsPromptly(t *testing.T) {
	t.Parallel()

	handlerExited := make(chan string, 4)
	srv := restconftest.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { handlerExited <- r.URL.Path }()
		w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))

	srv.SetOnRequest(func(ex *restconftest.Exchange) {
		switch ex.Path {
		case "/stream-error":
			ex.RespondError(http.StatusServiceUnavailable, restconftest.Error{
				ErrorType:    "application",
				ErrorTag:     "resource-denied",
				ErrorMessage: "blocked stream",
			})
		case "/stream-raw":
			ex.SendRaw(http.StatusTooManyRequests, "text/plain", []byte("slow down"))
		case "/stream-status":
			ex.StatusCode = http.StatusForbidden
			ex.ResponseBody = []byte(`{"forbidden":true}`)
		case "/stream-drop":
			ex.Drop()
		}
	})

	cli := srv.Client()
	assertHandlerExited := func(wantPath string) {
		t.Helper()
		select {
		case got := <-handlerExited:
			if got != wantPath {
				t.Fatalf("handler exited for %q, want %q", got, wantPath)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("streaming handler for %s stayed blocked on r.Context().Done()", wantPath)
		}
	}

	for _, tc := range []struct {
		path       string
		wantStatus int
		wantSub    string
	}{
		{"/stream-error", http.StatusServiceUnavailable, "blocked stream"},
		{"/stream-raw", http.StatusTooManyRequests, "slow down"},
		{"/stream-status", http.StatusForbidden, "forbidden"},
	} {
		resp, err := cli.Get(srv.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("ReadAll %s: %v", tc.path, err)
		}
		if resp.StatusCode != tc.wantStatus || !strings.Contains(string(body), tc.wantSub) {
			t.Fatalf("%s: status=%d body=%q", tc.path, resp.StatusCode, string(body))
		}
		assertHandlerExited(tc.path)
	}

	if _, err := cli.Get(srv.URL + "/stream-drop"); err == nil {
		t.Fatal("expected connection error on /stream-drop")
	}
	assertHandlerExited("/stream-drop")
}

func TestHandlerOnRequestGoexitDuringFlushReportsOnce(t *testing.T) {
	t.Parallel()

	spy := &spyTB{TB: t}
	deferSawCancel := make(chan bool, 1)
	var onReqCalls int
	var callMu sync.Mutex

	srv := restconftest.NewServer(spy, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			deferSawCancel <- (r.Context().Err() != nil)
			// Deferred Flush after OnRequest Goexit must not re-invoke OnRequest.
			w.(http.Flusher).Flush()
		}()
		w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	srv.SetOnRequest(func(_ *restconftest.Exchange) {
		callMu.Lock()
		onReqCalls++
		callMu.Unlock()
		runtime.Goexit()
	})

	if _, err := srv.Client().Get(srv.URL + "/restconf/streams/NETCONF"); err == nil {
		t.Fatal("expected connection error when OnRequest calls runtime.Goexit during Flush")
	}

	if !<-deferSawCancel {
		t.Fatal("expected handler defer to observe canceled r.Context() after OnRequest runtime.Goexit")
	}

	callMu.Lock()
	calls := onReqCalls
	callMu.Unlock()
	if calls != 1 {
		t.Fatalf("onReqCalls = %d, want 1", calls)
	}

	spy.mu.Lock()
	errs := append([]string(nil), spy.errors...)
	spy.mu.Unlock()
	if len(errs) != 1 || !strings.Contains(errs[0], "OnRequest exited via runtime.Goexit") {
		t.Fatalf("reported errors = %q, want single OnRequest runtime.Goexit error", errs)
	}
}

func TestHandlerConcurrentSwapAndClose(t *testing.T) {
	t.Parallel()

	custom := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"example:a":2}`))
	})
	srv := restconftest.NewServer(t, custom)
	cli := srv.Client()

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
			if i%2 == 0 {
				srv.SetHandler(custom)
			} else {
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

func TestHandlerMTLSAndBodyLimit(t *testing.T) {
	t.Parallel()

	var handlerCalls int
	var mu sync.Mutex
	srv := restconftest.NewMTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		handlerCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"user":"ops-admin"}`))
	}))
	srv.SetClientCertUser("ops-admin")

	makeClient := func(cn string) *http.Client {
		cfg := srv.ClientTLSConfig()
		cfg.Certificates = []tls.Certificate{srv.IssueClientCert(cn)}
		tr := &http.Transport{TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr}
	}

	resp, err := makeClient("guest").Get(srv.URL + "/restconf/data/example:x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("guest status = %d, want 401", resp.StatusCode)
	}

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
	if len(reqs) != 3 || reqs[1].TLS == nil || len(reqs[1].TLS.PeerCertificates) == 0 ||
		reqs[1].TLS.PeerCertificates[0].Subject.CommonName != "ops-admin" ||
		reqs[2].StatusCode != http.StatusRequestEntityTooLarge || reqs[2].Body != nil {
		t.Fatalf("unexpected recorded requests: %+v", reqs)
	}
}

func TestHandlerSynctestWiretest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()

		srv := restconftest.NewUnstartedServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			_, _ = w.Write([]byte(`{"virtual":true}`))
		}))
		srv.TLS = &tls.Config{}
		srv.Listener = vnet.MustListen("tcp", "10.0.0.2:8443")
		srv.SetDelay(200 * time.Millisecond)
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
