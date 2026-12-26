package restconftest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/wiretest"
)

func okJSONHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", MediaTypeJSON)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})
}

func TestServerHTTPAndHTTPSLifecycle(t *testing.T) {
	t.Run("https_auth_hostmeta_nil_and_wait", func(t *testing.T) {
		srv := NewTLSServer(t, nil)
		srv.SetToken("secret-token")

		client := srv.Client()
		defer client.CloseIdleConnections()

		// Nil handler returns 501 operation-not-supported on host-meta (no auth gate).
		resp, err := client.Get(srv.URL + "/.well-known/host-meta")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented || !strings.Contains(string(body), "operation-not-supported") {
			t.Fatalf("nil handler host-meta = (%d, %q)", resp.StatusCode, body)
		}

		// Unauthenticated request gets 401 before handler runs.
		resp, err = client.Get(srv.URL + "/restconf/data")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauth status = %d, want 401", resp.StatusCode)
		}

		// Install handler at runtime.
		srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/.well-known/host-meta":
				w.Header().Set("Content-Type", MediaTypeHostMeta)
				_, _ = w.Write([]byte(`<XRD><Link rel="restconf" href="/restconf"/></XRD>`))
			case r.Method == http.MethodPut:
				w.WriteHeader(http.StatusCreated)
			case r.Method == http.MethodPost && r.URL.Path == "/restconf/operations/example:ping":
				w.Header().Set("Content-Type", MediaTypeJSON)
				_, _ = w.Write([]byte(`{"example:pong":true}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))

		resp, err = client.Get(srv.URL + "/.well-known/host-meta")
		if err != nil {
			t.Fatal(err)
		}
		body, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `href="/restconf"`) {
			t.Fatalf("host-meta = %d %q", resp.StatusCode, body)
		}

		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0", strings.NewReader(`{"name":"eth0"}`))
		req.Header.Set("Authorization", "Bearer secret-token")
		req.Header.Set("Content-Type", MediaTypeJSON)
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("PUT status = %d, want 201", resp.StatusCode)
		}

		rec, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool { return r.Method == http.MethodPut })
		if err != nil || !rec.Authenticated || rec.StatusCode != http.StatusCreated {
			t.Fatalf("WaitForRequest(PUT) = (%+v, %v)", rec, err)
		}

		rpcReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/restconf/operations/example:ping", nil)
		rpcReq.Header.Set("Authorization", "Bearer secret-token")
		resp, err = client.Do(rpcReq)
		if err != nil {
			t.Fatal(err)
		}
		rpcBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(rpcBody), `"example:pong":true`) {
			t.Fatalf("RPC = %d %q", resp.StatusCode, rpcBody)
		}
	})
}

func TestSynctestVirtualDelayAndCloseCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t, okJSONHandler(`{"ok":true}`))
		srv.Listener = ln
		srv.SetDelay(5 * time.Second)
		srv.Start()

		client := &http.Client{
			Transport: &http.Transport{
				DialContext: ln.DialContext,
			},
		}
		defer client.CloseIdleConnections()

		start := time.Now()
		resp, err := client.Get(srv.URL + "/restconf/data/example:clock")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || time.Since(start) != 5*time.Second {
			t.Fatalf("GET status=%d elapsed=%v, want 200 / 5s", resp.StatusCode, time.Since(start))
		}

		entered := make(chan struct{})
		srv.SetOnRequest(func(ex *Exchange) {
			ex.Delay = 10 * time.Second
			close(entered)
		})
		errCh := make(chan error, 1)
		go func() {
			r, err := client.Get(srv.URL + "/restconf/data/example:clock")
			if err == nil {
				r.Body.Close()
			}
			errCh <- err
		}()
		<-entered
		synctest.Wait()
		closeStart := time.Now()
		srv.Close()
		if elapsed := time.Since(closeStart); elapsed != 0 {
			t.Fatalf("Close waited %v instead of canceling delayed HTTP request immediately", elapsed)
		}
		<-errCh
	})
}

func TestConstructorsTLSCloningAndIdleTransportCleanup(t *testing.T) {
	unstartedNilLn := NewUnstartedServer(t, nil)
	unstartedNilLn.Close()
	unstartedNilLn.Close()

	pipeLn := wiretest.NewPipeListener()
	unstartedPipe := NewUnstartedServer(t, nil)
	unstartedPipe.Listener = pipeLn
	unstartedPipe.Close()
	unstartedPipe.Close()
	if _, err := pipeLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("PipeListener.Accept after unstarted Close = %v, want net.ErrClosed", err)
	}

	httpSrv := NewServer(t, okJSONHandler(`{"ok":true}`))
	if !strings.HasPrefix(httpSrv.URL, "http://") || httpSrv.Addr == "" {
		t.Fatalf("NewServer URL=%q Addr=%q", httpSrv.URL, httpSrv.Addr)
	}
	if httpSrv.Certificate() != nil || httpSrv.ClientTLSConfig() != nil {
		t.Fatal("plaintext HTTP server must return nil Certificate and ClientTLSConfig")
	}
	httpCli := httpSrv.Client()
	resp, err := httpCli.Get(httpSrv.URL + "/restconf/data")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("NewServer GET status = %d, want 200", resp.StatusCode)
	}
	httpSrv.Close()
	httpSrv.Close()
	_ = httpSrv.Client()

	tlsSrv := NewTLSServer(t, okJSONHandler(`{"ok":true}`))
	if !strings.HasPrefix(tlsSrv.URL, "https://") || tlsSrv.Addr == "" {
		t.Fatalf("NewTLSServer URL=%q Addr=%q", tlsSrv.URL, tlsSrv.Addr)
	}
	cert1 := tlsSrv.Certificate()
	if cert1 == nil || len(cert1.Raw) == 0 {
		t.Fatal("NewTLSServer returned nil or empty Certificate")
	}
	origFirstByte := cert1.Raw[0]
	cert1.Raw[0] ^= 0xff
	cert2 := tlsSrv.Certificate()
	if cert2 == nil || cert2.Raw[0] != origFirstByte || bytes.Equal(cert1.Raw, cert2.Raw) {
		t.Fatal("Certificate() returned aliased DER slice")
	}

	cfg1 := tlsSrv.ClientTLSConfig()
	cfg2 := tlsSrv.ClientTLSConfig()
	if cfg1 == nil || cfg2 == nil || cfg1 == cfg2 || cfg1.RootCAs == cfg2.RootCAs {
		t.Fatal("ClientTLSConfig() did not return fresh defensive copies")
	}
	cfg1.ServerName = "mutated.invalid"
	if tlsSrv.ClientTLSConfig().ServerName != "localhost" {
		t.Fatalf("ClientTLSConfig() ServerName mutated to %q", tlsSrv.ClientTLSConfig().ServerName)
	}

	tlsCli := tlsSrv.Client()
	resp, err = tlsCli.Get(tlsSrv.URL + "/restconf/data")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("NewTLSServer GET status = %d, want 200", resp.StatusCode)
	}
	tlsSrv.Close()
	tlsSrv.Close()
	_ = tlsSrv.Client()
}

type customAddrPipeListener struct {
	*wiretest.PipeListener
	addr net.Addr
}

func (l *customAddrPipeListener) Addr() net.Addr { return l.addr }

func TestUnspecifiedAddrNormalization(t *testing.T) {
	for _, tc := range []struct {
		addr     net.Addr
		useTLS   bool
		wantAddr string
		wantURL  string
	}{
		{
			addr:     &net.TCPAddr{IP: net.IPv4zero, Port: 8080},
			useTLS:   false,
			wantAddr: "127.0.0.1:8080",
			wantURL:  "http://127.0.0.1:8080",
		},
		{
			addr:     &net.TCPAddr{IP: net.IPv6unspecified, Port: 8443},
			useTLS:   true,
			wantAddr: "[::1]:8443",
			wantURL:  "https://[::1]:8443",
		},
	} {
		srv := NewUnstartedServer(t, nil)
		srv.Listener = &customAddrPipeListener{PipeListener: wiretest.NewPipeListener(), addr: tc.addr}
		if tc.useTLS {
			srv.TLS = &tls.Config{}
		}
		srv.Start()
		gotAddr, gotURL := srv.Addr, srv.URL
		srv.Close()
		if gotAddr != tc.wantAddr || gotURL != tc.wantURL {
			t.Fatalf("addr %v tls=%v -> Addr=%q URL=%q, want Addr=%q URL=%q",
				tc.addr, tc.useTLS, gotAddr, gotURL, tc.wantAddr, tc.wantURL)
		}
	}
}

type fakeTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
}

func (f *fakeTB) Helper() {}
func (f *fakeTB) Cleanup(fn func()) {
	f.TB.Cleanup(fn)
}
func (f *fakeTB) Errorf(format string, args ...any) {
	f.mu.Lock()
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}
func (f *fakeTB) hasError(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.errors {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestCallbackPanicAndGoexitInterception(t *testing.T) {
	ft := &fakeTB{TB: t}
	srv := NewServer(ft, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch string(body) {
		case "panic":
			panic("handler-exploded")
		case "goexit":
			runtime.Goexit()
		}
		w.Header().Set("Content-Type", MediaTypeJSON)
		_, _ = w.Write([]byte(`{"example:ok":true}`))
	}))
	client := srv.Client()

	for _, mode := range []string{"panic", "goexit"} {
		resp, err := client.Post(srv.URL+"/restconf/operations/example:act", MediaTypeJSON, strings.NewReader(mode))
		if err == nil {
			resp.Body.Close()
			t.Fatalf("Handler(%s) unexpectedly returned HTTP %d instead of aborting connection", mode, resp.StatusCode)
		}
	}

	okResp, err := client.Post(srv.URL+"/restconf/operations/example:act", MediaTypeJSON, strings.NewReader("healthy"))
	if err != nil {
		t.Fatalf("subsequent healthy Handler call failed: %v", err)
	}
	okBody, _ := io.ReadAll(okResp.Body)
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || !strings.Contains(string(okBody), `"example:ok":true`) {
		t.Fatalf("healthy Handler = (%d, %q)", okResp.StatusCode, okBody)
	}

	if !ft.hasError("panic in Handler: handler-exploded") {
		t.Fatalf("missing Handler panic in Errorf: %v", ft.errors)
	}
	if !ft.hasError("Handler exited via runtime.Goexit") {
		t.Fatalf("missing Handler Goexit in Errorf: %v", ft.errors)
	}

	srv.SetOnRequest(func(ex *Exchange) {
		switch firstHeader(ex.Headers, "X-Fault") {
		case "panic":
			panic("hook-exploded")
		case "goexit":
			runtime.Goexit()
		}
	})

	for _, fault := range []string{"panic", "goexit"} {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/restconf/data/example:guarded", strings.NewReader(`{"fault":true}`))
		req.Header.Set("Content-Type", MediaTypeJSON)
		req.Header.Set("X-Fault", fault)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("OnRequest(%s) unexpectedly returned HTTP %d instead of aborting connection", fault, resp.StatusCode)
		}
	}

	if !ft.hasError("panic in OnRequest: hook-exploded") {
		t.Fatalf("missing OnRequest panic in Errorf: %v", ft.errors)
	}
	if !ft.hasError("OnRequest exited via runtime.Goexit") {
		t.Fatalf("missing OnRequest Goexit in Errorf: %v", ft.errors)
	}
	srv.Close()

	origLogOut := log.Writer()
	var logBuf syncBuffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		log.SetOutput(origLogOut)
	})

	standalone := NewUnstartedServer(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			panic("standalone-handler-panic")
		}
		w.WriteHeader(http.StatusOK)
	}))
	standalone.Start()
	defer standalone.Close()
	standalone.SetOnRequest(func(ex *Exchange) {
		if firstHeader(ex.Headers, "X-Log-Panic") == "1" {
			panic("standalone-hook-panic")
		}
	})

	sCli := standalone.Client()
	pReq, _ := http.NewRequest(http.MethodGet, standalone.URL+"/ok", nil)
	pReq.Header.Set("X-Log-Panic", "1")
	if r, err := sCli.Do(pReq); err == nil {
		r.Body.Close()
		t.Fatalf("standalone OnRequest panic unexpectedly returned HTTP %d", r.StatusCode)
	}
	if r, err := sCli.Get(standalone.URL + "/boom"); err == nil {
		r.Body.Close()
		t.Fatalf("standalone Handler panic unexpectedly returned HTTP %d", r.StatusCode)
	}
	standalone.Close()

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnRequest: standalone-hook-panic") {
		t.Fatalf("expected OnRequest panic in log output, got %q", logged)
	}
	if !strings.Contains(logged, "panic in Handler: standalone-handler-panic") {
		t.Fatalf("expected Handler panic in log output, got %q", logged)
	}
}

func TestResetRequestsWakesWaitForRequestAndPreservesMonotonicSeq(t *testing.T) {
	srv := NewServer(t, okJSONHandler(`{"ok":true}`))
	client := srv.Client()

	for range 2 {
		resp, err := client.Get(srv.URL + "/restconf/yang-library-version")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	initial := srv.Requests()
	if len(initial) != 2 || initial[0].Seq != 1 || initial[1].Seq != 2 {
		t.Fatalf("initial Requests() = %+v", initial)
	}

	scannedTwo := make(chan struct{}, 1)
	waitRes := make(chan RecordedRequest, 1)
	waitErr := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	go func() {
		rec, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			if r.Seq == 2 {
				select {
				case scannedTwo <- struct{}{}:
				default:
				}
			}
			return r.Path == "/restconf/data/example:after-reset"
		})
		if err != nil {
			waitErr <- err
			return
		}
		waitRes <- rec
	}()

	<-scannedTwo
	srv.ResetRequests()
	if got := srv.Requests(); len(got) != 0 {
		t.Fatalf("Requests() after ResetRequests = %+v, want empty", got)
	}

	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/restconf/data/example:after-reset", strings.NewReader(`{"seq":3}`))
	putReq.Header.Set("Content-Type", MediaTypeJSON)
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putResp.Body.Close()

	select {
	case err := <-waitErr:
		t.Fatalf("WaitForRequest failed across ResetRequests: %v", err)
	case rec := <-waitRes:
		if rec.Seq != 3 || rec.Path != "/restconf/data/example:after-reset" {
			t.Fatalf("WaitForRequest returned %+v, want Seq=3 Path=/restconf/data/example:after-reset", rec)
		}
	}

	after := srv.Requests()
	if len(after) != 1 || after[0].Seq != 3 {
		t.Fatalf("Requests() after post-reset PUT = %+v, want 1 entry with Seq=3", after)
	}
}

func TestAuthAndExchangeOverrides(t *testing.T) {
	srv := NewServer(t, okJSONHandler(`{"ok":true}`))
	client := srv.Client()

	srv.SetUser("alice", "pw-1")
	srv.SetUser("bob", "pw-2")

	doAuthGet := func(authHdr string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/restconf/data/example:cand", nil)
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		return r
	}
	basicHdr := func(u, p string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p))
	}

	if r := doAuthGet(""); r.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("missing auth = (%d, %q)", r.StatusCode, r.Header.Get("WWW-Authenticate"))
	}
	if r := doAuthGet(basicHdr("alice", "pw-1")); r.StatusCode != http.StatusOK {
		t.Fatalf("alice pw-1 status = %d, want 200", r.StatusCode)
	}
	srv.SetUser("alice", "pw-rotated")
	if r := doAuthGet(basicHdr("alice", "pw-1")); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("alice old password status = %d, want 401", r.StatusCode)
	}
	if r := doAuthGet(basicHdr("alice", "pw-rotated")); r.StatusCode != http.StatusOK {
		t.Fatalf("alice rotated password status = %d, want 200", r.StatusCode)
	}
	srv.DeleteUser("alice")
	if r := doAuthGet(basicHdr("alice", "pw-rotated")); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("deleted alice status = %d, want 401", r.StatusCode)
	}
	if r := doAuthGet(basicHdr("bob", "pw-2")); r.StatusCode != http.StatusOK {
		t.Fatalf("bob status = %d, want 200", r.StatusCode)
	}

	srv.SetToken("tok-live")
	srv.DeleteUser("bob")
	if r := doAuthGet(""); r.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Bearer ") {
		t.Fatalf("token-only unauth = (%d, %q)", r.StatusCode, r.Header.Get("WWW-Authenticate"))
	}
	if r := doAuthGet("Bearer wrong-tok"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong bearer status = %d, want 401", r.StatusCode)
	}
	if r := doAuthGet("Bearer tok-live"); r.StatusCode != http.StatusOK {
		t.Fatalf("valid bearer status = %d, want 200", r.StatusCode)
	}

	srv.SetOnRequest(func(ex *Exchange) {
		switch ex.Path {
		case "/restconf/data/example:raw":
			buf := []byte("accepted-async")
			ex.SendRaw(http.StatusAccepted, "text/plain", buf)
			buf[0] = 'X'
		case "/restconf/data/example:custom-err":
			ex.RespondError(http.StatusForbidden, Error{
				ErrorType:    "application",
				ErrorTag:     "access-denied",
				ErrorAppTag:  "policy-deny",
				ErrorPath:    "/example:custom-err",
				ErrorMessage: "blocked by policy",
			})
		}
	})

	rawReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/restconf/data/example:raw", strings.NewReader(`{"ignored":true}`))
	rawReq.Header.Set("Authorization", "Bearer tok-live")
	rawReq.Header.Set("Content-Type", MediaTypeJSON)
	rawResp, err := client.Do(rawReq)
	if err != nil {
		t.Fatal(err)
	}
	rawBody, _ := io.ReadAll(rawResp.Body)
	rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusAccepted || rawResp.Header.Get("Content-Type") != "text/plain" || string(rawBody) != "accepted-async" {
		t.Fatalf("SendRaw = (%d, %q, %q)", rawResp.StatusCode, rawResp.Header.Get("Content-Type"), rawBody)
	}

	jsonErrReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/restconf/data/example:custom-err", strings.NewReader(`{"ignored":true}`))
	jsonErrReq.Header.Set("Authorization", "Bearer tok-live")
	jsonErrReq.Header.Set("Content-Type", MediaTypeJSON)
	jsonErrReq.Header.Set("Accept", MediaTypeJSON)
	jsonErrResp, err := client.Do(jsonErrReq)
	if err != nil {
		t.Fatal(err)
	}
	jsonErrBody, _ := io.ReadAll(jsonErrResp.Body)
	jsonErrResp.Body.Close()
	var jEnv jsonErrorEnvelope
	if jsonErrResp.StatusCode != http.StatusForbidden || json.Unmarshal(jsonErrBody, &jEnv) != nil || len(jEnv.Errors.Error) != 1 || jEnv.Errors.Error[0].ErrorAppTag != "policy-deny" {
		t.Fatalf("RespondError JSON = (%d, %q)", jsonErrResp.StatusCode, jsonErrBody)
	}

	xmlErrReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/restconf/data/example:custom-err", strings.NewReader(`{"ignored":true}`))
	xmlErrReq.Header.Set("Authorization", "Bearer tok-live")
	xmlErrReq.Header.Set("Content-Type", MediaTypeJSON)
	xmlErrReq.Header.Set("Accept", MediaTypeXML)
	xmlErrResp, err := client.Do(xmlErrReq)
	if err != nil {
		t.Fatal(err)
	}
	xmlErrBody, _ := io.ReadAll(xmlErrResp.Body)
	xmlErrResp.Body.Close()
	var xEnv xmlErrorEnvelope
	if xmlErrResp.StatusCode != http.StatusForbidden || xmlErrResp.Header.Get("Content-Type") != MediaTypeXML || xml.Unmarshal(xmlErrBody, &xEnv) != nil || len(xEnv.Error) != 1 || xEnv.Error[0].ErrorPath != "/example:custom-err" {
		t.Fatalf("RespondError XML = (%d, %q, %q)", xmlErrResp.StatusCode, xmlErrResp.Header.Get("Content-Type"), xmlErrBody)
	}
}

func TestServerLifecyclePanicGuards(t *testing.T) {
	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic", name)
			}
		}()
		fn()
	}

	assertPanics("double_start", func() {
		s := NewUnstartedServer(t, nil)
		s.Listener = wiretest.NewPipeListener()
		s.Start()
		defer s.Close()
		s.Start()
	})

	assertPanics("start_after_close", func() {
		s := NewUnstartedServer(t, nil)
		s.Close()
		s.Start()
	})

	assertPanics("wait_for_request_nil", func() {
		s := NewUnstartedServer(t, nil)
		_, _ = s.WaitForRequest(context.Background(), nil)
	})
}

func TestClientVirtualDialingAndStandaloneGoexit(t *testing.T) {
	t.Run("synctest_pipe_and_wiretest_net_with_dnstest", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pipeSrv := NewUnstartedServer(t, okJSONHandler(`{"ok":true}`))
			pipeSrv.Listener = wiretest.NewPipeListener()
			pipeSrv.TLS = &tls.Config{}
			pipeSrv.Start()

			resp, err := pipeSrv.Client().Get(pipeSrv.URL + "/restconf/data/example:pipe")
			if err != nil {
				t.Fatalf("PipeListener srv.Client().Get: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
				t.Fatalf("PipeListener GET = (%d, %q)", resp.StatusCode, body)
			}
			pipeSrv.Close()

			vnet := wiretest.NewNet(42)
			defer vnet.Close()

			dns := dnstest.NewUnstartedServer(t)
			dns.PacketConn = vnet.MustListenPacket("udp", "10.0.0.53:53")
			dns.Listener = vnet.MustListen("tcp", "10.0.0.53:53")
			dns.AddRecord(dnstest.RecordA("router.internal.test", "10.0.0.10", 60))
			dns.Start()
			defer dns.Close()
			vnet.SetResolver(dns.Resolver())

			rc := NewUnstartedServer(t, okJSONHandler(`{"hostname":"edge-01"}`))
			rc.Listener = vnet.MustListen("tcp", "10.0.0.10:8443")
			rc.TLS = &tls.Config{}
			rc.Start()
			defer rc.Close()

			hResp, err := rc.Client().Get("https://router.internal.test:8443/restconf/data/ietf-system:system")
			if err != nil {
				t.Fatalf("virtual hostname HTTPS GET: %v", err)
			}
			hBody, _ := io.ReadAll(hResp.Body)
			hResp.Body.Close()
			if hResp.StatusCode != http.StatusOK || string(hBody) != `{"hostname":"edge-01"}` {
				t.Fatalf("virtual hostname GET = (%d, %q)", hResp.StatusCode, hBody)
			}
		})
	})

	t.Run("wrapped_os_listener_fallback_and_standalone_goexit", func(t *testing.T) {
		realLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		wrappedSrv := NewUnstartedServer(t, okJSONHandler(`{"ok":true}`))
		wrappedSrv.Listener = wiretest.WrapListener(realLn, wiretest.StreamFault{})
		wrappedSrv.Start()
		defer wrappedSrv.Close()

		resp, err := wrappedSrv.Client().Get(wrappedSrv.URL + "/restconf/data")
		if err != nil {
			t.Fatalf("wrapped real listener Client().Get: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		origLogOut := log.Writer()
		var logBuf syncBuffer
		log.SetOutput(&logBuf)
		defer log.SetOutput(origLogOut)

		synctest.Test(t, func(t *testing.T) {
			srv := NewUnstartedServer(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/exit" {
					runtime.Goexit()
				}
				w.WriteHeader(http.StatusOK)
			}))
			srv.Listener = wiretest.NewPipeListener()
			srv.SetOnRequest(func(ex *Exchange) {
				if firstHeader(ex.Headers, "X-Goexit") == "1" {
					runtime.Goexit()
				}
			})
			srv.Start()
			defer srv.Close()

			cli := srv.Client()
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ok", nil)
			req.Header.Set("X-Goexit", "1")
			if r, err := cli.Do(req); err == nil {
				r.Body.Close()
				t.Fatalf("standalone OnRequest Goexit unexpectedly returned HTTP %d", r.StatusCode)
			}
			if r, err := cli.Get(srv.URL + "/exit"); err == nil {
				r.Body.Close()
				t.Fatalf("standalone Handler Goexit unexpectedly returned HTTP %d", r.StatusCode)
			}
			okResp, err := cli.Get(srv.URL + "/ok")
			if err != nil {
				t.Fatalf("healthy GET after Goexit failed: %v", err)
			}
			_, _ = io.Copy(io.Discard, okResp.Body)
			okResp.Body.Close()
		})

		logged := logBuf.String()
		if !strings.Contains(logged, "OnRequest exited via runtime.Goexit") || !strings.Contains(logged, "Handler exited via runtime.Goexit") {
			t.Fatalf("missing standalone Goexit logs: %q", logged)
		}
	})
}
