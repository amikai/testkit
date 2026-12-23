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

func TestServerHTTPAndHTTPSLifecycle(t *testing.T) {
	t.Run("https_crud_auth_and_wait", func(t *testing.T) {
		srv := NewTLSServer(t)
		srv.SetToken("secret-token")
		srv.SetOperation("example:ping", func(body []byte) ([]byte, int, *Error) {
			return []byte(`{"example:pong":true}`), 200, nil
		})

		client := srv.Client()
		defer client.CloseIdleConnections()

		resp, err := client.Get(srv.URL + "/.well-known/host-meta")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), `href="/restconf"`) {
			t.Fatalf("host-meta = %d %q", resp.StatusCode, body)
		}

		resp, err = client.Get(srv.URL + "/restconf/data")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("unauth status = %d, want 401", resp.StatusCode)
		}

		req, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0", strings.NewReader(`{"name":"eth0"}`))
		req.Header.Set("Authorization", "Bearer secret-token")
		req.Header.Set("Content-Type", MediaTypeJSON)
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 201 {
			t.Fatalf("PUT status = %d, want 201", resp.StatusCode)
		}

		rec, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool { return r.Method == "PUT" })
		if err != nil || !rec.Authenticated || rec.StatusCode != 201 {
			t.Fatalf("WaitForRequest(PUT) = (%+v, %v)", rec, err)
		}

		rpcReq, _ := http.NewRequest("POST", srv.URL+"/restconf/operations/example:ping", nil)
		rpcReq.Header.Set("Authorization", "Bearer secret-token")
		resp, err = client.Do(rpcReq)
		if err != nil {
			t.Fatal(err)
		}
		rpcBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(rpcBody), `"example:pong":true`) {
			t.Fatalf("RPC = %d %q", resp.StatusCode, rpcBody)
		}
	})
}

func TestSynctestVirtualDelayAndCloseCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer()
		srv.t = t
		srv.Listener = ln
		srv.SetResource("example:clock", []byte(`{"ok":true}`))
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
		if resp.StatusCode != 200 || time.Since(start) != 5*time.Second {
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
	unstartedNilLn := NewUnstartedServer()
	unstartedNilLn.Close()
	unstartedNilLn.Close()

	pipeLn := wiretest.NewPipeListener()
	unstartedPipe := NewUnstartedServer()
	unstartedPipe.Listener = pipeLn
	unstartedPipe.Close()
	unstartedPipe.Close()
	if _, err := pipeLn.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("PipeListener.Accept after unstarted Close = %v, want net.ErrClosed", err)
	}

	httpSrv := NewServer(t)
	if !strings.HasPrefix(httpSrv.URL, "http://") || httpSrv.Addr == "" {
		httpSrv.Close()
		t.Fatalf("NewServer URL=%q Addr=%q", httpSrv.URL, httpSrv.Addr)
	}
	if httpSrv.Certificate() != nil || httpSrv.ClientTLSConfig() != nil {
		httpSrv.Close()
		t.Fatal("plaintext HTTP server must return nil Certificate and ClientTLSConfig")
	}
	httpCli := httpSrv.Client()
	resp, err := httpCli.Get(httpSrv.URL + "/restconf/yang-library-version")
	if err != nil {
		httpSrv.Close()
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		httpSrv.Close()
		t.Fatalf("NewServer GET status = %d, want 200", resp.StatusCode)
	}
	httpSrv.Close()
	httpSrv.Close()
	_ = httpSrv.Client()

	testHTTPSrv := NewServer(t)
	if testHTTPSrv.Certificate() != nil || testHTTPSrv.ClientTLSConfig() != nil {
		t.Fatal("NewServer must return nil Certificate and ClientTLSConfig")
	}
	resp, err = testHTTPSrv.Client().Get(testHTTPSrv.URL + "/restconf/data")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("NewServer GET status = %d, want 200", resp.StatusCode)
	}

	tlsSrv := NewTLSServer(t)
	if !strings.HasPrefix(tlsSrv.URL, "https://") || tlsSrv.Addr == "" {
		tlsSrv.Close()
		t.Fatalf("NewTLSServer URL=%q Addr=%q", tlsSrv.URL, tlsSrv.Addr)
	}
	cert1 := tlsSrv.Certificate()
	if cert1 == nil || len(cert1.Raw) == 0 {
		tlsSrv.Close()
		t.Fatal("NewTLSServer returned nil or empty Certificate")
	}
	origFirstByte := cert1.Raw[0]
	cert1.Raw[0] ^= 0xff
	cert2 := tlsSrv.Certificate()
	if cert2 == nil || cert2.Raw[0] != origFirstByte || bytes.Equal(cert1.Raw, cert2.Raw) {
		tlsSrv.Close()
		t.Fatal("Certificate() returned aliased DER slice")
	}

	cfg1 := tlsSrv.ClientTLSConfig()
	cfg2 := tlsSrv.ClientTLSConfig()
	if cfg1 == nil || cfg2 == nil || cfg1 == cfg2 || cfg1.RootCAs == cfg2.RootCAs {
		tlsSrv.Close()
		t.Fatal("ClientTLSConfig() did not return fresh defensive copies")
	}
	cfg1.ServerName = "mutated.invalid"
	if tlsSrv.ClientTLSConfig().ServerName != "localhost" {
		tlsSrv.Close()
		t.Fatalf("ClientTLSConfig() ServerName mutated to %q", tlsSrv.ClientTLSConfig().ServerName)
	}

	tlsCli := tlsSrv.Client()
	resp, err = tlsCli.Get(tlsSrv.URL + "/restconf/yang-library-version")
	if err != nil {
		tlsSrv.Close()
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		tlsSrv.Close()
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

func TestRootPathAndUnspecifiedAddrNormalization(t *testing.T) {
	for _, tc := range []struct {
		name      string
		inRoot    string
		wantRoot  string
		ylPath    string
		dataWrite string
	}{
		{
			name:      "trimmed_custom_root",
			inRoot:    "custom/rc/",
			wantRoot:  "/custom/rc",
			ylPath:    "/custom/rc/yang-library-version",
			dataWrite: "/custom/rc/data/example:node",
		},
		{
			name:      "slash_root",
			inRoot:    "/",
			wantRoot:  "/",
			ylPath:    "/yang-library-version",
			dataWrite: "/data/example:node",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := NewUnstartedServer()
			srv.t = t
			srv.Listener = ln
			srv.RootPath = tc.inRoot
			srv.Start()
			defer srv.Close()

			if srv.RootPath != tc.wantRoot {
				t.Fatalf("srv.RootPath = %q, want %q", srv.RootPath, tc.wantRoot)
			}

			tr := &http.Transport{DialContext: ln.DialContext}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}

			hmResp, err := client.Get(srv.URL + "/.well-known/host-meta")
			if err != nil {
				t.Fatal(err)
			}
			hmBody, _ := io.ReadAll(hmResp.Body)
			hmResp.Body.Close()
			wantHref := fmt.Sprintf(`href="%s"`, tc.wantRoot)
			if hmResp.StatusCode != 200 || !strings.Contains(string(hmBody), wantHref) {
				t.Fatalf("host-meta = (%d, %q), want %s", hmResp.StatusCode, hmBody, wantHref)
			}

			ylResp, err := client.Get(srv.URL + tc.ylPath)
			if err != nil {
				t.Fatal(err)
			}
			ylResp.Body.Close()
			if ylResp.StatusCode != 200 {
				t.Fatalf("GET %s status = %d, want 200", tc.ylPath, ylResp.StatusCode)
			}

			putReq, _ := http.NewRequest("PUT", srv.URL+tc.dataWrite, strings.NewReader(`{"v":42}`))
			putReq.Header.Set("Content-Type", MediaTypeJSON)
			putResp, err := client.Do(putReq)
			if err != nil {
				t.Fatal(err)
			}
			putResp.Body.Close()
			if putResp.StatusCode != 201 {
				t.Fatalf("PUT %s status = %d, want 201", tc.dataWrite, putResp.StatusCode)
			}

			getResp, err := client.Get(srv.URL + tc.dataWrite)
			if err != nil {
				t.Fatal(err)
			}
			gotBody, _ := io.ReadAll(getResp.Body)
			getResp.Body.Close()
			if getResp.StatusCode != 200 || string(gotBody) != `{"v":42}` {
				t.Fatalf("GET %s = (%d, %q)", tc.dataWrite, getResp.StatusCode, gotBody)
			}
		})
	}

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
		srv := NewUnstartedServer()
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
	srv := NewServer(ft)
	client := srv.Client()

	srv.SetOperation("example:act", func(body []byte) ([]byte, int, *Error) {
		switch string(body) {
		case "panic":
			panic("op-exploded")
		case "goexit":
			runtime.Goexit()
		}
		return []byte(`{"example:ok":true}`), 200, nil
	})

	for _, mode := range []string{"panic", "goexit"} {
		resp, err := client.Post(srv.URL+"/restconf/operations/example:act", MediaTypeJSON, strings.NewReader(mode))
		if err == nil {
			resp.Body.Close()
			t.Fatalf("Operation(%s) unexpectedly returned HTTP %d instead of aborting connection", mode, resp.StatusCode)
		}
	}

	okResp, err := client.Post(srv.URL+"/restconf/operations/example:act", MediaTypeJSON, strings.NewReader("healthy"))
	if err != nil {
		t.Fatalf("subsequent healthy Operation failed: %v", err)
	}
	okBody, _ := io.ReadAll(okResp.Body)
	okResp.Body.Close()
	if okResp.StatusCode != 200 || !strings.Contains(string(okBody), `"example:ok":true`) {
		t.Fatalf("healthy Operation = (%d, %q)", okResp.StatusCode, okBody)
	}

	if !ft.hasError("panic in Operation: op-exploded") {
		t.Fatalf("missing Operation panic in Errorf: %v", ft.errors)
	}
	if !ft.hasError("Operation exited via runtime.Goexit") {
		t.Fatalf("missing Operation Goexit in Errorf: %v", ft.errors)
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
		req, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:guarded", strings.NewReader(`{"fault":true}`))
		req.Header.Set("Content-Type", MediaTypeJSON)
		req.Header.Set("X-Fault", fault)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("OnRequest(%s) unexpectedly returned HTTP %d instead of aborting connection", fault, resp.StatusCode)
		}
		if _, exists := srv.Resource("example:guarded"); exists {
			t.Fatalf("OnRequest(%s) committed datastore mutation despite abort", fault)
		}
	}

	goodPut, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:guarded", strings.NewReader(`{"fault":false}`))
	goodPut.Header.Set("Content-Type", MediaTypeJSON)
	goodResp, err := client.Do(goodPut)
	if err != nil {
		t.Fatalf("subsequent healthy PUT failed: %v", err)
	}
	goodResp.Body.Close()
	if goodResp.StatusCode != 201 {
		t.Fatalf("healthy PUT status = %d, want 201", goodResp.StatusCode)
	}
	if got, ok := srv.Resource("example:guarded"); !ok || string(got) != `{"fault":false}` {
		t.Fatalf("Resource after healthy PUT = (%q, %v)", got, ok)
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

	standalone := NewUnstartedServer()
	standalone.Start()
	defer standalone.Close()
	standalone.SetOnRequest(func(ex *Exchange) {
		if firstHeader(ex.Headers, "X-Log-Panic") == "1" {
			panic("standalone-hook-panic")
		}
	})
	standalone.SetOperation("example:boom", func([]byte) ([]byte, int, *Error) {
		panic("standalone-op-panic")
	})

	sCli := standalone.Client()
	pReq, _ := http.NewRequest("GET", standalone.URL+"/restconf/data", nil)
	pReq.Header.Set("X-Log-Panic", "1")
	if r, err := sCli.Do(pReq); err == nil {
		r.Body.Close()
		t.Fatalf("standalone OnRequest panic unexpectedly returned HTTP %d", r.StatusCode)
	}
	if r, err := sCli.Post(standalone.URL+"/restconf/operations/example:boom", MediaTypeJSON, nil); err == nil {
		r.Body.Close()
		t.Fatalf("standalone Operation panic unexpectedly returned HTTP %d", r.StatusCode)
	}
	standalone.Close()

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnRequest: standalone-hook-panic") {
		t.Fatalf("expected OnRequest panic in log output, got %q", logged)
	}
	if !strings.Contains(logged, "panic in Operation: standalone-op-panic") {
		t.Fatalf("expected Operation panic in log output, got %q", logged)
	}
}

func TestResetRequestsWakesWaitForRequestAndPreservesMonotonicSeq(t *testing.T) {
	srv := NewServer(t)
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

	putReq, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:after-reset", strings.NewReader(`{"seq":3}`))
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

func TestDatastoreHelpersAuthAndExchangeOverrides(t *testing.T) {
	srv := NewServer(t)
	client := srv.Client()

	etagRun := srv.SetResource("example:run", []byte(`{"mode":"running"}`))
	if etagRun == "" {
		t.Fatal("SetResource returned empty ETag")
	}
	gotRun, ok := srv.Resource("example:run")
	if !ok || string(gotRun) != `{"mode":"running"}` {
		t.Fatalf("Resource(example:run) = (%q, %v)", gotRun, ok)
	}
	gotRun[0] = 'X'
	if again, ok := srv.Resource("example:run"); !ok || string(again) != `{"mode":"running"}` {
		t.Fatalf("Resource slice aliased internal state: %q", again)
	}

	etagCand := srv.SetDatastoreResource(DatastoreCandidate, "example:cand", []byte(`{"candidate":1}`))
	etagXML := srv.SetDatastoreResource(DatastoreStartup, "example:xml", []byte("  <config xmlns=\"urn:ex\"><v>9</v></config>"))
	if etagCand == "" || etagXML == "" || etagCand == etagXML {
		t.Fatalf("unexpected ETags cand=%q xml=%q", etagCand, etagXML)
	}
	if candData, ok := srv.DatastoreResource(DatastoreCandidate, "example:cand"); !ok || string(candData) != `{"candidate":1}` {
		t.Fatalf("DatastoreResource(candidate) = (%q, %v)", candData, ok)
	}
	if _, ok := srv.DatastoreResource(DatastoreIntended, "example:missing"); ok {
		t.Fatal("DatastoreResource unexpectedly found missing resource")
	}

	xmlGetReq, _ := http.NewRequest("GET", srv.URL+"/restconf/ds/ietf-datastores:startup/example:xml", nil)
	xmlGetReq.Header.Set("Accept", MediaTypeXML)
	xmlGetResp, err := client.Do(xmlGetReq)
	if err != nil {
		t.Fatal(err)
	}
	xmlGetBody, _ := io.ReadAll(xmlGetResp.Body)
	xmlGetResp.Body.Close()
	if xmlGetResp.StatusCode != 200 || xmlGetResp.Header.Get("Content-Type") != MediaTypeXML || xmlGetResp.Header.Get("ETag") != etagXML {
		t.Fatalf("GET startup XML = (status=%d ct=%q etag=%q body=%q)",
			xmlGetResp.StatusCode, xmlGetResp.Header.Get("Content-Type"), xmlGetResp.Header.Get("ETag"), xmlGetBody)
	}

	if !srv.DeleteResource("example:run") {
		t.Fatal("first DeleteResource returned false")
	}
	if srv.DeleteResource("example:run") {
		t.Fatal("second DeleteResource returned true")
	}
	if _, ok := srv.Resource("example:run"); ok {
		t.Fatal("Resource still present after DeleteResource")
	}

	srv.SetUser("alice", "pw-1")
	srv.SetUser("bob", "pw-2")

	doAuthGet := func(authHdr string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+"/restconf/ds/ietf-datastores:candidate/example:cand", nil)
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

	if r := doAuthGet(""); r.StatusCode != 401 || !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("missing auth = (%d, %q)", r.StatusCode, r.Header.Get("WWW-Authenticate"))
	}
	if r := doAuthGet(basicHdr("alice", "pw-1")); r.StatusCode != 200 {
		t.Fatalf("alice pw-1 status = %d, want 200", r.StatusCode)
	}
	srv.SetUser("alice", "pw-rotated")
	if r := doAuthGet(basicHdr("alice", "pw-1")); r.StatusCode != 401 {
		t.Fatalf("alice old password status = %d, want 401", r.StatusCode)
	}
	if r := doAuthGet(basicHdr("alice", "pw-rotated")); r.StatusCode != 200 {
		t.Fatalf("alice rotated password status = %d, want 200", r.StatusCode)
	}
	srv.DeleteUser("alice")
	if r := doAuthGet(basicHdr("alice", "pw-rotated")); r.StatusCode != 401 {
		t.Fatalf("deleted alice status = %d, want 401", r.StatusCode)
	}
	if r := doAuthGet(basicHdr("bob", "pw-2")); r.StatusCode != 200 {
		t.Fatalf("bob status = %d, want 200", r.StatusCode)
	}

	srv.SetToken("tok-live")
	srv.DeleteUser("bob")
	if r := doAuthGet(""); r.StatusCode != 401 || !strings.HasPrefix(r.Header.Get("WWW-Authenticate"), "Bearer ") {
		t.Fatalf("token-only unauth = (%d, %q)", r.StatusCode, r.Header.Get("WWW-Authenticate"))
	}
	if r := doAuthGet("Bearer wrong-tok"); r.StatusCode != 401 {
		t.Fatalf("wrong bearer status = %d, want 401", r.StatusCode)
	}
	if r := doAuthGet("Bearer tok-live"); r.StatusCode != 200 {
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

	rawReq, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:raw", strings.NewReader(`{"ignored":true}`))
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
	if _, ok := srv.Resource("example:raw"); ok {
		t.Fatal("SendRaw must skip datastore mutation")
	}

	jsonErrReq, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:custom-err", strings.NewReader(`{"ignored":true}`))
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

	xmlErrReq, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:custom-err", strings.NewReader(`{"ignored":true}`))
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
	if _, ok := srv.Resource("example:custom-err"); ok {
		t.Fatal("RespondError must skip datastore mutation")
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
		s := NewUnstartedServer()
		s.Listener = wiretest.NewPipeListener()
		s.Start()
		defer s.Close()
		s.Start()
	})

	assertPanics("start_after_close", func() {
		s := NewUnstartedServer()
		s.Close()
		s.Start()
	})

	assertPanics("set_operation_nil", func() {
		s := NewUnstartedServer()
		s.SetOperation("example:op", nil)
	})

	assertPanics("set_datastore_invalid", func() {
		s := NewUnstartedServer()
		s.SetDatastoreResource(Datastore("invalid"), "example:x", []byte(`{}`))
	})

	assertPanics("wait_for_request_nil", func() {
		s := NewUnstartedServer()
		_, _ = s.WaitForRequest(context.Background(), nil)
	})
}

func TestClientVirtualDialingAndStandaloneGoexit(t *testing.T) {
	t.Run("synctest_pipe_and_wiretest_net_with_dnstest", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pipeSrv := NewUnstartedServer()
			pipeSrv.Listener = wiretest.NewPipeListener()
			pipeSrv.TLS = &tls.Config{}
			pipeSrv.SetResource("example:pipe", []byte(`{"ok":true}`))
			pipeSrv.Start()

			resp, err := pipeSrv.Client().Get(pipeSrv.URL + "/restconf/data/example:pipe")
			if err != nil {
				t.Fatalf("PipeListener srv.Client().Get: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || string(body) != `{"ok":true}` {
				t.Fatalf("PipeListener GET = (%d, %q)", resp.StatusCode, body)
			}
			pipeSrv.Close()

			vnet := wiretest.NewNet(42)
			defer vnet.Close()

			dns := dnstest.NewUnstartedServer()
			dns.PacketConn = vnet.MustListenPacket("udp", "10.0.0.53:53")
			dns.Listener = vnet.MustListen("tcp", "10.0.0.53:53")
			dns.AddRecord(dnstest.RecordA("router.internal.test", "10.0.0.10", 60))
			dns.Start()
			defer dns.Close()
			vnet.SetResolver(dns.Resolver())

			rc := NewUnstartedServer()
			rc.Listener = vnet.MustListen("tcp", "10.0.0.10:8443")
			rc.TLS = &tls.Config{}
			rc.SetResource("ietf-system:system", []byte(`{"hostname":"edge-01"}`))
			rc.Start()
			defer rc.Close()

			hResp, err := rc.Client().Get("https://router.internal.test:8443/restconf/data/ietf-system:system")
			if err != nil {
				t.Fatalf("virtual hostname HTTPS GET: %v", err)
			}
			hBody, _ := io.ReadAll(hResp.Body)
			hResp.Body.Close()
			if hResp.StatusCode != 200 || string(hBody) != `{"hostname":"edge-01"}` {
				t.Fatalf("virtual hostname GET = (%d, %q)", hResp.StatusCode, hBody)
			}
		})
	})

	t.Run("wrapped_os_listener_fallback_and_standalone_goexit", func(t *testing.T) {
		realLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		wrappedSrv := NewUnstartedServer()
		wrappedSrv.Listener = wiretest.WrapListener(realLn, wiretest.StreamFault{})
		wrappedSrv.Start()
		defer wrappedSrv.Close()

		resp, err := wrappedSrv.Client().Get(wrappedSrv.URL + "/restconf/yang-library-version")
		if err != nil {
			t.Fatalf("wrapped real listener Client().Get: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		origLogOut := log.Writer()
		var logBuf syncBuffer
		log.SetOutput(&logBuf)
		defer log.SetOutput(origLogOut)

		synctest.Test(t, func(t *testing.T) {
			srv := NewUnstartedServer()
			srv.Listener = wiretest.NewPipeListener()
			srv.SetOnRequest(func(ex *Exchange) {
				if firstHeader(ex.Headers, "X-Goexit") == "1" {
					runtime.Goexit()
				}
			})
			srv.SetOperation("example:exit", func([]byte) ([]byte, int, *Error) {
				runtime.Goexit()
				return nil, 200, nil
			})
			srv.Start()
			defer srv.Close()

			cli := srv.Client()
			req, _ := http.NewRequest("GET", srv.URL+"/restconf/data", nil)
			req.Header.Set("X-Goexit", "1")
			if r, err := cli.Do(req); err == nil {
				r.Body.Close()
				t.Fatalf("standalone OnRequest Goexit unexpectedly returned HTTP %d", r.StatusCode)
			}
			if r, err := cli.Post(srv.URL+"/restconf/operations/example:exit", MediaTypeJSON, nil); err == nil {
				r.Body.Close()
				t.Fatalf("standalone Operation Goexit unexpectedly returned HTTP %d", r.StatusCode)
			}
			okResp, err := cli.Get(srv.URL + "/restconf/yang-library-version")
			if err != nil {
				t.Fatalf("healthy GET after Goexit failed: %v", err)
			}
			_, _ = io.Copy(io.Discard, okResp.Body)
			okResp.Body.Close()
		})

		logged := logBuf.String()
		if !strings.Contains(logged, "OnRequest exited via runtime.Goexit") || !strings.Contains(logged, "Operation exited via runtime.Goexit") {
			t.Fatalf("missing standalone Goexit logs: %q", logged)
		}
	})
}

func TestSynctestSSEReplayAndStopTimeAutoClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer()
		srv.t = t
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		cli := srv.Client()

		t0 := time.Now().UTC()
		srv.Notify([]byte(`{"example:ev":{"seq":1}}`))

		time.Sleep(10 * time.Second)
		srv.Notify([]byte(`{"example:ev":{"seq":2}}`))

		time.Sleep(10 * time.Second)
		// Current virtual time is T+20s; subscribe from T+5s until T+60s.
		startParam := t0.Add(5 * time.Second).Format(time.RFC3339)
		stopParam := t0.Add(60 * time.Second).Format(time.RFC3339)

		doneCh := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			resp, err := cli.Get(srv.URL + "/restconf/streams/NETCONF?start-time=" + startParam + "&stop-time=" + stopParam)
			if err != nil {
				errCh <- err
				return
			}
			raw, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				errCh <- err
				return
			}
			doneCh <- string(raw)
		}()

		_, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
			return r.Path == "/restconf/streams/NETCONF" && r.StatusCode == 200
		})
		if err != nil {
			t.Fatal(err)
		}

		time.Sleep(10 * time.Second) // T+30s
		if n := srv.Notify([]byte(`{"example:ev":{"seq":3}}`)); n != 1 {
			t.Fatalf("live Notify delivered to %d subscribers, want 1", n)
		}

		// Advance to T+60s so stop-time timer closes the SSE stream deterministically.
		time.Sleep(30 * time.Second)
		synctest.Wait()

		select {
		case err := <-errCh:
			t.Fatalf("SSE client failed: %v", err)
		case streamBody := <-doneCh:
			if strings.Contains(streamBody, `"seq":1`) {
				t.Fatalf("replayed event before start-time: %s", streamBody)
			}
			if !strings.Contains(streamBody, `"seq":2`) || !strings.Contains(streamBody, `"seq":3`) {
				t.Fatalf("missing expected replayed/live events in SSE stream:\n%s", streamBody)
			}
		default:
			t.Fatal("SSE stream did not auto-close at virtual stop-time")
		}

		// Backpressure race check: queue multiple pre-stop-time events into subscriber.ch
		// while the client has not read resp.Body yet, advance past stop-time so stopCh is
		// ready concurrently with subscriber.ch, then read all events to EOF.
		tBase := time.Now().UTC()
		start2 := tBase.Format(time.RFC3339)
		stop2 := tBase.Add(10 * time.Second).Format(time.RFC3339)
		resp2, err := cli.Get(srv.URL + "/restconf/streams/NETCONF?start-time=" + start2 + "&stop-time=" + stop2)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		bigPad := strings.Repeat("x", 16384)
		for seq := 10; seq < 20; seq++ {
			srv.Notify([]byte(fmt.Sprintf(`{"example:ev":{"seq":%d,"pad":%q}}`, seq, bigPad)))
		}
		// Advance past stop2 before draining resp2.Body so stopCh is already fired while
		// events remain queued in subscriber.ch.
		time.Sleep(10 * time.Second)
		raw2, err := io.ReadAll(resp2.Body)
		resp2.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		body2 := string(raw2)
		for seq := 10; seq < 20; seq++ {
			want := fmt.Sprintf(`"seq":%d`, seq)
			if !strings.Contains(body2, want) {
				t.Fatalf("stop-time dropped queued pre-stop event %s", want)
			}
		}
	})
}
