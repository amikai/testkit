package restconftest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestAbruptDisconnectHijackOversizeAndCloseNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	tlsLn := wiretest.NewPipeListener()
	tlsSrv := NewUnstartedServer()
	tlsSrv.t = t
	tlsSrv.Listener = tlsLn
	tlsSrv.TLS = &tls.Config{}
	tlsSrv.Start()

	for i := range 3 {
		rawConn, err := tlsLn.DialContext(t.Context(), "tcp", tlsSrv.Addr)
		if err != nil {
			t.Fatalf("tlsLn.DialContext %d: %v", i, err)
		}
		switch i {
		case 0:
			_ = rawConn.Close()
		case 1:
			_, _ = rawConn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"))
			_ = rawConn.Close()
		case 2:
			tlsCli := tls.Client(rawConn, &tls.Config{ServerName: "localhost"})
			if err := tlsCli.Handshake(); err == nil {
				_ = tlsCli.Close()
				t.Fatal("expected TLS handshake failure with untrusted server certificate")
			}
			_ = tlsCli.Close()
		}
	}
	tlsSrv.Close()

	ln := wiretest.NewPipeListener()
	srv := NewUnstartedServer()
	srv.t = t
	srv.Listener = ln

	entered := make(chan struct{}, 6)
	srv.SetOnRequest(func(ex *Exchange) {
		switch {
		case ex.Path == "/restconf/data/example:drop":
			ex.Drop()
		case strings.HasPrefix(ex.Path, "/restconf/data/example:stall"):
			ex.Delay = 30 * time.Minute
			entered <- struct{}{}
		}
	})
	srv.Start()

	tr := &http.Transport{DialContext: ln.DialContext}
	client := &http.Client{Transport: tr}

	dropReq, err := http.NewRequest("PUT", srv.URL+"/restconf/data/example:drop", strings.NewReader(`{"dropped":true}`))
	if err != nil {
		t.Fatal(err)
	}
	dropReq.Header.Set("Content-Type", MediaTypeJSON)
	if resp, err := client.Do(dropReq); err == nil {
		resp.Body.Close()
		t.Fatalf("expected error on hijacked Drop response, got status %d", resp.StatusCode)
	}
	if _, ok := srv.Resource("example:drop"); ok {
		t.Fatal("dropped write request must not commit resource")
	}

	for i, raw := range []string{
		"",
		"PUT /restconf/data/example:trunc HTTP/1.1\r\nHost: local",
		"POST /restconf/data/example:trunc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/yang-data+json\r\nContent-Length: 4096\r\n\r\n{\"half\":",
	} {
		c, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("abrupt dial %d: %v", i, err)
		}
		if raw != "" {
			if _, err := c.Write([]byte(raw)); err != nil {
				t.Fatalf("abrupt write %d: %v", i, err)
			}
		}
		_ = c.Close()
	}

	rstConn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatalf("rst dial: %v", err)
	}
	rstPipe, ok := rstConn.(*wiretest.PipeConn)
	if !ok {
		t.Fatalf("expected *wiretest.PipeConn, got %T", rstConn)
	}
	// Expect: 100-continue synchronizes with serveHTTP entering io.ReadAll(r.Body)
	// before triggering TCP RST mid-body.
	const rstHdr = "POST /restconf/data/example:rst HTTP/1.1\r\n" +
		"Host: localhost\r\n" +
		"Content-Type: application/yang-data+json\r\n" +
		"Expect: 100-continue\r\n" +
		"Content-Length: 4096\r\n\r\n"
	if _, err := rstPipe.Write([]byte(rstHdr)); err != nil {
		t.Fatalf("rst header write: %v", err)
	}
	br := bufio.NewReader(rstPipe)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "100") {
		t.Fatalf("expected 100 Continue before mid-body reset, got %q (err=%v)", line, err)
	}
	_, _ = br.ReadString('\n')
	_, _ = rstPipe.Write([]byte(`{"partial":`))
	_ = rstPipe.Reset()

	oversized := bytes.Repeat([]byte("a"), maxRequestBodyBytes+128)

	jsonBigReq, err := http.NewRequest("POST", srv.URL+"/restconf/data/example:big-json", bytes.NewReader(oversized))
	if err != nil {
		t.Fatal(err)
	}
	jsonBigReq.Header.Set("Content-Type", MediaTypeJSON)
	jsonBigResp, err := client.Do(jsonBigReq)
	if err != nil {
		t.Fatalf("oversized JSON POST failed: %v", err)
	}
	jsonBigBody, err := io.ReadAll(jsonBigResp.Body)
	jsonBigResp.Body.Close()
	if err != nil {
		t.Fatalf("read oversized JSON 413 body: %v", err)
	}
	if jsonBigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized JSON status = %d, want 413", jsonBigResp.StatusCode)
	}
	// net/http strips the parsed Connection header into Response.Close.
	if !jsonBigResp.Close {
		t.Fatalf("oversized JSON expected Response.Close=true")
	}
	var jsonEnv jsonErrorEnvelope
	if err := json.Unmarshal(jsonBigBody, &jsonEnv); err != nil || len(jsonEnv.Errors.Error) != 1 || jsonEnv.Errors.Error[0].ErrorTag != "malformed-message" {
		t.Fatalf("oversized JSON invalid RFC 8040 error envelope: %q (err=%v)", jsonBigBody, err)
	}

	xmlBigReq, err := http.NewRequest("PUT", srv.URL+"/restconf/data/example:big-xml", bytes.NewReader(oversized))
	if err != nil {
		t.Fatal(err)
	}
	xmlBigReq.Header.Set("Content-Type", MediaTypeXML)
	xmlBigReq.Header.Set("Accept", MediaTypeXML)
	xmlBigResp, err := client.Do(xmlBigReq)
	if err != nil {
		t.Fatalf("oversized XML PUT failed: %v", err)
	}
	xmlBigBody, err := io.ReadAll(xmlBigResp.Body)
	xmlBigResp.Body.Close()
	if err != nil {
		t.Fatalf("read oversized XML 413 body: %v", err)
	}
	if xmlBigResp.StatusCode != http.StatusRequestEntityTooLarge || xmlBigResp.Header.Get("Content-Type") != MediaTypeXML {
		t.Fatalf("oversized XML status=%d ct=%q", xmlBigResp.StatusCode, xmlBigResp.Header.Get("Content-Type"))
	}
	if !xmlBigResp.Close {
		t.Fatalf("oversized XML expected Response.Close=true")
	}
	var xmlEnv xmlErrorEnvelope
	if err := xml.Unmarshal(xmlBigBody, &xmlEnv); err != nil || len(xmlEnv.Error) != 1 || xmlEnv.Error[0].ErrorTag != "malformed-message" {
		t.Fatalf("oversized XML invalid RFC 8040 error envelope: %q (err=%v)", xmlBigBody, err)
	}

	headConn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatalf("oversized HEAD dial: %v", err)
	}
	headWriteDone := make(chan struct{})
	go func() {
		defer close(headWriteDone)
		hdr := "HEAD /restconf/data/example:big-head HTTP/1.1\r\n" +
			"Host: localhost\r\n" +
			"Content-Length: 10485888\r\n\r\n"
		_, _ = headConn.Write([]byte(hdr))
		_, _ = headConn.Write(oversized)
	}()
	rawHeadReply, err := io.ReadAll(headConn)
	<-headWriteDone
	_ = headConn.Close()
	if err != nil {
		t.Fatalf("oversized HEAD read: %v", err)
	}
	headHdr, headBody, foundSep := bytes.Cut(rawHeadReply, []byte("\r\n\r\n"))
	if !foundSep || !bytes.Contains(headHdr, []byte("413")) || !bytes.Contains(bytes.ToLower(headHdr), []byte("connection: close")) {
		t.Fatalf("oversized HEAD headers = %q", headHdr)
	}
	if len(headBody) != 0 {
		t.Fatalf("oversized HEAD returned %d body bytes, want 0", len(headBody))
	}

	srv.SetDelay(30 * time.Minute)
	var reqWG sync.WaitGroup
	for range 6 {
		reqWG.Add(1)
		go func() {
			defer reqWG.Done()
			resp, err := client.Get(srv.URL + "/restconf/data/example:stall")
			if err == nil {
				resp.Body.Close()
				t.Errorf("stalled request unexpectedly succeeded with status %d", resp.StatusCode)
			}
		}()
	}
	for range 6 {
		<-entered
	}

	var waiterWG sync.WaitGroup
	waiterReady := make(chan struct{}, 2)
	for range 2 {
		waiterWG.Add(1)
		go func() {
			defer waiterWG.Done()
			waiterReady <- struct{}{}
			_, werr := srv.WaitForRequest(context.Background(), func(RecordedRequest) bool { return false })
			if !errors.Is(werr, net.ErrClosed) {
				t.Errorf("WaitForRequest err = %v, want net.ErrClosed", werr)
			}
		}()
	}
	for range 2 {
		<-waiterReady
	}

	srv.Close()
	waiterWG.Wait()
	reqWG.Wait()
	tr.CloseIdleConnections()

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestOversizedContentLengthEOFAllocationBounded(t *testing.T) {
	const runs = 40
	const rawReq = "POST /restconf/data/example:bomb HTTP/1.1\r\n" +
		"Host: localhost\r\n" +
		"Content-Type: application/yang-data+json\r\n" +
		"Content-Length: 1073741824\r\n\r\n"

	ln := wiretest.NewPipeListener()
	srv := NewUnstartedServer()
	srv.t = t
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	sendOnce := func() {
		c, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		pc, ok := c.(*wiretest.PipeConn)
		if !ok {
			_ = c.Close()
			t.Fatalf("expected *wiretest.PipeConn, got %T", c)
		}
		if _, err := pc.Write([]byte(rawReq)); err != nil {
			_ = pc.Close()
			t.Fatalf("Write: %v", err)
		}
		_ = pc.CloseWrite()
		var buf [16]byte
		n, rerr := pc.Read(buf[:])
		_ = pc.Close()
		if n != 0 || !errors.Is(rerr, io.EOF) {
			t.Fatalf("expected empty EOF abort on truncated 1GiB body, got n=%d err=%v", n, rerr)
		}
	}

	sendOnce()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		sendOnce()
	}
	runtime.ReadMemStats(&after)

	bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
	t.Logf("truncated 1GiB Content-Length POST allocated %d bytes/op across %d runs", bytesPerOp, runs)
	if bytesPerOp > 65536 {
		t.Fatalf("truncated 1GiB Content-Length POST allocated %d bytes/op, want <= 65536", bytesPerOp)
	}
	if _, ok := srv.Resource("example:bomb"); ok {
		t.Fatal("truncated POST must not store resource")
	}
}

func TestSSEAbruptDisconnectAndServerCloseNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	ln := wiretest.NewPipeListener()
	srv := NewUnstartedServer()
	srv.t = t
	srv.Listener = ln
	srv.Start()

	// Client 1: raw PipeConn subscribes to SSE and resets abruptly after headers + 1 event.
	c1, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	p1 := c1.(*wiretest.PipeConn)
	_, err = p1.Write([]byte("GET /restconf/streams/NETCONF HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
		return r.Path == "/restconf/streams/NETCONF"
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Notify([]byte(`{"example:ev":1}`))
	_ = p1.Reset()

	// Client 2: stays subscribed while Server.Close tears down active SSE streams.
	cli := srv.Client()
	var subWG sync.WaitGroup
	subWG.Add(1)
	go func() {
		defer subWG.Done()
		resp, err := cli.Get(srv.URL + "/restconf/streams/NETCONF/xml")
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()
	_, err = srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
		return r.Path == "/restconf/streams/NETCONF/xml"
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Notify([]byte(`<alarm xmlns="urn:ex"><severity>major</severity></alarm>`))

	srv.Close()
	subWG.Wait()

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after SSE disconnect/close:\n%s", leaked)
	}
}
