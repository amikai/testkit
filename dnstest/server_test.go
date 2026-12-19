package dnstest

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestServerDualUDPAndTCPWithStdlibResolver(t *testing.T) {
	srv := NewTestServer(t)
	srv.AddRecord(RecordA("web.example.com", "192.0.2.10", 60))
	srv.AddRecord(RecordAAAA("web.example.com", "2001:db8::10", 60))
	srv.AddRecord(RecordCNAME("www.example.com", "web.example.com", 60))
	srv.AddRecord(RecordTXT("txt.example.com", 60, "hello-dnstest"))
	srv.AddRecord(RecordSRV("_api._tcp.example.com", "web.example.com", 10, 5, 8443, 60))
	srv.AddRecord(RecordMX("example.com", "mail.example.com", 10, 60))
	srv.AddRecord(RecordPTR("10.2.0.192.in-addr.arpa", "web.example.com", 60))

	r := srv.Resolver()
	ctx := t.Context()

	// 1. LookupHost (A + AAAA)
	addrs, err := r.LookupHost(ctx, "web.example.com")
	if err != nil || len(addrs) != 2 {
		t.Fatalf("LookupHost = (%v, %v), want 2 addrs", addrs, err)
	}

	// 2. LookupTXT
	txts, err := r.LookupTXT(ctx, "txt.example.com")
	if err != nil || len(txts) != 1 || txts[0] != "hello-dnstest" {
		t.Fatalf("LookupTXT = (%v, %v)", txts, err)
	}

	// 3. LookupSRV
	_, srvs, err := r.LookupSRV(ctx, "api", "tcp", "example.com")
	if err != nil || len(srvs) != 1 || srvs[0].Port != 8443 || srvs[0].Target != "web.example.com." {
		t.Fatalf("LookupSRV = (%+v, %v)", srvs, err)
	}

	// 4. LookupMX
	mxs, err := r.LookupMX(ctx, "example.com")
	if err != nil || len(mxs) != 1 || mxs[0].Host != "mail.example.com." || mxs[0].Pref != 10 {
		t.Fatalf("LookupMX = (%+v, %v)", mxs, err)
	}

	// 5. LookupAddr (PTR)
	names, err := r.LookupAddr(ctx, "192.0.2.10")
	if err != nil || len(names) != 1 || names[0] != "web.example.com." {
		t.Fatalf("LookupAddr = (%v, %v)", names, err)
	}

	// 6. UDP truncation (TC=1) triggers automatic TCP fallback on same srv.Addr!
	srv.ResetQueries()
	srv.SetUDPSizeLimit(32)
	txts, err = r.LookupTXT(ctx, "txt.example.com")
	if err != nil || len(txts) != 1 || txts[0] != "hello-dnstest" {
		t.Fatalf("LookupTXT after TC=1 fallback = (%v, %v)", txts, err)
	}
	sawUDPTrunc := false
	sawTCP := false
	for _, q := range srv.Queries() {
		if q.Network == "udp" && q.Truncated {
			sawUDPTrunc = true
		}
		if q.Network == "tcp" && !q.Truncated {
			sawTCP = true
		}
	}
	if !sawUDPTrunc || !sawTCP {
		t.Fatalf("expected UDP truncated + TCP retry, got queries: %+v", srv.Queries())
	}
}

func TestServerDoTLifecycle(t *testing.T) {
	srv := NewTestTLSServer(t)
	srv.AddRecord(RecordA("secure.example.com", "192.0.2.99", 60))

	conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()

	qWire, err := MarshalMessage(Message{
		Header:    Header{ID: 0xABCD, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions: []Question{{Name: "secure.example.com.", Type: TypeA, Class: ClassIN}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeTCPFrame(conn, qWire); err != nil {
		t.Fatalf("writeTCPFrame: %v", err)
	}
	respWire, err := readTCPFrame(conn)
	if err != nil {
		t.Fatalf("readTCPFrame: %v", err)
	}
	resp, err := ParseMessage(respWire)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	if resp.Header.ID != 0xABCD || resp.Header.RCode != RCodeNoError || len(resp.Answers) != 1 {
		t.Fatalf("DoT resp = %+v", resp)
	}

	q, err := srv.WaitForQuery(t.Context(), func(q RecordedQuery) bool {
		return q.Network == "tls" && len(q.Message.Questions) > 0 && q.Message.Questions[0].Name == "secure.example.com."
	})
	if err != nil || q.ResponseRCode != RCodeNoError {
		t.Fatalf("WaitForQuery = (%+v, %v)", q, err)
	}
}

func TestSynctestVirtualDelayAndCloseCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer()
		srv.t = t
		srv.Listener = ln
		srv.AddRecord(RecordA("clock.example.com", "192.0.2.7", 60))
		srv.SetDelay(5 * time.Second)
		srv.Start()

		conn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		qWire, _ := MarshalMessage(Message{
			Header:    Header{ID: 1, Opcode: OpcodeQuery, RecursionDesired: true},
			Questions: []Question{{Name: "clock.example.com.", Type: TypeA, Class: ClassIN}},
		})

		// 1. Virtual-time 5s delay completes instantly in synctest.
		start := time.Now()
		if err := writeTCPFrame(conn, qWire); err != nil {
			t.Fatal(err)
		}
		respWire, err := readTCPFrame(conn)
		if err != nil {
			t.Fatal(err)
		}
		if len(respWire) == 0 || time.Since(start) != 5*time.Second {
			t.Fatalf("elapsed=%v, want 5s", time.Since(start))
		}

		// 2. Close cancels an in-flight 10s delayed query immediately (0 virtual time advance).
		entered := make(chan struct{})
		srv.SetOnQuery(func(ex *Exchange) {
			ex.Delay = 10 * time.Second
			close(entered)
		})
		errCh := make(chan error, 1)
		go func() {
			if err := writeTCPFrame(conn, qWire); err != nil {
				errCh <- err
				return
			}
			_, err := readTCPFrame(conn)
			errCh <- err
		}()
		<-entered
		synctest.Wait()

		closeStart := time.Now()
		srv.Close()
		if got := time.Since(closeStart); got != 0 {
			t.Fatalf("Close waited %v of virtual time, want 0", got)
		}
		if err := <-errCh; err == nil {
			t.Fatalf("expected error from canceled in-flight query")
		}
		// Verify net.Resolver works over PipeListener too (compile check).
		var _ net.Listener = ln
	})
}
