package dnstest

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
	"github.com/amikai/testkit/wiretest"
)

func TestServerDualUDPAndTCPWithStdlibResolver(t *testing.T) {
	srv := NewServer(t)
	srv.AddRecord(RecordA("web.example.com", "192.0.2.10", 60))
	srv.AddRecord(RecordAAAA("web.example.com", "2001:db8::10", 60))
	srv.AddRecord(RecordCNAME("www.example.com", "web.example.com", 60))
	srv.AddRecord(RecordTXT("txt.example.com", 60, "hello-dnstest"))
	srv.AddRecord(RecordSRV("_api._tcp.example.com", SRV{Target: "web.example.com", Priority: 10, Weight: 5, Port: 8443}, 60))
	srv.AddRecord(RecordMX("example.com", "mail.example.com", 10, 60))
	srv.AddRecord(RecordPTR("10.2.0.192.in-addr.arpa", "web.example.com", 60))

	r := srv.Resolver()
	ctx := t.Context()

	addrs, err := r.LookupHost(ctx, "web.example.com")
	if err != nil || len(addrs) != 2 {
		t.Fatalf("LookupHost = (%v, %v), want 2 addrs", addrs, err)
	}

	txts, err := r.LookupTXT(ctx, "txt.example.com")
	if err != nil || len(txts) != 1 || txts[0] != "hello-dnstest" {
		t.Fatalf("LookupTXT = (%v, %v)", txts, err)
	}

	_, srvs, err := r.LookupSRV(ctx, "api", "tcp", "example.com")
	if err != nil || len(srvs) != 1 || srvs[0].Port != 8443 || srvs[0].Target != "web.example.com." {
		t.Fatalf("LookupSRV = (%+v, %v)", srvs, err)
	}

	mxs, err := r.LookupMX(ctx, "example.com")
	if err != nil || len(mxs) != 1 || mxs[0].Host != "mail.example.com." || mxs[0].Pref != 10 {
		t.Fatalf("LookupMX = (%+v, %v)", mxs, err)
	}

	names, err := r.LookupAddr(ctx, "192.0.2.10")
	if err != nil || len(names) != 1 || names[0] != "web.example.com." {
		t.Fatalf("LookupAddr = (%v, %v)", names, err)
	}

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
	srv := NewTLSServer(t)
	srv.AddRecord(RecordA("secure.example.com", "192.0.2.99", 60))

	conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()

	qWire, err := (Message{
		Header:    Header{ID: 0xABCD, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions: []Question{{Name: "secure.example.com.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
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
		srv := NewUnstartedServer(t)
		srv.Listener = ln
		srv.AddRecord(RecordA("clock.example.com", "192.0.2.7", 60))
		srv.SetDelay(5 * time.Second)
		srv.Start()

		conn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		qWire, _ := (Message{
			Header:    Header{ID: 1, Opcode: OpcodeQuery, RecursionDesired: true},
			Questions: []Question{{Name: "clock.example.com.", Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()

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
		var _ net.Listener = ln
	})
}

func TestConstructorsZoneMutationsAndWaitForQuery(t *testing.T) {
	sDual := NewServer(t)
	if sDual.Addr == "" || sDual.Certificate() != nil || sDual.ClientTLSConfig() != nil {
		t.Fatalf("NewServer plaintext TLS accessors should be nil: addr=%q", sDual.Addr)
	}
	sDual.Close()
	sDual.Close()

	_ = NewUDPServer(t)

	sTCP := NewTCPServer(t)
	sTCP.SetRecords("api.example.com", RecordA("api.example.com", "192.0.2.1", 60))
	sTCP.SetRecords("api.example.com", RecordA("api.example.com", "192.0.2.2", 60))
	sTCP.DeleteRecords("api.example.com")
	sTCP.SetRecords("api.example.com")

	sTLS := NewTLSServer(t)
	if sTLS.Certificate() == nil || sTLS.ClientTLSConfig() == nil {
		t.Fatal("NewTLSServer missing Certificate or ClientTLSConfig")
	}

	synctest.Test(t, func(t *testing.T) {
		srvUDP, cliUDP := wiretest.NewPacketPair(53020, 53021)
		defer cliUDP.Close()

		srv := NewUnstartedServer(t)
		srv.PacketConn = srvUDP
		srv.AddRecord(RecordA("api.example.com", "192.0.2.10", 60))
		srv.Start()
		defer srv.Close()

		// 1. WaitForQuery deadline timeout advances virtual time deterministically.
		t0 := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		_, err := srv.WaitForQuery(ctx, func(RecordedQuery) bool { return true })
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(t0) != 250*time.Millisecond {
			t.Fatalf("WaitForQuery timeout = (%v, %v), want (DeadlineExceeded, 250ms)", err, time.Since(t0))
		}

		// 2. Concurrent ResetQueries wakes blocked WaitForQuery and still catches index 0 of new generation.
		q1, _ := (Message{
			Header:    Header{ID: 1, Opcode: OpcodeQuery},
			Questions: []Question{{Name: "www.example.com.", Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()
		if _, err := cliUDP.WriteTo(q1, srvUDP.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		gotCh := make(chan RecordedQuery, 1)
		go func() {
			q, werr := srv.WaitForQuery(t.Context(), func(q RecordedQuery) bool {
				return q.Message.Header.ID == 0x2222
			})
			if werr == nil {
				gotCh <- q
			}
		}()
		synctest.Wait()

		srv.ResetQueries()
		synctest.Wait()

		q2, _ := (Message{
			Header:    Header{ID: 0x2222, Opcode: OpcodeQuery},
			Questions: []Question{{Name: "api.example.com.", Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()
		if _, err := cliUDP.WriteTo(q2, srvUDP.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		select {
		case got := <-gotCh:
			if got.Seq != 2 || got.ResponseRCode != RCodeNoError {
				t.Fatalf("post-reset WaitForQuery got %+v", got)
			}
		default:
			t.Fatal("WaitForQuery missed query at index 0 after ResetQueries")
		}

		// 3. Close wakes blocked WaitForQuery with net.ErrClosed.
		closeErrCh := make(chan error, 1)
		go func() {
			_, werr := srv.WaitForQuery(t.Context(), func(RecordedQuery) bool { return false })
			closeErrCh <- werr
		}()
		synctest.Wait()
		srv.Close()
		if werr := <-closeErrCh; !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("WaitForQuery on Close = %v, want net.ErrClosed", werr)
		}
	})
}

type recordingDNSTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
}

func (r *recordingDNSTB) Helper() {}
func (r *recordingDNSTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

type nilAddrDNSConn struct{ net.PacketConn }

func (nilAddrDNSConn) LocalAddr() net.Addr { return nil }
func (nilAddrDNSConn) Close() error        { return nil }

func TestOnQueryPanicGoexitAndLifecycleGuards(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recordingDNSTB{TB: t}
		srvUDP, cliUDP := wiretest.NewPacketPair(53030, 53031)
		defer cliUDP.Close()

		srv := NewUnstartedServer(t)
		srv.t = rec
		srv.PacketConn = srvUDP
		srv.AddRecord(RecordA("svc.example.com", "192.0.2.55", 60))
		srv.SetOnQuery(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				panic("boom-onquery")
			case 2:
				runtime.Goexit()
			}
		})
		srv.Start()

		qWire, _ := (Message{
			Header:    Header{ID: 0x33, Opcode: OpcodeQuery},
			Questions: []Question{{Name: "svc.example.com.", Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()
		for range 3 {
			if _, err := cliUDP.WriteTo(qWire, srvUDP.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}

		buf := make([]byte, 512)
		n, _, err := cliUDP.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom seq 3: %v", err)
		}
		resp, err := ParseMessage(buf[:n])
		if err != nil || resp.Header.RCode != RCodeNoError || len(resp.Answers) != 1 {
			t.Fatalf("seq 3 reply after panic/Goexit = (%+v, %v)", resp, err)
		}

		srv.Close()
		rec.mu.Lock()
		joined := strings.Join(rec.errors, "\n")
		cnt := len(rec.errors)
		rec.mu.Unlock()
		if cnt != 2 || !strings.Contains(joined, "boom-onquery") || !strings.Contains(joined, "runtime.Goexit") {
			t.Fatalf("recorded errors (%d) = %q", cnt, joined)
		}
	})

	for _, tc := range []struct {
		local *net.UDPAddr
		want  string
	}{
		{&net.UDPAddr{IP: net.IPv4zero, Port: 5353}, "127.0.0.1:5353"},
		{&net.UDPAddr{IP: net.IPv6unspecified, Port: 5354}, "[::1]:5354"},
	} {
		sc, cc := wiretest.NewPacketPairWithAddrs(tc.local, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 5355})
		s := NewUnstartedServer(t)
		s.PacketConn = sc
		s.Start()
		got := s.Addr
		s.Close()
		_ = cc.Close()
		if got != tc.want {
			t.Fatalf("Addr for %v = %q, want %q", tc.local, got, tc.want)
		}
	}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", name)
			}
		}()
		fn()
	}
	assertPanics("double_start", func() {
		sc, cc := wiretest.NewPacketPair(53040, 53041)
		defer cc.Close()
		s := NewUnstartedServer(t)
		s.PacketConn = sc
		s.Start()
		defer s.Close()
		s.Start()
	})
	assertPanics("start_after_close", func() {
		s := NewUnstartedServer(t)
		s.Close()
		s.Start()
	})
	assertPanics("nil_addr_transport", func() {
		s := NewUnstartedServer(t)
		s.PacketConn = nilAddrDNSConn{}
		s.Start()
	})
	assertPanics("wait_nil_predicate", func() {
		s := NewUnstartedServer(t)
		_, _ = s.WaitForQuery(t.Context(), nil)
	})
}

type dnsSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *dnsSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *dnsSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServerResolverModesTLSAndStandaloneHookGuards(t *testing.T) {
	t.Run("tcp_only_and_dot_resolver_and_session_tickets_disabled", func(t *testing.T) {
		tcpSrv := NewTCPServer(t)
		tcpSrv.AddRecord(RecordA("tcp.only.test", "192.0.2.88", 60))
		addrs, err := tcpSrv.Resolver().LookupHost(t.Context(), "tcp.only.test")
		if err != nil || len(addrs) != 1 || addrs[0] != "192.0.2.88" {
			t.Fatalf("TCP-only Resolver().LookupHost = (%v, %v)", addrs, err)
		}

		dotSrv := NewTLSServer(t)
		dotSrv.AddRecord(RecordA("dot.only.test", "192.0.2.77", 60))
		addrs, err = dotSrv.Resolver().LookupHost(t.Context(), "dot.only.test")
		if err != nil || len(addrs) != 1 || addrs[0] != "192.0.2.77" {
			t.Fatalf("DoT Resolver().LookupHost = (%v, %v)", addrs, err)
		}

		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := NewUnstartedServer(t)
			srv.Listener = ln
			srv.TLS = &tls.Config{}
			srv.AddRecord(RecordA("bubble.dot.test", "192.0.2.66", 60))
			srv.Start()
			defer srv.Close()

			got, err := srv.Resolver().LookupHost(t.Context(), "bubble.dot.test")
			if err != nil || len(got) != 1 || got[0] != "192.0.2.66" {
				t.Fatalf("synctest DoT Resolver().LookupHost = (%v, %v)", got, err)
			}

			cliCfg := srv.ClientTLSConfig()
			cliCfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
			for i := range 2 {
				raw, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
				if err != nil {
					t.Fatal(err)
				}
				tc := tls.Client(raw, cliCfg)
				if err := tc.HandshakeContext(t.Context()); err != nil {
					_ = tc.Close()
					t.Fatalf("handshake %d: %v", i, err)
				}
				if tc.ConnectionState().DidResume {
					_ = tc.Close()
					t.Fatal("expected SessionTicketsDisabled on generated TLS config")
				}
				_ = tc.Close()
			}

			customCert, _, err := tlstest.GenerateLoopbackCert("dnstest")
			if err != nil {
				t.Fatal(err)
			}
			customLn := wiretest.NewPipeListener()
			customSrv := NewUnstartedServer(t)
			customSrv.Listener = customLn
			customSrv.TLS = &tls.Config{Certificates: []tls.Certificate{customCert}}
			customSrv.AddRecord(RecordA("custom.dot.test", "192.0.2.67", 60))
			customSrv.Start()
			defer customSrv.Close()

			if customSrv.ClientTLSConfig() != nil {
				t.Fatal("expected nil ClientTLSConfig for caller-supplied certificate")
			}
			if _, err := customSrv.Resolver().LookupHost(t.Context(), "custom.dot.test."); err == nil || !strings.Contains(err.Error(), "caller-supplied Server.TLS") {
				t.Fatalf("caller-supplied DoT Resolver().LookupHost err = %v, want caller-supplied Server.TLS error", err)
			}
		})
	})

	t.Run("wiretest_net_resolver_truncation_and_wrapped_os_fallback", func(t *testing.T) {
		realUDP, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		osWrappedSrv := NewUnstartedServer(t)
		osWrappedSrv.PacketConn = wiretest.WrapPacketConn(realUDP, wiretest.PacketFault{})
		osWrappedSrv.AddRecord(RecordA("wrapped.os.test", "192.0.2.33", 60))
		osWrappedSrv.Start()
		defer osWrappedSrv.Close()

		gotOS, err := osWrappedSrv.Resolver().LookupHost(t.Context(), "wrapped.os.test")
		if err != nil || len(gotOS) != 1 || gotOS[0] != "192.0.2.33" {
			t.Fatalf("wrapped real UDP Resolver() = (%v, %v)", gotOS, err)
		}

		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(99)
			defer vnet.Close()

			dual := NewUnstartedServer(t)
			dual.PacketConn = wiretest.WrapPacketConn(vnet.MustListenPacket("udp", "10.0.0.53:53"), wiretest.PacketFault{
				Delay: 2 * time.Millisecond,
			})
			dual.Listener = vnet.MustListen("tcp", "10.0.0.53:53")
			dual.SetUDPSizeLimit(32)
			dual.AddRecord(RecordTXT("big.virtual.test", 60, "virtual-tc-fallback-over-wiretest-net"))
			dual.Start()
			defer dual.Close()

			txts, err := dual.Resolver().LookupTXT(t.Context(), "big.virtual.test.")
			if err != nil || len(txts) != 1 || txts[0] != "virtual-tc-fallback-over-wiretest-net" {
				t.Fatalf("virtual TC=1 LookupTXT = (%v, %v)", txts, err)
			}

			splitDual := NewUnstartedServer(t)
			splitDual.PacketConn = vnet.MustListenPacket("udp", "10.0.0.55:5353")
			splitDual.Listener = vnet.MustListen("tcp", "10.0.0.55:5354")
			splitDual.AddRecord(RecordA("split.virtual.test", "192.0.2.55", 60))
			splitDual.AddRecord(RecordTXT("split.virtual.test", 60, "split-port-udp-to-tcp-fallback-ok"))
			splitDual.Start()
			defer splitDual.Close()

			splitRes := splitDual.Resolver()
			splitHosts, err := splitRes.LookupHost(t.Context(), "split.virtual.test.")
			if err != nil || len(splitHosts) != 1 || splitHosts[0] != "192.0.2.55" {
				t.Fatalf("split-port UDP LookupHost = (%v, %v)", splitHosts, err)
			}
			splitDual.SetUDPSizeLimit(32)
			splitTXTs, err := splitRes.LookupTXT(t.Context(), "split.virtual.test.")
			if err != nil || len(splitTXTs) != 1 || splitTXTs[0] != "split-port-udp-to-tcp-fallback-ok" {
				t.Fatalf("split-port TC=1 TCP fallback LookupTXT = (%v, %v)", splitTXTs, err)
			}

			udpOnly := NewUnstartedServer(t)
			udpOnly.PacketConn = vnet.MustListenPacket("udp", "10.0.0.54:53")
			udpOnly.SetUDPSizeLimit(32)
			udpOnly.AddRecord(RecordTXT("trunc.virtual.test", 60, "no-tcp-listener-bound-on-this-virtual-ip"))
			udpOnly.Start()
			defer udpOnly.Close()

			if _, err := udpOnly.Resolver().LookupTXT(t.Context(), "trunc.virtual.test"); err == nil {
				t.Fatal("expected virtual UDP-only TC=1 fallback to fail without TCP listener")
			} else if !strings.Contains(err.Error(), syscall.ECONNREFUSED.Error()) {
				t.Fatalf("virtual UDP-only TC=1 err = %v, want virtual ECONNREFUSED", err)
			}
		})
	})

	t.Run("standalone_nil_tb_onquery_panic_and_goexit", func(t *testing.T) {
		origOut := log.Writer()
		var logBuf dnsSyncBuf
		log.SetOutput(&logBuf)
		defer log.SetOutput(origOut)

		synctest.Test(t, func(t *testing.T) {
			srvUDP, cliUDP := wiretest.NewPacketPair(53060, 53061)
			defer cliUDP.Close()

			srv := NewUnstartedServer(nil)
			srv.PacketConn = srvUDP
			srv.AddRecord(RecordA("standalone.test", "192.0.2.123", 60))
			srv.SetOnQuery(func(ex *Exchange) {
				switch ex.Seq {
				case 1:
					panic("standalone-dns-panic")
				case 2:
					runtime.Goexit()
				}
			})
			srv.Start()

			qWire, _ := (Message{
				Header:    Header{ID: 0x44, Opcode: OpcodeQuery},
				Questions: []Question{{Name: "standalone.test.", Type: TypeA, Class: ClassIN}},
			}).MarshalBinary()
			for range 3 {
				if _, err := cliUDP.WriteTo(qWire, srvUDP.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
			}

			buf := make([]byte, 512)
			n, _, err := cliUDP.ReadFrom(buf)
			if err != nil {
				t.Fatalf("seq 3 ReadFrom: %v", err)
			}
			resp, err := ParseMessage(buf[:n])
			if err != nil || len(resp.Answers) != 1 {
				t.Fatalf("seq 3 reply = (%+v, %v)", resp, err)
			}
			srv.Close()
		})

		logged := logBuf.String()
		if !strings.Contains(logged, "panic in OnQuery: standalone-dns-panic") || !strings.Contains(logged, "OnQuery exited via runtime.Goexit") {
			t.Fatalf("missing standalone panic/Goexit logs: %q", logged)
		}
	})
}

func TestUnencodableResponseIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recordingDNSTB{TB: t}
		srvUDP, cliUDP := wiretest.NewPacketPair(53040, 53041)
		defer cliUDP.Close()

		srv := NewUnstartedServer(t)
		srv.t = rec
		srv.PacketConn = srvUDP
		srv.SetOnQuery(func(ex *Exchange) {
			ex.Response.Answers = []Record{{Name: strings.Repeat("a", 64) + ".test.", Type: TypeA, Class: ClassIN, Data: []byte{192, 0, 2, 1}}}
		})
		srv.Start()
		defer srv.Close()

		qWire, err := (Message{
			Header:    Header{ID: 0x44, Opcode: OpcodeQuery},
			Questions: []Question{{Name: "a.test.", Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliUDP.WriteTo(qWire, srvUDP.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "encode response") {
			t.Fatalf("reported errors = %q, want one encode response error", rec.errors)
		}
	})
}
