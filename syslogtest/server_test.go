package syslogtest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
	"github.com/amikai/antlion/wiretest"
)

func TestServerUDP(t *testing.T) {
	srv := NewUDPServer(t)

	conn, err := net.Dial("udp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	wire := `<34>1 2026-12-02T19:40:00Z host app 123 AUTH_LOGIN [auth@32473 user="alice"] login ok`
	if _, err := conn.Write([]byte(wire)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msg, err := srv.WaitFor(ctx, func(m Message) bool { return m.MsgID == "AUTH_LOGIN" })
	if err != nil {
		t.Fatal(err)
	}
	if msg.ParseErr != nil {
		t.Fatalf("unexpected ParseErr: %v", msg.ParseErr)
	}
	if msg.Seq != 1 || msg.Framing != FramingNone || msg.TLS != nil {
		t.Fatalf("metadata = seq:%d framing:%v tls:%v", msg.Seq, msg.Framing, msg.TLS)
	}
	if msg.RemoteAddr == "" || msg.ReceivedAt.IsZero() {
		t.Fatalf("missing remote/receivedAt: %+v", msg)
	}
	if u, ok := msg.SDParam("auth@32473", "user"); !ok || u != "alice" {
		t.Fatalf("SDParam = (%q, %v)", u, ok)
	}
	if srv.Count() != 1 || len(srv.Messages()) != 1 {
		t.Fatalf("Count=%d len(Messages)=%d", srv.Count(), len(srv.Messages()))
	}
}

func TestServerTCPFraming(t *testing.T) {
	srv := NewTCPServer(t)

	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	multi := "<14>1 2026-12-02T19:40:00Z host app - M1 - line1\nline2"
	line := "<14>1 2026-12-02T19:40:01Z host app - M2 - newline-framed"
	nul := "<14>1 2026-12-02T19:40:02Z host app - M3 - nul-framed"

	if _, err := fmt.Fprintf(conn, "%d %s%s\r\n%s\x00", len(multi), multi, line, nul); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 3 {
		t.Fatalf("len(msgs) = %d, want 3", len(msgs))
	}
	if msgs[0].Framing != FramingOctetCounting || msgs[0].Msg != "line1\nline2" {
		t.Fatalf("msg[0] = framing:%v msg:%q", msgs[0].Framing, msgs[0].Msg)
	}
	if msgs[1].Framing != FramingNonTransparent || msgs[1].Msg != "newline-framed" {
		t.Fatalf("msg[1] = framing:%v msg:%q", msgs[1].Framing, msgs[1].Msg)
	}
	if msgs[2].Framing != FramingNonTransparent || msgs[2].Msg != "nul-framed" {
		t.Fatalf("msg[2] = framing:%v msg:%q", msgs[2].Framing, msgs[2].Msg)
	}
}

func TestServerTLSAndMTLS(t *testing.T) {
	t.Run("DefaultSelfSignedTLS", func(t *testing.T) {
		srv := NewTLSServer(t)
		cert := srv.Certificate()
		cliCfg := srv.ClientTLSConfig()
		if cert == nil || cliCfg == nil || cliCfg.ServerName != "127.0.0.1" {
			t.Fatalf("expected Certificate and ClientTLSConfig(ServerName=127.0.0.1), got %+v", cliCfg)
		}
		cert.Raw[0] ^= 0xff

		conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer conn.Close()

		payload := `<14>1 2026-12-02T19:40:00Z host tlsapp - TLS1 - secret log`
		if _, err := fmt.Fprintf(conn, "%d %s", len(payload), payload); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msg, err := srv.WaitFor(ctx, func(m Message) bool { return m.MsgID == "TLS1" })
		if err != nil {
			t.Fatal(err)
		}
		if msg.ParseErr != nil {
			t.Fatalf("ParseErr: %v", msg.ParseErr)
		}
		if msg.Framing != FramingOctetCounting || msg.TLS == nil || !msg.TLS.HandshakeComplete {
			t.Fatalf("unexpected TLS metadata: framing=%v tls=%+v", msg.Framing, msg.TLS)
		}
	})

	t.Run("AutoFilledServerCertForMTLS", func(t *testing.T) {
		clientCert, clientLeaf := generateTestClientCert(t, "syslog-client")
		clientPool := x509.NewCertPool()
		clientPool.AddCert(clientLeaf)

		callerCfg := &tls.Config{
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  clientPool,
		}

		srv := NewUnstartedServer(t)
		srv.TLS = callerCfg
		srv.Start()
		defer srv.Close()

		if len(callerCfg.Certificates) != 0 {
			t.Fatal("Start mutated caller's tls.Config")
		}

		cliCfg := srv.ClientTLSConfig()
		if cliCfg == nil {
			t.Fatal("expected auto-generated ClientTLSConfig for mTLS")
		}
		cliCfg.Certificates = []tls.Certificate{clientCert}

		conn, err := tls.Dial("tcp", srv.Addr, cliCfg)
		if err != nil {
			t.Fatalf("mTLS dial failed: %v", err)
		}
		defer conn.Close()

		payload := `<14>1 2026-12-02T19:40:00Z host mtls - MTLS1 - authenticated`
		if _, err := fmt.Fprintf(conn, "%d %s", len(payload), payload); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msg, err := srv.WaitFor(ctx, func(m Message) bool { return m.MsgID == "MTLS1" })
		if err != nil {
			t.Fatal(err)
		}
		if msg.TLS == nil || len(msg.TLS.PeerCertificates) != 1 || msg.TLS.PeerCertificates[0].Subject.CommonName != "syslog-client" {
			t.Fatalf("unexpected PeerCertificates: %+v", msg.TLS)
		}
	})
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// macOS sockaddr_un.sun_path is limited to 104 bytes.
	if len(dir)+32 <= 100 {
		return dir
	}
	short, err := os.MkdirTemp("/tmp", "st-*")
	if err != nil {
		return dir
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return short
}

func TestServerUnixSockets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sockets not supported on " + runtime.GOOS)
	}

	t.Run("unixgram", func(t *testing.T) {
		sock := filepath.Join(shortTempDir(t), "syslog.sock")
		pc, err := net.ListenPacket("unixgram", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := NewUnstartedServer(t)
		srv.PacketConn = pc
		srv.Start()
		defer srv.Close()

		if srv.Addr != sock {
			t.Fatalf("Addr = %q, want %q", srv.Addr, sock)
		}

		c, err := net.Dial("unixgram", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		if _, err := c.Write([]byte("<30>Dec  2 19:40:00 app[1]: via unixgram\n")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if msgs[0].ParseErr != nil || msgs[0].AppName != "app" || msgs[0].Msg != "via unixgram\n" {
			t.Fatalf("unexpected msg: %+v", msgs[0])
		}
	})

	t.Run("unix_stream", func(t *testing.T) {
		sock := filepath.Join(shortTempDir(t), "syslog-stream.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := NewUnstartedServer(t)
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		c, err := net.Dial("unix", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		if _, err := c.Write([]byte("<30>Dec  2 19:40:00 app[2]: via unix stream\n")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if msgs[0].ParseErr != nil || msgs[0].AppName != "app" || msgs[0].Msg != "via unix stream" {
			t.Fatalf("unexpected msg: %+v", msgs[0])
		}
	})
}

func TestServerEmptyUDPDatagramIgnored(t *testing.T) {
	srv := NewUDPServer(t)

	conn, err := net.Dial("udp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("<14>1 - host app - REAL - after empty")); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].MsgID != "REAL" || msgs[0].ParseErr != nil {
		t.Fatalf("unexpected msgs: %+v", msgs)
	}
}

func TestOnMessageConcurrentAcrossTCPConns(t *testing.T) {
	srv := NewTCPServer(t)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	entered := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	var enterOnce [2]sync.Once

	var hookCount atomic.Int32
	var seenMu sync.Mutex
	seenIDs := make(map[string]struct{}, 10)
	srv.SetOnMessage(func(m Message) {
		_ = srv.Count()
		if len(m.Raw) > 0 {
			m.Raw[0] ^= 0xff
		}
		switch m.MsgID {
		case "C0_0":
			enterOnce[0].Do(func() { close(entered[0]) })
			select {
			case <-entered[1]:
			case <-ctx.Done():
				t.Errorf("C0_0 callback blocked waiting for C1_0 (callbacks serialized?)")
			}
		case "C1_0":
			enterOnce[1].Do(func() { close(entered[1]) })
			select {
			case <-entered[0]:
			case <-ctx.Done():
				t.Errorf("C1_0 callback blocked waiting for C0_0 (callbacks serialized?)")
			}
		}
		seenMu.Lock()
		seenIDs[m.MsgID] = struct{}{}
		seenMu.Unlock()
		hookCount.Add(1)
	})

	var sendWG sync.WaitGroup
	for id := range 2 {
		sendWG.Add(1)
		go func(connID int) {
			defer sendWG.Done()
			c, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				t.Errorf("dial %d: %v", connID, err)
				return
			}
			defer c.Close()
			for i := range 5 {
				_, _ = fmt.Fprintf(c, "<14>1 - host app - C%d_%d - msg\n", connID, i)
			}
		}(id)
	}
	sendWG.Wait()

	msgs, err := srv.Wait(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	srv.Close()

	if hookCount.Load() != 10 || len(seenIDs) != 10 {
		t.Fatalf("hookCount=%d len(seenIDs)=%d, want 10", hookCount.Load(), len(seenIDs))
	}
	for _, m := range msgs {
		if m.ParseErr != nil || len(m.Raw) == 0 || m.Raw[0] != '<' {
			t.Fatalf("stored message corrupted or unparsed: %+v", m)
		}
	}
}

func TestWaitUnblockedByTerminalReceiveError(t *testing.T) {
	ft := &fakeTB{TB: t}
	termErr := errors.New("injected read failure")
	srv := NewUnstartedServer(t)
	srv.t = ft
	srv.PacketConn = failingPacketConn{err: termErr}
	srv.Start()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := srv.Wait(ctx, 1); !errors.Is(err, termErr) {
		t.Fatalf("Wait err = %v, want %v", err, termErr)
	}
	if _, err := srv.WaitFor(ctx, func(Message) bool { return true }); !errors.Is(err, termErr) {
		t.Fatalf("WaitFor err = %v, want %v", err, termErr)
	}
	// Wait returns before the receive loop reports the error; Close waits for
	// the loop to finish.
	srv.Close()
	if !ft.hasError("packet receive loop exited") {
		t.Fatalf("expected terminal receive error reported to testing.TB, got %v", ft.errors)
	}

	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prevLog)
	noTBSrv := NewUnstartedServer(nil)
	noTBSrv.PacketConn = failingPacketConn{err: termErr}
	noTBSrv.Start()
	_, _ = noTBSrv.Wait(ctx, 1)
	noTBSrv.Close()
}

type failingPacketConn struct {
	net.PacketConn
	err error
}

func (f failingPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51400}
}
func (f failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, f.err }
func (f failingPacketConn) Close() error                           { return nil }

func TestWaitWaitForResetAndOnMessage(t *testing.T) {
	srv := NewUDPServer(t)

	conn, err := net.Dial("udp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var activeHooks atomic.Int32
	var maxConcurrent atomic.Int32
	var observed []int
	srv.SetOnMessage(func(m Message) {
		cur := activeHooks.Add(1)
		if cur > maxConcurrent.Load() {
			maxConcurrent.Store(cur)
		}
		_ = srv.Count()
		observed = append(observed, m.Seq)
		activeHooks.Add(-1)
	})

	for i := 1; i <= 3; i++ {
		_, err := fmt.Fprintf(conn, "<14>1 - host app - M%d - msg-%d", i, i)
		if err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 3 || msgs[0].Seq != 1 || msgs[2].Seq != 3 {
		t.Fatalf("unexpected msgs: %+v", msgs)
	}
	if maxConcurrent.Load() > 1 {
		t.Fatalf("OnMessage ran concurrently: max=%d", maxConcurrent.Load())
	}

	canceledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	if got, err := srv.Wait(canceledCtx, 0); err != nil || len(got) != 3 {
		t.Fatalf("Wait(0) = (%d, %v)", len(got), err)
	}
	if got, err := srv.Wait(canceledCtx, 2); err != nil || len(got) != 3 {
		t.Fatalf("satisfied Wait on canceled ctx = (%d, %v)", len(got), err)
	}

	found, err := srv.WaitFor(canceledCtx, func(m Message) bool {
		_ = srv.Count()
		return m.MsgID == "M2"
	})
	if err != nil || found.Seq != 2 {
		t.Fatalf("WaitFor existing = (%+v, %v)", found, err)
	}

	srv.Reset()
	if srv.Count() != 0 || len(srv.Messages()) != 0 {
		t.Fatalf("after Reset: Count=%d", srv.Count())
	}

	if _, err := conn.Write([]byte("<14>1 - host app - M4 - after-reset")); err != nil {
		t.Fatal(err)
	}
	m4, err := srv.WaitFor(ctx, func(m Message) bool { return m.MsgID == "M4" })
	if err != nil {
		t.Fatal(err)
	}
	if m4.Seq != 4 {
		t.Fatalf("Seq after Reset = %d, want 4", m4.Seq)
	}
}

func TestOnMessagePanicReportedToTestingTB(t *testing.T) {
	ft := &fakeTB{TB: t}
	srv := NewUDPServer(ft)
	srv.SetOnMessage(func(Message) {
		panic("boom")
	})

	conn, err := net.Dial("udp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("<14>1 - host app - - - trigger")); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := srv.Wait(ctx, 1); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	if !ft.hasError("panic in OnMessage: boom") {
		t.Fatalf("expected panic reported via Errorf, got %v", ft.errors)
	}
}

func TestServerMisconfigurationAndCloseSafety(t *testing.T) {
	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic", name)
			}
		}()
		fn()
	}

	assertPanics("both_conn_and_listener", func() {
		pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
		defer pc.Close()
		ln, _ := net.Listen("tcp4", "127.0.0.1:0")
		defer ln.Close()
		s := NewUnstartedServer(t)
		s.PacketConn = pc
		s.Listener = ln
		s.Start()
	})

	assertPanics("packetconn_with_tls", func() {
		pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
		defer pc.Close()
		s := NewUnstartedServer(t)
		s.PacketConn = pc
		s.TLS = &tls.Config{}
		s.Start()
	})

	assertPanics("double_start", func() {
		s := NewUDPServer(t)
		s.Start()
	})

	assertPanics("start_after_close", func() {
		s := NewUnstartedServer(t)
		s.Close()
		s.Start()
	})

	srv := NewTCPServer(t)
	keepAlive, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer keepAlive.Close()

	waitErrCh := make(chan error, 2)
	go func() {
		_, err := srv.Wait(t.Context(), 5)
		waitErrCh <- err
	}()
	go func() {
		_, err := srv.WaitFor(t.Context(), func(Message) bool { return false })
		waitErrCh <- err
	}()

	time.Sleep(20 * time.Millisecond)

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.Close()
		}()
	}
	wg.Wait()

	for range 2 {
		if err := <-waitErrCh; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked waiter err = %v, want net.ErrClosed", err)
		}
	}
}

func TestServerMismatchedProtocolLogsWithoutFailing(t *testing.T) {
	ft := &fakeTB{TB: t}

	tcpSrv := NewTCPServer(ft)
	c1, err := tls.Dial("tcp", tcpSrv.Addr, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		_ = c1.Close()
		t.Fatal("expected TLS dial to plaintext TCP server to fail")
	}
	tcpSrv.Close()

	tlsSrv := NewTLSServer(ft)
	c2, err := net.Dial("tcp", tlsSrv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte("<14>1 - host app - - - plaintext\n"))
	var drain [16]byte
	_, _ = c2.Read(drain[:])
	_ = c2.Close()
	tlsSrv.Close()

	if len(ft.errors) != 0 {
		t.Fatalf("mismatched client should not call t.Errorf, got: %v", ft.errors)
	}
	if len(ft.logs) < 2 {
		t.Fatalf("expected diagnostic Logf entries for mismatched protocols, got: %v", ft.logs)
	}
}

func TestServerSynctestDeterministic(t *testing.T) {
	t.Run("UDP_TimeoutArrivalResetAndPartialClose", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := wiretest.NewPacketPair(51401, 51402)
			srv := NewUnstartedServer(t)
			srv.PacketConn = srvConn
			srv.Start()
			defer srv.Close()
			defer cliConn.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			partial, err := srv.Wait(ctx, 1)
			if !errors.Is(err, context.DeadlineExceeded) || len(partial) != 0 {
				t.Fatalf("Wait timeout = (%d, %v)", len(partial), err)
			}

			gotCh := make(chan Message, 1)
			errCh := make(chan error, 1)
			go func() {
				m, err := srv.WaitFor(t.Context(), func(m Message) bool { return m.MsgID == "POST_RESET" })
				if err != nil {
					errCh <- err
					return
				}
				gotCh <- m
			}()
			synctest.Wait()

			_, _ = cliConn.WriteTo([]byte("<14>1 - host app - PRE_RESET - before"), srvConn.LocalAddr())
			synctest.Wait()
			srv.Reset()
			_, _ = cliConn.WriteTo([]byte("<14>1 - host app - POST_RESET - after"), srvConn.LocalAddr())

			select {
			case err := <-errCh:
				t.Fatalf("WaitFor failed: %v", err)
			case msg := <-gotCh:
				if msg.ParseErr != nil || msg.Msg != "after" || msg.Seq != 2 {
					t.Fatalf("unexpected post-reset msg: %+v", msg)
				}
			}

			waitRes := make(chan struct {
				msgs []Message
				err  error
			}, 1)
			go func() {
				msgs, err := srv.Wait(t.Context(), 5)
				waitRes <- struct {
					msgs []Message
					err  error
				}{msgs, err}
			}()
			synctest.Wait()
			srv.Close()
			res := <-waitRes
			if !errors.Is(res.err, net.ErrClosed) || len(res.msgs) != 1 {
				t.Fatalf("Wait on Close = (%d, %v), want (1, net.ErrClosed)", len(res.msgs), res.err)
			}
		})
	})

	t.Run("TLS_And_MTLS_InBubbleWithSessionCache", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			clientCert, clientLeaf := generateTestClientCert(t, "bubble-client")
			clientPool := x509.NewCertPool()
			clientPool.AddCert(clientLeaf)

			ln := wiretest.NewPipeListener()
			srv := NewUnstartedServer(t)
			srv.Listener = ln
			srv.TLS = &tls.Config{
				ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs:  clientPool,
			}
			srv.Start()
			defer srv.Close()

			rawCli, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			cliCfg := srv.ClientTLSConfig()
			cliCfg.Certificates = []tls.Certificate{clientCert}
			cliCfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)

			tlsCli := tls.Client(rawCli, cliCfg)
			defer tlsCli.Close()

			if err := tlsCli.HandshakeContext(t.Context()); err != nil {
				t.Fatalf("TLS handshake inside synctest failed: %v", err)
			}

			payload := "<14>1 2000-01-01T00:00:00Z host app - SYNC_TLS - ok"
			if _, err := fmt.Fprintf(tlsCli, "\x16tls-raw\n%d %s", len(payload), payload); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			var matchCalls int
			msg, err := srv.WaitFor(ctx, func(m Message) bool {
				matchCalls++
				return m.MsgID == "SYNC_TLS"
			})
			if err != nil || msg.ParseErr != nil || msg.TLS == nil || matchCalls != 2 {
				t.Fatalf("WaitFor TLS = (%+v, %v, calls=%d)", msg, err, matchCalls)
			}

			srv.Close()
		})
	})
}

func TestSynctestWireFaultStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		msg1 := "<14>1 2000-01-01T00:00:00Z host app - FRAG1 - fragmented-ok"
		frame1 := fmt.Sprintf("%d %s", len(msg1), msg1)
		msg2 := "<14>1 2000-01-01T00:00:00Z host app - CUT1 - mid-frame-cut"
		frame2 := fmt.Sprintf("%d %s", len(msg2), msg2)
		cutLimit := int64(len(frame1) + len(frame2)/2)

		fln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
			MaxSegment:           7,
			DisconnectAfterBytes: cutLimit,
		})
		srv := NewUnstartedServer(t)
		srv.Listener = fln
		srv.Start()
		defer srv.Close()

		c1, err := fln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c1.Write([]byte(frame1)); err != nil {
			t.Fatalf("write frame1: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		got1, err := srv.WaitFor(ctx, func(m Message) bool { return m.MsgID == "FRAG1" })
		if err != nil {
			t.Fatalf("WaitFor FRAG1: %v", err)
		}
		if got1.ParseErr != nil || got1.Framing != FramingOctetCounting || got1.Msg != "fragmented-ok" {
			t.Fatalf("unexpected FRAG1 msg: %+v", got1)
		}

		if _, err := c1.Write([]byte(frame2)); err != nil {
			t.Fatalf("write frame2: %v", err)
		}
		synctest.Wait()
		if _, err := c1.Write([]byte("tail")); err == nil {
			t.Fatal("expected write error after mid-frame disconnect, got nil")
		}
		_ = c1.Close()
		synctest.Wait()
		if got := srv.Count(); got != 1 {
			t.Fatalf("Count after mid-frame disconnect = %d, want 1", got)
		}

		fln.SetFault(wiretest.StreamFault{})
		c2, err := fln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()

		msg3 := "<14>1 2000-01-01T00:00:00Z host app - RECONN - clean-after-reconnect"
		frame3 := fmt.Sprintf("%d %s", len(msg3), msg3)
		if _, err := c2.Write([]byte(frame3)); err != nil {
			t.Fatalf("write frame3: %v", err)
		}
		got3, err := srv.WaitFor(ctx, func(m Message) bool { return m.MsgID == "RECONN" })
		if err != nil {
			t.Fatalf("WaitFor RECONN: %v", err)
		}
		if got3.ParseErr != nil || got3.Framing != FramingOctetCounting || got3.Msg != "clean-after-reconnect" {
			t.Fatalf("unexpected RECONN msg: %+v", got3)
		}
		if got := srv.Count(); got != 2 {
			t.Fatalf("final Count = %d, want 2", got)
		}
	})
}

func generateTestClientCert(t *testing.T, cn string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             tlstest.CertNotBefore,
		NotAfter:              tlstest.CertNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, leaf
}

type fakeTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
	logs   []string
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
func (f *fakeTB) Logf(format string, args ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}
func (f *fakeTB) hasError(substr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.errors {
		if strings.Contains(e, substr) {
			return true
		}
	}
	return false
}

type customSyslogAddr string

func (a customSyslogAddr) Network() string { return "custom" }
func (a customSyslogAddr) String() string  { return string(a) }

type slowClosePacketConn struct {
	localAddr  net.Addr
	closeEnter chan struct{}
	closeUnblk chan struct{}
	closedCh   chan struct{}
	once       sync.Once
}

func (c *slowClosePacketConn) LocalAddr() net.Addr              { return c.localAddr }
func (c *slowClosePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *slowClosePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *slowClosePacketConn) SetWriteDeadline(time.Time) error { return nil }
func (c *slowClosePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}
func (c *slowClosePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closedCh
	return 0, nil, net.ErrClosed
}
func (c *slowClosePacketConn) Close() error {
	c.once.Do(func() {
		if c.closeEnter != nil {
			close(c.closeEnter)
		}
		if c.closeUnblk != nil {
			<-c.closeUnblk
		}
		close(c.closedCh)
	})
	return nil
}

func TestServerBoundaryLifecycleTLSAndAddrHelpers(t *testing.T) {
	var zero Server
	zero.Start()
	if got, err := zero.Wait(t.Context(), -1); err != nil || len(got) != 0 {
		zero.Close()
		t.Fatalf("Wait(-1) = (%d, %v)", len(got), err)
	}
	zero.Close()

	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("WaitFor(nil) did not panic")
			}
		}()
		s := NewUnstartedServer(t)
		_, _ = s.WaitFor(t.Context(), nil)
	}()

	customCert, _ := generateTestClientCert(t, "localhost")
	for _, cfg := range []*tls.Config{
		{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &customCert, nil }},
		{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{Certificates: []tls.Certificate{customCert}}, nil
		}},
	} {
		s := NewUnstartedServer(t)
		s.Listener = wiretest.NewPipeListener()
		s.TLS = cfg
		s.Start()
		if s.Certificate() != nil || s.ClientTLSConfig() != nil {
			s.Close()
			t.Fatal("expected nil Certificate() when custom TLS callback is provided")
		}
		s.Close()
	}

	pipeTLS := NewUnstartedServer(t)
	pipeTLS.Listener = &customAddrListener{PipeListener: wiretest.NewPipeListener(), addr: customSyslogAddr("/tmp/syslog-tls.sock")}
	pipeTLS.TLS = &tls.Config{}
	pipeTLS.Start()
	if cfg := pipeTLS.ClientTLSConfig(); cfg == nil || cfg.ServerName != "localhost" {
		pipeTLS.Close()
		t.Fatalf("ClientTLSConfig ServerName = %+v, want localhost", cfg)
	}
	pipeTLS.Close()

	synctest.Test(t, func(t *testing.T) {
		ft := &fakeTB{TB: t}
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.t = ft
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		cli, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cli.Write([]byte("<14>1 - - - - M1 - first\n\x16second\n<14>partial-on-close")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 2)
		if err != nil || len(msgs) != 2 || string(msgs[1].Raw) != "\x16second" {
			t.Fatalf("second frame 0x16 = (%+v, %v)", msgs, err)
		}
		synctest.Wait()
		srv.Close()
		_ = cli.Close()

		ft.mu.Lock()
		logsJoined := strings.Join(ft.logs, "\n")
		ft.mu.Unlock()
		if !strings.Contains(logsJoined, "discarding") {
			t.Fatalf("expected discarding unterminated frame log on Close, got %q", logsJoined)
		}
	})

	synctest.Test(t, func(t *testing.T) {
		ft := &fakeTB{TB: t}
		srvConn, cliConn := wiretest.NewPacketPair(51490, 51491)
		srv := NewUnstartedServer(t)
		srv.t = ft
		srv.PacketConn = srvConn
		srv.SetOnMessage(func(Message) { runtime.Goexit() })
		srv.Start()
		_, _ = cliConn.Write([]byte("<14>1 - - - - - - goexit"))
		synctest.Wait()
		srv.Close()
		_ = cliConn.Close()
		if !ft.hasError("runtime.Goexit") {
			t.Fatalf("expected Goexit error, got %v", ft.errors)
		}
	})

	enter := make(chan struct{})
	unblk := make(chan struct{})
	sc := &slowClosePacketConn{
		localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51499},
		closeEnter: enter,
		closeUnblk: unblk,
		closedCh:   make(chan struct{}),
	}
	slowSrv := NewUnstartedServer(t)
	slowSrv.PacketConn = sc
	slowSrv.Start()
	firstDone := make(chan struct{})
	go func() {
		slowSrv.Close()
		close(firstDone)
	}()
	<-enter
	secondDone := make(chan struct{})
	go func() {
		slowSrv.Close()
		close(secondDone)
	}()
	time.Sleep(5 * time.Millisecond)
	select {
	case <-secondDone:
		t.Fatal("second Close returned while first Close was blocked")
	default:
	}
	close(unblk)
	<-firstDone
	<-secondDone

	if got := nettest.DialableAddr(&net.UDPAddr{IP: net.IPv4zero, Port: 5140}); got != "127.0.0.1:5140" {
		t.Fatalf("DialableAddr(0.0.0.0) = %q", got)
	}
	if got := nettest.DialableAddr(&net.TCPAddr{IP: net.IPv6unspecified, Port: 5141}); got != "[::1]:5141" {
		t.Fatalf("DialableAddr(::) = %q", got)
	}
	if got := nettest.DialableAddr(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2).To4(), Port: 5142}); got != "127.0.0.2:5142" {
		t.Fatalf("DialableAddr(127.0.0.2) = %q", got)
	}
	if got := nettest.DialableAddr(customSyslogAddr("/tmp/syslog.sock")); got != "/tmp/syslog.sock" {
		t.Fatalf("DialableAddr(unix) = %q", got)
	}
	if got := formatRemoteAddr(nil); got != "" {
		t.Fatalf("formatRemoteAddr(nil) = %q", got)
	}
	if got := formatRemoteAddr(customSyslogAddr("127.0.0.1:6514")); got != "127.0.0.1:6514" {
		t.Fatalf("formatRemoteAddr(custom ip:port) = %q", got)
	}
	if got := formatRemoteAddr(customSyslogAddr("unix-peer")); got != "unix-peer" {
		t.Fatalf("formatRemoteAddr(unix-peer) = %q", got)
	}
	var nilUDP *net.UDPAddr
	var nilTCP *net.TCPAddr
	for _, bad := range []net.Addr{nil, nilUDP, nilTCP, &net.UDPAddr{}, &net.TCPAddr{}, customSyslogAddr("bad")} {
		if ap, ok := nettest.AddrToAddrPort(bad); ok || ap.IsValid() {
			t.Fatalf("AddrToAddrPort(%#v) = (%v, %v), want invalid", bad, ap, ok)
		}
	}
}

type customAddrListener struct {
	*wiretest.PipeListener
	addr net.Addr
}

func (l *customAddrListener) Addr() net.Addr { return l.addr }

type syslogSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syslogSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syslogSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStandaloneOnMessagePanicAndGoexit(t *testing.T) {
	origOut := log.Writer()
	var logBuf syslogSyncBuf
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(51492, 51493)
		defer cliConn.Close()

		srv := NewUnstartedServer(nil)
		srv.PacketConn = srvConn
		srv.SetOnMessage(func(m Message) {
			switch m.Seq {
			case 1:
				panic("standalone-syslog-panic")
			case 2:
				runtime.Goexit()
			}
		})
		srv.Start()

		for i := 1; i <= 3; i++ {
			if _, err := fmt.Fprintf(cliConn, "<14>1 - host app - S%d - msg-%d", i, i); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		msgs, err := srv.Wait(t.Context(), 3)
		if err != nil || len(msgs) != 3 || msgs[2].MsgID != "S3" {
			t.Fatalf("Wait(3) = (%+v, %v)", msgs, err)
		}
		srv.Close()
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnMessage: standalone-syslog-panic") || !strings.Contains(logged, "OnMessage exited via runtime.Goexit") {
		t.Fatalf("missing standalone syslog panic/Goexit logs: %q", logged)
	}
}

func TestCallerSuppliedUDPConnAllowsLargeDatagram(t *testing.T) {
	t.Parallel()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		pc, err = net.ListenPacket("udp6", "[::1]:0")
	}
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	srv := NewUnstartedServer(t)
	srv.PacketConn = pc
	srv.Start()

	cli, err := net.Dial("udp", srv.Addr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cli.Close()
	if uc, ok := cli.(*net.UDPConn); ok {
		_ = uc.SetWriteBuffer(256 << 10)
	}

	payload := strings.Repeat("x", 16000)
	if _, err := fmt.Fprintf(cli, "<14>1 - host app - BIG - %s", payload); err != nil {
		t.Fatalf("Write large syslog datagram: %v", err)
	}
	msg, err := srv.WaitFor(t.Context(), func(m Message) bool { return m.MsgID == "BIG" })
	if err != nil || msg.Msg != payload {
		t.Fatalf("WaitFor BIG = (len=%d, err=%v), want len=%d", len(msg.Msg), err, len(payload))
	}
}

func TestWaitForCloneIsolatesMatchMutation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.Listener = ln
		srv.Start()

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		const wire = `<34>1 2026-12-02T19:40:00Z host app 123 ID1 [auth@32473 user="alice"] ok`
		if _, err := fmt.Fprintf(conn, "%s\n", wire); err != nil {
			t.Fatal(err)
		}

		got, err := srv.WaitFor(t.Context(), func(m Message) bool {
			if m.MsgID != "ID1" {
				return false
			}
			m.Raw[0] = 'X'
			m.StructuredData[0].ID = "mutated@1"
			m.StructuredData[0].Params[0].Value = "mallory"
			return true
		})
		if err != nil {
			t.Fatalf("WaitFor: %v", err)
		}
		if string(got.Raw) != wire {
			t.Fatalf("returned Raw was mutated: got %q, want %q", got.Raw, wire)
		}
		if got.StructuredData[0].ID != "auth@32473" {
			t.Fatalf("returned SD ID was mutated: got %q, want auth@32473", got.StructuredData[0].ID)
		}
		if got.StructuredData[0].Params[0].Value != "alice" {
			t.Fatalf("returned SD Param value was mutated: got %q, want alice", got.StructuredData[0].Params[0].Value)
		}

		msgs := srv.Messages()
		if len(msgs) != 1 || msgs[0].StructuredData[0].Params[0].Value != "alice" {
			t.Fatalf("stored Messages mutated: %+v", msgs)
		}
		srv.Close()
	})
}
