package wire_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/hashicorp/yamux"
)

func yamuxConfig(keepAlive bool) *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = keepAlive
	cfg.StreamOpenTimeout = 10 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	return cfg
}

func yamuxPayload(streamIdx, length int) []byte {
	b := make([]byte, length)
	for i := range b {
		b[i] = byte((streamIdx*41 + i*19 + 7) & 0xff)
	}
	return b
}

func startYamuxEchoServer(t *testing.T, srvSess *yamux.Session, chunkSize int) *sync.WaitGroup {
	t.Helper()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			stream, err := srvSess.AcceptStream()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(s *yamux.Stream) {
				defer wg.Done()
				defer s.Close()
				buf := make([]byte, chunkSize)
				for {
					n, err := s.Read(buf)
					if n > 0 {
						if _, werr := s.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(stream)
		}
	}()
	return &wg
}

func runConcurrentYamuxEcho(t *testing.T, cliSess *yamux.Session, numStreams int, payloadLen func(i int) int) {
	t.Helper()
	var wg sync.WaitGroup
	errCh := make(chan error, numStreams)

	for i := range numStreams {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			stream, err := cliSess.OpenStream()
			if err != nil {
				errCh <- err
				return
			}
			want := yamuxPayload(idx, payloadLen(idx))

			writeErrCh := make(chan error, 1)
			go func() {
				_, werr := stream.Write(want)
				cerr := stream.Close()
				if werr != nil {
					writeErrCh <- werr
					return
				}
				writeErrCh <- cerr
			}()

			got, rerr := io.ReadAll(stream)
			werr := <-writeErrCh
			if werr != nil {
				errCh <- werr
				return
			}
			if rerr != nil {
				errCh <- rerr
				return
			}
			if !bytes.Equal(got, want) {
				errCh <- errors.New("stream echoed mismatched payload bytes")
				return
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent yamux echo failed: %v", err)
	}
	if n := cliSess.NumStreams(); n != 0 {
		t.Fatalf("expected 0 open client streams after clean close, got %d", n)
	}
}

func dialAndAcceptYamux(
	t *testing.T,
	accept func() (net.Conn, error),
	dial func() (net.Conn, error),
	srvCfg, cliCfg *yamux.Config,
) (srvSess, cliSess *yamux.Session, srvConn, cliConn net.Conn) {
	t.Helper()
	type acceptRes struct {
		conn net.Conn
		err  error
	}
	accCh := make(chan acceptRes, 1)
	go func() {
		c, err := accept()
		accCh <- acceptRes{conn: c, err: err}
	}()

	var err error
	cliConn, err = dial()
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	res := <-accCh
	if res.err != nil {
		_ = cliConn.Close()
		t.Fatalf("accept failed: %v", res.err)
	}
	srvConn = res.conn

	srvSess, err = yamux.Server(srvConn, srvCfg)
	if err != nil {
		_ = srvConn.Close()
		_ = cliConn.Close()
		t.Fatalf("yamux.Server failed: %v", err)
	}
	cliSess, err = yamux.Client(cliConn, cliCfg)
	if err != nil {
		_ = srvSess.Close()
		_ = cliConn.Close()
		t.Fatalf("yamux.Client failed: %v", err)
	}
	t.Cleanup(func() {
		_ = cliSess.Close()
		_ = srvSess.Close()
	})
	return srvSess, cliSess, srvConn, cliConn
}

func TestYamuxNetMultiplexedStreams(t *testing.T) {
	vn := wiretest.NewNet(7)
	t.Cleanup(func() { _ = vn.Close() })

	vn.SetStreamConfig(wiretest.StreamConfig{
		MaxSegment: 7,
		MinDelay:   time.Millisecond,
		MaxDelay:   2 * time.Millisecond,
	})

	ln := vn.MustListen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { _ = ln.Close() })

	srvSess, cliSess, _, _ := dialAndAcceptYamux(
		t,
		ln.Accept,
		func() (net.Conn, error) { return vn.Dial("tcp", ln.Addr().String()) },
		yamuxConfig(false),
		yamuxConfig(false),
	)

	stats := ln.Stats()
	if stats.SegmentedConns != 1 || stats.DelayedConns != 1 {
		t.Fatalf("expected 1 segmented and 1 delayed conn, got %+v", stats)
	}
	faults := ln.Faults()
	if len(faults) != 1 || faults[0].MaxSegment <= 0 || faults[0].MaxSegment > 7 {
		t.Fatalf("unexpected drawn faults: %+v", faults)
	}
	t.Logf("drawn StreamFault: MaxSegment=%d Delay=%v", faults[0].MaxSegment, faults[0].Delay)

	srvWG := startYamuxEchoServer(t, srvSess, 4096)
	t.Cleanup(func() {
		_ = cliSess.Close()
		_ = srvSess.Close()
		srvWG.Wait()
	})

	runConcurrentYamuxEcho(t, cliSess, 8, func(i int) int {
		return 512 + i*137
	})

	if err := cliSess.Close(); err != nil {
		t.Fatalf("client session close: %v", err)
	}
	if err := srvSess.Close(); err != nil {
		t.Fatalf("server session close: %v", err)
	}
	srvWG.Wait()
}

func TestYamuxWrapListenerPipeListenerSegmentation(t *testing.T) {
	pipeLn := wiretest.NewPipeListener()
	ln := wiretest.WrapListener(pipeLn, wiretest.StreamFault{
		MaxSegment: 7,
		Seed:       42,
	})
	t.Cleanup(func() { _ = ln.Close() })

	srvSess, cliSess, _, _ := dialAndAcceptYamux(
		t,
		ln.Accept,
		func() (net.Conn, error) { return ln.DialContext(context.Background(), "pipe", "") },
		yamuxConfig(false),
		yamuxConfig(false),
	)

	srvWG := startYamuxEchoServer(t, srvSess, 8192)
	t.Cleanup(func() {
		_ = cliSess.Close()
		_ = srvSess.Close()
		srvWG.Wait()
	})

	runConcurrentYamuxEcho(t, cliSess, 8, func(i int) int {
		return 264*1024 + i*1021
	})

	if err := cliSess.Close(); err != nil {
		t.Fatalf("client session close: %v", err)
	}
	if err := srvSess.Close(); err != nil {
		t.Fatalf("server session close: %v", err)
	}
	srvWG.Wait()
}

func TestYamuxPipeConnHalfClose(t *testing.T) {
	t.Run("StreamFINHalfClose", func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPipePair()
		srvSess, err := yamux.Server(srvConn, yamuxConfig(false))
		if err != nil {
			_ = srvConn.Close()
			_ = cliConn.Close()
			t.Fatalf("yamux.Server: %v", err)
		}
		cliSess, err := yamux.Client(cliConn, yamuxConfig(false))
		if err != nil {
			_ = srvSess.Close()
			_ = cliConn.Close()
			t.Fatalf("yamux.Client: %v", err)
		}

		var srvWG sync.WaitGroup
		t.Cleanup(func() {
			_ = cliSess.Close()
			_ = srvSess.Close()
			srvWG.Wait()
		})

		reqPayload := yamuxPayload(1, 24*1024)
		respPayload := yamuxPayload(2, 32*1024)
		srvErrCh := make(chan error, 1)

		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			stream, err := srvSess.AcceptStream()
			if err != nil {
				srvErrCh <- err
				return
			}
			defer stream.Close()

			gotReq, err := io.ReadAll(stream)
			if err != nil {
				srvErrCh <- err
				return
			}
			if !bytes.Equal(gotReq, reqPayload) {
				srvErrCh <- errors.New("server received corrupted request before FIN")
				return
			}

			for off := 0; off < len(respPayload); off += 3000 {
				end := min(off+3000, len(respPayload))
				if _, err := stream.Write(respPayload[off:end]); err != nil {
					srvErrCh <- err
					return
				}
			}
			srvErrCh <- stream.Close()
		}()

		cliStream, err := cliSess.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		for off := 0; off < len(reqPayload); off += 2500 {
			end := min(off+2500, len(reqPayload))
			if _, err := cliStream.Write(reqPayload[off:end]); err != nil {
				t.Fatalf("client stream Write: %v", err)
			}
		}
		if err := cliStream.Close(); err != nil {
			t.Fatalf("client stream Close: %v", err)
		}
		if _, err := cliStream.Write([]byte("after-fin")); !errors.Is(err, yamux.ErrStreamClosed) {
			t.Fatalf("expected ErrStreamClosed after stream FIN, got %v", err)
		}

		gotResp, err := io.ReadAll(cliStream)
		if err != nil {
			t.Fatalf("client ReadAll after half-close: %v", err)
		}
		if err := <-srvErrCh; err != nil {
			t.Fatalf("server error: %v", err)
		}
		if !bytes.Equal(gotResp, respPayload) {
			t.Fatalf("response mismatch: got %d bytes, want %d bytes", len(gotResp), len(respPayload))
		}
	})

	t.Run("UnderlyingPipeConnCloseWriteOrder", func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPipePair()
		srvSess, err := yamux.Server(srvConn, yamuxConfig(false))
		if err != nil {
			_ = srvConn.Close()
			_ = cliConn.Close()
			t.Fatalf("yamux.Server: %v", err)
		}
		cliSess, err := yamux.Client(cliConn, yamuxConfig(false))
		if err != nil {
			_ = srvSess.Close()
			_ = cliConn.Close()
			t.Fatalf("yamux.Client: %v", err)
		}

		var srvWG sync.WaitGroup
		t.Cleanup(func() {
			_ = cliSess.Close()
			_ = srvSess.Close()
			srvWG.Wait()
		})

		reqPayload := yamuxPayload(3, 12*1024)
		respPayload := yamuxPayload(4, 24*1024)
		srvClosedWrite := make(chan struct{})
		srvErrCh := make(chan error, 1)

		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			stream, err := srvSess.AcceptStream()
			if err != nil {
				srvErrCh <- err
				return
			}
			gotReq, err := io.ReadAll(stream)
			if err != nil {
				srvErrCh <- err
				return
			}
			if !bytes.Equal(gotReq, reqPayload) {
				srvErrCh <- errors.New("server received corrupted request")
				return
			}
			if _, err := stream.Write(respPayload); err != nil {
				srvErrCh <- err
				return
			}
			if err := stream.Close(); err != nil {
				srvErrCh <- err
				return
			}
			if err := srvConn.CloseWrite(); err != nil {
				srvErrCh <- err
				return
			}
			if _, err := srvConn.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
				srvErrCh <- errors.New("expected net.ErrClosed writing to PipeConn after CloseWrite")
				return
			}
			close(srvClosedWrite)
			srvErrCh <- nil
		}()

		cliStream, err := cliSess.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		if _, err := cliStream.Write(reqPayload); err != nil {
			t.Fatalf("client Write: %v", err)
		}
		if err := cliStream.Close(); err != nil {
			t.Fatalf("client Close: %v", err)
		}

		<-srvClosedWrite
		if err := <-srvErrCh; err != nil {
			t.Fatalf("server error: %v", err)
		}

		gotResp, err := io.ReadAll(cliStream)
		if err != nil {
			t.Fatalf("client ReadAll after server CloseWrite: %v", err)
		}
		if !bytes.Equal(gotResp, respPayload) {
			t.Fatalf("response mismatch after PipeConn.CloseWrite: got %d bytes, want %d bytes", len(gotResp), len(respPayload))
		}

		select {
		case <-cliSess.CloseChan():
		case <-time.After(2 * time.Second):
			t.Fatal("client yamux session did not close after underlying PipeConn.CloseWrite EOF")
		}
	})
}

func TestYamuxPipeConnBackpressure(t *testing.T) {
	srvConn, cliConn := wiretest.NewPipePair()
	if err := srvConn.SetReadBufferSize(512); err != nil {
		t.Fatalf("srvConn.SetReadBufferSize: %v", err)
	}
	if err := cliConn.SetReadBufferSize(512); err != nil {
		t.Fatalf("cliConn.SetReadBufferSize: %v", err)
	}

	srvSess, err := yamux.Server(srvConn, yamuxConfig(false))
	if err != nil {
		_ = srvConn.Close()
		_ = cliConn.Close()
		t.Fatalf("yamux.Server: %v", err)
	}
	cliSess, err := yamux.Client(cliConn, yamuxConfig(false))
	if err != nil {
		_ = srvSess.Close()
		_ = cliConn.Close()
		t.Fatalf("yamux.Client: %v", err)
	}

	srvWG := startYamuxEchoServer(t, srvSess, 1024)
	t.Cleanup(func() {
		_ = cliSess.Close()
		_ = srvSess.Close()
		srvWG.Wait()
	})

	runConcurrentYamuxEcho(t, cliSess, 4, func(i int) int {
		return 300*1024 + i*777
	})

	if err := cliSess.Close(); err != nil {
		t.Fatalf("client session close: %v", err)
	}
	if err := srvSess.Close(); err != nil {
		t.Fatalf("server session close: %v", err)
	}
	srvWG.Wait()
}

func TestYamuxNetFaults(t *testing.T) {
	t.Run("HoldAndRelease", func(t *testing.T) {
		vn := wiretest.NewNet(101)
		t.Cleanup(func() { _ = vn.Close() })

		ln := vn.MustListen("tcp", "127.0.0.1:0")
		t.Cleanup(func() { _ = ln.Close() })

		srvSess, cliSess, _, cliConn := dialAndAcceptYamux(
			t,
			ln.Accept,
			func() (net.Conn, error) { return vn.Dial("tcp", ln.Addr().String()) },
			yamuxConfig(false),
			yamuxConfig(false),
		)

		req1 := yamuxPayload(10, 4096)
		resp1 := yamuxPayload(11, 4096)
		req2 := yamuxPayload(12, 4096)
		resp2 := yamuxPayload(13, 4096)

		var serverGotReq1 atomic.Bool
		streamAccepted := make(chan struct{})
		serverGotReq2 := make(chan struct{})
		allowResp2 := make(chan struct{})
		serverWroteResp2 := make(chan struct{})
		srvErrCh := make(chan error, 1)

		var srvWG sync.WaitGroup
		t.Cleanup(func() {
			_ = cliSess.Close()
			_ = srvSess.Close()
			srvWG.Wait()
		})

		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			s, err := srvSess.AcceptStream()
			if err != nil {
				srvErrCh <- err
				return
			}
			defer s.Close()
			close(streamAccepted)

			buf := make([]byte, len(req1))
			if _, err := io.ReadFull(s, buf); err != nil {
				srvErrCh <- err
				return
			}
			serverGotReq1.Store(true)
			if !bytes.Equal(buf, req1) {
				srvErrCh <- errors.New("req1 payload mismatch")
				return
			}
			if _, err := s.Write(resp1); err != nil {
				srvErrCh <- err
				return
			}

			buf2 := make([]byte, len(req2))
			if _, err := io.ReadFull(s, buf2); err != nil {
				srvErrCh <- err
				return
			}
			if !bytes.Equal(buf2, req2) {
				srvErrCh <- errors.New("req2 payload mismatch")
				return
			}
			close(serverGotReq2)
			<-allowResp2
			if _, err := s.Write(resp2); err != nil {
				srvErrCh <- err
				return
			}
			close(serverWroteResp2)
			srvErrCh <- nil
		}()

		cliStream, err := cliSess.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		t.Cleanup(func() { _ = cliStream.Close() })
		<-streamAccepted

		vn.Hold(cliConn.LocalAddr(), ln.Addr())
		if _, err := cliStream.Write(req1); err != nil {
			t.Fatalf("Write req1 while held: %v", err)
		}

		if err := cliStream.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		probe := make([]byte, len(resp1))
		if n, err := cliStream.Read(probe); !errors.Is(err, yamux.ErrTimeout) {
			t.Fatalf("expected yamux.ErrTimeout while client->server held, got n=%d err=%v", n, err)
		}
		if serverGotReq1.Load() {
			t.Fatal("server received req1 while client->server link was held")
		}

		if err := cliStream.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("clear ReadDeadline: %v", err)
		}
		vn.Release(cliConn.LocalAddr(), ln.Addr())

		gotResp1 := make([]byte, len(resp1))
		if _, err := io.ReadFull(cliStream, gotResp1); err != nil {
			t.Fatalf("ReadFull resp1 after Release: %v", err)
		}
		if !bytes.Equal(gotResp1, resp1) {
			t.Fatal("resp1 mismatch after Hold/Release")
		}

		if _, err := cliStream.Write(req2); err != nil {
			t.Fatalf("Write req2: %v", err)
		}
		<-serverGotReq2
		vn.Hold(ln.Addr(), cliConn.LocalAddr())
		close(allowResp2)
		<-serverWroteResp2

		if err := cliStream.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline phase 2: %v", err)
		}
		if n, err := cliStream.Read(probe); !errors.Is(err, yamux.ErrTimeout) {
			t.Fatalf("expected yamux.ErrTimeout while server->client held, got n=%d err=%v", n, err)
		}

		if err := cliStream.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("clear ReadDeadline phase 2: %v", err)
		}
		vn.Release(ln.Addr(), cliConn.LocalAddr())

		gotResp2 := make([]byte, len(resp2))
		if _, err := io.ReadFull(cliStream, gotResp2); err != nil {
			t.Fatalf("ReadFull resp2 after Release: %v", err)
		}
		if !bytes.Equal(gotResp2, resp2) {
			t.Fatal("resp2 mismatch after server->client Hold/Release")
		}
		if err := <-srvErrCh; err != nil {
			t.Fatalf("server error: %v", err)
		}
	})

	t.Run("IsolateTriggersKeepAliveFailure", func(t *testing.T) {
		vn := wiretest.NewNet(202)
		t.Cleanup(func() { _ = vn.Close() })

		ln := vn.MustListen("tcp", "127.0.0.1:0")
		t.Cleanup(func() { _ = ln.Close() })

		kaCfg := func() *yamux.Config {
			cfg := yamuxConfig(true)
			cfg.KeepAliveInterval = 30 * time.Millisecond
			cfg.ConnectionWriteTimeout = 60 * time.Millisecond
			return cfg
		}

		srvSess, cliSess, _, cliConn := dialAndAcceptYamux(
			t,
			ln.Accept,
			func() (net.Conn, error) { return vn.Dial("tcp", ln.Addr().String()) },
			kaCfg(),
			kaCfg(),
		)

		if _, err := cliSess.Ping(); err != nil {
			t.Fatalf("initial Ping failed: %v", err)
		}

		srvReady := make(chan struct{})
		srvReadErr := make(chan error, 1)
		cliReadErr := make(chan error, 1)

		var wg sync.WaitGroup
		t.Cleanup(func() {
			_ = cliSess.Close()
			_ = srvSess.Close()
			wg.Wait()
		})

		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := srvSess.AcceptStream()
			if err != nil {
				srvReadErr <- err
				return
			}
			defer s.Close()
			var b [1]byte
			if _, err := io.ReadFull(s, b[:]); err != nil {
				srvReadErr <- err
				return
			}
			close(srvReady)
			_, err = s.Read(b[:])
			srvReadErr <- err
		}()

		cliStream, err := cliSess.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		if _, err := cliStream.Write([]byte{'x'}); err != nil {
			t.Fatalf("handshake Write: %v", err)
		}
		<-srvReady

		wg.Add(1)
		go func() {
			defer wg.Done()
			var b [1]byte
			_, err := cliStream.Read(b[:])
			cliReadErr <- err
		}()

		vn.Isolate(cliConn.LocalAddr())

		select {
		case <-cliSess.CloseChan():
		case <-time.After(2 * time.Second):
			t.Fatal("client yamux session did not shut down after Isolate")
		}
		select {
		case <-srvSess.CloseChan():
		case <-time.After(2 * time.Second):
			t.Fatal("server yamux session did not shut down after Isolate")
		}

		if _, err := cliSess.AcceptStream(); !errors.Is(err, yamux.ErrKeepAliveTimeout) {
			t.Fatalf("expected ErrKeepAliveTimeout on isolated client session, got %v", err)
		}
		if _, err := srvSess.AcceptStream(); !errors.Is(err, yamux.ErrKeepAliveTimeout) {
			t.Fatalf("expected ErrKeepAliveTimeout on isolated server session, got %v", err)
		}

		select {
		case err := <-cliReadErr:
			if err == nil {
				t.Fatal("expected error from blocked client stream Read after Isolate")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked client stream Read did not unblock after Isolate")
		}
		select {
		case err := <-srvReadErr:
			if err == nil {
				t.Fatal("expected error from blocked server stream Read after Isolate")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked server stream Read did not unblock after Isolate")
		}

		wg.Wait()
	})

	t.Run("ResetSurfacesConnReset", func(t *testing.T) {
		vn := wiretest.NewNet(303)
		t.Cleanup(func() { _ = vn.Close() })

		ln := vn.MustListen("tcp", "127.0.0.1:0")
		t.Cleanup(func() { _ = ln.Close() })

		srvSess, cliSess, _, cliConn := dialAndAcceptYamux(
			t,
			ln.Accept,
			func() (net.Conn, error) { return vn.Dial("tcp", ln.Addr().String()) },
			yamuxConfig(false),
			yamuxConfig(false),
		)

		pipeConn, ok := cliConn.(*wiretest.PipeConn)
		if !ok {
			t.Fatalf("expected *wiretest.PipeConn from Net.Dial, got %T", cliConn)
		}

		srvReady := make(chan struct{})
		srvReadErr := make(chan error, 1)
		srvAcceptErr := make(chan error, 1)

		var wg sync.WaitGroup
		t.Cleanup(func() {
			_ = cliSess.Close()
			_ = srvSess.Close()
			wg.Wait()
		})

		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := srvSess.AcceptStream()
			if err != nil {
				srvReadErr <- err
				return
			}
			defer s.Close()
			var b [1]byte
			if _, err := io.ReadFull(s, b[:]); err != nil {
				srvReadErr <- err
				return
			}
			close(srvReady)
			_, err = s.Read(b[:])
			srvReadErr <- err
		}()

		cliStream, err := cliSess.OpenStream()
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		if _, err := cliStream.Write([]byte{'r'}); err != nil {
			t.Fatalf("handshake Write: %v", err)
		}
		<-srvReady

		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := srvSess.AcceptStream()
			srvAcceptErr <- err
		}()

		if err := pipeConn.Reset(); err != nil {
			t.Fatalf("pipeConn.Reset: %v", err)
		}

		select {
		case <-srvSess.CloseChan():
		case <-time.After(2 * time.Second):
			t.Fatal("server yamux session did not shut down after peer PipeConn.Reset")
		}
		select {
		case <-cliSess.CloseChan():
		case <-time.After(2 * time.Second):
			t.Fatal("client yamux session did not shut down after local PipeConn.Reset")
		}
		select {
		case err := <-srvAcceptErr:
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("expected syscall.ECONNRESET from server AcceptStream after Reset, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("server AcceptStream did not unblock after Reset")
		}
		select {
		case err := <-srvReadErr:
			if err == nil {
				t.Fatal("expected error from blocked server stream Read after Reset")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked server stream Read did not unblock after Reset")
		}

		wg.Wait()
	})
}
