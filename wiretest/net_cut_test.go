package wiretest_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/wiretest"
)

func acceptDialPair(t *testing.T, vnet *wiretest.Net, ln *wiretest.StreamListener, localAddr, remoteAddr string) (srv, cli net.Conn) {
	t.Helper()
	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- c
	}()
	cli, err := vnet.DialFromContext(t.Context(), "tcp", localAddr, remoteAddr)
	if err != nil {
		t.Fatalf("DialFromContext(%q, %q): %v", localAddr, remoteAddr, err)
	}
	select {
	case srv = <-srvCh:
		return srv, cli
	case err := <-errCh:
		cli.Close()
		t.Fatalf("Accept: %v", err)
	}
	return nil, nil
}

func ipAddr(s string) *net.IPAddr {
	return &net.IPAddr{IP: net.ParseIP(s)}
}

func tcpAddr(t *testing.T, s string) *net.TCPAddr {
	t.Helper()
	a, err := net.ResolveTCPAddr("tcp", s)
	if err != nil {
		t.Fatalf("ResolveTCPAddr(%q): %v", s, err)
	}
	return a
}

func mustPanic(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("%s did not panic", label)
		}
	}()
	fn()
}

func TestNetCloseConnectionsSemantics(t *testing.T) {
	t.Run("server FIN drains buffered bytes and fails writes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv.Close()
			defer cli.Close()

			if _, err := srv.Write([]byte("hello")); err != nil {
				t.Fatalf("srv Write: %v", err)
			}
			if n := vnet.CloseConnections(ipAddr("10.0.1.1")); n != 1 {
				t.Fatalf("CloseConnections = %d, want 1", n)
			}

			buf := make([]byte, 16)
			n, err := cli.Read(buf)
			if err != nil || string(buf[:n]) != "hello" {
				t.Fatalf("cli Read = (%q, %v), want (%q, nil)", buf[:n], err, "hello")
			}
			if _, err := cli.Read(buf); !errors.Is(err, io.EOF) {
				t.Fatalf("cli second Read err = %v, want io.EOF", err)
			}
			if _, err := cli.Write([]byte("x")); !errors.Is(err, syscall.EPIPE) {
				t.Fatalf("cli Write err = %v, want syscall.EPIPE", err)
			}
			if _, err := srv.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("srv Read err = %v, want net.ErrClosed", err)
			}
		})
	})

	t.Run("client FIN gives server EOF and client ErrClosed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv.Close()
			defer cli.Close()

			if n := vnet.CloseConnections(tcpAddr(t, "10.0.0.1:41001")); n != 1 {
				t.Fatalf("CloseConnections = %d, want 1", n)
			}
			buf := make([]byte, 8)
			if _, err := srv.Read(buf); !errors.Is(err, io.EOF) {
				t.Fatalf("srv Read err = %v, want io.EOF", err)
			}
			if _, err := cli.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("cli Read err = %v, want net.ErrClosed", err)
			}
		})
	})

	t.Run("count, loopback, and selector scope", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln1 := vnet.MustListen("tcp", "10.0.1.1:8080")
			ln2 := vnet.MustListen("tcp", "10.0.1.1:8081")
			lnLoop := vnet.MustListen("tcp", "127.0.0.1:9000")

			srv1, cli1 := acceptDialPair(t, vnet, ln1, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv1.Close()
			defer cli1.Close()
			srv2, cli2 := acceptDialPair(t, vnet, ln2, "10.0.0.2:41002", "10.0.1.1:8081")
			defer srv2.Close()
			defer cli2.Close()
			srvLoop, cliLoop := acceptDialPair(t, vnet, lnLoop, "127.0.0.1:41003", "127.0.0.1:9000")
			defer srvLoop.Close()
			defer cliLoop.Close()

			// Port-specific selector touches only ln1's stream.
			if n := vnet.CloseConnections(tcpAddr(t, "10.0.1.1:8080")); n != 1 {
				t.Fatalf("port-specific CloseConnections = %d, want 1", n)
			}
			if _, err := srv2.Write([]byte("ok")); err != nil {
				t.Fatalf("srv2 Write after closing 8080: %v", err)
			}
			buf := make([]byte, 8)
			if n, err := cli2.Read(buf); err != nil || string(buf[:n]) != "ok" {
				t.Fatalf("cli2 Read = (%q, %v), want (%q, nil)", buf[:n], err, "ok")
			}

			// Loopback selector matches both ends and counts the stream once.
			if n := vnet.CloseConnections(ipAddr("127.0.0.1")); n != 1 {
				t.Fatalf("loopback CloseConnections = %d, want 1", n)
			}
			if _, err := srvLoop.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("srvLoop Read err = %v, want net.ErrClosed", err)
			}
			if _, err := cliLoop.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("cliLoop Read err = %v, want net.ErrClosed", err)
			}

			// Host-wide selector skips srv1 (already closed by port-specific cut) and closes srv2.
			if n := vnet.CloseConnections(ipAddr("10.0.1.1")); n != 1 {
				t.Fatalf("host-wide CloseConnections = %d, want 1", n)
			}
			// Repeated host-wide CloseConnections is a no-op once all matched endpoints are closed.
			if n := vnet.CloseConnections(ipAddr("10.0.1.1")); n != 0 {
				t.Fatalf("repeated host-wide CloseConnections = %d, want 0", n)
			}
			// Client endpoint of stream 1 is still open and can still be closed via client selector.
			if n := vnet.CloseConnections(ipAddr("10.0.0.1")); n != 1 {
				t.Fatalf("client-side CloseConnections = %d, want 1", n)
			}
		})
	})

	t.Run("skips unaccepted pending dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")

			dialCh := make(chan net.Conn, 1)
			dialErrCh := make(chan error, 1)
			go func() {
				c, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41001", "10.0.1.1:8080")
				dialErrCh <- err
				dialCh <- c
			}()
			synctest.Wait()

			if n := vnet.CloseConnections(ipAddr("10.0.1.1"), ipAddr("10.0.0.1")); n != 0 {
				t.Fatalf("CloseConnections on pending dial = %d, want 0", n)
			}
			srv, err := ln.Accept()
			if err != nil {
				t.Fatalf("Accept: %v", err)
			}
			defer srv.Close()
			if err := <-dialErrCh; err != nil {
				t.Fatalf("Dial err = %v, want nil", err)
			}
			cli := <-dialCh
			defer cli.Close()

			if _, err := cli.Write([]byte("live")); err != nil {
				t.Fatalf("cli Write: %v", err)
			}
			buf := make([]byte, 8)
			if n, err := srv.Read(buf); err != nil || string(buf[:n]) != "live" {
				t.Fatalf("srv Read = (%q, %v), want (%q, nil)", buf[:n], err, "live")
			}
		})
	})

	t.Run("StreamConn discards inflight delay buffer and wakes blocked Read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			ln.SetConfig(wiretest.StreamConfig{
				MinDelay: time.Minute,
			})
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv.Close()
			defer cli.Close()
			if _, ok := srv.(*wiretest.StreamConn); !ok {
				t.Fatalf("srv type = %T, want *wiretest.StreamConn", srv)
			}

			if _, err := cli.Write([]byte("delayed")); err != nil {
				t.Fatalf("cli Write: %v", err)
			}
			readErrCh := make(chan error, 1)
			go func() {
				buf := make([]byte, 16)
				_, err := srv.Read(buf)
				readErrCh <- err
			}()
			synctest.Wait()

			start := time.Now()
			if n := vnet.CloseConnections(ipAddr("10.0.1.1")); n != 1 {
				t.Fatalf("CloseConnections = %d, want 1", n)
			}
			synctest.Wait()
			if err := <-readErrCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("srv Read err = %v, want net.ErrClosed", err)
			}
			if elapsed := time.Since(start); elapsed != 0 {
				t.Fatalf("StreamConn Read took %v to wake, want 0", elapsed)
			}
		})
	})
}

func TestNetResetConnectionsSemantics(t *testing.T) {
	t.Run("server RST discards buffered bytes and gives client ECONNRESET", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv.Close()
			defer cli.Close()

			if _, err := srv.Write([]byte("unread")); err != nil {
				t.Fatalf("srv Write: %v", err)
			}
			if n := vnet.ResetConnections(ipAddr("10.0.1.1")); n != 1 {
				t.Fatalf("ResetConnections = %d, want 1", n)
			}

			buf := make([]byte, 16)
			if n, err := cli.Read(buf); !errors.Is(err, syscall.ECONNRESET) || n != 0 {
				t.Fatalf("cli Read = (%d, %v), want (0, ECONNRESET)", n, err)
			}
			if _, err := cli.Write([]byte("x")); !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("cli Write err = %v, want ECONNRESET", err)
			}
		})
	})

	t.Run("client RST gives server ECONNRESET", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv.Close()
			defer cli.Close()

			if _, err := cli.Write([]byte("unread")); err != nil {
				t.Fatalf("cli Write: %v", err)
			}
			if n := vnet.ResetConnections(ipAddr("10.0.0.1")); n != 1 {
				t.Fatalf("ResetConnections = %d, want 1", n)
			}
			buf := make([]byte, 16)
			if n, err := srv.Read(buf); !errors.Is(err, syscall.ECONNRESET) || n != 0 {
				t.Fatalf("srv Read = (%d, %v), want (0, ECONNRESET)", n, err)
			}
		})
	})

	t.Run("StreamConn forwards Reset and preserves prior FIN", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			ln.SetConfig(wiretest.StreamConfig{
				MinDelay: time.Second,
			})

			srv1, cli1 := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv1.Close()
			defer cli1.Close()
			if _, ok := srv1.(*wiretest.StreamConn); !ok {
				t.Fatalf("srv1 type = %T, want *wiretest.StreamConn", srv1)
			}
			if _, err := srv1.Write([]byte("drop-me")); err != nil {
				t.Fatalf("srv1 Write: %v", err)
			}
			if n := vnet.ResetConnections(tcpAddr(t, "10.0.1.1:8080")); n != 1 {
				t.Fatalf("ResetConnections = %d, want 1", n)
			}
			buf := make([]byte, 16)
			if _, err := cli1.Read(buf); !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("cli1 Read err = %v, want ECONNRESET", err)
			}
			srv1.Close()
			cli1.Close()

			srv2, cli2 := acceptDialPair(t, vnet, ln, "10.0.0.2:41002", "10.0.1.1:8080")
			defer cli2.Close()
			if _, err := srv2.Write([]byte("keep-me")); err != nil {
				t.Fatalf("srv2 Write: %v", err)
			}
			if err := srv2.Close(); err != nil {
				t.Fatalf("srv2 Close: %v", err)
			}
			// Standalone StreamConn.Reset after Close preserves the prior FIN.
			if err := srv2.(*wiretest.StreamConn).Reset(); err != nil {
				t.Fatalf("srv2 Reset after Close: %v", err)
			}
			n, err := cli2.Read(buf)
			if err != nil || string(buf[:n]) != "keep-me" {
				t.Fatalf("cli2 Read = (%q, %v), want (%q, nil)", buf[:n], err, "keep-me")
			}
			if _, err := cli2.Read(buf); !errors.Is(err, io.EOF) {
				t.Fatalf("cli2 second Read err = %v, want io.EOF", err)
			}
			_ = cli2.Close()

			// Net.ResetConnections targeting the already-closed side of a CLOSE_WAIT
			// stream terminates it once by aborting the open peer with ECONNRESET.
			srv3, cli3 := acceptDialPair(t, vnet, ln, "10.0.0.3:41003", "10.0.1.1:8080")
			defer cli3.Close()
			if _, err := srv3.Write([]byte("abort-me")); err != nil {
				t.Fatalf("srv3 Write: %v", err)
			}
			if err := srv3.Close(); err != nil {
				t.Fatalf("srv3 Close: %v", err)
			}
			if n := vnet.ResetConnections(tcpAddr(t, "10.0.1.1:8080")); n != 1 {
				t.Fatalf("ResetConnections on CLOSE_WAIT stream = %d, want 1", n)
			}
			if got := vnet.ActiveConnections(); got != 0 {
				t.Fatalf("ActiveConnections after CLOSE_WAIT ResetConnections = %d, want 0", got)
			}
			if n := vnet.ResetConnections(tcpAddr(t, "10.0.1.1:8080")); n != 0 {
				t.Fatalf("second ResetConnections on CLOSE_WAIT stream = %d, want 0", n)
			}
			if _, err := cli3.Read(buf); !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("cli3 Read err = %v, want ECONNRESET", err)
			}
		})
	})

	t.Run("loopback counts once and skips pending dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "127.0.0.1:9000")
			srv, cli := acceptDialPair(t, vnet, ln, "127.0.0.1:41001", "127.0.0.1:9000")
			defer srv.Close()
			defer cli.Close()

			dialErrCh := make(chan error, 1)
			dialCh := make(chan net.Conn, 1)
			go func() {
				c, err := vnet.DialFromContext(t.Context(), "tcp", "127.0.0.1:41002", "127.0.0.1:9000")
				dialErrCh <- err
				dialCh <- c
			}()
			synctest.Wait()

			if n := vnet.ResetConnections(ipAddr("127.0.0.1")); n != 1 {
				t.Fatalf("ResetConnections = %d, want 1", n)
			}
			buf := make([]byte, 8)
			if _, err := srv.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("srv Read err = %v, want net.ErrClosed", err)
			}
			if _, err := cli.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("cli Read err = %v, want net.ErrClosed", err)
			}

			srv2, err := ln.Accept()
			if err != nil {
				t.Fatalf("Accept pending dial after ResetConnections: %v", err)
			}
			defer srv2.Close()
			if err := <-dialErrCh; err != nil {
				t.Fatalf("pending Dial err = %v, want nil", err)
			}
			(<-dialCh).Close()
		})
	})
}

func TestNetRefuseAndAllowDials(t *testing.T) {
	t.Run("server refusal returns ECONNREFUSED and frees client port", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			vnet.RefuseDials(ipAddr("10.0.1.1"))

			if _, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41001", "10.0.1.1:8080"); !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("Dial err = %v, want ECONNREFUSED", err)
			}
			vnet.AllowDials(ipAddr("10.0.1.1"))
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			srv.Close()
			cli.Close()
		})
	})

	t.Run("client IP refusal leaves other clients able to dial", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			vnet.RefuseDials(ipAddr("10.0.0.1"))

			if _, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", "10.0.1.1:8080"); !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("refused client Dial err = %v, want ECONNREFUSED", err)
			}
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.2:0", "10.0.1.1:8080")
			srv.Close()
			cli.Close()
		})
	})

	t.Run("selector coverage rules", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln1 := vnet.MustListen("tcp", "10.0.1.1:8080")
			ln2 := vnet.MustListen("tcp", "10.0.1.1:8081")

			vnet.RefuseDials(tcpAddr(t, "10.0.1.1:8080"))
			if _, err := vnet.Dial("tcp", "10.0.1.1:8080"); !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("8080 Dial err = %v, want ECONNREFUSED", err)
			}
			srv2, cli2 := acceptDialPair(t, vnet, ln2, "10.0.0.1:0", "10.0.1.1:8081")
			srv2.Close()
			cli2.Close()

			// Host-wide AllowDials clears port-specific rule.
			vnet.AllowDials(ipAddr("10.0.1.1"))
			srv1, cli1 := acceptDialPair(t, vnet, ln1, "10.0.0.1:0", "10.0.1.1:8080")
			srv1.Close()
			cli1.Close()

			// Port-specific AllowDials leaves host-wide rule active.
			vnet.RefuseDials(ipAddr("10.0.1.1"))
			vnet.AllowDials(tcpAddr(t, "10.0.1.1:8080"))
			if _, err := vnet.Dial("tcp", "10.0.1.1:8080"); !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("8080 Dial after port-specific AllowDials err = %v, want ECONNREFUSED", err)
			}
			if _, err := vnet.Dial("tcp", "10.0.1.1:8081"); !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("8081 Dial after port-specific AllowDials err = %v, want ECONNREFUSED", err)
			}
		})
	})

	t.Run("refuses unblocked dial parked in accept queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			ln.SetConfig(wiretest.StreamConfig{HandshakeDelay: time.Second})

			errCh := make(chan error, 1)
			go func() {
				_, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41001", "10.0.1.1:8080")
				errCh <- err
			}()
			synctest.Wait()

			vnet.RefuseDials(ipAddr("10.0.1.1"))
			synctest.Wait()
			if err := <-errCh; !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("parked Dial err = %v, want ECONNREFUSED", err)
			}

			// Re-allow and reuse the exact client port; Accept must skip the refused dial.
			vnet.AllowDials(ipAddr("10.0.1.1"))
			ln.SetConfig(wiretest.StreamConfig{})
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			if cli.LocalAddr().String() != "10.0.0.1:41001" {
				t.Fatalf("client addr = %v, want 10.0.0.1:41001", cli.LocalAddr())
			}
			srv.Close()
			cli.Close()
		})
	})

	t.Run("hostname resolution skips refused address", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			addrs := resolveDualHost(t, vnet)
			firstAddr := net.JoinHostPort(addrs[0].String(), "8080")
			wantAddr := net.JoinHostPort(addrs[1].String(), "8080")
			ln0 := vnet.MustListen("tcp", firstAddr)
			ln1 := vnet.MustListen("tcp", wantAddr)

			firstAccepted := make(chan net.Conn, 1)
			secondAccepted := make(chan net.Conn, 1)
			go func() {
				if c, err := ln0.Accept(); err == nil {
					firstAccepted <- c
				}
			}()
			go func() {
				if c, err := ln1.Accept(); err == nil {
					secondAccepted <- c
				}
			}()
			synctest.Wait()

			vnet.RefuseDials(ipAddr(addrs[0].String()))

			cli, err := vnet.DialContext(t.Context(), "tcp", dualHost+":8080")
			if err != nil {
				t.Fatalf("DialContext(%q): %v", dualHost+":8080", err)
			}
			defer cli.Close()
			select {
			case srv := <-secondAccepted:
				defer srv.Close()
			case c := <-firstAccepted:
				_ = c.Close()
				t.Fatalf("first listener %v unexpectedly accepted refused dial", firstAddr)
			}
			if cli.RemoteAddr().String() != wantAddr {
				t.Fatalf("RemoteAddr = %v, want %v", cli.RemoteAddr(), wantAddr)
			}
			synctest.Wait()
			select {
			case c := <-firstAccepted:
				_ = c.Close()
				t.Fatalf("first listener %v unexpectedly accepted refused dial", firstAddr)
			default:
			}
		})
	})
}

func TestNetRefuseInteractionWithBlockers(t *testing.T) {
	type blockerCase struct {
		name      string
		block     func(vnet *wiretest.Net)
		unblock   func(vnet *wiretest.Net)
		wantPart  uint64
		wantHeld  uint64
		checkDesc string
	}
	cases := []blockerCase{
		{
			name:      "SetPartition/Heal",
			block:     func(v *wiretest.Net) { v.SetPartition(ipAddr("10.0.0.1"), ipAddr("10.0.1.1"), true) },
			unblock:   func(v *wiretest.Net) { v.Heal(ipAddr("10.0.1.1")) },
			wantPart:  1,
			checkDesc: "Partitioned",
		},
		{
			name:      "SetPartition/HealAll",
			block:     func(v *wiretest.Net) { v.SetPartition(ipAddr("10.0.0.1"), ipAddr("10.0.1.1"), true) },
			unblock:   func(v *wiretest.Net) { v.HealAll() },
			wantPart:  1,
			checkDesc: "Partitioned",
		},
		{
			name:      "Isolate/Rejoin",
			block:     func(v *wiretest.Net) { v.Isolate(ipAddr("10.0.1.1")) },
			unblock:   func(v *wiretest.Net) { v.Rejoin(ipAddr("10.0.1.1")) },
			wantPart:  1,
			checkDesc: "Partitioned",
		},
		{
			name:      "Hold/Release",
			block:     func(v *wiretest.Net) { v.Hold(ipAddr("10.0.0.1"), ipAddr("10.0.1.1")) },
			unblock:   func(v *wiretest.Net) { v.Release(ipAddr("10.0.0.1"), ipAddr("10.0.1.1")) },
			wantHeld:  1,
			checkDesc: "Held",
		},
		{
			name:      "Hold/ReleaseAll",
			block:     func(v *wiretest.Net) { v.Hold(ipAddr("10.0.0.1"), ipAddr("10.0.1.1")) },
			unblock:   func(v *wiretest.Net) { v.ReleaseAll() },
			wantHeld:  1,
			checkDesc: "Held",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+" blocker takes precedence over RefuseDials", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(1)
				defer vnet.Close()
				vnet.MustListen("tcp", "10.0.1.1:8080")
				tc.block(vnet)
				vnet.RefuseDials(ipAddr("10.0.1.1"))

				ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
				defer cancel()
				_, err := vnet.DialFromContext(ctx, "tcp", "10.0.0.1:0", "10.0.1.1:8080")
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("blocked+refused Dial err = %v, want DeadlineExceeded", err)
				}
				stats := vnet.StreamStats()
				if stats.Partitioned != tc.wantPart || stats.Held != tc.wantHeld {
					t.Fatalf("StreamStats = %+v, want Partitioned=%d Held=%d (%s)", stats, tc.wantPart, tc.wantHeld, tc.checkDesc)
				}
			})
		})

		t.Run(tc.name+" leaves RefuseDials active on unblock", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(1)
				defer vnet.Close()
				ln := vnet.MustListen("tcp", "10.0.1.1:8080")

				// One dial starts while blocked (pre-queue).
				tc.block(vnet)
				vnet.RefuseDials(ipAddr("10.0.1.1"))
				preErr := make(chan error, 1)
				go func() {
					_, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41001", "10.0.1.1:8080")
					preErr <- err
				}()
				synctest.Wait()

				// Unblock: pre-queue dial must fail with ECONNREFUSED.
				tc.unblock(vnet)
				synctest.Wait()
				if err := <-preErr; !errors.Is(err, syscall.ECONNREFUSED) {
					t.Fatalf("pre-queue Dial err after %s = %v, want ECONNREFUSED", tc.name, err)
				}

				// Now hold a dial mid-handshake, block it, refuse, and unblock.
				vnet.AllowDials(ipAddr("10.0.1.1"))
				ln.SetConfig(wiretest.StreamConfig{HandshakeDelay: time.Second})
				pendErr := make(chan error, 1)
				go func() {
					_, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41002", "10.0.1.1:8080")
					pendErr <- err
				}()
				synctest.Wait()
				tc.block(vnet)
				vnet.RefuseDials(ipAddr("10.0.1.1"))
				synctest.Wait()
				select {
				case err := <-pendErr:
					t.Fatalf("blocked ln.pending Dial returned early: %v", err)
				default:
				}
				tc.unblock(vnet)
				synctest.Wait()
				if err := <-pendErr; !errors.Is(err, syscall.ECONNREFUSED) {
					t.Fatalf("ln.pending Dial err after %s = %v, want ECONNREFUSED", tc.name, err)
				}
			})
		})

		t.Run(tc.name+" AllowDials before unblock lets dials succeed", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(1)
				defer vnet.Close()
				ln := vnet.MustListen("tcp", "10.0.1.1:8080")

				// Pre-queue dial.
				tc.block(vnet)
				vnet.RefuseDials(ipAddr("10.0.1.1"))
				preCh := make(chan net.Conn, 1)
				preErr := make(chan error, 1)
				go func() {
					c, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41001", "10.0.1.1:8080")
					preErr <- err
					preCh <- c
				}()
				synctest.Wait()
				vnet.AllowDials(ipAddr("10.0.1.1"))
				tc.unblock(vnet)
				srv1, err := ln.Accept()
				if err != nil {
					t.Fatalf("Accept pre-queue: %v", err)
				}
				if err := <-preErr; err != nil {
					t.Fatalf("pre-queue Dial err = %v, want nil", err)
				}
				srv1.Close()
				(<-preCh).Close()

				// ln.pending dial.
				pendCh := make(chan net.Conn, 1)
				pendErr := make(chan error, 1)
				go func() {
					c, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41002", "10.0.1.1:8080")
					pendErr <- err
					pendCh <- c
				}()
				synctest.Wait()
				tc.block(vnet)
				vnet.RefuseDials(ipAddr("10.0.1.1"))
				synctest.Wait()
				vnet.AllowDials(ipAddr("10.0.1.1"))
				tc.unblock(vnet)
				srv2, err := ln.Accept()
				if err != nil {
					t.Fatalf("Accept ln.pending: %v", err)
				}
				if err := <-pendErr; err != nil {
					t.Fatalf("ln.pending Dial err = %v, want nil", err)
				}
				srv2.Close()
				(<-pendCh).Close()
			})
		})
	}

	t.Run("Rejoin immediately followed by AllowDials still refuses queued and blocked dials", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			ln.SetConfig(wiretest.StreamConfig{HandshakeDelay: time.Second})

			// Hold d1 mid-handshake before isolating and refusing.
			d1Err := make(chan error, 1)
			go func() {
				c, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41001", "10.0.1.1:8080")
				if c != nil {
					_ = c.Close()
				}
				d1Err <- err
			}()
			synctest.Wait()

			vnet.Isolate(ipAddr("10.0.1.1"))
			vnet.RefuseDials(ipAddr("10.0.1.1"))

			// Start d2 while isolated so it parks in n.blockedDials.
			d2Err := make(chan error, 1)
			go func() {
				c, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41002", "10.0.1.1:8080")
				if c != nil {
					_ = c.Close()
				}
				d2Err <- err
			}()
			synctest.Wait()

			// Unblock and immediately allow without yielding between them.
			vnet.Rejoin(ipAddr("10.0.1.1"))
			vnet.AllowDials(ipAddr("10.0.1.1"))

			acceptCh := make(chan net.Conn, 1)
			acceptErrCh := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					acceptErrCh <- err
					return
				}
				acceptCh <- c
			}()

			if err := <-d1Err; !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("d1 err = %v, want ECONNREFUSED", err)
			}
			if err := <-d2Err; !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("d2 err = %v, want ECONNREFUSED", err)
			}
			select {
			case c := <-acceptCh:
				_ = c.Close()
				t.Fatal("Accept unexpectedly returned a refused dial")
			case err := <-acceptErrCh:
				t.Fatalf("Accept failed unexpectedly: %v", err)
			default:
			}

			// A third dial after AllowDials succeeds cleanly.
			ln.SetConfig(wiretest.StreamConfig{})
			cli3, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:41003", "10.0.1.1:8080")
			if err != nil {
				t.Fatalf("third Dial after AllowDials: %v", err)
			}
			defer cli3.Close()
			select {
			case srv3 := <-acceptCh:
				defer srv3.Close()
				if srv3.RemoteAddr().String() != "10.0.0.1:41003" {
					t.Fatalf("accepted RemoteAddr = %v, want 10.0.0.1:41003", srv3.RemoteAddr())
				}
			case err := <-acceptErrCh:
				t.Fatalf("Accept for third dial: %v", err)
			}
		})
	})
}

func TestNetCutPreservesPartitionBlackholeIsolation(t *testing.T) {
	for _, reset := range []bool{false, true} {
		name := "CloseConnections"
		wantPeerErr := io.EOF
		if reset {
			name = "ResetConnections"
			wantPeerErr = syscall.ECONNRESET
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(1)
				defer vnet.Close()
				ln := vnet.MustListen("tcp", "10.0.1.1:8080")
				srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
				defer srv.Close()
				defer cli.Close()

				vnet.Isolate(ipAddr("10.0.1.1"))
				if reset {
					if n := vnet.ResetConnections(ipAddr("10.0.1.1")); n != 1 {
						t.Fatalf("ResetConnections = %d, want 1", n)
					}
				} else {
					if n := vnet.CloseConnections(ipAddr("10.0.1.1")); n != 1 {
						t.Fatalf("CloseConnections = %d, want 1", n)
					}
				}

				buf := make([]byte, 16)
				if _, err := srv.Read(buf); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("srv Read err = %v, want net.ErrClosed", err)
				}
				if err := cli.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
					t.Fatalf("cli SetReadDeadline: %v", err)
				}
				if _, err := cli.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("partitioned cli Read err = %v, want ErrDeadlineExceeded", err)
				}

				vnet.HealAll()
				if err := cli.SetReadDeadline(time.Time{}); err != nil {
					t.Fatalf("cli clear ReadDeadline: %v", err)
				}
				if _, err := cli.Read(buf); !errors.Is(err, wantPeerErr) {
					t.Fatalf("healed cli Read err = %v, want %v", err, wantPeerErr)
				}
			})
		})
	}
}

func TestNetCutEdgeCasesAndConcurrency(t *testing.T) {
	t.Run("zero-arg no-op and panic leaves state unchanged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			srv, cli := acceptDialPair(t, vnet, ln, "10.0.0.1:41001", "10.0.1.1:8080")
			defer srv.Close()
			defer cli.Close()

			if n := vnet.CloseConnections(); n != 0 {
				t.Fatalf("CloseConnections() = %d, want 0", n)
			}
			if n := vnet.ResetConnections(); n != 0 {
				t.Fatalf("ResetConnections() = %d, want 0", n)
			}
			vnet.RefuseDials()
			vnet.AllowDials()

			mustPanic(t, "CloseConnections(valid, nil)", func() {
				vnet.CloseConnections(ipAddr("10.0.1.1"), nil)
			})
			mustPanic(t, "ResetConnections(valid, invalid port)", func() {
				vnet.ResetConnections(ipAddr("10.0.1.1"), &net.TCPAddr{IP: net.IPv4(10, 0, 1, 1), Port: -1})
			})
			mustPanic(t, "RefuseDials(valid, nil)", func() {
				vnet.RefuseDials(ipAddr("10.0.1.1"), nil)
			})
			srv2, cli2 := acceptDialPair(t, vnet, ln, "10.0.0.1:41002", "10.0.1.1:8080")
			srv2.Close()
			cli2.Close()
			vnet.RefuseDials(ipAddr("10.0.1.1"))
			mustPanic(t, "AllowDials(valid, invalid port)", func() {
				vnet.AllowDials(ipAddr("10.0.1.1"), &net.TCPAddr{IP: net.IPv4(10, 0, 1, 1), Port: -1})
			})

			// Existing connection must still be alive after Close/Reset panics.
			if _, err := srv.Write([]byte("still-up")); err != nil {
				t.Fatalf("srv Write after panic: %v", err)
			}
			buf := make([]byte, 16)
			if n, err := cli.Read(buf); err != nil || string(buf[:n]) != "still-up" {
				t.Fatalf("cli Read after panic = (%q, %v), want (%q, nil)", buf[:n], err, "still-up")
			}
			// Existing refusal rule must still be active after AllowDials panic.
			if _, err := vnet.Dial("tcp", "10.0.1.1:8080"); !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("Dial after AllowDials panic err = %v, want ECONNREFUSED", err)
			}

			// After Net.Close, all four are no-ops returning 0.
			if err := vnet.Close(); err != nil {
				t.Fatalf("Net.Close: %v", err)
			}
			if n := vnet.CloseConnections(ipAddr("10.0.1.1")); n != 0 {
				t.Fatalf("CloseConnections after Net.Close = %d, want 0", n)
			}
			if n := vnet.ResetConnections(ipAddr("10.0.1.1")); n != 0 {
				t.Fatalf("ResetConnections after Net.Close = %d, want 0", n)
			}
			vnet.RefuseDials(ipAddr("10.0.1.1"))
			vnet.AllowDials(ipAddr("10.0.1.1"))
		})
	})

	t.Run("concurrent race stress in synctest", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(99)
			ln := vnet.MustListen("tcp", "10.0.1.1:8080")
			var wg sync.WaitGroup

			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go c.Close()
				}
			}()

			for i := range 4 {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					local := "10.0.0.1:0"
					if id%2 == 1 {
						local = "10.0.0.2:0"
					}
					for range 12 {
						c, err := vnet.DialFromContext(t.Context(), "tcp", local, "10.0.1.1:8080")
						if err == nil {
							c.Close()
						}
					}
				}(i)
			}

			wg.Add(1)
			go func() {
				defer wg.Done()
				srv := ipAddr("10.0.1.1")
				cli := ipAddr("10.0.0.1")
				for i := range 16 {
					vnet.RefuseDials(srv)
					if i%2 == 0 {
						vnet.CloseConnections(srv)
					} else {
						vnet.ResetConnections(cli)
					}
					vnet.AllowDials(srv)
				}
			}()

			time.AfterFunc(time.Second, func() {
				_ = vnet.Close()
			})
			synctest.Wait()
			_ = vnet.Close()
			wg.Wait()
		})
	})
}
