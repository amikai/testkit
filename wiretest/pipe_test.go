package wiretest_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestPipeListenerAddr(t *testing.T) {
	ln := wiretest.NewPipeListener()
	if a := ln.Addr(); a.Network() != "pipe" || a.String() != "localhost:0" {
		t.Fatalf("Addr = %s %q, want pipe \"localhost:0\"", a.Network(), a.String())
	}
}

func TestPipeListenerHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		defer ln.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				t.Error(err)
			}
			accepted <- c
		}()

		ctx, cancel := context.WithCancel(t.Context())
		cli, err := ln.DialContext(ctx, "tcp", "ignored:25")
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		srvConn := <-accepted
		defer srvConn.Close()

		cancel()
		_ = ln.Close()
		go func() { _, _ = srvConn.Write([]byte("ping")) }()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(cli, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("read after cancel and Close = (%q, %v), want ping", buf, err)
		}
	})
}

func TestPipeListenerCloseUnblocks(t *testing.T) {
	cases := map[string]func(*wiretest.PipeListener, context.Context) error{
		"Accept": func(ln *wiretest.PipeListener, _ context.Context) error {
			_, err := ln.Accept()
			return err
		},
		"DialContext": func(ln *wiretest.PipeListener, ctx context.Context) error {
			_, err := ln.DialContext(ctx, "", "")
			return err
		},
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ln := wiretest.NewPipeListener()
				done := make(chan error, 1)
				go func() { done <- call(ln, t.Context()) }()
				synctest.Wait()
				select {
				case err := <-done:
					t.Fatalf("returned %v before Close", err)
				default:
				}

				_ = ln.Close()
				if err := <-done; !errors.Is(err, net.ErrClosed) {
					t.Fatalf("pending call = %v, want net.ErrClosed", err)
				}
				_ = ln.Close()
				if err := call(ln, t.Context()); !errors.Is(err, net.ErrClosed) {
					t.Fatalf("call after Close = %v, want net.ErrClosed", err)
				}
			})
		})
	}
}

func TestPipeListenerDialContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		defer ln.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		if _, err := ln.DialContext(ctx, "", ""); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext = %v, want deadline exceeded", err)
		}
		if d := time.Since(start); d != 5*time.Second {
			t.Fatalf("DialContext returned after %v, want 5s", d)
		}

		accepted := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			accepted <- c
		}()
		synctest.Wait()
		canceled, cancelNow := context.WithCancel(t.Context())
		cancelNow()
		if _, err := ln.DialContext(canceled, "", ""); !errors.Is(err, context.Canceled) {
			t.Fatalf("DialContext with canceled ctx = %v", err)
		}
		synctest.Wait()
		select {
		case c := <-accepted:
			t.Fatalf("Accept returned %v for a canceled dial", c)
		default:
		}
	})
}

func TestPipeListenerConcurrentWritesAdvanceSynctestClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		defer ln.Close()
		ln.SetReadBufferSize(0)

		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				t.Error(err)
				return
			}
			accepted <- c
		}()

		cli, err := ln.DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		srv := <-accepted
		defer srv.Close()

		start := time.Now()
		if err := cli.SetWriteDeadline(start.Add(time.Second)); err != nil {
			t.Fatal(err)
		}

		err1 := make(chan error, 1)
		err2 := make(chan error, 1)
		go func() {
			_, err := cli.Write([]byte("first"))
			err1 <- err
		}()
		synctest.Wait()
		go func() {
			_, err := cli.Write([]byte("second"))
			err2 <- err
		}()

		if e1 := <-err1; !errors.Is(e1, os.ErrDeadlineExceeded) {
			t.Fatalf("writer 1 err = %v, want os.ErrDeadlineExceeded", e1)
		}
		if e2 := <-err2; !errors.Is(e2, os.ErrDeadlineExceeded) {
			t.Fatalf("writer 2 err = %v, want os.ErrDeadlineExceeded", e2)
		}
		if got := time.Since(start); got != time.Second {
			t.Fatalf("elapsed = %v, want 1s", got)
		}
	})
}

func TestPipeListenerCloseErrorPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		defer ln.Close()

		dialPair := func() (net.Conn, net.Conn) {
			accepted := make(chan net.Conn, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					t.Error(err)
					return
				}
				accepted <- c
			}()
			cli, err := ln.DialContext(t.Context(), "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			return <-accepted, cli
		}

		srv1, cli1 := dialPair()
		defer srv1.Close()
		_ = cli1.Close()
		if _, err := cli1.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after local Close = %v, want net.ErrClosed", err)
		}
		if _, err := cli1.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after local Close = %v, want net.ErrClosed", err)
		}

		srv2, cli2 := dialPair()
		defer cli2.Close()
		_ = cli2.SetWriteDeadline(time.Now().Add(-time.Second))
		_ = srv2.Close()
		if _, err := cli2.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Write after peer Close with expired deadline = %v, want io.ErrClosedPipe", err)
		}

		srv3, cli3 := dialPair()
		defer srv3.Close()
		defer cli3.Close()
		if err := srv3.(*wiretest.PipeConn).SetReadBufferSize(0); err != nil {
			t.Fatal(err)
		}

		assertPipeWriteTimeout := func(label string, err error) {
			t.Helper()
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("%s: err = %v, want os.ErrDeadlineExceeded", label, err)
			}
			var opErr *net.OpError
			if !errors.As(err, &opErr) || opErr.Op != "write" || opErr.Net != "pipe" || !opErr.Timeout() {
				t.Fatalf("%s: err = %#v, want *net.OpError{Op:write, Net:pipe, Timeout:true}", label, err)
			}
		}

		_ = cli3.SetWriteDeadline(time.Now().Add(-time.Second))
		_, err := cli3.Write([]byte("past"))
		assertPipeWriteTimeout("past deadline", err)

		_ = cli3.SetWriteDeadline(time.Now().Add(time.Second))
		err1 := make(chan error, 1)
		err2 := make(chan error, 1)
		go func() { _, e := cli3.Write([]byte("first")); err1 <- e }()
		synctest.Wait()
		go func() { _, e := cli3.Write([]byte("second")); err2 <- e }()
		assertPipeWriteTimeout("blocked in pipe", <-err1)
		assertPipeWriteTimeout("queued on turn", <-err2)
	})
}
