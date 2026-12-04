package smtptest_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/smtptest"
)

func TestPipeListenerAddr(t *testing.T) {
	ln := smtptest.NewPipeListener()
	if a := ln.Addr(); a.Network() != "pipe" || a.String() != "localhost:0" {
		t.Fatalf("Addr = %s %q", a.Network(), a.String())
	}

	srv := smtptest.NewUnstartedServer()
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	if srv.Addr != "localhost:0" {
		t.Fatalf("Server.Addr = %q", srv.Addr)
	}
	if name := srv.ClientTLSConfig().ServerName; name != "localhost" {
		t.Fatalf("ClientTLSConfig().ServerName = %q", name)
	}
}

func TestPipeListenerHandoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := smtptest.NewPipeListener()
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
	cases := map[string]func(*smtptest.PipeListener, context.Context) error{
		"Accept": func(ln *smtptest.PipeListener, _ context.Context) error {
			_, err := ln.Accept()
			return err
		},
		"DialContext": func(ln *smtptest.PipeListener, ctx context.Context) error {
			_, err := ln.DialContext(ctx, "", "")
			return err
		},
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ln := smtptest.NewPipeListener()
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
		ln := smtptest.NewPipeListener()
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
