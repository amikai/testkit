package wiretest_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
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

func assertOpError(t *testing.T, err error, op string, wantErr error) {
	t.Helper()
	if !errors.Is(err, wantErr) {
		t.Fatalf("%s error = %v, want errors.Is(..., %v)", op, err, wantErr)
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != op || opErr.Net != "pipe" {
		t.Fatalf("%s error = %#v, want *net.OpError{Op:%q, Net:pipe}", op, err, op)
	}
}

func TestPipePairDirectAndComparability(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPipePair()
		defer srv.Close()
		defer cli.Close()

		for _, c := range []*wiretest.PipeConn{srv, cli} {
			if a := c.LocalAddr(); a.Network() != "pipe" || a.String() != "localhost:0" {
				t.Fatalf("LocalAddr = %s %q, want pipe \"localhost:0\"", a.Network(), a.String())
			}
			if a := c.RemoteAddr(); a.Network() != "pipe" || a.String() != "localhost:0" {
				t.Fatalf("RemoteAddr = %s %q, want pipe \"localhost:0\"", a.Network(), a.String())
			}
		}

		byNetConn := map[net.Conn]string{srv: "srv", cli: "cli"}
		byPipeConn := map[*wiretest.PipeConn]int{srv: 1, cli: 2}
		if byNetConn[srv] != "srv" || byNetConn[cli] != "cli" || byPipeConn[srv] != 1 || byPipeConn[cli] != 2 {
			t.Fatalf("map lookup failed: %v %v", byNetConn, byPipeConn)
		}

		if _, err := cli.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("ReadFull = (%q, %v), want ping", buf, err)
		}
	})
}

func TestPipeConnDefaultBufferAndSynchronousEcho(t *testing.T) {
	if wiretest.DefaultPipeBufferSize != 64<<10 {
		t.Fatalf("DefaultPipeBufferSize = %d, want %d", wiretest.DefaultPipeBufferSize, 64<<10)
	}

	t.Run("Default64KiBBackpressure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()

			payload := bytes.Repeat([]byte{'k'}, wiretest.DefaultPipeBufferSize+1)
			n, err := cli.Write(payload[:wiretest.DefaultPipeBufferSize])
			if err != nil || n != wiretest.DefaultPipeBufferSize {
				t.Fatalf("initial Write = (%d, %v), want (%d, nil)", n, err, wiretest.DefaultPipeBufferSize)
			}

			done := make(chan error, 1)
			go func() {
				wn, werr := cli.Write(payload[wiretest.DefaultPipeBufferSize:])
				if werr != nil || wn != 1 {
					done <- errors.New("unexpected tail write result")
					return
				}
				done <- cli.CloseWrite()
			}()
			synctest.Wait()
			select {
			case err := <-done:
				t.Fatalf("Write beyond DefaultPipeBufferSize returned early: %v", err)
			default:
			}

			one := make([]byte, 1)
			if _, err := io.ReadFull(srv, one); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			rest, err := io.ReadAll(srv)
			if err != nil {
				t.Fatal(err)
			}
			if got := append(one, rest...); !bytes.Equal(got, payload) {
				t.Fatalf("total read mismatch: got len %d, want %d", len(got), len(payload))
			}
		})
	})

	t.Run("SynchronousEchoWithMaxSegmentAndDelay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const delay = 5 * time.Millisecond
			ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
				MaxSegment: 7,
				Delay:      delay,
				Direction:  wiretest.DirBoth,
			})
			defer ln.Close()

			msg := []byte("0123456789abcdefghijk")
			srvDone := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvDone <- err
					return
				}
				defer c.Close()
				buf := make([]byte, 7)
				for echoed := 0; echoed < len(msg); {
					n, err := c.Read(buf)
					if err != nil {
						srvDone <- err
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						srvDone <- err
						return
					}
					echoed += n
				}
				srvDone <- nil
			}()

			cli, err := ln.DialContext(t.Context(), "pipe", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			start := time.Now()
			if _, err := cli.Write(msg); err != nil {
				t.Fatal(err)
			}
			echo := make([]byte, len(msg))
			if _, err := io.ReadFull(cli, echo); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(echo, msg) {
				t.Fatalf("echo = %q, want %q", echo, msg)
			}
			if err := <-srvDone; err != nil {
				t.Fatal(err)
			}
			if got, want := time.Since(start), 6*delay; got != want {
				t.Fatalf("elapsed = %v, want %v (3 inbound + 3 outbound segments)", got, want)
			}
		})
	})
}

func TestPipeConnSetReadBufferSize(t *testing.T) {
	t.Run("ZeroBufferBlocksUntilClose", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rconn, wconn := wiretest.NewPipePair()
			if err := rconn.SetReadBufferSize(0); err != nil {
				t.Fatal(err)
			}
			var readDone, writeDone atomic.Bool
			var readErr, writeErr error
			go func() {
				_, readErr = rconn.Read(make([]byte, 100))
				readDone.Store(true)
			}()
			go func() {
				_, writeErr = wconn.Write([]byte("a"))
				writeDone.Store(true)
			}()
			synctest.Wait()
			if readDone.Load() || writeDone.Load() {
				t.Fatalf("before Close: readDone=%v, writeDone=%v; want false", readDone.Load(), writeDone.Load())
			}
			_ = wconn.Close()
			synctest.Wait()
			if !readDone.Load() || !writeDone.Load() {
				t.Fatalf("after Close: readDone=%v, writeDone=%v; want true", readDone.Load(), writeDone.Load())
			}
			if readErr != io.EOF {
				t.Fatalf("readErr = %v, want io.EOF", readErr)
			}
			assertOpError(t, writeErr, "write", net.ErrClosed)
		})
	})

	t.Run("ShrinkPreservesBytesAndGrowWakes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rconn, wconn := wiretest.NewPipePair()
			defer rconn.Close()
			defer wconn.Close()

			if _, err := wconn.Write([]byte("0123456789")); err != nil {
				t.Fatal(err)
			}
			if err := rconn.SetReadBufferSize(3); err != nil {
				t.Fatal(err)
			}

			wDone := make(chan error, 1)
			go func() {
				_, err := wconn.Write([]byte("AB"))
				wDone <- err
			}()
			synctest.Wait()
			select {
			case err := <-wDone:
				t.Fatalf("write finished while buffer over shrunk limit: %v", err)
			default:
			}

			buf := make([]byte, 7)
			if _, err := io.ReadFull(rconn, buf); err != nil || string(buf) != "0123456" {
				t.Fatalf("first drain = (%q, %v), want 0123456", buf, err)
			}
			synctest.Wait()
			select {
			case err := <-wDone:
				t.Fatalf("write finished with 3 bytes still buffered at limit 3: %v", err)
			default:
			}

			two := make([]byte, 2)
			if _, err := io.ReadFull(rconn, two); err != nil || string(two) != "78" {
				t.Fatalf("second drain = (%q, %v), want 78", two, err)
			}
			if err := <-wDone; err != nil {
				t.Fatalf("write after draining below limit failed: %v", err)
			}

			rest := make([]byte, 3)
			if _, err := io.ReadFull(rconn, rest); err != nil || string(rest) != "9AB" {
				t.Fatalf("final drain = (%q, %v), want 9AB", rest, err)
			}

			if err := rconn.SetReadBufferSize(0); err != nil {
				t.Fatal(err)
			}
			wDone2 := make(chan error, 1)
			go func() {
				_, err := wconn.Write([]byte("grow"))
				wDone2 <- err
			}()
			synctest.Wait()
			select {
			case err := <-wDone2:
				t.Fatalf("write finished with 0 buffer: %v", err)
			default:
			}
			if err := rconn.SetReadBufferSize(4); err != nil {
				t.Fatal(err)
			}
			if err := <-wDone2; err != nil {
				t.Fatalf("write after growing buffer failed: %v", err)
			}
			gotGrow := make([]byte, 4)
			if _, err := io.ReadFull(rconn, gotGrow); err != nil || string(gotGrow) != "grow" {
				t.Fatalf("read grown = (%q, %v), want grow", gotGrow, err)
			}
		})
	})

	t.Run("NegativeSizeUnlimited", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rconn, wconn := wiretest.NewPipePair()
			defer rconn.Close()
			defer wconn.Close()
			if err := rconn.SetReadBufferSize(-1); err != nil {
				t.Fatal(err)
			}
			big := bytes.Repeat([]byte{'z'}, 2*wiretest.DefaultPipeBufferSize)
			n, err := wconn.Write(big)
			if err != nil || n != len(big) {
				t.Fatalf("unlimited Write = (%d, %v), want (%d, nil)", n, err, len(big))
			}
			_ = wconn.CloseWrite()
			got, err := io.ReadAll(rconn)
			if err != nil || !bytes.Equal(got, big) {
				t.Fatalf("ReadAll len=%d err=%v, want len=%d nil", len(got), err, len(big))
			}
		})
	})

	t.Run("ListenerSetReadBufferSizeAppliesToNewDials", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			defer ln.Close()

			dialPair := func() (net.Conn, net.Conn) {
				acc := make(chan net.Conn, 1)
				go func() {
					c, err := ln.Accept()
					if err != nil {
						t.Error(err)
						return
					}
					acc <- c
				}()
				cli, err := ln.DialContext(t.Context(), "pipe", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				return <-acc, cli
			}

			srvDefault, cliDefault := dialPair()
			defer srvDefault.Close()
			defer cliDefault.Close()

			ln.SetReadBufferSize(4)
			srvSmall, cliSmall := dialPair()
			defer srvSmall.Close()
			defer cliSmall.Close()

			if n, err := cliDefault.Write(bytes.Repeat([]byte{'d'}, 128)); err != nil || n != 128 {
				t.Fatalf("existing conn Write = (%d, %v), want (128, nil)", n, err)
			}

			wDone := make(chan error, 1)
			go func() {
				_, err := cliSmall.Write([]byte("12345"))
				wDone <- err
			}()
			synctest.Wait()
			select {
			case err := <-wDone:
				t.Fatalf("small-buffer conn write finished early: %v", err)
			default:
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(srvSmall, buf); err != nil || string(buf) != "12345" {
				t.Fatalf("srvSmall ReadFull = (%q, %v), want 12345", buf, err)
			}
			if err := <-wDone; err != nil {
				t.Fatal(err)
			}

			ln.SetReadBufferSize(-1)
			srvUnlim, cliUnlim := dialPair()
			defer srvUnlim.Close()
			defer cliUnlim.Close()
			big := bytes.Repeat([]byte{'u'}, wiretest.DefaultPipeBufferSize+1024)
			if n, err := cliUnlim.Write(big); err != nil || n != len(big) {
				t.Fatalf("unlimited listener conn Write = (%d, %v), want (%d, nil)", n, err, len(big))
			}
		})
	})
}

func TestPipeConnPartialWrite(t *testing.T) {
	for _, closer := range []struct {
		name  string
		close func(*wiretest.PipeConn) error
	}{
		{name: "Close", close: (*wiretest.PipeConn).Close},
		{name: "CloseRead", close: (*wiretest.PipeConn).CloseRead},
	} {
		t.Run("Peer"+closer.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const readSize = 5
				data := []byte("0123456789")
				rconn, wconn := wiretest.NewPipePair()
				defer rconn.Close()
				defer wconn.Close()
				if err := rconn.SetReadBufferSize(1); err != nil {
					t.Fatal(err)
				}
				go func() {
					got := make([]byte, readSize)
					if n, err := io.ReadFull(rconn, got); n != readSize || err != nil {
						t.Errorf("io.ReadFull = (%d, %v), want (%d, nil)", n, err, readSize)
					}
					if !bytes.Equal(got, data[:readSize]) {
						t.Errorf("read %q, want %q", got, data[:readSize])
					}
					synctest.Wait()
					_ = closer.close(rconn)
				}()
				n, err := wconn.Write(data)
				if n != readSize+1 {
					t.Fatalf("Write n = %d, want %d", n, readSize+1)
				}
				assertOpError(t, err, "write", io.ErrClosedPipe)
			})
		})
	}

	t.Run("LocalCloseWriteMidWrite", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rconn, wconn := wiretest.NewPipePair()
			defer rconn.Close()
			defer wconn.Close()
			if err := rconn.SetReadBufferSize(4); err != nil {
				t.Fatal(err)
			}

			type writeRes struct {
				n   int
				err error
			}
			resCh := make(chan writeRes, 1)
			go func() {
				n, err := wconn.Write([]byte("0123456789"))
				resCh <- writeRes{n: n, err: err}
			}()
			synctest.Wait()

			if err := wconn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			res := <-resCh
			if res.n != 4 {
				t.Fatalf("partial Write n = %d, want 4", res.n)
			}
			assertOpError(t, res.err, "write", net.ErrClosed)

			got, err := io.ReadAll(rconn)
			if err != nil || string(got) != "0123" {
				t.Fatalf("peer ReadAll after local CloseWrite = (%q, %v), want (\"0123\", nil)", got, err)
			}
		})
	})

	t.Run("DeadlineExceededMidWrite", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rconn, wconn := wiretest.NewPipePair()
			defer rconn.Close()
			defer wconn.Close()
			if err := rconn.SetReadBufferSize(4); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if err := wconn.SetWriteDeadline(start.Add(50 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			n, err := wconn.Write([]byte("0123456789"))
			if n != 4 {
				t.Fatalf("partial Write n = %d, want 4", n)
			}
			assertOpError(t, err, "write", os.ErrDeadlineExceeded)
			if got := time.Since(start); got != 50*time.Millisecond {
				t.Fatalf("elapsed = %v, want 50ms", got)
			}
		})
	})
}

func TestPipeConnHalfClose(t *testing.T) {
	t.Run("CloseWriteDrainsAndKeepsReverseOpen", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cli, srv := wiretest.NewPipePair()
			defer cli.Close()
			defer srv.Close()

			if _, err := cli.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			if err := cli.CloseWrite(); err != nil {
				t.Fatal(err)
			}

			buf := make([]byte, 5)
			if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "hello" {
				t.Fatalf("ReadFull = (%q, %v), want hello", buf, err)
			}
			n, err := srv.Read(make([]byte, 1))
			if n != 0 || err != io.EOF {
				t.Fatalf("Read after CloseWrite drain = (%d, %v), want (0, io.EOF) unwrapped", n, err)
			}

			_, werr := cli.Write([]byte("x"))
			assertOpError(t, werr, "write", net.ErrClosed)

			if _, err := srv.Write([]byte("reply")); err != nil {
				t.Fatalf("reverse Write failed: %v", err)
			}
			reply := make([]byte, 5)
			if _, err := io.ReadFull(cli, reply); err != nil || string(reply) != "reply" {
				t.Fatalf("reverse Read = (%q, %v), want reply", reply, err)
			}
		})
	})

	t.Run("CloseReadDiscardsAndWakesPeers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cli, srv := wiretest.NewPipePair()
			defer cli.Close()
			defer srv.Close()

			if err := cli.SetReadBufferSize(4); err != nil {
				t.Fatal(err)
			}
			if _, err := srv.Write([]byte("abcd")); err != nil {
				t.Fatal(err)
			}
			peerWriteErr := make(chan error, 1)
			go func() {
				_, err := srv.Write([]byte("ef"))
				peerWriteErr <- err
			}()
			synctest.Wait()

			if err := cli.CloseRead(); err != nil {
				t.Fatal(err)
			}
			assertOpError(t, <-peerWriteErr, "write", io.ErrClosedPipe)

			_, rerr := cli.Read(make([]byte, 4))
			assertOpError(t, rerr, "read", net.ErrClosed)

			if _, err := cli.Write([]byte("ok")); err != nil {
				t.Fatalf("local Write after CloseRead failed: %v", err)
			}
			out := make([]byte, 2)
			if _, err := io.ReadFull(srv, out); err != nil || string(out) != "ok" {
				t.Fatalf("peer Read = (%q, %v), want ok", out, err)
			}

			blockedReadErr := make(chan error, 1)
			go func() {
				_, err := srv.Read(make([]byte, 4))
				blockedReadErr <- err
			}()
			synctest.Wait()
			if err := srv.CloseRead(); err != nil {
				t.Fatal(err)
			}
			assertOpError(t, <-blockedReadErr, "read", net.ErrClosed)
		})
	})

	t.Run("IdempotentClose", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			a, b := wiretest.NewPipePair()
			for range 3 {
				if err := a.CloseRead(); err != nil {
					t.Fatal(err)
				}
				if err := a.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if err := a.Close(); err != nil {
					t.Fatal(err)
				}
				if err := b.Close(); err != nil {
					t.Fatal(err)
				}
				if err := b.CloseRead(); err != nil {
					t.Fatal(err)
				}
				if err := b.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
		})
	})
}

type pipeDeadlineCase struct {
	what         string
	block        func() error
	unblock      func()
	setDeadline  func(d time.Duration)
	clear        func()
	expiredErr   error
	checkUnblock func(t *testing.T, err error, blocked bool)
}

func runPipeDeadlineMatrix(t *testing.T, setup func() pipeDeadlineCase) {
	t.Run("no deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := setup()
			tc.unblock()
			synctest.Wait()
			tc.checkUnblock(t, tc.block(), false)
		})
	})
	t.Run("unblock before setdeadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := setup()
			tc.unblock()
			synctest.Wait()
			tc.setDeadline(5 * time.Second)
			tc.checkUnblock(t, tc.block(), false)
		})
	})
	t.Run("unblock after blocking", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := setup()
			tc.setDeadline(5 * time.Second)
			var done atomic.Bool
			var gotErr error
			go func() {
				gotErr = tc.block()
				done.Store(true)
			}()
			synctest.Wait()
			if done.Load() {
				t.Fatalf("%s: returned before unblocking", tc.what)
			}
			tc.unblock()
			synctest.Wait()
			if !done.Load() {
				t.Fatalf("%s: did not return after unblocking", tc.what)
			}
			tc.checkUnblock(t, gotErr, true)
		})
	})
	t.Run("deadline expires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := setup()
			start := time.Now()
			const delay = 5 * time.Second
			tc.setDeadline(delay)
			var done atomic.Bool
			go func() {
				if err := tc.block(); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("%s: %v, want os.ErrDeadlineExceeded", tc.what, err)
				}
				if got := time.Since(start); got != delay {
					t.Errorf("%s: elapsed %v, want %v", tc.what, got, delay)
				}
				done.Store(true)
			}()
			synctest.Wait()
			if done.Load() {
				t.Fatalf("%s: returned before deadline", tc.what)
			}
			time.Sleep(delay)
			synctest.Wait()
			if !done.Load() {
				t.Fatalf("%s: did not return after deadline", tc.what)
			}
		})
	})
	t.Run("deadline already expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := setup()
			tc.setDeadline(-time.Second)
			tc.unblock()
			synctest.Wait()
			want := tc.expiredErr
			if want == nil {
				want = os.ErrDeadlineExceeded
			}
			if err := tc.block(); !errors.Is(err, want) {
				t.Fatalf("%s: %v, want %v", tc.what, err, want)
			}
		})
	})
	t.Run("reduce deadline after blocking", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := setup()
			tc.setDeadline(5 * time.Second)
			var done atomic.Bool
			go func() {
				if err := tc.block(); !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("%s: %v, want os.ErrDeadlineExceeded", tc.what, err)
				}
				done.Store(true)
			}()
			synctest.Wait()
			if done.Load() {
				t.Fatalf("%s: returned before reducing deadline", tc.what)
			}
			tc.setDeadline(-time.Second)
			synctest.Wait()
			if !done.Load() {
				t.Fatalf("%s: did not return after reducing deadline", tc.what)
			}
		})
	})
	t.Run("extend and clear deadline after blocking", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := setup()
			tc.setDeadline(1 * time.Second)
			var done atomic.Bool
			var gotErr error
			go func() {
				gotErr = tc.block()
				done.Store(true)
			}()
			synctest.Wait()
			tc.setDeadline(5 * time.Second)
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if done.Load() {
				t.Fatalf("%s: returned at old deadline after extension", tc.what)
			}
			tc.clear()
			time.Sleep(5 * time.Second)
			synctest.Wait()
			if done.Load() {
				t.Fatalf("%s: returned after clearing deadline", tc.what)
			}
			tc.unblock()
			synctest.Wait()
			if !done.Load() {
				t.Fatalf("%s: did not return after unblocking", tc.what)
			}
			tc.checkUnblock(t, gotErr, true)
		})
	})
}

func TestPipeConnReadDeadline(t *testing.T) {
	for _, unblock := range []struct {
		name  string
		fn    func(*wiretest.PipeConn)
		check func(t *testing.T, n int, buf []byte, err error)
	}{
		{
			name: "Write",
			fn:   func(c *wiretest.PipeConn) { _, _ = c.Write([]byte("x")) },
			check: func(t *testing.T, n int, buf []byte, err error) {
				t.Helper()
				if err != nil || n != 1 || string(buf[:n]) != "x" {
					t.Fatalf("Read() = (%d, %q, %v), want (1, \"x\", nil)", n, buf[:n], err)
				}
			},
		},
		{
			name: "Close",
			fn:   func(c *wiretest.PipeConn) { _ = c.Close() },
			check: func(t *testing.T, n int, _ []byte, err error) {
				t.Helper()
				if n != 0 || err != io.EOF {
					t.Fatalf("Read() = (%d, %v), want (0, io.EOF)", n, err)
				}
			},
		},
		{
			name: "CloseWrite",
			fn:   func(c *wiretest.PipeConn) { _ = c.CloseWrite() },
			check: func(t *testing.T, n int, _ []byte, err error) {
				t.Helper()
				if n != 0 || err != io.EOF {
					t.Fatalf("Read() = (%d, %v), want (0, io.EOF)", n, err)
				}
			},
		},
	} {
		for _, setter := range []struct {
			name string
			fn   func(*wiretest.PipeConn, time.Time) error
		}{
			{name: "SetDeadline", fn: (*wiretest.PipeConn).SetDeadline},
			{name: "SetReadDeadline", fn: (*wiretest.PipeConn).SetReadDeadline},
		} {
			t.Run(unblock.name+"/"+setter.name, func(t *testing.T) {
				runPipeDeadlineMatrix(t, func() pipeDeadlineCase {
					rconn, wconn := wiretest.NewPipePair()
					var (
						readN   int
						readBuf = make([]byte, 1)
					)
					return pipeDeadlineCase{
						what: "Read()",
						block: func() error {
							var err error
							readN, err = rconn.Read(readBuf)
							return err
						},
						unblock:      func() { unblock.fn(wconn) },
						setDeadline:  func(d time.Duration) { _ = setter.fn(rconn, time.Now().Add(d)) },
						clear:        func() { _ = setter.fn(rconn, time.Time{}) },
						checkUnblock: func(t *testing.T, err error, _ bool) { unblock.check(t, readN, readBuf, err) },
					}
				})
			})
		}
	}
}

func TestPipeConnWriteDeadline(t *testing.T) {
	for _, unblock := range []struct {
		name       string
		fn         func(c *wiretest.PipeConn, drained chan []byte)
		expiredErr error
		check      func(t *testing.T, n int, err error, drained chan []byte, blocked bool)
	}{
		{
			name: "Read",
			fn: func(c *wiretest.PipeConn, drained chan []byte) {
				b, _ := io.ReadAll(c)
				drained <- b
			},
			check: func(t *testing.T, n int, err error, drained chan []byte, _ bool) {
				t.Helper()
				if err != nil || n != 4 {
					t.Fatalf("Write() = (%d, %v), want (4, nil)", n, err)
				}
				if got := <-drained; string(got) != "1234" {
					t.Fatalf("peer drained %q, want \"1234\"", got)
				}
			},
		},
		{
			name:       "Close",
			fn:         func(c *wiretest.PipeConn, _ chan []byte) { _ = c.Close() },
			expiredErr: io.ErrClosedPipe,
			check: func(t *testing.T, n int, err error, _ chan []byte, blocked bool) {
				t.Helper()
				wantN := 0
				if blocked {
					wantN = 1
				}
				if n != wantN {
					t.Fatalf("Write() n = %d, want %d (blocked=%v)", n, wantN, blocked)
				}
				assertOpError(t, err, "write", io.ErrClosedPipe)
			},
		},
		{
			name:       "CloseRead",
			fn:         func(c *wiretest.PipeConn, _ chan []byte) { _ = c.CloseRead() },
			expiredErr: io.ErrClosedPipe,
			check: func(t *testing.T, n int, err error, _ chan []byte, blocked bool) {
				t.Helper()
				wantN := 0
				if blocked {
					wantN = 1
				}
				if n != wantN {
					t.Fatalf("Write() n = %d, want %d (blocked=%v)", n, wantN, blocked)
				}
				assertOpError(t, err, "write", io.ErrClosedPipe)
			},
		},
	} {
		for _, setter := range []struct {
			name string
			fn   func(*wiretest.PipeConn, time.Time) error
		}{
			{name: "SetDeadline", fn: (*wiretest.PipeConn).SetDeadline},
			{name: "SetWriteDeadline", fn: (*wiretest.PipeConn).SetWriteDeadline},
		} {
			t.Run(unblock.name+"/"+setter.name, func(t *testing.T) {
				runPipeDeadlineMatrix(t, func() pipeDeadlineCase {
					rconn, wconn := wiretest.NewPipePair()
					_ = rconn.SetReadBufferSize(1)
					drained := make(chan []byte, 1)
					var wroteN int
					return pipeDeadlineCase{
						what: "Write()",
						block: func() error {
							var err error
							wroteN, err = wconn.Write([]byte("1234"))
							_ = wconn.Close()
							return err
						},
						unblock:      func() { go unblock.fn(rconn, drained) },
						setDeadline:  func(d time.Duration) { _ = setter.fn(wconn, time.Now().Add(d)) },
						clear:        func() { _ = setter.fn(wconn, time.Time{}) },
						expiredErr:   unblock.expiredErr,
						checkUnblock: func(t *testing.T, err error, blocked bool) { unblock.check(t, wroteN, err, drained, blocked) },
					}
				})
			})
		}
	}
}

func TestPipeConnConcurrentSetDeadlineConsistent(t *testing.T) {
	for range 16 {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()
			if err := srv.SetReadBufferSize(0); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			d1 := start.Add(1 * time.Second)
			d2 := start.Add(5 * time.Second)
			done := make(chan struct{}, 2)
			go func() {
				_ = cli.SetDeadline(d1)
				done <- struct{}{}
			}()
			go func() {
				_ = cli.SetDeadline(d2)
				done <- struct{}{}
			}()
			<-done
			<-done

			readElapsed := make(chan time.Duration, 1)
			writeElapsed := make(chan time.Duration, 1)
			go func() {
				_, err := cli.Read(make([]byte, 1))
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("Read err = %v, want os.ErrDeadlineExceeded", err)
				}
				readElapsed <- time.Since(start)
			}()
			go func() {
				_, err := cli.Write([]byte("x"))
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("Write err = %v, want os.ErrDeadlineExceeded", err)
				}
				writeElapsed <- time.Since(start)
			}()
			re, we := <-readElapsed, <-writeElapsed
			if re != we || (re != 1*time.Second && re != 5*time.Second) {
				t.Fatalf("mismatched concurrent SetDeadline result: read=%v write=%v", re, we)
			}
		})
	}
}

func TestPipeConnConcurrentReadAndLargeWrite(t *testing.T) {
	t.Run("ConcurrentReadersLossless", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rconn, wconn := wiretest.NewPipePair()
			defer rconn.Close()
			defer wconn.Close()

			const readers = 3
			results := make([]chan string, readers)
			for i := range readers {
				results[i] = make(chan string, 1)
				go func(idx int) {
					buf := make([]byte, 3)
					n, err := rconn.Read(buf)
					if err != nil {
						t.Errorf("reader %d: %v", idx, err)
					}
					results[idx] <- string(buf[:n])
				}(i)
				synctest.Wait()
			}

			for _, chunk := range []string{"aaa", "bbb", "ccc"} {
				if _, err := wconn.Write([]byte(chunk)); err != nil {
					t.Fatal(err)
				}
			}
			seen := make(map[string]int, readers)
			for i := range readers {
				seen[<-results[i]]++
			}
			for _, want := range []string{"aaa", "bbb", "ccc"} {
				if seen[want] != 1 {
					t.Fatalf("readers got %v, want one each of aaa/bbb/ccc", seen)
				}
			}
		})
	})

	t.Run("ConcurrentLargeWritesNoInterleaving", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rconn, wconn := wiretest.NewPipePair()
			defer rconn.Close()
			defer wconn.Close()
			if err := rconn.SetReadBufferSize(64); err != nil {
				t.Fatal(err)
			}

			const (
				writers   = 3
				chunkSize = 1000
			)
			errs := make([]chan error, writers)
			for i := range writers {
				errs[i] = make(chan error, 1)
				payload := bytes.Repeat([]byte{byte('A' + i)}, chunkSize)
				go func(p []byte) {
					_, err := wconn.Write(p)
					errs[i] <- err
				}(payload)
				synctest.Wait()
			}

			got := make([]byte, writers*chunkSize)
			if _, err := io.ReadFull(rconn, got); err != nil {
				t.Fatal(err)
			}
			seen := make(map[byte]int, writers)
			for i := range writers {
				if err := <-errs[i]; err != nil {
					t.Fatalf("writer %d: %v", i, err)
				}
				part := got[i*chunkSize : (i+1)*chunkSize]
				b := part[0]
				if !bytes.Equal(part, bytes.Repeat([]byte{b}, chunkSize)) {
					t.Fatalf("segment %d interleaved or corrupted", i)
				}
				seen[b]++
			}
			for i := range writers {
				if seen[byte('A'+i)] != 1 {
					t.Fatalf("segments seen = %v, want one each of A/B/C", seen)
				}
			}
		})
	})
}

func TestPipeConnZeroLengthReadWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rconn, wconn := wiretest.NewPipePair()
		defer rconn.Close()
		defer wconn.Close()
		if err := rconn.SetReadBufferSize(0); err != nil {
			t.Fatal(err)
		}

		if n, err := wconn.Write(nil); n != 0 || err != nil {
			t.Fatalf("Write(nil) with zero buffer = (%d, %v), want (0, nil)", n, err)
		}

		readDone := make(chan error, 1)
		go func() {
			n, err := rconn.Read(nil)
			if n != 0 {
				t.Errorf("Read(nil) n = %d, want 0", n)
			}
			readDone <- err
		}()
		synctest.Wait()
		select {
		case err := <-readDone:
			t.Fatalf("Read(nil) on empty open pipe returned early: %v", err)
		default:
		}

		if err := rconn.SetReadBufferSize(4); err != nil {
			t.Fatal(err)
		}
		if _, err := wconn.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		if err := <-readDone; err != nil {
			t.Fatalf("Read(nil) after peer write = %v, want nil", err)
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(rconn, buf); err != nil || string(buf) != "hi" {
			t.Fatalf("Read(nil) consumed data: got (%q, %v)", buf, err)
		}

		_ = wconn.SetWriteDeadline(time.Now().Add(-time.Second))
		_, wdlErr := wconn.Write(nil)
		assertOpError(t, wdlErr, "write", os.ErrDeadlineExceeded)
		_ = wconn.SetWriteDeadline(time.Time{})

		_ = rconn.SetReadDeadline(time.Now().Add(-time.Second))
		_, rdlErr := rconn.Read(nil)
		assertOpError(t, rdlErr, "read", os.ErrDeadlineExceeded)
		_ = rconn.SetReadDeadline(time.Time{})

		_ = wconn.CloseWrite()
		_, wClosedErr := wconn.Write(nil)
		assertOpError(t, wClosedErr, "write", net.ErrClosed)
		if n, err := rconn.Read(nil); n != 0 || err != io.EOF {
			t.Fatalf("Read(nil) after peer CloseWrite = (%d, %v), want (0, io.EOF)", n, err)
		}

		_ = rconn.CloseRead()
		_, rClosedErr := rconn.Read(nil)
		assertOpError(t, rClosedErr, "read", net.ErrClosed)

		a, b := wiretest.NewPipePair()
		defer a.Close()
		defer b.Close()
		_ = b.CloseRead()
		_, pErr := a.Write(nil)
		assertOpError(t, pErr, "write", io.ErrClosedPipe)

		c, d := wiretest.NewPipePair()
		defer c.Close()
		defer d.Close()
		_ = c.CloseWrite()
		_ = d.CloseRead()
		_, localWinsErr := c.Write(nil)
		assertOpError(t, localWinsErr, "write", net.ErrClosed)
	})
}

func TestFaultConnHalfCloseAndBufferSize(t *testing.T) {
	t.Run("CloseReadClearsStagedAndInterruptsDelay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()
			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				Delay:      100 * time.Millisecond,
				MaxSegment: 4,
				Direction:  wiretest.DirInbound,
			})
			defer fc.Close()

			if _, err := peer.Write([]byte("staged12")); err != nil {
				t.Fatal(err)
			}
			_ = fc.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			if _, err := fc.Read(make([]byte, 8)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("initial Read = %v, want os.ErrDeadlineExceeded", err)
			}
			_ = fc.SetReadDeadline(time.Time{})

			if err := fc.CloseRead(); err != nil {
				t.Fatal(err)
			}
			if _, err := fc.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read after CloseRead = %v, want net.ErrClosed (must not deliver staged)", err)
			}

			if _, err := fc.Write([]byte("out")); err != nil {
				t.Fatalf("Write after CloseRead failed: %v", err)
			}
			got := make([]byte, 3)
			if _, err := io.ReadFull(peer, got); err != nil || string(got) != "out" {
				t.Fatalf("peer Read = (%q, %v), want out", got, err)
			}
			_, pwErr := peer.Write([]byte("more"))
			assertOpError(t, pwErr, "write", io.ErrClosedPipe)
		})
	})

	t.Run("SetReadBufferSizeForwardsBackpressure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()
			fc := wiretest.WrapConn(local, wiretest.StreamFault{})
			defer fc.Close()

			if err := fc.SetReadBufferSize(3); err != nil {
				t.Fatal(err)
			}
			wDone := make(chan error, 1)
			go func() {
				_, err := peer.Write([]byte("hello"))
				wDone <- err
			}()
			synctest.Wait()
			select {
			case err := <-wDone:
				t.Fatalf("peer write finished early despite FaultConn SetReadBufferSize(3): %v", err)
			default:
			}
			buf := make([]byte, 5)
			if _, err := io.ReadFull(fc, buf); err != nil || string(buf) != "hello" {
				t.Fatalf("fc ReadFull = (%q, %v), want hello", buf, err)
			}
			if err := <-wDone; err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("CloseReadInterruptsBlockedDelayWait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()
			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				Delay:     time.Second,
				Direction: wiretest.DirInbound,
			})
			defer fc.Close()

			if _, err := peer.Write([]byte("wait")); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			rErr := make(chan error, 1)
			go func() {
				_, err := fc.Read(make([]byte, 4))
				rErr <- err
			}()
			synctest.Wait()
			if err := fc.CloseRead(); err != nil {
				t.Fatal(err)
			}
			if err := <-rErr; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("blocked Read after CloseRead = %v, want net.ErrClosed", err)
			}
			if d := time.Since(start); d != 0 {
				t.Fatalf("CloseRead took %v to wake Read, want 0", d)
			}
		})
	})

	t.Run("CloseWriteInterruptsDelayAndPeerDrains", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()
			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				Delay:     time.Second,
				Direction: wiretest.DirOutbound,
			})
			defer fc.Close()

			if err := fc.SetReadBufferSize(16); err != nil {
				t.Fatal(err)
			}
			wErr := make(chan error, 1)
			go func() {
				_, err := fc.Write([]byte("first"))
				if err == nil {
					_, err = fc.Write([]byte("second"))
				}
				wErr <- err
			}()
			time.Sleep(time.Second)
			synctest.Wait()
			closeAt := time.Now()
			if err := fc.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if err := <-wErr; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("delayed Write after CloseWrite = %v, want net.ErrClosed", err)
			}
			if d := time.Since(closeAt); d != 0 {
				t.Fatalf("CloseWrite took %v to wake delayed Write, want 0", d)
			}

			drained, err := io.ReadAll(peer)
			if err != nil || string(drained) != "first" {
				t.Fatalf("peer ReadAll = (%q, %v), want first", drained, err)
			}

			if _, err := peer.Write([]byte("in")); err != nil {
				t.Fatalf("peer Write after fc.CloseWrite = %v", err)
			}
			buf := make([]byte, 2)
			if _, err := io.ReadFull(fc, buf); err != nil || string(buf) != "in" {
				t.Fatalf("fc Read after CloseWrite = (%q, %v), want in", buf, err)
			}
		})
	})

	t.Run("ErrUnsupportedOnNetPipePreservesState", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := net.Pipe()
			defer peer.Close()
			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				Delay:     50 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})
			defer fc.Close()

			go func() { _, _ = peer.Write([]byte("keep")) }()
			_ = fc.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
			if _, err := fc.Read(make([]byte, 4)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("initial Read = %v, want os.ErrDeadlineExceeded", err)
			}
			_ = fc.SetReadDeadline(time.Time{})

			if err := fc.CloseRead(); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("CloseRead on net.Pipe = %v, want ErrUnsupported", err)
			}
			if err := fc.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("CloseWrite on net.Pipe = %v, want ErrUnsupported", err)
			}
			if err := fc.SetReadBufferSize(16); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("SetReadBufferSize on net.Pipe = %v, want ErrUnsupported", err)
			}

			got := make([]byte, 4)
			if _, err := io.ReadFull(fc, got); err != nil || string(got) != "keep" {
				t.Fatalf("Read after ErrUnsupported = (%q, %v), want keep", got, err)
			}
			pRead := make(chan string, 1)
			go func() {
				b := make([]byte, 2)
				n, _ := peer.Read(b)
				pRead <- string(b[:n])
			}()
			if _, err := fc.Write([]byte("ok")); err != nil {
				t.Fatalf("Write after ErrUnsupported = %v", err)
			}
			if s := <-pRead; s != "ok" {
				t.Fatalf("peer read = %q, want ok", s)
			}
		})
	})

	t.Run("NestedFaultConnErrUnsupportedPreservesState", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := net.Pipe()
			defer peer.Close()
			inner := wiretest.WrapConn(local, wiretest.StreamFault{})
			outer := wiretest.WrapConn(inner, wiretest.StreamFault{
				Delay:     50 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})
			defer outer.Close()

			go func() { _, _ = peer.Write([]byte("nest")) }()
			_ = outer.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
			if _, err := outer.Read(make([]byte, 4)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("initial Read = %v, want os.ErrDeadlineExceeded", err)
			}
			_ = outer.SetReadDeadline(time.Time{})

			if err := outer.CloseRead(); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("nested CloseRead = %v, want ErrUnsupported", err)
			}
			if err := outer.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("nested CloseWrite = %v, want ErrUnsupported", err)
			}
			if err := outer.SetReadBufferSize(16); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("nested SetReadBufferSize = %v, want ErrUnsupported", err)
			}
			if err := outer.Reset(); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("nested Reset = %v, want ErrUnsupported", err)
			}

			got := make([]byte, 4)
			if _, err := io.ReadFull(outer, got); err != nil || string(got) != "nest" {
				t.Fatalf("Read after nested ErrUnsupported = (%q, %v), want nest", got, err)
			}
			pRead := make(chan string, 1)
			go func() {
				b := make([]byte, 2)
				n, _ := peer.Read(b)
				pRead <- string(b[:n])
			}()
			if _, err := outer.Write([]byte("ok")); err != nil {
				t.Fatalf("Write after nested ErrUnsupported = %v", err)
			}
			if s := <-pRead; s != "ok" {
				t.Fatalf("peer read = %q, want ok", s)
			}
		})
	})

	t.Run("ErrDisconnectedPrecedenceOverHalfClose", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()
			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				DisconnectAfterBytes: 3,
				Direction:            wiretest.DirOutbound,
			})
			defer fc.Close()

			if err := fc.CloseRead(); err != nil {
				t.Fatal(err)
			}
			n, err := fc.Write([]byte("abcdef"))
			if n != 3 || !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("Write = (%d, %v), want (3, ErrDisconnected)", n, err)
			}
			if err := fc.CloseRead(); err != nil {
				t.Fatalf("idempotent CloseRead after disconnect = %v", err)
			}
			if err := fc.CloseWrite(); err != nil {
				t.Fatalf("idempotent CloseWrite after disconnect = %v", err)
			}
			if _, err := fc.Read(make([]byte, 1)); !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("Read after disconnect = %v, want ErrDisconnected", err)
			}
			if _, err := fc.Write([]byte("x")); !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("Write after disconnect = %v, want ErrDisconnected", err)
			}
		})
	})
}

func TestResetAfterCloseKeepsUnreadPeerData(t *testing.T) {
	type resetConn interface {
		net.Conn
		Reset() error
	}
	for _, tc := range []struct {
		name string
		wrap func(*wiretest.PipeConn) resetConn
	}{
		{"PipeConn", func(c *wiretest.PipeConn) resetConn { return c }},
		{"FaultConn", func(c *wiretest.PipeConn) resetConn { return wiretest.WrapConn(c, wiretest.StreamFault{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pipe, cli := wiretest.NewPipePair()
			defer cli.Close()
			srv := tc.wrap(pipe)
			if _, err := srv.Write([]byte("bye")); err != nil {
				t.Fatal(err)
			}
			if err := srv.Close(); err != nil {
				t.Fatal(err)
			}
			if err := srv.Reset(); err != nil {
				t.Fatalf("Reset after Close: %v", err)
			}
			if got, err := io.ReadAll(cli); err != nil || string(got) != "bye" {
				t.Fatalf("peer read (%q, %v), want (\"bye\", nil)", got, err)
			}
		})
	}
}

func TestPipeConnReset(t *testing.T) {
	t.Run("DiscardsUnreadBufferAndReturnsECONNRESET", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()

			if _, err := srv.Write([]byte("buffered-data")); err != nil {
				t.Fatal(err)
			}
			if err := srv.Reset(); err != nil {
				t.Fatalf("Reset: %v", err)
			}
			// Idempotent Reset and Close after Reset preserve peer RST.
			if err := srv.Reset(); err != nil {
				t.Fatalf("second Reset: %v", err)
			}
			if err := srv.Close(); err != nil {
				t.Fatalf("Close after Reset: %v", err)
			}

			// Local side sees net.ErrClosed.
			_, err := srv.Read(make([]byte, 8))
			assertOpError(t, err, "read", net.ErrClosed)
			_, err = srv.Write([]byte("x"))
			assertOpError(t, err, "write", net.ErrClosed)

			// Peer loses unread buffered bytes and sees syscall.ECONNRESET.
			n, err := cli.Read(make([]byte, 32))
			if n != 0 {
				t.Fatalf("peer Read n = %d, want 0", n)
			}
			assertOpError(t, err, "read", syscall.ECONNRESET)

			// Zero-length Read and Write on peer also observe syscall.ECONNRESET.
			_, err = cli.Read(nil)
			assertOpError(t, err, "read", syscall.ECONNRESET)
			_, err = cli.Write(nil)
			assertOpError(t, err, "write", syscall.ECONNRESET)
			_, err = cli.Write([]byte("hello"))
			assertOpError(t, err, "write", syscall.ECONNRESET)

			// Local Close on peer takes precedence over peer RST.
			_ = cli.Close()
			_, err = cli.Read(make([]byte, 8))
			assertOpError(t, err, "read", net.ErrClosed)
			_, err = cli.Write([]byte("x"))
			assertOpError(t, err, "write", net.ErrClosed)
		})
	})

	t.Run("WakesBlockedPeerReadAndWrite", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()

			if err := srv.SetReadBufferSize(4); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.Write([]byte("1234")); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			readErrCh := make(chan error, 1)
			writeErrCh := make(chan error, 1)
			go func() {
				_, err := cli.Read(make([]byte, 8))
				readErrCh <- err
			}()
			go func() {
				_, err := cli.Write([]byte("blocked"))
				writeErrCh <- err
			}()
			synctest.Wait()

			if err := srv.Reset(); err != nil {
				t.Fatalf("Reset: %v", err)
			}
			assertOpError(t, <-readErrCh, "read", syscall.ECONNRESET)
			assertOpError(t, <-writeErrCh, "write", syscall.ECONNRESET)
			if got := time.Since(start); got != 0 {
				t.Fatalf("Reset woke peer after %v, want 0", got)
			}
		})
	})

	t.Run("ResetAfterCloseWriteAbortsBufferedData", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()

			if _, err := srv.Write([]byte("tail")); err != nil {
				t.Fatal(err)
			}
			if err := srv.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if err := srv.Reset(); err != nil {
				t.Fatal(err)
			}
			n, err := cli.Read(make([]byte, 8))
			if n != 0 {
				t.Fatalf("Read after CloseWrite+Reset n = %d, want 0", n)
			}
			assertOpError(t, err, "read", syscall.ECONNRESET)
		})
	})

	t.Run("AtomicBothDirectionsOnPeerWake", func(t *testing.T) {
		for range 32 {
			synctest.Test(t, func(t *testing.T) {
				srv, cli := wiretest.NewPipePair()
				defer srv.Close()
				defer cli.Close()

				if err := srv.SetReadBufferSize(4); err != nil {
					t.Fatal(err)
				}
				if _, err := srv.Write([]byte("stale-data")); err != nil {
					t.Fatal(err)
				}
				if _, err := cli.Write([]byte("1234")); err != nil {
					t.Fatal(err)
				}

				readAfterWriteCh := make(chan struct {
					n   int
					err error
				}, 1)
				go func() {
					_, werr := cli.Write([]byte("blocked"))
					if !errors.Is(werr, syscall.ECONNRESET) {
						t.Errorf("blocked peer Write err = %v, want %v", werr, syscall.ECONNRESET)
					}
					n, rerr := cli.Read(make([]byte, 16))
					readAfterWriteCh <- struct {
						n   int
						err error
					}{n, rerr}
				}()
				synctest.Wait()

				if err := srv.Reset(); err != nil {
					t.Fatalf("Reset: %v", err)
				}
				res := <-readAfterWriteCh
				if res.n != 0 {
					t.Fatalf("peer Read immediately after RST write wake got %d stale bytes", res.n)
				}
				assertOpError(t, res.err, "read", syscall.ECONNRESET)
			})
		}
	})

	t.Run("DeadlinePriority", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()

			past := time.Now().Add(-time.Second)
			_ = cli.SetDeadline(past)
			_ = srv.Reset()

			// Read prioritizes expired local deadline over peer reset.
			_, err := cli.Read(make([]byte, 4))
			assertOpError(t, err, "read", os.ErrDeadlineExceeded)
			// Write prioritizes peer reset over expired local deadline.
			_, err = cli.Write([]byte("x"))
			assertOpError(t, err, "write", syscall.ECONNRESET)
		})
	})

	t.Run("ConcurrentResetRace", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			if err := srv.SetReadBufferSize(16); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			wg.Add(4)
			go func() {
				defer wg.Done()
				for range 10 {
					if _, err := srv.Write([]byte("abcdef")); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 8)
				for {
					if _, err := cli.Read(buf); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				for range 10 {
					if _, err := cli.Write([]byte("0123456789")); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				_ = srv.Reset()
				_ = srv.Close()
			}()
			wg.Wait()
			_ = cli.Close()
		})
	})
}

func TestFaultConnReset(t *testing.T) {
	t.Run("ForwardResetAndWakeLocalDelay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()

			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				Delay:     5 * time.Second,
				Direction: wiretest.DirOutbound,
			})

			if _, err := local.Write([]byte("unread")); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			writeErrCh := make(chan error, 1)
			go func() {
				_, err := fc.Write([]byte("delayed"))
				writeErrCh <- err
			}()
			synctest.Wait()

			if err := fc.Reset(); err != nil {
				t.Fatalf("fc.Reset: %v", err)
			}
			if err := <-writeErrCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("local delayed Write err = %v, want net.ErrClosed", err)
			}
			if got := time.Since(start); got != 0 {
				t.Fatalf("Reset woke local Write after %v, want 0", got)
			}
			// Idempotent Close after Reset does not undo peer RST.
			if err := fc.Close(); err != nil {
				t.Fatalf("fc.Close after Reset: %v", err)
			}

			n, err := peer.Read(make([]byte, 16))
			if n != 0 {
				t.Fatalf("peer Read n = %d, want 0", n)
			}
			assertOpError(t, err, "read", syscall.ECONNRESET)
			_, err = peer.Write([]byte("x"))
			assertOpError(t, err, "write", syscall.ECONNRESET)
		})
	})

	t.Run("ResetOnDisconnectTriggersECONNRESET", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()

			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				DisconnectAfterBytes: 5,
				ResetOnDisconnect:    true,
				Direction:            wiretest.DirOutbound,
			})
			defer fc.Close()

			if _, err := fc.Write([]byte("abc")); err != nil {
				t.Fatalf("first Write: %v", err)
			}
			got := make([]byte, 3)
			if _, err := io.ReadFull(peer, got); err != nil || string(got) != "abc" {
				t.Fatalf("peer first read = (%q, %v), want abc", got, err)
			}

			// Remaining 2 bytes hit DisconnectAfterBytes=5 and trigger Reset.
			n, err := fc.Write([]byte("defg"))
			if n != 2 || !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("second Write = (%d, %v), want (2, ErrDisconnected)", n, err)
			}
			// Peer sees syscall.ECONNRESET instead of draining "de"+io.EOF.
			rn, rerr := peer.Read(make([]byte, 8))
			if rn != 0 {
				t.Fatalf("peer Read after ResetOnDisconnect n = %d, want 0", rn)
			}
			assertOpError(t, rerr, "read", syscall.ECONNRESET)
		})
	})

	t.Run("ResetOnDisconnectWinsOverConcurrentClose", func(t *testing.T) {
		for range 32 {
			synctest.Test(t, func(t *testing.T) {
				peer, local := wiretest.NewPipePair()
				defer peer.Close()

				fc := wiretest.WrapConn(local, wiretest.StreamFault{
					DisconnectAfterBytes: 4,
					ResetOnDisconnect:    true,
					Direction:            wiretest.DirOutbound,
				})

				readDone := make(chan struct{})
				go func() {
					defer close(readDone)
					if _, err := fc.Read(make([]byte, 4)); errors.Is(err, wiretest.ErrDisconnected) {
						_ = fc.Close()
					}
				}()
				synctest.Wait()

				if _, err := fc.Write([]byte("abcd")); err != nil {
					t.Fatalf("Write: %v", err)
				}
				<-readDone
				_ = fc.Close()

				rn, rerr := peer.Read(make([]byte, 8))
				if rn != 0 {
					t.Fatalf("peer Read got %d bytes after ResetOnDisconnect, want 0", rn)
				}
				assertOpError(t, rerr, "read", syscall.ECONNRESET)
			})
		}
	})

	t.Run("DecoratorOverUnsupportedResetFallsBackToClose", func(t *testing.T) {
		type decoratedFaultConn struct{ *wiretest.FaultConn }

		synctest.Test(t, func(t *testing.T) {
			peer, local := net.Pipe()
			defer peer.Close()

			inner := wiretest.WrapConn(local, wiretest.StreamFault{})
			outer := wiretest.WrapConn(decoratedFaultConn{inner}, wiretest.StreamFault{
				DisconnectAfterBytes: 3,
				ResetOnDisconnect:    true,
				Direction:            wiretest.DirOutbound,
			})
			defer outer.Close()

			if err := outer.Reset(); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("decorated outer.Reset = %v, want ErrUnsupported", err)
			}

			readAllCh := make(chan []byte, 1)
			go func() {
				b, _ := io.ReadAll(peer)
				readAllCh <- b
			}()

			n, err := outer.Write([]byte("abcdef"))
			if n != 3 || !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("Write = (%d, %v), want (3, ErrDisconnected)", n, err)
			}
			if got := string(<-readAllCh); got != "abc" {
				t.Fatalf("peer saw %q, want abc", got)
			}
		})
	})

	t.Run("ResetOnDisconnectFallsBackToCloseOnNetPipe", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := net.Pipe()
			defer peer.Close()

			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				DisconnectAfterBytes: 3,
				ResetOnDisconnect:    true,
				Direction:            wiretest.DirOutbound,
			})
			defer fc.Close()

			readAllCh := make(chan []byte, 1)
			go func() {
				b, _ := io.ReadAll(peer)
				readAllCh <- b
			}()

			n, err := fc.Write([]byte("abcdef"))
			if n != 3 || !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("Write = (%d, %v), want (3, ErrDisconnected)", n, err)
			}
			if got := string(<-readAllCh); got != "abc" {
				t.Fatalf("peer saw %q, want abc", got)
			}
		})
	})

	t.Run("UnsupportedUnderlyingConnLeavesStateUnchanged", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			peer, local := net.Pipe()
			defer peer.Close()
			defer local.Close()

			fc := wiretest.WrapConn(local, wiretest.StreamFault{})
			if err := fc.Reset(); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("Reset on net.Pipe = %v, want ErrUnsupported", err)
			}

			go func() { _, _ = peer.Write([]byte("ok")) }()
			buf := make([]byte, 2)
			if _, err := io.ReadFull(fc, buf); err != nil || string(buf) != "ok" {
				t.Fatalf("Read after ErrUnsupported = (%q, %v), want ok", buf, err)
			}
		})
	})
}

func TestPipeConnConcurrentMultiChunkWritesDoNotInterleave(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPipePair()
		defer srv.Close()
		defer cli.Close()
		if err := srv.SetReadBufferSize(4); err != nil {
			t.Fatal(err)
		}

		const (
			recordLen = 12
			perWriter = 8
		)
		msgA := bytes.Repeat([]byte("A"), recordLen)
		msgB := bytes.Repeat([]byte("B"), recordLen)

		var wg sync.WaitGroup
		for _, msg := range [][]byte{msgA, msgB} {
			wg.Add(1)
			go func(payload []byte) {
				defer wg.Done()
				for range perWriter {
					n, err := cli.Write(payload)
					if err != nil || n != len(payload) {
						t.Errorf("Write = (%d, %v), want (%d, nil)", n, err, len(payload))
						return
					}
				}
			}(msg)
		}

		totalBytes := 2 * perWriter * recordLen
		received := make([]byte, 0, totalBytes)
		chunk := make([]byte, 3)
		for len(received) < totalBytes {
			n, err := srv.Read(chunk)
			if err != nil {
				t.Fatalf("Read at %d/%d: %v", len(received), totalBytes, err)
			}
			received = append(received, chunk[:n]...)
		}
		wg.Wait()

		countA, countB := 0, 0
		for off := 0; off < len(received); off += recordLen {
			rec := received[off : off+recordLen]
			switch {
			case bytes.Equal(rec, msgA):
				countA++
			case bytes.Equal(rec, msgB):
				countB++
			default:
				t.Fatalf("interleaved multi-chunk write record at offset %d: %q", off, rec)
			}
		}
		if countA != perWriter || countB != perWriter {
			t.Fatalf("record counts = (A=%d, B=%d), want (%d, %d)", countA, countB, perWriter, perWriter)
		}

		blockedDone := make(chan error, 1)
		go func() {
			_, err := cli.Write([]byte("12345678"))
			blockedDone <- err
		}()
		synctest.Wait()

		start := time.Now()
		if err := cli.SetWriteDeadline(start.Add(25 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := cli.Write(nil); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("concurrent zero-len Write while busy = %v, want os.ErrDeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed != 25*time.Millisecond {
			t.Fatalf("zero-len Write elapsed = %v, want 25ms", elapsed)
		}
		if err := <-blockedDone; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked writer err = %v, want os.ErrDeadlineExceeded", err)
		}
	})
}

func TestPipeConnConcurrentBidirectionalReset(t *testing.T) {
	for range 256 {
		srv, cli := wiretest.NewPipePair()
		_, _ = cli.Write([]byte("in-flight"))
		_, _ = srv.Write([]byte("reverse"))
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = srv.Reset()
		}()
		go func() {
			defer wg.Done()
			_ = cli.Reset()
		}()
		wg.Wait()
		if _, err := srv.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("srv.Read after bilateral Reset = %v, want net.ErrClosed", err)
		}
		if _, err := cli.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("cli.Read after bilateral Reset = %v, want net.ErrClosed", err)
		}
	}
}

func TestPipeConnConcurrentBidirectionalDeadlineAndReset(t *testing.T) {
	now := time.Now()
	for range 128 {
		srv, cli := wiretest.NewPipePair()
		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			_ = srv.SetDeadline(now.Add(time.Second))
			_ = srv.SetReadDeadline(time.Time{})
		}()
		go func() {
			defer wg.Done()
			_ = cli.SetDeadline(now.Add(2 * time.Second))
			_ = cli.SetWriteDeadline(time.Time{})
		}()
		go func() {
			defer wg.Done()
			_ = srv.Reset()
		}()
		go func() {
			defer wg.Done()
			_ = cli.Close()
		}()
		wg.Wait()
		if _, err := srv.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("srv.Read after bilateral deadline+Reset = %v, want net.ErrClosed", err)
		}
		if _, err := cli.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("cli.Read after bilateral deadline+Close = %v, want net.ErrClosed", err)
		}
		if _, err := srv.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("srv.Write after bilateral deadline+Reset = %v, want net.ErrClosed", err)
		}
		if _, err := cli.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("cli.Write after bilateral deadline+Close = %v, want net.ErrClosed", err)
		}
	}
}
