package wiretest_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestFixedDelayExactVirtualClock(t *testing.T) {
	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30001, 30002)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:     75 * time.Millisecond,
				Direction: wiretest.DirBoth,
			})

			start := time.Now()
			if _, err := w.WriteTo([]byte("ping"), srv.LocalAddr()); err != nil {
				t.Fatalf("WriteTo: %v", err)
			}
			if got := time.Since(start); got != 75*time.Millisecond {
				t.Fatalf("WriteTo elapsed = %v, want 75ms", got)
			}

			buf := make([]byte, 16)
			n, _, err := srv.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "ping" {
				t.Fatalf("srv.ReadFrom = (%q, %v), want ping", buf[:n], err)
			}

			if _, err := srv.WriteTo([]byte("pong"), cli.LocalAddr()); err != nil {
				t.Fatalf("srv.WriteTo: %v", err)
			}
			readStart := time.Now()
			n, _, err = w.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "pong" {
				t.Fatalf("w.ReadFrom = (%q, %v), want pong", buf[:n], err)
			}
			if got := time.Since(readStart); got != 75*time.Millisecond {
				t.Fatalf("ReadFrom elapsed = %v, want 75ms", got)
			}
		})
	})

	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:     40 * time.Millisecond,
				Direction: wiretest.DirBoth,
			})

			recv := make(chan string, 1)
			go func() {
				buf := make([]byte, 4)
				_, _ = io.ReadFull(srv, buf)
				recv <- string(buf)
				_, _ = srv.Write([]byte("pong"))
			}()

			start := time.Now()
			if _, err := w.Write([]byte("ping")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if got := time.Since(start); got != 40*time.Millisecond {
				t.Fatalf("Write elapsed = %v, want 40ms", got)
			}
			if got := <-recv; got != "ping" {
				t.Fatalf("srv read = %q, want ping", got)
			}

			readStart := time.Now()
			buf := make([]byte, 4)
			if _, err := io.ReadFull(w, buf); err != nil {
				t.Fatalf("Read: %v", err)
			}
			if string(buf) != "pong" {
				t.Fatalf("Read = %q, want pong", buf)
			}
			if got := time.Since(readStart); got != 40*time.Millisecond {
				t.Fatalf("Read elapsed = %v, want 40ms", got)
			}
		})
	})
}

func TestJitterRangeAndSeedRepeatability(t *testing.T) {
	measurePacketDelays := func(t *testing.T, seed uint64) []time.Duration {
		t.Helper()
		var out []time.Duration
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30003, 30004)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:     20 * time.Millisecond,
				Jitter:    30 * time.Millisecond,
				Direction: wiretest.DirOutbound,
				Seed:      seed,
			})
			for range 12 {
				start := time.Now()
				if _, err := w.WriteTo([]byte("x"), srv.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				d := time.Since(start)
				if d < 20*time.Millisecond || d >= 50*time.Millisecond {
					t.Fatalf("delay %v out of [20ms, 50ms)", d)
				}
				out = append(out, d)
			}
		})
		return out
	}

	run1 := measurePacketDelays(t, 12345)
	run2 := measurePacketDelays(t, 12345)
	run3 := measurePacketDelays(t, 99999)
	if !slices.Equal(run1, run2) {
		t.Fatalf("same seed produced different delays: %v vs %v", run1, run2)
	}
	if slices.Equal(run1, run3) {
		t.Fatalf("different seeds produced identical delays: %v", run1)
	}

	measureStreamDelays := func(t *testing.T, seed uint64) []time.Duration {
		t.Helper()
		var out []time.Duration
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()
			go func() { _, _ = io.Copy(io.Discard, srv) }()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:     10 * time.Millisecond,
				Jitter:    25 * time.Millisecond,
				Direction: wiretest.DirOutbound,
				Seed:      seed,
			})
			for range 10 {
				start := time.Now()
				if _, err := w.Write([]byte("a")); err != nil {
					t.Fatal(err)
				}
				d := time.Since(start)
				if d < 10*time.Millisecond || d >= 35*time.Millisecond {
					t.Fatalf("stream delay %v out of [10ms, 35ms)", d)
				}
				out = append(out, d)
			}
		})
		return out
	}

	s1 := measureStreamDelays(t, 777)
	s2 := measureStreamDelays(t, 777)
	if !slices.Equal(s1, s2) {
		t.Fatalf("same seed stream delays differed: %v vs %v", s1, s2)
	}
}

func TestDeadlineDuringFaultDelay(t *testing.T) {
	t.Run("FaultPacketConn expires during delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30005, 30006)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:     500 * time.Millisecond,
				Direction: wiretest.DirOutbound,
			})
			start := time.Now()
			if err := w.SetWriteDeadline(start.Add(150 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			_, err := w.WriteTo([]byte("late"), srv.LocalAddr())
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("WriteTo err = %v, want os.ErrDeadlineExceeded", err)
			}
			if got := time.Since(start); got != 150*time.Millisecond {
				t.Fatalf("elapsed = %v, want 150ms", got)
			}
		})
	})

	t.Run("FaultPacketConn SetDeadline clear and shorten during delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30007, 30008)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:     500 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})
			if _, err := srv.WriteTo([]byte("hello"), cli.LocalAddr()); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			if err := w.SetReadDeadline(start.Add(200 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			type readRes struct {
				data string
				err  error
				dur  time.Duration
			}
			resCh := make(chan readRes, 1)
			go func() {
				buf := make([]byte, 16)
				n, _, err := w.ReadFrom(buf)
				resCh <- readRes{string(buf[:n]), err, time.Since(start)}
			}()

			time.Sleep(100 * time.Millisecond)
			if err := w.SetDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}

			res := <-resCh
			if res.err != nil || res.data != "hello" {
				t.Fatalf("ReadFrom after clear = (%q, %v), want (hello, nil)", res.data, res.err)
			}
			if res.dur != 500*time.Millisecond {
				t.Fatalf("elapsed = %v, want 500ms", res.dur)
			}

			if _, err := srv.WriteTo([]byte("second"), cli.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			start2 := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, _, err := w.ReadFrom(make([]byte, 16))
				errCh <- err
			}()
			time.Sleep(100 * time.Millisecond)
			if err := w.SetReadDeadline(start2.Add(250 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("shortened ReadFrom err = %v, want os.ErrDeadlineExceeded", err)
			}
			if got := time.Since(start2); got != 250*time.Millisecond {
				t.Fatalf("shortened elapsed = %v, want 250ms", got)
			}
		})
	})

	t.Run("FaultConn expires and updates during delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()
			go func() { _, _ = io.Copy(io.Discard, srv) }()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:     400 * time.Millisecond,
				Direction: wiretest.DirOutbound,
			})
			start := time.Now()
			if err := w.SetDeadline(start.Add(120 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte("abc")); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("Write err = %v, want os.ErrDeadlineExceeded", err)
			}
			if got := time.Since(start); got != 120*time.Millisecond {
				t.Fatalf("elapsed = %v, want 120ms", got)
			}

			start2 := time.Now()
			if err := w.SetWriteDeadline(start2.Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			errCh := make(chan error, 1)
			go func() {
				_, err := w.Write([]byte("xyz"))
				errCh <- err
			}()
			time.Sleep(50 * time.Millisecond)
			if err := w.SetWriteDeadline(start2.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("Write after extend err = %v", err)
			}
			if got := time.Since(start2); got != 400*time.Millisecond {
				t.Fatalf("extended elapsed = %v, want 400ms", got)
			}
		})
	})
}

func TestCloseWakesBlockedDelay(t *testing.T) {
	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30009, 30010)
			defer srv.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:     5 * time.Second,
				Direction: wiretest.DirOutbound,
			})
			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, err := w.WriteTo([]byte("blocked"), srv.LocalAddr())
				errCh <- err
			}()
			synctest.Wait()

			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("WriteTo err = %v, want net.ErrClosed", err)
			}
			if got := time.Since(start); got != 0 {
				t.Fatalf("Close woke after %v, want 0", got)
			}
		})
	})

	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:     5 * time.Second,
				Direction: wiretest.DirOutbound,
			})
			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, err := w.Write([]byte("blocked"))
				errCh <- err
			}()
			synctest.Wait()

			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Write err = %v, want net.ErrClosed", err)
			}
			if got := time.Since(start); got != 0 {
				t.Fatalf("Close woke after %v, want 0", got)
			}
		})
	})
	t.Run("FaultPacketConn ReadFrom", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30029, 30030)
			defer srv.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:     5 * time.Second,
				Direction: wiretest.DirInbound,
			})
			if _, err := srv.WriteTo([]byte("queued"), cli.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, _, err := w.ReadFrom(make([]byte, 16))
				errCh <- err
			}()
			synctest.Wait()

			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("ReadFrom err = %v, want net.ErrClosed", err)
			}
			if got := time.Since(start); got != 0 {
				t.Fatalf("Close woke ReadFrom after %v, want 0", got)
			}
		})
	})

	t.Run("FaultConn Read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:     5 * time.Second,
				Direction: wiretest.DirInbound,
			})
			go func() { _, _ = srv.Write([]byte("hello")) }()

			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, err := w.Read(make([]byte, 16))
				errCh <- err
			}()
			synctest.Wait()

			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read err = %v, want net.ErrClosed", err)
			}
			if got := time.Since(start); got != 0 {
				t.Fatalf("Close woke Read after %v, want 0", got)
			}
		})
	})
}

func TestPacketDropFirst(t *testing.T) {
	t.Run("Outbound", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30011, 30012)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				DropFirst: 2,
				Direction: wiretest.DirOutbound,
			})
			for i := range 4 {
				msg := fmt.Sprintf("msg-%d", i)
				n, err := w.WriteTo([]byte(msg), srv.LocalAddr())
				if err != nil || n != len(msg) {
					t.Fatalf("WriteTo(%d) = (%d, %v), want (%d, nil)", i, n, err, len(msg))
				}
			}
			buf := make([]byte, 16)
			for _, want := range []string{"msg-2", "msg-3"} {
				n, _, err := srv.ReadFrom(buf)
				if err != nil || string(buf[:n]) != want {
					t.Fatalf("ReadFrom = (%q, %v), want %q", buf[:n], err, want)
				}
			}
			if err := srv.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := srv.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("extra read = %v, want os.ErrDeadlineExceeded", err)
			}
		})
	})

	t.Run("Outbound checks deadline and closed before dropping", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30031, 30032)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				DropFirst: 1,
				Direction: wiretest.DirOutbound,
			})
			if err := w.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if n, err := w.WriteTo([]byte("late"), srv.LocalAddr()); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("WriteTo with expired deadline = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if n, err := w.WriteTo([]byte("closed"), srv.LocalAddr()); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("WriteTo after Close = (%d, %v), want (0, net.ErrClosed)", n, err)
			}
		})
	})

	t.Run("Inbound", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30013, 30014)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
				DropFirst: 2,
				Direction: wiretest.DirInbound,
			})
			for i := range 4 {
				if _, err := cli.WriteTo([]byte(fmt.Sprintf("in-%d", i)), srv.LocalAddr()); err != nil {
					t.Fatal(err)
				}
			}
			buf := make([]byte, 16)
			for _, want := range []string{"in-2", "in-3"} {
				n, _, err := w.ReadFrom(buf)
				if err != nil || string(buf[:n]) != want {
					t.Fatalf("ReadFrom = (%q, %v), want %q", buf[:n], err, want)
				}
			}
		})
	})
}

func TestPacketDropRate(t *testing.T) {
	runDropPattern := func(t *testing.T, dir wiretest.Direction, rate float64, seed uint64) []string {
		t.Helper()
		var got []string
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30015, 30016)
			defer srv.Close()
			defer cli.Close()

			const total = 30
			if dir == wiretest.DirOutbound {
				w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
					DropRate:  rate,
					Direction: wiretest.DirOutbound,
					Seed:      seed,
				})
				for i := range total {
					if _, err := w.WriteTo([]byte(fmt.Sprintf("p%02d", i)), srv.LocalAddr()); err != nil {
						t.Fatal(err)
					}
				}
				if err := srv.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 16)
				for {
					n, _, err := srv.ReadFrom(buf)
					if errors.Is(err, os.ErrDeadlineExceeded) {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					got = append(got, string(buf[:n]))
				}
			} else {
				w := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
					DropRate:  rate,
					Direction: wiretest.DirInbound,
					Seed:      seed,
				})
				for i := range total {
					if _, err := cli.WriteTo([]byte(fmt.Sprintf("p%02d", i)), srv.LocalAddr()); err != nil {
						t.Fatal(err)
					}
				}
				if err := w.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 16)
				for {
					n, _, err := w.ReadFrom(buf)
					if errors.Is(err, os.ErrDeadlineExceeded) {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					got = append(got, string(buf[:n]))
				}
			}
		})
		return got
	}

	for _, dir := range []wiretest.Direction{wiretest.DirOutbound, wiretest.DirInbound} {
		none := runDropPattern(t, dir, 0, 1)
		if len(none) != 30 {
			t.Fatalf("dir=%d DropRate=0 delivered %d, want 30", dir, len(none))
		}
		all := runDropPattern(t, dir, 1, 1)
		if len(all) != 0 {
			t.Fatalf("dir=%d DropRate=1 delivered %d, want 0", dir, len(all))
		}
		a := runDropPattern(t, dir, 0.5, 42)
		b := runDropPattern(t, dir, 0.5, 42)
		if len(a) == 0 || len(a) == 30 {
			t.Fatalf("dir=%d DropRate=0.5 delivered %d, expected partial delivery", dir, len(a))
		}
		if !slices.Equal(a, b) {
			t.Fatalf("dir=%d DropRate=0.5 not repeatable: %v vs %v", dir, a, b)
		}
	}
}

func TestPacketTruncateAt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPacketPair(30017, 30018)
		defer srv.Close()
		defer cli.Close()

		wOut := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
			TruncateAt: 5,
			Direction:  wiretest.DirOutbound,
		})
		n, err := wOut.WriteTo([]byte("0123456789"), srv.LocalAddr())
		if err != nil || n != 10 {
			t.Fatalf("WriteTo = (%d, %v), want (10, nil)", n, err)
		}
		buf := make([]byte, 16)
		rn, _, err := srv.ReadFrom(buf)
		if err != nil || string(buf[:rn]) != "01234" {
			t.Fatalf("srv.ReadFrom = (%q, %v), want 01234", buf[:rn], err)
		}

		wIn := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
			TruncateAt: 4,
			Direction:  wiretest.DirInbound,
		})
		if _, err := cli.WriteTo([]byte("abcdefgh"), srv.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		rn, _, err = wIn.ReadFrom(buf)
		if err != nil || string(buf[:rn]) != "abcd" {
			t.Fatalf("wIn.ReadFrom = (%q, %v), want abcd", buf[:rn], err)
		}
	})
}

func TestStreamMaxSegmentLossless(t *testing.T) {
	t.Run("Write segments", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:      10 * time.Millisecond,
				MaxSegment: 4,
				Direction:  wiretest.DirOutbound,
			})

			payload := []byte("0123456789")
			var chunks []string
			done := make(chan struct{})
			go func() {
				defer close(done)
				buf := make([]byte, 64)
				for {
					n, err := srv.Read(buf)
					if n > 0 {
						chunks = append(chunks, string(buf[:n]))
					}
					if err != nil {
						return
					}
				}
			}()

			start := time.Now()
			n, err := w.Write(payload)
			if err != nil || n != len(payload) {
				t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(payload))
			}
			if got := time.Since(start); got != 30*time.Millisecond {
				t.Fatalf("elapsed = %v, want 30ms", got)
			}
			_ = w.Close()
			<-done

			if !slices.Equal(chunks, []string{"0123", "4567", "89"}) {
				t.Fatalf("chunks = %q, want [0123 4567 89]", chunks)
			}
		})
	})

	t.Run("Read segments", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				MaxSegment: 3,
				Direction:  wiretest.DirInbound,
			})

			go func() {
				_, _ = srv.Write([]byte("abcdefg"))
				_ = srv.Close()
			}()

			var chunks []string
			buf := make([]byte, 32)
			for {
				n, err := w.Read(buf)
				if n > 0 {
					chunks = append(chunks, string(buf[:n]))
				}
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(chunks, []string{"abc", "def", "g"}) {
				t.Fatalf("read chunks = %q, want [abc def g]", chunks)
			}
		})
	})
}

func TestPacketDisconnectAfter(t *testing.T) {
	t.Run("Outbound", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30019, 30020)
			defer srv.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				DropFirst:       1,
				DisconnectAfter: 2,
				Direction:       wiretest.DirOutbound,
			})

			readErr := make(chan error, 1)
			go func() {
				_, _, err := w.ReadFrom(make([]byte, 16))
				readErr <- err
			}()
			synctest.Wait()

			if _, err := w.WriteTo([]byte("dropped"), srv.LocalAddr()); err != nil {
				t.Fatalf("write 1: %v", err)
			}
			if _, err := w.WriteTo([]byte("ok-1"), srv.LocalAddr()); err != nil {
				t.Fatalf("write 2: %v", err)
			}
			if _, err := w.WriteTo([]byte("ok-2"), srv.LocalAddr()); err != nil {
				t.Fatalf("write 3: %v", err)
			}

			if _, err := w.WriteTo([]byte("after"), srv.LocalAddr()); !errors.Is(err, wiretest.ErrDisconnected) || errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after disconnect = %v, want ErrDisconnected (not ErrClosed)", err)
			}
			if err := <-readErr; !errors.Is(err, wiretest.ErrDisconnected) || errors.Is(err, net.ErrClosed) {
				t.Fatalf("blocked reader err = %v, want ErrDisconnected (not ErrClosed)", err)
			}
			_ = w.Close()
			if _, err := w.WriteTo([]byte("closed"), srv.LocalAddr()); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after explicit Close = %v, want net.ErrClosed", err)
			}

			buf := make([]byte, 16)
			for _, want := range []string{"ok-1", "ok-2"} {
				n, _, err := srv.ReadFrom(buf)
				if err != nil || string(buf[:n]) != want {
					t.Fatalf("srv.ReadFrom = (%q, %v), want %q", buf[:n], err, want)
				}
			}
		})
	})

	t.Run("Inbound", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30033, 30034)
			defer cli.Close()

			w := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
				DropFirst:       1,
				DisconnectAfter: 1,
				Direction:       wiretest.DirInbound,
			})
			if _, err := cli.WriteTo([]byte("drop"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.WriteTo([]byte("keep"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 16)
			n, _, err := w.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "keep" {
				t.Fatalf("ReadFrom = (%q, %v), want (keep, nil)", buf[:n], err)
			}
			if _, _, err := w.ReadFrom(buf); !errors.Is(err, wiretest.ErrDisconnected) || errors.Is(err, net.ErrClosed) {
				t.Fatalf("ReadFrom after disconnect = %v, want ErrDisconnected (not ErrClosed)", err)
			}
		})
	})
}

func TestStreamDisconnectAfterBytes(t *testing.T) {
	t.Run("mid-buffer write returns remaining and ErrDisconnected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				DisconnectAfterBytes: 5,
				MaxSegment:           3,
				Direction:            wiretest.DirOutbound,
			})

			readAllCh := make(chan []byte, 1)
			go func() {
				data, err := io.ReadAll(srv)
				if err != nil {
					t.Error(err)
				}
				readAllCh <- data
			}()

			n, err := w.Write([]byte("helloworld"))
			if n != 5 || !errors.Is(err, wiretest.ErrDisconnected) || errors.Is(err, net.ErrClosed) {
				t.Fatalf("Write = (%d, %v), want (5, ErrDisconnected)", n, err)
			}
			got := <-readAllCh
			if !bytes.Equal(got, []byte("hello")) {
				t.Fatalf("peer saw %q, want %q", got, "hello")
			}
			if _, err := w.Write([]byte("x")); !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("Write after disconnect = %v, want ErrDisconnected", err)
			}
			_ = w.Close()
			if _, err := w.Write([]byte("y")); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Write after explicit Close = %v, want net.ErrClosed", err)
			}
		})
	})

	t.Run("exact-boundary write returns nil then closes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				DisconnectAfterBytes: 5,
				Direction:            wiretest.DirOutbound,
			})

			readAllCh := make(chan []byte, 1)
			go func() {
				data, _ := io.ReadAll(srv)
				readAllCh <- data
			}()

			n, err := w.Write([]byte("hello"))
			if n != 5 || err != nil {
				t.Fatalf("Write = (%d, %v), want (5, nil)", n, err)
			}
			if got := <-readAllCh; !bytes.Equal(got, []byte("hello")) {
				t.Fatalf("peer saw %q, want hello", got)
			}
			if _, err := w.Write([]byte("!")); !errors.Is(err, wiretest.ErrDisconnected) || errors.Is(err, net.ErrClosed) {
				t.Fatalf("next Write = %v, want ErrDisconnected", err)
			}
		})
	})

	t.Run("read limit returns boundary read then ErrDisconnected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:                20 * time.Millisecond,
				DisconnectAfterBytes: 4,
				Direction:            wiretest.DirInbound,
			})

			writeErr := make(chan error, 1)
			go func() {
				_, err := srv.Write([]byte("abcdefgh"))
				writeErr <- err
			}()

			buf := make([]byte, 16)
			start := time.Now()
			n, err := w.Read(buf)
			if err != nil || string(buf[:n]) != "abcd" {
				t.Fatalf("boundary Read = (%q, %v), want (abcd, nil)", buf[:n], err)
			}
			if got := time.Since(start); got != 20*time.Millisecond {
				t.Fatalf("boundary Read elapsed = %v, want 20ms", got)
			}
			if _, err := w.Read(buf); !errors.Is(err, wiretest.ErrDisconnected) || errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read after limit = %v, want ErrDisconnected", err)
			}
			if err := <-writeErr; err == nil {
				t.Fatal("expected peer write to fail after disconnect")
			}
		})
	})
}

func TestDirectionFiltering(t *testing.T) {
	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30021, 30022)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:     50 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})

			start := time.Now()
			if _, err := w.WriteTo([]byte("out"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if got := time.Since(start); got != 0 {
				t.Fatalf("outbound elapsed with Inbound fault = %v, want 0", got)
			}

			if _, err := srv.WriteTo([]byte("in"), cli.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			readStart := time.Now()
			if _, _, err := w.ReadFrom(make([]byte, 8)); err != nil {
				t.Fatal(err)
			}
			if got := time.Since(readStart); got != 50*time.Millisecond {
				t.Fatalf("inbound elapsed = %v, want 50ms", got)
			}
		})
	})

	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:      50 * time.Millisecond,
				MaxSegment: 2,
				Direction:  wiretest.DirOutbound,
			})

			go func() {
				buf := make([]byte, 8)
				_, _ = io.ReadFull(srv, buf[:4])
				_, _ = srv.Write([]byte("123456"))
			}()

			start := time.Now()
			if _, err := w.Write([]byte("abcd")); err != nil {
				t.Fatal(err)
			}
			if got := time.Since(start); got != 100*time.Millisecond {
				t.Fatalf("outbound elapsed = %v, want 100ms", got)
			}

			readStart := time.Now()
			buf := make([]byte, 8)
			n, err := w.Read(buf)
			if err != nil || string(buf[:n]) != "123456" {
				t.Fatalf("inbound Read = (%q, %v), want 123456", buf[:n], err)
			}
			if got := time.Since(readStart); got != 0 {
				t.Fatalf("inbound elapsed with Outbound fault = %v, want 0", got)
			}
		})
	})
}

func TestSetFaultDynamicHealingAndReset(t *testing.T) {
	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30023, 30024)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				DropRate:  1,
				Direction: wiretest.DirOutbound,
			})
			if _, err := w.WriteTo([]byte("lost"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}

			w.SetFault(wiretest.PacketFault{})
			if _, err := w.WriteTo([]byte("healed"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 16)
			n, _, err := srv.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "healed" {
				t.Fatalf("ReadFrom = (%q, %v), want healed", buf[:n], err)
			}

			w.SetFault(wiretest.PacketFault{DropFirst: 1, Direction: wiretest.DirOutbound})
			if _, err := w.WriteTo([]byte("drop-again"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if _, err := w.WriteTo([]byte("after-reset"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			n, _, err = srv.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "after-reset" {
				t.Fatalf("ReadFrom after reset = (%q, %v), want after-reset", buf[:n], err)
			}
		})
	})

	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()
			go func() { _, _ = io.Copy(io.Discard, srv) }()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:                50 * time.Millisecond,
				DisconnectAfterBytes: 10,
				Direction:            wiretest.DirOutbound,
			})
			if _, err := w.Write([]byte("12345678")); err != nil {
				t.Fatal(err)
			}
			w.SetFault(wiretest.StreamFault{
				DisconnectAfterBytes: 10,
				Direction:            wiretest.DirOutbound,
			})
			start := time.Now()
			if _, err := w.Write([]byte("12345678")); err != nil {
				t.Fatalf("Write after counter reset: %v", err)
			}
			if got := time.Since(start); got != 0 {
				t.Fatalf("elapsed after heal = %v, want 0", got)
			}
		})
	})
}

func TestWrapListenerIndependentCountersSeedsAndSetFault(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
			Delay:                10 * time.Millisecond,
			Jitter:               50 * time.Millisecond,
			DisconnectAfterBytes: 5,
			Direction:            wiretest.DirOutbound,
			Seed:                 100,
		})
		defer ln.Close()

		dialAndMeasure := func() (data []byte, dur time.Duration) {
			done := make(chan time.Duration, 1)
			go func() {
				srvConn, err := ln.Accept()
				if err != nil {
					t.Error(err)
					done <- 0
					return
				}
				defer srvConn.Close()
				start := time.Now()
				_, _ = srvConn.Write([]byte("0123456789"))
				done <- time.Since(start)
			}()
			cliConn, err := ln.DialContext(t.Context(), "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer cliConn.Close()
			got, err := io.ReadAll(cliConn)
			if err != nil {
				t.Fatal(err)
			}
			return got, <-done
		}

		got1, d1 := dialAndMeasure()
		got2, d2 := dialAndMeasure()
		if string(got1) != "01234" || string(got2) != "01234" {
			t.Fatalf("conn payloads = (%q, %q), want (01234, 01234)", got1, got2)
		}
		if d1 == d2 {
			t.Fatalf("conn 0 and conn 1 produced identical jitter delay %v", d1)
		}

		measureSeq := func(seed uint64) (time.Duration, time.Duration) {
			l2 := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
				Delay:                10 * time.Millisecond,
				Jitter:               50 * time.Millisecond,
				DisconnectAfterBytes: 5,
				Direction:            wiretest.DirOutbound,
				Seed:                 seed,
			})
			defer l2.Close()
			runOne := func() time.Duration {
				done := make(chan time.Duration, 1)
				go func() {
					c, err := l2.Accept()
					if err != nil {
						t.Error(err)
						done <- 0
						return
					}
					defer c.Close()
					start := time.Now()
					_, _ = c.Write([]byte("0123456789"))
					done <- time.Since(start)
				}()
				cli, err := l2.DialContext(t.Context(), "tcp", l2.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer cli.Close()
				_, _ = io.ReadAll(cli)
				return <-done
			}
			return runOne(), runOne()
		}
		r1, r2 := measureSeq(100)
		if r1 != d1 || r2 != d2 {
			t.Fatalf("repeated listener delays = (%v, %v), want (%v, %v)", r1, r2, d1, d2)
		}
		_, seed0Conn1 := measureSeq(0)
		seed1Conn0, _ := measureSeq(1)
		if seed0Conn1 == seed1Conn0 {
			t.Fatalf("(Seed=0, conn 1) collided with (Seed=1, conn 0): both %v", seed0Conn1)
		}

		ln.SetFault(wiretest.StreamFault{})
		got3, d3 := dialAndMeasure()
		if string(got3) != "0123456789" || d3 != 0 {
			t.Fatalf("conn 3 after SetFault = (%q, %v), want (0123456789, 0)", got3, d3)
		}
	})
}

type noDialListener struct{ net.Listener }

func TestWrapListenerDialContextUnsupported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.WrapListener(noDialListener{wiretest.NewPipeListener()}, wiretest.StreamFault{})
		defer ln.Close()
		if _, err := ln.DialContext(t.Context(), "tcp", ln.Addr().String()); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("DialContext err = %v, want errors.ErrUnsupported", err)
		}
	})
}

func TestFullDuplexBlockedWriteGetsErrDisconnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := net.Pipe()
		defer srv.Close()

		w := wiretest.WrapConn(cli, wiretest.StreamFault{
			DisconnectAfterBytes: 10,
			Direction:            wiretest.DirBoth,
		})

		type writeRes struct {
			n   int
			err error
		}
		writeDone := make(chan writeRes, 1)
		go func() {
			n, err := w.Write([]byte("12345678"))
			writeDone <- writeRes{n, err}
		}()

		partial := make([]byte, 4)
		if _, err := io.ReadFull(srv, partial); err != nil {
			t.Fatalf("peer partial read: %v", err)
		}
		synctest.Wait()

		go func() {
			_, _ = srv.Write([]byte("0123456789"))
		}()

		buf := make([]byte, 16)
		if n, err := w.Read(buf); err != nil || n != 10 {
			t.Fatalf("Read = (%d, %v), want (10, nil)", n, err)
		}

		res := <-writeDone
		if res.n != 4 || !errors.Is(res.err, wiretest.ErrDisconnected) || errors.Is(res.err, net.ErrClosed) {
			t.Fatalf("blocked Write = (%d, %v), want (4, ErrDisconnected)", res.n, res.err)
		}
	})
}

type eofWithDataConn struct {
	net.Conn
	data []byte
	read bool
}

func (c *eofWithDataConn) Read(b []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	return copy(b, c.data), io.EOF
}

func TestInboundDeadlinePreservesStreamBytesAndEOF(t *testing.T) {
	t.Run("preserves bytes across deadline and partial re-reads", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:     100 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})

			go func() {
				_, _ = srv.Write([]byte("HELLO"))
				_, _ = srv.Write([]byte("WORLD"))
			}()

			start := time.Now()
			_ = w.SetReadDeadline(start.Add(50 * time.Millisecond))
			buf := make([]byte, 16)
			if n, err := w.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("first Read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
			if got := time.Since(start); got != 50*time.Millisecond {
				t.Fatalf("first Read elapsed = %v, want 50ms", got)
			}

			_ = w.SetReadDeadline(start.Add(500 * time.Millisecond))
			small := make([]byte, 2)
			n, err := w.Read(small)
			if err != nil || string(small[:n]) != "HE" {
				t.Fatalf("re-read part 1 = (%q, %v), want (HE, nil)", small[:n], err)
			}
			if got := time.Since(start); got != 100*time.Millisecond {
				t.Fatalf("re-read part 1 elapsed = %v, want 100ms", got)
			}

			n, err = w.Read(buf)
			if err != nil || string(buf[:n]) != "LLO" {
				t.Fatalf("re-read part 2 = (%q, %v), want (LLO, nil)", buf[:n], err)
			}
			if got := time.Since(start); got != 100*time.Millisecond {
				t.Fatalf("re-read part 2 elapsed = %v, want 100ms", got)
			}

			n, err = w.Read(buf)
			if err != nil || string(buf[:n]) != "WORLD" {
				t.Fatalf("next Read = (%q, %v), want (WORLD, nil)", buf[:n], err)
			}
		})
	})

	t.Run("preserves trailing io.EOF alongside bytes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(&eofWithDataConn{Conn: cli, data: []byte("FINAL")}, wiretest.StreamFault{
				Delay:     100 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})

			start := time.Now()
			_ = w.SetReadDeadline(start.Add(40 * time.Millisecond))
			buf := make([]byte, 16)
			if n, err := w.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("first Read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}

			_ = w.SetReadDeadline(time.Time{})
			small := make([]byte, 3)
			n, err := w.Read(small)
			if err != nil || string(small[:n]) != "FIN" {
				t.Fatalf("part 1 = (%q, %v), want (FIN, nil)", small[:n], err)
			}
			n, err = w.Read(buf)
			if !errors.Is(err, io.EOF) || string(buf[:n]) != "AL" {
				t.Fatalf("part 2 = (%q, %v), want (AL, io.EOF)", buf[:n], err)
			}
			if got := time.Since(start); got != 100*time.Millisecond {
				t.Fatalf("total elapsed = %v, want 100ms", got)
			}
		})
	})
}

func TestInboundDeadlinePreservesDatagram(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPacketPair(30051, 30052)
		defer srv.Close()
		defer cli.Close()

		w := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
			Delay:      100 * time.Millisecond,
			TruncateAt: 5,
			Direction:  wiretest.DirInbound,
		})
		if _, err := cli.WriteTo([]byte("HELLOWORLD"), srv.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		_ = w.SetReadDeadline(start.Add(40 * time.Millisecond))
		buf := make([]byte, 16)
		if n, _, err := w.ReadFrom(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("first ReadFrom = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
		}

		_ = w.SetReadDeadline(time.Time{})
		n, _, err := w.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "HELLO" {
			t.Fatalf("second ReadFrom = (%q, %v), want (HELLO, nil)", buf[:n], err)
		}
		if got := time.Since(start); got != 100*time.Millisecond {
			t.Fatalf("elapsed = %v, want 100ms", got)
		}
	})
}

func TestFullDuplexIndependentDirectionRNGAndDropFirst(t *testing.T) {
	run := func(orderWriteFirst bool) ([]time.Duration, []time.Duration) {
		var inDurs, outDurs []time.Duration
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30053, 30054)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
				Delay:     10 * time.Millisecond,
				Jitter:    40 * time.Millisecond,
				DropFirst: 1,
				Direction: wiretest.DirBoth,
				Seed:      77,
			})

			doInbound := func() {
				for i := range 4 {
					if _, err := cli.WriteTo([]byte{byte(i)}, srv.LocalAddr()); err != nil {
						t.Fatal(err)
					}
				}
				buf := make([]byte, 8)
				for range 3 {
					start := time.Now()
					if _, _, err := w.ReadFrom(buf); err != nil {
						t.Fatal(err)
					}
					inDurs = append(inDurs, time.Since(start))
				}
			}
			doOutbound := func() {
				for i := range 4 {
					start := time.Now()
					if _, err := w.WriteTo([]byte{byte(i)}, cli.LocalAddr()); err != nil {
						t.Fatal(err)
					}
					if i > 0 {
						outDurs = append(outDurs, time.Since(start))
					}
				}
			}
			if orderWriteFirst {
				doOutbound()
				doInbound()
			} else {
				doInbound()
				doOutbound()
			}
		})
		return inDurs, outDurs
	}

	inA, outA := run(false)
	inB, outB := run(true)
	for i := range inA {
		if inA[i] != inB[i] {
			t.Fatalf("inbound jitter[%d] depended on outbound interleaving: %v vs %v", i, inA[i], inB[i])
		}
		if outA[i] != outB[i] {
			t.Fatalf("outbound jitter[%d] depended on inbound interleaving: %v vs %v", i, outA[i], outB[i])
		}
	}
}

func TestInvalidFaultConfigPanics(t *testing.T) {
	assertPanic := func(t *testing.T, fn func()) {
		t.Helper()
		defer func() {
			r := recover()
			if r == nil {
				t.Fatal("expected panic")
			}
			if msg, ok := r.(string); !ok || !strings.HasPrefix(msg, "wiretest:") {
				t.Fatalf("panic = %v, want wiretest: prefix", r)
			}
		}()
		fn()
	}

	srv, cli := wiretest.NewPacketPair(30025, 30026)
	defer srv.Close()
	defer cli.Close()
	pipe := wiretest.NewPipeListener()
	defer pipe.Close()
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	t.Run("nil wrapped targets", func(t *testing.T) {
		assertPanic(t, func() { wiretest.WrapPacketConn(nil, wiretest.PacketFault{}) })
		assertPanic(t, func() { wiretest.WrapConn(nil, wiretest.StreamFault{}) })
		assertPanic(t, func() { wiretest.WrapListener(nil, wiretest.StreamFault{}) })
	})

	badPacket := []struct {
		name  string
		fault wiretest.PacketFault
	}{
		{"negative Delay", wiretest.PacketFault{Delay: -1}},
		{"negative Jitter", wiretest.PacketFault{Jitter: -1}},
		{"Delay + Jitter overflow", wiretest.PacketFault{Delay: math.MaxInt64, Jitter: 2}},
		{"negative DropFirst", wiretest.PacketFault{DropFirst: -1}},
		{"DropRate < 0", wiretest.PacketFault{DropRate: -0.1}},
		{"DropRate > 1", wiretest.PacketFault{DropRate: 1.1}},
		{"DropRate NaN", wiretest.PacketFault{DropRate: math.NaN()}},
		{"negative TruncateAt", wiretest.PacketFault{TruncateAt: -1}},
		{"negative DisconnectAfter", wiretest.PacketFault{DisconnectAfter: -1}},
		{"invalid Direction", wiretest.PacketFault{Direction: wiretest.Direction(99)}},
	}
	wpc := wiretest.WrapPacketConn(cli, wiretest.PacketFault{})
	for _, tc := range badPacket {
		t.Run("PacketFault/"+tc.name, func(t *testing.T) {
			assertPanic(t, func() { wiretest.WrapPacketConn(cli, tc.fault) })
			assertPanic(t, func() { wpc.SetFault(tc.fault) })
		})
	}

	badStream := []struct {
		name  string
		fault wiretest.StreamFault
	}{
		{"negative Delay", wiretest.StreamFault{Delay: -1}},
		{"negative Jitter", wiretest.StreamFault{Jitter: -1}},
		{"Delay + Jitter overflow", wiretest.StreamFault{Delay: math.MaxInt64, Jitter: 2}},
		{"negative MaxSegment", wiretest.StreamFault{MaxSegment: -1}},
		{"negative DisconnectAfterBytes", wiretest.StreamFault{DisconnectAfterBytes: -1}},
		{"invalid Direction", wiretest.StreamFault{Direction: wiretest.Direction(42)}},
	}
	wc := wiretest.WrapConn(p1, wiretest.StreamFault{})
	wl := wiretest.WrapListener(pipe, wiretest.StreamFault{})
	for _, tc := range badStream {
		t.Run("StreamFault/"+tc.name, func(t *testing.T) {
			assertPanic(t, func() { wiretest.WrapConn(p1, tc.fault) })
			assertPanic(t, func() { wc.SetFault(tc.fault) })
			assertPanic(t, func() { wiretest.WrapListener(pipe, tc.fault) })
			assertPanic(t, func() { wl.SetFault(tc.fault) })
		})
	}
}

func TestFaultWrappersConcurrentRace(t *testing.T) {
	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30027, 30028)
			defer srv.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:      time.Millisecond,
				Jitter:     2 * time.Millisecond,
				DropRate:   0.25,
				TruncateAt: 8,
				Seed:       1,
			})

			var wg sync.WaitGroup
			wg.Add(4)
			go func() {
				defer wg.Done()
				for range 20 {
					_, _ = w.WriteTo([]byte("0123456789"), srv.LocalAddr())
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 16)
				for range 20 {
					_, _, _ = w.ReadFrom(buf)
				}
			}()
			go func() {
				defer wg.Done()
				for range 20 {
					_, _ = srv.WriteTo([]byte("abcdefghij"), cli.LocalAddr())
				}
			}()
			go func() {
				defer wg.Done()
				for i := range 10 {
					w.SetFault(wiretest.PacketFault{
						Delay:    time.Millisecond,
						Jitter:   time.Millisecond,
						DropRate: 0.2,
						Seed:     uint64(i),
					})
					_ = w.SetDeadline(time.Now().Add(50 * time.Millisecond))
					time.Sleep(2 * time.Millisecond)
				}
				_ = w.Close()
			}()

			drainDone := make(chan struct{})
			go func() {
				defer close(drainDone)
				buf := make([]byte, 16)
				for {
					if _, _, err := srv.ReadFrom(buf); err != nil {
						return
					}
				}
			}()

			wg.Wait()
			_ = srv.Close()
			<-drainDone
		})
	})

	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:      time.Millisecond,
				Jitter:     2 * time.Millisecond,
				MaxSegment: 4,
				Seed:       7,
			})

			var wg sync.WaitGroup
			wg.Add(4)
			go func() {
				defer wg.Done()
				for range 10 {
					if _, err := w.Write([]byte("abcdefgh")); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 16)
				for {
					if _, err := w.Read(buf); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				for range 10 {
					if _, err := srv.Write([]byte("12345678")); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				for i := range 5 {
					w.SetFault(wiretest.StreamFault{
						Delay:      time.Millisecond,
						MaxSegment: 3,
						Seed:       uint64(i),
					})
					_ = w.SetDeadline(time.Now().Add(50 * time.Millisecond))
					time.Sleep(2 * time.Millisecond)
				}
				_ = w.Close()
			}()

			drainDone := make(chan struct{})
			go func() {
				defer close(drainDone)
				_, _ = io.Copy(io.Discard, srv)
			}()

			wg.Wait()
			_ = srv.Close()
			<-drainDone
		})
	})

	t.Run("FaultListener", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			pipe := wiretest.NewPipeListener()
			ln := wiretest.WrapListener(pipe, wiretest.StreamFault{
				Delay:      time.Millisecond,
				Jitter:     time.Millisecond,
				MaxSegment: 4,
				Seed:       11,
			})

			var acceptWG sync.WaitGroup
			acceptWG.Add(1)
			go func() {
				defer acceptWG.Done()
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_, _ = conn.Write([]byte("hello world"))
					}(c)
				}
			}()

			var dialWG sync.WaitGroup
			for i := range 6 {
				dialWG.Add(1)
				go func(idx int) {
					defer dialWG.Done()
					if idx%2 == 0 {
						ln.SetFault(wiretest.StreamFault{
							Delay:      time.Millisecond,
							MaxSegment: 3,
							Seed:       uint64(idx),
						})
					}
					c, err := pipe.DialContext(t.Context(), "tcp", ln.Addr().String())
					if err != nil {
						return
					}
					defer c.Close()
					_, _ = io.ReadAll(c)
				}(i)
			}
			dialWG.Wait()
			_ = ln.Close()
			acceptWG.Wait()
		})
	})
}

func TestConcurrentReadersDoNotClobberPending(t *testing.T) {
	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:     100 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})

			go func() {
				_, _ = srv.Write([]byte("A"))
				_, _ = srv.Write([]byte("B"))
			}()

			start := time.Now()
			type readRes struct {
				data string
				at   time.Duration
				err  error
			}
			ch1 := make(chan readRes, 1)
			ch2 := make(chan readRes, 1)
			go func() {
				buf := make([]byte, 4)
				n, err := w.Read(buf)
				ch1 <- readRes{string(buf[:n]), time.Since(start), err}
			}()
			go func() {
				buf := make([]byte, 4)
				n, err := w.Read(buf)
				ch2 <- readRes{string(buf[:n]), time.Since(start), err}
			}()

			r1, r2 := <-ch1, <-ch2
			if r1.err != nil || r2.err != nil {
				t.Fatalf("concurrent reads failed: r1=%+v r2=%+v", r1, r2)
			}
			got := []string{r1.data, r2.data}
			slices.Sort(got)
			if !slices.Equal(got, []string{"A", "B"}) {
				t.Fatalf("got payloads %v, want [A B]", got)
			}
			times := []time.Duration{r1.at, r2.at}
			slices.Sort(times)
			if times[0] != 100*time.Millisecond || times[1] != 200*time.Millisecond {
				t.Fatalf("delivery times = %v, want [100ms 200ms]", times)
			}
		})
	})

	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30061, 30062)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
				Delay:     100 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})
			if _, err := cli.WriteTo([]byte("A"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.WriteTo([]byte("B"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			type readRes struct {
				data string
				at   time.Duration
				err  error
			}
			ch1 := make(chan readRes, 1)
			ch2 := make(chan readRes, 1)
			go func() {
				buf := make([]byte, 8)
				n, _, err := w.ReadFrom(buf)
				ch1 <- readRes{string(buf[:n]), time.Since(start), err}
			}()
			go func() {
				buf := make([]byte, 8)
				n, _, err := w.ReadFrom(buf)
				ch2 <- readRes{string(buf[:n]), time.Since(start), err}
			}()

			r1, r2 := <-ch1, <-ch2
			if r1.err != nil || r2.err != nil {
				t.Fatalf("concurrent ReadFrom failed: r1=%+v r2=%+v", r1, r2)
			}
			got := []string{r1.data, r2.data}
			slices.Sort(got)
			if !slices.Equal(got, []string{"A", "B"}) {
				t.Fatalf("got datagrams %v, want [A B]", got)
			}
			times := []time.Duration{r1.at, r2.at}
			slices.Sort(times)
			if times[0] != 100*time.Millisecond || times[1] != 200*time.Millisecond {
				t.Fatalf("delivery times = %v, want [100ms 200ms]", times)
			}
		})
	})
}

func TestConcurrentOutboundEnforcesExactDisconnectLimit(t *testing.T) {
	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:                20 * time.Millisecond,
				DisconnectAfterBytes: 1,
				Direction:            wiretest.DirOutbound,
			})

			readCh := make(chan []byte, 1)
			go func() {
				b, _ := io.ReadAll(srv)
				readCh <- b
			}()

			errs := make(chan error, 2)
			for _, msg := range []string{"A", "B"} {
				go func(m string) {
					_, err := w.Write([]byte(m))
					errs <- err
				}(msg)
			}

			e1, e2 := <-errs, <-errs
			got := <-readCh
			if len(got) != 1 {
				t.Fatalf("peer received %q (%d bytes), want 1 byte", got, len(got))
			}
			if (e1 == nil) == (e2 == nil) {
				t.Fatalf("expected exactly one success and one ErrDisconnected, got (%v, %v)", e1, e2)
			}
			failErr := e1
			if failErr == nil {
				failErr = e2
			}
			if !errors.Is(failErr, wiretest.ErrDisconnected) {
				t.Fatalf("second writer err = %v, want ErrDisconnected", failErr)
			}
		})
	})

	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30063, 30064)
			defer srv.Close()

			w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Delay:           20 * time.Millisecond,
				DisconnectAfter: 1,
				Direction:       wiretest.DirOutbound,
			})

			errs := make(chan error, 2)
			for _, msg := range []string{"A", "B"} {
				go func(m string) {
					_, err := w.WriteTo([]byte(m), srv.LocalAddr())
					errs <- err
				}(msg)
			}

			e1, e2 := <-errs, <-errs
			if (e1 == nil) == (e2 == nil) {
				t.Fatalf("expected exactly one success and one ErrDisconnected, got (%v, %v)", e1, e2)
			}
			failErr := e1
			if failErr == nil {
				failErr = e2
			}
			if !errors.Is(failErr, wiretest.ErrDisconnected) {
				t.Fatalf("second writer err = %v, want ErrDisconnected", failErr)
			}

			buf := make([]byte, 8)
			n, _, err := srv.ReadFrom(buf)
			if err != nil || n != 1 {
				t.Fatalf("first ReadFrom = (%q, %v), want 1 byte", buf[:n], err)
			}
			_ = srv.SetReadDeadline(time.Now().Add(time.Millisecond))
			if _, _, err := srv.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("unexpected extra datagram: err = %v", err)
			}
		})
	})
}

type unsupportedDeadlineConn struct{ net.Conn }

func (unsupportedDeadlineConn) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (unsupportedDeadlineConn) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (unsupportedDeadlineConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

type unsupportedDeadlinePacketConn struct{ net.PacketConn }

func (unsupportedDeadlinePacketConn) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (unsupportedDeadlinePacketConn) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (unsupportedDeadlinePacketConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

func TestDeadlineSetterErrorDoesNotMutateWrapper(t *testing.T) {
	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapConn(unsupportedDeadlineConn{cli}, wiretest.StreamFault{})
			past := time.Now().Add(-time.Second)
			if err := w.SetReadDeadline(past); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("SetReadDeadline = %v, want ErrUnsupported", err)
			}
			if err := w.SetWriteDeadline(past); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("SetWriteDeadline = %v, want ErrUnsupported", err)
			}
			if err := w.SetDeadline(past); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("SetDeadline = %v, want ErrUnsupported", err)
			}

			go func() { _, _ = srv.Write([]byte("ok")) }()
			buf := make([]byte, 4)
			n, err := w.Read(buf)
			if err != nil || string(buf[:n]) != "ok" {
				t.Fatalf("Read after rejected deadline = (%q, %v), want (ok, nil)", buf[:n], err)
			}
		})
	})

	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30065, 30066)
			defer srv.Close()
			defer cli.Close()

			w := wiretest.WrapPacketConn(unsupportedDeadlinePacketConn{srv}, wiretest.PacketFault{})
			past := time.Now().Add(-time.Second)
			if err := w.SetReadDeadline(past); !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("SetReadDeadline = %v, want ErrUnsupported", err)
			}
			if _, err := cli.WriteTo([]byte("ok"), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			n, _, err := w.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "ok" {
				t.Fatalf("ReadFrom after rejected deadline = (%q, %v), want (ok, nil)", buf[:n], err)
			}
		})
	})
}

func TestConcurrentOutboundJitterPreservesOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPacketPair(30067, 30068)
		defer srv.Close()
		defer cli.Close()

		w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
			Delay:     10 * time.Millisecond,
			Jitter:    5 * time.Second,
			Direction: wiretest.DirOutbound,
			Seed:      0,
		})

		doneA := make(chan error, 1)
		doneB := make(chan error, 1)
		go func() {
			_, err := w.WriteTo([]byte("A"), srv.LocalAddr())
			doneA <- err
		}()
		synctest.Wait()
		go func() {
			_, err := w.WriteTo([]byte("B"), srv.LocalAddr())
			doneB <- err
		}()

		if err := <-doneA; err != nil {
			t.Fatalf("write A: %v", err)
		}
		if err := <-doneB; err != nil {
			t.Fatalf("write B: %v", err)
		}

		buf := make([]byte, 4)
		for _, want := range []string{"A", "B"} {
			n, _, err := srv.ReadFrom(buf)
			if err != nil || string(buf[:n]) != want {
				t.Fatalf("ReadFrom = (%q, %v), want %q", buf[:n], err, want)
			}
		}
	})
}

type countingCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *countingCloseConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

type countingClosePacketConn struct {
	net.PacketConn
	closes atomic.Int32
}

func (c *countingClosePacketConn) Close() error {
	c.closes.Add(1)
	return c.PacketConn.Close()
}

type countingCloseListener struct {
	net.Listener
	closes atomic.Int32
}

func (l *countingCloseListener) Close() error {
	l.closes.Add(1)
	return l.Listener.Close()
}

func TestFaultWrappersCloseIdempotentUnderlyingCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := net.Pipe()
		defer srv.Close()
		cc := &countingCloseConn{Conn: cli}
		fc := wiretest.WrapConn(cc, wiretest.StreamFault{DisconnectAfterBytes: 2, Direction: wiretest.DirOutbound})
		go func() { _, _ = io.ReadAll(srv) }()
		_, _ = fc.Write([]byte("ab"))
		_ = fc.Close()
		_ = fc.Close()
		if got := cc.closes.Load(); got != 1 {
			t.Fatalf("FaultConn underlying Close calls = %d, want 1", got)
		}

		ps, pc := wiretest.NewPacketPair(30069, 30070)
		defer ps.Close()
		cpc := &countingClosePacketConn{PacketConn: pc}
		fpc := wiretest.WrapPacketConn(cpc, wiretest.PacketFault{DisconnectAfter: 1, Direction: wiretest.DirOutbound})
		_, _ = fpc.WriteTo([]byte("x"), ps.LocalAddr())
		_ = fpc.Close()
		_ = fpc.Close()
		if got := cpc.closes.Load(); got != 1 {
			t.Fatalf("FaultPacketConn underlying Close calls = %d, want 1", got)
		}

		cl := &countingCloseListener{Listener: wiretest.NewPipeListener()}
		fl := wiretest.WrapListener(cl, wiretest.StreamFault{})
		_ = fl.Close()
		_ = fl.Close()
		if got := cl.closes.Load(); got != 1 {
			t.Fatalf("FaultListener underlying Close calls = %d, want 1", got)
		}
	})
}

func TestPacketTruncateAtClearsTailBytes(t *testing.T) {
	for _, delay := range []time.Duration{0, 10 * time.Millisecond} {
		t.Run(delay.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, cli := wiretest.NewPacketPair(30077, 30078)
				defer srv.Close()
				defer cli.Close()

				w := wiretest.WrapPacketConn(srv, wiretest.PacketFault{
					TruncateAt: 2,
					Delay:      delay,
					Direction:  wiretest.DirInbound,
				})
				if _, err := cli.WriteTo([]byte("ABCDEF"), srv.LocalAddr()); err != nil {
					t.Fatal(err)
				}
				p := bytes.Repeat([]byte{'.'}, 8)
				n, _, err := w.ReadFrom(p)
				if err != nil || n != 2 || string(p[:n]) != "AB" {
					t.Fatalf("ReadFrom = (%d, %q, %v), want (2, AB, nil)", n, p[:n], err)
				}
				if bytes.Contains(p[n:], []byte("CDEF")) {
					t.Fatalf("truncated tail leaked into caller buffer: %q", p)
				}
			})
		})
	}
}

func TestDelayPlusJitterMaxDurationBoundary(t *testing.T) {
	srvP, cliP := wiretest.NewPacketPair(30081, 30082)
	defer srvP.Close()
	defer cliP.Close()

	srvS, cliS := wiretest.NewPipePair()
	defer srvS.Close()
	defer cliS.Close()

	for _, tc := range []struct {
		delay  time.Duration
		jitter time.Duration
	}{
		{delay: time.Duration(math.MaxInt64), jitter: 1},
		{delay: time.Duration(math.MaxInt64 - 1), jitter: 1},
		{delay: time.Duration(math.MaxInt64 - 1), jitter: 2},
	} {
		fpc := wiretest.WrapPacketConn(cliP, wiretest.PacketFault{Delay: tc.delay, Jitter: tc.jitter})
		fpc.SetFault(wiretest.PacketFault{Delay: tc.delay, Jitter: tc.jitter})

		fc := wiretest.WrapConn(cliS, wiretest.StreamFault{Delay: tc.delay, Jitter: tc.jitter})
		fc.SetFault(wiretest.StreamFault{Delay: tc.delay, Jitter: tc.jitter})
	}

	assertPanics := func(fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatal("expected overflow panic, got nil")
			}
		}()
		fn()
	}
	assertPanics(func() {
		wiretest.WrapPacketConn(cliP, wiretest.PacketFault{Delay: time.Duration(math.MaxInt64), Jitter: 2})
	})
	assertPanics(func() {
		wiretest.WrapConn(cliS, wiretest.StreamFault{Delay: time.Duration(math.MaxInt64), Jitter: 2})
	})
}

type stubWritePacketConn struct {
	net.PacketConn
	writeN   int
	writeErr error
	onWrite  func()
}

func (s *stubWritePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if s.onWrite != nil {
		s.onWrite()
	}
	if s.writeErr != nil {
		return s.writeN, s.writeErr
	}
	return s.writeN, nil
}

func TestFaultPacketConnWriteToUnderlyingErrorAndTruncateBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPacketPair(30083, 30084)
		defer srv.Close()
		defer cli.Close()

		customErr := errors.New("custom underlying packet write failure")
		openStub := &stubWritePacketConn{PacketConn: cli, writeN: 1, writeErr: customErr}
		fpcOpen := wiretest.WrapPacketConn(openStub, wiretest.PacketFault{TruncateAt: 4})
		if n, err := fpcOpen.WriteTo([]byte("abcd"), srv.LocalAddr()); n != 1 || !errors.Is(err, customErr) {
			t.Fatalf("open gate WriteTo error = (%d, %v), want (1, %v)", n, err, customErr)
		}

		var fpcClosing *wiretest.FaultPacketConn
		closingStub := &stubWritePacketConn{
			PacketConn: cli,
			writeN:     2,
			writeErr:   customErr,
			onWrite:    func() { _ = fpcClosing.Close() },
		}
		fpcClosing = wiretest.WrapPacketConn(closingStub, wiretest.PacketFault{})
		if n, err := fpcClosing.WriteTo([]byte("abcd"), srv.LocalAddr()); n != 0 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("closed mid-WriteTo = (%d, %v), want (0, net.ErrClosed)", n, err)
		}

		srv2, cli2 := wiretest.NewPacketPair(30085, 30086)
		defer srv2.Close()
		defer cli2.Close()
		exactStub := &stubWritePacketConn{PacketConn: cli2, writeN: 2}
		fpcExact := wiretest.WrapPacketConn(exactStub, wiretest.PacketFault{TruncateAt: 4, Direction: wiretest.DirOutbound})
		if n, err := fpcExact.WriteTo([]byte("abcd"), srv2.LocalAddr()); err != nil || n != 2 {
			t.Fatalf("len(p)==TruncateAt WriteTo = (%d, %v), want (2, nil)", n, err)
		}
	})
}

func TestFaultConnSetFaultReplaysIdenticalOutboundJitter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPipePair()
		defer srv.Close()
		defer cli.Close()

		fault := wiretest.StreamFault{
			Delay:     5 * time.Millisecond,
			Jitter:    40 * time.Millisecond,
			Direction: wiretest.DirOutbound,
			Seed:      424242,
		}
		fc := wiretest.WrapConn(cli, fault)

		sample := func() []time.Duration {
			out := make([]time.Duration, 10)
			for i := range out {
				start := time.Now()
				if _, err := fc.Write([]byte("x")); err != nil {
					t.Fatalf("Write[%d]: %v", i, err)
				}
				out[i] = time.Since(start)
			}
			return out
		}

		initial := sample()
		fc.SetFault(fault)
		replayed := sample()
		if !slices.Equal(initial, replayed) {
			t.Fatalf("SetFault outbound jitter replay = %v, want %v", replayed, initial)
		}
	})
}

type dataAndEOFConn struct {
	net.Conn
	payload []byte
	read    bool
}

func (c *dataAndEOFConn) Read(b []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	return copy(b, c.payload), io.EOF
}

func TestFaultConnDelayedReadWithDataAndEOF(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPipePair()
		defer srv.Close()
		defer cli.Close()

		fc := wiretest.WrapConn(&dataAndEOFConn{Conn: cli, payload: []byte("tail")}, wiretest.StreamFault{
			Delay:     25 * time.Millisecond,
			Direction: wiretest.DirInbound,
		})

		start := time.Now()
		buf := make([]byte, 8)
		n, err := fc.Read(buf)
		if !errors.Is(err, io.EOF) || string(buf[:n]) != "tail" {
			t.Fatalf("Read = (%d, %q, %v), want (4, \"tail\", io.EOF)", n, buf[:n], err)
		}
		if d := time.Since(start); d != 25*time.Millisecond {
			t.Fatalf("elapsed = %v, want 25ms", d)
		}
	})
}

type slowCloseConn struct {
	net.Conn
	delay      time.Duration
	entered    chan struct{}
	closeErr   error
	closeCalls atomic.Int32
}

func (c *slowCloseConn) Close() error {
	if c.closeCalls.Add(1) == 1 && c.entered != nil {
		close(c.entered)
	}
	time.Sleep(c.delay)
	_ = c.Conn.Close()
	return c.closeErr
}

type slowResetUnsupportedConn struct {
	net.Conn
	resetDelay time.Duration
	entered    chan struct{}
	closeErr   error
	resetCalls atomic.Int32
	closeCalls atomic.Int32
}

func (c *slowResetUnsupportedConn) Reset() error {
	if c.resetCalls.Add(1) == 1 && c.entered != nil {
		close(c.entered)
	}
	time.Sleep(c.resetDelay)
	return errors.ErrUnsupported
}

func (c *slowResetUnsupportedConn) Close() error {
	c.closeCalls.Add(1)
	_ = c.Conn.Close()
	return c.closeErr
}

type slowClosePacketConn struct {
	net.PacketConn
	delay      time.Duration
	entered    chan struct{}
	closeErr   error
	closeCalls atomic.Int32
}

func (c *slowClosePacketConn) Close() error {
	if c.closeCalls.Add(1) == 1 && c.entered != nil {
		close(c.entered)
	}
	time.Sleep(c.delay)
	_ = c.PacketConn.Close()
	return c.closeErr
}

type slowCloseListener struct {
	net.Listener
	delay      time.Duration
	entered    chan struct{}
	closeErr   error
	closeCalls atomic.Int32
}

func (l *slowCloseListener) Close() error {
	if l.closeCalls.Add(1) == 1 && l.entered != nil {
		close(l.entered)
	}
	time.Sleep(l.delay)
	_ = l.Listener.Close()
	return l.closeErr
}

func TestFaultConcurrentCloseSynctestProgress(t *testing.T) {
	t.Run("FaultConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()

			wantErr := errors.New("conn close sentinel")
			raw := &slowCloseConn{
				Conn:     cli,
				delay:    100 * time.Millisecond,
				entered:  make(chan struct{}),
				closeErr: wantErr,
			}
			fc := wiretest.WrapConn(raw, wiretest.StreamFault{})

			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				errCh <- fc.Close()
			}()

			<-raw.entered
			err2 := fc.Close()
			err1 := <-errCh

			if !errors.Is(err1, wantErr) || !errors.Is(err2, wantErr) {
				t.Fatalf("concurrent Close errs = (%v, %v), want (%v, %v)", err1, err2, wantErr, wantErr)
			}
			if got := raw.closeCalls.Load(); got != 1 {
				t.Fatalf("underlying Close calls = %d, want 1", got)
			}
			if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
				t.Fatalf("elapsed = %v, want 100ms", elapsed)
			}
		})
	})

	t.Run("FaultPacketConn", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30201, 30202)
			defer srv.Close()

			wantErr := errors.New("packet close sentinel")
			raw := &slowClosePacketConn{
				PacketConn: cli,
				delay:      100 * time.Millisecond,
				entered:    make(chan struct{}),
				closeErr:   wantErr,
			}
			fpc := wiretest.WrapPacketConn(raw, wiretest.PacketFault{})

			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				errCh <- fpc.Close()
			}()

			<-raw.entered
			err2 := fpc.Close()
			err1 := <-errCh

			if !errors.Is(err1, wantErr) || !errors.Is(err2, wantErr) {
				t.Fatalf("concurrent Close errs = (%v, %v), want (%v, %v)", err1, err2, wantErr, wantErr)
			}
			if got := raw.closeCalls.Load(); got != 1 {
				t.Fatalf("underlying Close calls = %d, want 1", got)
			}
			if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
				t.Fatalf("elapsed = %v, want 100ms", elapsed)
			}
		})
	})

	t.Run("FaultListener", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()

			wantErr := errors.New("listener close sentinel")
			raw := &slowCloseListener{
				Listener: ln,
				delay:    100 * time.Millisecond,
				entered:  make(chan struct{}),
				closeErr: wantErr,
			}
			fln := wiretest.WrapListener(raw, wiretest.StreamFault{})

			start := time.Now()
			errCh := make(chan error, 1)
			go func() {
				errCh <- fln.Close()
			}()

			<-raw.entered
			err2 := fln.Close()
			err1 := <-errCh

			if !errors.Is(err1, wantErr) || !errors.Is(err2, wantErr) {
				t.Fatalf("concurrent Close errs = (%v, %v), want (%v, %v)", err1, err2, wantErr, wantErr)
			}
			if got := raw.closeCalls.Load(); got != 1 {
				t.Fatalf("underlying Close calls = %d, want 1", got)
			}
			if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
				t.Fatalf("elapsed = %v, want 100ms", elapsed)
			}
		})
	})

	t.Run("FaultConnResetUnsupportedConcurrentClose", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()

			wantCloseErr := errors.New("fallback close sentinel")
			raw := &slowResetUnsupportedConn{
				Conn:       cli,
				resetDelay: 100 * time.Millisecond,
				entered:    make(chan struct{}),
				closeErr:   wantCloseErr,
			}
			fc := wiretest.WrapConn(raw, wiretest.StreamFault{})

			start := time.Now()
			resetCh := make(chan error, 1)
			go func() {
				resetCh <- fc.Reset()
			}()

			<-raw.entered
			closeErr := fc.Close()
			resetErr := <-resetCh

			if !errors.Is(resetErr, errors.ErrUnsupported) {
				t.Fatalf("Reset err = %v, want errors.ErrUnsupported", resetErr)
			}
			if !errors.Is(closeErr, wantCloseErr) {
				t.Fatalf("Close err = %v, want %v", closeErr, wantCloseErr)
			}
			if got := raw.closeCalls.Load(); got != 1 {
				t.Fatalf("underlying Close calls = %d, want 1", got)
			}
			if elapsed := time.Since(start); elapsed != 100*time.Millisecond {
				t.Fatalf("elapsed = %v, want 100ms", elapsed)
			}
		})
	})
}

func TestFaultConnSetFaultDoesNotResegmentPendingRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPipePair()
		defer srv.Close()
		defer cli.Close()

		fc := wiretest.WrapConn(cli, wiretest.StreamFault{
			Delay:     50 * time.Millisecond,
			Direction: wiretest.DirInbound,
		})

		if _, err := srv.Write([]byte("abcd")); err != nil {
			t.Fatalf("srv.Write: %v", err)
		}

		start := time.Now()
		if err := fc.SetReadDeadline(start.Add(10 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		buf := make([]byte, 4)
		if n, err := fc.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("timed-out Read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
		}

		if err := fc.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("clear SetReadDeadline: %v", err)
		}
		fc.SetFault(wiretest.StreamFault{
			MaxSegment: 1,
			Direction:  wiretest.DirInbound,
		})

		n, err := fc.Read(buf)
		if err != nil || string(buf[:n]) != "abcd" {
			t.Fatalf("Read after SetFault = (%d, %q, %v), want (4, \"abcd\", nil)", n, buf[:n], err)
		}
		if elapsed := time.Since(start); elapsed != 50*time.Millisecond {
			t.Fatalf("elapsed = %v, want 50ms", elapsed)
		}
	})
}

func TestFaultSetFaultMidFlightCountsTowardDisconnect(t *testing.T) {
	t.Run("Stream", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()

			if err := srv.SetReadBufferSize(0); err != nil {
				t.Fatalf("SetReadBufferSize(0): %v", err)
			}
			fc := wiretest.WrapConn(cli, wiretest.StreamFault{
				Direction: wiretest.DirInbound,
			})

			type writeRes struct {
				n   int
				err error
			}
			writeDone := make(chan writeRes, 1)
			go func() {
				n, err := fc.Write([]byte("abcd"))
				writeDone <- writeRes{n: n, err: err}
			}()

			synctest.Wait()

			fc.SetFault(wiretest.StreamFault{
				Direction:            wiretest.DirOutbound,
				DisconnectAfterBytes: 4,
			})

			if err := srv.SetReadBufferSize(16); err != nil {
				t.Fatalf("SetReadBufferSize(16): %v", err)
			}
			got := make([]byte, 4)
			if _, err := io.ReadFull(srv, got); err != nil || string(got) != "abcd" {
				t.Fatalf("srv ReadFull = (%q, %v), want (\"abcd\", nil)", got, err)
			}

			res := <-writeDone
			if res.n != 4 || res.err != nil {
				t.Fatalf("in-flight Write = (%d, %v), want (4, nil)", res.n, res.err)
			}

			if n, err := fc.Write([]byte("x")); !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("subsequent Write = (%d, %v), want ErrDisconnected", n, err)
			}
		})
	})

	t.Run("Packet", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPacketPair(30211, 30212)
			defer srv.Close()
			defer cli.Close()

			for i := range 64 {
				if _, err := cli.WriteTo([]byte{byte(i)}, srv.LocalAddr()); err != nil {
					t.Fatalf("fill WriteTo[%d]: %v", i, err)
				}
			}

			fpc := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
				Direction: wiretest.DirInbound,
			})

			type writeRes struct {
				n   int
				err error
			}
			writeDone := make(chan writeRes, 1)
			go func() {
				n, err := fpc.WriteTo([]byte("last"), srv.LocalAddr())
				writeDone <- writeRes{n: n, err: err}
			}()

			synctest.Wait()

			fpc.SetFault(wiretest.PacketFault{
				Direction:       wiretest.DirOutbound,
				DisconnectAfter: 1,
			})

			var buf [16]byte
			if _, _, err := srv.ReadFrom(buf[:]); err != nil {
				t.Fatalf("drain 1: %v", err)
			}
			res := <-writeDone
			if res.n != 4 || res.err != nil {
				t.Fatalf("in-flight WriteTo = (%d, %v), want (4, nil)", res.n, res.err)
			}
			if _, _, err := srv.ReadFrom(buf[:]); err != nil {
				t.Fatalf("drain 2: %v", err)
			}

			if n, err := fpc.WriteTo([]byte("after"), srv.LocalAddr()); !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("subsequent WriteTo = (%d, %v), want ErrDisconnected", n, err)
			}
		})
	})
}

func TestFaultConnStagedInboundReadDrainsBeforePeerReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPipePair()
		defer srv.Close()
		defer cli.Close()

		fc := wiretest.WrapConn(cli, wiretest.StreamFault{
			Delay:     50 * time.Millisecond,
			Direction: wiretest.DirInbound,
		})

		if _, err := srv.Write([]byte("staged")); err != nil {
			t.Fatalf("srv.Write: %v", err)
		}

		start := time.Now()
		if err := fc.SetReadDeadline(start.Add(10 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		buf := make([]byte, 16)
		if n, err := fc.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("staging Read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
		}
		if err := fc.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("clear SetReadDeadline: %v", err)
		}

		if err := srv.Reset(); err != nil {
			t.Fatalf("srv.Reset: %v", err)
		}

		n, err := fc.Read(buf)
		if err != nil || string(buf[:n]) != "staged" {
			t.Fatalf("Read staged bytes after peer Reset = (%q, %v), want (\"staged\", nil)", buf[:n], err)
		}
		if elapsed := time.Since(start); elapsed != 50*time.Millisecond {
			t.Fatalf("staged Read elapsed = %v, want 50ms", elapsed)
		}

		if n, err := fc.Read(buf); n != 0 || !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("subsequent Read after peer Reset = (%d, %v), want (0, syscall.ECONNRESET)", n, err)
		}
	})
}

func TestFaultConnStagedInboundDisconnectLimit(t *testing.T) {
	t.Run("SetFaultInboundLimit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			f := wiretest.WrapConn(cli, wiretest.StreamFault{Delay: time.Second, Direction: wiretest.DirInbound})
			defer f.Close()

			if _, err := srv.Write([]byte("abcd")); err != nil {
				t.Fatalf("srv.Write: %v", err)
			}
			buf := make([]byte, 4)
			if err := f.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			if n, err := f.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("staging read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}

			f.SetFault(wiretest.StreamFault{Direction: wiretest.DirInbound, DisconnectAfterBytes: 2})
			if err := f.SetReadDeadline(time.Time{}); err != nil {
				t.Fatalf("clear SetReadDeadline: %v", err)
			}
			n, err := f.Read(buf)
			if string(buf[:n]) != "ab" || err != nil {
				t.Fatalf("Read = (%q, %v), want (\"ab\", nil)", buf[:n], err)
			}
			if _, err = f.Read(buf); !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("next read err = %v, want ErrDisconnected", err)
			}
		})
	})

	t.Run("SharedDirBothLimit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			f := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:                time.Second,
				Direction:            wiretest.DirBoth,
				DisconnectAfterBytes: 4,
			})
			defer f.Close()

			if _, err := srv.Write([]byte("abcd")); err != nil {
				t.Fatalf("srv.Write: %v", err)
			}
			if err := f.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			b := make([]byte, 4)
			if n, err := f.Read(b); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("staging read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
			if err := f.SetReadDeadline(time.Time{}); err != nil {
				t.Fatalf("clear SetReadDeadline: %v", err)
			}

			nw, err := f.Write([]byte("123"))
			if nw != 3 || err != nil {
				t.Fatalf("Write = (%d, %v), want (3, nil)", nw, err)
			}
			nr, err := f.Read(b)
			if nr != 1 || string(b[:nr]) != "a" || err != nil {
				t.Fatalf("total %d (read %q, err %v), want total 4 (read \"a\", nil)", nw+nr, b[:nr], err)
			}
			if _, err = f.Read(b); !errors.Is(err, wiretest.ErrDisconnected) {
				t.Fatalf("next read err = %v, want ErrDisconnected", err)
			}
		})
	})
}
