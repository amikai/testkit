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
				Direction: wiretest.Both,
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
				Direction: wiretest.Both,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Inbound,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Inbound,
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
				Direction: wiretest.Inbound,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Outbound,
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
				Direction: wiretest.Inbound,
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
			if dir == wiretest.Outbound {
				w := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
					DropRate:  rate,
					Direction: wiretest.Outbound,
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
					Direction: wiretest.Inbound,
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

	for _, dir := range []wiretest.Direction{wiretest.Outbound, wiretest.Inbound} {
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

func TestPacketMTUTruncation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := wiretest.NewPacketPair(30017, 30018)
		defer srv.Close()
		defer cli.Close()

		wOut := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
			MTU:       5,
			Direction: wiretest.Outbound,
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
			MTU:       4,
			Direction: wiretest.Inbound,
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
				Direction:  wiretest.Outbound,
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
				Direction:  wiretest.Inbound,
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
				Direction:       wiretest.Outbound,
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

			if _, err := w.WriteTo([]byte("after"), srv.LocalAddr()); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after disconnect = %v, want net.ErrClosed", err)
			}
			if err := <-readErr; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("blocked reader err = %v, want net.ErrClosed", err)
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
				Direction:       wiretest.Inbound,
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
			if _, _, err := w.ReadFrom(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("ReadFrom after disconnect = %v, want net.ErrClosed", err)
			}
		})
	})
}

func TestStreamDisconnectAfterBytes(t *testing.T) {
	t.Run("mid-buffer write returns remaining and ErrClosed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				DisconnectAfterBytes: 5,
				MaxSegment:           3,
				Direction:            wiretest.Outbound,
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
			if n != 5 || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Write = (%d, %v), want (5, net.ErrClosed)", n, err)
			}
			got := <-readAllCh
			if !bytes.Equal(got, []byte("hello")) {
				t.Fatalf("peer saw %q, want %q", got, "hello")
			}
			if _, err := w.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Write after disconnect = %v, want net.ErrClosed", err)
			}
		})
	})

	t.Run("exact-boundary write returns nil then closes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				DisconnectAfterBytes: 5,
				Direction:            wiretest.Outbound,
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
			if _, err := w.Write([]byte("!")); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("next Write = %v, want net.ErrClosed", err)
			}
		})
	})

	t.Run("read limit returns boundary read then ErrClosed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()

			w := wiretest.WrapConn(cli, wiretest.StreamFault{
				Delay:                20 * time.Millisecond,
				DisconnectAfterBytes: 4,
				Direction:            wiretest.Inbound,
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
			if _, err := w.Read(buf); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read after limit = %v, want net.ErrClosed", err)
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
				Direction: wiretest.Inbound,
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
				Direction:  wiretest.Outbound,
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
				Direction: wiretest.Outbound,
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

			w.SetFault(wiretest.PacketFault{DropFirst: 1, Direction: wiretest.Outbound})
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
				Direction:            wiretest.Outbound,
			})
			if _, err := w.Write([]byte("12345678")); err != nil {
				t.Fatal(err)
			}
			w.SetFault(wiretest.StreamFault{
				DisconnectAfterBytes: 10,
				Direction:            wiretest.Outbound,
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
		pipe := wiretest.NewPipeListener()
		ln := wiretest.WrapListener(pipe, wiretest.StreamFault{
			Delay:                10 * time.Millisecond,
			Jitter:               50 * time.Millisecond,
			DisconnectAfterBytes: 5,
			Direction:            wiretest.Outbound,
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
			cliConn, err := pipe.DialContext(t.Context(), "tcp", ln.Addr().String())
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
			t.Fatalf("derived seeds 100 and 101 produced identical jitter delay %v", d1)
		}

		checkDirectSeed := func(seed uint64) time.Duration {
			s, c := net.Pipe()
			defer s.Close()
			defer c.Close()
			w := wiretest.WrapConn(s, wiretest.StreamFault{
				Delay:                10 * time.Millisecond,
				Jitter:               50 * time.Millisecond,
				DisconnectAfterBytes: 5,
				Direction:            wiretest.Outbound,
				Seed:                 seed,
			})
			go func() { _, _ = io.ReadAll(c) }()
			start := time.Now()
			_, _ = w.Write([]byte("0123456789"))
			return time.Since(start)
		}
		if want1 := checkDirectSeed(100); d1 != want1 {
			t.Fatalf("conn 0 delay = %v, want %v (seed 100)", d1, want1)
		}
		if want2 := checkDirectSeed(101); d2 != want2 {
			t.Fatalf("conn 1 delay = %v, want %v (seed 101)", d2, want2)
		}

		ln.SetFault(wiretest.StreamFault{})
		got3, d3 := dialAndMeasure()
		if string(got3) != "0123456789" || d3 != 0 {
			t.Fatalf("conn 3 after SetFault = (%q, %v), want (0123456789, 0)", got3, d3)
		}
	})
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
		{"negative DropFirst", wiretest.PacketFault{DropFirst: -1}},
		{"DropRate < 0", wiretest.PacketFault{DropRate: -0.1}},
		{"DropRate > 1", wiretest.PacketFault{DropRate: 1.1}},
		{"DropRate NaN", wiretest.PacketFault{DropRate: math.NaN()}},
		{"negative MTU", wiretest.PacketFault{MTU: -1}},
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
				Delay:    time.Millisecond,
				Jitter:   2 * time.Millisecond,
				DropRate: 0.25,
				MTU:      8,
				Seed:     1,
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

			// Drain srv so writers never stall on full ring buffer.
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
