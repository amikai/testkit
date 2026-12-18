package dstnet_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/test/internal/dstnet"
)

func TestPacketHubMultiClientRoutingAndConnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := dstnet.NewPacketHub(42, dstnet.LinkConfig{
			MinDelay: 5 * time.Millisecond,
			MaxDelay: 5 * time.Millisecond,
		})
		defer hub.Close()

		srv := hub.Bind(9000)
		cli1 := hub.Connect(0, 9000)
		cli2 := hub.Connect(0, 9000)
		rogue := hub.Bind(9999)

		if srv.RemoteAddr() != nil {
			t.Fatalf("unconnected Bind RemoteAddr = %v, want nil", srv.RemoteAddr())
		}
		if _, err := srv.Write([]byte("nope")); !errors.Is(err, syscall.EDESTADDRREQ) {
			t.Fatalf("unconnected Write err = %v, want EDESTADDRREQ", err)
		}

		start := time.Now()
		if _, err := cli1.Write([]byte("from-cli1")); err != nil {
			t.Fatalf("cli1 Write: %v", err)
		}
		if _, err := cli2.Write([]byte("from-cli2")); err != nil {
			t.Fatalf("cli2 Write: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("Write blocked virtual clock by %v, want 0", elapsed)
		}

		buf := make([]byte, 64)
		got := make(map[string]net.Addr)
		for range 2 {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				t.Fatalf("srv ReadFrom: %v", err)
			}
			got[string(buf[:n])] = from
		}
		if elapsed := time.Since(start); elapsed != 5*time.Millisecond {
			t.Fatalf("ReadFrom elapsed = %v, want 5ms", elapsed)
		}
		if got["from-cli1"].String() != cli1.LocalAddr().String() {
			t.Fatalf("cli1 source = %v, want %v", got["from-cli1"], cli1.LocalAddr())
		}
		if got["from-cli2"].String() != cli2.LocalAddr().String() {
			t.Fatalf("cli2 source = %v, want %v", got["from-cli2"], cli2.LocalAddr())
		}

		// Rogue packet to connected cli1 must be filtered out; srv reply must arrive.
		if _, err := rogue.WriteTo([]byte("spoof"), cli1.LocalAddr()); err != nil {
			t.Fatalf("rogue WriteTo: %v", err)
		}
		if _, err := srv.WriteTo([]byte("reply-1"), got["from-cli1"]); err != nil {
			t.Fatalf("srv WriteTo cli1: %v", err)
		}
		if _, err := srv.WriteTo([]byte("reply-2"), got["from-cli2"]); err != nil {
			t.Fatalf("srv WriteTo cli2: %v", err)
		}

		n1, err := cli1.Read(buf)
		if err != nil || string(buf[:n1]) != "reply-1" {
			t.Fatalf("cli1 Read = (%q, %v), want reply-1", buf[:n1], err)
		}
		n2, err := cli2.Read(buf)
		if err != nil || string(buf[:n2]) != "reply-2" {
			t.Fatalf("cli2 Read = (%q, %v), want reply-2", buf[:n2], err)
		}
	})
}

func TestPacketHubGenuineInFlightReordering(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := dstnet.NewPacketHub(20261218, dstnet.LinkConfig{
			MinDelay: 2 * time.Millisecond,
			MaxDelay: 60 * time.Millisecond,
		})
		defer hub.Close()

		sender := hub.Bind(10001)
		receiver := hub.Bind(10002)

		const total = 32
		sendStart := time.Now()
		for i := range total {
			if _, err := sender.WriteTo([]byte{byte(i)}, receiver.LocalAddr()); err != nil {
				t.Fatalf("WriteTo[%d]: %v", i, err)
			}
		}
		if d := time.Since(sendStart); d != 0 {
			t.Fatalf("non-blocking burst WriteTo advanced clock by %v, want 0", d)
		}
		if hub.InFlight() != total {
			t.Fatalf("InFlight = %d, want %d", hub.InFlight(), total)
		}

		var order []byte
		var prevTime time.Time
		buf := make([]byte, 8)
		for range total {
			n, _, err := receiver.ReadFrom(buf)
			if err != nil || n != 1 {
				t.Fatalf("ReadFrom = (%d, %v)", n, err)
			}
			now := time.Now()
			if now.Before(prevTime) {
				t.Fatalf("delivery timestamp went backwards: %v < %v", now, prevTime)
			}
			prevTime = now
			order = append(order, buf[0])
		}

		sawOutOfOrder := false
		for i := 1; i < len(order); i++ {
			if order[i] < order[i-1] {
				sawOutOfOrder = true
				break
			}
		}
		st := hub.Stats()
		if !sawOutOfOrder || st.Reordered == 0 {
			t.Fatalf("expected genuine packet reordering, got order=%v stats=%+v", order, st)
		}
		if st.Sent != total || st.Delivered != total {
			t.Fatalf("stats Sent/Delivered = (%d, %d), want (%d, %d)", st.Sent, st.Delivered, total, total)
		}
	})
}

func TestPacketHubDuplicationTruncationAndOneBitCorruption(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := dstnet.NewPacketHub(777, dstnet.LinkConfig{
			MinDelay:    5 * time.Millisecond,
			MaxDelay:    15 * time.Millisecond,
			DupRate:     1.0,
			CorruptRate: 1.0,
		})
		defer hub.Close()

		a := hub.Bind(11001)
		b := hub.Bind(11002)

		orig := bytes.Repeat([]byte{0x5A}, 24)
		if _, err := a.WriteTo(orig, b.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		buf1 := make([]byte, 64)
		n1, _, err := b.ReadFrom(buf1)
		if err != nil || n1 != len(orig) {
			t.Fatalf("first copy = (%d, %v)", n1, err)
		}
		t1 := time.Now()

		buf2 := make([]byte, 64)
		n2, _, err := b.ReadFrom(buf2)
		if err != nil || n2 != len(orig) {
			t.Fatalf("duplicate copy = (%d, %v)", n2, err)
		}
		t2 := time.Now()
		if !t2.After(t1) {
			t.Fatalf("duplicate arrived at %v, want > %v", t2, t1)
		}
		if !bytes.Equal(buf1[:n1], buf2[:n2]) {
			t.Fatalf("duplicate payload differs from primary")
		}

		bitDiffs := 0
		for i := range orig {
			bitDiffs += bits.OnesCount8(orig[i] ^ buf1[i])
		}
		if bitDiffs != 1 {
			t.Fatalf("1-bit corruption produced %d bit flips, want 1", bitDiffs)
		}

		// Reconfigure for guaranteed truncation capped at MaxTruncate=6.
		hub.SetConfig(dstnet.LinkConfig{
			TruncateRate: 1.0,
			MaxTruncate:  6,
		})
		if _, err := a.WriteTo(orig, b.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		n3, _, err := b.ReadFrom(buf1)
		if err != nil || n3 < 1 || n3 > 6 {
			t.Fatalf("truncated len = %d (err=%v), want in [1, 6]", n3, err)
		}

		st := hub.Stats()
		if st.Duplicated != 1 || st.Corrupted != 1 || st.Truncated != 1 {
			t.Fatalf("unexpected fault stats: %+v", st)
		}
	})
}

func TestPacketHubAsymmetricPartitionAndHealAll(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := dstnet.NewPacketHub(99, dstnet.LinkConfig{
			MinDelay: 5 * time.Millisecond,
			MaxDelay: 5 * time.Millisecond,
		})
		defer hub.Close()

		a := hub.Bind(12001)
		b := hub.Bind(12002)

		// Block A -> B only; B -> A must still flow.
		hub.SetPartition(a.LocalAddr(), b.LocalAddr(), true)

		if _, err := a.WriteTo([]byte("blocked"), b.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		if _, err := b.WriteTo([]byte("reverse-ok"), a.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		buf := make([]byte, 32)
		n, _, err := a.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "reverse-ok" {
			t.Fatalf("reverse path B->A failed: (%q, %v)", buf[:n], err)
		}

		_ = b.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if _, _, err := b.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("blocked A->B ReadFrom err = %v, want os.ErrDeadlineExceeded", err)
		}
		_ = b.SetReadDeadline(time.Time{})

		hub.HealAll()
		if _, err := a.WriteTo([]byte("healed"), b.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		n, _, err = b.ReadFrom(buf)
		if err != nil || string(buf[:n]) != "healed" {
			t.Fatalf("healed A->B failed: (%q, %v)", buf[:n], err)
		}
		if hub.Stats().Partitioned != 1 {
			t.Fatalf("Partitioned = %d, want 1", hub.Stats().Partitioned)
		}
	})
}

func TestPacketHubDeadlinesCloseWakeupAndZeroLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	synctest.Test(t, func(t *testing.T) {
		hub := dstnet.NewPacketHub(1234, dstnet.LinkConfig{
			MinDelay: time.Hour,
			MaxDelay: time.Hour,
			QueueCap: 2,
		})

		a := hub.Bind(13001)
		b := hub.Bind(13002)

		// Past write deadline fails with os.ErrDeadlineExceeded.
		_ = a.SetWriteDeadline(time.Now().Add(-time.Millisecond))
		if _, err := a.WriteTo([]byte("expired"), b.LocalAddr()); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expired WriteTo err = %v, want os.ErrDeadlineExceeded", err)
		}
		_ = a.SetDeadline(time.Time{})

		// Put a 1h packet in flight; hub.Close must cancel it in 0 virtual ns
		// and wake blocked ReadFrom with net.ErrClosed.
		if _, err := a.WriteTo([]byte("long-flight"), b.LocalAddr()); err != nil {
			t.Fatal(err)
		}

		readErr := make(chan error, 1)
		go func() {
			buf := make([]byte, 16)
			_, _, err := b.ReadFrom(buf)
			readErr <- err
		}()
		synctest.Wait()

		closeStart := time.Now()
		if err := hub.Close(); err != nil {
			t.Fatalf("hub.Close: %v", err)
		}
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("hub.Close waited %v for 1h in-flight timer, want 0", d)
		}
		if err := <-readErr; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("woken ReadFrom err = %v, want net.ErrClosed", err)
		}
	})
	after := runtime.NumGoroutine()
	if after > before+1 {
		t.Fatalf("goroutine count grew from %d to %d after bubble exit", before, after)
	}
}

func TestPacketHubQueueOverflowAndDynamicDeadlineWakeup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hub := dstnet.NewPacketHub(88, dstnet.LinkConfig{
			QueueCap: 2,
		})
		defer hub.Close()

		a := hub.Bind(14001)
		b := hub.Bind(14002)

		for i := range 4 {
			if _, err := a.WriteTo([]byte{byte(i)}, b.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		st := hub.Stats()
		if st.Delivered != 2 || st.QueueDropped != 2 {
			t.Fatalf("QueueCap=2 stats: Delivered=%d QueueDropped=%d, want (2, 2)", st.Delivered, st.QueueDropped)
		}
		buf := make([]byte, 8)
		for want := range 2 {
			n, _, err := b.ReadFrom(buf)
			if err != nil || n != 1 || int(buf[0]) != want {
				t.Fatalf("ReadFrom[%d] = (%v, %v)", want, buf[:n], err)
			}
		}

		// Blocked ReadFrom with 1h deadline woken early at +15ms by SetReadDeadline.
		start := time.Now()
		_ = b.SetReadDeadline(start.Add(time.Hour))
		errCh := make(chan error, 1)
		go func() {
			_, _, err := b.ReadFrom(buf)
			errCh <- err
		}()
		synctest.Wait()
		time.Sleep(15 * time.Millisecond)
		_ = b.SetReadDeadline(time.Now().Add(5 * time.Millisecond))
		if err := <-errCh; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("shortened deadline err = %v, want os.ErrDeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed != 20*time.Millisecond {
			t.Fatalf("shortened deadline elapsed = %v, want 20ms", elapsed)
		}
	})
}

func TestSeededStreamListenerSegmentationAndReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sh := dstnet.NewStreamHub(555, dstnet.StreamConfig{
			MinDelay:          2 * time.Millisecond,
			MaxDelay:          6 * time.Millisecond,
			MaxJitter:         4 * time.Millisecond,
			MinSegment:        3,
			MaxSegment:        7,
			DisconnectRate:    1.0,
			MinDisconnectByte: 12,
			MaxDisconnectByte: 16,
			ResetRate:         1.0,
		})
		defer sh.Close()

		ln := sh.Listen("proto-a")
		srvDone := make(chan error, 1)
		go func() {
			srvConn, err := ln.Accept()
			if err != nil {
				srvDone <- err
				return
			}
			defer srvConn.Close()
			_, err = io.Copy(io.Discard, srvConn)
			srvDone <- err
		}()

		cliConn, err := ln.DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer cliConn.Close()

		payload := bytes.Repeat([]byte("abcdef0123456789"), 8)
		_, _ = cliConn.Write(payload)
		if err := <-srvDone; err == nil {
			t.Fatal("expected server FaultConn to disconnect mid-stream")
		}

		// Peer should observe ECONNRESET due to ResetRate=1.0 on PipeConn.
		_, rerr := cliConn.Read(make([]byte, 16))
		if !errors.Is(rerr, syscall.ECONNRESET) {
			t.Fatalf("client Read after server ResetOnDisconnect = %v, want ECONNRESET", rerr)
		}
		st := ln.Stats()
		if st.Accepted != 1 || st.SegmentedConns != 1 || st.Disconnects != 1 || st.Resets != 1 {
			t.Fatalf("unexpected StreamStats: %+v", st)
		}
	})
}

type packetTraceEvent struct {
	atNano   int64
	receiver int
	from     string
	data     string
	errKind  string
}

type packetTraceResult struct {
	events []packetTraceEvent
	stats  dstnet.PacketStats
}

func runPacketReplayWorkload(t *testing.T, seed uint64, steps int) packetTraceResult {
	t.Helper()
	var out packetTraceResult
	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		ctrl := rand.New(rand.NewPCG(seed, 0xA5A5))
		cfg := dstnet.LinkConfig{
			MinDelay:     time.Duration(1+ctrl.IntN(5)) * time.Millisecond,
			MaxDelay:     time.Duration(10+ctrl.IntN(35)) * time.Millisecond,
			DropRate:     0.15,
			DupRate:      0.20,
			TruncateRate: 0.12,
			CorruptRate:  0.15,
			MaxTruncate:  10,
			QueueCap:     16,
		}
		hub := dstnet.NewPacketHub(seed, cfg)
		defer hub.Close()

		eps := []*dstnet.PacketEndpoint{
			hub.Bind(15000),
			hub.Bind(15001),
			hub.Bind(15002),
			hub.Bind(15003),
		}

		buf := make([]byte, 64)
		for step := range steps {
			switch ctrl.IntN(5) {
			case 0, 1: // send burst of 1..3 datagrams across random endpoints
				burst := 1 + ctrl.IntN(3)
				for b := range burst {
					srcIdx := ctrl.IntN(len(eps))
					dstIdx := (srcIdx + 1 + ctrl.IntN(len(eps)-1)) % len(eps)
					msg := fmt.Sprintf("s%d-b%d-%04x", step, b, ctrl.Uint32()&0xffff)
					if _, err := eps[srcIdx].WriteTo([]byte(msg), eps[dstIdx].LocalAddr()); err != nil {
						t.Fatalf("WriteTo: %v", err)
					}
				}

			case 2: // timed receive on one endpoint
				rxIdx := ctrl.IntN(len(eps))
				wait := time.Duration(3+ctrl.IntN(20)) * time.Millisecond
				_ = eps[rxIdx].SetReadDeadline(time.Now().Add(wait))
				n, from, err := eps[rxIdx].ReadFrom(buf)
				ev := packetTraceEvent{
					atNano:   time.Since(epoch).Nanoseconds(),
					receiver: rxIdx,
				}
				if err != nil {
					if errors.Is(err, os.ErrDeadlineExceeded) {
						ev.errKind = "timeout"
					} else {
						ev.errKind = err.Error()
					}
				} else {
					ev.from = from.String()
					ev.data = string(buf[:n])
				}
				out.events = append(out.events, ev)

			case 3: // toggle asymmetric partition or heal
				if ctrl.IntN(3) == 0 {
					hub.HealAll()
				} else {
					i := ctrl.IntN(len(eps))
					j := (i + 1 + ctrl.IntN(len(eps)-1)) % len(eps)
					hub.SetPartition(eps[i].LocalAddr(), eps[j].LocalAddr(), ctrl.IntN(2) == 0)
				}

			case 4: // virtual clock advance + settle
				time.Sleep(time.Duration(1+ctrl.IntN(15)) * time.Millisecond)
				synctest.Wait()
			}
		}

		// Drain remaining in-flight packets after advancing past MaxDelay*2.
		hub.HealAll()
		time.Sleep(120 * time.Millisecond)
		synctest.Wait()
		for i, ep := range eps {
			for {
				n, from, ok := ep.TryReadFrom(buf)
				if !ok {
					break
				}
				out.events = append(out.events, packetTraceEvent{
					atNano:   time.Since(epoch).Nanoseconds(),
					receiver: i,
					from:     from.String(),
					data:     string(buf[:n]),
				})
			}
		}
		out.stats = hub.Stats()
	})
	return out
}

func TestRapidPacketHubSeedReplayDeterminism(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		seed := rapid.Uint64().Draw(rt, "seed")
		steps := rapid.IntRange(15, 45).Draw(rt, "steps")

		run1 := runPacketReplayWorkload(t, seed, steps)
		run2 := runPacketReplayWorkload(t, seed, steps)

		if run1.stats != run2.stats {
			rt.Fatalf("seed %d Stats diverged:\nrun1=%+v\nrun2=%+v", seed, run1.stats, run2.stats)
		}
		if len(run1.events) != len(run2.events) {
			rt.Fatalf("seed %d event len diverged: %d vs %d", seed, len(run1.events), len(run2.events))
		}
		for i := range run1.events {
			if run1.events[i] != run2.events[i] {
				rt.Fatalf("seed %d event[%d] diverged:\nrun1=%+v\nrun2=%+v", seed, i, run1.events[i], run2.events[i])
			}
		}
	})
}

func TestRapidStreamListenerSeedReplayDeterminism(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		seed := rapid.Uint64().Draw(rt, "seed")
		conns := rapid.IntRange(3, 8).Draw(rt, "conns")

		runOnce := func() ([]string, dstnet.StreamStats) {
			var traces []string
			var st dstnet.StreamStats
			synctest.Test(t, func(t *testing.T) {
				epoch := time.Now()
				ln := dstnet.NewSeededStreamListener(seed, dstnet.StreamConfig{
					MinDelay:          time.Millisecond,
					MaxDelay:          8 * time.Millisecond,
					MaxJitter:         5 * time.Millisecond,
					MinSegment:        4,
					MaxSegment:        24,
					DisconnectRate:    0.45,
					MinDisconnectByte: 10,
					MaxDisconnectByte: 60,
					ResetRate:         0.5,
				})
				defer ln.Close()

				for idx := range conns {
					srvCh := make(chan string, 1)
					go func() {
						sc, err := ln.Accept()
						if err != nil {
							srvCh <- "accept-err"
							return
						}
						defer sc.Close()
						buf := make([]byte, 32)
						total := 0
						for {
							n, rerr := sc.Read(buf)
							total += n
							if n > 0 {
								_, _ = sc.Write(buf[:n])
							}
							if rerr != nil {
								srvCh <- fmt.Sprintf("srv:%d:%T", total, rerr)
								return
							}
						}
					}()

					cc, err := ln.DialContext(context.Background(), "tcp", "localhost:0")
					if err != nil {
						t.Fatalf("DialContext: %v", err)
					}
					msg := fmt.Sprintf("conn-%d-payload-0123456789ABCDEF", idx)
					_, werr := cc.Write([]byte(msg))
					if cw, ok := cc.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					srvSummary := <-srvCh
					echo, rerr := io.ReadAll(cc)
					_ = cc.Close()
					traces = append(traces, fmt.Sprintf("t=%d|echo=%q|werr=%s|rerr=%s|%s",
						time.Since(epoch).Nanoseconds(), string(echo), errTag(werr), errTag(rerr), srvSummary))
				}
				st = ln.Stats()
			})
			return traces, st
		}

		tr1, st1 := runOnce()
		tr2, st2 := runOnce()
		if st1 != st2 {
			rt.Fatalf("seed %d StreamStats diverged: %+v vs %+v", seed, st1, st2)
		}
		if len(tr1) != len(tr2) {
			rt.Fatalf("seed %d trace len diverged: %d vs %d", seed, len(tr1), len(tr2))
		}
		for i := range tr1 {
			if tr1[i] != tr2[i] {
				rt.Fatalf("seed %d conn[%d] trace diverged:\nrun1=%s\nrun2=%s", seed, i, tr1[i], tr2[i])
			}
		}
	})
}

func errTag(err error) string {
	switch {
	case err == nil:
		return "nil"
	case errors.Is(err, syscall.ECONNRESET):
		return "ECONNRESET"
	case errors.Is(err, io.ErrClosedPipe):
		return "ErrClosedPipe"
	case errors.Is(err, io.EOF):
		return "EOF"
	case errors.Is(err, net.ErrClosed):
		return "ErrClosed"
	default:
		return err.Error()
	}
}
