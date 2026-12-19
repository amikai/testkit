package ntptest

import (
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

func TestNTPCoreStatefulRandomWalk(t *testing.T) {
	t.Parallel()

	peer := netip.MustParseAddrPort("192.0.2.20:12345")

	for _, seed := range []uint64{1, 2, 3, 4} {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		core := &serverCore{}
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

		for stepIdx := range 150 {
			now = now.Add(time.Duration(rng.IntN(1000)) * time.Millisecond)
			core.offset = time.Duration(rng.IntN(20001)-10000) * time.Millisecond
			core.toServerDelay = time.Duration(rng.IntN(100)) * time.Millisecond
			core.toClientDelay = time.Duration(rng.IntN(100)) * time.Millisecond
			procDelay := time.Duration(rng.IntN(50)) * time.Millisecond
			core.onPacket = func(ex *Exchange) { ex.ProcessingDelay = procDelay }

			ver := uint8(1 + rng.IntN(4))
			reqPkt := Packet{
				Version:      ver,
				Mode:         ModeClient,
				Poll:         int8(rng.IntN(10)),
				TransmitTime: TimestampFromTime(now),
			}
			raw, err := reqPkt.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			res := core.step(now, peer, raw)
			if !res.send || res.encodeErr != nil || res.discardReason != "" {
				t.Fatalf("seed=%d step=%d failed: %+v", seed, stepIdx, res)
			}
			resp, err := ParsePacket(res.wire)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Version != ver || resp.Mode != ModeServer || resp.OriginTime != reqPkt.TransmitTime {
				t.Fatalf("seed=%d step=%d header mismatch: %+v", seed, stepIdx, resp)
			}

			t4 := now.Add(res.toServerDelay + res.processingDelay + res.toClientDelay)
			gotT2 := resp.ReceiveTime.Time(now)
			gotT3 := resp.TransmitTime.Time(now)
			measuredOffset := (gotT2.Sub(now) + gotT3.Sub(t4)) / 2
			wantOffset := core.offset + (core.toServerDelay-core.toClientDelay)/2
			if diff := (measuredOffset - wantOffset).Abs(); diff > time.Microsecond {
				t.Fatalf("seed=%d step=%d offset=%v want=%v", seed, stepIdx, measuredOffset, wantOffset)
			}
			measuredRTT := t4.Sub(now) - gotT3.Sub(gotT2)
			wantRTT := core.toServerDelay + core.toClientDelay
			if diff := (measuredRTT - wantRTT).Abs(); diff > time.Microsecond {
				t.Fatalf("seed=%d step=%d rtt=%v want=%v", seed, stepIdx, measuredRTT, wantRTT)
			}
		}
	}
}

func TestNTPCoreMetamorphicTimeShiftAndDelaySymmetry(t *testing.T) {
	t.Parallel()

	peer := netip.MustParseAddrPort("192.0.2.21:12345")
	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	measure := func(base time.Time, off, toSrv, toCli, proc time.Duration) (offset, rtt time.Duration) {
		core := &serverCore{
			offset:        off,
			toServerDelay: toSrv,
			toClientDelay: toCli,
			onPacket:      func(ex *Exchange) { ex.ProcessingDelay = proc },
		}
		raw, err := (Packet{Version: 4, Mode: ModeClient, TransmitTime: TimestampFromTime(base)}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		res := core.step(base, peer, raw)
		if !res.send {
			t.Fatalf("step did not send: %+v", res)
		}
		resp, err := ParsePacket(res.wire)
		if err != nil {
			t.Fatal(err)
		}
		t4 := base.Add(res.toServerDelay + res.processingDelay + res.toClientDelay)
		t2 := resp.ReceiveTime.Time(base)
		t3 := resp.TransmitTime.Time(base)
		return (t2.Sub(base) + t3.Sub(t4)) / 2, t4.Sub(base) - t3.Sub(t2)
	}

	// Metamorphic property 1: time-shift invariance (t1 + Δt gives identical offset and RTT).
	off1, rtt1 := measure(t1, 1500*time.Millisecond, 40*time.Millisecond, 10*time.Millisecond, 12*time.Millisecond)
	off2, rtt2 := measure(t1.Add(365*24*time.Hour), 1500*time.Millisecond, 40*time.Millisecond, 10*time.Millisecond, 12*time.Millisecond)
	if (off1-off2).Abs() > time.Microsecond || (rtt1-rtt2).Abs() > time.Microsecond {
		t.Fatalf("time-shift broke invariance: (%v,%v) vs (%v,%v)", off1, rtt1, off2, rtt2)
	}

	// Metamorphic property 2: swapping (toServer, toClient) with 0 offset negates measured offset and preserves RTT.
	asymA, rttA := measure(t1, 0, 40*time.Millisecond, 10*time.Millisecond, 5*time.Millisecond)
	asymB, rttB := measure(t1, 0, 10*time.Millisecond, 40*time.Millisecond, 5*time.Millisecond)
	if (asymA+asymB).Abs() > time.Microsecond || (rttA-rttB).Abs() > time.Microsecond {
		t.Fatalf("delay-swap symmetry failed: (%v,%v) vs (%v,%v)", asymA, rttA, asymB, rttB)
	}
}

func TestNTPCoreGoldenWireVector(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	peer := netip.MustParseAddrPort("192.0.2.22:12345")
	core := &serverCore{
		offset:        2 * time.Second,
		toServerDelay: 30 * time.Millisecond,
		toClientDelay: 10 * time.Millisecond,
		onPacket:      func(ex *Exchange) { ex.ProcessingDelay = 20 * time.Millisecond },
	}
	raw, err := (Packet{Version: 4, Mode: ModeClient, Poll: 6, TransmitTime: TimestampFromTime(t1)}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	res := core.step(t1, peer, raw)
	if !res.send || res.encodeErr != nil {
		t.Fatalf("golden NTP step failed: %+v", res)
	}
	sum := sha256.Sum256(res.wire)
	const wantSHA256 = "afffe2e10832c2167d96e789c19c4aff50ad32ec24c668aecd327f0b7e9d2606"
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		t.Fatalf("NTP golden wire SHA-256 = %s, want %s", got, wantSHA256)
	}
}

func TestNTPCoreStepAllocBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc bound check in short mode")
	}

	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	peer := netip.MustParseAddrPort("192.0.2.23:12345")
	core := &serverCore{offset: time.Second}
	raw, err := (Packet{Version: 4, Mode: ModeClient, TransmitTime: TimestampFromTime(t1)}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	malformedAllocs := testing.AllocsPerRun(200, func() {
		res := core.step(t1, peer, []byte{0x01})
		if res.send {
			t.Fatal("malformed sent")
		}
	})
	if malformedAllocs > 4 {
		t.Fatalf("malformed NTP step allocs = %.1f, want <= 4", malformedAllocs)
	}

	validAllocs := testing.AllocsPerRun(200, func() {
		res := core.step(t1, peer, raw)
		if !res.send {
			t.Fatal("NTP did not send")
		}
	})
	if validAllocs > 8 {
		t.Fatalf("valid NTP step allocs = %.1f, want <= 8", validAllocs)
	}
}

func BenchmarkNTPCoreStep(b *testing.B) {
	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	peer := netip.MustParseAddrPort("192.0.2.23:12345")
	core := &serverCore{offset: time.Second}
	raw, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: TimestampFromTime(t1)}).MarshalBinary()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = core.step(t1, peer, raw)
	}
}
