package ntptest

import (
	"net/netip"
	"testing"
	"time"
)

func TestNTPYear2036EraRollover(t *testing.T) {
	t.Parallel()

	// RFC 5905 NTP Era 0 -> Era 1 rollover: 2036-02-07 06:28:16 UTC (2^32 seconds since 1900-01-01).
	eraRollover := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)
	peer := netip.MustParseAddrPort("192.0.2.36:12345")

	// Sweep timestamps right before, exactly on, and right after the 32-bit rollover.
	offsets := []time.Duration{
		-2 * time.Second,
		-50 * time.Millisecond,
		0,
		50 * time.Millisecond,
		2 * time.Second,
	}
	probeTimes := []time.Time{
		eraRollover.Add(-100 * time.Millisecond),
		eraRollover.Add(-10 * time.Millisecond),
		eraRollover,
		eraRollover.Add(10 * time.Millisecond),
		eraRollover.Add(100 * time.Millisecond),
	}

	for _, t1 := range probeTimes {
		for _, off := range offsets {
			core := &serverCore{
				offset:        off,
				toServerDelay: 20 * time.Millisecond,
				toClientDelay: 10 * time.Millisecond,
				onPacket:      func(ex *Exchange) { ex.ProcessingDelay = 15 * time.Millisecond },
			}
			reqPkt := Packet{
				Version:      4,
				Mode:         ModeClient,
				Poll:         6,
				TransmitTime: TimestampFromTime(t1),
			}
			raw, err := reqPkt.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary(t1=%v): %v", t1, err)
			}

			res := core.step(t1, peer, raw)
			if !res.send || res.encodeErr != nil || res.discardReason != "" {
				t.Fatalf("t1=%v off=%v step failed: %+v", t1, off, res)
			}
			resp, err := ParsePacket(res.wire)
			if err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
			if resp.ReceiveTime == 0 || resp.TransmitTime == 0 {
				t.Fatalf("t1=%v off=%v emitted zero wire timestamp at rollover: t2=%x t3=%x", t1, off, resp.ReceiveTime, resp.TransmitTime)
			}

			t4 := t1.Add(res.toServerDelay + res.processingDelay + res.toClientDelay)
			gotT2 := resp.ReceiveTime.Time(t1)
			gotT3 := resp.TransmitTime.Time(t1)
			measuredOffset := (gotT2.Sub(t1) + gotT3.Sub(t4)) / 2
			wantOffset := off + (core.toServerDelay-core.toClientDelay)/2
			if diff := (measuredOffset - wantOffset).Abs(); diff > time.Microsecond {
				t.Fatalf("t1=%v off=%v rollover offset=%v, want %v (diff=%v)", t1, off, measuredOffset, wantOffset, diff)
			}
			measuredRTT := t4.Sub(t1) - gotT3.Sub(gotT2)
			wantRTT := core.toServerDelay + core.toClientDelay
			if diff := (measuredRTT - wantRTT).Abs(); diff > time.Microsecond {
				t.Fatalf("t1=%v off=%v rollover rtt=%v, want %v (diff=%v)", t1, off, measuredRTT, wantRTT, diff)
			}
		}
	}
}
