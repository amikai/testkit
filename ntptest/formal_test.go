package ntptest

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestFormalNTPProtocolMatrix(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	peer := netip.MustParseAddrPort("192.0.2.99:49123")
	customT3 := TimestampFromTime(t1.Add(99 * time.Second))

	type hookKind uint8
	const (
		hookNone hookKind = iota
		hookProcDelay
		hookProcDelayCustomT3
		hookKiss
		hookDrop
		hookSendRaw
		hookKindCount
	)

	var (
		discarded     int
		normalReplies int
		kissReplies   int
		dropped       int
		rawReplies    int
	)

	// 1. Validate version (0..5) x mode filter matrix.
	for ver := uint8(0); ver <= 5; ver++ {
		for _, mode := range []Mode{ModeSymmetricActive, ModeClient, ModeServer, ModeBroadcast} {
			raw := make([]byte, HeaderSize)
			raw[0] = (ver << 3) | byte(mode)
			core := &serverCore{}
			res := core.step(t1, peer, raw)
			wantValid := ver >= 1 && ver <= 4 && mode == ModeClient
			if res.seq != 1 || core.reqCount != 1 {
				t.Fatalf("ver=%d mode=%d: seq=%d reqCount=%d", ver, mode, res.seq, core.reqCount)
			}
			if wantValid {
				if res.discardReason != "" || !res.send || res.encodeErr != nil {
					t.Fatalf("ver=%d mode=%d: expected valid reply, got %+v", ver, mode, res)
				}
				resp, err := ParsePacket(res.wire)
				if err != nil || resp.Version != ver || resp.Mode != ModeServer {
					t.Fatalf("ver=%d mode=%d: bad reply (%+v, %v)", ver, mode, resp, err)
				}
			} else {
				if res.discardReason == "" || res.send {
					t.Fatalf("ver=%d mode=%d: expected discard, got %+v", ver, mode, res)
				}
				discarded++
			}
		}
	}

	// 2. Validate RFC 5905 offset/RTT arithmetic and hook overrides.
	reqPkt := Packet{
		Version:      4,
		Mode:         ModeClient,
		Poll:         5,
		TransmitTime: TimestampFromTime(t1),
	}
	reqWire, err := reqPkt.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	offsets := []time.Duration{-5 * time.Second, 0, 5 * time.Second}
	delays := [][2]time.Duration{{0, 0}, {30 * time.Millisecond, 10 * time.Millisecond}}

	for _, off := range offsets {
		for _, d := range delays {
			for hk := hookKind(0); hk < hookKindCount; hk++ {
				core := &serverCore{
					offset:        off,
					toServerDelay: d[0],
					toClientDelay: d[1],
				}
				switch hk {
				case hookProcDelay:
					core.onPacket = func(ex *Exchange) { ex.ProcessingDelay = 20 * time.Millisecond }
				case hookProcDelayCustomT3:
					core.onPacket = func(ex *Exchange) {
						ex.ProcessingDelay = 20 * time.Millisecond
						ex.Response.TransmitTime = customT3
					}
				case hookKiss:
					core.onPacket = func(ex *Exchange) { ex.Kiss("DENY") }
				case hookDrop:
					core.onPacket = func(ex *Exchange) { ex.Drop() }
				case hookSendRaw:
					core.onPacket = func(ex *Exchange) { ex.SendRaw([]byte("raw-ntp")) }
				}

				res := core.step(t1, peer, reqWire)
				if res.encodeErr != nil || res.discardReason != "" {
					t.Fatalf("off=%v d=%v hk=%d: unexpected err/discard %+v", off, d, hk, res)
				}

				switch hk {
				case hookDrop:
					if res.send {
						t.Fatalf("hookDrop still sent")
					}
					dropped++
				case hookSendRaw:
					if !res.send || !bytes.Equal(res.wire, []byte("raw-ntp")) {
						t.Fatalf("hookSendRaw got %+v", res)
					}
					rawReplies++
				case hookKiss:
					if !res.send {
						t.Fatalf("hookKiss did not send")
					}
					resp, err := ParsePacket(res.wire)
					if err != nil || resp.Stratum != 0 || resp.Leap != LeapAlarm || resp.ReferenceID != kissCode("DENY") ||
						resp.OriginTime != reqPkt.TransmitTime || resp.ReceiveTime != reqPkt.TransmitTime || resp.TransmitTime != reqPkt.TransmitTime {
						t.Fatalf("hookKiss bad packet: (%+v, %v)", resp, err)
					}
					kissReplies++
				case hookNone, hookProcDelay, hookProcDelayCustomT3:
					if !res.send {
						t.Fatalf("hk=%d did not send", hk)
					}
					resp, err := ParsePacket(res.wire)
					if err != nil {
						t.Fatalf("ParsePacket: %v", err)
					}
					if resp.OriginTime != reqPkt.TransmitTime || resp.Mode != ModeServer || resp.Stratum != 1 {
						t.Fatalf("hk=%d bad header: %+v", hk, resp)
					}
					if hk == hookProcDelayCustomT3 {
						if resp.TransmitTime != customT3 {
							t.Fatalf("custom TransmitTime was overwritten: got %x, want %x", resp.TransmitTime, customT3)
						}
					} else {
						t4 := t1.Add(res.toServerDelay + res.processingDelay + res.toClientDelay)
						gotT2 := resp.ReceiveTime.Time(t1)
						gotT3 := resp.TransmitTime.Time(t1)
						measuredOffset := (gotT2.Sub(t1) + gotT3.Sub(t4)) / 2
						wantOffset := off + (d[0]-d[1])/2
						if diff := (measuredOffset - wantOffset).Abs(); diff > time.Microsecond {
							t.Fatalf("off=%v d=%v hk=%d: measuredOffset=%v, want %v (diff=%v)", off, d, hk, measuredOffset, wantOffset, diff)
						}
						measuredRTT := t4.Sub(t1) - gotT3.Sub(gotT2)
						wantRTT := d[0] + d[1]
						if diff := (measuredRTT - wantRTT).Abs(); diff > time.Microsecond {
							t.Fatalf("off=%v d=%v hk=%d: measuredRTT=%v, want %v (diff=%v)", off, d, hk, measuredRTT, wantRTT, diff)
						}
					}
					normalReplies++
				}
			}
		}
	}

	if discarded == 0 || normalReplies == 0 || kissReplies == 0 || dropped == 0 || rawReplies == 0 {
		t.Fatalf("vacuous NTP matrix coverage: discard=%d normal=%d kiss=%d drop=%d raw=%d",
			discarded, normalReplies, kissReplies, dropped, rawReplies)
	}
}

func FuzzServerCoreStep(f *testing.F) {
	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if raw, err := (Packet{Version: 4, Mode: ModeClient, Poll: 6, TransmitTime: TimestampFromTime(t1)}).MarshalBinary(); err == nil {
		f.Add(raw)
	}
	if raw, err := (Packet{Version: 3, Mode: ModeClient, Poll: 4, TransmitTime: 1}).MarshalBinary(); err == nil {
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add(make([]byte, HeaderSize))

	peer := netip.MustParseAddrPort("127.0.0.1:49123")
	f.Fuzz(func(t *testing.T, raw []byte) {
		core := &serverCore{offset: time.Second, toServerDelay: 5 * time.Millisecond, toClientDelay: 5 * time.Millisecond}
		res := core.step(t1, peer, raw)
		if res.seq != 1 || core.reqCount != 1 {
			t.Fatalf("seq=%d reqCount=%d, want 1", res.seq, core.reqCount)
		}
		if res.encodeErr != nil {
			t.Fatalf("serverCore.step encodeErr: %v", res.encodeErr)
		}
		if res.send {
			if len(res.wire) != HeaderSize {
				t.Fatalf("reply len = %d, want %d", len(res.wire), HeaderSize)
			}
			resp, err := ParsePacket(res.wire)
			if err != nil {
				t.Fatalf("ParsePacket(reply): %v", err)
			}
			if resp.Mode != ModeServer || resp.OriginTime != res.exchange.Request.TransmitTime {
				t.Fatalf("unexpected reply: %+v", resp)
			}
		}
	})
}
