package ntp_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/beevik/ntp"

	"github.com/amikai/testkit/ntptest"
)

type memNTPConn struct {
	rawResp     []byte
	patchOrigin bool
	req         []byte
	delivered   []byte
}

func (c *memNTPConn) Read(p []byte) (int, error) {
	wire := bytes.Clone(c.rawResp)
	if c.patchOrigin && len(wire) >= 32 && len(c.req) >= ntptest.HeaderSize {
		copy(wire[24:32], c.req[40:48])
	}
	n := copy(p, wire)
	c.delivered = bytes.Clone(wire[:n])
	return n, nil
}

func (c *memNTPConn) Write(p []byte) (int, error) {
	c.req = bytes.Clone(p)
	return len(p), nil
}

func (c *memNTPConn) Close() error { return nil }
func (c *memNTPConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
}
func (c *memNTPConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 123}
}
func (c *memNTPConn) SetDeadline(_ time.Time) error      { return nil }
func (c *memNTPConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *memNTPConn) SetWriteDeadline(_ time.Time) error { return nil }

func ntpExpInterval(exp int8) time.Duration {
	switch {
	case exp > 0:
		return time.Duration(int64(time.Second) << int(exp))
	case exp < 0:
		return time.Duration(int64(time.Second) >> int(-exp))
	default:
		return time.Second
	}
}

func runDiffNTPExchange(t *testing.T, ver int, respSeed []byte, patchOrigin bool) {
	t.Helper()
	fixedClock := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	beevikPivot := time.Unix(1<<31, 0).UTC()
	beevikEra1 := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)

	mc := &memNTPConn{
		rawResp:     respSeed,
		patchOrigin: patchOrigin,
	}

	var (
		beevikResp    *ntp.Response
		beevikErr     error
		beevikPanic   any
		hadShiftPanic bool
	)
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				beevikPanic = rec
			}
		}()
		beevikResp, beevikErr = ntp.QueryWithOptions("127.0.0.1:123", ntp.QueryOptions{
			Version:       ver,
			Timeout:       time.Second,
			GetSystemTime: func() time.Time { return fixedClock },
			Dialer: func(_, _ string) (net.Conn, error) {
				return mc, nil
			},
		})
	}()

	reqPkt, reqErr := ntptest.ParsePacket(mc.req)
	if reqErr != nil {
		t.Fatalf("ntptest.ParsePacket rejected beevik client request (%x): %v", mc.req, reqErr)
	}
	if int(reqPkt.Version) != ver || reqPkt.Mode != ntptest.ModeClient || reqPkt.TransmitTime == 0 {
		t.Fatalf("unexpected beevik client request fields: %+v (want ver=%d mode=3)", reqPkt, ver)
	}

	pkt, stErr := ntptest.ParsePacket(mc.delivered)
	if len(mc.delivered) < ntptest.HeaderSize {
		if !errors.Is(stErr, ntptest.ErrPacketTooShort) {
			t.Fatalf("len=%d: ParsePacket err = %v, want ErrPacketTooShort", len(mc.delivered), stErr)
		}
	} else {
		if stErr != nil {
			t.Fatalf("len=%d: ParsePacket failed on >=48B packet: %v", len(mc.delivered), stErr)
		}
		remarshaled, mErr := pkt.MarshalBinary()
		if mErr != nil || !bytes.Equal(remarshaled, mc.delivered[:ntptest.HeaderSize]) {
			t.Fatalf("MarshalBinary round-trip = (%x, %v), want %x", remarshaled, mErr, mc.delivered[:ntptest.HeaderSize])
		}
	}

	if beevikPanic != nil {
		isMinInt8Exp := len(mc.delivered) >= ntptest.HeaderSize && (mc.delivered[2] == 0x80 || mc.delivered[3] == 0x80)
		if isMinInt8Exp && strings.Contains(fmt.Sprint(beevikPanic), "negative shift amount") {
			hadShiftPanic = true
		} else {
			t.Fatalf("unexpected beevik/ntp panic on %x: %v", mc.delivered, beevikPanic)
		}
	}
	if hadShiftPanic {
		return
	}

	if beevikErr != nil {
		if patchOrigin && len(mc.delivered) >= ntptest.HeaderSize &&
			pkt.Mode == ntptest.ModeServer && pkt.TransmitTime != 0 && pkt.ReceiveTime <= pkt.TransmitTime {
			t.Fatalf("beevik unexpectedly rejected valid server response %x: %v", mc.delivered, beevikErr)
		}
		return
	}

	if stErr != nil {
		t.Fatalf("beevik accepted %x, but ntptest.ParsePacket failed: %v", mc.delivered, stErr)
	}
	if pkt.Mode != ntptest.ModeServer {
		t.Fatalf("Mode = %v, want ModeServer", pkt.Mode)
	}
	if int(pkt.Version) != beevikResp.Version {
		t.Fatalf("Version = %d vs %d", pkt.Version, beevikResp.Version)
	}
	if uint8(pkt.Leap) != uint8(beevikResp.Leap) {
		t.Fatalf("Leap = %d vs %d", pkt.Leap, beevikResp.Leap)
	}
	if pkt.Stratum != beevikResp.Stratum {
		t.Fatalf("Stratum = %d vs %d", pkt.Stratum, beevikResp.Stratum)
	}
	if ntpExpInterval(pkt.Precision) != beevikResp.Precision {
		t.Fatalf("Precision(%d) = %v vs %v", pkt.Precision, ntpExpInterval(pkt.Precision), beevikResp.Precision)
	}
	if ntpExpInterval(pkt.Poll) != beevikResp.Poll {
		t.Fatalf("Poll(%d) = %v vs %v", pkt.Poll, ntpExpInterval(pkt.Poll), beevikResp.Poll)
	}
	if pkt.OriginTime != reqPkt.TransmitTime {
		t.Fatalf("OriginTime = %#x, want %#x", uint64(pkt.OriginTime), uint64(reqPkt.TransmitTime))
	}

	const oneShortUnit = (time.Second + (1 << 15)) >> 16
	if diff := absDur(pkt.RootDelay.Duration() - beevikResp.RootDelay); diff > oneShortUnit || pkt.RootDelay.Duration() != beevikResp.RootDelay {
		t.Fatalf("RootDelay(%#x) = %v vs %v (diff=%v)", uint32(pkt.RootDelay), pkt.RootDelay.Duration(), beevikResp.RootDelay, diff)
	}
	if diff := absDur(pkt.RootDispersion.Duration() - beevikResp.RootDispersion); diff > oneShortUnit || pkt.RootDispersion.Duration() != beevikResp.RootDispersion {
		t.Fatalf("RootDispersion(%#x) = %v vs %v (diff=%v)", uint32(pkt.RootDispersion), pkt.RootDispersion.Duration(), beevikResp.RootDispersion, diff)
	}

	if binary.BigEndian.Uint32(pkt.ReferenceID[:]) != beevikResp.ReferenceID {
		t.Fatalf("ReferenceID = %x vs %#08x", pkt.ReferenceID, beevikResp.ReferenceID)
	}
	if pkt.Stratum == 0 {
		allPrintable := true
		for _, ch := range pkt.ReferenceID {
			if ch < 32 || ch > 126 {
				allPrintable = false
				break
			}
		}
		if allPrintable && pkt.ReferenceID.String() != beevikResp.KissCode {
			t.Fatalf("KissCode = %q vs %q", pkt.ReferenceID.String(), beevikResp.KissCode)
		}
	}

	if pkt.TransmitTime == 0 {
		t.Fatalf("beevik accepted zero TransmitTime")
	}
	wantXmit := pkt.TransmitTime.Time(beevikPivot)
	if !wantXmit.Equal(beevikResp.Timestamps.ServerXmit) || !wantXmit.Equal(beevikResp.Time) {
		t.Fatalf("TransmitTime(%#016x) = %v vs beevik (%v, %v)",
			uint64(pkt.TransmitTime), wantXmit, beevikResp.Timestamps.ServerXmit, beevikResp.Time)
	}
	wantEra := uint8(0)
	if uint64(pkt.TransmitTime) < 0x83aa_7e80_0000_0000 {
		wantEra = 1
	}
	if beevikResp.Era != wantEra {
		t.Fatalf("Era = %d, want %d for TransmitTime %#016x", beevikResp.Era, wantEra, uint64(pkt.TransmitTime))
	}

	if pkt.ReceiveTime == 0 {
		if !pkt.ReceiveTime.Time(beevikPivot).IsZero() || !beevikResp.Timestamps.ServerRecv.Equal(beevikEra1) {
			t.Fatalf("zero ReceiveTime mismatch: st=%v beevik=%v", pkt.ReceiveTime.Time(beevikPivot), beevikResp.Timestamps.ServerRecv)
		}
	} else {
		wantRecv := pkt.ReceiveTime.Time(beevikPivot)
		if !wantRecv.Equal(beevikResp.Timestamps.ServerRecv) {
			t.Fatalf("ReceiveTime(%#016x) = %v vs %v", uint64(pkt.ReceiveTime), wantRecv, beevikResp.Timestamps.ServerRecv)
		}
	}

	if pkt.ReferenceTime == 0 {
		if !pkt.ReferenceTime.Time(beevikPivot).IsZero() || !beevikResp.ReferenceTime.Equal(beevikEra1) {
			t.Fatalf("zero ReferenceTime mismatch: st=%v beevik=%v", pkt.ReferenceTime.Time(beevikPivot), beevikResp.ReferenceTime)
		}
	} else {
		wantRef := pkt.ReferenceTime.Time(beevikPivot)
		if !wantRef.Equal(beevikResp.ReferenceTime) {
			t.Fatalf("ReferenceTime(%#016x) = %v vs %v", uint64(pkt.ReferenceTime), wantRef, beevikResp.ReferenceTime)
		}
	}
}

func FuzzDiffNTPWireResponse(f *testing.F) {
	t2026 := ntptest.TimestampFromTime(time.Date(2026, 6, 1, 12, 0, 0, 123456789, time.UTC))
	t2036Pre := ntptest.TimestampFromTime(time.Date(2036, 2, 7, 6, 28, 15, 999999999, time.UTC))
	t2036Post := ntptest.TimestampFromTime(time.Date(2036, 2, 7, 6, 28, 16, 1, time.UTC))

	seedPackets := []ntptest.Packet{
		{
			Leap:           ntptest.LeapNoWarning,
			Version:        4,
			Mode:           ntptest.ModeServer,
			Stratum:        1,
			Poll:           4,
			Precision:      -20,
			RootDelay:      ntptest.ShortFormatFromDuration(15 * time.Millisecond),
			RootDispersion: ntptest.ShortFormatFromDuration(2 * time.Millisecond),
			ReferenceID:    ntptest.ReferenceID{'G', 'P', 'S', 0},
			ReferenceTime:  t2026 - (64 << 32),
			ReceiveTime:    t2026,
			TransmitTime:   t2026 + 1000,
		},
		{
			Leap:           ntptest.LeapAddSecond,
			Version:        3,
			Mode:           ntptest.ModeServer,
			Stratum:        2,
			Poll:           6,
			Precision:      -18,
			RootDelay:      0x00018001,
			RootDispersion: 0xffffffff,
			ReferenceID:    ntptest.ReferenceID{192, 0, 2, 10},
			ReferenceTime:  t2036Pre,
			ReceiveTime:    t2036Pre,
			TransmitTime:   t2036Pre,
		},
		{
			Leap:          ntptest.LeapAlarm,
			Version:       4,
			Mode:          ntptest.ModeServer,
			Stratum:       0,
			Poll:          0,
			Precision:     0,
			ReferenceID:   ntptest.ReferenceID{'R', 'A', 'T', 'E'},
			ReferenceTime: 0,
			ReceiveTime:   0,
			TransmitTime:  t2036Post,
		},
		{
			Leap:         ntptest.LeapDelSecond,
			Version:      4,
			Mode:         ntptest.ModeServer,
			Stratum:      16,
			Poll:         -128,
			Precision:    -128,
			TransmitTime: 1,
		},
	}

	for i, sp := range seedPackets {
		wire, err := sp.MarshalBinary()
		if err != nil {
			f.Fatalf("seed MarshalBinary: %v", err)
		}
		f.Add(wire, uint8(i))
	}
	f.Add([]byte{}, uint8(0))
	f.Add([]byte{0x24, 0x01}, uint8(1))
	f.Add(make([]byte, 48), uint8(2))

	f.Fuzz(func(t *testing.T, raw []byte, selector uint8) {
		ver := 4
		if selector&1 != 0 {
			ver = 3
		}

		runDiffNTPExchange(t, ver, raw, false)
		runDiffNTPExchange(t, ver, raw, true)

		var synth [ntptest.HeaderSize + 16]byte
		for i := range ntptest.HeaderSize {
			if len(raw) > 0 {
				synth[i] = raw[i%len(raw)]
			}
		}
		synth[0] = (synth[0] & 0xf8) | byte(ntptest.ModeServer)
		recvTS := binary.BigEndian.Uint64(synth[32:40])
		xmitTS := binary.BigEndian.Uint64(synth[40:48])
		if xmitTS == 0 {
			xmitTS = 1
		}
		if recvTS > xmitTS {
			recvTS, xmitTS = xmitTS, recvTS
		}
		binary.BigEndian.PutUint64(synth[32:40], recvTS)
		binary.BigEndian.PutUint64(synth[40:48], xmitTS)

		n := ntptest.HeaderSize
		if selector&2 != 0 {
			n += int(selector>>2) % 17
		}
		runDiffNTPExchange(t, ver, synth[:n], true)
	})
}
