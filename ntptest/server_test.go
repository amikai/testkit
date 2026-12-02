package ntptest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type ntpResult struct {
	req    Packet
	resp   Packet
	raw    []byte
	t1, t4 time.Time
	theta  time.Duration
	delta  time.Duration
}

func queryNTPErr(addr string, req Packet) (ntpResult, error) {
	return queryNTPWithTrailingErr(addr, req, nil)
}

func queryNTPWithTrailingErr(addr string, req Packet, trailing []byte) (ntpResult, error) {
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		return ntpResult{}, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()

	t1 := time.Now().UTC()
	if req.TransmitTime == 0 {
		req.TransmitTime = TimestampFromTime(t1)
	}
	wire, err := req.MarshalBinary()
	if err != nil {
		return ntpResult{}, fmt.Errorf("marshal request: %w", err)
	}
	wire = append(wire, trailing...)
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return ntpResult{}, fmt.Errorf("set deadline: %w", err)
	}
	if _, err := conn.Write(wire); err != nil {
		return ntpResult{}, fmt.Errorf("write request: %w", err)
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return ntpResult{}, fmt.Errorf("read response: %w", err)
	}
	t4 := time.Now().UTC()

	resp, err := ParsePacket(buf[:n])
	if err != nil {
		return ntpResult{}, fmt.Errorf("parse response: %w", err)
	}

	var theta, delta time.Duration
	if resp.ReceiveTime != 0 && resp.TransmitTime != 0 {
		t2 := resp.ReceiveTime.Time(t1)
		t3 := resp.TransmitTime.Time(t4)
		theta = (t2.Sub(t1) + t3.Sub(t4)) / 2
		delta = t4.Sub(t1) - t3.Sub(t2)
	}
	return ntpResult{
		req:   req,
		resp:  resp,
		raw:   append([]byte(nil), buf[:n]...),
		t1:    t1,
		t4:    t4,
		theta: theta,
		delta: delta,
	}, nil
}

func queryNTP(t testing.TB, addr string, req Packet) ntpResult {
	t.Helper()
	return queryNTPWithTrailing(t, addr, req, nil)
}

func queryNTPWithTrailing(t testing.TB, addr string, req Packet, trailing []byte) ntpResult {
	t.Helper()
	res, err := queryNTPWithTrailingErr(addr, req, trailing)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func queryConn(t testing.TB, conn net.Conn, req Packet) ntpResult {
	t.Helper()
	t1 := time.Now().UTC()
	if req.TransmitTime == 0 {
		req.TransmitTime = TimestampFromTime(t1)
	}
	wire, err := req.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("write request: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t4 := time.Now().UTC()

	resp, err := ParsePacket(buf[:n])
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	var theta, delta time.Duration
	if resp.ReceiveTime != 0 && resp.TransmitTime != 0 {
		t2 := resp.ReceiveTime.Time(t1)
		t3 := resp.TransmitTime.Time(t4)
		theta = (t2.Sub(t1) + t3.Sub(t4)) / 2
		delta = t4.Sub(t1) - t3.Sub(t2)
	}
	return ntpResult{
		req:   req,
		resp:  resp,
		raw:   append([]byte(nil), buf[:n]...),
		t1:    t1,
		t4:    t4,
		theta: theta,
		delta: delta,
	}
}

// validateNormalReply checks strict RFC 5905 Appendix A.5.1.1 sanity
// invariants for a normal synchronized server reply (not KoD, Stratum 16, or
// LeapAlarm responses).
func validateNormalReply(t testing.TB, res ntpResult) {
	t.Helper()
	if len(res.raw) != HeaderSize {
		t.Fatalf("RFC 5905/7822: reply len = %d, want %d", len(res.raw), HeaderSize)
	}
	p := res.resp
	if p.Mode != ModeServer {
		t.Fatalf("RFC 5905 A.5.1.1: Mode = %d, want %d (ModeServer)", p.Mode, ModeServer)
	}
	if p.Version != res.req.Version {
		t.Fatalf("RFC 5905 A.5.1.1: Version = %d, want request version %d", p.Version, res.req.Version)
	}
	if p.Leap == LeapAlarm {
		t.Fatalf("RFC 5905 A.5.1.1: Leap = %d (LeapAlarm) in normal reply", p.Leap)
	}
	if p.Stratum == 0 || p.Stratum >= 16 {
		t.Fatalf("RFC 5905 A.5.1.1: Stratum = %d, want 1..15 in normal reply", p.Stratum)
	}
	if p.OriginTime != res.req.TransmitTime {
		t.Fatalf("RFC 5905 A.5.1.1: OriginTime = %#016x, want %#016x", uint64(p.OriginTime), uint64(res.req.TransmitTime))
	}
	if p.ReceiveTime == 0 || p.TransmitTime == 0 || p.ReferenceTime == 0 {
		t.Fatalf("RFC 5905 A.5.1.1: zero timestamp in normal reply (ref=%#x rec=%#x xmt=%#x)",
			uint64(p.ReferenceTime), uint64(p.ReceiveTime), uint64(p.TransmitTime))
	}
	t2 := p.ReceiveTime.Time(res.t1)
	t3 := p.TransmitTime.Time(t2)
	ref := p.ReferenceTime.Time(t2)
	if t3.Before(t2) {
		t.Fatalf("RFC 5905 A.5.1.1: TransmitTime (%v) precedes ReceiveTime (%v)", t3, t2)
	}
	if ref.After(t2) {
		t.Fatalf("RFC 5905 A.5.1.1: ReferenceTime (%v) follows ReceiveTime (%v)", ref, t2)
	}
	const maxDisp = 16 * time.Second
	const maxFixtureRootDist = 1500 * time.Millisecond
	rootDist := p.RootDelay.Duration()/2 + p.RootDispersion.Duration()
	if rootDist >= maxDisp {
		t.Fatalf("RFC 5905 A.5.1.1 (Erratum 5978): RootDelay/2 + RootDispersion = %v (RootDelay=%v RootDispersion=%v) must be < MAXDISP (%v)",
			rootDist, p.RootDelay.Duration(), p.RootDispersion.Duration(), maxDisp)
	}
	if rootDist >= maxFixtureRootDist {
		t.Fatalf("test fixture root distance %v >= %v", rootDist, maxFixtureRootDist)
	}
}

func TestNewServerAndDefaults(t *testing.T) {
	srv := NewServer()
	defer srv.Close()

	if srv.Host() == "" || srv.Port() == 0 {
		t.Fatalf("unexpected bound address: Addr=%q Host=%q Port=%d", srv.Addr, srv.Host(), srv.Port())
	}

	res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 6})
	validateNormalReply(t, res)
	if res.resp.Leap != LeapNoWarning {
		t.Fatalf("Leap = %d, want %d", res.resp.Leap, LeapNoWarning)
	}
	if res.resp.Version != 4 || res.resp.Mode != ModeServer {
		t.Fatalf("Version/Mode = (%d, %d), want (4, %d)", res.resp.Version, res.resp.Mode, ModeServer)
	}
	if res.resp.Stratum != 1 || res.resp.Poll != 6 || res.resp.Precision != -20 {
		t.Fatalf("Stratum/Poll/Precision = (%d, %d, %d), want (1, 6, -20)", res.resp.Stratum, res.resp.Poll, res.resp.Precision)
	}
	if res.resp.RootDelay != 0 {
		t.Fatalf("RootDelay = %v, want 0", res.resp.RootDelay)
	}
	if res.resp.RootDispersion != ShortFormatFromDuration(time.Millisecond) {
		t.Fatalf("RootDispersion = %#x, want 1ms", res.resp.RootDispersion)
	}
	if res.resp.ReferenceID != RefIDLocal {
		t.Fatalf("ReferenceID = %q, want LOCL", res.resp.ReferenceID)
	}
	t2 := res.resp.ReceiveTime.Time(res.t1)
	ref := res.resp.ReferenceTime.Time(t2)
	if diff := t2.Sub(ref); diff != 64*time.Second {
		t.Fatalf("T2 - ReferenceTime = %v, want 64s", diff)
	}
	if absDuration(res.theta) > 100*time.Millisecond {
		t.Fatalf("theta = %v, want near 0", res.theta)
	}
	if res.delta < -5*time.Millisecond || res.delta > 500*time.Millisecond {
		t.Fatalf("delta = %v, want small non-negative RTT", res.delta)
	}
	srv.Close()
	if srv.RequestCount() != 1 {
		t.Fatalf("RequestCount = %d, want 1", srv.RequestCount())
	}
	reqs := srv.Requests()
	if len(reqs) != 1 || reqs[0].Seq != 1 || reqs[0].Verdict != VerdictReplied {
		t.Fatalf("Requests = %+v, want 1 VerdictReplied with Seq=1", reqs)
	}
}

func TestOriginTimeNonceAndZeroTransmitTime(t *testing.T) {
	srv := NewTestServer(t)

	const subNanosecondNonce Timestamp = 0xdeadbeefcafebabe

	res := queryNTP(t, srv.Addr, Packet{
		Version:      4,
		Mode:         ModeClient,
		TransmitTime: subNanosecondNonce,
	})
	validateNormalReply(t, res)
	if res.resp.OriginTime != subNanosecondNonce {
		t.Fatalf("normal OriginTime = %#016x, want %#016x", uint64(res.resp.OriginTime), uint64(subNanosecondNonce))
	}

	// Zero client TransmitTime must still be answered with OriginTime=0.
	zeroWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0})
	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(zeroWire); err != nil {
		t.Fatalf("write zero xmt: %v", err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read zero xmt reply: %v", err)
	}
	zeroResp, err := ParsePacket(buf[:n])
	if err != nil {
		t.Fatalf("parse zero xmt reply: %v", err)
	}
	if zeroResp.OriginTime != 0 || zeroResp.Mode != ModeServer || zeroResp.ReceiveTime == 0 {
		t.Fatalf("unexpected reply to zero TransmitTime: %+v", zeroResp)
	}

	// KoD echoes client TransmitTime into Origin, Receive, and Transmit (including 0).
	srv.SetKissOfDeath("RATE")
	kodRes := queryNTP(t, srv.Addr, Packet{
		Version:      4,
		Mode:         ModeClient,
		TransmitTime: subNanosecondNonce,
	})
	if kodRes.resp.OriginTime != subNanosecondNonce ||
		kodRes.resp.ReceiveTime != subNanosecondNonce ||
		kodRes.resp.TransmitTime != subNanosecondNonce {
		t.Fatalf("KoD echo mismatch: org=%#x rec=%#x xmt=%#x want=%#x",
			kodRes.resp.OriginTime, kodRes.resp.ReceiveTime, kodRes.resp.TransmitTime, subNanosecondNonce)
	}

	if _, err := conn.Write(zeroWire); err != nil {
		t.Fatalf("write zero xmt kod: %v", err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("read zero xmt kod: %v", err)
	}
	zeroKoD, err := ParsePacket(buf[:n])
	if err != nil {
		t.Fatalf("parse zero xmt kod: %v", err)
	}
	if zeroKoD.OriginTime != 0 || zeroKoD.ReceiveTime != 0 || zeroKoD.TransmitTime != 0 || zeroKoD.ReferenceID != KissRate {
		t.Fatalf("KoD for xmt=0 should echo 0 without fallback: %+v", zeroKoD)
	}
}

func TestTimeModelAndSettersAndResetPreservesHistory(t *testing.T) {
	srv := NewTestServer(t)

	srv.SetOffset(5 * time.Second)
	res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, res)
	if res.theta < 4500*time.Millisecond || res.theta > 5500*time.Millisecond {
		t.Fatalf("+5s offset theta = %v, want ~5s", res.theta)
	}

	srv.SetOffset(-10 * time.Second)
	res = queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, res)
	if res.theta > -9500*time.Millisecond || res.theta < -10500*time.Millisecond {
		t.Fatalf("-10s offset theta = %v, want ~-10s", res.theta)
	}

	// FixedClock freezes time; Advance shifts it.
	fixed := time.Date(2030, 5, 1, 12, 0, 0, 123456789, time.UTC)
	srv.SetClock(FixedClock(fixed))
	res = queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, res)
	if got := res.resp.ReceiveTime.Time(fixed); !got.Equal(fixed) {
		t.Fatalf("FixedClock T2 = %v, want %v", got, fixed)
	}
	if gotRef := res.resp.ReferenceTime.Time(fixed); !gotRef.Equal(fixed.Add(-64 * time.Second)) {
		t.Fatalf("ReferenceTime = %v, want %v", gotRef, fixed.Add(-64*time.Second))
	}

	srv.Advance(3 * time.Second)
	res = queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, res)
	if got := res.resp.ReceiveTime.Time(fixed); !got.Equal(fixed.Add(3 * time.Second)) {
		t.Fatalf("Advance on FixedClock T2 = %v, want %v", got, fixed.Add(3*time.Second))
	}

	// SetTime keeps ticking from the specified instant on a moving clock.
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := NewMemoryPacketConnPair()
		defer cliConn.Close()

		s := NewUnstartedServer()
		s.Conn = srvConn
		target := time.Date(2036, 2, 7, 6, 28, 20, 0, time.UTC)
		s.SetTime(target)
		s.Start()
		defer s.Close()

		r1 := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, r1)
		if got := r1.resp.ReceiveTime.Time(target); !got.Equal(target) {
			t.Fatalf("first ticking SetTime = %v, want %v", got, target)
		}
		// Cross-era ReferenceTime = T2 - 64s must wrap cleanly into Era 0 without clamping.
		if gotRef := r1.resp.ReferenceTime.Time(target); !gotRef.Equal(target.Add(-64 * time.Second)) {
			t.Fatalf("cross-era ReferenceTime = %v, want %v", gotRef, target.Add(-64*time.Second))
		}

		time.Sleep(5 * time.Second)
		r2 := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, r2)
		if got := r2.resp.ReceiveTime.Time(target); !got.Equal(target.Add(5 * time.Second)) {
			t.Fatalf("ticking SetTime after 5s = %v, want %v", got, target.Add(5*time.Second))
		}
	})

	srv.SetClock(nil)
	srv.SetLeap(LeapAddSecond)
	srv.SetStratum(3)
	srv.SetPrecision(-18)
	srv.SetRootDelay(25 * time.Millisecond)
	srv.SetRootDispersion(12 * time.Millisecond)
	srv.SetReferenceID(ReferenceID{10, 0, 0, 1})
	srv.SetClock(FixedClock(fixed))

	res = queryNTP(t, srv.Addr, Packet{Version: 3, Mode: ModeClient, Poll: 8})
	validateNormalReply(t, res)
	if res.resp.Leap != LeapAddSecond || res.resp.Version != 3 || res.resp.Stratum != 3 || res.resp.Poll != 8 || res.resp.Precision != -18 {
		t.Fatalf("header mismatch: %+v", res.resp)
	}
	if res.resp.RootDelay != ShortFormatFromDuration(25*time.Millisecond) {
		t.Fatalf("RootDelay = %#x, want 25ms", res.resp.RootDelay)
	}
	if res.resp.RootDispersion != ShortFormatFromDuration(12*time.Millisecond) {
		t.Fatalf("RootDispersion = %#x, want 12ms", res.resp.RootDispersion)
	}
	if res.resp.ReferenceID.String() != "10.0.0.1" {
		t.Fatalf("ReferenceID = %q, want 10.0.0.1", res.resp.ReferenceID)
	}

	srv.SetKissOfDeath("RATE")
	kod := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 7})
	if kod.resp.Leap != LeapAlarm || kod.resp.Stratum != 0 || kod.resp.ReferenceID != KissRate || kod.resp.Poll != 7 || kod.resp.Precision != -18 {
		t.Fatalf("KoD header mismatch: %+v", kod.resp)
	}
	if kod.resp.RootDelay != 0 || kod.resp.RootDispersion != 0 || kod.resp.ReferenceTime != 0 {
		t.Fatalf("KoD zero fields non-zero: %+v", kod.resp)
	}

	srv.ClearKissOfDeath()
	afterKoD := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, afterKoD)
	if afterKoD.resp.Stratum != 3 || afterKoD.resp.Leap != LeapAddSecond {
		t.Fatalf("ClearKissOfDeath did not restore normal response: %+v", afterKoD.resp)
	}

	countBeforeReset := srv.RequestCount()
	srv.Reset()
	if srv.RequestCount() != countBeforeReset {
		t.Fatalf("Reset cleared RequestCount: got %d, want %d", srv.RequestCount(), countBeforeReset)
	}
	if len(srv.Requests()) != int(countBeforeReset) {
		t.Fatalf("Reset cleared Requests history: got %d, want %d", len(srv.Requests()), countBeforeReset)
	}

	resetRes := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, resetRes)
	if resetRes.resp.Leap != LeapNoWarning ||
		resetRes.resp.Stratum != 1 ||
		resetRes.resp.Precision != -20 ||
		resetRes.resp.RootDelay != 0 ||
		resetRes.resp.RootDispersion != ShortFormatFromDuration(time.Millisecond) ||
		resetRes.resp.ReferenceID != RefIDLocal {
		t.Fatalf("Reset did not restore defaults: %+v", resetRes.resp)
	}
	if absDuration(resetRes.theta) > 100*time.Millisecond {
		t.Fatalf("Reset theta = %v, want near 0", resetRes.theta)
	}
	if srv.RequestCount() != countBeforeReset+1 {
		t.Fatalf("Seq did not continue after Reset: got %d, want %d", srv.RequestCount(), countBeforeReset+1)
	}
}

func TestSynctestDelaysAndMemoryConn(t *testing.T) {
	t.Run("honest processing delay preserves offset and delay", func(t *testing.T) {
		wallStart := time.Now()
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			if srvConn.LocalAddr().String() != "127.0.0.1:12301" || cliConn.LocalAddr().String() != "127.0.0.1:12302" {
				t.Fatalf("unexpected MemoryConn addrs: srv=%v cli=%v", srvConn.LocalAddr(), cliConn.LocalAddr())
			}
			if cliConn.RemoteAddr().String() != srvConn.LocalAddr().String() {
				t.Fatalf("client RemoteAddr = %v, want %v", cliConn.RemoteAddr(), srvConn.LocalAddr())
			}

			srv := NewUnstartedServer()
			srv.Conn = srvConn
			srv.SetOffset(2 * time.Second)
			srv.SetProcessingDelay(400 * time.Millisecond)
			srv.Start()
			defer srv.Close()

			if srv.Host() != "127.0.0.1" || srv.Port() != 12301 {
				t.Fatalf("Host/Port = (%q, %d), want (127.0.0.1, 12301)", srv.Host(), srv.Port())
			}

			simStart := time.Now()
			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if elapsed := time.Since(simStart); elapsed != 400*time.Millisecond {
				t.Fatalf("simulated elapsed = %v, want 400ms", elapsed)
			}
			t2 := res.resp.ReceiveTime.Time(res.t1)
			t3 := res.resp.TransmitTime.Time(res.t4)
			if proc := t3.Sub(t2); proc != 400*time.Millisecond {
				t.Fatalf("T3 - T2 = %v, want 400ms", proc)
			}
			if res.theta != 2*time.Second {
				t.Fatalf("theta = %v, want exact 2s (honest processing delay must cancel)", res.theta)
			}
			if res.delta != 0 {
				t.Fatalf("delta = %v, want 0 (honest processing delay must cancel)", res.delta)
			}
		})
		if wall := time.Since(wallStart); wall > time.Second {
			t.Fatalf("synctest took %v wall time", wall)
		}
	})

	t.Run("asymmetric network delay produces (a-b)/2 offset and a+b RTT", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			srv := NewUnstartedServer()
			srv.Conn = srvConn
			srv.SetNetworkDelay(300*time.Millisecond, 100*time.Millisecond)
			srv.Start()
			defer srv.Close()

			simStart := time.Now()
			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if elapsed := time.Since(simStart); elapsed != 400*time.Millisecond {
				t.Fatalf("simulated elapsed = %v, want 400ms", elapsed)
			}
			// theta = (a - b) / 2 = (300ms - 100ms) / 2 = +100ms
			if res.theta != 100*time.Millisecond {
				t.Fatalf("asymmetric theta = %v, want 100ms", res.theta)
			}
			// delta = a + b = 400ms
			if res.delta != 400*time.Millisecond {
				t.Fatalf("asymmetric delta = %v, want 400ms", res.delta)
			}
		})
	})

	t.Run("dropped packets do not sleep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			srv := NewUnstartedServer()
			srv.Conn = srvConn
			srv.SetNetworkDelay(5*time.Second, 5*time.Second)
			srv.SetProcessingDelay(5 * time.Second)
			srv.SetDrop(true)
			srv.Start()
			defer srv.Close()

			wire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x1234})
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatalf("write: %v", err)
			}

			synctest.Wait()
			reqs := srv.Requests()
			if len(reqs) != 1 || reqs[0].Verdict != VerdictDropped {
				t.Fatalf("Requests = %+v, want immediate VerdictDropped without sleeping", reqs)
			}

			_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 128)
			if _, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expected deadline exceeded, got %v", err)
			}
		})
	})
}

func TestOnPacketScriptAndOverrides(t *testing.T) {
	t.Run("sequential drop kiss normal script", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			srv := NewUnstartedServer()
			srv.Conn = srvConn
			srv.SetOnPacket(func(ex *Exchange) {
				switch ex.Seq {
				case 1:
					ex.Drop()
				case 2:
					ex.Kiss("RATE")
				default:
					ex.Response.Stratum = 2
				}
			})
			srv.Start()
			defer srv.Close()

			reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x1111})
			if _, err := cliConn.Write(reqWire); err != nil {
				t.Fatalf("write 1: %v", err)
			}
			_ = cliConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			buf := make([]byte, 128)
			if _, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("seq 1 err = %v, want deadline exceeded", err)
			}
			_ = cliConn.SetReadDeadline(time.Time{})

			r2 := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x2222})
			if r2.resp.Stratum != 0 || r2.resp.ReferenceID != KissRate || r2.resp.TransmitTime != 0x2222 {
				t.Fatalf("seq 2 KoD mismatch: %+v", r2.resp)
			}

			r3 := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x3333})
			validateNormalReply(t, r3)
			if r3.resp.Stratum != 2 || r3.resp.OriginTime != 0x3333 {
				t.Fatalf("seq 3 normal mismatch: %+v", r3.resp)
			}

			srv.Close()
			reqs := srv.Requests()
			if len(reqs) != 3 {
				t.Fatalf("len(Requests) = %d, want 3", len(reqs))
			}
			wantVerdicts := []Verdict{VerdictDropped, VerdictKissed, VerdictReplied}
			for i, want := range wantVerdicts {
				if reqs[i].Seq != uint64(i+1) || reqs[i].Verdict != want {
					t.Fatalf("req[%d] = (Seq=%d, Verdict=%v), want (%d, %v)", i, reqs[i].Seq, reqs[i].Verdict, i+1, want)
				}
			}
		})
	})

	t.Run("Reply overrides server Drop and KoD", func(t *testing.T) {
		srv := NewTestServer(t)
		srv.SetDrop(true)
		srv.SetKissOfDeath("DENY")
		srv.SetOnPacket(func(ex *Exchange) {
			if ex.Seq == 1 {
				ex.Reply()
			}
		})

		r1 := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0xaaaa})
		validateNormalReply(t, r1)
		if r1.resp.Stratum != 1 || r1.resp.Leap != LeapNoWarning || r1.resp.OriginTime != 0xaaaa {
			t.Fatalf("Reply() override mismatch: %+v", r1.resp)
		}
	})

	t.Run("Copies and SendRaw", func(t *testing.T) {
		srv := NewTestServer(t)
		srv.SetOnPacket(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				ex.Copies = 2
			case 2:
				ex.SendRaw([]byte("short-corrupt"))
			}
		})

		conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))

		if _, err := conn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x5555})); err != nil {
			t.Fatalf("write copies: %v", err)
		}
		buf := make([]byte, 128)
		for i := range 2 {
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read copy %d: %v", i+1, err)
			}
			p, err := ParsePacket(buf[:n])
			if err != nil || p.OriginTime != 0x5555 {
				t.Fatalf("copy %d invalid: %+v err=%v", i+1, p, err)
			}
		}

		if _, err := conn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient})); err != nil {
			t.Fatalf("write raw: %v", err)
		}
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read raw: %v", err)
		}
		if string(buf[:n]) != "short-corrupt" {
			t.Fatalf("got %q, want %q", buf[:n], "short-corrupt")
		}

		srv.Close()
		reqs := srv.Requests()
		if len(reqs) != 2 || reqs[0].Verdict != VerdictReplied || reqs[1].Verdict != VerdictRaw {
			t.Fatalf("unexpected verdicts: %+v", reqs)
		}
	})

	t.Run("Exchange.Context canceled on Close", func(t *testing.T) {
		srv := NewServer()
		defer srv.Close()
		entered := make(chan struct{})
		canceled := make(chan struct{})
		srv.SetOnPacket(func(ex *Exchange) {
			close(entered)
			<-ex.Context().Done()
			close(canceled)
			ex.Drop()
		})

		conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient})); err != nil {
			t.Fatalf("write: %v", err)
		}

		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("hook did not start")
		}

		srv.Close()
		select {
		case <-canceled:
		default:
			t.Fatal("Exchange.Context was not canceled on Close")
		}
	})

	t.Run("panic recovery reports via testing.TB and records VerdictPanicked", func(t *testing.T) {
		rec := &recordingTB{TB: t}
		srv := NewTestServer(rec)
		done := make(chan struct{})
		srv.SetOnPacket(func(ex *Exchange) {
			defer close(done)
			panic("boom-in-handler")
		})

		conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient})); err != nil {
			t.Fatalf("write: %v", err)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("handler did not run")
		}

		srv.SetOnPacket(nil)
		res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, res)
		if res.resp.Mode != ModeServer {
			t.Fatalf("server did not recover after panic")
		}

		srv.Close()
		msgs := rec.messages()
		if len(msgs) != 1 || !strings.Contains(msgs[0], "boom-in-handler") {
			t.Fatalf("recorded errors = %v, want one containing boom-in-handler", msgs)
		}
		reqs := srv.Requests()
		if len(reqs) != 2 || reqs[0].Verdict != VerdictPanicked || !strings.Contains(reqs[0].Reason, "boom-in-handler") {
			t.Fatalf("Requests = %+v, want seq 1 VerdictPanicked", reqs)
		}
	})
}

func makeExtensionField(fieldType uint16, fieldLen int) []byte {
	b := make([]byte, fieldLen)
	binary.BigEndian.PutUint16(b[0:2], fieldType)
	binary.BigEndian.PutUint16(b[2:4], uint16(fieldLen))
	for i := 4; i < fieldLen; i++ {
		b[i] = byte(i)
	}
	return b
}

func TestRFC7822AndMalformedPackets(t *testing.T) {
	t.Run("valid extension fields and legacy MACs answered with 48-byte reply", func(t *testing.T) {
		validCases := []struct {
			name     string
			version  uint8
			trailing []byte
		}{
			{"VN4 crypto-NAK 4B MAC", 4, make([]byte, 4)},
			{"VN4 MD5 20B MAC", 4, make([]byte, 20)},
			{"VN4 SHA-1 24B MAC", 4, make([]byte, 24)},
			{"VN4 single 28B EF without MAC", 4, makeExtensionField(0x0104, 28)},
			{"VN4 16B EF + 28B final EF without MAC", 4, append(makeExtensionField(0x0104, 16), makeExtensionField(0x0204, 28)...)},
			{"VN4 16B EF + 20B MD5 MAC", 4, append(makeExtensionField(0x0104, 16), make([]byte, 20)...)},
			{"VN4 24B EF + 4B crypto-NAK MAC", 4, append(makeExtensionField(0x0104, 24), make([]byte, 4)...)},
			{"VN3 12B DES MAC", 3, make([]byte, 12)},
		}

		for _, tc := range validCases {
			t.Run(tc.name, func(t *testing.T) {
				srv := NewTestServer(t)
				res := queryNTPWithTrailing(t, srv.Addr, Packet{
					Version:      tc.version,
					Mode:         ModeClient,
					TransmitTime: 0xabcdef0123456789,
				}, tc.trailing)
				validateNormalReply(t, res)
				if res.resp.OriginTime != 0xabcdef0123456789 {
					t.Fatalf("OriginTime mismatch: %#x", res.resp.OriginTime)
				}
				srv.Close()
				reqs := srv.Requests()
				if len(reqs) != 1 || reqs[0].Verdict != VerdictReplied || !bytes.Equal(reqs[0].Trailing, tc.trailing) {
					t.Fatalf("recorded request mismatch: %+v", reqs)
				}
			})
		}
	})

	t.Run("invalid trailing bytes and header errors recorded as VerdictMalformed", func(t *testing.T) {
		hdr := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x9999})

		badEFNonAlignedLen := make([]byte, 28)
		binary.BigEndian.PutUint16(badEFNonAlignedLen[2:4], 18)

		badEFTooLong := make([]byte, 28)
		binary.BigEndian.PutUint16(badEFTooLong[2:4], 32)

		badEFTooShortLen := make([]byte, 28)
		binary.BigEndian.PutUint16(badEFTooShortLen[2:4], 12)

		malformedCases := []struct {
			name    string
			payload []byte
		}{
			{"short packet < 48B", make([]byte, HeaderSize-1)},
			{"VN=0", mustMarshal(t, Packet{Version: 0, Mode: ModeClient})},
			{"VN=5", mustMarshal(t, Packet{Version: 5, Mode: ModeClient})},
			{"Mode=Server", mustMarshal(t, Packet{Version: 4, Mode: ModeServer})},
			{"Mode=Control", mustMarshal(t, Packet{Version: 4, Mode: ModeControl})},
			{"Mode=Private", mustMarshal(t, Packet{Version: 4, Mode: ModePrivate})},
			{"trailing not 4-byte aligned", append(append([]byte(nil), hdr...), 1, 2, 3)},
			{"VN4 non-zero 4B crypto-NAK", append(append([]byte(nil), hdr...), 0, 0, 0, 1)},
			{"VN4 24B EF + non-zero 4B crypto-NAK", append(append(append([]byte(nil), hdr...), makeExtensionField(0x0104, 24)...), 0, 0, 0, 1)},
			{"8B trailing neither MAC nor EF", append(append([]byte(nil), hdr...), make([]byte, 8)...)},
			{"12B trailing neither MAC nor EF", append(append([]byte(nil), hdr...), make([]byte, 12)...)},
			{"single 16B EF without MAC (<28B)", append(append([]byte(nil), hdr...), makeExtensionField(0x0104, 16)...)},
			{"16B EF + 16B final EF without MAC (<28B)", append(append([]byte(nil), hdr...), append(makeExtensionField(0x0104, 16), makeExtensionField(0x0204, 16)...)...)},
			{"16B EF + 12B garbage", append(append([]byte(nil), hdr...), append(makeExtensionField(0x0104, 16), make([]byte, 12)...)...)},
			{"EF length < 16", append(append([]byte(nil), hdr...), badEFTooShortLen...)},
			{"EF length not multiple of 4", append(append([]byte(nil), hdr...), badEFNonAlignedLen...)},
			{"EF length exceeds packet", append(append([]byte(nil), hdr...), badEFTooLong...)},
		}

		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			srv := NewUnstartedServer()
			srv.Conn = srvConn
			srv.Start()
			defer srv.Close()

			for _, tc := range malformedCases {
				if _, err := cliConn.Write(tc.payload); err != nil {
					t.Fatalf("%s: write: %v", tc.name, err)
				}
			}
			// 65537-byte datagram hitting readBufferSize (65536 + 1) limit.
			if _, err := cliConn.Write(make([]byte, readBufferSize)); err != nil {
				t.Fatalf("write oversized: %v", err)
			}

			synctest.Wait()
			srv.Close()

			wantCount := len(malformedCases) + 1
			if got := srv.RequestCount(); got != int64(wantCount) {
				t.Fatalf("RequestCount = %d, want %d", got, wantCount)
			}
			reqs := srv.Requests()
			if len(reqs) != wantCount {
				t.Fatalf("len(Requests) = %d, want %d", len(reqs), wantCount)
			}
			for i, rec := range reqs {
				if rec.Verdict != VerdictMalformed || rec.Reason == "" {
					t.Fatalf("req[%d] = (%v, %q), want VerdictMalformed with non-empty Reason", i, rec.Verdict, rec.Reason)
				}
			}
			if last := reqs[len(reqs)-1]; !strings.Contains(last.Reason, "truncated") {
				t.Fatalf("oversized truncation reason = %q, want 'truncated'", last.Reason)
			}
		})
	})

	t.Run("full 64KiB MemoryConn datagram is not falsely flagged as truncated", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)

			// 48B header + 32744B EF + 32744B EF == exact 65536 bytes.
			hdr := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x6464})
			full64K := append(hdr, makeExtensionField(0x0104, 32744)...)
			full64K = append(full64K, makeExtensionField(0x0204, 32744)...)
			if len(full64K) != 65536 {
				t.Fatalf("len(full64K) = %d, want 65536", len(full64K))
			}
			if _, err := cliConn.Write(full64K); err != nil {
				t.Fatalf("write 64KiB: %v", err)
			}
			buf := make([]byte, 128)
			n, err := cliConn.Read(buf)
			if err != nil {
				t.Fatalf("read reply: %v", err)
			}
			resp, err := ParsePacket(buf[:n])
			if err != nil || resp.OriginTime != 0x6464 {
				t.Fatalf("unexpected reply: %+v err=%v", resp, err)
			}
			srv.Close()
			reqs := srv.Requests()
			if len(reqs) != 1 || reqs[0].Verdict != VerdictReplied {
				t.Fatalf("64KiB request = %+v, want VerdictReplied", reqs)
			}
		})
	})
}

type stubDatagram struct {
	data []byte
	from net.Addr
}

type stubPacketConn struct {
	local  net.Addr
	inbox  chan stubDatagram
	outbox chan stubDatagram
	closed chan struct{}
	once   sync.Once
}

func newStubPacketConn(local net.Addr) *stubPacketConn {
	return &stubPacketConn{
		local:  local,
		inbox:  make(chan stubDatagram, 16),
		outbox: make(chan stubDatagram, 16),
		closed: make(chan struct{}),
	}
}

func (c *stubPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case msg := <-c.inbox:
		return copy(p, msg.data), msg.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *stubPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case c.outbox <- stubDatagram{data: cp, from: addr}:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *stubPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *stubPacketConn) LocalAddr() net.Addr              { return c.local }
func (c *stubPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *stubPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestWildcardLoopbackFilteringAndUnmap(t *testing.T) {
	t.Run("dual-stack wildcard filters non-loopback and unmaps IPv4-mapped loopback", func(t *testing.T) {
		conn := newStubPacketConn(&net.UDPAddr{IP: net.IPv6unspecified, Port: 12345})
		var logMu sync.Mutex
		var logs []string

		srv := NewUnstartedServer()
		srv.Conn = conn
		srv.Logf = func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		}
		srv.Start()
		defer srv.Close()

		if srv.Addr != "[::1]:12345" || srv.Host() != "::1" || srv.Port() != 12345 {
			t.Fatalf("wildcard v6 Addr/Host/Port = (%q, %q, %d), want ([::1]:12345, ::1, 12345)", srv.Addr, srv.Host(), srv.Port())
		}

		reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x7777})
		// Two non-loopback packets must be ignored before Seq assignment and logged once.
		conn.inbox <- stubDatagram{data: reqWire, from: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 50000}}
		conn.inbox <- stubDatagram{data: reqWire, from: &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 50001}}

		// IPv4-mapped IPv6 loopback must pass after Unmap().
		mappedLoopback := &net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 54321}
		conn.inbox <- stubDatagram{data: reqWire, from: mappedLoopback}

		select {
		case reply := <-conn.outbox:
			p, err := ParsePacket(reply.data)
			if err != nil || p.OriginTime != 0x7777 {
				t.Fatalf("unexpected reply: %+v err=%v", p, err)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for reply to ::ffff:127.0.0.1")
		}

		srv.Close()

		if got := srv.IgnoredNonLoopback(); got != 2 {
			t.Fatalf("IgnoredNonLoopback = %d, want 2", got)
		}
		if got := srv.RequestCount(); got != 1 {
			t.Fatalf("RequestCount = %d, want 1 (non-loopback must not increment Seq)", got)
		}
		reqs := srv.Requests()
		wantAP := netip.MustParseAddrPort("127.0.0.1:54321")
		if len(reqs) != 1 || reqs[0].Seq != 1 || reqs[0].RemoteAddr != wantAP {
			t.Fatalf("Requests = %+v, want Seq=1 RemoteAddr=%v (unmapped)", reqs, wantAP)
		}

		logMu.Lock()
		logCount := len(logs)
		logMu.Unlock()
		if logCount != 1 {
			t.Fatalf("expected 1 once-only non-loopback log message, got %d: %v", logCount, logs)
		}
	})

	t.Run("wildcard IPv4 reports 127.0.0.1 and AllowNonLoopback permits external", func(t *testing.T) {
		conn := newStubPacketConn(&net.UDPAddr{IP: net.IPv4zero, Port: 12346})
		srv := NewUnstartedServer()
		srv.Conn = conn
		srv.AllowNonLoopback = true
		srv.Start()
		defer srv.Close()

		if srv.Addr != "127.0.0.1:12346" || srv.Host() != "127.0.0.1" || srv.Port() != 12346 {
			t.Fatalf("wildcard v4 Addr/Host/Port = (%q, %q, %d), want (127.0.0.1:12346, 127.0.0.1, 12346)", srv.Addr, srv.Host(), srv.Port())
		}

		reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x8888})
		conn.inbox <- stubDatagram{data: reqWire, from: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 50000}}

		select {
		case <-conn.outbox:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for reply with AllowNonLoopback=true")
		}
		srv.Close()

		if srv.IgnoredNonLoopback() != 0 || srv.RequestCount() != 1 {
			t.Fatalf("Ignored=%d RequestCount=%d, want 0, 1", srv.IgnoredNonLoopback(), srv.RequestCount())
		}
	})
}

func TestRequestRingBoundedSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := NewMemoryPacketConnPair()
		defer cliConn.Close()

		srv := NewUnstartedServer()
		srv.Conn = srvConn
		srv.SetDrop(true)
		srv.Start()
		defer srv.Close()

		const total = defaultRecordCapacity + 25
		wire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x1})
		for range total {
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatalf("write: %v", err)
			}
			synctest.Wait()
		}
		srv.Close()

		if got := srv.RequestCount(); got != total {
			t.Fatalf("RequestCount = %d, want %d", got, total)
		}
		reqs := srv.Requests()
		if len(reqs) != defaultRecordCapacity {
			t.Fatalf("len(Requests) = %d, want %d", len(reqs), defaultRecordCapacity)
		}
		for i, rec := range reqs {
			wantSeq := uint64(total - defaultRecordCapacity + 1 + i)
			if rec.Seq != wantSeq {
				t.Fatalf("reqs[%d].Seq = %d, want %d", i, rec.Seq, wantSeq)
			}
		}
	})
}

func TestConcurrencyAndLifecycle(t *testing.T) {
	t.Run("parallel queries and mutations", func(t *testing.T) {
		srv := NewTestServer(t)
		var wg sync.WaitGroup

		for i := range 8 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for j := range 20 {
					res, err := queryNTPErr(srv.Addr, Packet{
						Version:      4,
						Mode:         ModeClient,
						TransmitTime: Timestamp(uint64(id)<<32 | uint64(j+1)),
					})
					if err != nil {
						t.Errorf("goroutine %d iter %d: %v", id, j, err)
						return
					}
					if res.resp.Mode != ModeServer {
						t.Errorf("unexpected mode %d", res.resp.Mode)
					}
				}
			}(i)
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				srv.SetOffset(time.Duration(i) * time.Millisecond)
				srv.SetStratum(uint8(1 + i%4))
				srv.SetLeap(LeapIndicator(i % 4))
				srv.SetRootDispersion(time.Duration(i) * time.Microsecond)
				if i%10 == 0 {
					srv.SetKissOfDeath("RATE")
					srv.ClearKissOfDeath()
				}
			}
		}()

		wg.Wait()
		if srv.RequestCount() != 160 {
			t.Fatalf("RequestCount = %d, want 160", srv.RequestCount())
		}
	})

	t.Run("idempotent close and start panics", func(t *testing.T) {
		unstarted := NewUnstartedServer()
		unstarted.Close()
		unstarted.Close()
		expectPanic(t, "Start after Close on unstarted", unstarted.Start)

		srv := NewServer()
		defer srv.Close()
		expectPanic(t, "Start on running server", srv.Start)
		srv.Close()
		srv.Close()
		expectPanic(t, "Start after Close", srv.Start)
	})

	t.Run("close cancels in-flight delays and exits goroutines", func(t *testing.T) {
		runtime.GC()
		baseline := runtime.NumGoroutine()

		srv := NewServer()
		defer srv.Close()
		srv.SetNetworkDelay(10*time.Second, 10*time.Second)

		conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if _, err := conn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient})); err != nil {
			t.Fatalf("write: %v", err)
		}

		deadline := time.Now().Add(time.Second)
		for srv.RequestCount() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if srv.RequestCount() != 1 {
			t.Fatalf("RequestCount = %d, want 1", srv.RequestCount())
		}

		closeStart := time.Now()
		srv.Close()
		if elapsed := time.Since(closeStart); elapsed > time.Second {
			t.Fatalf("Close took %v while canceling 10s network delay", elapsed)
		}

		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].Verdict != VerdictDropped {
			t.Fatalf("canceled request verdict = %+v, want VerdictDropped", reqs)
		}

		settleDeadline := time.Now().Add(time.Second)
		for runtime.NumGoroutine() > baseline && time.Now().Before(settleDeadline) {
			runtime.Gosched()
			time.Sleep(time.Millisecond)
		}
		if got := runtime.NumGoroutine(); got > baseline {
			t.Fatalf("goroutine leak: got %d, baseline %d", got, baseline)
		}
	})
}

func TestExchangeReplyFromKoDState(t *testing.T) {
	t.Run("mutating Response then calling Reply under server KoD restores normal reply", func(t *testing.T) {
		srv := NewTestServer(t)
		srv.SetKissOfDeath("RATE")
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Response.Poll = 10
			ex.Reply()
		})

		res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 6})
		validateNormalReply(t, res)
		if res.resp.Stratum != 1 || res.resp.Leap != LeapNoWarning || res.resp.ReferenceID != RefIDLocal || res.resp.Poll != 6 {
			t.Fatalf("expected restored normal reply, got %+v", res.resp)
		}
		srv.Close()
		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].Verdict != VerdictReplied {
			t.Fatalf("Requests = %+v, want VerdictReplied", reqs)
		}
	})

	t.Run("calling Reply before mutating Response keeps edits", func(t *testing.T) {
		srv := NewTestServer(t)
		srv.SetKissOfDeath("RATE")
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Reply()
			ex.Response.Poll = 10
		})

		res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 6})
		validateNormalReply(t, res)
		if res.resp.Poll != 10 {
			t.Fatalf("Poll = %d, want 10", res.resp.Poll)
		}
	})

	t.Run("Kiss then mutate then Reply restores normal reply", func(t *testing.T) {
		srv := NewTestServer(t)
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Kiss("DENY")
			ex.Response.Poll = 11
			ex.Reply()
		})

		res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 6})
		validateNormalReply(t, res)
		if res.resp.Stratum != 1 || res.resp.ReferenceID != RefIDLocal || res.resp.Poll != 6 {
			t.Fatalf("expected restored normal reply after Kiss->mutate->Reply, got %+v", res.resp)
		}
	})

	t.Run("mutating Response then calling Reply in normal state keeps edits", func(t *testing.T) {
		srv := NewTestServer(t)
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Response.Poll = 12
			ex.Reply()
		})

		res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 6})
		validateNormalReply(t, res)
		if res.resp.Poll != 12 {
			t.Fatalf("Poll = %d, want 12", res.resp.Poll)
		}
	})
}

func TestSendFailedVerdict(t *testing.T) {
	if VerdictPending != 0 || VerdictReplied != 1 || VerdictKissed != 2 ||
		VerdictDropped != 3 || VerdictMalformed != 4 || VerdictRaw != 5 ||
		VerdictPanicked != 6 || VerdictSendFailed != 7 {
		t.Fatalf("Verdict enum values drifted: SendFailed=%d", VerdictSendFailed)
	}
	if got := VerdictSendFailed.String(); got != "send_failed" {
		t.Fatalf("VerdictSendFailed.String() = %q, want %q", got, "send_failed")
	}

	t.Run("SendRaw oversized payload triggers EMSGSIZE and logs once across Copies", func(t *testing.T) {
		var logMu sync.Mutex
		var logs []string
		srv := NewUnstartedServer()
		srv.Logf = func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		}
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Copies = 3
			ex.SendRaw(make([]byte, 70000))
		})
		srv.Start()
		defer srv.Close()

		conn, err := net.DialTimeout("udp4", srv.Addr, time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		if _, err := conn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x1234})); err != nil {
			t.Fatalf("write: %v", err)
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			reqs := srv.Requests()
			if len(reqs) == 1 && reqs[0].Verdict != VerdictPending {
				break
			}
			time.Sleep(time.Millisecond)
		}
		srv.Close()

		reqs := srv.Requests()
		if len(reqs) != 1 {
			t.Fatalf("len(Requests) = %d, want 1", len(reqs))
		}
		if reqs[0].Verdict != VerdictSendFailed {
			t.Fatalf("Verdict = %v, want VerdictSendFailed", reqs[0].Verdict)
		}
		if !strings.Contains(reqs[0].Reason, "write failed (0/3 sent):") {
			t.Fatalf("Reason = %q, want prefix 'write failed (0/3 sent):'", reqs[0].Reason)
		}

		logMu.Lock()
		logCount := len(logs)
		logMu.Unlock()
		if logCount != 1 {
			t.Fatalf("expected 1 log entry across 3 failed Copies, got %d: %v", logCount, logs)
		}
	})

	t.Run("connected UDPConn triggers ErrWriteToConnected", func(t *testing.T) {
		cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("listen client udp: %v", err)
		}
		defer cli.Close()

		srvConn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, cli.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatalf("dial connected server udp: %v", err)
		}

		var logMu sync.Mutex
		var logs []string
		srv := NewUnstartedServer()
		srv.Conn = srvConn
		srv.Logf = func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		}
		srv.Start()
		defer srv.Close()

		if _, err := cli.WriteToUDP(mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x4321}), srvConn.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatalf("client write: %v", err)
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			reqs := srv.Requests()
			if len(reqs) == 1 && reqs[0].Verdict != VerdictPending {
				break
			}
			time.Sleep(time.Millisecond)
		}
		srv.Close()

		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].Verdict != VerdictSendFailed {
			t.Fatalf("Requests = %+v, want 1 VerdictSendFailed", reqs)
		}
		if !strings.Contains(reqs[0].Reason, "write failed (0/1 sent):") {
			t.Fatalf("Reason = %q, want 'write failed (0/1 sent):'", reqs[0].Reason)
		}
	})
}

func TestNewMemoryTestServerInSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cliConn := NewMemoryTestServer(t)
		srv.SetOffset(3 * time.Second)
		srv.SetProcessingDelay(250 * time.Millisecond)

		res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, res)
		if res.theta != 3*time.Second || res.delta != 0 {
			t.Fatalf("theta/delta = (%v, %v), want (3s, 0)", res.theta, res.delta)
		}
		if srv.Err() != nil {
			t.Fatalf("unexpected Err: %v", srv.Err())
		}
	})
}

type failingPacketConn struct {
	local net.Addr
	err   error
}

func (f *failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, f.err }
func (f *failingPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, f.err }
func (f *failingPacketConn) Close() error                           { return nil }
func (f *failingPacketConn) LocalAddr() net.Addr                    { return f.local }
func (f *failingPacketConn) SetDeadline(time.Time) error            { return nil }
func (f *failingPacketConn) SetReadDeadline(time.Time) error        { return nil }
func (f *failingPacketConn) SetWriteDeadline(time.Time) error       { return nil }

func TestServeReadErrorsAndErr(t *testing.T) {
	t.Run("read timeout exits cleanly without busy spin", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rec := &recordingTB{TB: t}
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()
			if err := srvConn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}

			srv := NewUnstartedServer()
			srv.t = rec
			srv.Logf = rec.Logf
			srv.Conn = srvConn
			srv.Start()
			defer srv.Close()

			synctest.Wait()
			if !errors.Is(srv.Err(), os.ErrDeadlineExceeded) {
				t.Fatalf("Err() = %v, want os.ErrDeadlineExceeded", srv.Err())
			}
			if msgs := rec.messages(); len(msgs) != 1 {
				t.Fatalf("recorded errors = %v, want 1", msgs)
			}
		})
	})

	t.Run("unknown ReadFrom error recorded and reported", func(t *testing.T) {
		errBoom := errors.New("synthetic io failure")
		rec := &recordingTB{TB: t}

		srv := NewUnstartedServer()
		srv.t = rec
		srv.Logf = rec.Logf
		srv.Conn = &failingPacketConn{
			local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
			err:   errBoom,
		}
		srv.Start()
		defer srv.Close()

		deadline := time.Now().Add(time.Second)
		for srv.Err() == nil && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		srv.Close()
		if !errors.Is(srv.Err(), errBoom) {
			t.Fatalf("Err() = %v, want %v (retained after Close)", srv.Err(), errBoom)
		}
		if msgs := rec.messages(); len(msgs) != 1 || !strings.Contains(msgs[0], "synthetic io failure") {
			t.Fatalf("recorded errors = %v, want 1 containing synthetic io failure", msgs)
		}
	})

	t.Run("ReadFrom returning n > 0 with error processes datagram before exiting", func(t *testing.T) {
		errFinal := errors.New("final packet read error")
		rec := &recordingTB{TB: t}
		reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x5151})

		var mu sync.Mutex
		var replies [][]byte
		wrote := make(chan struct{}, 1)
		conn := &packetThenErrConn{
			local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
			from:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321},
			data:  reqWire,
			err:   errFinal,
			onWrite: func(b []byte) {
				mu.Lock()
				replies = append(replies, append([]byte(nil), b...))
				mu.Unlock()
				select {
				case wrote <- struct{}{}:
				default:
				}
			},
		}

		srv := NewUnstartedServer()
		srv.t = rec
		srv.Logf = rec.Logf
		srv.Conn = conn
		srv.Start()

		select {
		case <-wrote:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for final packet reply write")
		}
		deadline := time.Now().Add(time.Second)
		for srv.Err() == nil && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		srv.Close()

		if !errors.Is(srv.Err(), errFinal) {
			t.Fatalf("Err() = %v, want %v", srv.Err(), errFinal)
		}
		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].Verdict != VerdictReplied {
			t.Fatalf("Requests = %+v, want 1 VerdictReplied before exiting on err", reqs)
		}
		mu.Lock()
		nReplies := len(replies)
		mu.Unlock()
		if nReplies != 1 {
			t.Fatalf("replies = %d, want 1", nReplies)
		}
	})

	t.Run("Err is already published when Logf runs", func(t *testing.T) {
		errBoom := errors.New("logf sees err")
		logged := make(chan error, 1)

		srv := NewUnstartedServer()
		srv.Conn = &failingPacketConn{
			local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
			err:   errBoom,
		}
		srv.Logf = func(string, ...any) {
			logged <- srv.Err()
		}
		srv.Start()
		defer srv.Close()

		select {
		case seen := <-logged:
			if !errors.Is(seen, errBoom) {
				t.Fatalf("Err() inside Logf = %v, want %v", seen, errBoom)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for Logf diagnostic")
		}
	})

	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{
			name: "Close during processDatagram preserves pre-Close ReadFrom error",
			err:  errors.New("pre-close read failure"),
			want: "pre-close read failure",
		},
		{
			name: "Close during processDatagram preserves wrapped net.ErrClosed",
			err:  fmt.Errorf("external close before Server.Close: %w", net.ErrClosed),
			want: "external close before Server.Close",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingTB{TB: t}
			reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x6262})
			inProcess := make(chan struct{})
			var once sync.Once

			srv := NewUnstartedServer()
			srv.t = rec
			srv.Logf = rec.Logf
			srv.Conn = &packetThenErrConn{
				local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
				from:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321},
				data:  reqWire,
				err:   tc.err,
			}
			fixed := time.Date(2031, 6, 1, 0, 0, 0, 0, time.UTC)
			srv.SetClock(func() time.Time {
				once.Do(func() {
					close(inProcess)
					<-srv.ctx.Done()
				})
				return fixed
			})
			srv.Start()

			select {
			case <-inProcess:
			case <-time.After(time.Second):
				t.Fatal("timed out waiting for processDatagram")
			}
			srv.Close()

			if !errors.Is(srv.Err(), tc.err) {
				t.Fatalf("Err() = %v, want %v (must not be swallowed by Close during processDatagram)", srv.Err(), tc.err)
			}
			if msgs := rec.messages(); len(msgs) != 1 || !strings.Contains(msgs[0], tc.want) {
				t.Fatalf("recorded errors = %v, want 1 containing %q", msgs, tc.want)
			}
		})
	}

	t.Run("custom PacketConn closing with io.ErrClosedPipe shuts down cleanly", func(t *testing.T) {
		rec := &recordingTB{TB: t}
		closed := make(chan struct{})
		var closeOnce sync.Once
		srv := NewUnstartedServer()
		srv.t = rec
		srv.Logf = rec.Logf
		srv.Conn = &closePipeErrConn{
			local:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
			closed: closed,
			onClose: func() {
				closeOnce.Do(func() { close(closed) })
			},
		}
		srv.Start()
		srv.Close()

		if err := srv.Err(); err != nil {
			t.Fatalf("Err() = %v, want nil on clean Close with io.ErrClosedPipe", err)
		}
		if msgs := rec.messages(); len(msgs) != 0 {
			t.Fatalf("unexpected errors on clean Close: %v", msgs)
		}
	})

	t.Run("external Conn.Close while running recorded in Err", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rec := &recordingTB{TB: t}
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			srv := NewUnstartedServer()
			srv.t = rec
			srv.Logf = rec.Logf
			srv.Conn = srvConn
			srv.Start()
			defer srv.Close()

			synctest.Wait()
			_ = srvConn.Close()
			synctest.Wait()

			if !errors.Is(srv.Err(), net.ErrClosed) {
				t.Fatalf("Err() = %v, want net.ErrClosed", srv.Err())
			}
			if msgs := rec.messages(); len(msgs) != 1 {
				t.Fatalf("recorded errors = %v, want 1", msgs)
			}
		})
	})

	t.Run("normal Close leaves Err nil", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rec := &recordingTB{TB: t}
			srv, _ := NewMemoryTestServer(rec)
			srv.Close()
			if err := srv.Err(); err != nil {
				t.Fatalf("Err() after normal Close = %v, want nil", err)
			}
			if msgs := rec.messages(); len(msgs) != 0 {
				t.Fatalf("unexpected errors after normal Close: %v", msgs)
			}
		})
	})
}

func TestEraRolloverZeroTimestampBumped(t *testing.T) {
	rollover := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)

	t.Run("T2 and T3 at exact rollover second bump to 1", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)
			srv.SetClock(FixedClock(rollover))

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if res.resp.ReceiveTime != 1 || res.resp.TransmitTime != 1 {
				t.Fatalf("rec=%#x xmt=%#x, want 1 and 1", uint64(res.resp.ReceiveTime), uint64(res.resp.TransmitTime))
			}
			if res.resp.ReferenceTime == 0 {
				t.Fatal("ReferenceTime = 0, want non-zero")
			}
		})
	})

	t.Run("ReferenceTime at exact rollover second bumps to 1", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)
			srv.SetClock(FixedClock(rollover.Add(64 * time.Second)))

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if res.resp.ReferenceTime != 1 {
				t.Fatalf("ReferenceTime = %#x, want 1", uint64(res.resp.ReferenceTime))
			}
		})
	})

	t.Run("TransmitTime landing on rollover via processingDelay bumps to 1", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)
			srv.SetClock(FixedClock(rollover.Add(-500 * time.Millisecond)))
			srv.SetProcessingDelay(500 * time.Millisecond)

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if res.resp.TransmitTime != 1 {
				t.Fatalf("TransmitTime = %#x, want 1", uint64(res.resp.TransmitTime))
			}
		})
	})
}

func TestConcurrentCloseWaitsForHandlers(t *testing.T) {
	t.Run("concurrent Close callers all wait until in-flight handler exits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)
			entered := make(chan struct{})
			release := make(chan struct{})

			srv.SetOnPacket(func(ex *Exchange) {
				close(entered)
				<-release
			})

			if _, err := cliConn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x9999})); err != nil {
				t.Fatalf("write: %v", err)
			}
			<-entered

			close1Done := make(chan struct{})
			close2Done := make(chan struct{})
			go func() {
				srv.Close()
				close(close1Done)
			}()
			go func() {
				srv.Close()
				close(close2Done)
			}()

			synctest.Wait()
			select {
			case <-close1Done:
				t.Fatal("first Close returned while handler still running")
			case <-close2Done:
				t.Fatal("second concurrent Close returned while handler still running")
			default:
			}

			close(release)
			<-close1Done
			<-close2Done
			if pending := srv.ring.pendingSeqs(); len(pending) != 0 {
				t.Fatalf("pendingSeqs after Close = %v, want empty", pending)
			}
		})
	})

	t.Run("concurrent Close on unstarted server completes for all callers", func(t *testing.T) {
		srv := NewUnstartedServer()
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				srv.Close()
			}()
		}
		wg.Wait()
	})
}

func TestOnPacketGoexitRecordedAsPanicked(t *testing.T) {
	rec := &recordingTB{TB: t}
	srv := NewTestServer(rec)
	done := make(chan struct{})
	srv.SetOnPacket(func(ex *Exchange) {
		defer close(done)
		runtime.Goexit()
	})

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0xbeef})); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("hook did not run")
	}

	srv.SetOnPacket(nil)
	res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, res)

	srv.Close()
	reqs := srv.Requests()
	if len(reqs) != 2 || reqs[0].Verdict != VerdictPanicked || !strings.Contains(reqs[0].Reason, "runtime.Goexit") {
		t.Fatalf("Requests = %+v, want seq 1 VerdictPanicked with runtime.Goexit reason", reqs)
	}
	msgs := rec.messages()
	if len(msgs) != 1 || !strings.Contains(msgs[0], "runtime.Goexit") {
		t.Fatalf("recorded errors = %v, want 1 mentioning runtime.Goexit", msgs)
	}
}

func TestMemoryConnSemantics(t *testing.T) {
	t.Run("write to closed peer silently drops while write on closed local returns ErrClosed", func(t *testing.T) {
		srvConn, cliConn := NewMemoryPacketConnPair()
		defer srvConn.Close()

		if err := cliConn.Close(); err != nil {
			t.Fatalf("cliConn.Close: %v", err)
		}
		payload := []byte("hello-ntp")
		n, err := srvConn.Write(payload)
		if err != nil || n != len(payload) {
			t.Fatalf("Write to closed peer = (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		n, err = srvConn.WriteTo(payload, cliConn.LocalAddr())
		if err != nil || n != len(payload) {
			t.Fatalf("WriteTo closed peer = (%d, %v), want (%d, nil)", n, err, len(payload))
		}

		if err := srvConn.Close(); err != nil {
			t.Fatalf("srvConn.Close: %v", err)
		}
		if _, err := srvConn.Write(payload); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write on closed local conn err = %v, want net.ErrClosed", err)
		}
	})

	t.Run("LocalAddr RemoteAddr and ReadFrom clone UDPAddr", func(t *testing.T) {
		srvConn, cliConn := NewMemoryPacketConnPair()
		defer srvConn.Close()
		defer cliConn.Close()

		la := srvConn.LocalAddr().(*net.UDPAddr)
		la.IP[0] = 9
		la.Port = 9999
		if got := srvConn.LocalAddr().String(); got != "127.0.0.1:12301" {
			t.Fatalf("LocalAddr corrupted after caller mutation: %q", got)
		}

		ra := srvConn.RemoteAddr().(*net.UDPAddr)
		ra.IP[0] = 8
		ra.Port = 8888
		if got := srvConn.RemoteAddr().String(); got != "127.0.0.1:12302" {
			t.Fatalf("RemoteAddr corrupted after caller mutation: %q", got)
		}

		if _, err := cliConn.Write([]byte("ping")); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, 16)
		_, from, err := srvConn.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		fromUDP := from.(*net.UDPAddr)
		fromUDP.IP[0] = 7
		fromUDP.Port = 7777
		if got := cliConn.LocalAddr().String(); got != "127.0.0.1:12302" {
			t.Fatalf("peer LocalAddr corrupted via ReadFrom addr mutation: %q", got)
		}
	})

	t.Run("zero-value MemoryConn does not panic", func(t *testing.T) {
		var z MemoryConn
		buf := make([]byte, 16)

		if z.LocalAddr() != nil || z.RemoteAddr() != nil {
			t.Fatalf("zero-value addrs = (%v, %v), want (nil, nil)", z.LocalAddr(), z.RemoteAddr())
		}
		if _, err := z.Read(buf); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("Read err = %v, want ErrMemoryConnNotInitialized", err)
		}
		if _, _, err := z.ReadFrom(buf); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("ReadFrom err = %v, want ErrMemoryConnNotInitialized", err)
		}
		if _, err := z.Write(buf); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("Write err = %v, want ErrMemoryConnNotInitialized", err)
		}
		if _, err := z.WriteTo(buf, nil); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("WriteTo err = %v, want ErrMemoryConnNotInitialized", err)
		}
		if err := z.Close(); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("Close err = %v, want ErrMemoryConnNotInitialized", err)
		}
		if err := z.SetDeadline(time.Now()); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("SetDeadline err = %v, want ErrMemoryConnNotInitialized", err)
		}
		if err := z.SetReadDeadline(time.Now()); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("SetReadDeadline err = %v, want ErrMemoryConnNotInitialized", err)
		}
		if err := z.SetWriteDeadline(time.Now()); !errors.Is(err, ErrMemoryConnNotInitialized) {
			t.Fatalf("SetWriteDeadline err = %v, want ErrMemoryConnNotInitialized", err)
		}
	})
}

func TestReceivedAtNormalizedToUTC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cliConn := NewMemoryTestServer(t)
		tz := time.FixedZone("UTC+8", 8*3600)
		localTime := time.Date(2030, 6, 1, 15, 0, 0, 0, tz)
		srv.SetClock(FixedClock(localTime))

		var exLoc *time.Location
		srv.SetOnPacket(func(ex *Exchange) {
			exLoc = ex.ReceivedAt.Location()
		})

		res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, res)
		srv.Close()

		if exLoc != time.UTC {
			t.Fatalf("Exchange.ReceivedAt location = %v, want UTC", exLoc)
		}
		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].ReceivedAt.Location() != time.UTC {
			t.Fatalf("RecordedRequest.ReceivedAt location = %v, want UTC", reqs[0].ReceivedAt.Location())
		}
		if !reqs[0].ReceivedAt.Equal(localTime) {
			t.Fatalf("RecordedRequest.ReceivedAt = %v, want instant %v", reqs[0].ReceivedAt, localTime)
		}
	})
}

func TestLegacyVN3TrailingMAC(t *testing.T) {
	for _, macLen := range []int{4, 8, 12, 16, 20, 24} {
		t.Run(fmt.Sprintf("VN3_%dB_accepted", macLen), func(t *testing.T) {
			srv := NewTestServer(t)
			res := queryNTPWithTrailing(t, srv.Addr, Packet{Version: 3, Mode: ModeClient}, make([]byte, macLen))
			validateNormalReply(t, res)
		})
	}

	synctest.Test(t, func(t *testing.T) {
		srv, cliConn := NewMemoryTestServer(t)
		hdr := mustMarshal(t, Packet{Version: 3, Mode: ModeClient})
		for _, badLen := range []int{2, 10, 28} {
			payload := append(append([]byte(nil), hdr...), make([]byte, badLen)...)
			if _, err := cliConn.Write(payload); err != nil {
				t.Fatalf("write badLen=%d: %v", badLen, err)
			}
		}
		synctest.Wait()
		srv.Close()
		reqs := srv.Requests()
		if len(reqs) != 3 {
			t.Fatalf("len(Requests) = %d, want 3", len(reqs))
		}
		for i, rec := range reqs {
			if rec.Verdict != VerdictMalformed {
				t.Fatalf("req[%d].Verdict = %v, want VerdictMalformed", i, rec.Verdict)
			}
		}
	})
}

func TestSetTimeConcurrentSetClock(t *testing.T) {
	t.Run("SetClock during paused SetTime prevents stale offset from applying", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)

			oldBase := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
			newBase := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
			target := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)

			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			srv.SetClock(func() time.Time {
				once.Do(func() { close(entered) })
				<-release
				return oldBase
			})

			setDone := make(chan struct{})
			go func() {
				srv.SetTime(target)
				close(setDone)
			}()

			<-entered
			srv.SetClock(FixedClock(newBase))
			close(release)
			<-setDone

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if got := res.resp.ReceiveTime.Time(target); !got.Equal(target) {
				t.Fatalf("ReceiveTime = %v, want %v (stale offset from old clock must not apply)", got, target)
			}
		})
	})

	t.Run("Reset during paused SetTime prevents stale offset from applying", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)

			oldBase := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
			target := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)

			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			srv.SetClock(func() time.Time {
				once.Do(func() { close(entered) })
				<-release
				return oldBase
			})

			setDone := make(chan struct{})
			go func() {
				srv.SetTime(target)
				close(setDone)
			}()

			<-entered
			srv.Reset()
			close(release)
			<-setDone

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if got := res.resp.ReceiveTime.Time(target); !got.Equal(target) {
				t.Fatalf("ReceiveTime = %v, want %v (stale offset from pre-Reset clock must not apply)", got, target)
			}
		})
	})

	t.Run("concurrent stress", func(t *testing.T) {
		srv := NewTestServer(t)
		var wg sync.WaitGroup
		target := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 200 {
				srv.SetTime(target.Add(time.Duration(i) * time.Second))
			}
		}()
		go func() {
			defer wg.Done()
			for i := range 200 {
				if i%2 == 0 {
					srv.SetClock(FixedClock(target))
				} else {
					srv.Reset()
				}
			}
		}()
		wg.Wait()
	})
}

type packetThenErrConn struct {
	local   net.Addr
	from    net.Addr
	data    []byte
	err     error
	onWrite func([]byte)
	read    bool
}

func (c *packetThenErrConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if !c.read {
		c.read = true
		return copy(p, c.data), c.from, c.err
	}
	return 0, nil, c.err
}

func (c *packetThenErrConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.onWrite != nil {
		c.onWrite(p)
	}
	return len(p), nil
}

func (c *packetThenErrConn) Close() error                     { return nil }
func (c *packetThenErrConn) LocalAddr() net.Addr              { return c.local }
func (c *packetThenErrConn) SetDeadline(time.Time) error      { return nil }
func (c *packetThenErrConn) SetReadDeadline(time.Time) error  { return nil }
func (c *packetThenErrConn) SetWriteDeadline(time.Time) error { return nil }

func TestZeroValueServerAndNilLocalAddr(t *testing.T) {
	t.Run("zero-value Server starts and serves cleanly", func(t *testing.T) {
		var s Server
		s.Start()
		defer s.Close()

		res := queryNTP(t, s.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 6})
		validateNormalReply(t, res)
		if res.resp.Stratum != 1 || res.resp.ReferenceID != RefIDLocal {
			t.Fatalf("zero-value Server default reply = %+v, want Stratum=1 RefID=LOCL", res.resp)
		}
		s.Close()
		reqs := s.Requests()
		if len(reqs) != 1 || reqs[0].Verdict != VerdictReplied {
			t.Fatalf("Requests = %+v, want 1 VerdictReplied", reqs)
		}
	})

	t.Run("zero-value Server preserves SetDrop before Start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			var s Server
			s.SetDrop(true)
			s.Conn = srvConn
			s.Start()
			defer s.Close()

			reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x1234})
			if _, err := cliConn.Write(reqWire); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if err := cliConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			buf := make([]byte, 128)
			if n, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("Read = (%d, %v), want (0, os.ErrDeadlineExceeded) for dropped request", n, err)
			}
			s.Close()
			reqs := s.Requests()
			if len(reqs) != 1 || reqs[0].Verdict != VerdictDropped {
				t.Fatalf("Requests = %+v, want 1 VerdictDropped", reqs)
			}
		})
	})

	t.Run("zero-value Server preserves defaults when SetClock called before Start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			fixed := time.Date(2032, 3, 4, 5, 6, 7, 0, time.UTC)
			var s Server
			s.SetClock(FixedClock(fixed))
			s.Conn = srvConn
			s.Start()
			defer s.Close()

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient, Poll: 6})
			validateNormalReply(t, res)
			if res.resp.Stratum != 1 || res.resp.Precision != -20 || res.resp.ReferenceID != RefIDLocal {
				t.Fatalf("reply defaults = (Stratum=%d Precision=%d RefID=%q), want (1, -20, LOCL)",
					res.resp.Stratum, res.resp.Precision, res.resp.ReferenceID)
			}
			if res.resp.RootDispersion != ShortFormatFromDuration(time.Millisecond) {
				t.Fatalf("RootDispersion = %#x, want 1ms", res.resp.RootDispersion)
			}
			if got := res.resp.ReceiveTime.Time(fixed); !got.Equal(fixed) {
				t.Fatalf("ReceiveTime = %v, want %v", got, fixed)
			}
		})
	})

	t.Run("Start panics cleanly when Conn.LocalAddr returns nil", func(t *testing.T) {
		srv := NewUnstartedServer()
		srv.Conn = &failingPacketConn{local: nil, err: net.ErrClosed}

		var recovered any
		func() {
			defer func() { recovered = recover() }()
			srv.Start()
		}()
		msg, ok := recovered.(string)
		if !ok || msg != "ntptest: Server.Conn.LocalAddr returned nil" {
			t.Fatalf("panic = %#v, want %q", recovered, "ntptest: Server.Conn.LocalAddr returned nil")
		}
	})
}

func TestMemoryConnWriteToValidationAndDeadlineRace(t *testing.T) {
	t.Run("WriteTo rejects nil, non-UDP, wrong IP, and wrong port addresses", func(t *testing.T) {
		srvConn, cliConn := NewMemoryPacketConnPair()
		defer srvConn.Close()
		defer cliConn.Close()

		payload := []byte("ntp-test")
		var typedNilUDP *net.UDPAddr
		badAddrs := []struct {
			name string
			addr net.Addr
		}{
			{"nil addr", nil},
			{"typed nil *net.UDPAddr", typedNilUDP},
			{"non-UDP addr", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12301}},
			{"wrong IP", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 12301}},
			{"wrong port", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12399}},
			{"invalid IP slice", &net.UDPAddr{IP: net.IP{1, 2, 3}, Port: 12301}},
		}
		for _, tc := range badAddrs {
			t.Run(tc.name, func(t *testing.T) {
				n, err := cliConn.WriteTo(payload, tc.addr)
				if n != 0 || !errors.Is(err, ErrInvalidPeerAddr) {
					t.Fatalf("WriteTo(%v) = (%d, %v), want (0, ErrInvalidPeerAddr)", tc.addr, n, err)
				}
				var opErr *net.OpError
				if !errors.As(err, &opErr) || opErr.Op != "write" || opErr.Net != "udp" {
					t.Fatalf("err = %T (%v), want *net.OpError(write/udp)", err, err)
				}
			})
		}

		// Valid IPv4-mapped IPv6 peer address matches unmapped peer IP.
		mappedPeer := &net.UDPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 12301}
		n, err := cliConn.WriteTo(payload, mappedPeer)
		if err != nil || n != len(payload) {
			t.Fatalf("WriteTo(mapped peer) = (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		buf := make([]byte, 32)
		rn, _, err := srvConn.ReadFrom(buf)
		if err != nil || string(buf[:rn]) != string(payload) {
			t.Fatalf("ReadFrom = (%q, %v), want (%q, nil)", buf[:rn], err, payload)
		}
	})

	t.Run("clearing and extending read deadline while blocked prevents stale timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer srvConn.Close()
			defer cliConn.Close()

			if err := cliConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}

			type readRes struct {
				data string
				err  error
			}
			ch := make(chan readRes, 1)
			go func() {
				buf := make([]byte, 32)
				n, _, err := cliConn.ReadFrom(buf)
				ch <- readRes{string(buf[:n]), err}
			}()

			synctest.Wait()
			// Extend deadline past 50ms to 200ms while ReadFrom is blocked.
			if err := cliConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
				t.Fatalf("extend SetReadDeadline: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-ch:
				t.Fatalf("ReadFrom returned early after deadline extension: %+v", r)
			default:
			}

			// Clear deadline altogether before 200ms expires, then sleep well past it.
			if err := cliConn.SetReadDeadline(time.Time{}); err != nil {
				t.Fatalf("clear SetReadDeadline: %v", err)
			}
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			select {
			case r := <-ch:
				t.Fatalf("ReadFrom returned early after deadline cleared: %+v", r)
			default:
			}

			if _, err := srvConn.Write([]byte("arrived")); err != nil {
				t.Fatalf("srvConn.Write: %v", err)
			}
			r := <-ch
			if r.err != nil || r.data != "arrived" {
				t.Fatalf("ReadFrom = %+v, want (arrived, nil)", r)
			}
		})
	})

	t.Run("clearing and extending write deadline while blocked on full inbox prevents stale timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer srvConn.Close()
			defer cliConn.Close()

			// Fill peer's 64-datagram inbox.
			for i := range 64 {
				if _, err := cliConn.Write([]byte{byte(i)}); err != nil {
					t.Fatalf("fill write %d: %v", i, err)
				}
			}

			if err := cliConn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				t.Fatalf("SetWriteDeadline: %v", err)
			}

			errCh := make(chan error, 1)
			go func() {
				_, err := cliConn.WriteTo([]byte("65th"), srvConn.LocalAddr())
				errCh <- err
			}()

			synctest.Wait()
			// Extend deadline while blocked on full inbox.
			if err := cliConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
				t.Fatalf("extend SetWriteDeadline: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
			select {
			case err := <-errCh:
				t.Fatalf("WriteTo returned early after deadline extension: %v", err)
			default:
			}

			// Clear deadline before 200ms expires, sleep past it, then drain 1 slot.
			if err := cliConn.SetWriteDeadline(time.Time{}); err != nil {
				t.Fatalf("clear SetWriteDeadline: %v", err)
			}
			time.Sleep(500 * time.Millisecond)
			synctest.Wait()
			select {
			case err := <-errCh:
				t.Fatalf("WriteTo returned early after deadline cleared: %v", err)
			default:
			}

			buf := make([]byte, 16)
			if _, _, err := srvConn.ReadFrom(buf); err != nil {
				t.Fatalf("drain ReadFrom: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("WriteTo after drain = %v, want nil", err)
			}
		})
	})

	t.Run("shortening blocked read deadline to past guarantees timeout even if data arrives", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer srvConn.Close()
			defer cliConn.Close()

			for i := range 50 {
				if err := cliConn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
					t.Fatalf("iter %d SetReadDeadline: %v", i, err)
				}
				errCh := make(chan error, 1)
				go func() {
					buf := make([]byte, 32)
					_, _, err := cliConn.ReadFrom(buf)
					errCh <- err
				}()

				synctest.Wait()
				if err := cliConn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatalf("iter %d shorten SetReadDeadline: %v", i, err)
				}
				if _, err := srvConn.Write([]byte("late")); err != nil {
					t.Fatalf("iter %d srvConn.Write: %v", i, err)
				}

				if err := <-errCh; !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("iter %d ReadFrom = %v, want os.ErrDeadlineExceeded", i, err)
				}
				if err := cliConn.SetReadDeadline(time.Time{}); err != nil {
					t.Fatalf("iter %d clear SetReadDeadline: %v", i, err)
				}
				buf := make([]byte, 32)
				n, _, err := cliConn.ReadFrom(buf)
				if err != nil || string(buf[:n]) != "late" {
					t.Fatalf("iter %d follow-up ReadFrom = (%q, %v), want (late, nil)", i, buf[:n], err)
				}
			}
		})
	})

	t.Run("shortening blocked write deadline to past guarantees timeout even if peer drains", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer srvConn.Close()
			defer cliConn.Close()

			for i := range memoryConnInboxCap {
				if _, err := cliConn.Write([]byte{byte(i)}); err != nil {
					t.Fatalf("fill %d: %v", i, err)
				}
			}

			for i := range 50 {
				if err := cliConn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
					t.Fatalf("iter %d SetWriteDeadline: %v", i, err)
				}
				errCh := make(chan error, 1)
				go func() {
					_, err := cliConn.WriteTo([]byte("late-65th"), srvConn.LocalAddr())
					errCh <- err
				}()

				synctest.Wait()
				if err := cliConn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatalf("iter %d shorten SetWriteDeadline: %v", i, err)
				}
				buf := make([]byte, 32)
				n, _, err := srvConn.ReadFrom(buf)
				if err != nil || string(buf[:n]) == "late-65th" {
					t.Fatalf("iter %d drain ReadFrom = (%q, %v), unexpected late packet", i, buf[:n], err)
				}

				if err := <-errCh; !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("iter %d WriteTo = %v, want os.ErrDeadlineExceeded", i, err)
				}
				if err := cliConn.SetWriteDeadline(time.Time{}); err != nil {
					t.Fatalf("iter %d clear SetWriteDeadline: %v", i, err)
				}
				if _, err := cliConn.Write([]byte("refill")); err != nil {
					t.Fatalf("iter %d refill Write: %v", i, err)
				}
			}

			buf := make([]byte, 32)
			for i := range memoryConnInboxCap {
				n, _, err := srvConn.ReadFrom(buf)
				if err != nil {
					t.Fatalf("final drain %d: %v", i, err)
				}
				if string(buf[:n]) == "late-65th" {
					t.Fatalf("final drain %d received timed-out write payload", i)
				}
			}
		})
	})
}

func TestAdvanceSaturation(t *testing.T) {
	srv := NewUnstartedServer()

	srv.SetOffset(math.MaxInt64)
	srv.Advance(1)
	if got := srv.snapshot().adj; got != math.MaxInt64 {
		t.Fatalf("MaxInt64 + 1 = %d, want MaxInt64 (%d)", got, int64(math.MaxInt64))
	}

	srv.SetOffset(math.MaxInt64 - 5)
	srv.Advance(10)
	if got := srv.snapshot().adj; got != math.MaxInt64 {
		t.Fatalf("(MaxInt64-5) + 10 = %d, want MaxInt64", got)
	}

	srv.SetOffset(math.MinInt64)
	srv.Advance(-1)
	if got := srv.snapshot().adj; got != math.MinInt64 {
		t.Fatalf("MinInt64 - 1 = %d, want MinInt64 (%d)", got, int64(math.MinInt64))
	}

	srv.SetOffset(math.MinInt64 + 5)
	srv.Advance(-10)
	if got := srv.snapshot().adj; got != math.MinInt64 {
		t.Fatalf("(MinInt64+5) - 10 = %d, want MinInt64", got)
	}

	srv.SetOffset(math.MinInt64)
	srv.Advance(math.MinInt64)
	if got := srv.snapshot().adj; got != math.MinInt64 {
		t.Fatalf("MinInt64 + MinInt64 = %d, want MinInt64", got)
	}
}

func TestExchangeKissPreservesOriginalRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cliConn := NewMemoryTestServer(t)
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Request.Version = 2
			ex.Request.Poll = 15
			ex.Request.TransmitTime = 0xdeadbeef
			ex.Kiss("RATE")
		})

		const origXmt Timestamp = 0x1122334455667788
		res := queryConn(t, cliConn, Packet{
			Version:      3,
			Mode:         ModeClient,
			Poll:         7,
			TransmitTime: origXmt,
		})
		if res.resp.Version != 3 || res.resp.Poll != 7 ||
			res.resp.OriginTime != origXmt || res.resp.ReceiveTime != origXmt || res.resp.TransmitTime != origXmt ||
			res.resp.Stratum != 0 || res.resp.ReferenceID != KissRate {
			t.Fatalf("KoD did not preserve original request fields: %+v", res.resp)
		}
	})
}

func TestKissCodeValidation(t *testing.T) {
	invalidCodes := []struct {
		name string
		code string
	}{
		{"empty", ""},
		{"too long", "TOOLONG"},
		{"non-ASCII", "R\x80TE"},
		{"NUL byte", "R\x00E"},
		{"space", " "},
	}

	for _, tc := range invalidCodes {
		t.Run("SetKissOfDeath/"+tc.name, func(t *testing.T) {
			srv := NewUnstartedServer()
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				srv.SetKissOfDeath(tc.code)
			}()
			msg, ok := recovered.(string)
			if !ok || !strings.Contains(msg, "ntptest: invalid kiss code") {
				t.Fatalf("SetKissOfDeath(%q) panic = %#v, want string containing 'ntptest: invalid kiss code'", tc.code, recovered)
			}
		})

		t.Run("Exchange.Kiss/"+tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rec := &recordingTB{TB: t}
				srv, cliConn := NewMemoryTestServer(rec)
				srv.SetOnPacket(func(ex *Exchange) {
					ex.Kiss(tc.code)
				})

				reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x42})
				if _, err := cliConn.Write(reqWire); err != nil {
					t.Fatalf("Write: %v", err)
				}
				synctest.Wait()
				srv.Close()

				reqs := srv.Requests()
				if len(reqs) != 1 || reqs[0].Verdict != VerdictPanicked || !strings.Contains(reqs[0].Reason, "ntptest: invalid kiss code") {
					t.Fatalf("Requests = %+v, want VerdictPanicked with invalid kiss code reason", reqs)
				}
			})
		})
	}

	t.Run("short printable ASCII kiss code is zero-padded", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)
			srv.SetKissOfDeath("OK")

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x99})
			wantID := ReferenceID{'O', 'K', 0, 0}
			if res.resp.Stratum != 0 || res.resp.ReferenceID != wantID {
				t.Fatalf("KoD reply = (Stratum=%d RefID=%v), want (0, %v)", res.resp.Stratum, res.resp.ReferenceID, wantID)
			}
		})
	})
}

func TestZeroToServerDelayReusesArrivalTime(t *testing.T) {
	t.Run("zero toServerDelay reads clock once and reuses arrival time for T2", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)
			base := time.Date(2033, 5, 6, 7, 8, 9, 0, time.UTC)
			var calls atomic.Int64
			srv.SetClock(func() time.Time {
				n := calls.Add(1)
				return base.Add(time.Duration(n-1) * time.Second)
			})

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if got := calls.Load(); got != 1 {
				t.Fatalf("clock calls = %d, want 1 when toServerDelay == 0", got)
			}
			if got := res.resp.ReceiveTime.Time(base); !got.Equal(base) {
				t.Fatalf("ReceiveTime = %v, want %v", got, base)
			}
			srv.Close()
			reqs := srv.Requests()
			if len(reqs) != 1 || !reqs[0].ReceivedAt.Equal(base) {
				t.Fatalf("Requests = %+v, want ReceivedAt=%v", reqs, base)
			}
		})
	})

	t.Run("nonzero toServerDelay resamples clock for T2 after delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cliConn := NewMemoryTestServer(t)
			base := time.Date(2033, 5, 6, 7, 8, 9, 0, time.UTC)
			var calls atomic.Int64
			srv.SetClock(func() time.Time {
				n := calls.Add(1)
				return base.Add(time.Duration(n-1) * time.Second)
			})
			srv.SetNetworkDelay(10*time.Millisecond, 0)

			res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
			validateNormalReply(t, res)
			if got := calls.Load(); got != 2 {
				t.Fatalf("clock calls = %d, want 2 when toServerDelay > 0", got)
			}
			wantT2 := base.Add(time.Second)
			if got := res.resp.ReceiveTime.Time(wantT2); !got.Equal(wantT2) {
				t.Fatalf("ReceiveTime = %v, want %v", got, wantT2)
			}
			srv.Close()
			reqs := srv.Requests()
			if len(reqs) != 1 || !reqs[0].ReceivedAt.Equal(wantT2) {
				t.Fatalf("Requests = %+v, want ReceivedAt=%v", reqs, wantT2)
			}
		})
	})
}

type scriptWriteConn struct {
	*stubPacketConn
	writeFn func(p []byte, addr net.Addr) (int, error)
}

func (c *scriptWriteConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.writeFn != nil {
		return c.writeFn(p, addr)
	}
	return c.stubPacketConn.WriteTo(p, addr)
}

func TestMarshalFailureShortWriteAndPartialCopies(t *testing.T) {
	t.Run("MarshalBinary failure records VerdictSendFailed and logs", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var logMu sync.Mutex
			var logs []string
			srvConn, cliConn := NewMemoryPacketConnPair()
			defer cliConn.Close()

			srv := NewUnstartedServer()
			srv.Conn = srvConn
			srv.Logf = func(format string, args ...any) {
				logMu.Lock()
				logs = append(logs, fmt.Sprintf(format, args...))
				logMu.Unlock()
			}
			srv.SetOnPacket(func(ex *Exchange) {
				switch ex.Seq {
				case 1:
					ex.Response.Version = 9
				case 2:
					ex.Kiss("RATE")
					ex.Response.Leap = 9
				}
			})
			srv.Start()
			defer srv.Close()

			reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x1})
			if _, err := cliConn.Write(reqWire); err != nil {
				t.Fatalf("write 1: %v", err)
			}
			if _, err := cliConn.Write(reqWire); err != nil {
				t.Fatalf("write 2: %v", err)
			}
			synctest.Wait()
			srv.Close()

			reqs := srv.Requests()
			if len(reqs) != 2 {
				t.Fatalf("len(Requests) = %d, want 2", len(reqs))
			}
			for i, rec := range reqs {
				if rec.Verdict != VerdictSendFailed || !strings.Contains(rec.Reason, "marshal response:") {
					t.Fatalf("req[%d] = (%v, %q), want VerdictSendFailed with 'marshal response:'", i, rec.Verdict, rec.Reason)
				}
			}
			logMu.Lock()
			logCount := len(logs)
			logMu.Unlock()
			if logCount != 2 {
				t.Fatalf("log count = %d, want 2: %v", logCount, logs)
			}
		})
	})

	t.Run("short WriteTo records VerdictSendFailed with ErrShortWrite", func(t *testing.T) {
		base := newStubPacketConn(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345})
		conn := &scriptWriteConn{
			stubPacketConn: base,
			writeFn: func(p []byte, _ net.Addr) (int, error) {
				return len(p) - 1, nil
			},
		}

		srv := NewUnstartedServer()
		srv.Conn = conn
		srv.Logf = func(string, ...any) {}
		srv.Start()
		defer srv.Close()

		reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x2})
		base.inbox <- stubDatagram{data: reqWire, from: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}}

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			reqs := srv.Requests()
			if len(reqs) == 1 && reqs[0].Verdict != VerdictPending {
				break
			}
			time.Sleep(time.Millisecond)
		}
		srv.Close()

		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].Verdict != VerdictSendFailed || !strings.Contains(reqs[0].Reason, io.ErrShortWrite.Error()) {
			t.Fatalf("Requests = %+v, want VerdictSendFailed containing %q", reqs, io.ErrShortWrite.Error())
		}
	})

	t.Run("Close after partial Copies records sent count in Reason", func(t *testing.T) {
		base := newStubPacketConn(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345})
		firstSent := make(chan struct{})
		calls := 0
		conn := &scriptWriteConn{
			stubPacketConn: base,
			writeFn: func(p []byte, addr net.Addr) (int, error) {
				calls++
				if calls == 1 {
					close(firstSent)
					return len(p), nil
				}
				<-base.closed
				return 0, net.ErrClosed
			},
		}

		srv := NewUnstartedServer()
		srv.Conn = conn
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Copies = 2
		})
		srv.Start()
		defer srv.Close()

		reqWire := mustMarshal(t, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x3})
		base.inbox <- stubDatagram{data: reqWire, from: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}}

		select {
		case <-firstSent:
		case <-time.After(time.Second):
			t.Fatal("first copy did not send")
		}
		srv.Close()

		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].Verdict != VerdictDropped || reqs[0].Reason != "server closed (1/2 sent)" {
			t.Fatalf("Requests = %+v, want VerdictDropped with reason 'server closed (1/2 sent)'", reqs)
		}
	})
}

type recordingTB struct {
	testing.TB
	mu   sync.Mutex
	errs []string
}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

func (r *recordingTB) Logf(string, ...any) {}

func (r *recordingTB) messages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.errs...)
}

func mustMarshal(t testing.TB, p Packet) []byte {
	t.Helper()
	b, err := p.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return b
}

func expectPanic(t testing.TB, name string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: expected panic, got none", name)
		}
	}()
	fn()
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

type closePipeErrConn struct {
	local   net.Addr
	closed  <-chan struct{}
	onClose func()
}

func (c *closePipeErrConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, io.ErrClosedPipe
}

func (c *closePipeErrConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

func (c *closePipeErrConn) Close() error {
	c.onClose()
	return nil
}

func (c *closePipeErrConn) LocalAddr() net.Addr              { return c.local }
func (c *closePipeErrConn) SetDeadline(time.Time) error      { return nil }
func (c *closePipeErrConn) SetReadDeadline(time.Time) error  { return nil }
func (c *closePipeErrConn) SetWriteDeadline(time.Time) error { return nil }
