package ntptest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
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

	"github.com/amikai/testkit/wiretest"
)

type ntpResult struct {
	req    Packet
	resp   Packet
	raw    []byte
	t1, t4 time.Time
	theta  time.Duration
	delta  time.Duration
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func queryNTP(t testing.TB, addr string, req Packet, trailing ...byte) ntpResult {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	return queryConn(t, conn, req, trailing...)
}

func queryConn(t testing.TB, conn net.Conn, req Packet, trailing ...byte) ntpResult {
	t.Helper()
	t1 := time.Now().UTC()
	if req.TransmitTime == 0 {
		req.TransmitTime = TimestampFromTime(t1)
	}
	wire, err := req.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	wire = append(wire, trailing...)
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

func validateNormalReply(t testing.TB, res ntpResult) {
	t.Helper()
	if len(res.raw) != HeaderSize {
		t.Fatalf("RFC 5905/7822: reply len = %d, want %d", len(res.raw), HeaderSize)
	}
	p := res.resp
	if p.Mode != ModeServer {
		t.Fatalf("RFC 5905 A.5.1.1: Mode = %d, want %d", p.Mode, ModeServer)
	}
	if p.Version != res.req.Version {
		t.Fatalf("RFC 5905 A.5.1.1: Version = %d, want %d", p.Version, res.req.Version)
	}
	if p.Leap == LeapAlarm {
		t.Fatalf("RFC 5905 A.5.1.1: Leap = LeapAlarm in normal reply")
	}
	if p.Stratum == 0 || p.Stratum >= 16 {
		t.Fatalf("RFC 5905 A.5.1.1: Stratum = %d, want 1..15", p.Stratum)
	}
	if p.OriginTime != res.req.TransmitTime {
		t.Fatalf("RFC 5905 A.5.1.1: OriginTime = %#016x, want %#016x", uint64(p.OriginTime), uint64(res.req.TransmitTime))
	}
	if p.ReceiveTime == 0 || p.TransmitTime == 0 || p.ReferenceTime == 0 {
		t.Fatalf("RFC 5905 A.5.1.1: zero timestamp (ref=%#x rec=%#x xmt=%#x)",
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
	if rootDist := p.RootDelay.Duration()/2 + p.RootDispersion.Duration(); rootDist >= maxDisp {
		t.Fatalf("RFC 5905 A.5.1.1: root distance %v >= MAXDISP (%v)", rootDist, maxDisp)
	}
}

func startMemServer(t *testing.T) (*Server, *wiretest.PacketConn) {
	t.Helper()
	srvConn, cliConn := wiretest.NewPacketPair(12301, 12302)
	srv := NewUnstartedServer(t)
	srv.Conn = srvConn
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		_ = cliConn.Close()
	})
	return srv, cliConn
}

func TestDefaultsNewServer(t *testing.T) {
	srv := NewServer(t)
	if srv.Addr == "" {
		t.Fatal("Addr is empty after Start")
	}
	res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, Poll: 6})
	validateNormalReply(t, res)
	if res.resp.Leap != LeapNoWarning || res.resp.Stratum != 1 || res.resp.Poll != 6 || res.resp.Precision != -20 {
		t.Fatalf("unexpected header: %+v", res.resp)
	}
	if res.resp.RootDelay != 0 || res.resp.RootDispersion != ShortFormatFromDuration(time.Millisecond) {
		t.Fatalf("RootDelay=%v RootDispersion=%v", res.resp.RootDelay, res.resp.RootDispersion)
	}
	if res.resp.ReferenceID != defaultRefID {
		t.Fatalf("ReferenceID = %q, want LOCL", res.resp.ReferenceID)
	}
	t2 := res.resp.ReceiveTime.Time(res.t1)
	if diff := t2.Sub(res.resp.ReferenceTime.Time(t2)); diff != 64*time.Second {
		t.Fatalf("T2 - ReferenceTime = %v, want 64s", diff)
	}
	if absDuration(res.theta) > 100*time.Millisecond {
		t.Fatalf("theta = %v, want near 0", res.theta)
	}
	if srv.RequestCount() != 1 {
		t.Fatalf("RequestCount = %d, want 1", srv.RequestCount())
	}
}

func TestOriginTimeNonceAndZeroTransmitTime(t *testing.T) {
	srv := NewServer(t)
	const nonce Timestamp = 0xdeadbeefcafebabe

	res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, TransmitTime: nonce})
	validateNormalReply(t, res)
	if res.resp.OriginTime != nonce {
		t.Fatalf("OriginTime = %#016x, want %#016x", uint64(res.resp.OriginTime), uint64(nonce))
	}

	// Kiss-o'-Death must also echo the exact raw 64-bit nonce.
	srv.SetOnPacket(func(ex *Exchange) {
		ex.Kiss("RATE")
	})
	kodRes := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, TransmitTime: nonce})
	if kodRes.resp.Stratum != 0 || kodRes.resp.Leap != LeapAlarm || kodRes.resp.ReferenceID.String() != "RATE" {
		t.Fatalf("unexpected KoD: %+v", kodRes.resp)
	}
	if kodRes.resp.OriginTime != nonce || kodRes.resp.ReceiveTime != nonce || kodRes.resp.TransmitTime != nonce {
		t.Fatalf("KoD timestamps = (%#x, %#x, %#x), want all %#x",
			uint64(kodRes.resp.OriginTime), uint64(kodRes.resp.ReceiveTime), uint64(kodRes.resp.TransmitTime), uint64(nonce))
	}

	// Client request with raw TransmitTime == 0 must echo 0 faithfully.
	srv.SetOnPacket(nil)
	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	wire, err := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 0}).MarshalBinary()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got, err := ParsePacket(buf[:n])
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.OriginTime != 0 {
		t.Fatalf("OriginTime for zero TransmitTime = %#x, want 0", uint64(got.OriginTime))
	}
}

func TestLiveSetOffsetAndSetTimeRollover(t *testing.T) {
	srv := NewServer(t)

	for _, want := range []time.Duration{5 * time.Second, -10 * time.Second, 0} {
		srv.SetOffset(want)
		res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, res)
		if diff := absDuration(res.theta - want); diff > 150*time.Millisecond {
			t.Fatalf("SetOffset(%v): theta=%v (diff=%v)", want, res.theta, diff)
		}
	}

	// Exact 2036 era rollover under synctest: nonZeroWireTimestamp bumps 0 -> 1.
	synctest.Test(t, func(t *testing.T) {
		srv, cli := startMemServer(t)
		rollover := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)
		srv.SetTime(rollover)

		res := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x1234})
		if res.resp.ReceiveTime != 1 || res.resp.TransmitTime != 1 {
			t.Fatalf("rollover timestamps = (%#x, %#x), want (1, 1)", uint64(res.resp.ReceiveTime), uint64(res.resp.TransmitTime))
		}
		if res.resp.ReferenceTime == 0 {
			t.Fatal("rollover ReferenceTime = 0, want non-zero")
		}

		// SetOffset overwrites SetTime.
		srv.SetOffset(3 * time.Second)
		res2 := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, res2)
		if res2.theta != 3*time.Second {
			t.Fatalf("after SetOffset(3s) overwriting SetTime: theta = %v, want 3s", res2.theta)
		}
	})
}

func TestSynctestProcessingAndAsymmetricNetworkDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := startMemServer(t)

		// Honest Delay: preserves 0 offset and 0 network RTT while advancing T3.
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Delay = 40 * time.Millisecond
		})
		res := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, res)
		if res.t4.Sub(res.t1) != 40*time.Millisecond {
			t.Fatalf("elapsed = %v, want 40ms", res.t4.Sub(res.t1))
		}
		if res.theta != 0 || res.delta != 0 {
			t.Fatalf("Delay(40ms): theta=%v delta=%v, want (0, 0)", res.theta, res.delta)
		}

		// Manual Response.TransmitTime override must not be clobbered by Delay.
		const customT3 Timestamp = 0xabcdef0123456789
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Delay = 10 * time.Millisecond
			ex.Response.TransmitTime = customT3
		})
		resCustom := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient})
		if resCustom.resp.TransmitTime != customT3 {
			t.Fatalf("manual TransmitTime = %#x, want %#x", uint64(resCustom.resp.TransmitTime), uint64(customT3))
		}

		// Asymmetric network delay: offset = +(a-b)/2, RTT = a+b.
		srv.SetOnPacket(nil)
		srv.SetNetworkDelay(100*time.Millisecond, 20*time.Millisecond)
		resAsym := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, resAsym)
		if resAsym.theta != 40*time.Millisecond {
			t.Fatalf("asymmetric theta = %v, want 40ms", resAsym.theta)
		}
		if resAsym.delta != 120*time.Millisecond {
			t.Fatalf("asymmetric delta = %v, want 120ms", resAsym.delta)
		}

		// Negative delays clamp to 0.
		srv.SetNetworkDelay(-50*time.Millisecond, -10*time.Millisecond)
		resClamp := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient})
		if resClamp.theta != 0 || resClamp.delta != 0 {
			t.Fatalf("clamped delays: theta=%v delta=%v, want (0, 0)", resClamp.theta, resClamp.delta)
		}

		// Drop skips Delay and toClientDelay (no lingering timer after drop).
		srv.SetNetworkDelay(0, 5*time.Second)
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Delay = 5 * time.Second
			ex.Drop()
		})
		wire, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 1}).MarshalBinary()
		if _, err := cli.Write(wire); err != nil {
			t.Fatalf("write: %v", err)
		}
		synctest.Wait()
		startClose := time.Now()
		srv.Close()
		if elapsed := time.Since(startClose); elapsed != 0 {
			t.Fatalf("Close after drop took %v, want 0 (Drop must skip delays)", elapsed)
		}
	})
}

func TestSynctestWireFaultRetryAndDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(12301, 12302)
		defer cliConn.Close()

		faulty := wiretest.WrapPacketConn(srvConn, wiretest.PacketFault{
			DropFirst: 2,
			Delay:     50 * time.Millisecond,
			Direction: wiretest.DirInbound,
		})
		srv := NewUnstartedServer(t)
		srv.Conn = faulty
		srv.Start()
		defer srv.Close()

		const nonce Timestamp = 0x1122334455667788
		wire, err := (Packet{Version: 4, Mode: ModeClient, TransmitTime: nonce}).MarshalBinary()
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}

		const attemptTimeout = 100 * time.Millisecond
		buf := make([]byte, 2048)
		start := time.Now()

		for attempt := 1; attempt <= 2; attempt++ {
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatalf("attempt %d write: %v", attempt, err)
			}
			_ = cliConn.SetReadDeadline(time.Now().Add(attemptTimeout))
			if _, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("attempt %d read err = %v, want os.ErrDeadlineExceeded", attempt, err)
			}
		}

		if _, err := cliConn.Write(wire); err != nil {
			t.Fatalf("attempt 3 write: %v", err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(attemptTimeout))
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("attempt 3 read: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 2*attemptTimeout+50*time.Millisecond {
			t.Fatalf("total elapsed = %v, want %v", elapsed, 2*attemptTimeout+50*time.Millisecond)
		}
		resp, err := ParsePacket(buf[:n])
		if err != nil {
			t.Fatalf("parse response: %v", err)
		}
		if resp.Mode != ModeServer || resp.OriginTime != nonce {
			t.Fatalf("unexpected response: %+v", resp)
		}
		if got := srv.RequestCount(); got != 1 {
			t.Fatalf("RequestCount = %d, want 1", got)
		}
	})
}

func TestOnPacketScriptSendRawOverridesAndKissValidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := startMemServer(t)

		rawPayload := []byte("RAW-NTP-PAYLOAD")
		srv.SetOnPacket(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				ex.Drop()
			case 2:
				// Mutate ex.Request before Kiss to verify origReq immutability.
				ex.Request.TransmitTime = 0
				ex.Kiss("DENY")
			case 3:
				ex.Response.Stratum = 16
				ex.Response.Leap = LeapAlarm
				ex.Response.OriginTime ^= 1
			case 4:
				// Last call wins: Drop -> Kiss -> SendRaw.
				ex.Drop()
				ex.Kiss("RATE")
				buf := append([]byte(nil), rawPayload...)
				ex.SendRaw(buf)
				buf[0] = 'X' // Must not affect sent copy.
			}
		})

		reqWire, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x9988776655443322}).MarshalBinary()
		buf := make([]byte, 128)

		// Seq 1: dropped.
		if _, err := cli.Write(reqWire); err != nil {
			t.Fatalf("write seq 1: %v", err)
		}
		_ = cli.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := cli.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("seq 1 err = %v, want deadline exceeded", err)
		}
		_ = cli.SetReadDeadline(time.Time{})

		// Seq 2: KoD DENY preserving original TransmitTime despite ex.Request mutation.
		res2 := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x9988776655443322})
		if res2.resp.Stratum != 0 || res2.resp.ReferenceID.String() != "DENY" || res2.resp.OriginTime != 0x9988776655443322 {
			t.Fatalf("seq 2 KoD = %+v", res2.resp)
		}

		// Seq 3: header overrides.
		res3 := queryConn(t, cli, Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x10})
		if res3.resp.Stratum != 16 || res3.resp.Leap != LeapAlarm || res3.resp.OriginTime != 0x11 {
			t.Fatalf("seq 3 overrides = %+v", res3.resp)
		}

		// Seq 4: SendRaw last-call-wins + copy safety.
		if _, err := cli.Write(reqWire); err != nil {
			t.Fatalf("write seq 4: %v", err)
		}
		n, err := cli.Read(buf)
		if err != nil {
			t.Fatalf("read seq 4: %v", err)
		}
		if !bytes.Equal(buf[:n], rawPayload) {
			t.Fatalf("seq 4 raw = %q, want %q", buf[:n], rawPayload)
		}
	})

	for _, validCode := range []string{"X", "!~"} {
		var ex Exchange
		ex.Kiss(validCode)
		if ex.Response.ReferenceID.String() != validCode {
			t.Fatalf("Kiss(%q) ReferenceID = %q", validCode, ex.Response.ReferenceID.String())
		}
	}

	// Kiss code validation panics on invalid inputs.
	for _, bad := range []string{"", " ", "TOOLONG", "A B", "AB\x00", "AB\x7f", "é"} {
		t.Run("bad_kiss_"+fmt.Sprintf("%q", bad), func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("Kiss(%q) did not panic", bad)
				}
			}()
			var ex Exchange
			ex.Kiss(bad)
		})
	}
}

type recordingTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
	logs   []string
	errCh  chan struct{}
}

func (r *recordingTB) Helper() {}
func (r *recordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
	ch := r.errCh
	r.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
func (r *recordingTB) Logf(format string, args ...any) {
	r.mu.Lock()
	r.logs = append(r.logs, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}
func (r *recordingTB) Cleanup(fn func()) { r.TB.Cleanup(fn) }

func TestOnPacketPanicRecoveryWithTestTB(t *testing.T) {
	rec := &recordingTB{TB: t, errCh: make(chan struct{}, 2)}
	srv := NewServer(rec)
	srv.SetOnPacket(func(ex *Exchange) {
		switch ex.Seq {
		case 1:
			panic("boom")
		case 2:
			runtime.Goexit()
		}
	})

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	wire, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 1}).MarshalBinary()
	for range 2 {
		if _, err := conn.Write(wire); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	// Third request still succeeds after earlier panic/Goexit.
	res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, res)
	// Requests run concurrently, and Close drops one whose hook has not started.
	for range 2 {
		<-rec.errCh
	}
	srv.Close()

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.errors) != 2 {
		t.Fatalf("recorded errors = %v, want 2", rec.errors)
	}
	if !strings.Contains(rec.errors[0], "boom") && !strings.Contains(rec.errors[1], "boom") {
		t.Fatalf("expected panic error containing 'boom', got %v", rec.errors)
	}
	if !strings.Contains(rec.errors[0], "Goexit") && !strings.Contains(rec.errors[1], "Goexit") {
		t.Fatalf("expected Goexit error, got %v", rec.errors)
	}
}

func TestTrailingBytesAndMalformedDiscard(t *testing.T) {
	rec := &recordingTB{TB: t}
	srv := NewServer(rec)

	var mu sync.Mutex
	var gotRaw []byte
	var gotAddr netip.AddrPort
	srv.SetOnPacket(func(ex *Exchange) {
		mu.Lock()
		gotRaw = append([]byte(nil), ex.RequestRaw...)
		gotAddr = ex.RemoteAddr
		mu.Unlock()
	})

	// Trailing bytes after 48-byte header are ignored in reply (RFC 7822 §4)
	// while preserved in ex.RequestRaw.
	trailing := []byte{0x01, 0x02, 0x03, 0x04, 0xaa, 0xbb, 0xcc, 0xdd}
	res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient}, trailing...)
	validateNormalReply(t, res)
	if len(res.raw) != HeaderSize {
		t.Fatalf("reply len = %d, want %d", len(res.raw), HeaderSize)
	}
	mu.Lock()
	rawCopy, addrCopy := gotRaw, gotAddr
	mu.Unlock()
	if len(rawCopy) != HeaderSize+len(trailing) || !bytes.Equal(rawCopy[HeaderSize:], trailing) {
		t.Fatalf("RequestRaw len=%d trailing=%x, want trailing %x", len(rawCopy), rawCopy[HeaderSize:], trailing)
	}
	if !addrCopy.IsValid() || !addrCopy.Addr().IsLoopback() {
		t.Fatalf("RemoteAddr = %v, want valid loopback", addrCopy)
	}

	// Malformed packets (< 48 bytes, version 0/5, mode 4/6/7) are discarded
	// without invoking OnPacket, while counted in RequestCount.
	var hookCalls atomic.Int32
	srv.SetOnPacket(func(*Exchange) { hookCalls.Add(1) })

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	badPayloads := [][]byte{
		make([]byte, 12),
	}
	for _, p := range []Packet{
		{Version: 0, Mode: ModeClient},
		{Version: 5, Mode: ModeClient},
		{Version: 4, Mode: ModeServer},
		{Version: 4, Mode: ModeControl},
		{Version: 4, Mode: ModePrivate},
	} {
		w, _ := p.MarshalBinary()
		badPayloads = append(badPayloads, w)
	}
	for _, payload := range badPayloads {
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write bad payload: %v", err)
		}
	}

	// Send a valid packet afterward as a barrier so all prior UDP packets are processed.
	_ = queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
	if hookCalls.Load() != 1 {
		t.Fatalf("hookCalls = %d, want 1 (only valid packet)", hookCalls.Load())
	}
	if got, want := srv.RequestCount(), 1+len(badPayloads)+1; got != want {
		t.Fatalf("RequestCount = %d, want %d", got, want)
	}
	rec.mu.Lock()
	logCount := len(rec.logs)
	rec.mu.Unlock()
	if logCount != len(badPayloads) {
		t.Fatalf("discard logs = %d, want %d", logCount, len(badPayloads))
	}
}

func TestConcurrencyAndRequestRawIsolation(t *testing.T) {
	srv := NewServer(t)

	var mismatches atomic.Int32
	srv.SetOnPacket(func(ex *Exchange) {
		wire, err := ex.Request.MarshalBinary()
		if err != nil || !bytes.Equal(ex.RequestRaw[:HeaderSize], wire) {
			mismatches.Add(1)
		}
	})

	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range perWorker {
				nonce := Timestamp(uint64(id+1)<<32 | uint64(i+1))
				res := queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient, TransmitTime: nonce})
				validateNormalReply(t, res)
			}
		}(w)
	}
	wg.Wait()
	if mismatches.Load() != 0 {
		t.Fatalf("RequestRaw mismatches = %d, want 0", mismatches.Load())
	}
	if srv.RequestCount() != workers*perWorker {
		t.Fatalf("RequestCount = %d, want %d", srv.RequestCount(), workers*perWorker)
	}
}

func TestLifecycleCloseEdgeCasesAndZeroValue(t *testing.T) {
	// Zero-value Server works directly.
	var zeroSrv Server
	zeroSrv.Start()
	res := queryNTP(t, zeroSrv.Addr, Packet{Version: 4, Mode: ModeClient})
	validateNormalReply(t, res)
	zeroSrv.Close()

	// Unstarted Close is safe and idempotent.
	unstarted := NewUnstartedServer(t)
	unstarted.Close()
	unstarted.Close()

	// Double Start panics.
	t.Run("double_start_panics", func(t *testing.T) {
		srv := NewServer(t)
		defer func() {
			if recover() == nil {
				t.Fatal("second Start did not panic")
			}
		}()
		srv.Start()
	})

	// Start after Close panics.
	t.Run("start_after_close_panics", func(t *testing.T) {
		srv := NewUnstartedServer(t)
		srv.Close()
		defer func() {
			if recover() == nil {
				t.Fatal("Start after Close did not panic")
			}
		}()
		srv.Start()
	})

	// Nil LocalAddr panics.
	t.Run("nil_local_addr_panics", func(t *testing.T) {
		srv := NewUnstartedServer(t)
		srv.Conn = nilAddrConn{}
		defer func() {
			if recover() == nil {
				t.Fatal("Start with nil LocalAddr did not panic")
			}
		}()
		srv.Start()
	})

	// Wildcard Addr rewrites 0.0.0.0 -> 127.0.0.1 and :: -> [::1].
	for _, tc := range []struct {
		local *net.UDPAddr
		want  string
	}{
		{&net.UDPAddr{IP: net.IPv4zero, Port: 12345}, "127.0.0.1:12345"},
		{&net.UDPAddr{IP: net.IPv6unspecified, Port: 12346}, "[::1]:12346"},
	} {
		srvConn, cliConn := wiretest.NewPacketPairWithAddrs(tc.local, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 12302})
		s := NewUnstartedServer(t)
		s.Conn = srvConn
		s.Start()
		if s.Addr != tc.want {
			s.Close()
			_ = cliConn.Close()
			t.Fatalf("Addr for %v = %q, want %q", tc.local, s.Addr, tc.want)
		}
		s.Close()
		_ = cliConn.Close()
	}

	// Concurrent Close waits for in-flight handlers and cancels active delays.
	synctest.Test(t, func(t *testing.T) {
		srv, cli := startMemServer(t)
		srv.SetNetworkDelay(10*time.Second, 10*time.Second)

		wire, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 1}).MarshalBinary()
		if _, err := cli.Write(wire); err != nil {
			t.Fatalf("write: %v", err)
		}
		synctest.Wait()

		start := time.Now()
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				srv.Close()
			}()
		}
		wg.Wait()
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("concurrent Close took %v, want 0 (delays canceled)", elapsed)
		}
	})
}

func TestUnexpectedReadFromErrorReportedOnceWithoutSpin(t *testing.T) {
	rec := &recordingTB{TB: t, errCh: make(chan struct{}, 1)}
	fc := &failingReadConn{err: errors.New("boom read")}
	srv := NewUnstartedServer(t)
	srv.t = rec
	srv.Conn = fc
	srv.Start()
	<-rec.errCh
	srv.Close()

	if fc.calls.Load() != 1 {
		t.Fatalf("ReadFrom calls = %d, want 1 (must not spin)", fc.calls.Load())
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "boom read") {
		t.Fatalf("errors = %v, want 1 error containing 'boom read'", rec.errors)
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	runtime.GC()
	base := runtime.NumGoroutine()

	for range 5 {
		srv := NewServer(t)
		_ = queryNTP(t, srv.Addr, Packet{Version: 4, Mode: ModeClient})
		srv.Close()
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= base+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutines = %d, baseline = %d", runtime.NumGoroutine(), base)
}

type nilAddrConn struct{ net.PacketConn }

func (nilAddrConn) LocalAddr() net.Addr { return nil }
func (nilAddrConn) Close() error        { return nil }

type failingReadConn struct {
	err   error
	calls atomic.Int32
}

func (c *failingReadConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.calls.Add(1)
	return 0, nil, c.err
}
func (c *failingReadConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *failingReadConn) Close() error                              { return nil }
func (c *failingReadConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12399}
}
func (c *failingReadConn) SetDeadline(time.Time) error      { return nil }
func (c *failingReadConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingReadConn) SetWriteDeadline(time.Time) error { return nil }

type scriptedPacketConn struct {
	localAddr  net.Addr
	reads      []scriptedRead
	readIdx    atomic.Int32
	writeFn    func([]byte, net.Addr) (int, error)
	closeEnter chan struct{}
	closeUnblk chan struct{}
	closedCh   chan struct{}
	closeOnce  sync.Once
}

type scriptedRead struct {
	wait <-chan struct{}
	data []byte
	addr net.Addr
	err  error
}

func (c *scriptedPacketConn) LocalAddr() net.Addr              { return c.localAddr }
func (c *scriptedPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedPacketConn) SetWriteDeadline(time.Time) error { return nil }
func (c *scriptedPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.closeEnter != nil {
			close(c.closeEnter)
		}
		if c.closeUnblk != nil {
			<-c.closeUnblk
		}
		if c.closedCh != nil {
			close(c.closedCh)
		}
	})
	return nil
}
func (c *scriptedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	idx := int(c.readIdx.Add(1)) - 1
	if idx < len(c.reads) {
		r := c.reads[idx]
		if r.wait != nil {
			<-r.wait
		}
		n := copy(p, r.data)
		return n, r.addr, r.err
	}
	if c.closedCh != nil {
		<-c.closedCh
	}
	return 0, nil, net.ErrClosed
}
func (c *scriptedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.writeFn != nil {
		return c.writeFn(p, addr)
	}
	return len(p), nil
}

type customStringAddr string

func (a customStringAddr) Network() string { return "custom" }
func (a customStringAddr) String() string  { return string(a) }

func TestVersion1AddrBoundariesAndTransportErrors(t *testing.T) {
	srv := NewServer(t)
	resV1 := queryNTP(t, srv.Addr, Packet{Version: 1, Mode: ModeClient, TransmitTime: 0x42})
	validateNormalReply(t, resV1)
	if resV1.resp.Version != 1 {
		t.Fatalf("NTPv1 reply version = %d, want 1", resV1.resp.Version)
	}

	for _, tc := range []struct {
		addr net.Addr
		want string
	}{
		{&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2).To4(), Port: 12377}, "127.0.0.2:12377"},
		{customStringAddr("unix:///tmp/ntptest.sock"), "unix:///tmp/ntptest.sock"},
		{customStringAddr("127.0.0.3:12378"), "127.0.0.3:12378"},
	} {
		sc := &scriptedPacketConn{localAddr: tc.addr, closedCh: make(chan struct{})}
		s := NewUnstartedServer(t)
		s.Conn = sc
		s.Start()
		got := s.Addr
		s.Close()
		if got != tc.want {
			t.Fatalf("Addr for %v = %q, want %q", tc.addr, got, tc.want)
		}
	}

	var typedNilUDP *net.UDPAddr
	for _, badAddr := range []net.Addr{nil, typedNilUDP, &net.UDPAddr{}, customStringAddr("not-an-addrport")} {
		if ap, ok := addrToAddrPort(badAddr); ok || ap.IsValid() {
			t.Fatalf("addrToAddrPort(%#v) = (%v, %v), want invalid", badAddr, ap, ok)
		}
	}
	if ap, ok := addrToAddrPort(customStringAddr("127.0.0.1:9123")); !ok || ap.Port() != 9123 {
		t.Fatalf("addrToAddrPort(custom 127.0.0.1:9123) = (%v, %v)", ap, ok)
	}

	enter := make(chan struct{})
	unblk := make(chan struct{})
	slowConn := &scriptedPacketConn{
		localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12380},
		closeEnter: enter,
		closeUnblk: unblk,
		closedCh:   make(chan struct{}),
	}
	slowSrv := NewUnstartedServer(t)
	slowSrv.Conn = slowConn
	slowSrv.Start()

	firstDone := make(chan struct{})
	go func() {
		slowSrv.Close()
		close(firstDone)
	}()
	<-enter

	secondDone := make(chan struct{})
	go func() {
		slowSrv.Close()
		close(secondDone)
	}()
	time.Sleep(5 * time.Millisecond)
	select {
	case <-secondDone:
		t.Fatal("second Close returned while first Close was still in progress")
	default:
	}
	close(unblk)
	<-firstDone
	<-secondDone

	reqWire, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x55}).MarshalBinary()
	rec := &recordingTB{TB: t, errCh: make(chan struct{}, 4)}
	seq1Reported := make(chan struct{})
	var wroteShort atomic.Int32
	doneWrite := make(chan struct{})
	sc := &scriptedPacketConn{
		localAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12381},
		reads: []scriptedRead{
			{data: reqWire, addr: customStringAddr("127.0.0.1:50001"), err: nil},
			{wait: seq1Reported, data: reqWire, addr: customStringAddr("127.0.0.1:50002"), err: errors.New("eof after datagram")},
		},
		writeFn: func(p []byte, _ net.Addr) (int, error) {
			wroteShort.Add(1)
			close(doneWrite)
			return len(p) - 1, nil
		},
		closedCh: make(chan struct{}),
	}
	errSrv := NewUnstartedServer(t)
	errSrv.t = rec
	errSrv.Conn = sc
	errSrv.SetOnPacket(func(ex *Exchange) {
		if ex.Seq == 1 {
			ex.Response.Leap = 99
		}
	})
	errSrv.Start()
	<-rec.errCh
	close(seq1Reported)
	<-doneWrite
	// Close suppresses errors, so wait for both the short write and the ReadFrom
	// error, which can arrive in either order.
	<-rec.errCh
	<-rec.errCh
	errSrv.Close()

	if wroteShort.Load() != 1 {
		t.Fatalf("wroteShort = %d, want 1 (seq 2 dispatched on n>0 with err!=nil)", wroteShort.Load())
	}
	rec.mu.Lock()
	joined := strings.Join(rec.errors, "\n")
	rec.mu.Unlock()
	if !strings.Contains(joined, "marshal response failed") {
		t.Fatalf("missing marshal error in %q", joined)
	}
	if !strings.Contains(joined, "short write") {
		t.Fatalf("missing short write error in %q", joined)
	}
}

type ntpSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *ntpSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *ntpSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStandaloneOnPacketPanicAndGoexitRecovery(t *testing.T) {
	origOut := log.Writer()
	var logBuf ntpSyncBuf
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(12360, 12361)
		defer cliConn.Close()

		srv := NewUnstartedServer(nil)
		srv.Conn = srvConn
		srv.SetOnPacket(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				panic("standalone-ntp-panic")
			case 2:
				runtime.Goexit()
			}
		})
		srv.Start()

		wire, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 1}).MarshalBinary()
		for range 2 {
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		res := queryConn(t, cliConn, Packet{Version: 4, Mode: ModeClient})
		validateNormalReply(t, res)
		srv.Close()
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnPacket: standalone-ntp-panic") || !strings.Contains(logged, "OnPacket exited via runtime.Goexit") {
		t.Fatalf("missing standalone NTP panic/Goexit logs: %q", logged)
	}
}

func TestRequestsResetAndWaitForRequest(t *testing.T) {
	t.Run("nil_predicate_panics", func(t *testing.T) {
		srv := NewUnstartedServer(t)
		defer func() {
			if recover() == nil {
				t.Fatal("WaitForRequest(ctx, nil) did not panic")
			}
		}()
		_, _ = srv.WaitForRequest(t.Context(), nil)
	})

	t.Run("hook_actions_discards_auth_and_deep_copy", func(t *testing.T) {
		recTB := &recordingTB{TB: t}
		srv := NewServer(recTB)
		if got := srv.Requests(); got != nil {
			t.Fatalf("initial Requests() = %v, want nil", got)
		}

		secretKey := []byte("0123456789abcdef")
		srv.SetKey(7, AuthAES128, secretKey)
		srv.SetRequireAuth(true)

		conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		// Seq 1: malformed short packet (discarded, not recorded).
		if _, err := conn.Write([]byte{0x23, 0x00}); err != nil {
			t.Fatal(err)
		}
		// Seq 2: unauthenticated packet while RequireAuth=true (discarded, not recorded).
		unauthWire, _ := (Packet{Version: 4, Mode: ModeClient, Poll: 4, TransmitTime: 0x1111}).MarshalBinary()
		if _, err := conn.Write(unauthWire); err != nil {
			t.Fatal(err)
		}

		// Wait briefly or switch RequireAuth after ensuring UDP loopback ordering on same socket:
		// keep RequireAuth=true so signed packets below are verified, guaranteeing seq 1 & 2 were discarded!
		rawValidResp, _ := (Packet{
			Version:     4,
			Mode:        ModeServer,
			Stratum:     3,
			ReferenceID: kissCode("RAW1"),
		}).MarshalBinary()

		srv.SetOnPacket(func(ex *Exchange) {
			seq := ex.Seq
			// Mutate every pre-hook request field on ex in-place to verify RecordedRequest preserves wire inputs.
			ex.Seq = 999
			ex.RemoteAddr = netip.AddrPort{}
			ex.Request.Poll = 99
			if len(ex.RequestRaw) > 0 {
				ex.RequestRaw[0] ^= 0xff
			}
			ex.KeyID = 999
			ex.Authenticated = false

			switch seq {
			case 3:
				panic("hook-panic-not-recorded")
			case 4:
				ex.Drop()
			case 5:
				ex.Kiss("RATE")
			case 6:
				ex.CryptoNAK()
			case 7:
				ex.SendRaw(rawValidResp)
			case 8:
				ex.SendRaw([]byte("short-raw"))
			}
		})

		sendSigned := func(poll int8, xmt Timestamp) {
			w, err := (Packet{Version: 4, Mode: ModeClient, Poll: poll, TransmitTime: xmt}).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			signed, err := AppendMAC(w, 7, AuthAES128, secretKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(signed); err != nil {
				t.Fatal(err)
			}
		}

		// Seq 3 panics in hook (must not record).
		sendSigned(5, 0x3333)
		// Seq 4 dropped.
		sendSigned(6, 0x4444)
		// Seq 5 Kiss("RATE").
		sendSigned(7, 0x5555)
		// Seq 6 CryptoNAK.
		sendSigned(8, 0x6666)
		// Seq 7 SendRaw(valid 48B NTP packet).
		sendSigned(9, 0x7777)
		// Seq 8 SendRaw(short raw bytes).
		sendSigned(10, 0x8888)

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		for _, wantSeq := range []int{4, 5, 6, 7, 8} {
			if _, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
				// Re-enter Server mutex via Requests() to verify predicate runs outside s.mu.
				_ = srv.Requests()
				_ = srv.RequestCount()
				return r.Seq == wantSeq
			}); err != nil {
				t.Fatalf("WaitForRequest(seq=%d): %v", wantSeq, err)
			}
		}

		reqs := srv.Requests()
		if len(reqs) != 5 {
			t.Fatalf("len(Requests()) = %d, want 5 (seqs 4..8)", len(reqs))
		}
		// Mutate returned slice to verify deep-copy isolation.
		origFirstByte := reqs[0].Raw[0]
		reqs[0].Raw[0] ^= 0x55
		reqsAgain := srv.Requests()
		if reqsAgain[0].Raw[0] != origFirstByte {
			t.Fatal("Requests() did not return a detached Raw copy")
		}

		bySeq := make(map[int]RecordedRequest, len(reqsAgain))
		for _, r := range reqsAgain {
			if !r.RemoteAddr.IsValid() || !r.Authenticated || r.KeyID != 7 {
				t.Fatalf("pre-hook metadata corrupted on seq=%d: %+v", r.Seq, r)
			}
			bySeq[r.Seq] = r
		}
		if r := bySeq[4]; !r.Dropped || r.CryptoNAK || r.Response != (Packet{}) || r.Packet.Poll != 6 {
			t.Fatalf("seq 4 = %+v", r)
		}
		if r := bySeq[5]; r.Dropped || r.Response.Stratum != 0 || r.Response.ReferenceID.String() != "RATE" || r.Packet.Poll != 7 {
			t.Fatalf("seq 5 = %+v", r)
		}
		if r := bySeq[6]; !r.CryptoNAK || r.Dropped || r.Response.Mode != ModeServer || r.Packet.Poll != 8 {
			t.Fatalf("seq 6 = %+v", r)
		}
		if r := bySeq[7]; r.Response.Stratum != 3 || r.Response.ReferenceID.String() != "RAW1" || r.Packet.Poll != 9 {
			t.Fatalf("seq 7 = %+v", r)
		}
		if r := bySeq[8]; r.Packet.Poll != 10 || r.Response != (Packet{}) || r.Dropped || r.CryptoNAK {
			t.Fatalf("seq 8 = %+v", r)
		}
		if srv.RequestCount() != 8 {
			t.Fatalf("RequestCount() = %d, want 8", srv.RequestCount())
		}
	})

	t.Run("synctest_delay_timing_reset_and_close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := startMemServer(t)
			srv.SetNetworkDelay(30*time.Millisecond, 200*time.Millisecond)
			srv.SetOnPacket(func(ex *Exchange) {
				ex.Delay = 5 * time.Second
			})

			t0 := time.Now()
			wire1, _ := (Packet{Version: 4, Mode: ModeClient, Poll: 4, TransmitTime: 0x101}).MarshalBinary()
			if _, err := cli.Write(wire1); err != nil {
				t.Fatal(err)
			}

			// WaitForRequest must return right after toServerDelay (30ms) without waiting
			// for Delay (5s) or toClientDelay (200ms), while already capturing
			// the +5s TransmitTime advance.
			got1, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Packet.TransmitTime == 0x101
			})
			if err != nil {
				t.Fatalf("WaitForRequest: %v", err)
			}
			if elapsed := time.Since(t0); elapsed != 30*time.Millisecond {
				t.Fatalf("WaitForRequest woke at %v, want 30ms (before Delay)", elapsed)
			}
			if !got1.ReceivedAt.Equal(t0.Add(30 * time.Millisecond).UTC()) {
				t.Fatalf("ReceivedAt = %v, want %v", got1.ReceivedAt, t0.Add(30*time.Millisecond).UTC())
			}
			t2 := got1.Response.ReceiveTime.Time(t0)
			t3 := got1.Response.TransmitTime.Time(t2)
			if diff := t3.Sub(t2); (diff - 5*time.Second).Abs() > time.Microsecond {
				t.Fatalf("recorded T3 - T2 = %v, want 5s", diff)
			}

			// Drain reply 1 and reset delays.
			buf := make([]byte, 128)
			if _, err := cli.Read(buf); err != nil {
				t.Fatal(err)
			}
			srv.SetNetworkDelay(0, 0)
			srv.SetOnPacket(nil)

			// Start a blocked WaitForRequest that scans the existing record, then call ResetRequests
			// and verify that the next arrival still matches.
			matchCh := make(chan RecordedRequest, 1)
			go func() {
				r, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
					return r.Packet.Poll == 11
				})
				if err == nil {
					matchCh <- r
				}
			}()
			synctest.Wait()

			srv.ResetRequests()
			if srv.Requests() != nil {
				t.Fatal("Requests() after ResetRequests() must be nil")
			}
			synctest.Wait()

			wire2, _ := (Packet{Version: 4, Mode: ModeClient, Poll: 11, TransmitTime: 0x202}).MarshalBinary()
			if _, err := cli.Write(wire2); err != nil {
				t.Fatal(err)
			}
			_, _ = cli.Read(buf)
			synctest.Wait()

			select {
			case got2 := <-matchCh:
				if got2.Seq != 2 || got2.Packet.Poll != 11 {
					t.Fatalf("after ResetRequests got %+v, want Seq=2 Poll=11", got2)
				}
			default:
				t.Fatal("WaitForRequest missed index 0 request after ResetRequests")
			}

			// Context timeout returns context.DeadlineExceeded.
			shortCtx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
			defer cancel()
			if _, err := srv.WaitForRequest(shortCtx, func(RecordedRequest) bool { return false }); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("timeout err = %v, want context.DeadlineExceeded", err)
			}

			// Close wakes blocked WaitForRequest with net.ErrClosed.
			closeErrCh := make(chan error, 1)
			go func() {
				_, err := srv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return false })
				closeErrCh <- err
			}()
			synctest.Wait()
			srv.Close()
			if err := <-closeErrCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Close err = %v, want net.ErrClosed", err)
			}

			// Calling WaitForRequest after Close still returns already-recorded matches
			// and returns net.ErrClosed when no recorded request matches.
			postHit, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Packet.Poll == 11
			})
			if err != nil || postHit.Seq != 2 {
				t.Fatalf("post-Close hit = (%+v, %v), want Seq=2 nil", postHit, err)
			}
			if _, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Packet.Poll == 12
			}); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("post-Close miss err = %v, want net.ErrClosed", err)
			}

			// Zero-value unstarted Server Close also wakes blocked WaitForRequest.
			var zeroSrv Server
			zeroErrCh := make(chan error, 1)
			go func() {
				_, err := zeroSrv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return true })
				zeroErrCh <- err
			}()
			synctest.Wait()
			zeroSrv.Close()
			if err := <-zeroErrCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("zero-value Close err = %v, want net.ErrClosed", err)
			}
		})
	})

	t.Run("transport_failure_wakes_waiter", func(t *testing.T) {
		origOut := log.Writer()
		log.SetOutput(&ntpSyncBuf{})
		defer log.SetOutput(origOut)

		readBoom := errors.New("ntp socket read failure")
		fc := &failingReadConn{err: readBoom}
		srv := NewUnstartedServer(nil)
		srv.Conn = fc
		srv.Start()
		defer srv.Close()

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := srv.WaitForRequest(ctx, func(RecordedRequest) bool { return true })
		if !errors.Is(err, readBoom) {
			t.Fatalf("WaitForRequest on ReadFrom error = %v, want %v", err, readBoom)
		}
	})
}

func TestRequestsOrderedByArrivalWhenHooksFinishOutOfOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	srv := NewServer(t)
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	t.Cleanup(release)
	srv.SetOnPacket(func(ex *Exchange) {
		if ex.Seq == 1 {
			close(firstEntered)
			<-releaseFirst
		}
	})

	conn, err := net.Dial("udp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	send := func() {
		t.Helper()
		wire, err := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 1}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(wire); err != nil {
			t.Fatal(err)
		}
	}

	// The waiter sees Seq 2 first, then Seq 1 inserted before it.
	seq2Seen := make(chan struct{})
	waited := make(chan error, 1)
	go func() {
		_, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			if r.Seq == 2 {
				close(seq2Seen)
			}
			return r.Seq == 1
		})
		waited <- err
	}()

	send()
	select {
	case <-firstEntered:
	case <-ctx.Done():
		t.Fatal("hook never saw Seq 1")
	}
	send()
	select {
	case <-seq2Seen:
	case <-ctx.Done():
		t.Fatal("waiter never saw Seq 2")
	}
	release()
	if err := <-waited; err != nil {
		t.Fatalf("WaitForRequest(Seq 1): %v", err)
	}

	reqs := srv.Requests()
	if len(reqs) != 2 || reqs[0].Seq != 1 || reqs[1].Seq != 2 {
		t.Fatalf("Requests() = %d records, first Seq %d, want Seqs [1 2]", len(reqs), reqs[0].Seq)
	}
	first, err := srv.WaitForRequest(ctx, func(RecordedRequest) bool { return true })
	if err != nil || first.Seq != 1 {
		t.Fatalf("WaitForRequest(any) = (Seq %d, %v), want Seq 1", first.Seq, err)
	}
}

func TestWaitForRequestPrefersStoredRecordOverContextError(t *testing.T) {
	// Each iteration leaves both the record and the canceled context ready when
	// WaitForRequest selects; repeating covers select's random choice.
	for range 64 {
		srv := NewUnstartedServer(t)
		srv.recordRequest(RecordedRequest{Seq: 1})
		ctx, cancel := context.WithCancel(t.Context())
		got, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			if r.Seq == 1 {
				srv.recordRequest(RecordedRequest{Seq: 2})
				cancel()
			}
			return r.Seq == 2
		})
		if err != nil || got.Seq != 2 {
			t.Fatalf("WaitForRequest = (Seq %d, %v), want the stored Seq 2", got.Seq, err)
		}
	}
}
