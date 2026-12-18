package ntp_test

import (
	"bytes"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/beevik/ntp"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/ntptest"
	"github.com/amikai/testkit/wiretest"
)

type ntpHookMode uint8

const (
	ntpHookNil ntpHookMode = iota
	ntpHookNormal
	ntpHookKiss
	ntpHookDrop
)

type noClosePacketConn struct {
	*wiretest.PacketConn
}

func (c noClosePacketConn) Close() error {
	return c.PacketConn.SetDeadline(time.Time{})
}

type ntpStateMachine struct {
	srv     *ntptest.Server
	cli     *wiretest.PacketConn
	useSkip bool

	offset    time.Duration
	inDelay   time.Duration
	outDelay  time.Duration
	stratum   uint8
	leap      ntptest.LeapIndicator
	hookMode  ntpHookMode
	kissCode  string
	procDelay time.Duration
	reqCount  int

	hookMu     sync.Mutex
	lastReqRaw []byte
	lastSeq    int
}

func newNTPStateMachine(useSkip bool) *ntpStateMachine {
	srvConn, cliConn := wiretest.NewPacketPair(12310, 12311)
	srv := ntptest.NewUnstartedServer()
	srv.Conn = srvConn
	srv.Start()
	return &ntpStateMachine{
		srv:      srv,
		cli:      cliConn,
		useSkip:  useSkip,
		stratum:  1,
		leap:     ntptest.LeapNoWarning,
		hookMode: ntpHookNil,
	}
}

func (m *ntpStateMachine) teardown() {
	m.srv.Close()
	_ = m.cli.Close()
}

func (m *ntpStateMachine) installHook() {
	if m.hookMode == ntpHookNil {
		m.srv.SetOnPacket(nil)
		return
	}
	mode := m.hookMode
	stratum := m.stratum
	leap := m.leap
	kiss := m.kissCode
	procDelay := m.procDelay

	m.srv.SetOnPacket(func(ex *ntptest.Exchange) {
		m.hookMu.Lock()
		m.lastReqRaw = bytes.Clone(ex.RequestRaw)
		m.lastSeq = ex.Seq
		m.hookMu.Unlock()

		ex.ProcessingDelay = procDelay
		switch mode {
		case ntpHookDrop:
			ex.Drop()
		case ntpHookKiss:
			ex.Kiss(kiss)
		case ntpHookNormal:
			ex.Response.Stratum = stratum
			ex.Response.Leap = leap
		}
	})
}

func (m *ntpStateMachine) ensureCustomHook() {
	if m.hookMode == ntpHookNil {
		m.hookMode = ntpHookNormal
	}
	m.installHook()
}

func (m *ntpStateMachine) SetOffset(rt *rapid.T) {
	sec := rapid.Int64Range(-86400, 86400).Draw(rt, "offsetSec")
	nsec := rapid.Int64Range(-999_999_999, 999_999_999).Draw(rt, "offsetNsec")
	d := time.Duration(sec)*time.Second + time.Duration(nsec)
	m.srv.SetOffset(d)
	m.offset = d
}

func (m *ntpStateMachine) SetTime(rt *rapid.T) {
	targets := []time.Time{
		time.Date(1985, 6, 15, 12, 0, 0, 250_000_000, time.UTC),
		time.Date(2025, 11, 20, 8, 30, 45, 750_000_000, time.UTC),
		time.Date(2036, 2, 7, 6, 28, 15, 500_000_000, time.UTC), // End of NTP Era 0
		time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC),           // Exact 2036 Era 0 -> Era 1 rollover
		time.Date(2036, 2, 7, 6, 28, 20, 125_000_000, time.UTC), // Cross-era ReferenceTime (T2-64s in Era 0, T2 in Era 1)
		time.Date(2038, 1, 19, 3, 14, 8, 0, time.UTC),           // Unix 32-bit rollover in Era 1
	}
	base := rapid.SampledFrom(targets).Draw(rt, "targetBase")
	jitter := time.Duration(rapid.Int64Range(-500_000_000, 500_000_000).Draw(rt, "targetJitterNs"))
	if rapid.Bool().Draw(rt, "exactTarget") {
		jitter = 0
	}
	target := base.Add(jitter)
	m.srv.SetTime(target)
	m.offset = target.Sub(time.Now())
}

func (m *ntpStateMachine) SetNetworkDelay(rt *rapid.T) {
	opts := []time.Duration{
		-10 * time.Millisecond,
		0,
		5 * time.Millisecond,
		20 * time.Millisecond,
		65 * time.Millisecond,
	}
	in := rapid.SampledFrom(opts).Draw(rt, "inDelay")
	out := rapid.SampledFrom(opts).Draw(rt, "outDelay")
	m.srv.SetNetworkDelay(in, out)
	m.inDelay = max(in, 0)
	m.outDelay = max(out, 0)
}

func (m *ntpStateMachine) SetStratum(rt *rapid.T) {
	m.stratum = rapid.SampledFrom([]uint8{1, 2, 3, 15, 16}).Draw(rt, "stratum")
	m.ensureCustomHook()
}

func (m *ntpStateMachine) SetLeap(rt *rapid.T) {
	m.leap = rapid.SampledFrom([]ntptest.LeapIndicator{
		ntptest.LeapNoWarning,
		ntptest.LeapAddSecond,
		ntptest.LeapDelSecond,
		ntptest.LeapAlarm,
	}).Draw(rt, "leap")
	m.ensureCustomHook()
}

func (m *ntpStateMachine) SetOnPacket(rt *rapid.T) {
	delays := []time.Duration{0, 10 * time.Millisecond, 35 * time.Millisecond}
	switch rapid.IntRange(0, 3).Draw(rt, "hookKind") {
	case 0:
		m.hookMode = ntpHookNil
		m.stratum = 1
		m.leap = ntptest.LeapNoWarning
		m.procDelay = 0
		m.kissCode = ""
	case 1:
		m.hookMode = ntpHookNormal
		m.procDelay = rapid.SampledFrom(delays).Draw(rt, "procDelay")
	case 2:
		m.hookMode = ntpHookKiss
		m.kissCode = rapid.SampledFrom([]string{"RATE", "DENY", "RSTR", "INIT"}).Draw(rt, "kissCode")
		m.procDelay = rapid.SampledFrom(delays).Draw(rt, "kissProcDelay")
	case 3:
		m.hookMode = ntpHookDrop
		m.procDelay = 500 * time.Millisecond
	}
	m.installHook()
}

func (m *ntpStateMachine) RawClientQuery(rt *rapid.T) {
	ver := uint8(rapid.IntRange(1, 4).Draw(rt, "version"))
	poll := int8(rapid.IntRange(-4, 10).Draw(rt, "poll"))
	extLen := rapid.SampledFrom([]int{0, 4, 28, 64}).Draw(rt, "extLen")
	ext := make([]byte, extLen)
	for i := range ext {
		ext[i] = byte(0xa0 + (i % 31))
	}

	t1 := time.Now().UTC()
	var xmit ntptest.Timestamp
	switch rapid.IntRange(0, 2).Draw(rt, "xmitKind") {
	case 0:
		xmit = ntptest.TimestampFromTime(t1)
	case 1:
		xmit = ntptest.Timestamp(rapid.Uint64Range(1, ^uint64(0)).Draw(rt, "nonce"))
	case 2:
		xmit = 0
	}

	req := ntptest.Packet{
		Version:      ver,
		Mode:         ntptest.ModeClient,
		Poll:         poll,
		TransmitTime: xmit,
	}
	reqWire, err := req.MarshalBinary()
	if err != nil {
		rt.Fatalf("MarshalBinary: %v", err)
	}
	fullWire := append(reqWire, ext...)

	m.reqCount++
	wantSeq := m.reqCount
	if _, err := m.cli.Write(fullWire); err != nil {
		rt.Fatalf("write request: %v", err)
	}

	buf := make([]byte, 512)
	if m.hookMode == ntpHookDrop {
		waitDur := m.inDelay + 20*time.Millisecond
		_ = m.cli.SetReadDeadline(time.Now().Add(waitDur))
		n, err := m.cli.Read(buf)
		_ = m.cli.SetReadDeadline(time.Time{})
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("dropped packet read = (%d, %v), want timeout", n, err)
		}
		if elapsed := time.Since(t1); elapsed != waitDur {
			rt.Fatalf("drop elapsed = %v, want %v", elapsed, waitDur)
		}
		return
	}

	_ = m.cli.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := m.cli.Read(buf)
	_ = m.cli.SetReadDeadline(time.Time{})
	if err != nil {
		rt.Fatalf("read reply: %v", err)
	}
	t4 := time.Now().UTC()

	if n != ntptest.HeaderSize {
		rt.Fatalf("RFC 7822 non-reflection violated: reply len = %d (req len = %d), want %d", n, len(fullWire), ntptest.HeaderSize)
	}
	if m.hookMode != ntpHookNil {
		m.hookMu.Lock()
		gotRaw := bytes.Clone(m.lastReqRaw)
		gotSeq := m.lastSeq
		m.hookMu.Unlock()
		if gotSeq != wantSeq {
			rt.Fatalf("Exchange.Seq = %d, want %d", gotSeq, wantSeq)
		}
		if !bytes.Equal(gotRaw, fullWire) {
			rt.Fatalf("Exchange.RequestRaw len=%d mismatch with sent %d bytes", len(gotRaw), len(fullWire))
		}
	}

	resp, err := ntptest.ParsePacket(buf[:n])
	if err != nil {
		rt.Fatalf("ParsePacket: %v", err)
	}
	if resp.Mode != ntptest.ModeServer || resp.Version != ver || resp.Poll != poll {
		rt.Fatalf("reply header = (mode=%d ver=%d poll=%d), want (4, %d, %d)", resp.Mode, resp.Version, resp.Poll, ver, poll)
	}
	if resp.OriginTime != xmit {
		rt.Fatalf("OriginTime = %#016x, want %#016x", uint64(resp.OriginTime), uint64(xmit))
	}

	wantElapsed := m.inDelay + m.procDelay + m.outDelay
	if elapsed := t4.Sub(t1); elapsed != wantElapsed {
		rt.Fatalf("virtual elapsed = %v, want %v", elapsed, wantElapsed)
	}

	if m.hookMode == ntpHookKiss {
		if resp.Stratum != 0 || resp.Leap != ntptest.LeapAlarm || resp.ReferenceID.String() != m.kissCode {
			rt.Fatalf("KoD reply = %+v, want stratum=0 leap=3 code=%q", resp, m.kissCode)
		}
		if resp.ReceiveTime != xmit || resp.TransmitTime != xmit {
			rt.Fatalf("KoD timestamps = (%#x, %#x), want %#x", uint64(resp.ReceiveTime), uint64(resp.TransmitTime), uint64(xmit))
		}
		return
	}

	if resp.Stratum != m.stratum || resp.Leap != m.leap {
		rt.Fatalf("Stratum/Leap = (%d, %d), want (%d, %d)", resp.Stratum, resp.Leap, m.stratum, m.leap)
	}
	if resp.ReceiveTime == 0 || resp.TransmitTime == 0 || resp.ReferenceTime == 0 {
		rt.Fatalf("unexpected zero server timestamp: %+v", resp)
	}

	t2 := resp.ReceiveTime.Time(t1)
	t3 := resp.TransmitTime.Time(t4)
	ref := resp.ReferenceTime.Time(t2)
	if diff := absDur(t2.Sub(ref) - 64*time.Second); diff > 2*time.Nanosecond {
		rt.Fatalf("T2 - ReferenceTime = %v, want 64s (diff=%v)", t2.Sub(ref), diff)
	}

	theta := (t2.Sub(t1) + t3.Sub(t4)) / 2
	delta := t4.Sub(t1) - t3.Sub(t2)
	wantTheta := m.offset + (m.inDelay-m.outDelay)/2
	wantDelta := m.inDelay + m.outDelay
	if diff := absDur(theta - wantTheta); diff > 2*time.Nanosecond {
		rt.Fatalf("RFC 5905 offset theta = %v, want %v (diff=%v)", theta, wantTheta, diff)
	}
	if diff := absDur(delta - wantDelta); diff > 2*time.Nanosecond {
		rt.Fatalf("RFC 5905 RTT delta = %v, want %v (diff=%v)", delta, wantDelta, diff)
	}
}

func (m *ntpStateMachine) BeevikClientQuery(rt *rapid.T) {
	ver := rapid.SampledFrom([]int{3, 4}).Draw(rt, "beevikVer")
	withExt := ver == 4 && rapid.Bool().Draw(rt, "withExt")

	var exts []ntp.Extension
	var rawExt *rawNTPExtension
	if withExt {
		rawExt = &rawNTPExtension{payload: ntpExtensionField(ntpExtUniqueID, 28, "rapid-rfc7822-probe")}
		exts = []ntp.Extension{rawExt}
	}

	t1 := time.Now().UTC()
	t2Expected := t1.Add(m.inDelay + m.offset)
	t3Expected := t2Expected
	if m.hookMode != ntpHookKiss && m.procDelay > 0 {
		t3Expected = t2Expected.Add(m.procDelay)
	}
	wireT2 := nonZeroTS(t2Expected)
	wireT3 := nonZeroTS(t3Expected)

	m.reqCount++
	resp, err := ntp.QueryWithOptions(m.srv.Addr, ntp.QueryOptions{
		Version:       ver,
		Timeout:       m.inDelay + m.procDelay + m.outDelay + 100*time.Millisecond,
		Extensions:    exts,
		GetSystemTime: time.Now,
		Dialer: func(_, _ string) (net.Conn, error) {
			return noClosePacketConn{PacketConn: m.cli}, nil
		},
	})

	if m.hookMode == ntpHookDrop {
		if err == nil {
			rt.Fatal("beevik QueryWithOptions unexpectedly succeeded on dropped packet")
		}
		return
	}
	if m.hookMode != ntpHookKiss && wireT2 > wireT3 {
		if !errors.Is(err, ntp.ErrServerTickedBackwards) {
			rt.Fatalf("cross-2036 ReceiveTime>TransmitTime err = %v, want ntp.ErrServerTickedBackwards", err)
		}
		return
	}
	if err != nil {
		rt.Fatalf("beevik QueryWithOptions failed: %v", err)
	}
	if rawExt != nil && len(rawExt.respRaw) != ntptest.HeaderSize {
		rt.Fatalf("beevik extension observed %d-byte response, want %d", len(rawExt.respRaw), ntptest.HeaderSize)
	}

	if m.hookMode == ntpHookKiss {
		if !resp.IsKissOfDeath() || resp.KissCode != m.kissCode {
			rt.Fatalf("beevik KoD = (isKoD=%v code=%q), want (true, %q)", resp.IsKissOfDeath(), resp.KissCode, m.kissCode)
		}
		if vErr := resp.Validate(); !errors.Is(vErr, ntp.ErrKissOfDeath) {
			rt.Fatalf("beevik KoD Validate() = %v, want ErrKissOfDeath", vErr)
		}
		return
	}

	wantTheta := m.offset + (m.inDelay-m.outDelay)/2
	wantRTT := m.inDelay + m.outDelay
	if diff := absDur(resp.ClockOffset - wantTheta); diff > 2*time.Nanosecond {
		rt.Fatalf("beevik ClockOffset = %v, want %v (diff=%v)", resp.ClockOffset, wantTheta, diff)
	}
	if diff := absDur(resp.RTT - wantRTT); diff > 2*time.Nanosecond {
		rt.Fatalf("beevik RTT = %v, want %v (diff=%v)", resp.RTT, wantRTT, diff)
	}

	serverXmitApprox := time.Now().UTC().Add(m.offset - m.outDelay)
	rollover := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)
	wantEra := uint8(0)
	if !serverXmitApprox.Before(rollover) {
		wantEra = 1
	}
	if resp.Era != wantEra {
		rt.Fatalf("beevik Era = %d for server time %v, want %d", resp.Era, serverXmitApprox, wantEra)
	}

	vErr := resp.Validate()
	switch {
	case m.stratum >= 16:
		if !errors.Is(vErr, ntp.ErrInvalidStratum) {
			rt.Fatalf("beevik Validate() with Stratum=%d = %v, want ErrInvalidStratum", m.stratum, vErr)
		}
	case m.leap == ntptest.LeapAlarm:
		if !errors.Is(vErr, ntp.ErrInvalidLeapSecond) {
			rt.Fatalf("beevik Validate() with LeapAlarm = %v, want ErrInvalidLeapSecond", vErr)
		}
	default:
		if vErr != nil {
			rt.Fatalf("beevik Validate() unexpected error: %v", vErr)
		}
	}
}

func (m *ntpStateMachine) DiscardMalformed(rt *rapid.T) {
	var bad []byte
	switch rapid.IntRange(0, 3).Draw(rt, "badKind") {
	case 0:
		bad = make([]byte, rapid.IntRange(0, ntptest.HeaderSize-1).Draw(rt, "shortLen"))
	case 1:
		bad, _ = (ntptest.Packet{Version: 0, Mode: ntptest.ModeClient}).MarshalBinary()
	case 2:
		bad, _ = (ntptest.Packet{Version: 5, Mode: ntptest.ModeClient}).MarshalBinary()
	default:
		mode := rapid.SampledFrom([]ntptest.Mode{
			ntptest.ModeReserved,
			ntptest.ModeSymmetricActive,
			ntptest.ModeServer,
			ntptest.ModeControl,
			ntptest.ModePrivate,
		}).Draw(rt, "badMode")
		bad, _ = (ntptest.Packet{Version: 4, Mode: mode}).MarshalBinary()
	}

	m.hookMu.Lock()
	prevSeq := m.lastSeq
	m.hookMu.Unlock()

	m.reqCount++
	if _, err := m.cli.Write(bad); err != nil {
		rt.Fatalf("write malformed: %v", err)
	}
	synctest.Wait()

	m.hookMu.Lock()
	afterSeq := m.lastSeq
	m.hookMu.Unlock()
	if afterSeq != prevSeq {
		rt.Fatalf("malformed packet invoked OnPacket: seq %d -> %d", prevSeq, afterSeq)
	}
}

func (m *ntpStateMachine) Check(rt *rapid.T) {
	synctest.Wait()
	if got := m.srv.RequestCount(); got != m.reqCount {
		rt.Fatalf("RequestCount() = %d, want %d", got, m.reqCount)
	}
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func nonZeroTS(t time.Time) ntptest.Timestamp {
	if ts := ntptest.TimestampFromTime(t); ts != 0 || t.IsZero() {
		return ts
	}
	return 1
}

func runNTPStateMachineProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newNTPStateMachine(useSkip)
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

func TestRapidNTPStateMachine(t *testing.T) {
	rapid.Check(t, runNTPStateMachineProp(true))
}

func FuzzRapidNTPStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runNTPStateMachineProp(false)))
}
