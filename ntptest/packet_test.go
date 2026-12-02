package ntptest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"testing"
	"time"
)

func TestPacketGoldenVectors(t *testing.T) {
	const serverGoldenHex = "" +
		"240106ec" +
		"00008000" +
		"00014000" +
		"4c4f434c" +
		"83aa7e8000000000" +
		"876ce58000000000" +
		"ffffffff00000000" +
		"0000f68000000000"

	wantWire, err := hex.DecodeString(serverGoldenHex)
	if err != nil {
		t.Fatalf("decode golden hex: %v", err)
	}
	if len(wantWire) != HeaderSize {
		t.Fatalf("golden len = %d, want %d", len(wantWire), HeaderSize)
	}

	wantPkt := Packet{
		Leap:           LeapNoWarning,
		Version:        4,
		Mode:           ModeServer,
		Stratum:        1,
		Poll:           6,
		Precision:      -20,
		RootDelay:      ShortFormatFromDuration(500 * time.Millisecond),
		RootDispersion: ShortFormatFromDuration(1250 * time.Millisecond),
		ReferenceID:    RefIDLocal,
		ReferenceTime:  TimestampFromTime(time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)),
		OriginTime:     TimestampFromTime(time.Date(1972, 1, 1, 0, 0, 0, 0, time.UTC)),
		ReceiveTime:    TimestampFromTime(time.Date(2036, 2, 7, 6, 28, 15, 0, time.UTC)),
		TransmitTime:   TimestampFromTime(time.Date(2036, 2, 8, 0, 0, 0, 0, time.UTC)),
	}

	gotWire, err := wantPkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if !bytes.Equal(gotWire, wantWire) {
		t.Fatalf("MarshalBinary mismatch:\n got: %x\nwant: %x", gotWire, wantWire)
	}

	gotPkt, err := ParsePacket(wantWire)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if gotPkt != wantPkt {
		t.Fatalf("ParsePacket mismatch:\n got: %+v\nwant: %+v", gotPkt, wantPkt)
	}

	// Apple macOS /usr/bin/sntp client request vector (first byte 0x23: LI=0, VN=4, Mode=3).
	const appleSNTPReqHex = "" +
		"23000000" +
		"00000000" +
		"00000000" +
		"00000000" +
		"0000000000000000" +
		"0000000000000000" +
		"0000000000000000" +
		"ec50223480000000"
	sntpWire, err := hex.DecodeString(appleSNTPReqHex)
	if err != nil {
		t.Fatalf("decode sntp hex: %v", err)
	}
	sntpPkt, err := ParsePacket(sntpWire)
	if err != nil {
		t.Fatalf("ParsePacket(sntp): %v", err)
	}
	if sntpPkt.Leap != LeapNoWarning || sntpPkt.Version != 4 || sntpPkt.Mode != ModeClient || sntpPkt.TransmitTime != 0xec50223480000000 {
		t.Fatalf("parsed sntp request mismatch: %+v", sntpPkt)
	}
	remarshaled, err := sntpPkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(sntp): %v", err)
	}
	if !bytes.Equal(remarshaled, sntpWire) {
		t.Fatalf("sntp remarshal mismatch:\n got: %x\nwant: %x", remarshaled, sntpWire)
	}

	// KoD server packet with negative signed Poll and Precision fields.
	kod := Packet{
		Leap:        LeapAlarm,
		Version:     3,
		Mode:        ModeServer,
		Stratum:     0,
		Poll:        -4,
		Precision:   -1,
		ReferenceID: KissRate,
	}
	wire, err := kod.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(kod): %v", err)
	}
	if wire[0] != 0b11_011_100 {
		t.Fatalf("byte 0 = 0x%02x, want 0x%02x", wire[0], byte(0b11_011_100))
	}
	if wire[2] != 0xfc || wire[3] != 0xff {
		t.Fatalf("poll/precision bytes = 0x%02x 0x%02x, want 0xfc 0xff", wire[2], wire[3])
	}
	parsed, err := ParsePacket(wire)
	if err != nil {
		t.Fatalf("ParsePacket(kod): %v", err)
	}
	if parsed != kod {
		t.Fatalf("parsed KoD mismatch:\n got: %+v\nwant: %+v", parsed, kod)
	}
}

func TestTimestampHistoricAndEraRollover(t *testing.T) {
	cases := []struct {
		name    string
		time    time.Time
		wantSec uint32
	}{
		{"pre-1900 wrap", time.Date(1899, 12, 31, 23, 59, 59, 0, time.UTC), 0xffffffff},
		{"prime epoch 1900", time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC), 0},
		{"unix epoch 1970", time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC), 2208988800},
		{"utc epoch 1972", time.Date(1972, 1, 1, 0, 0, 0, 0, time.UTC), 2272060800},
		{"end of era 0", time.Date(2036, 2, 7, 6, 28, 15, 0, time.UTC), 0xffffffff},
		{"era 1 rollover", time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC), 0},
		{"first full day era 1", time.Date(2036, 2, 8, 0, 0, 0, 0, time.UTC), 63104},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := TimestampFromTime(tc.time)
			if ts.Seconds() != tc.wantSec || ts.Fraction() != 0 {
				t.Fatalf("TimestampFromTime(%v) = (%#x, %#x), want (%#x, 0)", tc.time, ts.Seconds(), ts.Fraction(), tc.wantSec)
			}
			if ts == 0 {
				return
			}
			got := ts.Time(tc.time)
			if !got.Equal(tc.time) {
				t.Fatalf("Time(%v) = %v, want %v", tc.time, got, tc.time)
			}
		})
	}

	// Cross-era ReferenceTime = T2 - 64s right after Era 0 -> Era 1 rollover.
	t2 := time.Date(2036, 2, 7, 6, 28, 20, 500_000_000, time.UTC)
	ref := t2.Add(-64 * time.Second)
	ts2 := TimestampFromTime(t2)
	tsRef := TimestampFromTime(ref)
	if ts2.Seconds() != 4 {
		t.Fatalf("era 1 T2 seconds = %d, want 4", ts2.Seconds())
	}
	if tsRef.Seconds() != 0xffffffc4 {
		t.Fatalf("cross-era ReferenceTime seconds = %#x, want 0xffffffc4", tsRef.Seconds())
	}
	if got := tsRef.Time(t2); !got.Equal(ref) {
		t.Fatalf("cross-era ReferenceTime.Time(T2) = %v, want %v", got, ref)
	}
	if got := ts2.Time(ref); !got.Equal(t2) {
		t.Fatalf("cross-era T2.Time(ReferenceTime) = %v, want %v", got, t2)
	}
}

func TestTimestampHalfPeriodFractionalUnwrap(t *testing.T) {
	pivot := time.Date(2025, 6, 15, 12, 0, 0, 750_000_000, time.UTC)
	const halfPeriod = time.Duration(1<<31) * time.Second

	cases := []struct {
		name string
		want time.Time
	}{
		{"+2^31s - 0.5s picks forward era", pivot.Add(halfPeriod - 500*time.Millisecond)},
		{"-2^31s + 0.5s picks backward era", pivot.Add(-halfPeriod + 500*time.Millisecond)},
		{"-2^31s + 0.2s (same mod-2^32 second, larger frac)", pivot.Add(-halfPeriod + 200*time.Millisecond)},
		{"exact tie -2^31s picks lower bound of [-2^31, +2^31)", pivot.Add(-halfPeriod)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := TimestampFromTime(tc.want)
			if got := ts.Time(pivot); !got.Equal(tc.want) {
				t.Fatalf("ts=%#016x Time(%v) = %v, want %v", uint64(ts), pivot, got, tc.want)
			}
		})
	}

	// Pivot at exact 2036 rollover (where TimestampFromTime(pivot) == 0) must
	// still unwrap nearby timestamps accurately without falling back to time.Now.
	rolloverPivot := time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC)
	want := rolloverPivot.Add(10 * time.Second)
	if got := TimestampFromTime(want).Time(rolloverPivot); !got.Equal(want) {
		t.Fatalf("rollover pivot unwrap = %v, want %v", got, want)
	}
}

func TestTimestampFractionCarryAndPrecision(t *testing.T) {
	if ts := TimestampFromTime(time.Time{}); ts != 0 {
		t.Fatalf("TimestampFromTime(zero) = %#x, want 0", ts)
	}
	if got := Timestamp(0).Time(time.Now()); !got.IsZero() {
		t.Fatalf("Timestamp(0).Time() = %v, want zero", got)
	}

	base := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)
	baseSec := TimestampFromTime(base).Seconds()

	carryCases := []struct {
		name string
		frac uint32
		want time.Time
	}{
		{"zero", 0x00000000, base},
		{"half second", 0x80000000, base.Add(500 * time.Millisecond)},
		{"0xfffffffd rounds to 999999999ns without carry", 0xfffffffd, base.Add(999_999_999 * time.Nanosecond)},
		{"0xfffffffe carries into next second", 0xfffffffe, base.Add(time.Second)},
		{"0xffffffff carries into next second", 0xffffffff, base.Add(time.Second)},
	}
	for _, tc := range carryCases {
		t.Run(tc.name, func(t *testing.T) {
			ts := Timestamp(uint64(baseSec)<<32 | uint64(tc.frac))
			if got := ts.Time(base); !got.Equal(tc.want) {
				t.Fatalf("frac %#08x: Time() = %v, want %v", tc.frac, got, tc.want)
			}
		})
	}

	// Carry across the 32-bit era boundary (2036-02-07 06:28:15.999999999+ -> 06:28:16).
	endEra0 := time.Date(2036, 2, 7, 6, 28, 15, 0, time.UTC)
	endCarry := Timestamp(0xffffffff<<32 | 0xffffffff)
	if got := endCarry.Time(endEra0); !got.Equal(endEra0.Add(time.Second)) {
		t.Fatalf("era boundary carry = %v, want %v", got, endEra0.Add(time.Second))
	}

	now := time.Now().UTC().Truncate(time.Nanosecond)
	if got := TimestampFromTime(now).Time(time.Time{}); !got.Equal(now) {
		t.Fatalf("Time(zero pivot) = %v, want %v", got, now)
	}

	boundaries := []int{0, 1, 2, 3, 250_000_000, 500_000_000, 750_000_000, 999_999_997, 999_999_998, 999_999_999}
	for _, ns := range boundaries {
		want := base.Add(time.Duration(ns))
		got := TimestampFromTime(want).Time(base)
		if diff := got.Sub(want); diff != 0 {
			t.Fatalf("boundary ns=%d: diff=%v (got %v, want %v)", ns, diff, got, want)
		}
	}

	rng := rand.New(rand.NewPCG(42, 99))
	for i := range 10000 {
		ns := rng.IntN(1_000_000_000)
		want := base.Add(time.Duration(ns))
		got := TimestampFromTime(want).Time(base)
		if diff := got.Sub(want); diff != 0 {
			t.Fatalf("iter %d ns=%d: diff=%v (got %v, want %v)", i, ns, diff, got, want)
		}
	}
}

func TestShortFormat(t *testing.T) {
	if got := ShortFormatFromDuration(-5 * time.Second); got != 0 {
		t.Fatalf("negative clamp = %#x, want 0", got)
	}
	if got := ShortFormatFromDuration(0); got != 0 {
		t.Fatalf("zero = %#x, want 0", got)
	}
	if got := ShortFormatFromDuration(65536 * time.Second); got != 0xffffffff {
		t.Fatalf("overflow 65536s = %#x, want 0xffffffff", got)
	}
	if got := ShortFormatFromDuration(65535*time.Second + 999_999_999*time.Nanosecond); got != 0xffffffff {
		t.Fatalf("overflow carry = %#x, want 0xffffffff", got)
	}

	exact := []struct {
		dur  time.Duration
		want ShortFormat
	}{
		{500 * time.Millisecond, 0x00008000},
		{250 * time.Millisecond, 0x00004000},
		{1500 * time.Millisecond, 0x00018000},
		{65535 * time.Second, 0xffff0000},
	}
	for _, tc := range exact {
		sf := ShortFormatFromDuration(tc.dur)
		if sf != tc.want {
			t.Fatalf("ShortFormatFromDuration(%v) = %#x, want %#x", tc.dur, sf, tc.want)
		}
		if got := sf.Duration(); got != tc.dur {
			t.Fatalf("ShortFormat(%#x).Duration() = %v, want %v", sf, got, tc.dur)
		}
	}

	const maxShortHalfLSB = time.Second/(2*(1<<16)) + time.Microsecond
	sf := ShortFormatFromDuration(time.Millisecond)
	diff := sf.Duration() - time.Millisecond
	if diff < 0 {
		diff = -diff
	}
	if diff > maxShortHalfLSB {
		t.Fatalf("1ms round-trip error = %v, want <= %v", diff, maxShortHalfLSB)
	}
}

func TestReferenceID(t *testing.T) {
	cases := []struct {
		id   ReferenceID
		want string
	}{
		{RefIDLocal, "LOCL"},
		{KissCode("GPS"), "GPS"},
		{KissCode("RATE"), "RATE"},
		{KissCode("TOOLONG"), "TOOL"},
		{ReferenceID{127, 0, 0, 1}, "127.0.0.1"},
		{ReferenceID{192, 0, 2, 1}, "192.0.2.1"},
		{ReferenceID{0, 0, 0, 0}, "0.0.0.0"},
	}
	for _, tc := range cases {
		if got := tc.id.String(); got != tc.want {
			t.Fatalf("ReferenceID(%v).String() = %q, want %q", [4]byte(tc.id), got, tc.want)
		}
	}
}

func TestPacketHeaderValidationAndTrailingIgnored(t *testing.T) {
	if _, err := ParsePacket(make([]byte, HeaderSize-1)); !errors.Is(err, ErrPacketTooShort) {
		t.Fatalf("short packet err = %v, want ErrPacketTooShort", err)
	}

	badPackets := []Packet{
		{Leap: 4, Version: 4, Mode: ModeClient},
		{Leap: 0, Version: 8, Mode: ModeClient},
		{Leap: 0, Version: 4, Mode: 8},
	}
	for i, p := range badPackets {
		if _, err := p.MarshalBinary(); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("case %d: MarshalBinary err = %v, want ErrInvalidHeader", i, err)
		}
	}

	pkt := Packet{
		Version:      4,
		Mode:         ModeClient,
		TransmitTime: 0x1122334455667788,
	}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(wire) != HeaderSize {
		t.Fatalf("wire len = %d, want %d", len(wire), HeaderSize)
	}

	withTrailing := append(append([]byte(nil), wire...), make([]byte, 28)...)
	parsed, err := ParsePacket(withTrailing)
	if err != nil {
		t.Fatalf("ParsePacket(withTrailing): %v", err)
	}
	if parsed != pkt {
		t.Fatalf("parsed mismatch:\n got: %+v\nwant: %+v", parsed, pkt)
	}
}

func FuzzParsePacket(f *testing.F) {
	f.Add(make([]byte, 0))
	f.Add(make([]byte, HeaderSize-1))
	f.Add(make([]byte, HeaderSize))
	f.Add(make([]byte, HeaderSize+28))
	if valid, err := (Packet{Version: 4, Mode: ModeClient, Precision: -20}).MarshalBinary(); err == nil {
		f.Add(valid)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, err := ParsePacket(data)
		if len(data) < HeaderSize {
			if !errors.Is(err, ErrPacketTooShort) {
				t.Fatalf("len=%d: err=%v, want ErrPacketTooShort", len(data), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("unexpected error for len=%d: %v", len(data), err)
		}
		wire, err := pkt.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary failed after ParsePacket: %v", err)
		}
		if len(wire) != HeaderSize {
			t.Fatalf("MarshalBinary len = %d, want %d", len(wire), HeaderSize)
		}
		if !bytes.Equal(wire, data[:HeaderSize]) {
			t.Fatalf("header round-trip mismatch:\n got: %x\nwant: %x", wire, data[:HeaderSize])
		}
	})
}

func FuzzTimestamp(f *testing.F) {
	f.Add(int64(0), int32(0))
	f.Add(int64(-62135596800), int32(0))
	f.Add(int64(-ntpEpochOffset), int32(0))
	f.Add(int64(2085978495), int32(999_999_999))
	f.Add(int64(2085978496), int32(1))
	f.Add(int64(1750000000), int32(500_000_000))

	f.Fuzz(func(t *testing.T, unixSec int64, nsec int32) {
		// Keep unixSec within realistic Go time.Time range where +/- 1s never overflows int64.
		if unixSec < -62135596800 || unixSec > 253402300799 {
			return
		}
		ns := int64(nsec) % 1_000_000_000
		if ns < 0 {
			ns += 1_000_000_000
		}
		orig := time.Unix(unixSec, ns).UTC()
		ts := TimestampFromTime(orig)
		if orig.IsZero() {
			if ts != 0 {
				t.Fatalf("zero time encoded as %#016x, want 0", uint64(ts))
			}
			if !ts.Time(orig).IsZero() {
				t.Fatalf("Timestamp(0).Time(zero) = %v, want zero", ts.Time(orig))
			}
			return
		}
		if ts == 0 {
			// Exact 0 only occurs at era rollover boundaries with 0ns.
			if ns != 0 || uint32(unixSec+ntpEpochOffset) != 0 {
				t.Fatalf("unexpected zero timestamp for %v", orig)
			}
			return
		}
		got := ts.Time(orig)
		if !got.Equal(orig) {
			t.Fatalf("round-trip mismatch for %v: ts=%#016x got=%v", orig, uint64(ts), got)
		}
	})
}

func FuzzValidateTrailing(f *testing.F) {
	f.Add(uint8(4), []byte(nil))
	f.Add(uint8(4), make([]byte, 4))
	f.Add(uint8(4), []byte{0, 0, 0, 1})
	f.Add(uint8(4), make([]byte, 12))
	f.Add(uint8(4), make([]byte, 20))
	f.Add(uint8(4), make([]byte, 24))
	f.Add(uint8(4), makeExtensionField(0x0104, 28))
	f.Add(uint8(4), append(makeExtensionField(0x0104, 16), make([]byte, 20)...))
	f.Add(uint8(4), append(makeExtensionField(0x0104, 16), makeExtensionField(0x0204, 28)...))
	f.Add(uint8(3), make([]byte, 12))
	f.Add(uint8(3), make([]byte, 28))
	f.Add(uint8(4), []byte{1, 2, 3})

	f.Fuzz(func(t *testing.T, version uint8, data []byte) {
		reason := validateTrailing(version, data)
		if len(data) == 0 {
			if reason != "" {
				t.Fatalf("empty trailing rejected (v=%d): %q", version, reason)
			}
			return
		}
		if len(data)%4 != 0 {
			if reason == "" {
				t.Fatalf("unaligned trailing len=%d accepted (v=%d)", len(data), version)
			}
			return
		}
		if version < 4 {
			wantValid := len(data) >= 4 && len(data) <= 24
			if (reason == "") != wantValid {
				t.Fatalf("v=%d len=%d: reason=%q, wantValid=%v", version, len(data), reason, wantValid)
			}
			return
		}
		if len(data) == 4 {
			wantValid := data[0]|data[1]|data[2]|data[3] == 0
			if (reason == "") != wantValid {
				t.Fatalf("v=%d crypto-NAK data=%x: reason=%q, wantValid=%v", version, data, reason, wantValid)
			}
		} else if len(data) == 20 || len(data) == 24 {
			if reason != "" {
				t.Fatalf("v=%d legacy MAC len=%d rejected: %q", version, len(data), reason)
			}
		} else if len(data) < 16 {
			if reason == "" {
				t.Fatalf("v=%d short non-MAC trailing len=%d accepted", version, len(data))
			}
		}
	})
}
