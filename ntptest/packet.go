package ntptest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// HeaderSize is the fixed size in bytes of an RFC 5905 NTP packet header.
const HeaderSize = 48

const ntpEpochOffset int64 = 2208988800

// LeapIndicator is the 2-bit leap-second warning indicator in an NTP header.
type LeapIndicator uint8

const (
	LeapNoWarning LeapIndicator = 0
	LeapAddSecond LeapIndicator = 1
	LeapDelSecond LeapIndicator = 2
	LeapAlarm     LeapIndicator = 3
)

// Mode is the 3-bit association mode in an NTP header.
type Mode uint8

const (
	ModeReserved         Mode = 0
	ModeSymmetricActive  Mode = 1
	ModeSymmetricPassive Mode = 2
	ModeClient           Mode = 3
	ModeServer           Mode = 4
	ModeBroadcast        Mode = 5
	ModeControl          Mode = 6
	ModePrivate          Mode = 7
)

// Timestamp is an RFC 5905 64-bit NTP timestamp: high 32 bits are unsigned
// seconds since 1900-01-01 00:00:00 UTC modulo 2^32, and low 32 bits are
// fractional seconds in units of 2^-32 s.
type Timestamp uint64

// TimestampFromTime converts t to an NTP 64-bit timestamp using half-up
// rounding. A zero time.Time converts to 0.
func TimestampFromTime(t time.Time) Timestamp {
	if t.IsZero() {
		return 0
	}
	sec := t.Unix() + ntpEpochOffset
	nsec := uint64(t.Nanosecond())
	frac := ((nsec << 32) + 5e8) / 1e9
	if frac >= 1<<32 {
		sec++
		frac -= 1 << 32
	}
	// Truncating int64 to uint32 wraps pre-1900 negative seconds modulo 2^32
	// without Go's signed remainder behavior.
	return Timestamp(uint64(uint32(sec))<<32 | frac)
}

// Time converts ts to a UTC time.Time by unwrapping the 32-bit NTP era into
// [-2^31, +2^31) seconds of pivot (or time.Now() if pivot is zero) using the
// full 64-bit 32.32 fixed-point difference. A zero Timestamp converts to the
// zero time.Time.
func (ts Timestamp) Time(pivot time.Time) time.Time {
	if ts == 0 {
		return time.Time{}
	}
	if pivot.IsZero() {
		pivot = time.Now()
	}
	pivotNTP := pivot.Unix() + ntpEpochOffset
	pivotFrac := ((uint64(pivot.Nanosecond()) << 32) + 5e8) / 1e9
	if pivotFrac >= 1<<32 {
		pivotNTP++
		pivotFrac -= 1 << 32
	}
	delta := unwrapEraDeltaSeconds(ts.Seconds(), ts.Fraction(), pivotNTP, uint32(pivotFrac))
	unixSec := (pivotNTP + delta) - ntpEpochOffset
	nsec := ((uint64(ts.Fraction()) * 1e9) + (1 << 31)) >> 32
	if nsec >= 1e9 {
		unixSec++
		nsec -= 1e9
	}
	return time.Unix(unixSec, int64(nsec)).UTC()
}

func unwrapEraDeltaSeconds(ntpSec, ntpFrac uint32, pivotNTP int64, pivotFrac uint32) int64 {
	secDelta := int64(int32(ntpSec - uint32(pivotNTP)))
	if secDelta == -(int64(1)<<31) && ntpFrac < pivotFrac {
		secDelta += int64(1) << 32
	}
	return secDelta
}

// Seconds returns the upper 32-bit seconds component of ts.
func (ts Timestamp) Seconds() uint32 {
	return uint32(ts >> 32)
}

// Fraction returns the lower 32-bit fractional component of ts.
func (ts Timestamp) Fraction() uint32 {
	return uint32(ts)
}

// ShortFormat is an RFC 5905 32-bit unsigned 16.16 fixed-point duration.
type ShortFormat uint32

// ShortFormatFromDuration converts d to NTP short format using half-up
// rounding. Non-positive durations clamp to 0; durations exceeding the 16-bit
// seconds field clamp to 0xffffffff.
func ShortFormatFromDuration(d time.Duration) ShortFormat {
	if d <= 0 {
		return 0
	}
	sec := d / time.Second
	nsec := uint64(d % time.Second)
	frac := ((nsec << 16) + 5e8) / 1e9
	if frac >= 1<<16 {
		sec++
		frac -= 1 << 16
	}
	if sec > 0xffff {
		return 0xffffffff
	}
	return ShortFormat(uint32(sec)<<16 | uint32(frac))
}

// Duration converts s to a time.Duration using half-up rounding.
func (s ShortFormat) Duration() time.Duration {
	sec := time.Duration(s>>16) * time.Second
	nsec := ((uint64(s&0xffff) * 1e9) + (1 << 15)) >> 16
	return sec + time.Duration(nsec)
}

// ReferenceID is the 4-byte reference clock or kiss-o'-death identifier.
type ReferenceID [4]byte

// KissCode encodes up to four ASCII characters as a left-justified,
// zero-padded ReferenceID.
func KissCode(code string) ReferenceID {
	var id ReferenceID
	copy(id[:], code)
	return id
}

// String formats id as a trimmed ASCII string when all non-trailing-NUL bytes
// are printable ASCII, or as a dotted IPv4 address otherwise.
func (id ReferenceID) String() string {
	end := len(id)
	for end > 0 && id[end-1] == 0 {
		end--
	}
	if end > 0 {
		printable := true
		for i := 0; i < end; i++ {
			if id[i] < 0x20 || id[i] > 0x7e {
				printable = false
				break
			}
		}
		if printable {
			return string(id[:end])
		}
	}
	return fmt.Sprintf("%d.%d.%d.%d", id[0], id[1], id[2], id[3])
}

var (
	RefIDLocal = KissCode("LOCL")
	KissRate   = KissCode("RATE")
	KissDeny   = KissCode("DENY")
	KissRstr   = KissCode("RSTR")
	KissInit   = KissCode("INIT")
)

var (
	// ErrPacketTooShort is returned when an NTP datagram is shorter than HeaderSize.
	ErrPacketTooShort = errors.New("ntptest: packet shorter than 48-byte NTP header")
	// ErrInvalidHeader is returned when a Packet header field is out of wire range.
	ErrInvalidHeader = errors.New("ntptest: invalid NTP header field")
)

// Packet represents the fixed 48-byte RFC 5905 NTPv4 packet header.
type Packet struct {
	Leap           LeapIndicator
	Version        uint8
	Mode           Mode
	Stratum        uint8
	Poll           int8
	Precision      int8
	RootDelay      ShortFormat
	RootDispersion ShortFormat
	ReferenceID    ReferenceID
	ReferenceTime  Timestamp
	OriginTime     Timestamp
	ReceiveTime    Timestamp
	TransmitTime   Timestamp
}

// ParsePacket decodes the 48-byte NTP header from b, ignoring any trailing bytes.
func ParsePacket(b []byte) (Packet, error) {
	var p Packet
	if err := p.UnmarshalBinary(b); err != nil {
		return Packet{}, err
	}
	return p, nil
}

// MarshalBinary encodes p into the 48-byte RFC 5905 big-endian wire format.
func (p Packet) MarshalBinary() ([]byte, error) {
	if p.Leap > 3 || p.Version > 7 || p.Mode > 7 {
		return nil, ErrInvalidHeader
	}
	b := make([]byte, HeaderSize)
	b[0] = byte(p.Leap)<<6 | (p.Version&0x07)<<3 | byte(p.Mode&0x07)
	b[1] = p.Stratum
	b[2] = byte(p.Poll)
	b[3] = byte(p.Precision)
	binary.BigEndian.PutUint32(b[4:8], uint32(p.RootDelay))
	binary.BigEndian.PutUint32(b[8:12], uint32(p.RootDispersion))
	copy(b[12:16], p.ReferenceID[:])
	binary.BigEndian.PutUint64(b[16:24], uint64(p.ReferenceTime))
	binary.BigEndian.PutUint64(b[24:32], uint64(p.OriginTime))
	binary.BigEndian.PutUint64(b[32:40], uint64(p.ReceiveTime))
	binary.BigEndian.PutUint64(b[40:48], uint64(p.TransmitTime))
	return b, nil
}

// UnmarshalBinary decodes the 48-byte NTP header from b into p, ignoring any
// trailing bytes.
func (p *Packet) UnmarshalBinary(b []byte) error {
	if len(b) < HeaderSize {
		return ErrPacketTooShort
	}
	p.Leap = LeapIndicator((b[0] >> 6) & 0x03)
	p.Version = (b[0] >> 3) & 0x07
	p.Mode = Mode(b[0] & 0x07)
	p.Stratum = b[1]
	p.Poll = int8(b[2])
	p.Precision = int8(b[3])
	p.RootDelay = ShortFormat(binary.BigEndian.Uint32(b[4:8]))
	p.RootDispersion = ShortFormat(binary.BigEndian.Uint32(b[8:12]))
	copy(p.ReferenceID[:], b[12:16])
	p.ReferenceTime = Timestamp(binary.BigEndian.Uint64(b[16:24]))
	p.OriginTime = Timestamp(binary.BigEndian.Uint64(b[24:32]))
	p.ReceiveTime = Timestamp(binary.BigEndian.Uint64(b[32:40]))
	p.TransmitTime = Timestamp(binary.BigEndian.Uint64(b[40:48]))
	return nil
}
