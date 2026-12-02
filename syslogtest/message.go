package syslogtest

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	// ErrInvalidPRI is returned when a message lacks a valid <PRI> prefix (0..191).
	ErrInvalidPRI = errors.New("syslogtest: invalid PRI header")
	// ErrInvalidRFC5424 is returned when an RFC 5424 message violates wire syntax.
	ErrInvalidRFC5424 = errors.New("syslogtest: invalid RFC 5424 message")
	// ErrInvalidRFC3164 is returned when an RFC 3164 message violates header syntax.
	ErrInvalidRFC3164 = errors.New("syslogtest: invalid RFC 3164 message")
)

var utf8BOM = []byte{0xef, 0xbb, 0xbf}

// Facility is the RFC 5424 / RFC 3164 numerical facility code (0..23).
type Facility uint8

const (
	FacKern     Facility = 0
	FacUser     Facility = 1
	FacMail     Facility = 2
	FacDaemon   Facility = 3
	FacAuth     Facility = 4
	FacSyslog   Facility = 5
	FacLPR      Facility = 6
	FacNews     Facility = 7
	FacUUCP     Facility = 8
	FacCron     Facility = 9
	FacAuthpriv Facility = 10
	FacFTP      Facility = 11
	FacNTP      Facility = 12
	FacAudit    Facility = 13
	FacAlert    Facility = 14
	FacClock    Facility = 15
	FacLocal0   Facility = 16
	FacLocal1   Facility = 17
	FacLocal2   Facility = 18
	FacLocal3   Facility = 19
	FacLocal4   Facility = 20
	FacLocal5   Facility = 21
	FacLocal6   Facility = 22
	FacLocal7   Facility = 23
)

var facilityNames = [...]string{
	FacKern:     "kern",
	FacUser:     "user",
	FacMail:     "mail",
	FacDaemon:   "daemon",
	FacAuth:     "auth",
	FacSyslog:   "syslog",
	FacLPR:      "lpr",
	FacNews:     "news",
	FacUUCP:     "uucp",
	FacCron:     "cron",
	FacAuthpriv: "authpriv",
	FacFTP:      "ftp",
	FacNTP:      "ntp",
	FacAudit:    "audit",
	FacAlert:    "alert",
	FacClock:    "clock",
	FacLocal0:   "local0",
	FacLocal1:   "local1",
	FacLocal2:   "local2",
	FacLocal3:   "local3",
	FacLocal4:   "local4",
	FacLocal5:   "local5",
	FacLocal6:   "local6",
	FacLocal7:   "local7",
}

// String returns the standard syslog facility name.
func (f Facility) String() string {
	if int(f) < len(facilityNames) {
		return facilityNames[f]
	}
	return fmt.Sprintf("facility(%d)", f)
}

// Severity is the RFC 5424 / RFC 3164 numerical severity level (0..7).
type Severity uint8

const (
	SevEmerg   Severity = 0
	SevAlert   Severity = 1
	SevCrit    Severity = 2
	SevErr     Severity = 3
	SevWarning Severity = 4
	SevNotice  Severity = 5
	SevInfo    Severity = 6
	SevDebug   Severity = 7
)

var severityNames = [...]string{
	SevEmerg:   "emerg",
	SevAlert:   "alert",
	SevCrit:    "crit",
	SevErr:     "err",
	SevWarning: "warning",
	SevNotice:  "notice",
	SevInfo:    "info",
	SevDebug:   "debug",
}

// String returns the standard syslog severity name.
func (s Severity) String() string {
	if int(s) < len(severityNames) {
		return severityNames[s]
	}
	return fmt.Sprintf("severity(%d)", s)
}

// Format identifies the syslog wire format detected for a message.
type Format uint8

const (
	FormatUnknown Format = iota
	FormatRFC5424
	FormatRFC3164
)

// String returns a human-readable format name.
func (f Format) String() string {
	switch f {
	case FormatRFC5424:
		return "rfc5424"
	case FormatRFC3164:
		return "rfc3164"
	default:
		return "unknown"
	}
}

// Framing identifies how a message was framed on the transport.
type Framing uint8

const (
	FramingNone           Framing = iota // Datagram transport (UDP / unixgram)
	FramingOctetCounting                 // RFC 6587 §3.4.1 (<len> <msg>)
	FramingNonTransparent                // RFC 6587 §3.4.2 (LF, CRLF, or NUL delimited)
)

// String returns a human-readable framing name.
func (f Framing) String() string {
	switch f {
	case FramingNone:
		return "none"
	case FramingOctetCounting:
		return "octet-counting"
	case FramingNonTransparent:
		return "non-transparent"
	default:
		return fmt.Sprintf("framing(%d)", f)
	}
}

// SDParam is a single name/value pair inside an RFC 5424 SD-ELEMENT.
type SDParam struct {
	Name  string
	Value string
}

// SDElement is a single RFC 5424 structured data element ([SD-ID k="v" ...]).
type SDElement struct {
	ID     string
	Params []SDParam
}

// Message represents a received or parsed syslog message.
//
// Raw preserves the exact message bytes received on the wire (for TCP and TLS
// non-transparent framing, only the frame delimiter is stripped; for UDP,
// unixgram, and octet-counted streams, all payload bytes including any trailing
// newline are preserved verbatim).
type Message struct {
	// Capture metadata populated by Server (zero when produced by ParseMessage).
	Seq        int                  // 1-based monotonic sequence since Server.Start
	ReceivedAt time.Time            // UTC arrival time recorded by Server
	RemoteAddr string               // unmapped sender ip:port or unix socket address
	Framing    Framing              // transport framing detected for this message
	TLS        *tls.ConnectionState // read-only TLS state snapshot; non-nil on TLS connections

	// Raw wire bytes and parse outcome.
	Raw      []byte
	Format   Format
	ParseErr error

	// Parsed syslog fields.
	Facility       Facility
	Severity       Severity
	Timestamp      time.Time   // zero when NILVALUE "-" or unparsed; year 0000 UTC for RFC 3164 Stamp
	Hostname       string      // empty when NILVALUE "-" or omitted
	AppName        string      // RFC 5424 APP-NAME or RFC 3164 TAG
	ProcID         string      // RFC 5424 PROCID or RFC 3164 [PID]
	MsgID          string      // RFC 5424 MSGID
	StructuredData []SDElement // RFC 5424 SD-ELEMENTs
	HasBOM         bool        // true if RFC 5424 MSG started with a UTF-8 BOM
	Msg            string      // message payload (UTF-8 BOM stripped when HasBOM is true)
}

// PRI returns the combined syslog priority value (Facility*8 + Severity).
func (m Message) PRI() int {
	return int(m.Facility)*8 + int(m.Severity)
}

// SDParam returns the first parameter value matching sdID and name.
func (m Message) SDParam(sdID, name string) (string, bool) {
	for _, el := range m.StructuredData {
		if el.ID != sdID {
			continue
		}
		for _, p := range el.Params {
			if p.Name == name {
				return p.Value, true
			}
		}
	}
	return "", false
}

func cloneMessage(m Message) Message {
	if m.Raw != nil {
		m.Raw = append([]byte(nil), m.Raw...)
	}
	if m.StructuredData != nil {
		sd := make([]SDElement, len(m.StructuredData))
		for i, el := range m.StructuredData {
			sd[i] = SDElement{
				ID:     el.ID,
				Params: append([]SDParam(nil), el.Params...),
			}
		}
		m.StructuredData = sd
	}
	// TLS points to an immutable per-connection snapshot captured after handshake.
	return m
}

// ParseMessage decodes a single RFC 5424 or RFC 3164 syslog message from b.
// The returned Message always contains a fresh copy of b in Raw and sets
// ParseErr to any error returned.
//
// For RFC 5424 messages with non-fatal conformance violations (such as more
// than 6 fractional timestamp digits, field lengths exceeding RFC 5424 §6.2
// caps, duplicate SD-IDs, or invalid UTF-8), ParseMessage records the first
// violation in ParseErr while continuing to decode the remaining fields.
func ParseMessage(b []byte) (Message, error) {
	msg := Message{
		Raw: append([]byte(nil), b...),
	}

	pri, rest, err := parsePRI(b)
	if err != nil {
		msg.ParseErr = err
		return msg, err
	}
	msg.Facility = Facility(pri / 8)
	msg.Severity = Severity(pri % 8)

	if ver, afterVer, isVersioned := cutRFC5424Version(rest); isVersioned {
		msg.Format = FormatRFC5424
		if ver != 1 {
			err := fmt.Errorf("%w: unsupported version %d", ErrInvalidRFC5424, ver)
			msg.ParseErr = err
			return msg, err
		}
		if err := parseRFC5424(&msg, afterVer); err != nil {
			msg.ParseErr = err
			return msg, err
		}
		return msg, nil
	}

	msg.Format = FormatRFC3164
	if err := parseRFC3164(&msg, rest); err != nil {
		msg.ParseErr = err
		return msg, err
	}
	return msg, nil
}

func parsePRI(b []byte) (pri int, rest []byte, err error) {
	if len(b) < 3 || b[0] != '<' {
		return 0, nil, ErrInvalidPRI
	}
	end := -1
	for i := 1; i < len(b) && i <= 4; i++ {
		if b[i] == '>' {
			end = i
			break
		}
	}
	if end < 2 {
		return 0, nil, ErrInvalidPRI
	}
	digits := b[1:end]
	if len(digits) > 1 && digits[0] == '0' {
		return 0, nil, ErrInvalidPRI
	}
	val := 0
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, nil, ErrInvalidPRI
		}
		val = val*10 + int(c-'0')
	}
	if val > 191 {
		return 0, nil, ErrInvalidPRI
	}
	return val, b[end+1:], nil
}

// cutRFC5424Version matches RFC 5424 §6.2.2 VERSION = NONZERO-DIGIT 0*2DIGIT
// followed by SP.
func cutRFC5424Version(b []byte) (ver int, rest []byte, ok bool) {
	if len(b) < 2 || b[0] < '1' || b[0] > '9' {
		return 0, nil, false
	}
	i := 0
	for i < len(b) && i < 3 && b[i] >= '0' && b[i] <= '9' {
		ver = ver*10 + int(b[i]-'0')
		i++
	}
	if i >= len(b) || b[i] != ' ' {
		return 0, nil, false
	}
	return ver, b[i+1:], true
}

func parseRFC5424(msg *Message, rest []byte) error {
	var firstErr error
	recordErr := func(err error) {
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}

	var tok []byte
	var ok bool

	// TIMESTAMP
	tok, rest, ok = cutSP(rest)
	if !ok || len(tok) == 0 {
		return fmt.Errorf("%w: missing timestamp", ErrInvalidRFC5424)
	}
	if string(tok) != "-" {
		ts, strictErr, parseErr := parseRFC5424Timestamp(string(tok))
		if parseErr != nil {
			recordErr(fmt.Errorf("%w: timestamp %q: %w", ErrInvalidRFC5424, tok, parseErr))
		} else {
			msg.Timestamp = ts
			if strictErr != nil {
				recordErr(fmt.Errorf("%w: timestamp %q: %w", ErrInvalidRFC5424, tok, strictErr))
			}
		}
	}

	// HOSTNAME (max 255)
	tok, rest, ok = cutSP(rest)
	if !ok || !isPrintUSASCII(tok) {
		return fmt.Errorf("%w: invalid hostname", ErrInvalidRFC5424)
	}
	if len(tok) > 255 {
		recordErr(fmt.Errorf("%w: hostname length %d exceeds 255", ErrInvalidRFC5424, len(tok)))
	}
	msg.Hostname = nilOrString(tok)

	// APP-NAME (max 48)
	tok, rest, ok = cutSP(rest)
	if !ok || !isPrintUSASCII(tok) {
		return fmt.Errorf("%w: invalid app-name", ErrInvalidRFC5424)
	}
	if len(tok) > 48 {
		recordErr(fmt.Errorf("%w: app-name length %d exceeds 48", ErrInvalidRFC5424, len(tok)))
	}
	msg.AppName = nilOrString(tok)

	// PROCID (max 128)
	tok, rest, ok = cutSP(rest)
	if !ok || !isPrintUSASCII(tok) {
		return fmt.Errorf("%w: invalid procid", ErrInvalidRFC5424)
	}
	if len(tok) > 128 {
		recordErr(fmt.Errorf("%w: procid length %d exceeds 128", ErrInvalidRFC5424, len(tok)))
	}
	msg.ProcID = nilOrString(tok)

	// MSGID (max 32)
	tok, rest, ok = cutSP(rest)
	if !ok || !isPrintUSASCII(tok) {
		return fmt.Errorf("%w: invalid msgid", ErrInvalidRFC5424)
	}
	if len(tok) > 32 {
		recordErr(fmt.Errorf("%w: msgid length %d exceeds 32", ErrInvalidRFC5424, len(tok)))
	}
	msg.MsgID = nilOrString(tok)

	// STRUCTURED-DATA
	sd, rem, sdSoftErr, fatalErr := parseStructuredData(rest)
	if fatalErr != nil {
		return fatalErr
	}
	recordErr(sdSoftErr)
	msg.StructuredData = sd

	// Optional [SP MSG]
	if len(rem) == 0 {
		return firstErr
	}
	if rem[0] != ' ' {
		recordErr(fmt.Errorf("%w: expected space after structured data", ErrInvalidRFC5424))
		msg.Msg = string(rem)
		return firstErr
	}
	payload := rem[1:]
	if bytes.HasPrefix(payload, utf8BOM) {
		msg.HasBOM = true
		payload = payload[len(utf8BOM):]
		if !utf8.Valid(payload) {
			recordErr(fmt.Errorf("%w: invalid UTF-8 after BOM", ErrInvalidRFC5424))
		}
	}
	msg.Msg = string(payload)
	return firstErr
}

// parseRFC5424Timestamp validates RFC 5424 §6.2.3 timestamp spelling while still
// decoding valid RFC 3339 timestamps (such as Go's time.RFC3339Nano) so callers
// get a populated Timestamp alongside any strict conformance error.
func parseRFC5424Timestamp(s string) (ts time.Time, strictErr error, parseErr error) {
	ts, parseErr = time.Parse(time.RFC3339Nano, s)
	if parseErr != nil {
		return time.Time{}, nil, parseErr
	}
	if err := validateRFC5424TimestampSyntax(s); err != nil {
		return ts, err, nil
	}
	return ts, nil, nil
}

func validateRFC5424TimestampSyntax(s string) error {
	// Minimum: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
	if len(s) < 20 {
		return errors.New("too short")
	}
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return errors.New("invalid date/time separators")
	}
	for _, idx := range [...]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if s[idx] < '0' || s[idx] > '9' {
			return errors.New("non-digit in date/time")
		}
	}
	i := 19
	if i < len(s) && (s[i] == '.' || s[i] == ',') {
		if s[i] == ',' {
			return errors.New("comma fractional separator forbidden by RFC 5424")
		}
		i++
		fracStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		fracLen := i - fracStart
		if fracLen < 1 || fracLen > 6 {
			return fmt.Errorf("fractional seconds length %d outside 1..6", fracLen)
		}
	}
	tz := s[i:]
	if tz == "Z" {
		return nil
	}
	if len(tz) != 6 || (tz[0] != '+' && tz[0] != '-') || tz[3] != ':' {
		return errors.New("invalid timezone offset")
	}
	for _, idx := range [...]int{1, 2, 4, 5} {
		if tz[idx] < '0' || tz[idx] > '9' {
			return errors.New("non-digit in timezone offset")
		}
	}
	hh := int(tz[1]-'0')*10 + int(tz[2]-'0')
	mm := int(tz[4]-'0')*10 + int(tz[5]-'0')
	if hh > 23 || mm > 59 {
		return errors.New("timezone offset out of range")
	}
	return nil
}

func parseStructuredData(b []byte) (elems []SDElement, rem []byte, softErr error, fatalErr error) {
	recordSoft := func(err error) {
		if softErr == nil && err != nil {
			softErr = err
		}
	}

	if len(b) == 0 {
		return nil, nil, nil, fmt.Errorf("%w: missing structured data", ErrInvalidRFC5424)
	}
	if b[0] == '-' {
		if len(b) == 1 || b[1] == ' ' {
			return nil, b[1:], nil, nil
		}
		// Keep decoding if trailing bytes exist (e.g. "-\n" over UDP).
		return nil, b[1:], nil, nil
	}
	if b[0] != '[' {
		return nil, nil, nil, fmt.Errorf("%w: expected '[' or '-' for structured data", ErrInvalidRFC5424)
	}

	seenIDs := make(map[string]struct{})
	i := 0
	for i < len(b) && b[i] == '[' {
		i++ // consume '['
		idStart := i
		for i < len(b) && isSDNameChar(b[i]) {
			i++
		}
		if i == idStart {
			return nil, nil, nil, fmt.Errorf("%w: empty SD-ID", ErrInvalidRFC5424)
		}
		id := string(b[idStart:i])
		if len(id) > 32 {
			recordSoft(fmt.Errorf("%w: SD-ID %q length %d exceeds 32", ErrInvalidRFC5424, id, len(id)))
		}
		if err := validateSDID(id); err != nil {
			recordSoft(fmt.Errorf("%w: %w", ErrInvalidRFC5424, err))
		}
		if _, dup := seenIDs[id]; dup {
			recordSoft(fmt.Errorf("%w: duplicate SD-ID %q", ErrInvalidRFC5424, id))
		}
		seenIDs[id] = struct{}{}

		el := SDElement{ID: id}
		for i < len(b) && b[i] == ' ' {
			i++ // consume SP
			nameStart := i
			for i < len(b) && isSDNameChar(b[i]) {
				i++
			}
			if i == nameStart {
				return nil, nil, nil, fmt.Errorf("%w: empty SD-PARAM name", ErrInvalidRFC5424)
			}
			name := string(b[nameStart:i])
			if len(name) > 32 {
				recordSoft(fmt.Errorf("%w: SD-PARAM name %q length %d exceeds 32", ErrInvalidRFC5424, name, len(name)))
			}

			if i+1 >= len(b) || b[i] != '=' || b[i+1] != '"' {
				return nil, nil, nil, fmt.Errorf("%w: expected =\" after SD-PARAM name %q", ErrInvalidRFC5424, name)
			}
			i += 2 // consume ="

			var val strings.Builder
			closed := false
			for i < len(b) {
				c := b[i]
				if c == '\\' {
					if i+1 >= len(b) {
						return nil, nil, nil, fmt.Errorf("%w: trailing backslash in SD-PARAM %q", ErrInvalidRFC5424, name)
					}
					next := b[i+1]
					if next == '"' || next == '\\' || next == ']' {
						val.WriteByte(next)
						i += 2
						continue
					}
					// RFC 5424 §6.3.3: backslash before other chars is kept verbatim.
					val.WriteByte('\\')
					val.WriteByte(next)
					i += 2
					continue
				}
				if c == '"' {
					i++
					closed = true
					break
				}
				if c == ']' {
					return nil, nil, nil, fmt.Errorf("%w: unescaped ']' in SD-PARAM %q", ErrInvalidRFC5424, name)
				}
				val.WriteByte(c)
				i++
			}
			if !closed {
				return nil, nil, nil, fmt.Errorf("%w: unterminated SD-PARAM %q", ErrInvalidRFC5424, name)
			}
			v := val.String()
			if !utf8.ValidString(v) {
				recordSoft(fmt.Errorf("%w: invalid UTF-8 in SD-PARAM %q", ErrInvalidRFC5424, name))
			}
			el.Params = append(el.Params, SDParam{Name: name, Value: v})
		}

		if i >= len(b) || b[i] != ']' {
			return nil, nil, nil, fmt.Errorf("%w: expected ']' closing SD-ELEMENT %q", ErrInvalidRFC5424, el.ID)
		}
		i++ // consume ']'
		elems = append(elems, el)
	}

	return elems, b[i:], softErr, nil
}

func parseRFC3164(msg *Message, rest []byte) error {
	if len(rest) == 0 {
		return fmt.Errorf("%w: empty body", ErrInvalidRFC3164)
	}

	// Standard RFC 3164 §4.1.2 timestamp ("Jan _2 15:04:05", exact 15 bytes),
	// or RFC 3339 timestamp emitted by Go stdlib log/syslog over UDP/TCP.
	var afterTS []byte
	if ts, ok := parseExactRFC3164Stamp(rest); ok {
		msg.Timestamp = ts
		if len(rest) == 15 {
			return fmt.Errorf("%w: missing hostname and message after timestamp", ErrInvalidRFC3164)
		}
		afterTS = rest[16:]
	} else {
		tok, rem, hasSP := cutSP(rest)
		if !hasSP {
			tok = rest
		}
		if ts, err := time.Parse(time.RFC3339Nano, string(tok)); err == nil {
			msg.Timestamp = ts
			if !hasSP {
				return fmt.Errorf("%w: missing hostname and message after timestamp", ErrInvalidRFC3164)
			}
			afterTS = rem
		} else {
			// RFC 3164 §4.3.2 fallback: record missing timestamp error while still
			// populating Tag/Msg (e.g. default Python SysLogHandler "<PRI>tag: msg").
			first, tailRem, sp := cutSP(rest)
			if !sp {
				first = rest
			}
			if !isIPOrAddrPort(first) {
				if app, proc, tail, ok := splitBSDTag(first); ok {
					msg.AppName = app
					msg.ProcID = proc
					msg.Msg = joinBSDMsg(tail, tailRem, sp)
					return fmt.Errorf("%w: missing or invalid timestamp", ErrInvalidRFC3164)
				}
			}
			msg.Msg = string(rest)
			return fmt.Errorf("%w: invalid timestamp", ErrInvalidRFC3164)
		}
	}

	if len(afterTS) == 0 {
		return fmt.Errorf("%w: empty message after timestamp", ErrInvalidRFC3164)
	}

	// Check whether HOSTNAME is omitted (e.g. Go stdlib log/syslog over Unix
	// sockets writes "<PRI>Stamp tag[pid]: msg" with no hostname).
	firstTok, rem, hasSpace := cutSP(afterTS)
	if !hasSpace {
		firstTok = afterTS
		rem = nil
	}

	// Guard against misreading an IPv6 address ("fe80::1") or Go log/syslog
	// fallback ip:port ("127.0.0.1:54321") hostname as a BSD tag.
	if !isIPOrAddrPort(firstTok) {
		if app, proc, tail, ok := splitBSDTag(firstTok); ok {
			msg.AppName = app
			msg.ProcID = proc
			msg.Msg = joinBSDMsg(tail, rem, hasSpace)
			return nil
		}
	}

	msg.Hostname = string(firstTok)
	if !hasSpace || len(rem) == 0 {
		return fmt.Errorf("%w: missing message after hostname", ErrInvalidRFC3164)
	}

	secondTok, rem2, hasSpace2 := cutSP(rem)
	if !hasSpace2 {
		secondTok = rem
		rem2 = nil
	}
	if app, proc, tail, ok := splitBSDTag(secondTok); ok {
		msg.AppName = app
		msg.ProcID = proc
		msg.Msg = joinBSDMsg(tail, rem2, hasSpace2)
		return nil
	}

	msg.Msg = string(rem)
	return nil
}

var rfc3164Months = [...]string{
	"Jan", "Feb", "Mar", "Apr", "May", "Jun",
	"Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
}

// parseExactRFC3164Stamp strictly validates RFC 3164 §4.1.2 "Mmm dd hh:mm:ss"
// (capitalized English month, space-padded single-digit day, 24-hour clock)
// and returns year 0000 UTC.
func parseExactRFC3164Stamp(b []byte) (time.Time, bool) {
	if len(b) < 15 || (len(b) > 15 && b[15] != ' ') {
		return time.Time{}, false
	}
	if b[3] != ' ' || b[6] != ' ' || b[9] != ':' || b[12] != ':' {
		return time.Time{}, false
	}
	monthOK := false
	m := string(b[0:3])
	for _, valid := range rfc3164Months {
		if m == valid {
			monthOK = true
			break
		}
	}
	if !monthOK {
		return time.Time{}, false
	}
	// Day: either " 1".." 9" or "10".."31" (no leading zero like "05").
	if b[4] == ' ' {
		if b[5] < '1' || b[5] > '9' {
			return time.Time{}, false
		}
	} else if b[4] >= '1' && b[4] <= '3' {
		if b[5] < '0' || b[5] > '9' {
			return time.Time{}, false
		}
	} else {
		return time.Time{}, false
	}
	for _, idx := range [...]int{7, 8, 10, 11, 13, 14} {
		if b[idx] < '0' || b[idx] > '9' {
			return time.Time{}, false
		}
	}
	ts, err := time.Parse(time.Stamp, string(b[:15]))
	if err != nil {
		return time.Time{}, false
	}
	return ts, true
}

// splitBSDTag parses a BSD syslog tag token such as "app:", "app[123]:", or
// "app[123]:msg".
func splitBSDTag(tok []byte) (app, proc string, tail []byte, ok bool) {
	colon := bytes.IndexByte(tok, ':')
	if colon <= 0 {
		return "", "", nil, false
	}
	prefix := tok[:colon]
	tail = tok[colon+1:]

	if open := bytes.IndexByte(prefix, '['); open >= 0 {
		if open == 0 || prefix[len(prefix)-1] != ']' {
			return "", "", nil, false
		}
		appBytes := prefix[:open]
		procBytes := prefix[open+1 : len(prefix)-1]
		if !isValidBSDTagName(appBytes) || !isPrintUSASCII(procBytes) {
			return "", "", nil, false
		}
		return string(appBytes), string(procBytes), tail, true
	}
	if !isValidBSDTagName(prefix) {
		return "", "", nil, false
	}
	return string(prefix), "", tail, true
}

func isValidBSDTagName(b []byte) bool {
	if len(b) == 0 || len(b) > 256 {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e || c == ':' || c == '[' || c == ']' {
			return false
		}
	}
	return true
}

func isIPOrAddrPort(b []byte) bool {
	s := string(b)
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddrPort(s); err == nil {
		return true
	}
	return false
}

// validateSDID checks RFC 5424 §6.3.2 enterprise SD-ID syntax ("name@PEN") when
// an '@' is present. PEN must be one or more dot-separated non-empty decimal
// segments.
func validateSDID(id string) error {
	at := strings.IndexByte(id, '@')
	if at < 0 {
		return nil
	}
	name, pen := id[:at], id[at+1:]
	if name == "" || pen == "" || strings.ContainsRune(pen, '@') {
		return fmt.Errorf("invalid private SD-ID %q", id)
	}
	for seg := range strings.SplitSeq(pen, ".") {
		if seg == "" {
			return fmt.Errorf("invalid private SD-ID %q", id)
		}
		for i := range len(seg) {
			if seg[i] < '0' || seg[i] > '9' {
				return fmt.Errorf("invalid private SD-ID %q", id)
			}
		}
	}
	return nil
}

func joinBSDMsg(tail, rem []byte, hasSpace bool) string {
	if len(tail) == 0 {
		if !hasSpace {
			return ""
		}
		return string(rem)
	}
	if !hasSpace {
		return string(tail)
	}
	var b strings.Builder
	b.Grow(len(tail) + 1 + len(rem))
	b.Write(tail)
	b.WriteByte(' ')
	b.Write(rem)
	return b.String()
}

func cutSP(b []byte) (before, after []byte, ok bool) {
	i := bytes.IndexByte(b, ' ')
	if i < 0 {
		return nil, nil, false
	}
	return b[:i], b[i+1:], true
}

func nilOrString(b []byte) string {
	if len(b) == 1 && b[0] == '-' {
		return ""
	}
	return string(b)
}

func isPrintUSASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func isSDNameChar(c byte) bool {
	return c >= 0x21 && c <= 0x7e && c != '=' && c != ' ' && c != ']' && c != '"'
}
