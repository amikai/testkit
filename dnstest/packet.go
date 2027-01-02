package dnstest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Type is a DNS resource record type (RFC 1035 §3.2.2).
type Type uint16

const (
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeCNAME Type = 5
	TypeSOA   Type = 6
	TypePTR   Type = 12
	TypeMX    Type = 15
	TypeTXT   Type = 16
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
	TypeOPT   Type = 41
	TypeSVCB  Type = 64
	TypeHTTPS Type = 65
	TypeANY   Type = 255
	TypeCAA   Type = 257
)

// Class is a DNS class (RFC 1035 §3.2.4).
type Class uint16

const (
	ClassIN  Class = 1
	ClassCS  Class = 2
	ClassCH  Class = 3
	ClassHS  Class = 4
	ClassANY Class = 255
)

// RCode is a DNS response code (RFC 1035 §4.1.1). Values above 15 are extended
// codes whose upper bits travel in the TTL of an EDNS0 OPT record (RFC 6891
// §6.1.3): [Message.MarshalBinary] writes them there and fails without an OPT
// record. An extended code above 255 does not fit; [ParseMessage] then reports
// only the low 4 bits, and the OPT record in [Message.Additionals] has the rest.
type RCode uint8

const (
	RCodeNoError  RCode = 0
	RCodeFormErr  RCode = 1
	RCodeServFail RCode = 2
	RCodeNXDomain RCode = 3
	RCodeNotImp   RCode = 4
	RCodeRefused  RCode = 5
	rcodeBadVers  RCode = 16 // unsupported EDNS version (RFC 6891 §6.1.3)
)

// Opcode is a DNS 4-bit opcode (RFC 1035 §4.1.1).
type Opcode uint8

const (
	OpcodeQuery  Opcode = 0
	OpcodeIQuery Opcode = 1
	OpcodeStatus Opcode = 2
)

// Common DNS wire errors.
var (
	ErrTruncatedPacket = errors.New("dnstest: truncated DNS message")
	ErrInvalidName     = errors.New("dnstest: invalid DNS domain name")
	// ErrPointerLoop reports a compression pointer that does not point to an
	// earlier part of the message (RFC 1035 §4.1.4), and so could loop.
	ErrPointerLoop = errors.New("dnstest: DNS name compression pointer loop")
)

const (
	dnsHeaderSize   = 12
	maxNameWireLen  = 255
	maxLabelLen     = 63
	maxPointerJumps = 128
	defaultUDPSize  = 512
)

// Header holds the 12-byte DNS message header (RFC 1035 §4.1.1).
type Header struct {
	ID                 uint16
	Response           bool
	Opcode             Opcode
	Authoritative      bool
	Truncated          bool
	RecursionDesired   bool
	RecursionAvailable bool
	Zero               bool
	AuthenticatedData  bool
	CheckingDisabled   bool
	RCode              RCode
}

// Question represents one DNS question entry (RFC 1035 §4.1.2).
type Question struct {
	Name  string
	Type  Type
	Class Class
}

// Record represents one DNS resource record (RFC 1035 §4.1.3).
type Record struct {
	Name  string
	Type  Type
	Class Class
	TTL   uint32
	Data  []byte
}

// Message represents a parsed or constructed DNS message.
type Message struct {
	Header      Header
	Questions   []Question
	Answers     []Record
	Authorities []Record
	Additionals []Record

	// EDNS reports whether an EDNS0 OPT pseudo-RR (RFC 6891) was present.
	EDNS bool
	// UDPSize is the EDNS0 requestor/responder UDP payload size (0 if !EDNS).
	UDPSize uint16
}

func hasUnescapedTrailingDot(s string) bool {
	if len(s) == 0 || s[len(s)-1] != '.' {
		return false
	}
	backslashes := 0
	for i := len(s) - 2; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 0
}

func trimUnescapedSpace(s string) string {
	s = strings.TrimLeftFunc(s, unicode.IsSpace)
	for len(s) > 0 {
		r, size := utf8.DecodeLastRuneInString(s)
		if !unicode.IsSpace(r) {
			break
		}
		bs := 0
		for i := len(s) - size - 1; i >= 0 && s[i] == '\\'; i-- {
			bs++
		}
		if bs%2 == 1 {
			break
		}
		s = s[:len(s)-size]
	}
	return s
}

func lowerASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

// NormalizeName returns the canonical lowercase FQDN with a trailing dot
// (e.g. "Example.COM" -> "example.com.", "" or "." -> ".").
//
// Bytes that need escaping take the form that [ParseMessage] returns: \. and \\
// for a dot or backslash inside a label, and \DDD for a space, a control byte,
// or a non-ASCII byte (e.g. "My Printer.local" -> "my\032printer.local."). Only
// ASCII letters are lowercased. A name that is not a valid domain name keeps its
// spelling apart from the case and the trailing dot.
func NormalizeName(name string) string {
	if needsNameEscape(name) {
		if enc, err := encodeName(name); err == nil {
			if canonical, _, err := decodeName(enc, 0); err == nil {
				return lowerASCII(canonical)
			}
		}
	}
	name = lowerASCII(trimUnescapedSpace(name))
	if name == "" || name == "." {
		return "."
	}
	if !hasUnescapedTrailingDot(name) {
		name += "."
	}
	return name
}

// RecordA constructs an A resource record from an IPv4 address string.
// Panics if ip is not a valid IPv4 address.
func RecordA(name, ip string, ttl uint32) Record {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		panic(fmt.Sprintf("dnstest: invalid IPv4 address %q", ip))
	}
	a4 := addr.As4()
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeA,
		Class: ClassIN,
		TTL:   ttl,
		Data:  a4[:],
	}
}

// RecordAAAA constructs an AAAA resource record from an IPv6 address string
// (including IPv4-mapped IPv6 addresses such as "::ffff:192.0.2.1").
// Panics if ip is not a valid IPv6 address or carries an IPv6 zone ID.
func RecordAAAA(name, ip string, ttl uint32) Record {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is6() || addr.Zone() != "" {
		panic(fmt.Sprintf("dnstest: invalid IPv6 address %q", ip))
	}
	a16 := addr.As16()
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeAAAA,
		Class: ClassIN,
		TTL:   ttl,
		Data:  a16[:],
	}
}

// RecordCNAME constructs a CNAME resource record. Panics if target is not a
// valid DNS domain name.
func RecordCNAME(name, target string, ttl uint32) Record {
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeCNAME,
		Class: ClassIN,
		TTL:   ttl,
		Data:  mustEncodeName(target),
	}
}

// RecordPTR constructs a PTR resource record. Panics if target is not a valid
// DNS domain name.
func RecordPTR(name, target string, ttl uint32) Record {
	return Record{
		Name:  NormalizeName(name),
		Type:  TypePTR,
		Class: ClassIN,
		TTL:   ttl,
		Data:  mustEncodeName(target),
	}
}

// RecordNS constructs an NS resource record. Panics if host is not a valid DNS
// domain name.
func RecordNS(name, host string, ttl uint32) Record {
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeNS,
		Class: ClassIN,
		TTL:   ttl,
		Data:  mustEncodeName(host),
	}
}

// RecordTXT constructs a TXT resource record containing one or more character
// strings (each <= 255 bytes per RFC 1035 §3.3.14). Calling RecordTXT with no
// txts arguments encodes a single empty character string. Panics if a string
// exceeds 255 bytes.
func RecordTXT(name string, ttl uint32, txts ...string) Record {
	if len(txts) == 0 {
		txts = []string{""}
	}
	var buf []byte
	for _, s := range txts {
		if len(s) > 255 {
			panic(fmt.Sprintf("dnstest: TXT string length %d exceeds 255", len(s)))
		}
		buf = append(buf, byte(len(s)))
		buf = append(buf, s...)
	}
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeTXT,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buf,
	}
}

// RecordMX constructs an MX resource record. Panics if exchange is not a valid
// DNS domain name.
func RecordMX(name, exchange string, preference uint16, ttl uint32) Record {
	target := mustEncodeName(exchange)
	buf := make([]byte, 2+len(target))
	binary.BigEndian.PutUint16(buf[0:2], preference)
	copy(buf[2:], target)
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeMX,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buf,
	}
}

// SRV is the data of an SRV resource record (RFC 2782).
type SRV struct {
	Target   string
	Priority uint16
	Weight   uint16
	Port     uint16
}

// RecordSRV constructs an SRV resource record (RFC 2782). Panics if srv.Target
// is not a valid DNS domain name.
func RecordSRV(name string, srv SRV, ttl uint32) Record {
	encodedTarget := mustEncodeName(srv.Target)
	buf := make([]byte, 6+len(encodedTarget))
	binary.BigEndian.PutUint16(buf[0:2], srv.Priority)
	binary.BigEndian.PutUint16(buf[2:4], srv.Weight)
	binary.BigEndian.PutUint16(buf[4:6], srv.Port)
	copy(buf[6:], encodedTarget)
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeSRV,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buf,
	}
}

// SOA is the data of an SOA resource record (RFC 1035 §3.3.13). Refresh, Retry,
// Expire, and Minimum are in seconds.
type SOA struct {
	MName   string // primary name server
	RName   string // mailbox of the zone's administrator, as a domain name
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minimum uint32 // negative-caching TTL (RFC 2308)
}

// RecordSOA constructs an SOA resource record (RFC 1035 §3.3.13). Panics if
// soa.MName or soa.RName is not a valid DNS domain name.
func RecordSOA(name string, soa SOA, ttl uint32) Record {
	encM := mustEncodeName(soa.MName)
	encR := mustEncodeName(soa.RName)
	buf := make([]byte, len(encM)+len(encR)+20)
	off := copy(buf, encM)
	off += copy(buf[off:], encR)
	binary.BigEndian.PutUint32(buf[off:off+4], soa.Serial)
	binary.BigEndian.PutUint32(buf[off+4:off+8], soa.Refresh)
	binary.BigEndian.PutUint32(buf[off+8:off+12], soa.Retry)
	binary.BigEndian.PutUint32(buf[off+12:off+16], soa.Expire)
	binary.BigEndian.PutUint32(buf[off+16:off+20], soa.Minimum)
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeSOA,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buf,
	}
}

// CAAFlagIssuerCritical is the RFC 8659 §4.1 issuer-critical flag bit.
const CAAFlagIssuerCritical uint8 = 0x80

// RecordCAA constructs a CAA resource record (RFC 8659). Panics if tag is not
// 1..255 ASCII letters or digits.
func RecordCAA(name string, flags uint8, tag, value string, ttl uint32) Record {
	if len(tag) == 0 || len(tag) > 255 {
		panic(fmt.Sprintf("dnstest: invalid CAA tag length %d", len(tag)))
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			panic(fmt.Sprintf("dnstest: invalid CAA tag %q", tag))
		}
	}
	buf := make([]byte, 2+len(tag)+len(value))
	buf[0] = flags
	buf[1] = byte(len(tag))
	copy(buf[2:], tag)
	copy(buf[2+len(tag):], value)
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeCAA,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buf,
	}
}

// SvcParamKey identifies an RFC 9460 SVCB/HTTPS service parameter key.
type SvcParamKey uint16

const (
	SvcParamMandatory     SvcParamKey = 0
	SvcParamALPN          SvcParamKey = 1
	SvcParamNoDefaultALPN SvcParamKey = 2
	SvcParamPort          SvcParamKey = 3
	SvcParamIPv4Hint      SvcParamKey = 4
	SvcParamECH           SvcParamKey = 5
	SvcParamIPv6Hint      SvcParamKey = 6
)

// SvcParam represents one RFC 9460 service parameter key-value pair.
type SvcParam struct {
	Key   SvcParamKey
	Value []byte
}

// SvcMandatory constructs a "mandatory" SvcParam (key 0, RFC 9460 §8).
// Keys are sorted into strictly ascending wire order; panics on empty keys,
// key 0, or duplicates.
func SvcMandatory(keys ...SvcParamKey) SvcParam {
	if len(keys) == 0 {
		panic("dnstest: SvcMandatory requires at least one key")
	}
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	buf := make([]byte, 2*len(sorted))
	for i, k := range sorted {
		if k == SvcParamMandatory {
			panic("dnstest: SvcMandatory cannot include key 0")
		}
		if i > 0 && k == sorted[i-1] {
			panic(fmt.Sprintf("dnstest: duplicate SvcMandatory key %d", k))
		}
		binary.BigEndian.PutUint16(buf[2*i:2*i+2], uint16(k))
	}
	return SvcParam{Key: SvcParamMandatory, Value: buf}
}

// SvcALPN constructs an "alpn" SvcParam (key 1, RFC 9460 §7.1.1). Panics if
// protos is empty or any protocol ID is empty or exceeds 255 bytes.
func SvcALPN(protos ...string) SvcParam {
	if len(protos) == 0 {
		panic("dnstest: SvcALPN requires at least one protocol")
	}
	var buf []byte
	for _, p := range protos {
		if len(p) == 0 || len(p) > 255 {
			panic(fmt.Sprintf("dnstest: invalid ALPN protocol length %d", len(p)))
		}
		buf = append(buf, byte(len(p)))
		buf = append(buf, p...)
	}
	return SvcParam{Key: SvcParamALPN, Value: buf}
}

// SvcNoDefaultALPN constructs a "no-default-alpn" SvcParam (key 2, RFC 9460
// §7.1.1). The record must also have an "alpn" SvcParam ([SvcALPN]).
func SvcNoDefaultALPN() SvcParam {
	return SvcParam{Key: SvcParamNoDefaultALPN}
}

// SvcPort constructs a "port" SvcParam (key 3, RFC 9460 §7.2).
func SvcPort(port uint16) SvcParam {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], port)
	return SvcParam{Key: SvcParamPort, Value: buf[:]}
}

// SvcIPv4Hint constructs an "ipv4hint" SvcParam (key 4, RFC 9460 §7.3).
// Panics if ips is empty or contains a non-IPv4 address.
func SvcIPv4Hint(ips ...string) SvcParam {
	if len(ips) == 0 {
		panic("dnstest: SvcIPv4Hint requires at least one IPv4 address")
	}
	buf := make([]byte, 0, 4*len(ips))
	for _, s := range ips {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is4() {
			panic(fmt.Sprintf("dnstest: invalid IPv4 hint %q", s))
		}
		a4 := addr.As4()
		buf = append(buf, a4[:]...)
	}
	return SvcParam{Key: SvcParamIPv4Hint, Value: buf}
}

// SvcECH constructs an "ech" SvcParam (key 5, RFC 9460 §9).
func SvcECH(config []byte) SvcParam {
	return SvcParam{Key: SvcParamECH, Value: bytes.Clone(config)}
}

// SvcIPv6Hint constructs an "ipv6hint" SvcParam (key 6, RFC 9460 §7.3).
// IPv4-mapped IPv6 addresses are allowed. Panics if ips is empty or contains
// a non-IPv6 address or an IPv6 address with a zone ID.
func SvcIPv6Hint(ips ...string) SvcParam {
	if len(ips) == 0 {
		panic("dnstest: SvcIPv6Hint requires at least one IPv6 address")
	}
	buf := make([]byte, 0, 16*len(ips))
	for _, s := range ips {
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			panic(fmt.Sprintf("dnstest: invalid IPv6 hint %q", s))
		}
		a16 := addr.As16()
		buf = append(buf, a16[:]...)
	}
	return SvcParam{Key: SvcParamIPv6Hint, Value: buf}
}

func buildSVCBRData(priority uint16, target string, params []SvcParam) []byte {
	if priority == 0 && len(params) > 0 {
		panic("dnstest: AliasMode SVCB/HTTPS record (priority 0) must not carry SvcParams")
	}
	encTarget := mustEncodeName(target)
	sorted := slices.Clone(params)
	slices.SortFunc(sorted, func(a, b SvcParam) int {
		return int(a.Key) - int(b.Key)
	})
	total := 2 + len(encTarget)
	present := make(map[SvcParamKey]bool, len(sorted))
	var mandatoryVal []byte
	hasMandatory := false
	for i, p := range sorted {
		if i > 0 && p.Key == sorted[i-1].Key {
			panic(fmt.Sprintf("dnstest: duplicate SvcParamKey %d", p.Key))
		}
		if len(p.Value) > 0xFFFF {
			panic(fmt.Sprintf("dnstest: SvcParamKey %d value exceeds 65535 bytes", p.Key))
		}
		present[p.Key] = true
		if p.Key == SvcParamMandatory {
			mandatoryVal = p.Value
			hasMandatory = true
		}
		total += 4 + len(p.Value)
	}
	if hasMandatory {
		if len(mandatoryVal) == 0 || len(mandatoryVal)%2 != 0 {
			panic(fmt.Sprintf("dnstest: invalid SvcParamMandatory length %d", len(mandatoryVal)))
		}
		var prev SvcParamKey
		for off := 0; off < len(mandatoryVal); off += 2 {
			mk := SvcParamKey(binary.BigEndian.Uint16(mandatoryVal[off : off+2]))
			if mk == SvcParamMandatory {
				panic("dnstest: SvcParamMandatory cannot include key 0")
			}
			if off > 0 && mk <= prev {
				panic(fmt.Sprintf("dnstest: SvcParamMandatory keys not strictly ascending (%d after %d)", mk, prev))
			}
			if !present[mk] {
				panic(fmt.Sprintf("dnstest: mandatory SvcParamKey %d is missing from params", mk))
			}
			prev = mk
		}
	}
	if present[SvcParamNoDefaultALPN] && !present[SvcParamALPN] {
		panic("dnstest: SvcParamNoDefaultALPN requires SvcParamALPN")
	}
	buf := make([]byte, 0, total)
	buf = binary.BigEndian.AppendUint16(buf, priority)
	buf = append(buf, encTarget...)
	for _, p := range sorted {
		buf = binary.BigEndian.AppendUint16(buf, uint16(p.Key))
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(p.Value)))
		buf = append(buf, p.Value...)
	}
	return buf
}

// RecordSVCB constructs an SVCB resource record (RFC 9460). Parameters are
// automatically sorted by SvcParamKey into strictly ascending wire order.
//
// Panics if target is not a valid DNS domain name or on SvcParams that a
// server should not publish: any SvcParam in AliasMode (priority 0), duplicate
// keys, a mandatory key that is missing, or no-default-alpn without alpn. To
// test how a client handles such a record, build a [Record] with [TypeSVCB] or
// [TypeHTTPS] and the RDATA in Data.
func RecordSVCB(name string, priority uint16, target string, ttl uint32, params ...SvcParam) Record {
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeSVCB,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buildSVCBRData(priority, target, params),
	}
}

// RecordHTTPS constructs an HTTPS service-binding resource record (RFC 9460).
// Parameters are automatically sorted by SvcParamKey into strictly ascending
// wire order. Panics if target is not a valid DNS domain name or on the same
// SvcParams as [RecordSVCB].
func RecordHTTPS(name string, priority uint16, target string, ttl uint32, params ...SvcParam) Record {
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeHTTPS,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buildSVCBRData(priority, target, params),
	}
}

func makeOPTRecord(udpSize uint16) Record {
	if udpSize < defaultUDPSize {
		udpSize = defaultUDPSize
	}
	return Record{
		Name:  ".",
		Type:  TypeOPT,
		Class: Class(udpSize),
		TTL:   0,
		Data:  nil,
	}
}

func mustEncodeName(name string) []byte {
	b, err := encodeName(name)
	if err != nil {
		panic(fmt.Sprintf("dnstest: invalid domain name %q: %v", name, err))
	}
	return b
}

// needsNameEscape reports whether the canonical spelling of name can differ from
// name by more than case and the trailing dot.
func needsNameEscape(name string) bool {
	for i := 0; i < len(name); i++ {
		if c := name[i]; c == '\\' || c <= ' ' || c >= 0x7f {
			return true
		}
	}
	return false
}

func needsLabelEscape(raw []byte) bool {
	for _, c := range raw {
		if c == '.' || c == '\\' || c <= ' ' || c >= 0x7f {
			return true
		}
	}
	return false
}

func escapeLabel(raw []byte) string {
	if !needsLabelEscape(raw) {
		return string(raw)
	}
	var b strings.Builder
	b.Grow(len(raw) + 4)
	for _, c := range raw {
		switch {
		case c == '.' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c <= ' ' || c >= 0x7f:
			b.WriteByte('\\')
			b.WriteByte('0' + c/100)
			b.WriteByte('0' + (c/10)%10)
			b.WriteByte('0' + c%10)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func encodeName(name string) ([]byte, error) {
	name = trimUnescapedSpace(name)
	if name == "" || name == "." {
		return []byte{0}, nil
	}
	if hasUnescapedTrailingDot(name) {
		name = name[:len(name)-1]
	}
	if len(name) == 0 {
		return nil, ErrInvalidName
	}
	var out []byte
	var label [maxLabelLen]byte
	labelLen := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '.' {
			if labelLen == 0 {
				return nil, ErrInvalidName
			}
			out = append(out, byte(labelLen))
			out = append(out, label[:labelLen]...)
			labelLen = 0
			if i == len(name)-1 {
				return nil, ErrInvalidName
			}
			continue
		}
		var decoded byte
		if c == '\\' {
			if i+1 >= len(name) {
				return nil, ErrInvalidName
			}
			next := name[i+1]
			if next >= '0' && next <= '9' {
				if i+3 >= len(name) {
					return nil, ErrInvalidName
				}
				d1, d2, d3 := name[i+1], name[i+2], name[i+3]
				if d2 < '0' || d2 > '9' || d3 < '0' || d3 > '9' {
					return nil, ErrInvalidName
				}
				val := int(d1-'0')*100 + int(d2-'0')*10 + int(d3-'0')
				if val > 255 {
					return nil, ErrInvalidName
				}
				decoded = byte(val)
				i += 3
			} else {
				decoded = next
				i++
			}
		} else {
			decoded = c
		}
		if labelLen >= maxLabelLen {
			return nil, ErrInvalidName
		}
		label[labelLen] = decoded
		labelLen++
	}
	if labelLen == 0 {
		return nil, ErrInvalidName
	}
	out = append(out, byte(labelLen))
	out = append(out, label[:labelLen]...)
	out = append(out, 0)
	if len(out) > maxNameWireLen {
		return nil, ErrInvalidName
	}
	return out, nil
}

func decodeName(wire []byte, off int) (string, int, error) {
	return decodeNameBounded(wire, off, len(wire))
}

func decodeNameBounded(wire []byte, off, bound int) (string, int, error) {
	if bound > len(wire) {
		bound = len(wire)
	}
	if off < 0 || off >= bound {
		return "", 0, ErrTruncatedPacket
	}
	var labels []string
	cur := off
	segStart := off // where the labels being read began
	limit := bound
	endOff := -1
	jumps := 0
	totalWire := 0

	for {
		if cur >= limit {
			return "", 0, ErrTruncatedPacket
		}
		b := wire[cur]
		switch b & 0xC0 {
		case 0x00:
			if b == 0 {
				totalWire++
				if totalWire > maxNameWireLen {
					return "", 0, ErrInvalidName
				}
				if endOff < 0 {
					endOff = cur + 1
				}
				if len(labels) == 0 {
					return ".", endOff, nil
				}
				return strings.Join(labels, ".") + ".", endOff, nil
			}
			l := int(b)
			if cur+1+l > limit {
				return "", 0, ErrTruncatedPacket
			}
			totalWire += 1 + l
			if totalWire > maxNameWireLen {
				return "", 0, ErrInvalidName
			}
			labels = append(labels, escapeLabel(wire[cur+1:cur+1+l]))
			cur += 1 + l

		case 0xC0:
			if cur+1 >= limit {
				return "", 0, ErrTruncatedPacket
			}
			ptr := int(binary.BigEndian.Uint16(wire[cur:cur+2]) & 0x3FFF)
			if ptr < dnsHeaderSize || ptr >= len(wire) {
				return "", 0, ErrInvalidName
			}
			if endOff < 0 {
				endOff = cur + 2
			}
			if ptr >= segStart {
				return "", 0, ErrPointerLoop
			}
			jumps++
			if jumps > maxPointerJumps {
				return "", 0, ErrPointerLoop
			}
			cur = ptr
			segStart = ptr
			limit = len(wire)

		default:
			// Reserved label type bits (01 or 10).
			return "", 0, ErrInvalidName
		}
	}
}

func decodeUncompressedNameBounded(wire []byte, off, bound int) (string, int, error) {
	if bound > len(wire) {
		bound = len(wire)
	}
	if off < 0 || off >= bound {
		return "", 0, ErrTruncatedPacket
	}
	var labels []string
	cur := off
	totalWire := 0
	for {
		if cur >= bound {
			return "", 0, ErrTruncatedPacket
		}
		b := wire[cur]
		if b&0xC0 != 0 {
			return "", 0, ErrInvalidName
		}
		if b == 0 {
			totalWire++
			if totalWire > maxNameWireLen {
				return "", 0, ErrInvalidName
			}
			if len(labels) == 0 {
				return ".", cur + 1, nil
			}
			return strings.Join(labels, ".") + ".", cur + 1, nil
		}
		l := int(b)
		if cur+1+l > bound {
			return "", 0, ErrTruncatedPacket
		}
		totalWire += 1 + l
		if totalWire > maxNameWireLen {
			return "", 0, ErrInvalidName
		}
		labels = append(labels, escapeLabel(wire[cur+1:cur+1+l]))
		cur += 1 + l
	}
}

// ParseMessage decodes a DNS wire message (without TCP 2-byte length prefix).
func ParseMessage(wire []byte) (Message, error) {
	if len(wire) < dnsHeaderSize {
		return Message{}, ErrTruncatedPacket
	}
	flags := binary.BigEndian.Uint16(wire[2:4])
	msg := Message{
		Header: Header{
			ID:                 binary.BigEndian.Uint16(wire[0:2]),
			Response:           flags&(1<<15) != 0,
			Opcode:             Opcode((flags >> 11) & 0x0F),
			Authoritative:      flags&(1<<10) != 0,
			Truncated:          flags&(1<<9) != 0,
			RecursionDesired:   flags&(1<<8) != 0,
			RecursionAvailable: flags&(1<<7) != 0,
			Zero:               flags&(1<<6) != 0,
			AuthenticatedData:  flags&(1<<5) != 0,
			CheckingDisabled:   flags&(1<<4) != 0,
			RCode:              RCode(flags & 0x0F),
		},
	}

	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))
	arCount := int(binary.BigEndian.Uint16(wire[10:12]))

	off := dnsHeaderSize
	if qdCount > 0 {
		// Each question requires at least 5 bytes (1-byte root + 2 type + 2 class).
		if qdCount > (len(wire)-off)/5 {
			return Message{}, ErrTruncatedPacket
		}
		msg.Questions = make([]Question, 0, qdCount)
		for range qdCount {
			name, nextOff, err := decodeName(wire, off)
			if err != nil {
				return Message{}, err
			}
			if nextOff+4 > len(wire) {
				return Message{}, ErrTruncatedPacket
			}
			msg.Questions = append(msg.Questions, Question{
				Name:  name,
				Type:  Type(binary.BigEndian.Uint16(wire[nextOff : nextOff+2])),
				Class: Class(binary.BigEndian.Uint16(wire[nextOff+2 : nextOff+4])),
			})
			off = nextOff + 4
		}
	}

	var err error
	if msg.Answers, off, err = parseRecords(wire, off, anCount); err != nil {
		return Message{}, err
	}
	if msg.Authorities, off, err = parseRecords(wire, off, nsCount); err != nil {
		return Message{}, err
	}
	if msg.Additionals, _, err = parseRecords(wire, off, arCount); err != nil {
		return Message{}, err
	}

	for _, r := range msg.Additionals {
		if r.Type == TypeOPT {
			msg.EDNS = true
			udp := uint16(r.Class)
			if udp < defaultUDPSize {
				udp = defaultUDPSize
			}
			msg.UDPSize = udp
			if rc := r.TTL>>24<<4 | uint32(msg.Header.RCode); rc <= 0xFF {
				msg.Header.RCode = RCode(rc)
			}
			break
		}
	}
	return msg, nil
}

func expandRData(wire []byte, rrType Type, dataStart, dataEnd int) ([]byte, error) {
	switch rrType {
	case TypeNS, TypeCNAME, TypePTR:
		target, nextOff, err := decodeNameBounded(wire, dataStart, dataEnd)
		if err != nil {
			return nil, err
		}
		if nextOff != dataEnd {
			return nil, ErrInvalidName
		}
		return encodeName(target)

	case TypeMX, TypeSRV:
		// RFC 2782 forbids a compressed SRV target, but RFC 3597 §4 tells
		// receivers to expand one.
		fixed := 2
		if rrType == TypeSRV {
			fixed = 6
		}
		if dataEnd-dataStart < fixed+1 {
			return nil, ErrTruncatedPacket
		}
		target, nextOff, err := decodeNameBounded(wire, dataStart+fixed, dataEnd)
		if err != nil {
			return nil, err
		}
		if nextOff != dataEnd {
			return nil, ErrInvalidName
		}
		enc, err := encodeName(target)
		if err != nil {
			return nil, err
		}
		return append(bytes.Clone(wire[dataStart:dataStart+fixed]), enc...), nil

	case TypeSOA:
		mname, off1, err := decodeNameBounded(wire, dataStart, dataEnd)
		if err != nil {
			return nil, err
		}
		rname, off2, err := decodeNameBounded(wire, off1, dataEnd)
		if err != nil {
			return nil, err
		}
		if off2+20 > dataEnd {
			return nil, ErrTruncatedPacket
		}
		if off2+20 != dataEnd {
			return nil, ErrInvalidName
		}
		encM, err := encodeName(mname)
		if err != nil {
			return nil, err
		}
		encR, err := encodeName(rname)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(encM)+len(encR)+20)
		pos := copy(out, encM)
		pos += copy(out[pos:], encR)
		copy(out[pos:], wire[off2:dataEnd])
		return out, nil

	case TypeCAA:
		if dataEnd-dataStart < 2 {
			return nil, ErrTruncatedPacket
		}
		tagLen := int(wire[dataStart+1])
		if tagLen == 0 {
			return nil, errors.New("dnstest: empty CAA tag")
		}
		if dataStart+2+tagLen > dataEnd {
			return nil, ErrTruncatedPacket
		}
		return bytes.Clone(wire[dataStart:dataEnd]), nil

	case TypeSVCB, TypeHTTPS:
		if dataEnd-dataStart < 3 {
			return nil, ErrTruncatedPacket
		}
		// RFC 9460 §2.2: TargetName is an uncompressed domain name.
		_, nextOff, err := decodeUncompressedNameBounded(wire, dataStart+2, dataEnd)
		if err != nil {
			return nil, err
		}
		pos := nextOff
		prevKey := -1
		for pos < dataEnd {
			if pos+4 > dataEnd {
				return nil, ErrTruncatedPacket
			}
			key := int(binary.BigEndian.Uint16(wire[pos : pos+2]))
			if key <= prevKey {
				return nil, errors.New("dnstest: SvcParamKeys not in strictly increasing order")
			}
			prevKey = key
			vLen := int(binary.BigEndian.Uint16(wire[pos+2 : pos+4]))
			pos += 4
			if pos+vLen > dataEnd {
				return nil, ErrTruncatedPacket
			}
			pos += vLen
		}
		return bytes.Clone(wire[dataStart:dataEnd]), nil

	default:
		return bytes.Clone(wire[dataStart:dataEnd]), nil
	}
}

func parseRecords(wire []byte, off, count int) ([]Record, int, error) {
	if count == 0 {
		return nil, off, nil
	}
	// Each RR requires at least 11 bytes (1-byte root + 2 type + 2 class + 4 ttl + 2 rdlen).
	if count > (len(wire)-off)/11 {
		return nil, 0, ErrTruncatedPacket
	}
	out := make([]Record, 0, count)
	for range count {
		name, nextOff, err := decodeName(wire, off)
		if err != nil {
			return nil, 0, err
		}
		if nextOff+10 > len(wire) {
			return nil, 0, ErrTruncatedPacket
		}
		rrType := Type(binary.BigEndian.Uint16(wire[nextOff : nextOff+2]))
		rrClass := Class(binary.BigEndian.Uint16(wire[nextOff+2 : nextOff+4]))
		ttl := binary.BigEndian.Uint32(wire[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(wire[nextOff+8 : nextOff+10]))
		dataStart := nextOff + 10
		dataEnd := dataStart + rdLen
		if dataEnd > len(wire) {
			return nil, 0, ErrTruncatedPacket
		}
		rdata, err := expandRData(wire, rrType, dataStart, dataEnd)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, Record{
			Name:  name,
			Type:  rrType,
			Class: rrClass,
			TTL:   ttl,
			Data:  rdata,
		})
		off = dataEnd
	}
	return out, off, nil
}

// MarshalBinary encodes msg to DNS wire format, without the 2-byte length prefix
// used over TCP. It implements [encoding.BinaryMarshaler]. An [RCode] above 15
// needs an EDNS0 OPT record in Additionals. Message.EDNS and Message.UDPSize are
// ignored by MarshalBinary unless a [TypeOPT] record is present in Additionals.
// MarshalBinary does not enforce the 65535-byte stream message limit and may
// produce wire messages larger than 65535 bytes, which TCP, DoT, and DoH
// transports reject.
func (msg Message) MarshalBinary() ([]byte, error) {
	if len(msg.Questions) > 0xFFFF || len(msg.Answers) > 0xFFFF ||
		len(msg.Authorities) > 0xFFFF || len(msg.Additionals) > 0xFFFF {
		return nil, errors.New("dnstest: DNS section count exceeds uint16")
	}
	if i := slices.IndexFunc(msg.Additionals, func(r Record) bool { return r.Type == TypeOPT }); i >= 0 {
		optUpper := msg.Additionals[i].TTL >> 24
		if msg.Header.RCode > 0x0F || optUpper <= 0x0F {
			wantUpper := uint32(msg.Header.RCode>>4) << 24
			if msg.Additionals[i].TTL&0xFF000000 != wantUpper {
				msg.Additionals = slices.Clone(msg.Additionals)
				opt := &msg.Additionals[i]
				opt.TTL = (opt.TTL & 0x00FFFFFF) | wantUpper
			}
		}
	} else if msg.Header.RCode > 0x0F {
		return nil, fmt.Errorf("dnstest: extended RCode %d requires an EDNS0 OPT record", msg.Header.RCode)
	}
	buf := make([]byte, dnsHeaderSize, 64)
	binary.BigEndian.PutUint16(buf[0:2], msg.Header.ID)

	var flags uint16
	if msg.Header.Response {
		flags |= 1 << 15
	}
	flags |= uint16(msg.Header.Opcode&0x0F) << 11
	if msg.Header.Authoritative {
		flags |= 1 << 10
	}
	if msg.Header.Truncated {
		flags |= 1 << 9
	}
	if msg.Header.RecursionDesired {
		flags |= 1 << 8
	}
	if msg.Header.RecursionAvailable {
		flags |= 1 << 7
	}
	if msg.Header.Zero {
		flags |= 1 << 6
	}
	if msg.Header.AuthenticatedData {
		flags |= 1 << 5
	}
	if msg.Header.CheckingDisabled {
		flags |= 1 << 4
	}
	flags |= uint16(msg.Header.RCode & 0x0F)
	binary.BigEndian.PutUint16(buf[2:4], flags)

	binary.BigEndian.PutUint16(buf[4:6], uint16(len(msg.Questions)))
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(msg.Answers)))
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(msg.Authorities)))
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(msg.Additionals)))

	for _, q := range msg.Questions {
		enc, err := encodeName(q.Name)
		if err != nil {
			return nil, err
		}
		buf = append(buf, enc...)
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Class))
	}

	var err error
	if buf, err = appendRecords(buf, msg.Answers); err != nil {
		return nil, err
	}
	if buf, err = appendRecords(buf, msg.Authorities); err != nil {
		return nil, err
	}
	if buf, err = appendRecords(buf, msg.Additionals); err != nil {
		return nil, err
	}
	return buf, nil
}

func appendRecords(buf []byte, recs []Record) ([]byte, error) {
	for _, r := range recs {
		enc, err := encodeName(r.Name)
		if err != nil {
			return nil, err
		}
		if len(r.Data) > 0xFFFF {
			return nil, errors.New("dnstest: RDATA exceeds 65535 bytes")
		}
		buf = append(buf, enc...)
		buf = binary.BigEndian.AppendUint16(buf, uint16(r.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(r.Class))
		buf = binary.BigEndian.AppendUint32(buf, r.TTL)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(r.Data)))
		buf = append(buf, r.Data...)
	}
	return buf, nil
}

func marshalWithLimit(msg Message, maxBytes int) ([]byte, bool, error) {
	wire, err := msg.MarshalBinary()
	if err != nil {
		return nil, false, err
	}
	if maxBytes <= 0 || len(wire) <= maxBytes {
		return wire, msg.Header.Truncated, nil
	}
	// Truncate per RFC 1035 §4.2.2 / RFC 2181 §9: set TC=1 and drop
	// answer/authority/non-OPT additional sections so the client retries on TCP.
	trunc := msg
	trunc.Header.Truncated = true
	trunc.Answers = nil
	trunc.Authorities = nil
	var opts []Record
	for _, a := range msg.Additionals {
		if a.Type == TypeOPT {
			opts = append(opts, a)
		}
	}
	trunc.Additionals = opts
	wire, err = trunc.MarshalBinary()
	if err != nil {
		return nil, true, err
	}
	if len(wire) > maxBytes && len(trunc.Additionals) > 0 {
		stripped := false
		for i := range trunc.Additionals {
			if len(trunc.Additionals[i].Data) > 0 {
				trunc.Additionals[i].Data = nil
				stripped = true
			}
		}
		if stripped {
			wire, err = trunc.MarshalBinary()
			if err != nil {
				return nil, true, err
			}
		}
	}
	return wire, true, nil
}

func cloneRecord(r Record) Record {
	r.Data = bytes.Clone(r.Data)
	return r
}

func cloneRecords(recs []Record) []Record {
	if len(recs) == 0 {
		return nil
	}
	out := make([]Record, len(recs))
	for i, r := range recs {
		out[i] = cloneRecord(r)
	}
	return out
}

func cloneMessage(m Message) Message {
	out := m
	if len(m.Questions) > 0 {
		out.Questions = make([]Question, len(m.Questions))
		copy(out.Questions, m.Questions)
	}
	out.Answers = cloneRecords(m.Answers)
	out.Authorities = cloneRecords(m.Authorities)
	out.Additionals = cloneRecords(m.Additionals)
	return out
}
