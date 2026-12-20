package dnstest

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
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
	TypeANY   Type = 255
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

// RCode is a DNS 4-bit response code (RFC 1035 §4.1.1).
type RCode uint8

const (
	RCodeNoError  RCode = 0
	RCodeFormErr  RCode = 1
	RCodeServFail RCode = 2
	RCodeNXDomain RCode = 3
	RCodeNotImp   RCode = 4
	RCodeRefused  RCode = 5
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
	ErrPointerLoop     = errors.New("dnstest: DNS name compression pointer loop")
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
func NormalizeName(name string) string {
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

// RecordAAAA constructs an AAAA resource record from an IPv6 address string.
// Panics if ip is not a valid IPv6 address.
func RecordAAAA(name, ip string, ttl uint32) Record {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is6() {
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

// RecordCNAME constructs a CNAME resource record.
func RecordCNAME(name, target string, ttl uint32) Record {
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeCNAME,
		Class: ClassIN,
		TTL:   ttl,
		Data:  mustEncodeName(target),
	}
}

// RecordPTR constructs a PTR resource record.
func RecordPTR(name, target string, ttl uint32) Record {
	return Record{
		Name:  NormalizeName(name),
		Type:  TypePTR,
		Class: ClassIN,
		TTL:   ttl,
		Data:  mustEncodeName(target),
	}
}

// RecordNS constructs an NS resource record.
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
// strings (each <= 255 bytes per RFC 1035 §3.3.14). Panics if a string exceeds
// 255 bytes.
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

// RecordMX constructs an MX resource record.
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

// RecordSRV constructs an SRV resource record (RFC 2782).
func RecordSRV(name, target string, priority, weight, port uint16, ttl uint32) Record {
	encodedTarget := mustEncodeName(target)
	buf := make([]byte, 6+len(encodedTarget))
	binary.BigEndian.PutUint16(buf[0:2], priority)
	binary.BigEndian.PutUint16(buf[2:4], weight)
	binary.BigEndian.PutUint16(buf[4:6], port)
	copy(buf[6:], encodedTarget)
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeSRV,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buf,
	}
}

// RecordSOA constructs an SOA resource record (RFC 1035 §3.3.13).
func RecordSOA(name, mname, rname string, serial, refresh, retry, expire, minTTL, ttl uint32) Record {
	encM := mustEncodeName(mname)
	encR := mustEncodeName(rname)
	buf := make([]byte, len(encM)+len(encR)+20)
	off := copy(buf, encM)
	off += copy(buf[off:], encR)
	binary.BigEndian.PutUint32(buf[off:off+4], serial)
	binary.BigEndian.PutUint32(buf[off+4:off+8], refresh)
	binary.BigEndian.PutUint32(buf[off+8:off+12], retry)
	binary.BigEndian.PutUint32(buf[off+12:off+16], expire)
	binary.BigEndian.PutUint32(buf[off+16:off+20], minTTL)
	return Record{
		Name:  NormalizeName(name),
		Type:  TypeSOA,
		Class: ClassIN,
		TTL:   ttl,
		Data:  buf,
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
			if ptr >= len(wire) {
				return "", 0, ErrInvalidName
			}
			if endOff < 0 {
				endOff = cur + 2
			}
			jumps++
			if jumps > maxPointerJumps {
				return "", 0, ErrPointerLoop
			}
			cur = ptr
			limit = len(wire)

		default:
			// Reserved label type bits (01 or 10).
			return "", 0, ErrInvalidName
		}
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
	if msg.Additionals, off, err = parseRecords(wire, off, arCount); err != nil {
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

	case TypeMX:
		if dataEnd-dataStart < 3 {
			return nil, ErrTruncatedPacket
		}
		exchange, nextOff, err := decodeNameBounded(wire, dataStart+2, dataEnd)
		if err != nil {
			return nil, err
		}
		if nextOff != dataEnd {
			return nil, ErrInvalidName
		}
		enc, err := encodeName(exchange)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 2+len(enc))
		copy(out[0:2], wire[dataStart:dataStart+2])
		copy(out[2:], enc)
		return out, nil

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

// MarshalMessage encodes msg to DNS wire format (without TCP 2-byte length prefix).
func MarshalMessage(msg Message) ([]byte, error) {
	if len(msg.Questions) > 0xFFFF || len(msg.Answers) > 0xFFFF ||
		len(msg.Authorities) > 0xFFFF || len(msg.Additionals) > 0xFFFF {
		return nil, errors.New("dnstest: DNS section count exceeds uint16")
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
	wire, err := MarshalMessage(msg)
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
	wire, err = MarshalMessage(trunc)
	if err != nil {
		return nil, true, err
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
