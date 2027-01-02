package radiustest

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// HeaderSize is the fixed 20-byte RFC 2865 RADIUS packet header size.
	HeaderSize = 20
	// MaxPacketLength is the maximum RFC 2865 RADIUS packet length in bytes.
	MaxPacketLength = 4096
	// DefaultRadSecSecret is the fixed shared secret defined by RFC 6614 §2.3
	// for RADIUS over TLS (RadSec) connections.
	DefaultRadSecSecret = "radsec"
	// VendorMicrosoft is the IANA Private Enterprise Number for Microsoft (RFC 2548).
	VendorMicrosoft uint32 = 311

	maxAttrValueLen = 253
	maxPasswordLen  = 128
)

var (
	// ErrPacketTooShort is returned when a RADIUS datagram is shorter than HeaderSize.
	ErrPacketTooShort = errors.New("radiustest: packet shorter than 20-byte RADIUS header")
	// ErrInvalidLength is returned when the header Length is outside [20, 4096] or exceeds the datagram.
	ErrInvalidLength = errors.New("radiustest: invalid RADIUS packet length")
	// ErrInvalidAttribute is returned when an attribute is truncated or exceeds wire limits.
	ErrInvalidAttribute = errors.New("radiustest: invalid RADIUS attribute")
	// ErrBadAuthenticator is returned when an Accounting, Disconnect, or CoA Request Authenticator fails MD5 verification.
	ErrBadAuthenticator = errors.New("radiustest: invalid request authenticator")
	// ErrBadMessageAuthenticator is returned when Message-Authenticator is malformed, duplicated, or fails HMAC-MD5 verification.
	ErrBadMessageAuthenticator = errors.New("radiustest: invalid Message-Authenticator")
	// ErrPacketTooLong is returned when marshaling a packet larger than MaxPacketLength.
	ErrPacketTooLong = errors.New("radiustest: packet exceeds 4096-byte maximum length")
	// ErrInvalidPassword is returned when a User-Password value fails RFC 2865 §5.2 length checks.
	ErrInvalidPassword = errors.New("radiustest: invalid User-Password")
)

// Code is the 1-byte RADIUS packet type code (RFC 2865, RFC 5176, RFC 5997).
type Code uint8

const (
	CodeAccessRequest      Code = 1
	CodeAccessAccept       Code = 2
	CodeAccessReject       Code = 3
	CodeAccountingRequest  Code = 4
	CodeAccountingResponse Code = 5
	CodeAccessChallenge    Code = 11
	CodeStatusServer       Code = 12
	CodeDisconnectRequest  Code = 40
	CodeDisconnectACK      Code = 41
	CodeDisconnectNAK      Code = 42
	CodeCoARequest         Code = 43
	CodeCoAACK             Code = 44
	CodeCoANAK             Code = 45
)

// String returns the standard RADIUS code name.
func (c Code) String() string {
	switch c {
	case CodeAccessRequest:
		return "Access-Request"
	case CodeAccessAccept:
		return "Access-Accept"
	case CodeAccessReject:
		return "Access-Reject"
	case CodeAccountingRequest:
		return "Accounting-Request"
	case CodeAccountingResponse:
		return "Accounting-Response"
	case CodeAccessChallenge:
		return "Access-Challenge"
	case CodeStatusServer:
		return "Status-Server"
	case CodeDisconnectRequest:
		return "Disconnect-Request"
	case CodeDisconnectACK:
		return "Disconnect-ACK"
	case CodeDisconnectNAK:
		return "Disconnect-NAK"
	case CodeCoARequest:
		return "CoA-Request"
	case CodeCoAACK:
		return "CoA-ACK"
	case CodeCoANAK:
		return "CoA-NAK"
	default:
		return fmt.Sprintf("Code(%d)", uint8(c))
	}
}

func hasComputedRequestAuthenticator(c Code) bool {
	return c == CodeAccountingRequest || c == CodeDisconnectRequest || c == CodeCoARequest
}

// AttrType is the 1-byte RADIUS attribute type code.
type AttrType uint8

const (
	AttrUserName             AttrType = 1
	AttrUserPassword         AttrType = 2
	AttrCHAPPassword         AttrType = 3
	AttrNASIPAddress         AttrType = 4
	AttrNASPort              AttrType = 5
	AttrServiceType          AttrType = 6
	AttrFilterID             AttrType = 11
	AttrReplyMessage         AttrType = 18
	AttrState                AttrType = 24
	AttrClass                AttrType = 25
	AttrVendorSpecific       AttrType = 26
	AttrSessionTimeout       AttrType = 27
	AttrNASIdentifier        AttrType = 32
	AttrProxyState           AttrType = 33
	AttrAcctStatusType       AttrType = 40
	AttrAcctSessionID        AttrType = 44
	AttrEventTimestamp       AttrType = 55
	AttrCHAPChallenge        AttrType = 60
	AttrMessageAuthenticator AttrType = 80
	AttrErrorCause           AttrType = 101
)

// Standard RFC 5176 §3.6 Error-Cause (attribute 101) integer values.
const (
	ErrorCauseResidualSessionContextRemoved  uint32 = 201
	ErrorCauseInvalidEAPPacket               uint32 = 202
	ErrorCauseUnsupportedAttribute           uint32 = 401
	ErrorCauseMissingAttribute               uint32 = 402
	ErrorCauseNASIdentificationMismatch      uint32 = 403
	ErrorCauseInvalidRequest                 uint32 = 404
	ErrorCauseUnsupportedService             uint32 = 405
	ErrorCauseUnsupportedExtension           uint32 = 406
	ErrorCauseInvalidAttributeValue          uint32 = 407
	ErrorCauseAdministrativelyProhibited     uint32 = 501
	ErrorCauseRequestNotRoutable             uint32 = 502
	ErrorCauseSessionContextNotFound         uint32 = 503
	ErrorCauseSessionContextNotRemovable     uint32 = 504
	ErrorCauseOtherProxyProcessingError      uint32 = 505
	ErrorCauseResourcesUnavailable           uint32 = 506
	ErrorCauseRequestInitiated               uint32 = 507
	ErrorCauseMultipleSessionSelectionUnsupp uint32 = 508
)

// Attribute is a RADIUS type-length-value attribute.
type Attribute struct {
	Type  AttrType
	Value []byte
}

// VendorAttribute is a sub-attribute encoded inside an RFC 2865 §5.26
// Vendor-Specific (type 26) attribute.
type VendorAttribute struct {
	Type  uint8
	Value []byte
}

// StringAttr builds an Attribute with UTF-8 string bytes.
func StringAttr(t AttrType, s string) Attribute {
	return Attribute{Type: t, Value: []byte(s)}
}

// Uint32Attr builds an Attribute with a 4-byte big-endian uint32 value.
func Uint32Attr(t AttrType, v uint32) Attribute {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return Attribute{Type: t, Value: b[:]}
}

// IPv4Attr builds an Attribute with a 4-byte IPv4 address.
// Panics if ip is not a valid IPv4 address.
func IPv4Attr(t AttrType, ip netip.Addr) Attribute {
	if !ip.IsValid() || !ip.Is4() {
		panic(fmt.Sprintf("radiustest: IPv4Attr requires a valid IPv4 address, got %v", ip))
	}
	a := ip.As4()
	return Attribute{Type: t, Value: a[:]}
}

// VSA builds a Vendor-Specific (type 26) Attribute containing vendorID followed
// by one or more RFC 2865 §5.26 vendor sub-attributes. Panics if subAttrs is
// empty or if the encoded VSA value exceeds 253 bytes.
func VSA(vendorID uint32, subAttrs ...VendorAttribute) Attribute {
	if len(subAttrs) == 0 {
		panic("radiustest: VSA requires at least one sub-attribute")
	}
	total := 4
	for _, sa := range subAttrs {
		if len(sa.Value) > maxAttrValueLen {
			panic(fmt.Sprintf("radiustest: VSA sub-attribute %d value length %d exceeds %d", sa.Type, len(sa.Value), maxAttrValueLen))
		}
		total += 2 + len(sa.Value)
	}
	if total > maxAttrValueLen {
		panic(fmt.Sprintf("radiustest: VSA encoded value length %d exceeds %d", total, maxAttrValueLen))
	}
	val := make([]byte, total)
	binary.BigEndian.PutUint32(val[:4], vendorID)
	off := 4
	for _, sa := range subAttrs {
		val[off] = sa.Type
		val[off+1] = byte(2 + len(sa.Value))
		copy(val[off+2:], sa.Value)
		off += 2 + len(sa.Value)
	}
	return Attribute{Type: AttrVendorSpecific, Value: val}
}

// ParseVSA decodes a Vendor-Specific (type 26) Attribute into its vendor ID
// and RFC 2865 §5.26 sub-attributes. A 4-byte vendor-only Vendor-Specific
// Attribute with no sub-attributes is accepted and returns a nil subAttrs
// slice. The error wraps [ErrInvalidAttribute] if a is not a well-formed
// Vendor-Specific Attribute.
func ParseVSA(a Attribute) (vendorID uint32, subAttrs []VendorAttribute, err error) {
	if a.Type != AttrVendorSpecific {
		return 0, nil, fmt.Errorf("%w: type %d is not Vendor-Specific", ErrInvalidAttribute, a.Type)
	}
	if len(a.Value) < 4 {
		return 0, nil, fmt.Errorf("%w: Vendor-Specific value has %d bytes, want at least 4", ErrInvalidAttribute, len(a.Value))
	}
	vendorID = binary.BigEndian.Uint32(a.Value[:4])
	rest := a.Value[4:]
	for off := 0; off < len(rest); {
		if off+2 > len(rest) {
			return 0, nil, fmt.Errorf("%w: truncated vendor sub-attribute header", ErrInvalidAttribute)
		}
		subType := rest[off]
		subLen := int(rest[off+1])
		if subLen < 2 || off+subLen > len(rest) {
			return 0, nil, fmt.Errorf("%w: vendor sub-attribute %d has length %d", ErrInvalidAttribute, subType, subLen)
		}
		v := make([]byte, subLen-2)
		copy(v, rest[off+2:off+subLen])
		subAttrs = append(subAttrs, VendorAttribute{Type: subType, Value: v})
		off += subLen
	}
	return vendorID, subAttrs, nil
}

// Packet represents a RADIUS packet header and its attributes.
type Packet struct {
	Code          Code
	Identifier    uint8
	Authenticator [16]byte
	Attributes    []Attribute
}

// Get returns the first attribute value with type t.
func (p Packet) Get(t AttrType) ([]byte, bool) {
	for _, a := range p.Attributes {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

// GetAll returns all attribute values with type t in wire order.
func (p Packet) GetAll(t AttrType) [][]byte {
	var out [][]byte
	for _, a := range p.Attributes {
		if a.Type == t {
			out = append(out, a.Value)
		}
	}
	return out
}

// GetString returns the first attribute value with type t as a string.
func (p Packet) GetString(t AttrType) (string, bool) {
	v, ok := p.Get(t)
	if !ok {
		return "", false
	}
	return string(v), true
}

// GetUint32 returns the first 4-byte attribute value with type t as a big-endian uint32.
func (p Packet) GetUint32(t AttrType) (uint32, bool) {
	v, ok := p.Get(t)
	if !ok || len(v) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(v), true
}

// GetVSA returns the first matching vendor sub-attribute value for vendorID and vendorType.
func (p Packet) GetVSA(vendorID uint32, vendorType uint8) ([]byte, bool) {
	for _, a := range p.Attributes {
		if a.Type != AttrVendorSpecific {
			continue
		}
		vid, subs, err := ParseVSA(a)
		if err != nil || vid != vendorID {
			continue
		}
		for _, sa := range subs {
			if sa.Type == vendorType {
				return sa.Value, true
			}
		}
	}
	return nil, false
}

// Add appends a defensive copy of a to p.Attributes.
func (p *Packet) Add(a Attribute) {
	p.Attributes = append(p.Attributes, cloneAttr(a))
}

// Set replaces all existing attributes of type a.Type with a defensive copy of a,
// mutating p.Attributes in place.
func (p *Packet) Set(a Attribute) {
	cloned := cloneAttr(a)
	dst := p.Attributes[:0]
	replaced := false
	for _, cur := range p.Attributes {
		if cur.Type == a.Type {
			if !replaced {
				dst = append(dst, cloned)
				replaced = true
			}
			continue
		}
		dst = append(dst, cur)
	}
	if !replaced {
		dst = append(dst, cloned)
	} else {
		clear(p.Attributes[len(dst):])
	}
	p.Attributes = dst
}

// Del removes all attributes with type t, mutating p.Attributes in place.
func (p *Packet) Del(t AttrType) {
	dst := p.Attributes[:0]
	for _, cur := range p.Attributes {
		if cur.Type != t {
			dst = append(dst, cur)
		}
	}
	clear(p.Attributes[len(dst):])
	p.Attributes = dst
}

// MarshalBinary encodes p into the RFC 2865 big-endian wire format.
func (p Packet) MarshalBinary() ([]byte, error) {
	total := HeaderSize
	for _, a := range p.Attributes {
		if len(a.Value) > maxAttrValueLen {
			return nil, ErrInvalidAttribute
		}
		total += 2 + len(a.Value)
		if total > MaxPacketLength {
			return nil, ErrPacketTooLong
		}
	}
	wire := make([]byte, total)
	wire[0] = byte(p.Code)
	wire[1] = p.Identifier
	binary.BigEndian.PutUint16(wire[2:4], uint16(total))
	copy(wire[4:20], p.Authenticator[:])
	off := HeaderSize
	for _, a := range p.Attributes {
		wire[off] = byte(a.Type)
		wire[off+1] = byte(2 + len(a.Value))
		copy(wire[off+2:], a.Value)
		off += 2 + len(a.Value)
	}
	return wire, nil
}

// SignRequest encodes p as a RADIUS request signed with secret.
// For Accounting-Request (RFC 2866 §3), Disconnect-Request, and CoA-Request
// (RFC 5176 §2.3), the 16-byte Request Authenticator is computed over zeroed
// header authenticator bytes. When withMessageAuth is true,
// Message-Authenticator is placed as the first attribute and signed with
// HMAC-MD5.
func (p Packet) SignRequest(secret string, withMessageAuth bool) ([]byte, error) {
	out := Packet{
		Code:          p.Code,
		Identifier:    p.Identifier,
		Authenticator: p.Authenticator,
	}
	if hasComputedRequestAuthenticator(p.Code) {
		out.Authenticator = [16]byte{}
	}
	if withMessageAuth {
		out.Attributes = make([]Attribute, 0, len(p.Attributes)+1)
		out.Attributes = append(out.Attributes, Attribute{
			Type:  AttrMessageAuthenticator,
			Value: make([]byte, 16),
		})
		for _, a := range p.Attributes {
			if a.Type != AttrMessageAuthenticator {
				out.Attributes = append(out.Attributes, a)
			}
		}
	} else {
		out.Attributes = p.Attributes
	}

	wire, err := out.MarshalBinary()
	if err != nil {
		return nil, err
	}

	if withMessageAuth {
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(wire)
		copy(wire[HeaderSize+2:HeaderSize+18], mac.Sum(nil))
	}

	if hasComputedRequestAuthenticator(p.Code) {
		h := md5.New()
		h.Write(wire)
		h.Write([]byte(secret))
		copy(wire[4:20], h.Sum(nil))
	}
	return wire, nil
}

// SignResponse encodes p as a RADIUS response signed against reqAuth and secret.
// When withMessageAuth is true, Message-Authenticator is placed as the first
// attribute (draft-ietf-radext-deprecating-radius) and computed with HMAC-MD5
// before the Response Authenticator. When withMessageAuth is false, any
// caller-supplied AttrMessageAuthenticator in p.Attributes is preserved verbatim
// for fault-injection tests.
func (p Packet) SignResponse(reqAuth [16]byte, secret string, withMessageAuth bool) ([]byte, error) {
	out := Packet{
		Code:          p.Code,
		Identifier:    p.Identifier,
		Authenticator: reqAuth,
	}
	if withMessageAuth {
		out.Attributes = make([]Attribute, 0, len(p.Attributes)+1)
		out.Attributes = append(out.Attributes, Attribute{
			Type:  AttrMessageAuthenticator,
			Value: make([]byte, 16),
		})
		for _, a := range p.Attributes {
			if a.Type != AttrMessageAuthenticator {
				out.Attributes = append(out.Attributes, a)
			}
		}
	} else {
		out.Attributes = p.Attributes
	}

	wire, err := out.MarshalBinary()
	if err != nil {
		return nil, err
	}

	if withMessageAuth {
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(wire)
		copy(wire[HeaderSize+2:HeaderSize+18], mac.Sum(nil))
	}

	h := md5.New()
	h.Write(wire[:4])
	h.Write(reqAuth[:])
	h.Write(wire[HeaderSize:])
	h.Write([]byte(secret))
	copy(wire[4:20], h.Sum(nil))
	return wire, nil
}

// ParsePacket decodes a RADIUS packet from b per RFC 2865 §3, ignoring any
// trailing padding beyond the header Length field.
func ParsePacket(b []byte) (Packet, error) {
	if len(b) < HeaderSize {
		return Packet{}, ErrPacketTooShort
	}
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if length < HeaderSize || length > MaxPacketLength || len(b) < length {
		return Packet{}, ErrInvalidLength
	}
	p := Packet{
		Code:       Code(b[0]),
		Identifier: b[1],
	}
	copy(p.Authenticator[:], b[4:20])
	for off := HeaderSize; off < length; {
		if off+2 > length {
			return Packet{}, ErrInvalidAttribute
		}
		attrType := AttrType(b[off])
		attrLen := int(b[off+1])
		if attrLen < 2 || off+attrLen > length {
			return Packet{}, ErrInvalidAttribute
		}
		val := make([]byte, attrLen-2)
		copy(val, b[off+2:off+attrLen])
		p.Attributes = append(p.Attributes, Attribute{Type: attrType, Value: val})
		off += attrLen
	}
	return p, nil
}

// VerifyRequest verifies cryptographic authenticators on a raw RADIUS request:
// the RFC 2866 §3 / RFC 5176 §2.3 computed Request Authenticator (when Code is
// CodeAccountingRequest, CodeDisconnectRequest, or CodeCoARequest), the
// RFC 5997 §4.1 mandatory Message-Authenticator on CodeStatusServer, and the
// RFC 3579 §3.2 / RFC 5176 §3.5 Message-Authenticator HMAC-MD5 digest (when
// AttrMessageAuthenticator is present). For other codes (including non-request
// codes) without AttrMessageAuthenticator, VerifyRequest validates framing and
// returns nil.
func VerifyRequest(raw []byte, secret string) error {
	if len(raw) < HeaderSize {
		return ErrPacketTooShort
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < HeaderSize || length > MaxPacketLength || len(raw) < length {
		return ErrInvalidLength
	}
	pkt := raw[:length]
	code := Code(pkt[0])

	maValOff := -1
	for off := HeaderSize; off < length; {
		if off+2 > length {
			return ErrInvalidAttribute
		}
		attrLen := int(pkt[off+1])
		if attrLen < 2 || off+attrLen > length {
			return ErrInvalidAttribute
		}
		if AttrType(pkt[off]) == AttrMessageAuthenticator {
			if attrLen != 18 || maValOff != -1 {
				return ErrBadMessageAuthenticator
			}
			maValOff = off + 2
		}
		off += attrLen
	}

	if code == CodeStatusServer && maValOff == -1 {
		return ErrBadMessageAuthenticator
	}

	var zeros [16]byte
	if hasComputedRequestAuthenticator(code) {
		h := md5.New()
		h.Write(pkt[:4])
		h.Write(zeros[:])
		h.Write(pkt[HeaderSize:])
		h.Write([]byte(secret))
		if subtle.ConstantTimeCompare(h.Sum(nil), pkt[4:20]) != 1 {
			return ErrBadAuthenticator
		}
	}

	if maValOff != -1 {
		mac := hmac.New(md5.New, []byte(secret))
		if hasComputedRequestAuthenticator(code) {
			mac.Write(pkt[:4])
			mac.Write(zeros[:])
			mac.Write(pkt[HeaderSize:maValOff])
		} else {
			mac.Write(pkt[:maValOff])
		}
		mac.Write(zeros[:])
		mac.Write(pkt[maValOff+16:])
		if subtle.ConstantTimeCompare(mac.Sum(nil), pkt[maValOff:maValOff+16]) != 1 {
			return ErrBadMessageAuthenticator
		}
	}
	return nil
}

// EncryptUserPassword hides password using RFC 2865 §5.2 User-Password
// obfuscation with reqAuth and secret.
func EncryptUserPassword(password string, reqAuth [16]byte, secret string) ([]byte, error) {
	pw := []byte(password)
	if len(pw) > maxPasswordLen {
		return nil, ErrInvalidPassword
	}
	n := 16
	if len(pw) > 0 {
		n = ((len(pw) + 15) / 16) * 16
	}
	padded := make([]byte, n)
	copy(padded, pw)

	out := make([]byte, n)
	prev := reqAuth[:]
	for i := 0; i < n; i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		b := h.Sum(nil)
		for j := range 16 {
			out[i+j] = padded[i+j] ^ b[j]
		}
		prev = out[i : i+16]
	}
	return out, nil
}

// DecryptUserPassword reverses RFC 2865 §5.2 User-Password obfuscation and
// trims trailing NUL (\x00) padding bytes. Because trailing NUL bytes are
// indistinguishable from RFC 2865 padding, passwords ending in \x00 cannot
// round-trip through PAP.
func DecryptUserPassword(encrypted []byte, reqAuth [16]byte, secret string) (string, error) {
	if len(encrypted) == 0 || len(encrypted) > maxPasswordLen || len(encrypted)%16 != 0 {
		return "", ErrInvalidPassword
	}
	plain := make([]byte, len(encrypted))
	prev := reqAuth[:]
	for i := 0; i < len(encrypted); i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		b := h.Sum(nil)
		for j := range 16 {
			plain[i+j] = encrypted[i+j] ^ b[j]
		}
		prev = encrypted[i : i+16]
	}
	return string(bytes.TrimRight(plain, "\x00")), nil
}

func cloneAttr(a Attribute) Attribute {
	if a.Value == nil {
		return Attribute{Type: a.Type}
	}
	v := make([]byte, len(a.Value))
	copy(v, a.Value)
	return Attribute{Type: a.Type, Value: v}
}

func cloneAttrs(attrs []Attribute) []Attribute {
	if len(attrs) == 0 {
		return nil
	}
	out := make([]Attribute, len(attrs))
	for i, a := range attrs {
		out[i] = cloneAttr(a)
	}
	return out
}
