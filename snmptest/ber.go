package snmptest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	berTagInteger     byte = 0x02
	berTagOctetString byte = 0x04
	berTagNull        byte = 0x05
	berTagOID         byte = 0x06
	berTagSequence    byte = 0x30
)

var (
	errBERTruncated       = errors.New("snmptest: truncated BER element")
	errBERIndefiniteLen   = errors.New("snmptest: indefinite BER length is not supported")
	errBERInvalidLength   = errors.New("snmptest: invalid BER length")
	errBERIntegerOverflow = errors.New("snmptest: BER integer overflow")
	errBERNegativeUint    = errors.New("snmptest: negative BER integer for unsigned type")
	errBERInvalidOID      = errors.New("snmptest: invalid BER OID")
	errBERUnexpectedTag   = errors.New("snmptest: unexpected BER tag")
	errBERTrailingData    = errors.New("snmptest: trailing data after BER element")
)

func appendBERLength(dst []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(dst, byte(n))
	case n <= 0xff:
		return append(dst, 0x81, byte(n))
	case n <= 0xffff:
		return append(dst, 0x82, byte(n>>8), byte(n))
	case n <= 0xffffff:
		return append(dst, 0x83, byte(n>>16), byte(n>>8), byte(n))
	default:
		return append(dst, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}

func berHeaderLen(contentLen int) int {
	switch {
	case contentLen < 0x80:
		return 2
	case contentLen <= 0xff:
		return 3
	case contentLen <= 0xffff:
		return 4
	case contentLen <= 0xffffff:
		return 5
	default:
		return 6
	}
}

func appendBERTLV(dst []byte, tag byte, content []byte) []byte {
	dst = append(dst, tag)
	dst = appendBERLength(dst, len(content))
	return append(dst, content...)
}

func appendBERInt32(dst []byte, v int32) []byte {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], uint32(v))
	i := 0
	for i < 3 && ((tmp[i] == 0x00 && tmp[i+1]&0x80 == 0) || (tmp[i] == 0xff && tmp[i+1]&0x80 != 0)) {
		i++
	}
	return appendBERTLV(dst, berTagInteger, tmp[i:])
}

func appendBERUint64(dst []byte, tag byte, v uint64) []byte {
	var tmp [9]byte
	binary.BigEndian.PutUint64(tmp[1:], v)
	i := 1
	for i < 8 && tmp[i] == 0x00 {
		i++
	}
	if tmp[i]&0x80 != 0 {
		i--
	}
	return appendBERTLV(dst, tag, tmp[i:])
}

func appendBERUint32(dst []byte, tag byte, v uint32) []byte {
	return appendBERUint64(dst, tag, uint64(v))
}

func appendBEROctetString(dst []byte, tag byte, b []byte) []byte {
	return appendBERTLV(dst, tag, b)
}

func appendBERNull(dst []byte, tag byte) []byte {
	return append(dst, tag, 0x00)
}

func appendVLQ(dst []byte, v uint64) []byte {
	var tmp [10]byte
	pos := len(tmp) - 1
	tmp[pos] = byte(v & 0x7f)
	v >>= 7
	for v > 0 {
		pos--
		tmp[pos] = byte(v&0x7f) | 0x80
		v >>= 7
	}
	return append(dst, tmp[pos:]...)
}

func appendBEROID(dst []byte, oid OID) ([]byte, error) {
	if err := validateOID(oid); err != nil {
		return nil, fmt.Errorf("%w: %v", errBERInvalidOID, err)
	}
	content := make([]byte, 0, len(oid)*2)
	first := uint64(oid[0])*40 + uint64(oid[1])
	content = appendVLQ(content, first)
	for _, arc := range oid[2:] {
		content = appendVLQ(content, uint64(arc))
	}
	return appendBERTLV(dst, berTagOID, content), nil
}

func appendBERValue(dst []byte, v Value) ([]byte, error) {
	switch v.typ {
	case TypeInteger:
		return appendBERInt32(dst, v.intVal), nil
	case TypeOctetString:
		return appendBEROctetString(dst, byte(TypeOctetString), v.bytesVal), nil
	case TypeNull:
		return appendBERNull(dst, byte(TypeNull)), nil
	case TypeObjectIdentifier:
		return appendBEROID(dst, v.oidVal)
	case TypeIPAddress:
		unmapped := v.ipVal.Unmap()
		if !unmapped.IsValid() || !unmapped.Is4() {
			return nil, fmt.Errorf("snmptest: invalid IPv4 address %q", v.ipVal)
		}
		a4 := unmapped.As4()
		return appendBERTLV(dst, byte(TypeIPAddress), a4[:]), nil
	case TypeCounter32, TypeGauge32, TypeTimeTicks:
		return appendBERUint32(dst, byte(v.typ), uint32(v.uintVal)), nil
	case TypeOpaque:
		return appendBEROctetString(dst, byte(TypeOpaque), v.bytesVal), nil
	case TypeCounter64:
		return appendBERUint64(dst, byte(TypeCounter64), v.uintVal), nil
	case TypeNoSuchObject, TypeNoSuchInstance, TypeEndOfMibView:
		return appendBERNull(dst, byte(v.typ)), nil
	default:
		return nil, fmt.Errorf("snmptest: unsupported value type 0x%02x", byte(v.typ))
	}
}

type berReader struct {
	buf []byte
	pos int
}

func newBERReader(b []byte) berReader {
	return berReader{buf: b}
}

func (r *berReader) remaining() int {
	return len(r.buf) - r.pos
}

func (r *berReader) readTLV() (tag byte, content []byte, contentOffset int, err error) {
	if r.pos >= len(r.buf) {
		return 0, nil, 0, errBERTruncated
	}
	tag = r.buf[r.pos]
	r.pos++

	length, err := r.readLength()
	if err != nil {
		return 0, nil, 0, err
	}
	if length > r.remaining() {
		return 0, nil, 0, errBERTruncated
	}
	contentOffset = r.pos
	content = r.buf[r.pos : r.pos+length]
	r.pos += length
	return tag, content, contentOffset, nil
}

func (r *berReader) readLength() (int, error) {
	if r.pos >= len(r.buf) {
		return 0, errBERTruncated
	}
	b := r.buf[r.pos]
	r.pos++
	if b < 0x80 {
		return int(b), nil
	}
	if b == 0x80 {
		return 0, errBERIndefiniteLen
	}
	if b == 0xff {
		return 0, errBERInvalidLength
	}
	numBytes := int(b & 0x7f)
	if numBytes > 4 {
		return 0, errBERInvalidLength
	}
	if numBytes > r.remaining() {
		return 0, errBERTruncated
	}
	var length uint64
	for i := 0; i < numBytes; i++ {
		length = (length << 8) | uint64(r.buf[r.pos])
		r.pos++
	}
	if length > uint64(r.remaining()) {
		return 0, errBERTruncated
	}
	return int(length), nil
}

func (r *berReader) readExpectedTLV(expected byte) (content []byte, contentOffset int, err error) {
	tag, content, contentOffset, err := r.readTLV()
	if err != nil {
		return nil, 0, err
	}
	if tag != expected {
		return nil, 0, fmt.Errorf("%w: got 0x%02x, want 0x%02x", errBERUnexpectedTag, tag, expected)
	}
	return content, contentOffset, nil
}

func (r *berReader) readInt32() (int32, error) {
	content, _, err := r.readExpectedTLV(berTagInteger)
	if err != nil {
		return 0, err
	}
	return decodeBERInt32(content)
}

func (r *berReader) readOctetString() ([]byte, int, error) {
	return r.readExpectedTLV(berTagOctetString)
}

func (r *berReader) readOID() (OID, error) {
	content, _, err := r.readExpectedTLV(berTagOID)
	if err != nil {
		return nil, err
	}
	return decodeBEROID(content)
}

func (r *berReader) readSequence() (berReader, int, error) {
	content, offset, err := r.readExpectedTLV(berTagSequence)
	if err != nil {
		return berReader{}, 0, err
	}
	return newBERReader(content), offset, nil
}

func decodeBERInt32(b []byte) (int32, error) {
	if len(b) == 0 {
		return 0, errBERTruncated
	}
	for len(b) > 1 && ((b[0] == 0x00 && b[1]&0x80 == 0) || (b[0] == 0xff && b[1]&0x80 != 0)) {
		b = b[1:]
	}
	if len(b) > 4 {
		return 0, errBERIntegerOverflow
	}
	var v int64
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, c := range b {
		v = (v << 8) | int64(c)
	}
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, errBERIntegerOverflow
	}
	return int32(v), nil
}

func decodeBERUint32(b []byte) (uint32, error) {
	if len(b) == 0 {
		return 0, errBERTruncated
	}
	if b[0]&0x80 != 0 {
		return 0, errBERNegativeUint
	}
	for len(b) > 1 && b[0] == 0x00 {
		b = b[1:]
	}
	if len(b) > 4 {
		return 0, errBERIntegerOverflow
	}
	var v uint32
	for _, c := range b {
		v = (v << 8) | uint32(c)
	}
	return v, nil
}

func decodeBERUint64(b []byte) (uint64, error) {
	if len(b) == 0 {
		return 0, errBERTruncated
	}
	if b[0]&0x80 != 0 {
		return 0, errBERNegativeUint
	}
	for len(b) > 1 && b[0] == 0x00 {
		b = b[1:]
	}
	if len(b) > 8 {
		return 0, errBERIntegerOverflow
	}
	var v uint64
	for _, c := range b {
		v = (v << 8) | uint64(c)
	}
	return v, nil
}

func decodeBEROID(b []byte) (OID, error) {
	if len(b) == 0 {
		return nil, errBERInvalidOID
	}

	readSubID := func(idx int) (uint64, int, error) {
		if b[idx] == 0x80 {
			return 0, idx, fmt.Errorf("%w: non-minimal VLQ encoding", errBERInvalidOID)
		}
		var val uint64
		for idx < len(b) {
			c := b[idx]
			idx++
			if val > (math.MaxUint64 >> 7) {
				return 0, idx, fmt.Errorf("%w: sub-identifier overflow", errBERInvalidOID)
			}
			val = (val << 7) | uint64(c&0x7f)
			if c&0x80 == 0 {
				return val, idx, nil
			}
		}
		return 0, idx, fmt.Errorf("%w: truncated VLQ sub-identifier", errBERInvalidOID)
	}

	first, idx, err := readSubID(0)
	if err != nil {
		return nil, err
	}

	oid := make(OID, 2, len(b)+1)
	switch {
	case first < 40:
		oid[0] = 0
		oid[1] = uint32(first)
	case first < 80:
		oid[0] = 1
		oid[1] = uint32(first - 40)
	default:
		if first-80 > math.MaxUint32 {
			return nil, fmt.Errorf("%w: second arc overflow", errBERInvalidOID)
		}
		oid[0] = 2
		oid[1] = uint32(first - 80)
	}

	for idx < len(b) {
		sub, nextIdx, err := readSubID(idx)
		if err != nil {
			return nil, err
		}
		if sub > math.MaxUint32 {
			return nil, fmt.Errorf("%w: arc overflow", errBERInvalidOID)
		}
		oid = append(oid, uint32(sub))
		idx = nextIdx
	}
	return oid, nil
}

func decodeBERValue(tag byte, content []byte) (Value, error) {
	switch ValueType(tag) {
	case TypeInteger:
		v, err := decodeBERInt32(content)
		if err != nil {
			return Value{}, err
		}
		return Integer(v), nil
	case TypeOctetString:
		return Bytes(content), nil
	case TypeNull:
		if len(content) != 0 {
			return Value{}, fmt.Errorf("snmptest: non-empty BER NULL (%d bytes)", len(content))
		}
		return Null(), nil
	case TypeObjectIdentifier:
		oid, err := decodeBEROID(content)
		if err != nil {
			return Value{}, err
		}
		return OIDValue(oid), nil
	case TypeIPAddress:
		if len(content) != 4 {
			return Value{}, fmt.Errorf("snmptest: IPAddress must be 4 bytes, got %d", len(content))
		}
		return IPv4(content[0], content[1], content[2], content[3]), nil
	case TypeCounter32:
		v, err := decodeBERUint32(content)
		if err != nil {
			return Value{}, err
		}
		return Counter32(v), nil
	case TypeGauge32:
		v, err := decodeBERUint32(content)
		if err != nil {
			return Value{}, err
		}
		return Gauge32(v), nil
	case TypeTimeTicks:
		v, err := decodeBERUint32(content)
		if err != nil {
			return Value{}, err
		}
		return TimeTicks(v), nil
	case TypeOpaque:
		return Opaque(content), nil
	case TypeCounter64:
		v, err := decodeBERUint64(content)
		if err != nil {
			return Value{}, err
		}
		return Counter64(v), nil
	case TypeNoSuchObject:
		if len(content) != 0 {
			return Value{}, fmt.Errorf("snmptest: non-empty noSuchObject (%d bytes)", len(content))
		}
		return NoSuchObject(), nil
	case TypeNoSuchInstance:
		if len(content) != 0 {
			return Value{}, fmt.Errorf("snmptest: non-empty noSuchInstance (%d bytes)", len(content))
		}
		return NoSuchInstance(), nil
	case TypeEndOfMibView:
		if len(content) != 0 {
			return Value{}, fmt.Errorf("snmptest: non-empty endOfMibView (%d bytes)", len(content))
		}
		return EndOfMibView(), nil
	default:
		return Value{}, fmt.Errorf("snmptest: unsupported BER value tag 0x%02x", tag)
	}
}
