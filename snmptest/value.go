package snmptest

import (
	"bytes"
	"fmt"
	"net/netip"
	"strconv"
)

// ValueType identifies the ASN.1 BER tag of an SNMP variable binding value.
type ValueType byte

const (
	TypeInteger          ValueType = 0x02
	TypeOctetString      ValueType = 0x04
	TypeNull             ValueType = 0x05
	TypeObjectIdentifier ValueType = 0x06
	TypeIPAddress        ValueType = 0x40
	TypeCounter32        ValueType = 0x41
	TypeGauge32          ValueType = 0x42
	TypeTimeTicks        ValueType = 0x43
	TypeOpaque           ValueType = 0x44
	TypeCounter64        ValueType = 0x46
	TypeNoSuchObject     ValueType = 0x80
	TypeNoSuchInstance   ValueType = 0x81
	TypeEndOfMibView     ValueType = 0x82
)

// String returns the human-readable name of t.
func (t ValueType) String() string {
	switch t {
	case TypeInteger:
		return "Integer"
	case TypeOctetString:
		return "OctetString"
	case TypeNull:
		return "Null"
	case TypeObjectIdentifier:
		return "ObjectIdentifier"
	case TypeIPAddress:
		return "IPAddress"
	case TypeCounter32:
		return "Counter32"
	case TypeGauge32:
		return "Gauge32"
	case TypeTimeTicks:
		return "TimeTicks"
	case TypeOpaque:
		return "Opaque"
	case TypeCounter64:
		return "Counter64"
	case TypeNoSuchObject:
		return "NoSuchObject"
	case TypeNoSuchInstance:
		return "NoSuchInstance"
	case TypeEndOfMibView:
		return "EndOfMibView"
	default:
		return fmt.Sprintf("ValueType(0x%02x)", byte(t))
	}
}

// Value is a strongly typed SNMP variable binding value.
type Value struct {
	typ      ValueType
	intVal   int32
	uintVal  uint64
	bytesVal []byte
	oidVal   OID
	ipVal    netip.Addr
}

// Integer constructs an SNMP Integer (INTEGER / Integer32) value.
func Integer(v int32) Value {
	return Value{typ: TypeInteger, intVal: v}
}

// OctetString constructs an SNMP OCTET STRING value from s.
func OctetString(s string) Value {
	return Value{typ: TypeOctetString, bytesVal: []byte(s)}
}

// Bytes constructs an SNMP OCTET STRING value copied from b.
func Bytes(b []byte) Value {
	return Value{typ: TypeOctetString, bytesVal: bytes.Clone(b)}
}

// Null constructs an SNMP NULL value.
func Null() Value {
	return Value{typ: TypeNull}
}

// ObjectID parses oid with [MustParseOID] and returns an ObjectIdentifier value.
func ObjectID(oid string) Value {
	return OIDValue(MustParseOID(oid))
}

// OIDValue constructs an SNMP OBJECT IDENTIFIER value copied from oid.
func OIDValue(oid OID) Value {
	return Value{typ: TypeObjectIdentifier, oidVal: oid.Clone()}
}

// IPAddress constructs an SNMP IpAddress value. It unmaps IPv4-in-IPv6 addresses
// and panics if addr is not a valid IPv4 address.
func IPAddress(addr netip.Addr) Value {
	unmapped := addr.Unmap()
	if !unmapped.IsValid() || !unmapped.Is4() {
		panic(fmt.Sprintf("snmptest: IPAddress requires valid IPv4 address, got %q", addr))
	}
	return Value{typ: TypeIPAddress, ipVal: unmapped}
}

// IPv4 constructs an SNMP IpAddress value from four IPv4 octets.
func IPv4(a, b, c, d byte) Value {
	return Value{typ: TypeIPAddress, ipVal: netip.AddrFrom4([4]byte{a, b, c, d})}
}

// Counter32 constructs an SNMP Counter32 value.
func Counter32(v uint32) Value {
	return Value{typ: TypeCounter32, uintVal: uint64(v)}
}

// Gauge32 constructs an SNMP Gauge32 value.
func Gauge32(v uint32) Value {
	return Value{typ: TypeGauge32, uintVal: uint64(v)}
}

// TimeTicks constructs an SNMP TimeTicks value (hundredths of a second).
func TimeTicks(v uint32) Value {
	return Value{typ: TypeTimeTicks, uintVal: uint64(v)}
}

// Opaque constructs an SNMP Opaque value copied from b.
func Opaque(b []byte) Value {
	return Value{typ: TypeOpaque, bytesVal: bytes.Clone(b)}
}

// Counter64 constructs an SNMP Counter64 value.
func Counter64(v uint64) Value {
	return Value{typ: TypeCounter64, uintVal: v}
}

// NoSuchObject constructs an SNMPv2c/v3 noSuchObject exception value.
func NoSuchObject() Value {
	return Value{typ: TypeNoSuchObject}
}

// NoSuchInstance constructs an SNMPv2c/v3 noSuchInstance exception value.
func NoSuchInstance() Value {
	return Value{typ: TypeNoSuchInstance}
}

// EndOfMibView constructs an SNMPv2c/v3 endOfMibView exception value.
func EndOfMibView() Value {
	return Value{typ: TypeEndOfMibView}
}

// Type returns the ASN.1 BER value type.
func (v Value) Type() ValueType {
	return v.typ
}

// Int32 returns the signed 32-bit integer value if v is TypeInteger.
func (v Value) Int32() (int32, bool) {
	if v.typ != TypeInteger {
		return 0, false
	}
	return v.intVal, true
}

// Bytes returns a copy of the byte payload if v is TypeOctetString or TypeOpaque.
func (v Value) Bytes() ([]byte, bool) {
	if v.typ != TypeOctetString && v.typ != TypeOpaque {
		return nil, false
	}
	return bytes.Clone(v.bytesVal), true
}

// String returns a human-readable string representation of v.
func (v Value) String() string {
	switch v.typ {
	case TypeInteger:
		return strconv.FormatInt(int64(v.intVal), 10)
	case TypeOctetString:
		return string(v.bytesVal)
	case TypeNull:
		return "null"
	case TypeObjectIdentifier:
		return v.oidVal.String()
	case TypeIPAddress:
		return v.ipVal.String()
	case TypeCounter32, TypeGauge32, TypeTimeTicks, TypeCounter64:
		return strconv.FormatUint(v.uintVal, 10)
	case TypeOpaque:
		return fmt.Sprintf("0x%x", v.bytesVal)
	case TypeNoSuchObject:
		return "noSuchObject"
	case TypeNoSuchInstance:
		return "noSuchInstance"
	case TypeEndOfMibView:
		return "endOfMibView"
	default:
		return ""
	}
}

// OID returns a copy of the OID payload if v is TypeObjectIdentifier.
func (v Value) OID() (OID, bool) {
	if v.typ != TypeObjectIdentifier {
		return nil, false
	}
	return v.oidVal.Clone(), true
}

// IP returns the IPv4 address if v is TypeIPAddress.
func (v Value) IP() (netip.Addr, bool) {
	if v.typ != TypeIPAddress {
		return netip.Addr{}, false
	}
	return v.ipVal, true
}

// Uint32 returns the unsigned 32-bit value if v is Counter32, Gauge32, or TimeTicks.
func (v Value) Uint32() (uint32, bool) {
	switch v.typ {
	case TypeCounter32, TypeGauge32, TypeTimeTicks:
		return uint32(v.uintVal), true
	default:
		return 0, false
	}
}

// Uint64 returns the unsigned 64-bit value if v is Counter64.
func (v Value) Uint64() (uint64, bool) {
	if v.typ != TypeCounter64 {
		return 0, false
	}
	return v.uintVal, true
}

// Equal reports whether v and other have the same type and value.
func (v Value) Equal(other Value) bool {
	if v.typ != other.typ {
		return false
	}
	switch v.typ {
	case TypeInteger:
		return v.intVal == other.intVal
	case TypeOctetString, TypeOpaque:
		return bytes.Equal(v.bytesVal, other.bytesVal)
	case TypeObjectIdentifier:
		return v.oidVal.Equal(other.oidVal)
	case TypeIPAddress:
		return v.ipVal == other.ipVal
	case TypeCounter32, TypeGauge32, TypeTimeTicks, TypeCounter64:
		return v.uintVal == other.uintVal
	case TypeNull, TypeNoSuchObject, TypeNoSuchInstance, TypeEndOfMibView, 0:
		return true
	default:
		return false
	}
}

// Clone returns an independent copy of v.
func (v Value) Clone() Value {
	out := v
	if v.bytesVal != nil {
		out.bytesVal = bytes.Clone(v.bytesVal)
	}
	if v.oidVal != nil {
		out.oidVal = v.oidVal.Clone()
	}
	return out
}

// VarBind pairs an OID with its SNMP Value.
type VarBind struct {
	OID   OID
	Value Value
}

// Clone returns an independent copy of vb.
func (vb VarBind) Clone() VarBind {
	return VarBind{
		OID:   vb.OID.Clone(),
		Value: vb.Value.Clone(),
	}
}
