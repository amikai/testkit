package modbustest

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

const (
	// MBAPHeaderLength is the fixed byte length of a Modbus TCP MBAP header.
	MBAPHeaderLength = 7

	// ProtocolIDModbus is the MBAP Protocol Identifier for Modbus (0x0000).
	ProtocolIDModbus uint16 = 0x0000

	// MaxPDULength is the standard maximum Modbus PDU size in bytes
	// (1-byte FunctionCode + up to 252 bytes of data).
	MaxPDULength = 253

	// MaxADULength is the standard maximum Modbus TCP ADU size in bytes
	// (7-byte MBAP header + 253-byte PDU).
	MaxADULength = MBAPHeaderLength + MaxPDULength

	// Quantity limits defined by Modbus Application Protocol V1.1b3.
	MaxReadCoils               = 2000 // 0x07D0 (FC 0x01, 0x02)
	MaxWriteCoils              = 1968 // 0x07B0 (FC 0x0F)
	MaxReadRegisters           = 125  // 0x007D (FC 0x03, 0x04, 0x17 read)
	MaxWriteRegisters          = 123  // 0x007B (FC 0x10)
	MaxReadWriteWriteRegisters = 121  // 0x0079 (FC 0x17 write)

	// Single-coil wire values for FuncWriteSingleCoil (FC 0x05).
	CoilOn  uint16 = 0xFF00
	CoilOff uint16 = 0x0000

	// MEIReadDeviceID is the Modbus Encapsulated Interface type for Read Device
	// Identification (FC 0x2B / MEI 0x0E).
	MEIReadDeviceID uint8 = 0x0E

	// Read Device Identification access codes (V1.1b3 §6.21).
	ReadDevIDBasic    uint8 = 0x01
	ReadDevIDRegular  uint8 = 0x02
	ReadDevIDExtended uint8 = 0x03
	ReadDevIDSpecific uint8 = 0x04
)

// Wire framing errors returned by MBAP decoders and stream frame readers.
var (
	ErrTruncatedFrame    = errors.New("modbustest: truncated MBAP frame")
	ErrInvalidProtocolID = errors.New("modbustest: non-zero MBAP protocol ID")
	ErrInvalidLength     = errors.New("modbustest: invalid MBAP or payload length")
	ErrFrameTooLarge     = errors.New("modbustest: PDU exceeds maximum length")
)

// RoleOID is the X.509v3 certificate extension OID (`1.3.6.1.4.1.50316.802.1`)
// carrying the client's authorization role UTF8String in Modbus/TCP Security
// (MB-TCP-Security-v21 §4.2).
var RoleOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 50316, 802, 1}

// FunctionCode identifies a Modbus PDU function code. Exception responses set
// [ExceptionBit] (0x80) ORed with the request function code.
type FunctionCode uint8

const (
	ExceptionBit FunctionCode = 0x80

	FuncReadCoils                  FunctionCode = 0x01
	FuncReadDiscreteInputs         FunctionCode = 0x02
	FuncReadHoldingRegisters       FunctionCode = 0x03
	FuncReadInputRegisters         FunctionCode = 0x04
	FuncWriteSingleCoil            FunctionCode = 0x05
	FuncWriteSingleRegister        FunctionCode = 0x06
	FuncWriteMultipleCoils         FunctionCode = 0x0F
	FuncWriteMultipleRegisters     FunctionCode = 0x10
	FuncMaskWriteRegister          FunctionCode = 0x16
	FuncReadWriteMultipleRegisters FunctionCode = 0x17
	FuncEncapsulatedInterface      FunctionCode = 0x2B
)

// IsException reports whether fc has [ExceptionBit] (0x80) set.
func (fc FunctionCode) IsException() bool {
	return fc&ExceptionBit != 0
}

// Base returns fc with [ExceptionBit] cleared.
func (fc FunctionCode) Base() FunctionCode {
	return fc &^ ExceptionBit
}

// String returns the human-readable name of fc.
func (fc FunctionCode) String() string {
	if fc.IsException() {
		return fmt.Sprintf("Exception(%s)", fc.Base().String())
	}
	switch fc {
	case FuncReadCoils:
		return "ReadCoils(0x01)"
	case FuncReadDiscreteInputs:
		return "ReadDiscreteInputs(0x02)"
	case FuncReadHoldingRegisters:
		return "ReadHoldingRegisters(0x03)"
	case FuncReadInputRegisters:
		return "ReadInputRegisters(0x04)"
	case FuncWriteSingleCoil:
		return "WriteSingleCoil(0x05)"
	case FuncWriteSingleRegister:
		return "WriteSingleRegister(0x06)"
	case FuncWriteMultipleCoils:
		return "WriteMultipleCoils(0x0F)"
	case FuncWriteMultipleRegisters:
		return "WriteMultipleRegisters(0x10)"
	case FuncMaskWriteRegister:
		return "MaskWriteRegister(0x16)"
	case FuncReadWriteMultipleRegisters:
		return "ReadWriteMultipleRegisters(0x17)"
	case FuncEncapsulatedInterface:
		return "EncapsulatedInterface(0x2B)"
	default:
		return fmt.Sprintf("FunctionCode(0x%02X)", uint8(fc))
	}
}

// ExceptionCode represents a 1-byte Modbus exception code returned when
// [FunctionCode.IsException] is true.
type ExceptionCode uint8

const (
	ExceptionNone                               ExceptionCode = 0x00
	ExceptionIllegalFunction                    ExceptionCode = 0x01
	ExceptionIllegalDataAddress                 ExceptionCode = 0x02
	ExceptionIllegalDataValue                   ExceptionCode = 0x03
	ExceptionServerDeviceFailure                ExceptionCode = 0x04
	ExceptionAcknowledge                        ExceptionCode = 0x05
	ExceptionServerDeviceBusy                   ExceptionCode = 0x06
	ExceptionMemoryParityError                  ExceptionCode = 0x08
	ExceptionGatewayPathUnavailable             ExceptionCode = 0x0A
	ExceptionGatewayTargetDeviceFailedToRespond ExceptionCode = 0x0B
)

// String returns the human-readable name of e.
func (e ExceptionCode) String() string {
	switch e {
	case ExceptionNone:
		return "None(0x00)"
	case ExceptionIllegalFunction:
		return "IllegalFunction(0x01)"
	case ExceptionIllegalDataAddress:
		return "IllegalDataAddress(0x02)"
	case ExceptionIllegalDataValue:
		return "IllegalDataValue(0x03)"
	case ExceptionServerDeviceFailure:
		return "ServerDeviceFailure(0x04)"
	case ExceptionAcknowledge:
		return "Acknowledge(0x05)"
	case ExceptionServerDeviceBusy:
		return "ServerDeviceBusy(0x06)"
	case ExceptionMemoryParityError:
		return "MemoryParityError(0x08)"
	case ExceptionGatewayPathUnavailable:
		return "GatewayPathUnavailable(0x0A)"
	case ExceptionGatewayTargetDeviceFailedToRespond:
		return "GatewayTargetDeviceFailedToRespond(0x0B)"
	default:
		return fmt.Sprintf("ExceptionCode(0x%02X)", uint8(e))
	}
}

// MBAPHeader is the 7-byte Modbus Application Protocol header preceding every
// Modbus TCP PDU.
type MBAPHeader struct {
	TransactionID uint16
	ProtocolID    uint16
	Length        uint16 // byte count of UnitID (1) + PDU (1 + len(Data))
	UnitID        uint8
}

// Bytes serializes h into its 7-byte big-endian wire representation.
func (h MBAPHeader) Bytes() []byte {
	b := make([]byte, MBAPHeaderLength)
	binary.BigEndian.PutUint16(b[0:2], h.TransactionID)
	binary.BigEndian.PutUint16(b[2:4], h.ProtocolID)
	binary.BigEndian.PutUint16(b[4:6], h.Length)
	b[6] = h.UnitID
	return b
}

// ParseMBAPHeader parses a 7-byte big-endian MBAP header and validates that
// ProtocolID is 0x0000 and Length is at least 2 (UnitID + FunctionCode).
func ParseMBAPHeader(b []byte) (MBAPHeader, error) {
	if len(b) < MBAPHeaderLength {
		return MBAPHeader{}, ErrTruncatedFrame
	}
	hdr := MBAPHeader{
		TransactionID: binary.BigEndian.Uint16(b[0:2]),
		ProtocolID:    binary.BigEndian.Uint16(b[2:4]),
		Length:        binary.BigEndian.Uint16(b[4:6]),
		UnitID:        b[6],
	}
	if hdr.ProtocolID != ProtocolIDModbus {
		return MBAPHeader{}, fmt.Errorf("%w: 0x%04X", ErrInvalidProtocolID, hdr.ProtocolID)
	}
	if hdr.Length < 2 {
		return MBAPHeader{}, fmt.Errorf("%w: MBAP length %d < 2", ErrInvalidLength, hdr.Length)
	}
	return hdr, nil
}

// Frame is a complete Modbus TCP Application Data Unit (MBAP header + Function
// Code + PDU data).
type Frame struct {
	Header   MBAPHeader
	Function FunctionCode
	Data     []byte
}

func cloneFrame(f Frame) Frame {
	f.Data = bytes.Clone(f.Data)
	return f
}

// IsException reports whether f is a Modbus exception frame (Function has
// [ExceptionBit] set and Data holds at least one exception code byte).
func (f Frame) IsException() bool {
	return f.Function.IsException() && len(f.Data) >= 1
}

// Exception returns the [ExceptionCode] carried by an exception frame, or
// [ExceptionNone] if f is not an exception response.
func (f Frame) Exception() ExceptionCode {
	if !f.IsException() {
		return ExceptionNone
	}
	return ExceptionCode(f.Data[0])
}

// MarshalBinary serializes f into a Modbus TCP wire frame, setting the wire MBAP
// Length field to 2 + len(f.Data). It rejects frames whose ProtocolID is
// non-zero or whose PDU would overflow uint16 MBAP framing. It implements
// [encoding.BinaryMarshaler].
func (f Frame) MarshalBinary() ([]byte, error) {
	if f.Header.ProtocolID != ProtocolIDModbus {
		return nil, fmt.Errorf("%w: 0x%04X", ErrInvalidProtocolID, f.Header.ProtocolID)
	}
	return f.marshalAnyProtocol()
}

// marshalAnyProtocol is MarshalBinary without the ProtocolID check, for replies
// in which a hook injects a bad ProtocolID.
func (f Frame) marshalAnyProtocol() ([]byte, error) {
	if len(f.Data) > math.MaxUint16-2 {
		return nil, fmt.Errorf("%w: data length %d", ErrFrameTooLarge, len(f.Data))
	}
	f.Header.Length = uint16(2 + len(f.Data))
	out := make([]byte, MBAPHeaderLength+1+len(f.Data))
	copy(out[:MBAPHeaderLength], f.Header.Bytes())
	out[MBAPHeaderLength] = byte(f.Function)
	copy(out[MBAPHeaderLength+1:], f.Data)
	return out, nil
}

// ParseFrame decodes a single complete Modbus TCP wire frame. It returns an
// error if b is truncated, has a non-zero ProtocolID, has Length < 2, or
// contains trailing bytes beyond the MBAP Length.
func ParseFrame(b []byte) (Frame, error) {
	if len(b) < MBAPHeaderLength {
		return Frame{}, ErrTruncatedFrame
	}
	hdr, err := ParseMBAPHeader(b[:MBAPHeaderLength])
	if err != nil {
		return Frame{}, err
	}
	wantLen := 6 + int(hdr.Length)
	if len(b) < wantLen {
		return Frame{}, ErrTruncatedFrame
	}
	if len(b) > wantLen {
		return Frame{}, fmt.Errorf("%w: got %d bytes, MBAP length specifies %d", ErrInvalidLength, len(b), wantLen)
	}
	return Frame{
		Header:   hdr,
		Function: FunctionCode(b[MBAPHeaderLength]),
		Data:     bytes.Clone(b[MBAPHeaderLength+1 : wantLen]),
	}, nil
}

// UnmarshalBinary implements [encoding.BinaryUnmarshaler].
func (f *Frame) UnmarshalBinary(b []byte) error {
	parsed, err := ParseFrame(b)
	if err != nil {
		return err
	}
	*f = parsed
	return nil
}

// PackCoils packs boolean coil/discrete-input values into LSB-first bytes per
// Modbus V1.1b3 §6.1, padding unused high bits in the final byte with zeros.
func PackCoils(vals []bool) []byte {
	if len(vals) == 0 {
		return nil
	}
	out := make([]byte, (len(vals)+7)/8)
	for i, v := range vals {
		if v {
			out[i/8] |= 1 << (uint(i) % 8)
		}
	}
	return out
}

// UnpackCoils extracts quantity LSB-first boolean values from b. Bits beyond
// len(b)*8 are returned as false.
func UnpackCoils(b []byte, quantity int) []bool {
	if quantity <= 0 {
		return nil
	}
	out := make([]bool, quantity)
	for i := range quantity {
		byteIdx := i / 8
		if byteIdx >= len(b) {
			break
		}
		out[i] = (b[byteIdx]>>(uint(i)%8))&1 != 0
	}
	return out
}

// PackRegisters encodes 16-bit register values into big-endian byte pairs.
func PackRegisters(regs []uint16) []byte {
	if len(regs) == 0 {
		return nil
	}
	out := make([]byte, len(regs)*2)
	for i, r := range regs {
		binary.BigEndian.PutUint16(out[i*2:i*2+2], r)
	}
	return out
}

// UnpackRegisters decodes big-endian byte pairs into 16-bit register values,
// returning [ErrInvalidLength] if len(b) is odd.
func UnpackRegisters(b []byte) ([]uint16, error) {
	if len(b)%2 != 0 {
		return nil, fmt.Errorf("%w: odd register byte count %d", ErrInvalidLength, len(b))
	}
	if len(b) == 0 {
		return nil, nil
	}
	out := make([]uint16, len(b)/2)
	for i := range out {
		out[i] = binary.BigEndian.Uint16(b[i*2 : i*2+2])
	}
	return out, nil
}

// WordOrder specifies how multi-register 32-bit and 64-bit values map across
// consecutive 16-bit Modbus registers (each transmitted big-endian on the wire).
type WordOrder uint8

const (
	// BigEndian (ABCD / ABCDEFGH): most-significant 16-bit word first,
	// big-endian bytes within each word.
	BigEndian WordOrder = iota

	// BigEndianWordSwap (CDAB / GHEFCDAB): least-significant 16-bit word first,
	// big-endian bytes within each word.
	BigEndianWordSwap

	// LittleEndian (DCBA / HGFEDCBA): least-significant 16-bit word first,
	// byte-swapped within each word (full little-endian byte stream).
	LittleEndian

	// LittleEndianWordSwap (BADC / BADCFEHG): most-significant 16-bit word
	// first, byte-swapped within each word.
	LittleEndianWordSwap
)

func swapBytes16(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

// Uint32Registers splits v into two consecutive 16-bit Modbus registers
// according to order. Panics on an invalid [WordOrder].
func Uint32Registers(order WordOrder, v uint32) [2]uint16 {
	hi := uint16(v >> 16)
	lo := uint16(v)
	switch order {
	case BigEndian:
		return [2]uint16{hi, lo}
	case BigEndianWordSwap:
		return [2]uint16{lo, hi}
	case LittleEndian:
		return [2]uint16{swapBytes16(lo), swapBytes16(hi)}
	case LittleEndianWordSwap:
		return [2]uint16{swapBytes16(hi), swapBytes16(lo)}
	default:
		panic(fmt.Sprintf("modbustest: invalid WordOrder %d", order))
	}
}

// DecodeUint32 reconstructs a uint32 from two consecutive 16-bit Modbus
// registers according to order. Panics on an invalid [WordOrder].
func DecodeUint32(order WordOrder, regs [2]uint16) uint32 {
	switch order {
	case BigEndian:
		return (uint32(regs[0]) << 16) | uint32(regs[1])
	case BigEndianWordSwap:
		return (uint32(regs[1]) << 16) | uint32(regs[0])
	case LittleEndian:
		return (uint32(swapBytes16(regs[1])) << 16) | uint32(swapBytes16(regs[0]))
	case LittleEndianWordSwap:
		return (uint32(swapBytes16(regs[0])) << 16) | uint32(swapBytes16(regs[1]))
	default:
		panic(fmt.Sprintf("modbustest: invalid WordOrder %d", order))
	}
}

// Float32Registers encodes an IEEE-754 float32 into two consecutive 16-bit
// Modbus registers according to order.
func Float32Registers(order WordOrder, v float32) [2]uint16 {
	return Uint32Registers(order, math.Float32bits(v))
}

// DecodeFloat32 reconstructs an IEEE-754 float32 from two consecutive 16-bit
// Modbus registers according to order.
func DecodeFloat32(order WordOrder, regs [2]uint16) float32 {
	return math.Float32frombits(DecodeUint32(order, regs))
}

// Uint64Registers splits v into four consecutive 16-bit Modbus registers
// according to order. Panics on an invalid [WordOrder].
func Uint64Registers(order WordOrder, v uint64) [4]uint16 {
	w0 := uint16(v >> 48)
	w1 := uint16(v >> 32)
	w2 := uint16(v >> 16)
	w3 := uint16(v)
	switch order {
	case BigEndian:
		return [4]uint16{w0, w1, w2, w3}
	case BigEndianWordSwap:
		return [4]uint16{w3, w2, w1, w0}
	case LittleEndian:
		return [4]uint16{swapBytes16(w3), swapBytes16(w2), swapBytes16(w1), swapBytes16(w0)}
	case LittleEndianWordSwap:
		return [4]uint16{swapBytes16(w0), swapBytes16(w1), swapBytes16(w2), swapBytes16(w3)}
	default:
		panic(fmt.Sprintf("modbustest: invalid WordOrder %d", order))
	}
}

// DecodeUint64 reconstructs a uint64 from four consecutive 16-bit Modbus
// registers according to order. Panics on an invalid [WordOrder].
func DecodeUint64(order WordOrder, regs [4]uint16) uint64 {
	switch order {
	case BigEndian:
		return (uint64(regs[0]) << 48) | (uint64(regs[1]) << 32) | (uint64(regs[2]) << 16) | uint64(regs[3])
	case BigEndianWordSwap:
		return (uint64(regs[3]) << 48) | (uint64(regs[2]) << 32) | (uint64(regs[1]) << 16) | uint64(regs[0])
	case LittleEndian:
		return (uint64(swapBytes16(regs[3])) << 48) | (uint64(swapBytes16(regs[2])) << 32) | (uint64(swapBytes16(regs[1])) << 16) | uint64(swapBytes16(regs[0]))
	case LittleEndianWordSwap:
		return (uint64(swapBytes16(regs[0])) << 48) | (uint64(swapBytes16(regs[1])) << 32) | (uint64(swapBytes16(regs[2])) << 16) | uint64(swapBytes16(regs[3]))
	default:
		panic(fmt.Sprintf("modbustest: invalid WordOrder %d", order))
	}
}

// Float64Registers encodes an IEEE-754 float64 into four consecutive 16-bit
// Modbus registers according to order.
func Float64Registers(order WordOrder, v float64) [4]uint16 {
	return Uint64Registers(order, math.Float64bits(v))
}

// DecodeFloat64 reconstructs an IEEE-754 float64 from four consecutive 16-bit
// Modbus registers according to order.
func DecodeFloat64(order WordOrder, regs [4]uint16) float64 {
	return math.Float64frombits(DecodeUint64(order, regs))
}

// CertRole extracts the Modbus/TCP Security authorization role UTF8String from
// cert's [RoleOID] (`1.3.6.1.4.1.50316.802.1`) X.509v3 extension. It returns
// ("", false) if cert is nil, the extension is absent, or the extension value
// is not a valid ASN.1 UTF8String.
func CertRole(cert *x509.Certificate) (string, bool) {
	if cert == nil {
		return "", false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(RoleOID) {
			continue
		}
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &raw)
		if err != nil || len(rest) != 0 {
			return "", false
		}
		if raw.Class != asn1.ClassUniversal || raw.IsCompound || raw.Tag != asn1.TagUTF8String {
			return "", false
		}
		if !utf8.Valid(raw.Bytes) {
			return "", false
		}
		return string(raw.Bytes), true
	}
	return "", false
}
