package modbustest

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math"
	"reflect"
	"testing"
	"testing/iotest"
)

func TestFrameEncodeParseAndReadFrame(t *testing.T) {
	t.Parallel()

	orig := Frame{
		Header: MBAPHeader{
			TransactionID: 0x4243,
			ProtocolID:    ProtocolIDModbus,
			UnitID:        17,
		},
		Function: FuncReadHoldingRegisters,
		Data:     []byte{0x00, 0x64, 0x00, 0x03},
	}

	wire, err := orig.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(wire) != 12 {
		t.Fatalf("wire len = %d, want 12", len(wire))
	}

	var decoded Frame
	if err := decoded.UnmarshalBinary(wire); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if decoded.Header.TransactionID != 0x4243 || decoded.Header.Length != 6 || decoded.Header.UnitID != 17 ||
		decoded.Function != FuncReadHoldingRegisters || !bytes.Equal(decoded.Data, orig.Data) {
		t.Fatalf("decoded = %+v", decoded)
	}
	if decoded.IsException() || decoded.Exception() != ExceptionNone {
		t.Fatalf("unexpected exception state on normal frame: %+v", decoded)
	}

	excFrame := Frame{
		Header:   MBAPHeader{TransactionID: 9, UnitID: 1},
		Function: FuncWriteSingleCoil | ExceptionBit,
		Data:     []byte{byte(ExceptionIllegalDataValue)},
	}
	if !excFrame.IsException() || excFrame.Exception() != ExceptionIllegalDataValue {
		t.Fatalf("expected IllegalDataValue exception, got %v / %v", excFrame.IsException(), excFrame.Exception())
	}
	if got := excFrame.Function.String(); got != "Exception(WriteSingleCoil(0x05))" {
		t.Fatalf("Function.String() = %q", got)
	}
	if got := ExceptionIllegalDataValue.String(); got != "IllegalDataValue(0x03)" {
		t.Fatalf("ExceptionCode.String() = %q", got)
	}

	// Error cases in ParseFrame / MarshalBinary.
	if _, err := (Frame{Header: MBAPHeader{ProtocolID: 1}}).MarshalBinary(); !errors.Is(err, ErrInvalidProtocolID) {
		t.Fatalf("non-zero ProtocolID MarshalBinary err = %v", err)
	}
	if _, err := (Frame{Data: make([]byte, 65534)}).MarshalBinary(); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversized MarshalBinary err = %v", err)
	}
	if _, err := ParseFrame(wire[:6]); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("short header ParseFrame err = %v", err)
	}
	if _, err := ParseFrame(wire[:10]); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("short body ParseFrame err = %v", err)
	}
	if _, err := ParseFrame(append(bytes.Clone(wire), 0x00)); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("trailing byte ParseFrame err = %v", err)
	}
	badProto := bytes.Clone(wire)
	badProto[3] = 0x01
	if _, err := ParseFrame(badProto); !errors.Is(err, ErrInvalidProtocolID) {
		t.Fatalf("bad ProtocolID ParseFrame err = %v", err)
	}
	badLen := bytes.Clone(wire)
	badLen[4], badLen[5] = 0x00, 0x01
	if _, err := ParseFrame(badLen); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("Length=1 ParseFrame err = %v", err)
	}

	// ReadFrame clean EOF, partial header, oversized PDU, and >4KiB windowed read.
	if _, _, err := ReadFrame(bytes.NewReader(nil), MaxPDULength); !errors.Is(err, io.EOF) {
		t.Fatalf("empty ReadFrame err = %v, want io.EOF", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(wire[:3]), MaxPDULength); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("partial header ReadFrame err = %v, want ErrTruncatedFrame", err)
	}
	largePayload := bytes.Repeat([]byte{0xAB, 0xCD}, 3000) // 6000 bytes (> 4KiB window)
	largeWire, err := (Frame{
		Header:   MBAPHeader{TransactionID: 77, UnitID: 2},
		Function: FuncReadHoldingRegisters,
		Data:     largePayload,
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(largeWire), MaxPDULength); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("default cap ReadFrame err = %v, want ErrFrameTooLarge", err)
	}
	rf, rawGot, err := ReadFrame(bytes.NewReader(largeWire), 8192)
	if err != nil {
		t.Fatalf("raised cap ReadFrame: %v", err)
	}
	if !bytes.Equal(rawGot, largeWire) || !bytes.Equal(rf.Data, largePayload) {
		t.Fatal("windowed ReadFrame payload mismatch")
	}
}

func TestCoilsRegistersAndWordOrderCodecs(t *testing.T) {
	t.Parallel()

	coils := []bool{true, false, true, true, false, false, false, true, false, true}
	packedCoils := PackCoils(coils)
	// Byte 0: bits 0,2,3,7 => 0x8D; Byte 1: bit 1 => 0x02 (high padding bits zero).
	if !bytes.Equal(packedCoils, []byte{0x8D, 0x02}) {
		t.Fatalf("PackCoils = %#x, want 0x8d02", packedCoils)
	}
	if got := UnpackCoils([]byte{0x8D, 0xFA}, len(coils)); !reflect.DeepEqual(got, coils) {
		t.Fatalf("UnpackCoils = %v, want %v", got, coils)
	}
	if PackCoils(nil) != nil || UnpackCoils(packedCoils, 0) != nil {
		t.Fatal("expected nil on empty PackCoils/UnpackCoils")
	}

	regs := []uint16{0x0102, 0xFEFF, 0x0000}
	packedRegs := PackRegisters(regs)
	unpackedRegs, err := UnpackRegisters(packedRegs)
	if err != nil || !reflect.DeepEqual(unpackedRegs, regs) {
		t.Fatalf("UnpackRegisters = (%v, %v), want %v", unpackedRegs, err, regs)
	}
	if _, err := UnpackRegisters([]byte{0x01}); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("odd byte UnpackRegisters err = %v", err)
	}

	const u32 uint32 = 0x0A0B0C0D
	want32 := map[WordOrder][2]uint16{
		BigEndian:            {0x0A0B, 0x0C0D},
		BigEndianWordSwap:    {0x0C0D, 0x0A0B},
		LittleEndian:         {0x0D0C, 0x0B0A},
		LittleEndianWordSwap: {0x0B0A, 0x0D0C},
	}
	for order, want := range want32 {
		got := Uint32Registers(order, u32)
		if got != want {
			t.Fatalf("Uint32Registers(%d) = %#04x, want %#04x", order, got, want)
		}
		if dec := DecodeUint32(order, got); dec != u32 {
			t.Fatalf("DecodeUint32(%d) = %#08x, want %#08x", order, dec, u32)
		}
		f32 := float32(-123.625)
		if decF := DecodeFloat32(order, Float32Registers(order, f32)); decF != f32 {
			t.Fatalf("Float32 round-trip(%d) = %v, want %v", order, decF, f32)
		}
	}

	const u64 uint64 = 0x0102030405060708
	want64 := map[WordOrder][4]uint16{
		BigEndian:            {0x0102, 0x0304, 0x0506, 0x0708},
		BigEndianWordSwap:    {0x0708, 0x0506, 0x0304, 0x0102},
		LittleEndian:         {0x0807, 0x0605, 0x0403, 0x0201},
		LittleEndianWordSwap: {0x0201, 0x0403, 0x0605, 0x0807},
	}
	for order, want := range want64 {
		got := Uint64Registers(order, u64)
		if got != want {
			t.Fatalf("Uint64Registers(%d) = %#04x, want %#04x", order, got, want)
		}
		if dec := DecodeUint64(order, got); dec != u64 {
			t.Fatalf("DecodeUint64(%d) = %#016x, want %#016x", order, dec, u64)
		}
		f64 := math.Pi * -1e9
		if decF := DecodeFloat64(order, Float64Registers(order, f64)); decF != f64 {
			t.Fatalf("Float64 round-trip(%d) = %v, want %v", order, decF, f64)
		}
	}

	for _, fn := range []func(){
		func() { _ = Uint32Registers(WordOrder(99), 1) },
		func() { _ = DecodeUint32(WordOrder(99), [2]uint16{}) },
		func() { _ = Uint64Registers(WordOrder(99), 1) },
		func() { _ = DecodeUint64(WordOrder(99), [4]uint16{}) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("expected panic on invalid WordOrder")
				}
			}()
			fn()
		}()
	}
}

func TestCertRoleValidation(t *testing.T) {
	t.Parallel()

	if role, ok := CertRole(nil); ok || role != "" {
		t.Fatalf("CertRole(nil) = (%q, %v)", role, ok)
	}

	validDER, err := asn1.MarshalWithParams("Operator", "utf8")
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		Extensions: []pkix.Extension{{Id: RoleOID, Value: validDER}},
	}
	if role, ok := CertRole(cert); !ok || role != "Operator" {
		t.Fatalf("CertRole(valid UTF8String) = (%q, %v), want (\"Operator\", true)", role, ok)
	}

	// PrintableString (tag 0x13) instead of UTF8String (tag 0x0C) must be rejected.
	printableDER, err := asn1.MarshalWithParams("Operator", "printable")
	if err != nil {
		t.Fatal(err)
	}
	badTagCert := &x509.Certificate{
		Extensions: []pkix.Extension{{Id: RoleOID, Value: printableDER}},
	}
	if role, ok := CertRole(badTagCert); ok || role != "" {
		t.Fatalf("CertRole(PrintableString) = (%q, %v), want false", role, ok)
	}

	// Trailing bytes after UTF8String must be rejected.
	trailingCert := &x509.Certificate{
		Extensions: []pkix.Extension{{Id: RoleOID, Value: append(bytes.Clone(validDER), 0x00)}},
	}
	if role, ok := CertRole(trailingCert); ok || role != "" {
		t.Fatalf("CertRole(trailing bytes) = (%q, %v), want false", role, ok)
	}

	// Invalid UTF-8 inside raw tag 0x0C must be rejected.
	badUTF8Cert := &x509.Certificate{
		Extensions: []pkix.Extension{{Id: RoleOID, Value: []byte{0x0C, 0x02, 0xFF, 0xFE}}},
	}
	if role, ok := CertRole(badUTF8Cert); ok || role != "" {
		t.Fatalf("CertRole(invalid UTF-8) = (%q, %v), want false", role, ok)
	}
}

func TestReadFrameReportsPartialFrameOnReadError(t *testing.T) {
	t.Parallel()
	errReset := errors.New("connection reset")
	wire, err := (Frame{Function: FuncReadHoldingRegisters, Data: u16Pair(0, 1)}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	large, err := (Frame{Function: 0x41, Data: make([]byte, 5000)}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		got         []byte
		wantPartial bool
	}{
		{"frame boundary", nil, false},
		{"inside header", wire[:3], true},
		{"after header", wire[:MBAPHeaderLength], true},
		{"inside PDU", wire[:MBAPHeaderLength+2], true},
		{"inside large PDU", large[:4500], true},
	} {
		_, _, err := ReadFrame(io.MultiReader(bytes.NewReader(tc.got), iotest.ErrReader(errReset)), 6000)
		if !errors.Is(err, errReset) || errors.Is(err, ErrTruncatedFrame) != tc.wantPartial {
			t.Errorf("%s: err = %v, want ErrTruncatedFrame = %v with the read error", tc.name, err, tc.wantPartial)
		}
	}
}
