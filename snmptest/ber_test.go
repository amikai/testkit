package snmptest

import (
	"bytes"
	"errors"
	"math"
	"net/netip"
	"testing"
)

func TestBERInt32(t *testing.T) {
	cases := []struct {
		v    int32
		wire []byte
	}{
		{0, []byte{0x02, 0x01, 0x00}},
		{1, []byte{0x02, 0x01, 0x01}},
		{127, []byte{0x02, 0x01, 0x7f}},
		{128, []byte{0x02, 0x02, 0x00, 0x80}},
		{-1, []byte{0x02, 0x01, 0xff}},
		{-128, []byte{0x02, 0x01, 0x80}},
		{-129, []byte{0x02, 0x02, 0xff, 0x7f}},
		{math.MaxInt32, []byte{0x02, 0x04, 0x7f, 0xff, 0xff, 0xff}},
		{math.MinInt32, []byte{0x02, 0x04, 0x80, 0x00, 0x00, 0x00}},
	}
	for _, tc := range cases {
		got := appendBERInt32(nil, tc.v)
		if !bytes.Equal(got, tc.wire) {
			t.Errorf("appendBERInt32(%d) = %x, want %x", tc.v, got, tc.wire)
		}
		r := newBERReader(got)
		decoded, err := r.readInt32()
		if err != nil {
			t.Fatalf("readInt32(%d) error: %v", tc.v, err)
		}
		if decoded != tc.v || r.remaining() != 0 {
			t.Errorf("readInt32(%x) = %d (rem=%d), want %d", got, decoded, r.remaining(), tc.v)
		}
	}

	// Accept padded BER integers occasionally emitted by real SNMP implementations.
	padded := []struct {
		content []byte
		want    int32
	}{
		{[]byte{0x00, 0x00, 0x00, 0x01}, 1},
		{[]byte{0x00, 0x00, 0x7f, 0xff, 0xff, 0xff}, math.MaxInt32},
		{[]byte{0xff, 0xff, 0xff, 0xff}, -1},
		{[]byte{0xff, 0x80, 0x00, 0x00, 0x00}, math.MinInt32},
	}
	for _, tc := range padded {
		got, err := decodeBERInt32(tc.content)
		if err != nil || got != tc.want {
			t.Errorf("decodeBERInt32(%x) = (%d, %v), want (%d, nil)", tc.content, got, err, tc.want)
		}
	}

	if _, err := decodeBERInt32([]byte{0x00, 0x80, 0x00, 0x00, 0x00}); !errors.Is(err, errBERIntegerOverflow) {
		t.Errorf("expected overflow error, got %v", err)
	}
	if _, err := decodeBERInt32(nil); !errors.Is(err, errBERTruncated) {
		t.Errorf("expected truncated error, got %v", err)
	}
}

func TestBERUnsigned(t *testing.T) {
	u32Cases := []struct {
		v    uint32
		wire []byte
	}{
		{0, []byte{0x41, 0x01, 0x00}},
		{127, []byte{0x41, 0x01, 0x7f}},
		{128, []byte{0x41, 0x02, 0x00, 0x80}},
		{0x7fffffff, []byte{0x41, 0x04, 0x7f, 0xff, 0xff, 0xff}},
		{0x80000000, []byte{0x41, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00}},
		{math.MaxUint32, []byte{0x41, 0x05, 0x00, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tc := range u32Cases {
		got := appendBERUint32(nil, byte(TypeCounter32), tc.v)
		if !bytes.Equal(got, tc.wire) {
			t.Errorf("appendBERUint32(%d) = %x, want %x", tc.v, got, tc.wire)
		}
		r := newBERReader(got)
		tag, content, _, err := r.readTLV()
		if err != nil || tag != byte(TypeCounter32) {
			t.Fatalf("readTLV error: %v", err)
		}
		decoded, err := decodeBERUint32(content)
		if err != nil || decoded != tc.v {
			t.Errorf("decodeBERUint32(%x) = (%d, %v), want %d", content, decoded, err, tc.v)
		}
	}

	u64Cases := []struct {
		v    uint64
		wire []byte
	}{
		{0, []byte{0x46, 0x01, 0x00}},
		{128, []byte{0x46, 0x02, 0x00, 0x80}},
		{math.MaxInt64, []byte{0x46, 0x08, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
		{1 << 63, []byte{0x46, 0x09, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{math.MaxUint64, []byte{0x46, 0x09, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tc := range u64Cases {
		got := appendBERUint64(nil, byte(TypeCounter64), tc.v)
		if !bytes.Equal(got, tc.wire) {
			t.Errorf("appendBERUint64(%d) = %x, want %x", tc.v, got, tc.wire)
		}
		r := newBERReader(got)
		_, content, _, err := r.readTLV()
		if err != nil {
			t.Fatalf("readTLV error: %v", err)
		}
		decoded, err := decodeBERUint64(content)
		if err != nil || decoded != tc.v {
			t.Errorf("decodeBERUint64(%x) = (%d, %v), want %d", content, decoded, err, tc.v)
		}
	}

	// Padded unsigned decode
	if got, err := decodeBERUint32([]byte{0x00, 0x00, 0x00, 0x05}); err != nil || got != 5 {
		t.Errorf("padded uint32 = (%d, %v), want 5", got, err)
	}
	if _, err := decodeBERUint32([]byte{0xff}); !errors.Is(err, errBERNegativeUint) {
		t.Errorf("expected negative uint32 error, got %v", err)
	}
	if _, err := decodeBERUint32([]byte{0x01, 0x00, 0x00, 0x00, 0x00}); !errors.Is(err, errBERIntegerOverflow) {
		t.Errorf("expected uint32 overflow, got %v", err)
	}
	if _, err := decodeBERUint64([]byte{0x80}); !errors.Is(err, errBERNegativeUint) {
		t.Errorf("expected negative uint64 error, got %v", err)
	}
	if _, err := decodeBERUint64([]byte{0x01, 0, 0, 0, 0, 0, 0, 0, 0}); !errors.Is(err, errBERIntegerOverflow) {
		t.Errorf("expected uint64 overflow, got %v", err)
	}
}

func TestBERLengths(t *testing.T) {
	for _, size := range []int{0, 1, 127, 128, 255, 256, 65535, 65536} {
		payload := bytes.Repeat([]byte{'a'}, size)
		wire := appendBEROctetString(nil, berTagOctetString, payload)
		if gotHdr := len(wire) - size; gotHdr != berHeaderLen(size) {
			t.Errorf("size=%d header len = %d, berHeaderLen = %d", size, gotHdr, berHeaderLen(size))
		}
		r := newBERReader(wire)
		got, _, err := r.readOctetString()
		if err != nil || len(got) != size || r.remaining() != 0 {
			t.Fatalf("size=%d decode failed: len=%d rem=%d err=%v", size, len(got), r.remaining(), err)
		}
	}

	// 3-byte vs 4-byte definite length encoding and 4-byte length decoding boundaries.
	if got := appendBERLength(nil, 0xffffff); !bytes.Equal(got, []byte{0x83, 0xff, 0xff, 0xff}) || berHeaderLen(0xffffff) != 5 {
		t.Fatalf("0xffffff length = %x (hdr=%d)", got, berHeaderLen(0xffffff))
	}
	if got := appendBERLength(nil, 0x1000000); !bytes.Equal(got, []byte{0x84, 0x01, 0x00, 0x00, 0x00}) || berHeaderLen(0x1000000) != 6 {
		t.Fatalf("0x1000000 length = %x (hdr=%d)", got, berHeaderLen(0x1000000))
	}

	// Non-minimal definite lengths on decode (2-byte zero length and 4-byte length).
	rZero := newBERReader([]byte{0x04, 0x82, 0x00, 0x00})
	if got, _, err := rZero.readOctetString(); err != nil || len(got) != 0 || rZero.remaining() != 0 {
		t.Fatalf("2-byte zero length decode = (%x, rem=%d, err=%v)", got, rZero.remaining(), err)
	}
	rFour := newBERReader([]byte{0x04, 0x84, 0x00, 0x00, 0x00, 0x01, 'z'})
	if got, _, err := rFour.readOctetString(); err != nil || string(got) != "z" || rFour.remaining() != 0 {
		t.Fatalf("4-byte definite length decode = (%q, rem=%d, err=%v)", got, rFour.remaining(), err)
	}

	// Non-minimal definite length on decode (0x82 0x00 0x03).
	r := newBERReader([]byte{0x04, 0x82, 0x00, 0x03, 'a', 'b', 'c'})
	got, _, err := r.readOctetString()
	if err != nil || string(got) != "abc" {
		t.Fatalf("non-minimal definite length decode = (%q, %v)", got, err)
	}

	// Reject indefinite length, reserved 0xff, >4 length bytes, and truncated inputs.
	badInputs := []struct {
		name string
		wire []byte
		want error
	}{
		{"indefinite", []byte{0x30, 0x80, 0x00, 0x00}, errBERIndefiniteLen},
		{"reserved 0xff", []byte{0x30, 0xff, 0x01}, errBERInvalidLength},
		{"5-byte length", []byte{0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00}, errBERInvalidLength},
		{"tag without length", []byte{0x04}, errBERTruncated},
		{"truncated length", []byte{0x04, 0x82, 0x00}, errBERTruncated},
		{"truncated payload", []byte{0x04, 0x05, 'a', 'b'}, errBERTruncated},
		{"empty", nil, errBERTruncated},
	}
	for _, tc := range badInputs {
		r := newBERReader(tc.wire)
		_, _, _, err := r.readTLV()
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestBEROID(t *testing.T) {
	oids := []string{
		"1.3.6.1.2.1.1.1.0",
		"0.0",
		"0.39",
		"1.0",
		"1.39",
		"2.0",
		"2.999.128.16384.4294967295",
		"2.4294967295.1",
	}
	for _, s := range oids {
		want := MustParseOID(s)
		wire, err := appendBEROID(nil, want)
		if err != nil {
			t.Fatalf("appendBEROID(%s) error: %v", s, err)
		}
		r := newBERReader(wire)
		got, err := r.readOID()
		if err != nil {
			t.Fatalf("readOID(%s) error: %v", s, err)
		}
		if !got.Equal(want) {
			t.Errorf("OID roundtrip %s: got %s", want, got)
		}
	}

	// Well-known BER bytes for 1.3.6.1.2.1.1.1.0
	wire, err := appendBEROID(nil, MustParseOID("1.3.6.1.2.1.1.1.0"))
	if err != nil {
		t.Fatal(err)
	}
	wantWire := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	if !bytes.Equal(wire, wantWire) {
		t.Errorf("sysDescr OID wire = %x, want %x", wire, wantWire)
	}

	// Malformed OID payloads
	for _, bad := range [][]byte{
		{},
		{0x80, 0x01},                         // non-minimal VLQ
		{0x2b, 0x81},                         // truncated VLQ
		{0x2b, 0x90, 0x80, 0x80, 0x80, 0x00}, // > MaxUint32 arc
		{0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}, // uint64 overflow
	} {
		if _, err := decodeBEROID(bad); !errors.Is(err, errBERInvalidOID) {
			t.Errorf("decodeBEROID(%x) = %v, want errBERInvalidOID", bad, err)
		}
	}
}

func TestBERAllValueTypes(t *testing.T) {
	values := []Value{
		Integer(0),
		Integer(-123456),
		Integer(math.MaxInt32),
		OctetString("hello world"),
		Bytes(nil),
		Null(),
		ObjectID("1.3.6.1.2.1.1.1.0"),
		IPv4(10, 20, 30, 40),
		Counter32(0),
		Counter32(math.MaxUint32),
		Gauge32(12345),
		TimeTicks(987654321),
		Opaque([]byte{0x01, 0x02, 0x03}),
		Counter64(0),
		Counter64(math.MaxUint64),
		NoSuchObject(),
		NoSuchInstance(),
		EndOfMibView(),
	}
	for _, want := range values {
		wire, err := appendBERValue(nil, want)
		if err != nil {
			t.Fatalf("appendBERValue(%v) error: %v", want.Type(), err)
		}
		r := newBERReader(wire)
		tag, content, _, err := r.readTLV()
		if err != nil {
			t.Fatalf("readTLV(%v) error: %v", want.Type(), err)
		}
		got, err := decodeBERValue(tag, content)
		if err != nil {
			t.Fatalf("decodeBERValue(%v) error: %v", want.Type(), err)
		}
		if !got.Equal(want) {
			t.Errorf("roundtrip %v: got %v, want %v", want.Type(), got, want)
		}
	}

	if _, err := decodeBERValue(byte(TypeIPAddress), []byte{1, 2, 3}); err == nil {
		t.Error("expected error for 3-byte IPAddress")
	}
	if _, err := decodeBERValue(byte(TypeNull), []byte{0x00}); err == nil {
		t.Error("expected error for non-empty Null")
	}
	if _, err := decodeBERValue(byte(TypeNoSuchObject), []byte{0x00}); err == nil {
		t.Error("expected error for non-empty NoSuchObject")
	}
	if _, err := decodeBERValue(0x7f, nil); err == nil {
		t.Error("expected error for unknown value tag")
	}
	if _, err := appendBERValue(nil, Value{typ: TypeIPAddress, ipVal: netip.MustParseAddr("2001:db8::1")}); err == nil {
		t.Error("expected error for IPv6 Value in appendBERValue")
	}
	if _, err := appendBERValue(nil, Value{typ: TypeIPAddress}); err == nil {
		t.Error("expected error for zero IP Value in appendBERValue")
	}
}
