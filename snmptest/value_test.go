package snmptest

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestValueTypeString(t *testing.T) {
	cases := []struct {
		typ  ValueType
		want string
	}{
		{TypeInteger, "Integer"},
		{TypeOctetString, "OctetString"},
		{TypeNull, "Null"},
		{TypeObjectIdentifier, "ObjectIdentifier"},
		{TypeIPAddress, "IPAddress"},
		{TypeCounter32, "Counter32"},
		{TypeGauge32, "Gauge32"},
		{TypeTimeTicks, "TimeTicks"},
		{TypeOpaque, "Opaque"},
		{TypeCounter64, "Counter64"},
		{TypeNoSuchObject, "NoSuchObject"},
		{TypeNoSuchInstance, "NoSuchInstance"},
		{TypeEndOfMibView, "EndOfMibView"},
		{ValueType(0x99), "ValueType(0x99)"},
	}
	for _, tc := range cases {
		if got := tc.typ.String(); got != tc.want {
			t.Errorf("ValueType(0x%02x).String() = %q, want %q", byte(tc.typ), got, tc.want)
		}
	}
}

func TestValueConstructorsAndAccessors(t *testing.T) {
	iv := Integer(-42)
	if iv.Type() != TypeInteger || iv.String() != "-42" {
		t.Fatalf("Integer: type=%v str=%q", iv.Type(), iv.String())
	}
	if got, ok := iv.Int32(); !ok || got != -42 {
		t.Fatalf("Int32() = %d, %v", got, ok)
	}
	if _, ok := iv.Uint32(); ok {
		t.Fatal("Integer.Uint32() should be false")
	}

	sv := OctetString("router-1")
	if sv.Type() != TypeOctetString || sv.String() != "router-1" {
		t.Fatalf("OctetString: type=%v str=%q", sv.Type(), sv.String())
	}
	if got, ok := sv.Bytes(); !ok || string(got) != "router-1" {
		t.Fatalf("Bytes() = %q, %v", got, ok)
	}

	src := []byte{1, 2, 3}
	bv := Bytes(src)
	src[0] = 99
	gotB, ok := bv.Bytes()
	if !ok || !bytes.Equal(gotB, []byte{1, 2, 3}) {
		t.Fatalf("Bytes constructor aliased input slice: %v", gotB)
	}
	gotB[1] = 88
	gotB2, _ := bv.Bytes()
	if !bytes.Equal(gotB2, []byte{1, 2, 3}) {
		t.Fatalf("Bytes() accessor aliased internal slice: %v", gotB2)
	}

	ovSrc := []byte{0xde, 0xad}
	ov := Opaque(ovSrc)
	ovSrc[0] = 0x00
	if ov.Type() != TypeOpaque || ov.String() != "0xdead" {
		t.Fatalf("Opaque: type=%v str=%q", ov.Type(), ov.String())
	}
	if got, ok := ov.Bytes(); !ok || !bytes.Equal(got, []byte{0xde, 0xad}) {
		t.Fatalf("Opaque.Bytes() = %x, %v", got, ok)
	}

	nv := Null()
	if nv.Type() != TypeNull || nv.String() != "null" {
		t.Fatalf("Null: type=%v str=%q", nv.Type(), nv.String())
	}

	oidSrc := MustParseOID("1.3.6.1.4.1")
	oidV := OIDValue(oidSrc)
	oidSrc[0] = 2
	gotOID, ok := oidV.OID()
	if !ok || gotOID.String() != "1.3.6.1.4.1" {
		t.Fatalf("OIDValue aliased input: %v", gotOID)
	}
	gotOID[1] = 99
	if oidV.String() != "1.3.6.1.4.1" {
		t.Fatalf("OID() accessor aliased internal slice: %s", oidV.String())
	}
	if !ObjectID(".1.3.6.1.4.1").Equal(oidV) {
		t.Fatal("ObjectID and OIDValue should be Equal")
	}

	ipv := IPv4(192, 0, 2, 10)
	if ipv.Type() != TypeIPAddress || ipv.String() != "192.0.2.10" {
		t.Fatalf("IPv4: type=%v str=%q", ipv.Type(), ipv.String())
	}
	if got, ok := ipv.IP(); !ok || got != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("IP() = %v, %v", got, ok)
	}
	mapped := IPAddress(netip.MustParseAddr("::ffff:192.0.2.10"))
	if !mapped.Equal(ipv) {
		t.Fatalf("IPAddress did not unmap IPv4-in-IPv6: %v", mapped)
	}

	for _, tc := range []struct {
		v    Value
		typ  ValueType
		want uint32
	}{
		{Counter32(100), TypeCounter32, 100},
		{Gauge32(200), TypeGauge32, 200},
		{TimeTicks(300), TypeTimeTicks, 300},
	} {
		if tc.v.Type() != tc.typ {
			t.Errorf("got type %v, want %v", tc.v.Type(), tc.typ)
		}
		if got, ok := tc.v.Uint32(); !ok || got != tc.want {
			t.Errorf("%v.Uint32() = %d, %v", tc.typ, got, ok)
		}
		if _, ok := tc.v.Uint64(); ok {
			t.Errorf("%v.Uint64() should be false", tc.typ)
		}
	}

	c64 := Counter64(1 << 63)
	if c64.Type() != TypeCounter64 || c64.String() != "9223372036854775808" {
		t.Fatalf("Counter64: type=%v str=%q", c64.Type(), c64.String())
	}
	if got, ok := c64.Uint64(); !ok || got != 1<<63 {
		t.Fatalf("Uint64() = %d, %v", got, ok)
	}
	if _, ok := c64.Uint32(); ok {
		t.Fatal("Counter64.Uint32() should be false")
	}

	if NoSuchObject().String() != "noSuchObject" || NoSuchInstance().String() != "noSuchInstance" || EndOfMibView().String() != "endOfMibView" {
		t.Fatal("unexpected exception string formatting")
	}
	if NoSuchObject().Equal(NoSuchInstance()) {
		t.Fatal("different exception values must not be Equal")
	}
	if !Bytes(nil).Equal(OctetString("")) {
		t.Fatal("empty Bytes and empty OctetString should be Equal")
	}
}

func TestIPAddressPanicsOnInvalid(t *testing.T) {
	for _, addr := range []netip.Addr{{}, netip.MustParseAddr("2001:db8::1")} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("IPAddress(%q) did not panic", addr)
				}
			}()
			_ = IPAddress(addr)
		}()
	}
}

func TestVarBindClone(t *testing.T) {
	vb := VarBind{
		OID:   MustParseOID("1.3.6.1.2.1.1.1.0"),
		Value: Bytes([]byte("hello")),
	}
	cp := vb.Clone()
	cp.OID[0] = 2
	cp.Value.bytesVal[0] = 'X'
	if vb.OID[0] != 1 {
		t.Fatal("VarBind.Clone aliased OID")
	}
	if vb.Value.String() != "hello" {
		t.Fatalf("VarBind.Clone aliased Value bytes: got %q", vb.Value.String())
	}

	oidVal := OIDValue(MustParseOID("1.3.6.1.4.1"))
	oidCp := oidVal.Clone()
	oidCp.oidVal[0] = 2
	if oidVal.String() != "1.3.6.1.4.1" {
		t.Fatalf("Value.Clone aliased OIDValue: got %q", oidVal.String())
	}
}
