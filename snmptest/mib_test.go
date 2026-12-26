package snmptest

import (
	"bytes"
	"context"
	"math"
	"net"
	"testing"
	"time"
)

type stubNetAddr string

func (a stubNetAddr) Network() string { return "udp" }
func (a stubNetAddr) String() string  { return string(a) }

func TestMIBNoSuchInstanceAndExceptionBoundaries(t *testing.T) {
	v2Empty, st, idx, _ := evalGet(nil, Version2c, []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}})
	if st != ErrNoError || idx != 0 || v2Empty[0].Value.Type() != TypeNoSuchObject {
		t.Fatalf("empty MIB v2c evalGet = (%+v, %v, %d)", v2Empty, st, idx)
	}
	if isNoSuchInstance([]mibEntry{{oid: MustParseOID("1.3.6.1"), value: Integer(1)}}, nil) {
		t.Fatal("empty reqOID should not report NoSuchInstance")
	}

	var twoArcStore mibStore
	twoArcStore.set(OID{1, 3}, Integer(7), false)
	if !isNoSuchInstance(twoArcStore.entries, OID{1, 4}) {
		t.Fatal("expected 2-arc sibling OID{1,4} to be NoSuchInstance when OID{1,3} exists")
	}
	if isNoSuchInstance(twoArcStore.entries, OID{2, 4}) {
		t.Fatal("expected OID{2,4} to be NoSuchObject when only OID{1,3} exists")
	}
	if hasSiblingInstance(twoArcStore.entries, OID{1}) {
		t.Fatal("1-arc OID must not match hasSiblingInstance")
	}

	var deepOnly mibStore
	deepOnly.set(MustParseOID("1.3.6.1.2.1.1.1.0.5"), Integer(1), false)
	if isNoSuchInstance(deepOnly.entries, MustParseOID("1.3.6.1.2.1.1.1.1")) {
		t.Fatal("expected NoSuchObject when only deeper grandchild exists under sibling parent")
	}
	if isNoSuchInstance(deepOnly.entries, MustParseOID("1.3.6.1.2.1.1.1")) {
		t.Fatal("expected NoSuchObject when only len+2 grandchild exists")
	}

	var ancStore mibStore
	ancStore.set(MustParseOID("1.3.5"), Integer(1), false)
	ancStore.set(MustParseOID("1.3.6.1"), Integer(2), false)
	ancStore.set(MustParseOID("1.3.6.1.2.0"), Integer(3), false)
	if isNoSuchInstance(ancStore.entries, MustParseOID("1.3.50.1.0")) {
		t.Fatal("shorter non-prefix 1.3.5 must not match 1.3.50.1.0 as ancestor")
	}
	if !isNoSuchInstance(ancStore.entries, MustParseOID("1.3.6.1.9.0")) {
		t.Fatal("expected ancestor 1.3.6.1 to match 1.3.6.1.9.0 across intermediate 1.3.6.1.2.0")
	}

	for i, exc := range []Value{NoSuchObject(), NoSuchInstance(), EndOfMibView()} {
		var s mibStore
		s.set(MustParseOID("1.3.6.1.2.1.1.1.0"), OctetString("ok"), false)
		s.set(MustParseOID("1.3.6.1.2.1.1.2.0"), exc, false)
		req := []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()},
			{OID: MustParseOID("1.3.6.1.2.1.1.2.0"), Value: Null()},
		}
		gotVBs, gotErr, gotIdx, _ := evalGet(s.entries, Version1, req)
		if gotErr != ErrNoSuchName || gotIdx != 2 || gotVBs[0].Value.Type() != TypeNull {
			t.Fatalf("exc[%d] (%v) v1 evalGet = (%+v, %v, %d), want (Null, noSuchName, 2)", i, exc.Type(), gotVBs, gotErr, gotIdx)
		}
		nextReq := []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1"), Value: Null()},
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()},
		}
		nextVBs, nextErr, nextIdx, _ := evalGetNext(s.entries, Version1, nextReq)
		if nextErr != ErrNoSuchName || nextIdx != 2 || nextVBs[0].Value.Type() != TypeNull || nextVBs[1].Value.Type() != TypeNull {
			t.Fatalf("exc[%d] (%v) v1 evalGetNext = (%+v, %v, %d), want (Null, noSuchName, 2)", i, exc.Type(), nextVBs, nextErr, nextIdx)
		}
	}
	// Guard 32-bit int multiplication overflow in evalGetBulk preallocation when maxRepetitions is MaxInt32.
	bulkOut, _, _, _ := evalGetBulk(nil, 0, 1<<31-1, defaultBulkMaxBytes, []VarBind{
		{OID: OID{1, 3}, Value: Null()},
		{OID: OID{1, 4}, Value: Null()},
	})
	if len(bulkOut) != 2 || bulkOut[0].Value.Type() != TypeEndOfMibView || bulkOut[1].Value.Type() != TypeEndOfMibView {
		t.Fatalf("evalGetBulk MaxInt32 empty store = %+v", bulkOut)
	}
}

func TestMIBGetBulkTruncationAndUnequalRepeaters(t *testing.T) {
	var s mibStore
	s.set(MustParseOID("1.3.6.1.4.1.1.1"), OctetString("a1"), false)
	s.set(MustParseOID("1.3.6.1.4.1.2.1"), OctetString("b1"), false)
	s.set(MustParseOID("1.3.6.1.4.1.2.2"), OctetString("b2"), false)

	vbs, _, _, _ := evalGetBulk(s.snapshot(), 0, 5, defaultBulkMaxBytes, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.2.2"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.1"), Value: Null()},
	})
	if len(vbs) != 8 {
		t.Fatalf("unequal repeaters len = %d, want 8 (4 rows x 2 cols): %+v", len(vbs), vbs)
	}
	for row := range 4 {
		if vbs[row*2].Value.Type() != TypeEndOfMibView {
			t.Fatalf("row %d col 0 = %v, want EndOfMibView", row, vbs[row*2].Value.Type())
		}
	}
	if vbs[1].OID.String() != "1.3.6.1.4.1.1.1" || vbs[3].OID.String() != "1.3.6.1.4.1.2.1" ||
		vbs[5].OID.String() != "1.3.6.1.4.1.2.2" || vbs[7].Value.Type() != TypeEndOfMibView {
		t.Fatalf("unexpected repeater 1 progression: %+v", vbs)
	}

	nrOnly, _, _, _ := evalGetBulk(s.snapshot(), 1, 3, defaultBulkMaxBytes, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.1"), Value: Null()},
	})
	if len(nrOnly) != 1 || nrOnly[0].OID.String() != "1.3.6.1.4.1.1.1" {
		t.Fatalf("non-repeaters only = %+v", nrOnly)
	}
	zeroRep, _, _, _ := evalGetBulk(s.snapshot(), 1, 0, defaultBulkMaxBytes, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.1"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.2"), Value: Null()},
	})
	if len(zeroRep) != 1 || zeroRep[0].OID.String() != "1.3.6.1.4.1.1.1" {
		t.Fatalf("zero maxRepetitions = %+v", zeroRep)
	}

	var bigStore mibStore
	payload := string(bytes.Repeat([]byte("Z"), 110))
	for i := 1; i <= 5; i++ {
		bigStore.set(OID{1, 3, 6, 1, 4, 1, 9, uint32(i)}, OctetString(payload), false)
	}
	truncated, _, _, _ := evalGetBulk(bigStore.snapshot(), 0, 5, 256, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
	})
	if len(truncated) != 2 {
		t.Fatalf("maxBytes=256 len = %d, want 2 (~126B each fits 2 rows <= 256B)", len(truncated))
	}
	for _, tooSmall := range []int{100, 0, -1} {
		oneRow, _, _, _ := evalGetBulk(bigStore.snapshot(), 0, 5, tooSmall, []VarBind{
			{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
		})
		if len(oneRow) != 1 {
			t.Fatalf("maxBytes=%d len = %d, want 1", tooSmall, len(oneRow))
		}
	}

	var hugeStore mibStore
	hugeStore.set(OID{1, 3, 6, 1, 4, 1, 9, 1}, OctetString(string(bytes.Repeat([]byte("H"), 300))), false)
	hugeStore.set(OID{1, 3, 6, 1, 4, 1, 9, 2}, OctetString("second"), false)
	atLeastOne, _, _, _ := evalGetBulk(hugeStore.snapshot(), 0, 5, 256, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
	})
	if len(atLeastOne) != 1 {
		t.Fatalf("oversized first row len = %d, want 1", len(atLeastOne))
	}

	withNRBudget, _, _, _ := evalGetBulk(bigStore.snapshot(), 2, 5, 400, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.9.1"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.9.2"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.9.3"), Value: Null()},
	})
	if len(withNRBudget) != 2 {
		t.Fatalf("2 non-repeaters + 2 repeaters budget=400 len = %d, want 2", len(withNRBudget))
	}

	ebLen := encodedVarBindLen(VarBind{OID: OID{1, 3, 6, 1, 4, 1, 9, 1}, Value: OctetString(payload)})
	endLen := encodedVarBindLen(VarBind{OID: OID{1, 3, 6, 1, 4, 1, 9, 5}, Value: EndOfMibView()})
	exactTwoRowBudget := (endLen + ebLen) * 2
	exactFit, _, _, _ := evalGetBulk(bigStore.snapshot(), 0, 5, exactTwoRowBudget, []VarBind{
		{OID: OID{1, 3, 6, 1, 4, 1, 9, 5}, Value: Null()},
		{OID: OID{1, 3, 6, 1, 4, 1, 9}, Value: Null()},
	})
	if len(exactFit) != 4 {
		t.Fatalf("exact maxBytes=%d fit len = %d, want 4 (2 rows x 2 cols)", exactTwoRowBudget, len(exactFit))
	}
	oneByteLess, _, _, _ := evalGetBulk(bigStore.snapshot(), 0, 5, exactTwoRowBudget-1, []VarBind{
		{OID: OID{1, 3, 6, 1, 4, 1, 9, 5}, Value: Null()},
		{OID: OID{1, 3, 6, 1, 4, 1, 9}, Value: Null()},
	})
	if len(oneByteLess) != 2 {
		t.Fatalf("maxBytes=%d (1B under) len = %d, want 2 (1 row x 2 cols)", exactTwoRowBudget-1, len(oneByteLess))
	}
}

func TestMIBValidateSetRejectsExceptionsAndZeroValue(t *testing.T) {
	badVals := []Value{NoSuchObject(), NoSuchInstance(), EndOfMibView(), Null(), {}}
	for i, bad := range badVals {
		vbs := []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.4.0"), Value: OctetString("valid")},
			{OID: MustParseOID("1.3.6.1.2.1.1.5.0"), Value: bad},
		}
		if st, idx := validateSet(nil, Version1, vbs); st != ErrBadValue || idx != 2 {
			t.Errorf("badVals[%d] v1 validateSet = (%v, %d), want (badValue, 2)", i, st, idx)
		}
		if st, idx := validateSet(nil, Version2c, vbs); st != ErrWrongType || idx != 2 {
			t.Errorf("badVals[%d] v2c validateSet = (%v, %d), want (wrongType, 2)", i, st, idx)
		}
	}
}

func TestEngineHelpersAndTimeWindowBoundaries(t *testing.T) {
	if inTimeWindow(849, 1000) || !inTimeWindow(850, 1000) || !inTimeWindow(1150, 1000) || inTimeWindow(1151, 1000) {
		t.Fatal("inTimeWindow 150s inclusive boundary check failed")
	}

	now := time.Unix(1700000000, 0).UTC()
	if got := elapsedEngineTime(time.Time{}, now); got != 0 {
		t.Fatalf("elapsedEngineTime(zero) = %d, want 0", got)
	}
	if got := elapsedEngineTime(now.Add(time.Hour), now); got != 0 {
		t.Fatalf("elapsedEngineTime(future) = %d, want 0", got)
	}
	if got := elapsedEngineTime(now.Add(-time.Duration(math.MaxInt32+100)*time.Second), now); got != math.MaxInt32 {
		t.Fatalf("elapsedEngineTime(overflow) = %d, want MaxInt32", got)
	}

	if ap, ok := addrToAddrPort(nil); ok || ap.IsValid() {
		t.Fatalf("addrToAddrPort(nil) = (%v, %v)", ap, ok)
	}
	var typedNilUDP *net.UDPAddr
	if ap, ok := addrToAddrPort(typedNilUDP); ok || ap.IsValid() {
		t.Fatalf("addrToAddrPort(typed nil *UDPAddr) = (%v, %v)", ap, ok)
	}
	if ap, ok := addrToAddrPort(&net.UDPAddr{}); ok || ap.IsValid() {
		t.Fatalf("addrToAddrPort(empty UDPAddr) = (%v, %v)", ap, ok)
	}
	if ap, ok := addrToAddrPort(stubNetAddr("192.0.2.10:161")); !ok || ap.String() != "192.0.2.10:161" {
		t.Fatalf("addrToAddrPort(stubNetAddr) = (%v, %v)", ap, ok)
	}
	if ap, ok := addrToAddrPort(stubNetAddr("not-an-addr")); ok || ap.IsValid() {
		t.Fatalf("addrToAddrPort(invalid stub) = (%v, %v)", ap, ok)
	}

	if got := dialableAddr(&net.UDPAddr{IP: net.IPv4zero, Port: 1161}); got != "127.0.0.1:1161" {
		t.Fatalf("dialableAddr(0.0.0.0:1161) = %q", got)
	}
	if got := dialableAddr(&net.UDPAddr{IP: net.IPv6unspecified, Port: 1161}); got != "[::1]:1161" {
		t.Fatalf("dialableAddr([::]:1161) = %q", got)
	}
	if got := dialableAddr(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1161}); got != "127.0.0.1:1161" {
		t.Fatalf("dialableAddr(127.0.0.1:1161) = %q", got)
	}
	if got := dialableAddr(stubNetAddr("custom-endpoint")); got != "custom-endpoint" {
		t.Fatalf("dialableAddr(invalid addr) = %q", got)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if sleepContext(canceled, 0) {
		t.Fatal("sleepContext(canceled, 0) = true, want false")
	}
	if !sleepContext(context.Background(), 0) {
		t.Fatal("sleepContext(active, 0) = false, want true")
	}
}
