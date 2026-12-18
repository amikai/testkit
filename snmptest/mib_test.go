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
	// Empty MIB and empty OID edge cases.
	v2Empty, st, idx := evalGet(nil, Version2c, []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}})
	if st != ErrNoError || idx != 0 || v2Empty[0].Value.Type() != TypeNoSuchObject {
		t.Fatalf("empty MIB v2c evalGet = (%+v, %v, %d)", v2Empty, st, idx)
	}
	if isNoSuchInstance([]mibEntry{{oid: MustParseOID("1.3.6.1"), value: Integer(1)}}, nil) {
		t.Fatal("empty reqOID should not report NoSuchInstance")
	}

	// 2-arc OID sibling detection (len(reqOID) == 2).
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

	// Trailing-prefix loop termination when matching prefix entries run to end of slice without exact length match.
	var deepOnly mibStore
	deepOnly.set(MustParseOID("1.3.6.1.2.1.1.1.0.5"), Integer(1), false)
	if isNoSuchInstance(deepOnly.entries, MustParseOID("1.3.6.1.2.1.1.1.1")) {
		t.Fatal("expected NoSuchObject when only deeper grandchild exists under sibling parent")
	}
	if isNoSuchInstance(deepOnly.entries, MustParseOID("1.3.6.1.2.1.1.1")) {
		t.Fatal("expected NoSuchObject when only len+2 grandchild exists")
	}

	// Shorter non-ancestor OID before reqOID must not trigger hasAncestorInstance;
	// ancestor separated by an intermediate non-ancestor entry with matching first two arcs must still be found.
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

	// SNMPv1 evalGet treats stored exception values (NoSuchObject, NoSuchInstance, EndOfMibView) as ErrNoSuchName.
	for i, exc := range []Value{NoSuchObject(), NoSuchInstance(), EndOfMibView()} {
		var s mibStore
		s.set(MustParseOID("1.3.6.1.2.1.1.1.0"), OctetString("ok"), false)
		s.set(MustParseOID("1.3.6.1.2.1.1.2.0"), exc, false)
		req := []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()},
			{OID: MustParseOID("1.3.6.1.2.1.1.2.0"), Value: Null()},
		}
		gotVBs, gotErr, gotIdx := evalGet(s.entries, Version1, req)
		if gotErr != ErrNoSuchName || gotIdx != 2 || gotVBs[0].Value.Type() != TypeNull {
			t.Fatalf("exc[%d] (%v) v1 evalGet = (%+v, %v, %d), want (Null, noSuchName, 2)", i, exc.Type(), gotVBs, gotErr, gotIdx)
		}
	}
}

func TestMIBGetBulkTruncationAndUnequalRepeaters(t *testing.T) {
	var s mibStore
	s.set(MustParseOID("1.3.6.1.4.1.1.1"), OctetString("a1"), false)
	s.set(MustParseOID("1.3.6.1.4.1.2.1"), OctetString("b1"), false)
	s.set(MustParseOID("1.3.6.1.4.1.2.2"), OctetString("b2"), false)

	// Unequal repeater columns: repeater 0 starts at 2.2 (already at last entry) while repeater 1 walks 1.1 -> 2.1 -> 2.2 -> end.
	vbs := evalGetBulk(s.snapshot(), 0, 5, defaultBulkMaxBytes, []VarBind{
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

	// Non-repeaters only (r == 0 with m > 0) and zero maxRepetitions (r > 0 with m == 0).
	nrOnly := evalGetBulk(s.snapshot(), 1, 3, defaultBulkMaxBytes, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.1"), Value: Null()},
	})
	if len(nrOnly) != 1 || nrOnly[0].OID.String() != "1.3.6.1.4.1.1.1" {
		t.Fatalf("non-repeaters only = %+v", nrOnly)
	}
	zeroRep := evalGetBulk(s.snapshot(), 1, 0, defaultBulkMaxBytes, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.1"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.2"), Value: Null()},
	})
	if len(zeroRep) != 1 || zeroRep[0].OID.String() != "1.3.6.1.4.1.1.1" {
		t.Fatalf("zero maxRepetitions = %+v", zeroRep)
	}

	// maxBytes truncation boundary: minBulkMaxBytes (256) truncates large rows, while 255 clamps to defaultBulkMaxBytes (8192).
	var bigStore mibStore
	payload := string(bytes.Repeat([]byte("Z"), 110))
	for i := 1; i <= 5; i++ {
		bigStore.set(OID{1, 3, 6, 1, 4, 1, 9, uint32(i)}, OctetString(payload), false)
	}
	truncated := evalGetBulk(bigStore.snapshot(), 0, 5, minBulkMaxBytes, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
	})
	if len(truncated) != 2 {
		t.Fatalf("maxBytes=256 len = %d, want 2 (~126B each fits 2 rows <= 256B)", len(truncated))
	}
	clamped := evalGetBulk(bigStore.snapshot(), 0, 5, minBulkMaxBytes-1, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
	})
	if len(clamped) != 5 {
		t.Fatalf("maxBytes=255 should clamp to 8192 and return all 5 rows, got %d", len(clamped))
	}

	// Even when row 1 alone exceeds maxBytes (len(out) == 0), GetBulk still emits at least one row.
	var hugeStore mibStore
	hugeStore.set(OID{1, 3, 6, 1, 4, 1, 9, 1}, OctetString(string(bytes.Repeat([]byte("H"), 300))), false)
	hugeStore.set(OID{1, 3, 6, 1, 4, 1, 9, 2}, OctetString("second"), false)
	atLeastOne := evalGetBulk(hugeStore.snapshot(), 0, 5, minBulkMaxBytes, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
	})
	if len(atLeastOne) != 1 {
		t.Fatalf("oversized first row len = %d, want 1", len(atLeastOne))
	}

	// Non-repeater bytes also count toward maxBytes budget before repeater rows (test 2 non-repeaters + 2 repeaters).
	withNRBudget := evalGetBulk(bigStore.snapshot(), 2, 5, 400, []VarBind{
		{OID: MustParseOID("1.3.6.1.4.1.9"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.9.1"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.9.2"), Value: Null()},
		{OID: MustParseOID("1.3.6.1.4.1.9.3"), Value: Null()},
	})
	// Each varbind in bigStore is ~126B: 2 non-repeaters (~252B) + 1 repeater row of 2 (~252B) = ~504B > 400B -> 0 repeater rows!
	if len(withNRBudget) != 2 {
		t.Fatalf("2 non-repeaters + 2 repeaters budget=400 len = %d, want 2", len(withNRBudget))
	}

	// Exact maxBytes equality (totalBytes + rowBytes == maxBytes must NOT truncate) + ended[0] byte accounting.
	ebLen := encodedVarBindLen(VarBind{OID: OID{1, 3, 6, 1, 4, 1, 9, 1}, Value: OctetString(payload)})
	endLen := encodedVarBindLen(VarBind{OID: OID{1, 3, 6, 1, 4, 1, 9, 5}, Value: EndOfMibView()})
	exactTwoRowBudget := (endLen + ebLen) * 2
	if exactTwoRowBudget < minBulkMaxBytes {
		t.Fatalf("unexpectedly small exactTwoRowBudget = %d", exactTwoRowBudget)
	}
	exactFit := evalGetBulk(bigStore.snapshot(), 0, 5, exactTwoRowBudget, []VarBind{
		{OID: OID{1, 3, 6, 1, 4, 1, 9, 5}, Value: Null()}, // already at end -> ended[0] on row 2
		{OID: OID{1, 3, 6, 1, 4, 1, 9}, Value: Null()},
	})
	if len(exactFit) != 4 {
		t.Fatalf("exact maxBytes=%d fit len = %d, want 4 (2 rows x 2 cols)", exactTwoRowBudget, len(exactFit))
	}
	oneByteLess := evalGetBulk(bigStore.snapshot(), 0, 5, exactTwoRowBudget-1, []VarBind{
		{OID: OID{1, 3, 6, 1, 4, 1, 9, 5}, Value: Null()},
		{OID: OID{1, 3, 6, 1, 4, 1, 9}, Value: Null()},
	})
	if len(oneByteLess) != 2 {
		t.Fatalf("maxBytes=%d (1B under) len = %d, want 2 (1 row x 2 cols)", exactTwoRowBudget-1, len(oneByteLess))
	}
}

func TestMIBValidateSetRejectsExceptionsAndZeroValue(t *testing.T) {
	badVals := []Value{NoSuchObject(), NoSuchInstance(), EndOfMibView(), {}}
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

	if got := elapsedEngineTime(time.Time{}); got != 0 {
		t.Fatalf("elapsedEngineTime(zero) = %d, want 0", got)
	}
	if got := elapsedEngineTime(time.Now().Add(time.Hour)); got != 0 {
		t.Fatalf("elapsedEngineTime(future) = %d, want 0", got)
	}
	if got := elapsedEngineTime(time.Now().Add(-time.Duration(math.MaxInt32+100) * time.Second)); got != math.MaxInt32 {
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
