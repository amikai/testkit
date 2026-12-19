package snmp_test

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/amikai/testkit/snmptest"
)

type fuzzByteReader struct {
	b   []byte
	pos int
}

func (r *fuzzByteReader) u8() byte {
	if len(r.b) == 0 {
		return 0
	}
	v := r.b[r.pos%len(r.b)]
	r.pos++
	return v
}

func (r *fuzzByteReader) u16() uint16 {
	return uint16(r.u8())<<8 | uint16(r.u8())
}

func (r *fuzzByteReader) u32() uint32 {
	return uint32(r.u16())<<16 | uint32(r.u16())
}

func (r *fuzzByteReader) u64() uint64 {
	return uint64(r.u32())<<32 | uint64(r.u32())
}

func (r *fuzzByteReader) bytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = r.u8()
	}
	return out
}

func oidExceedsGoSNMPFirstSubID(oid snmptest.OID) bool {
	return len(oid) >= 2 && oid[0] == 2 && oid[1] > math.MaxUint32-80
}

func valueHasGoSNMPDecodeQuirk(v snmptest.Value) bool {
	switch v.Type() {
	case snmptest.TypeObjectIdentifier:
		oid, _ := v.OID()
		return oidExceedsGoSNMPFirstSubID(oid)
	case snmptest.TypeOpaque:
		b, _ := v.Bytes()
		if len(b) == 0 {
			return true
		}
		return len(b) > 2 && b[0] == 0x9f && (b[1] == 0x78 || b[1] == 0x79)
	default:
		return false
	}
}

func packetHasGoSNMPDecodeQuirk(p snmptest.Packet) bool {
	if p.Version == snmptest.Version3 {
		if p.V3 == nil || p.V3.Flags&v3BitAuth != 0 {
			return true
		}
	}
	if p.PDUType == snmptest.PDUTrapV1 && p.TrapV1 != nil {
		if oidExceedsGoSNMPFirstSubID(p.TrapV1.Enterprise) {
			return true
		}
	}
	for _, vb := range p.VarBinds {
		if oidExceedsGoSNMPFirstSubID(vb.OID) || valueHasGoSNMPDecodeQuirk(vb.Value) {
			return true
		}
	}
	return false
}

func assertSNMPValueAgrees(t *testing.T, label string, stVal snmptest.Value, goPDU gosnmp.SnmpPDU) {
	t.Helper()
	switch stVal.Type() {
	case snmptest.TypeInteger:
		want, _ := stVal.Int32()
		if goPDU.Type != gosnmp.Integer {
			t.Fatalf("%s: type = %v, want Integer", label, goPDU.Type)
		}
		got, ok := goPDU.Value.(int)
		if !ok || int32(got) != want || got != int(want) {
			t.Fatalf("%s: int = %#v, want %d", label, goPDU.Value, want)
		}
	case snmptest.TypeOctetString:
		want, _ := stVal.Bytes()
		if goPDU.Type != gosnmp.OctetString {
			t.Fatalf("%s: type = %v, want OctetString", label, goPDU.Type)
		}
		got, ok := goPDU.Value.([]byte)
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("%s: octets = %#v, want %x", label, goPDU.Value, want)
		}
	case snmptest.TypeNull:
		if goPDU.Type != gosnmp.Null || goPDU.Value != nil {
			t.Fatalf("%s: null = (%v, %#v)", label, goPDU.Type, goPDU.Value)
		}
	case snmptest.TypeObjectIdentifier:
		want, _ := stVal.OID()
		if goPDU.Type != gosnmp.ObjectIdentifier {
			t.Fatalf("%s: type = %v, want ObjectIdentifier", label, goPDU.Type)
		}
		got, ok := goPDU.Value.(string)
		if !ok || strings.TrimPrefix(got, ".") != want.String() {
			t.Fatalf("%s: oid = %#v, want %s", label, goPDU.Value, want)
		}
	case snmptest.TypeIPAddress:
		want, _ := stVal.IP()
		if goPDU.Type != gosnmp.IPAddress {
			t.Fatalf("%s: type = %v, want IPAddress", label, goPDU.Type)
		}
		got, ok := goPDU.Value.(string)
		if !ok || got != want.String() {
			t.Fatalf("%s: ip = %#v, want %s", label, goPDU.Value, want)
		}
	case snmptest.TypeCounter32:
		want, _ := stVal.Uint32()
		if goPDU.Type != gosnmp.Counter32 {
			t.Fatalf("%s: type = %v, want Counter32", label, goPDU.Type)
		}
		got, ok := goPDU.Value.(uint)
		if !ok || got != uint(want) {
			t.Fatalf("%s: counter32 = %#v, want %d", label, goPDU.Value, want)
		}
	case snmptest.TypeGauge32:
		want, _ := stVal.Uint32()
		if goPDU.Type != gosnmp.Gauge32 {
			t.Fatalf("%s: type = %v, want Gauge32", label, goPDU.Type)
		}
		got, ok := goPDU.Value.(uint)
		if !ok || got != uint(want) {
			t.Fatalf("%s: gauge32 = %#v, want %d", label, goPDU.Value, want)
		}
	case snmptest.TypeTimeTicks:
		want, _ := stVal.Uint32()
		if goPDU.Type != gosnmp.TimeTicks {
			t.Fatalf("%s: type = %v, want TimeTicks", label, goPDU.Type)
		}
		got, ok := goPDU.Value.(uint32)
		if !ok || got != want {
			t.Fatalf("%s: timeticks = %#v, want %d", label, goPDU.Value, want)
		}
	case snmptest.TypeOpaque:
		want, _ := stVal.Bytes()
		if goPDU.Type != gosnmp.Opaque {
			t.Fatalf("%s: type = %v, want Opaque", label, goPDU.Type)
		}
		got, ok := goPDU.Value.([]byte)
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("%s: opaque = %#v, want %x", label, goPDU.Value, want)
		}
	case snmptest.TypeCounter64:
		want, _ := stVal.Uint64()
		if goPDU.Type != gosnmp.Counter64 {
			t.Fatalf("%s: type = %v, want Counter64", label, goPDU.Type)
		}
		got, ok := goPDU.Value.(uint64)
		if !ok || got != want {
			t.Fatalf("%s: counter64 = %#v, want %d", label, goPDU.Value, want)
		}
	case snmptest.TypeNoSuchObject:
		if goPDU.Type != gosnmp.NoSuchObject || goPDU.Value != nil {
			t.Fatalf("%s: noSuchObject = (%v, %#v)", label, goPDU.Type, goPDU.Value)
		}
	case snmptest.TypeNoSuchInstance:
		if goPDU.Type != gosnmp.NoSuchInstance || goPDU.Value != nil {
			t.Fatalf("%s: noSuchInstance = (%v, %#v)", label, goPDU.Type, goPDU.Value)
		}
	case snmptest.TypeEndOfMibView:
		if goPDU.Type != gosnmp.EndOfMibView || goPDU.Value != nil {
			t.Fatalf("%s: endOfMibView = (%v, %#v)", label, goPDU.Type, goPDU.Value)
		}
	default:
		t.Fatalf("%s: unexpected snmptest value type %v", label, stVal.Type())
	}
}

func assertSNMPPacketsAgree(t *testing.T, label string, stPkt snmptest.Packet, goPkt *gosnmp.SnmpPacket, checkV3MaxSizeDefault bool) {
	t.Helper()
	if uint8(stPkt.Version) != uint8(goPkt.Version) {
		t.Fatalf("%s: version = %v vs %v", label, stPkt.Version, goPkt.Version)
	}
	if stPkt.Version == snmptest.Version1 || stPkt.Version == snmptest.Version2c {
		if stPkt.Community != goPkt.Community {
			t.Fatalf("%s: community = %q vs %q", label, stPkt.Community, goPkt.Community)
		}
	}
	if stPkt.Version == snmptest.Version3 {
		if stPkt.V3 == nil {
			t.Fatalf("%s: nil V3 header", label)
		}
		wantMax := stPkt.V3.MaxSize
		if checkV3MaxSizeDefault && wantMax == 0 {
			wantMax = 65507
		}
		if uint32(stPkt.V3.MsgID) != goPkt.MsgID {
			t.Fatalf("%s: v3 MsgID = %d vs %d", label, stPkt.V3.MsgID, goPkt.MsgID)
		}
		if uint32(wantMax) != goPkt.MsgMaxSize {
			t.Fatalf("%s: v3 MaxSize = %d vs %d", label, wantMax, goPkt.MsgMaxSize)
		}
		if gosnmp.SnmpV3MsgFlags(stPkt.V3.Flags) != goPkt.MsgFlags {
			t.Fatalf("%s: v3 Flags = %#x vs %#x", label, stPkt.V3.Flags, goPkt.MsgFlags)
		}
		if gosnmp.SnmpV3SecurityModel(stPkt.V3.SecurityModel) != goPkt.SecurityModel && !(checkV3MaxSizeDefault && stPkt.V3.SecurityModel == 0 && goPkt.SecurityModel == gosnmp.UserSecurityModel) {
			t.Fatalf("%s: v3 SecurityModel = %d vs %d", label, stPkt.V3.SecurityModel, goPkt.SecurityModel)
		}
		if string(stPkt.V3.ContextEngineID) != goPkt.ContextEngineID {
			t.Fatalf("%s: v3 ContextEngineID = %x vs %x", label, stPkt.V3.ContextEngineID, []byte(goPkt.ContextEngineID))
		}
		if stPkt.V3.ContextName != goPkt.ContextName {
			t.Fatalf("%s: v3 ContextName = %q vs %q", label, stPkt.V3.ContextName, goPkt.ContextName)
		}
		usm, ok := goPkt.SecurityParameters.(*gosnmp.UsmSecurityParameters)
		if !ok || usm == nil {
			t.Fatalf("%s: missing UsmSecurityParameters: %T", label, goPkt.SecurityParameters)
		}
		if string(stPkt.V3.EngineID) != usm.AuthoritativeEngineID ||
			uint32(stPkt.V3.EngineBoots) != usm.AuthoritativeEngineBoots ||
			uint32(stPkt.V3.EngineTime) != usm.AuthoritativeEngineTime ||
			stPkt.V3.UserName != usm.UserName ||
			string(stPkt.V3.AuthParams) != usm.AuthenticationParameters ||
			!bytes.Equal(stPkt.V3.PrivParams, usm.PrivacyParameters) {
			t.Fatalf("%s: USM mismatch: st=%+v go=%+v", label, stPkt.V3, usm)
		}
	}

	if byte(stPkt.PDUType) != byte(goPkt.PDUType) {
		t.Fatalf("%s: PDUType = %v vs %v", label, stPkt.PDUType, goPkt.PDUType)
	}

	switch stPkt.PDUType {
	case snmptest.PDUTrapV1:
		if stPkt.TrapV1 == nil {
			t.Fatalf("%s: nil TrapV1 header", label)
		}
		if strings.TrimPrefix(goPkt.Enterprise, ".") != stPkt.TrapV1.Enterprise.String() {
			t.Fatalf("%s: TrapV1 Enterprise = %q vs %s", label, goPkt.Enterprise, stPkt.TrapV1.Enterprise)
		}
		if goPkt.AgentAddress != stPkt.TrapV1.AgentAddr.String() {
			t.Fatalf("%s: TrapV1 AgentAddr = %q vs %s", label, goPkt.AgentAddress, stPkt.TrapV1.AgentAddr)
		}
		if goPkt.GenericTrap != int(stPkt.TrapV1.GenericTrap) || goPkt.SpecificTrap != int(stPkt.TrapV1.SpecificTrap) {
			t.Fatalf("%s: TrapV1 generic/specific = (%d,%d) vs (%d,%d)",
				label, goPkt.GenericTrap, goPkt.SpecificTrap, stPkt.TrapV1.GenericTrap, stPkt.TrapV1.SpecificTrap)
		}
		if goPkt.Timestamp != uint(stPkt.TrapV1.Timestamp) {
			t.Fatalf("%s: TrapV1 Timestamp = %d vs %d", label, goPkt.Timestamp, stPkt.TrapV1.Timestamp)
		}
	case snmptest.PDUGetBulkRequest:
		if uint32(stPkt.RequestID) != goPkt.RequestID {
			t.Fatalf("%s: GetBulk RequestID = %d vs %d", label, uint32(stPkt.RequestID), goPkt.RequestID)
		}
		if uint8(stPkt.NonRepeaters) != goPkt.NonRepeaters {
			t.Fatalf("%s: GetBulk NonRepeaters = %d vs %d", label, uint8(stPkt.NonRepeaters), goPkt.NonRepeaters)
		}
		wantMaxRep := uint32(int(stPkt.MaxRepetitions) & 0x7fffffff)
		if wantMaxRep != goPkt.MaxRepetitions {
			t.Fatalf("%s: GetBulk MaxRepetitions = %d vs %d", label, wantMaxRep, goPkt.MaxRepetitions)
		}
	default:
		if uint32(stPkt.RequestID) != goPkt.RequestID {
			t.Fatalf("%s: RequestID = %d vs %d", label, uint32(stPkt.RequestID), goPkt.RequestID)
		}
		if gosnmp.SNMPError(uint8(stPkt.ErrorStatus)) != goPkt.Error {
			t.Fatalf("%s: ErrorStatus = %v vs %v", label, uint8(stPkt.ErrorStatus), goPkt.Error)
		}
		if uint8(stPkt.ErrorIndex) != goPkt.ErrorIndex {
			t.Fatalf("%s: ErrorIndex = %d vs %d", label, uint8(stPkt.ErrorIndex), goPkt.ErrorIndex)
		}
	}

	if len(stPkt.VarBinds) != len(goPkt.Variables) {
		t.Fatalf("%s: len(VarBinds) = %d vs %d", label, len(stPkt.VarBinds), len(goPkt.Variables))
	}
	for i, vb := range stPkt.VarBinds {
		gv := goPkt.Variables[i]
		if strings.TrimPrefix(gv.Name, ".") != vb.OID.String() {
			t.Fatalf("%s: varbind[%d] OID = %q, want %s", label, i, gv.Name, vb.OID)
		}
		assertSNMPValueAgrees(t, label, vb.Value, gv)
	}
}

func wrapNonMinimalOuterSeq(inner []byte) []byte {
	out := make([]byte, 0, len(inner)+6)
	out = append(out, 0x30, 0x84)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(inner)))
	out = append(out, lenBuf[:]...)
	return append(out, inner...)
}

func FuzzDiffSNMPWireDecode(f *testing.F) {
	seedPackets := []snmptest.Packet{
		{
			Version:   snmptest.Version1,
			Community: "public",
			PDUType:   snmptest.PDUGetRequest,
			RequestID: 1,
			VarBinds:  []snmptest.VarBind{{OID: snmptest.OID{0, 0}, Value: snmptest.Null()}},
		},
		{
			Version:   snmptest.Version1,
			Community: "",
			PDUType:   snmptest.PDUGetNextRequest,
			RequestID: math.MaxInt32,
			VarBinds:  nil,
		},
		{
			Version:     snmptest.Version1,
			Community:   "priv\x00bin",
			PDUType:     snmptest.PDUSetRequest,
			RequestID:   math.MinInt32,
			ErrorStatus: snmptest.ErrBadValue,
			ErrorIndex:  2,
			VarBinds: []snmptest.VarBind{
				{OID: snmptest.OID{1, 39, 0}, Value: snmptest.Integer(-129)},
				{OID: snmptest.OID{2, 99999, 1, 4294967295}, Value: snmptest.OctetString("val")},
			},
		},
		{
			Version:   snmptest.Version1,
			Community: "trapcomm",
			PDUType:   snmptest.PDUTrapV1,
			TrapV1: &snmptest.V1TrapPDU{
				Enterprise:   snmptest.OID{1, 3, 6, 1, 4, 1, 99999},
				AgentAddr:    netip.AddrFrom4([4]byte{192, 0, 2, 55}),
				GenericTrap:  6,
				SpecificTrap: 42,
				Timestamp:    0x80000001,
			},
			VarBinds: []snmptest.VarBind{
				{OID: snmptest.OID{1, 3, 6, 1, 2, 1, 1, 3, 0}, Value: snmptest.TimeTicks(math.MaxUint32)},
			},
		},
		{
			Version:     snmptest.Version2c,
			Community:   "public",
			PDUType:     snmptest.PDUGetResponse,
			RequestID:   -1,
			ErrorStatus: snmptest.ErrNoError,
			ErrorIndex:  0,
			VarBinds: []snmptest.VarBind{
				{OID: snmptest.OID{0, 0}, Value: snmptest.Integer(math.MinInt32)},
				{OID: snmptest.OID{0, 39}, Value: snmptest.Integer(math.MaxInt32)},
				{OID: snmptest.OID{1, 0}, Value: snmptest.Integer(0)},
				{OID: snmptest.OID{1, 39}, Value: snmptest.Bytes([]byte{})},
				{OID: snmptest.OID{2, 0}, Value: snmptest.OIDValue(snmptest.OID{2, 99999, 128, 16384})},
				{OID: snmptest.OID{2, 99999}, Value: snmptest.IPv4(255, 255, 255, 255)},
				{OID: snmptest.OID{1, 3, 6, 1, 1}, Value: snmptest.Counter32(0x80000000)},
				{OID: snmptest.OID{1, 3, 6, 1, 2}, Value: snmptest.Counter32(math.MaxUint32)},
				{OID: snmptest.OID{1, 3, 6, 1, 3}, Value: snmptest.Gauge32(0x80000000)},
				{OID: snmptest.OID{1, 3, 6, 1, 4}, Value: snmptest.TimeTicks(0x80000000)},
				{OID: snmptest.OID{1, 3, 6, 1, 5}, Value: snmptest.Opaque([]byte{0xde, 0xad, 0xbe, 0xef})},
				{OID: snmptest.OID{1, 3, 6, 1, 6}, Value: snmptest.Counter64(1 << 63)},
				{OID: snmptest.OID{1, 3, 6, 1, 7}, Value: snmptest.Counter64(math.MaxUint64)},
				{OID: snmptest.OID{1, 3, 6, 1, 8}, Value: snmptest.NoSuchObject()},
				{OID: snmptest.OID{1, 3, 6, 1, 9}, Value: snmptest.NoSuchInstance()},
				{OID: snmptest.OID{1, 3, 6, 1, 10}, Value: snmptest.EndOfMibView()},
				{OID: snmptest.OID{1, 3, 6, 1, 11}, Value: snmptest.Null()},
			},
		},
		{
			Version:        snmptest.Version2c,
			Community:      "bulk",
			PDUType:        snmptest.PDUGetBulkRequest,
			RequestID:      4242,
			NonRepeaters:   2,
			MaxRepetitions: 25,
			VarBinds: []snmptest.VarBind{
				{OID: snmptest.OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, Value: snmptest.Null()},
				{OID: snmptest.OID{1, 3, 6, 1, 2, 1, 2, 2, 1}, Value: snmptest.Null()},
			},
		},
		{
			Version:   snmptest.Version2c,
			Community: "inform",
			PDUType:   snmptest.PDUInformRequest,
			RequestID: 101,
			VarBinds:  []snmptest.VarBind{{OID: snmptest.OID{1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0}, Value: snmptest.OIDValue(snmptest.OID{1, 3, 6, 1, 6, 3, 1, 1, 5, 3})}},
		},
		{
			Version:   snmptest.Version2c,
			Community: "trap2",
			PDUType:   snmptest.PDUTrapV2,
			RequestID: 102,
			VarBinds:  []snmptest.VarBind{{OID: snmptest.OID{1, 3, 6, 1, 2, 1, 1, 3, 0}, Value: snmptest.TimeTicks(999)}},
		},
		{
			Version:   snmptest.Version2c,
			Community: "report2",
			PDUType:   snmptest.PDUReport,
			RequestID: 103,
			VarBinds:  []snmptest.VarBind{{OID: snmptest.OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0}, Value: snmptest.Counter32(7)}},
		},
		{
			Version:   snmptest.Version3,
			PDUType:   snmptest.PDUReport,
			RequestID: 77,
			VarBinds:  []snmptest.VarBind{{OID: snmptest.OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0}, Value: snmptest.Counter32(1)}},
			V3: &snmptest.V3Header{
				MsgID:           9,
				MaxSize:         65507,
				Flags:           v3BitReportable,
				SecurityModel:   3,
				EngineID:        []byte{0x80, 0x00, 0x1f, 0x88, 0x01},
				EngineBoots:     2,
				EngineTime:      150,
				UserName:        "probe",
				ContextEngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x01},
				ContextName:     "ctx",
			},
		},
	}

	for _, sp := range seedPackets {
		wire, err := snmptest.MarshalPacket(sp)
		if err != nil {
			f.Fatalf("seed MarshalPacket: %v", err)
		}
		f.Add(wire)
		f.Add(append(bytes.Clone(wire), 0x00))
		if len(wire) > 2 && wire[1] < 0x80 {
			f.Add(wrapNonMinimalOuterSeq(wire[2:]))
		}
	}
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x80, 0x00, 0x00})
	f.Add([]byte{0x30, 0xff, 0x01})
	f.Add([]byte{0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{0x30, 0x0e, 0x02, 0x02, 0x00, 0x01, 0x04, 0x01, 'p', 0xa0, 0x05, 0x02, 0x01, 0x01, 0x30, 0x00})
	f.Add([]byte{0x30, 0x12, 0x02, 0x01, 0x01, 0x04, 0x01, 'p', 0xa0, 0x0a, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00, 0xff})

	f.Fuzz(func(t *testing.T, raw []byte) {
		stPkt, stErr := snmptest.UnmarshalPacket(raw)
		rawGoPkt, rawGoErr := (&gosnmp.GoSNMP{}).SnmpDecodePacket(bytes.Clone(raw))
		if stErr != nil {
			return
		}

		canon, err := snmptest.MarshalPacket(stPkt)
		if err != nil {
			t.Fatalf("MarshalPacket failed after UnmarshalPacket(%x): %v", raw, err)
		}
		if packetHasGoSNMPDecodeQuirk(stPkt) {
			return
		}

		canonGoPkt, canonGoErr := (&gosnmp.GoSNMP{}).SnmpDecodePacket(bytes.Clone(canon))
		if canonGoErr != nil {
			t.Fatalf("gosnmp.SnmpDecodePacket failed on canonical wire %x (from %x): %v", canon, raw, canonGoErr)
		}
		assertSNMPPacketsAgree(t, "canonical", stPkt, canonGoPkt, true)

		if rawGoErr == nil {
			hasSilentUintOverflow := false
			for _, v := range rawGoPkt.Variables {
				if v.Type == gosnmp.UnknownType {
					hasSilentUintOverflow = true
					break
				}
			}
			if !hasSilentUintOverflow {
				assertSNMPPacketsAgree(t, "raw", stPkt, rawGoPkt, false)
			} else if bytes.Equal(raw, canon) {
				t.Fatalf("gosnmp produced UnknownType on canonical wire %x", canon)
			}
		} else if bytes.Equal(raw, canon) {
			t.Fatalf("gosnmp failed on canonical raw wire %x: %v", raw, rawGoErr)
		}
	})
}

func synthOID(r *fuzzByteReader) snmptest.OID {
	switch r.u8() % 6 {
	case 0:
		return snmptest.OID{0, uint32(r.u8() % 40)}
	case 1:
		return snmptest.OID{1, uint32(r.u8() % 40), uint32(r.u8())}
	case 2:
		second := uint32(r.u32())
		if second > math.MaxUint32-80 {
			second = math.MaxUint32 - 80
		}
		return snmptest.OID{2, second, uint32(r.u16())}
	case 3:
		return snmptest.OID{0, 0}
	case 4:
		return snmptest.OID{1, 39, 128, 16384, r.u32()}
	default:
		n := 2 + int(r.u8()%8)
		oid := make(snmptest.OID, n)
		oid[0] = 1
		oid[1] = 3
		for i := 2; i < n; i++ {
			if r.u8()&1 == 0 {
				oid[i] = uint32(r.u8())
			} else {
				oid[i] = r.u32()
			}
		}
		return oid
	}
}

func synthValuePair(r *fuzzByteReader, allowFullOpaque bool) (snmptest.Value, gosnmp.SnmpPDU) {
	switch r.u8() % 13 {
	case 0:
		var iv int32
		switch r.u8() % 6 {
		case 0:
			iv = math.MinInt32
		case 1:
			iv = math.MaxInt32
		case 2:
			iv = -129
		case 3:
			iv = 128
		case 4:
			iv = -1
		default:
			iv = int32(r.u32())
		}
		return snmptest.Integer(iv), gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: int(iv)}
	case 1:
		n := int(r.u8() % 160)
		b := r.bytes(n)
		return snmptest.Bytes(b), gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: bytes.Clone(b)}
	case 2:
		return snmptest.Null(), gosnmp.SnmpPDU{Type: gosnmp.Null, Value: nil}
	case 3:
		oid := synthOID(r)
		return snmptest.OIDValue(oid), gosnmp.SnmpPDU{Type: gosnmp.ObjectIdentifier, Value: "." + oid.String()}
	case 4:
		a, b, c, d := r.u8(), r.u8(), r.u8(), r.u8()
		v := snmptest.IPv4(a, b, c, d)
		ip, _ := v.IP()
		return v, gosnmp.SnmpPDU{Type: gosnmp.IPAddress, Value: ip.String()}
	case 5:
		u := r.u32()
		if r.u8()&1 != 0 {
			u |= 0x80000000
		}
		return snmptest.Counter32(u), gosnmp.SnmpPDU{Type: gosnmp.Counter32, Value: uint(u)}
	case 6:
		u := r.u32()
		if r.u8()&1 != 0 {
			u |= 0x80000000
		}
		return snmptest.Gauge32(u), gosnmp.SnmpPDU{Type: gosnmp.Gauge32, Value: uint(u)}
	case 7:
		u := r.u32()
		if r.u8()&1 != 0 {
			u |= 0x80000000
		}
		return snmptest.TimeTicks(u), gosnmp.SnmpPDU{Type: gosnmp.TimeTicks, Value: u}
	case 8:
		n := 1 + int(r.u8()%32)
		b := r.bytes(n)
		if !allowFullOpaque && len(b) > 2 && b[0] == 0x9f && (b[1] == 0x78 || b[1] == 0x79) {
			b[0] = 0x9e
		}
		return snmptest.Opaque(b), gosnmp.SnmpPDU{Type: gosnmp.Opaque, Value: bytes.Clone(b)}
	case 9:
		u := r.u64()
		if r.u8()&1 != 0 {
			u |= 1 << 63
		}
		return snmptest.Counter64(u), gosnmp.SnmpPDU{Type: gosnmp.Counter64, Value: u}
	case 10:
		return snmptest.NoSuchObject(), gosnmp.SnmpPDU{Type: gosnmp.NoSuchObject, Value: nil}
	case 11:
		return snmptest.NoSuchInstance(), gosnmp.SnmpPDU{Type: gosnmp.NoSuchInstance, Value: nil}
	default:
		return snmptest.EndOfMibView(), gosnmp.SnmpPDU{Type: gosnmp.EndOfMibView, Value: nil}
	}
}

func FuzzDiffSNMPBidirectionalMarshal(f *testing.F) {
	f.Add([]byte{0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Add([]byte{1, 5, 0xff, 0x80, 0x00, 0x01, 0x7f, 0xaa, 0x55, 0x10, 0x20, 0x30})
	f.Add([]byte{2, 8, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0xde, 0xad, 0xbe, 0xef})
	f.Add([]byte{0, 4, 192, 0, 2, 1, 6, 99, 0x80, 0, 0, 1, 3, 4, 5})
	f.Add(bytes.Repeat([]byte{0xab, 0xcd, 0xef, 0x12, 0x34}, 16))

	allPDUs := []snmptest.PDUType{
		snmptest.PDUGetRequest,
		snmptest.PDUGetNextRequest,
		snmptest.PDUGetResponse,
		snmptest.PDUSetRequest,
		snmptest.PDUTrapV1,
		snmptest.PDUGetBulkRequest,
		snmptest.PDUInformRequest,
		snmptest.PDUTrapV2,
		snmptest.PDUReport,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		r := &fuzzByteReader{b: data}

		var stVer snmptest.Version
		var goVer gosnmp.SnmpVersion
		switch r.u8() % 3 {
		case 0:
			stVer, goVer = snmptest.Version1, gosnmp.Version1
		case 1:
			stVer, goVer = snmptest.Version2c, gosnmp.Version2c
		default:
			stVer, goVer = snmptest.Version3, gosnmp.Version3
		}

		pduType := allPDUs[int(r.u8())%len(allPDUs)]
		if stVer == snmptest.Version3 && pduType == snmptest.PDUTrapV1 {
			pduType = snmptest.PDUTrapV2
		}

		vbCount := int(r.u8() % 7)
		stVBs := make([]snmptest.VarBind, vbCount)
		goVBs := make([]gosnmp.SnmpPDU, vbCount)
		for i := range vbCount {
			oid := synthOID(r)
			sv, gv := synthValuePair(r, false)
			gv.Name = "." + oid.String()
			stVBs[i] = snmptest.VarBind{OID: oid, Value: sv}
			goVBs[i] = gv
		}

		reqIDPos := int32(r.u32() & 0x7fffffff)
		comm := string(r.bytes(int(r.u8() % 128)))

		stPkt := snmptest.Packet{
			Version:   stVer,
			PDUType:   pduType,
			RequestID: reqIDPos,
			VarBinds:  stVBs,
		}
		goPkt := gosnmp.SnmpPacket{
			Version:   goVer,
			PDUType:   gosnmp.PDUType(pduType),
			RequestID: uint32(reqIDPos),
			Variables: goVBs,
		}

		if stVer == snmptest.Version1 || stVer == snmptest.Version2c {
			stPkt.Community = comm
			goPkt.Community = comm
		} else {
			msgID := int32(r.u32() & 0x7fffffff)
			maxSize := int32(512 + int(r.u16()))
			var flags byte
			if r.u8()&1 != 0 && pduType != snmptest.PDUTrapV2 {
				flags = v3BitReportable
			}
			engID := r.bytes(5 + int(r.u8()%28))
			boots := int32(r.u32() & 0x7fffffff)
			engTime := int32(r.u32() & 0x7fffffff)
			user := string(r.bytes(int(r.u8() % 33)))
			ctxEng := r.bytes(int(r.u8() % 33))
			ctxName := string(r.bytes(int(r.u8() % 33)))

			stPkt.V3 = &snmptest.V3Header{
				MsgID:           msgID,
				MaxSize:         maxSize,
				Flags:           flags,
				SecurityModel:   3,
				EngineID:        engID,
				EngineBoots:     boots,
				EngineTime:      engTime,
				UserName:        user,
				ContextEngineID: ctxEng,
				ContextName:     ctxName,
			}
			goPkt.MsgID = uint32(msgID)
			goPkt.MsgMaxSize = uint32(maxSize)
			goPkt.MsgFlags = gosnmp.SnmpV3MsgFlags(flags)
			goPkt.SecurityModel = gosnmp.UserSecurityModel
			goPkt.ContextEngineID = string(ctxEng)
			goPkt.ContextName = ctxName
			goPkt.SecurityParameters = &gosnmp.UsmSecurityParameters{
				AuthoritativeEngineID:    string(engID),
				AuthoritativeEngineBoots: uint32(boots),
				AuthoritativeEngineTime:  uint32(engTime),
				UserName:                 user,
			}
		}

		switch pduType {
		case snmptest.PDUTrapV1:
			ent := synthOID(r)
			addr := netip.AddrFrom4([4]byte{r.u8(), r.u8(), r.u8(), r.u8()})
			gen := int32(r.u8() % 8)
			spec := int32(r.u32())
			ts := r.u32()
			stPkt.RequestID = 0
			stPkt.TrapV1 = &snmptest.V1TrapPDU{
				Enterprise:   ent,
				AgentAddr:    addr,
				GenericTrap:  gen,
				SpecificTrap: spec,
				Timestamp:    ts,
			}
			goPkt.SnmpTrap = gosnmp.SnmpTrap{
				Enterprise:   "." + ent.String(),
				AgentAddress: addr.String(),
				GenericTrap:  int(gen),
				SpecificTrap: int(spec),
				Timestamp:    uint(ts),
			}
		case snmptest.PDUGetBulkRequest:
			nonRep := r.u8()
			maxRep := r.u32() & 0x7fffffff
			stPkt.NonRepeaters = int32(nonRep)
			stPkt.MaxRepetitions = int32(maxRep)
			goPkt.NonRepeaters = nonRep
			goPkt.MaxRepetitions = maxRep
		default:
			errCode := r.u8() % 19
			errIdx := r.u8()
			stPkt.ErrorStatus = snmptest.ErrorStatus(errCode)
			stPkt.ErrorIndex = int32(errIdx)
			goPkt.Error = gosnmp.SNMPError(errCode)
			goPkt.ErrorIndex = errIdx
		}

		goWire, err := goPkt.MarshalMsg()
		if err != nil {
			t.Fatalf("gosnmp MarshalMsg failed: %v", err)
		}
		stDecoded, err := snmptest.UnmarshalPacket(goWire)
		if err != nil {
			t.Fatalf("snmptest.UnmarshalPacket(gosnmp wire %x) failed: %v", goWire, err)
		}
		assertSNMPPacketsAgree(t, "gosnmp->snmptest", stDecoded, &goPkt, false)

		stWire, err := snmptest.MarshalPacket(stPkt)
		if err != nil {
			t.Fatalf("snmptest.MarshalPacket failed: %v", err)
		}
		goDecoded, err := (&gosnmp.GoSNMP{}).SnmpDecodePacket(bytes.Clone(stWire))
		if err != nil {
			t.Fatalf("gosnmp.SnmpDecodePacket(snmptest wire %x) failed: %v", stWire, err)
		}
		assertSNMPPacketsAgree(t, "snmptest->gosnmp", stPkt, goDecoded, false)

		if stVer != snmptest.Version3 && !bytes.Equal(goWire, stWire) {
			t.Fatalf("v1/v2c BER wire divergence:\ngosnmp:   %x\nsnmptest: %x", goWire, stWire)
		}

		if stVer != snmptest.Version3 && pduType != snmptest.PDUTrapV1 {
			widePkt := stPkt.Clone()
			widePkt.RequestID = int32(r.u32())
			widePkt.Community = string(r.bytes(128 + int(r.u8()%100)))
			wideWire, err := snmptest.MarshalPacket(widePkt)
			if err != nil {
				t.Fatalf("snmptest.MarshalPacket(wide) failed: %v", err)
			}
			wideGo, err := (&gosnmp.GoSNMP{}).SnmpDecodePacket(bytes.Clone(wideWire))
			if err != nil {
				t.Fatalf("gosnmp.SnmpDecodePacket(wide) failed: %v", err)
			}
			assertSNMPPacketsAgree(t, "wide->gosnmp", widePkt, wideGo, false)
		}
	})
}
