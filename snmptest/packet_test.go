package snmptest

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestPacketEnumStrings(t *testing.T) {
	if Version1.String() != "SNMPv1" || Version2c.String() != "SNMPv2c" || Version3.String() != "SNMPv3" {
		t.Fatal("unexpected Version.String()")
	}
	if Version(9).String() != "Version(9)" {
		t.Fatalf("Version(9).String() = %q", Version(9).String())
	}

	pdus := []PDUType{
		PDUGetRequest, PDUGetNextRequest, PDUGetResponse, PDUSetRequest,
		PDUTrapV1, PDUGetBulkRequest, PDUInformRequest, PDUTrapV2, PDUReport,
	}
	for _, p := range pdus {
		if p.String() == "" {
			t.Errorf("empty String() for PDUType 0x%02x", byte(p))
		}
	}
	if PDUType(0xAF).String() != "PDUType(0xaf)" {
		t.Fatalf("PDUType(0xAF).String() = %q", PDUType(0xAF).String())
	}

	for code := ErrNoError; code <= ErrInconsistentName; code++ {
		if code.String() == "" {
			t.Errorf("empty String() for ErrorStatus %d", code)
		}
	}
	if ErrorStatus(99).String() != "ErrorStatus(99)" {
		t.Fatalf("ErrorStatus(99).String() = %q", ErrorStatus(99).String())
	}

	if SecNoAuthNoPriv.String() != "noAuthNoPriv" || SecAuthNoPriv.String() != "authNoPriv" || SecAuthPriv.String() != "authPriv" {
		t.Fatal("unexpected SecurityLevel.String()")
	}
	if SecurityLevel(2).String() != "SecurityLevel(2)" {
		t.Fatalf("SecurityLevel(2).String() = %q", SecurityLevel(2).String())
	}
}

func assertPacketsEqual(t *testing.T, got, want Packet) {
	t.Helper()
	if got.Version != want.Version {
		t.Errorf("Version = %v, want %v", got.Version, want.Version)
	}
	if got.Community != want.Community {
		t.Errorf("Community = %q, want %q", got.Community, want.Community)
	}
	if got.PDUType != want.PDUType {
		t.Errorf("PDUType = %v, want %v", got.PDUType, want.PDUType)
	}
	if got.RequestID != want.RequestID {
		t.Errorf("RequestID = %d, want %d", got.RequestID, want.RequestID)
	}
	if got.ErrorStatus != want.ErrorStatus || got.ErrorIndex != want.ErrorIndex {
		t.Errorf("Error = (%v, %d), want (%v, %d)", got.ErrorStatus, got.ErrorIndex, want.ErrorStatus, want.ErrorIndex)
	}
	if got.NonRepeaters != want.NonRepeaters || got.MaxRepetitions != want.MaxRepetitions {
		t.Errorf("Bulk = (%d, %d), want (%d, %d)", got.NonRepeaters, got.MaxRepetitions, want.NonRepeaters, want.MaxRepetitions)
	}
	if len(got.VarBinds) != len(want.VarBinds) {
		t.Fatalf("len(VarBinds) = %d, want %d", len(got.VarBinds), len(want.VarBinds))
	}
	for i := range want.VarBinds {
		if !got.VarBinds[i].OID.Equal(want.VarBinds[i].OID) {
			t.Errorf("VarBind[%d].OID = %s, want %s", i, got.VarBinds[i].OID, want.VarBinds[i].OID)
		}
		if !got.VarBinds[i].Value.Equal(want.VarBinds[i].Value) {
			t.Errorf("VarBind[%d].Value = %v (%s), want %v (%s)", i, got.VarBinds[i].Value.Type(), got.VarBinds[i].Value, want.VarBinds[i].Value.Type(), want.VarBinds[i].Value)
		}
	}
	if (got.TrapV1 == nil) != (want.TrapV1 == nil) {
		t.Fatalf("TrapV1 nil mismatch: got %v, want %v", got.TrapV1, want.TrapV1)
	}
	if want.TrapV1 != nil {
		if !got.TrapV1.Enterprise.Equal(want.TrapV1.Enterprise) ||
			got.TrapV1.AgentAddr != want.TrapV1.AgentAddr ||
			got.TrapV1.GenericTrap != want.TrapV1.GenericTrap ||
			got.TrapV1.SpecificTrap != want.TrapV1.SpecificTrap ||
			got.TrapV1.Timestamp != want.TrapV1.Timestamp {
			t.Errorf("TrapV1 = %+v, want %+v", got.TrapV1, want.TrapV1)
		}
	}
	if (got.V3 == nil) != (want.V3 == nil) {
		t.Fatalf("V3 nil mismatch: got %v, want %v", got.V3, want.V3)
	}
	if want.V3 != nil {
		if got.V3.MsgID != want.V3.MsgID ||
			got.V3.MaxSize != want.V3.MaxSize ||
			got.V3.Flags != want.V3.Flags ||
			got.V3.SecurityModel != want.V3.SecurityModel ||
			!bytes.Equal(got.V3.EngineID, want.V3.EngineID) ||
			got.V3.EngineBoots != want.V3.EngineBoots ||
			got.V3.EngineTime != want.V3.EngineTime ||
			got.V3.UserName != want.V3.UserName ||
			!bytes.Equal(got.V3.AuthParams, want.V3.AuthParams) ||
			!bytes.Equal(got.V3.PrivParams, want.V3.PrivParams) ||
			!bytes.Equal(got.V3.ContextEngineID, want.V3.ContextEngineID) ||
			got.V3.ContextName != want.V3.ContextName {
			t.Errorf("V3 = %+v, want %+v", got.V3, want.V3)
		}
	}
}

func TestPacketRoundTripAllPDUs(t *testing.T) {
	cases := []struct {
		name string
		pkt  Packet
	}{
		{
			name: "v1 GetRequest",
			pkt: Packet{
				Version:   Version1,
				Community: "public",
				PDUType:   PDUGetRequest,
				RequestID: 1001,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()},
				},
			},
		},
		{
			name: "v1 TrapV1",
			pkt: Packet{
				Version:   Version1,
				Community: "public",
				PDUType:   PDUTrapV1,
				TrapV1: &V1TrapPDU{
					Enterprise:   MustParseOID("1.3.6.1.4.1.8072"),
					AgentAddr:    netip.MustParseAddr("192.0.2.55"),
					GenericTrap:  6,
					SpecificTrap: 42,
					Timestamp:    123456,
				},
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.4.1.8072.1"), Value: OctetString("linkDown")},
				},
			},
		},
		{
			name: "v2c GetNextRequest",
			pkt: Packet{
				Version:   Version2c,
				Community: "public",
				PDUType:   PDUGetNextRequest,
				RequestID: 2002,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.2.1.1"), Value: Null()},
				},
			},
		},
		{
			name: "v2c GetResponse with error and mixed values",
			pkt: Packet{
				Version:     Version2c,
				Community:   "public",
				PDUType:     PDUGetResponse,
				RequestID:   2003,
				ErrorStatus: ErrNoSuchName,
				ErrorIndex:  2,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: OctetString("Linux")},
					{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: TimeTicks(9999)},
					{OID: MustParseOID("1.3.6.1.2.1.2.2.1.10.1"), Value: Counter32(4294967295)},
					{OID: MustParseOID("1.3.6.1.2.1.31.1.1.1.6.1"), Value: Counter64(18446744073709551615)},
					{OID: MustParseOID("1.3.6.1.2.1.1.9.0"), Value: NoSuchObject()},
				},
			},
		},
		{
			name: "v2c SetRequest",
			pkt: Packet{
				Version:   Version2c,
				Community: "private",
				PDUType:   PDUSetRequest,
				RequestID: 2004,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.2.1.1.4.0"), Value: OctetString("admin@example.com")},
				},
			},
		},
		{
			name: "v2c GetBulkRequest",
			pkt: Packet{
				Version:        Version2c,
				Community:      "public",
				PDUType:        PDUGetBulkRequest,
				RequestID:      2005,
				NonRepeaters:   1,
				MaxRepetitions: 25,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: Null()},
					{OID: MustParseOID("1.3.6.1.2.1.2.2.1.2"), Value: Null()},
				},
			},
		},
		{
			name: "v2c TrapV2",
			pkt: Packet{
				Version:   Version2c,
				Community: "trapcomm",
				PDUType:   PDUTrapV2,
				RequestID: 2006,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: TimeTicks(500)},
					{OID: MustParseOID("1.3.6.1.6.3.1.1.4.1.0"), Value: ObjectID("1.3.6.1.6.3.1.1.5.3")},
				},
			},
		},
		{
			name: "v2c InformRequest",
			pkt: Packet{
				Version:   Version2c,
				Community: "trapcomm",
				PDUType:   PDUInformRequest,
				RequestID: 2007,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: TimeTicks(600)},
				},
			},
		},
		{
			name: "v3 plaintext Report",
			pkt: Packet{
				Version:   Version3,
				PDUType:   PDUReport,
				RequestID: 3001,
				VarBinds: []VarBind{
					{OID: MustParseOID("1.3.6.1.6.3.15.1.1.4.0"), Value: Counter32(1)},
				},
				V3: &V3Header{
					MsgID:           77,
					MaxSize:         1472,
					Flags:           0,
					SecurityModel:   3,
					EngineID:        []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x74, 0x65, 0x73, 0x74},
					EngineBoots:     3,
					EngineTime:      1200,
					UserName:        "public",
					ContextEngineID: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x74, 0x65, 0x73, 0x74},
					ContextName:     "ctx1",
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := MarshalPacket(tc.pkt)
			if err != nil {
				t.Fatalf("MarshalPacket error: %v", err)
			}
			got, err := UnmarshalPacket(wire)
			if err != nil {
				t.Fatalf("UnmarshalPacket error: %v", err)
			}
			assertPacketsEqual(t, got, tc.pkt)
		})
	}
}

func TestPacketErrorsAndClone(t *testing.T) {
	if _, err := MarshalPacket(Packet{Version: Version(99)}); err == nil {
		t.Error("expected error for unsupported version")
	}
	if _, err := MarshalPacket(Packet{Version: Version3, PDUType: PDUGetRequest}); err == nil {
		t.Error("expected error for nil V3 header")
	}
	if _, err := MarshalPacket(Packet{Version: Version1, PDUType: PDUTrapV1}); err == nil {
		t.Error("expected error for nil TrapV1 header")
	}
	if _, err := MarshalPacket(Packet{
		Version: Version1,
		PDUType: PDUTrapV1,
		TrapV1:  &V1TrapPDU{Enterprise: MustParseOID("1.3.6.1.4.1"), AgentAddr: netip.MustParseAddr("2001:db8::1")},
	}); err == nil {
		t.Error("expected error for IPv6 TrapV1 AgentAddr")
	}
	if _, err := MarshalPacket(Packet{
		Version: Version1,
		PDUType: PDUTrapV1,
		TrapV1:  &V1TrapPDU{Enterprise: MustParseOID("1.3.6.1.4.1")},
	}); err == nil {
		t.Error("expected error for invalid TrapV1 AgentAddr")
	}

	// Default MaxSize (0 -> 65507) vs explicit MaxSize preserved.
	zeroMaxWire, err := MarshalPacket(Packet{
		Version: Version3,
		PDUType: PDUReport,
		V3:      &V3Header{MsgID: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	zeroMaxGot, err := UnmarshalPacket(zeroMaxWire)
	if err != nil || zeroMaxGot.V3.MaxSize != v3DefaultMaxSize {
		t.Fatalf("MaxSize=0 round-trip = (%+v, %v), want MaxSize=%d", zeroMaxGot.V3, err, v3DefaultMaxSize)
	}

	// Trailing garbage rejected.
	wire, err := MarshalPacket(Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUGetRequest,
		RequestID: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalPacket(append(wire, 0x00)); !errors.Is(err, errBERTrailingData) {
		t.Errorf("trailing byte err = %v, want errBERTrailingData", err)
	}

	// Encrypted v3 returns ErrEncryptedPDU from UnmarshalPacket.
	encMsg, _, _, err := marshalV3Envelope(&V3Header{
		MsgID:         1,
		MaxSize:       65507,
		Flags:         v3FlagAuth | v3FlagPriv,
		SecurityModel: 3,
		EngineID:      []byte{0x80, 0x00, 0x00, 0x01},
		UserName:      "alice",
		AuthParams:    make([]byte, 12),
		PrivParams:    make([]byte, 8),
	}, appendBEROctetString(nil, berTagOctetString, []byte{1, 2, 3, 4, 5, 6, 7, 8}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalPacket(encMsg); !errors.Is(err, ErrEncryptedPDU) {
		t.Errorf("encrypted v3 UnmarshalPacket err = %v, want ErrEncryptedPDU", err)
	}

	// Clone deep-copies all nested structures.
	orig := Packet{
		Version: Version3,
		PDUType: PDUGetRequest,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1"), Value: OctetString("orig")},
		},
		TrapV1: &V1TrapPDU{Enterprise: MustParseOID("1.3.6.1.4.1"), AgentAddr: netip.MustParseAddr("127.0.0.1")},
		V3: &V3Header{
			EngineID:        []byte{1, 2, 3},
			AuthParams:      []byte{4, 5},
			PrivParams:      []byte{6, 7},
			ContextEngineID: []byte{8, 9},
		},
	}
	cp := orig.Clone()
	cp.VarBinds[0].OID[0] = 2
	cp.TrapV1.Enterprise[0] = 2
	cp.V3.EngineID[0] = 99
	cp.V3.AuthParams[0] = 99
	cp.V3.PrivParams[0] = 99
	cp.V3.ContextEngineID[0] = 99
	if orig.VarBinds[0].OID[0] != 1 || orig.TrapV1.Enterprise[0] != 1 || orig.V3.EngineID[0] != 1 || orig.V3.AuthParams[0] != 4 || orig.V3.PrivParams[0] != 6 || orig.V3.ContextEngineID[0] != 8 {
		t.Fatal("Packet.Clone aliased internal slices")
	}
}
