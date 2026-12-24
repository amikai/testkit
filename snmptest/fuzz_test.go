package snmptest

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"testing"
	"time"
)

func FuzzUnmarshalPacket(f *testing.F) {
	seedPackets := []Packet{
		{
			Version:   Version1,
			Community: "public",
			PDUType:   PDUGetRequest,
			RequestID: 1,
			VarBinds:  []VarBind{{OID: OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, Value: Null()}},
		},
		{
			Version:   Version1,
			Community: "public",
			PDUType:   PDUTrapV1,
			TrapV1: &V1TrapPDU{
				Enterprise:   OID{1, 3, 6, 1, 4, 1, 8072},
				AgentAddr:    netip.AddrFrom4([4]byte{192, 0, 2, 1}),
				GenericTrap:  6,
				SpecificTrap: 42,
				Timestamp:    98765,
			},
			VarBinds: []VarBind{{OID: OID{1, 3, 6, 1, 4, 1, 8072, 1, 0}, Value: OctetString("down")}},
		},
		{
			Version:        Version2c,
			Community:      "public",
			PDUType:        PDUGetBulkRequest,
			RequestID:      202,
			NonRepeaters:   1,
			MaxRepetitions: 10,
			VarBinds: []VarBind{
				{OID: OID{1, 3, 6, 1, 2, 1, 1, 3, 0}, Value: Null()},
				{OID: OID{1, 3, 6, 1, 2, 1, 2, 2, 1}, Value: Null()},
			},
		},
		{
			Version:     Version2c,
			Community:   "private",
			PDUType:     PDUGetResponse,
			RequestID:   -42,
			ErrorStatus: ErrNoError,
			VarBinds: []VarBind{
				{OID: OID{0, 0}, Value: Integer(math.MinInt32)},
				{OID: OID{1, 0}, Value: Integer(math.MaxInt32)},
				{OID: OID{2, 0}, Value: OctetString("alpha")},
				{OID: OID{2, 999, 1}, Value: OIDValue(OID{1, 3, 6, 1})},
				{OID: OID{1, 3, 6, 1, 1}, Value: IPv4(10, 0, 0, 1)},
				{OID: OID{1, 3, 6, 1, 2}, Value: Counter32(math.MaxUint32)},
				{OID: OID{1, 3, 6, 1, 3}, Value: Gauge32(128)},
				{OID: OID{1, 3, 6, 1, 4}, Value: TimeTicks(0x80000000)},
				{OID: OID{1, 3, 6, 1, 5}, Value: Opaque([]byte{0xde, 0xad})},
				{OID: OID{1, 3, 6, 1, 6}, Value: Counter64(math.MaxUint64)},
				{OID: OID{1, 3, 6, 1, 7}, Value: NoSuchObject()},
				{OID: OID{1, 3, 6, 1, 8}, Value: NoSuchInstance()},
				{OID: OID{1, 3, 6, 1, 9}, Value: EndOfMibView()},
			},
		},
		{
			Version:   Version3,
			PDUType:   PDUReport,
			RequestID: 77,
			VarBinds:  []VarBind{{OID: oidUsmStatsUnknownEngineIDs, Value: Counter32(1)}},
			V3: &V3Header{
				MsgID:           9,
				MaxSize:         v3DefaultMaxSize,
				Flags:           0,
				SecurityModel:   v3SecurityUSM,
				EngineID:        defaultAgentEngineID,
				EngineBoots:     2,
				EngineTime:      150,
				UserName:        "probe",
				ContextEngineID: defaultAgentEngineID,
				ContextName:     "ctx",
			},
		},
	}
	for _, p := range seedPackets {
		raw, err := MarshalPacket(p)
		if err != nil {
			f.Fatalf("seed MarshalPacket: %v", err)
		}
		f.Add(raw)
	}
	encUser := V3User{
		Name:         "enc",
		AuthProtocol: AuthSHA256,
		AuthPass:     "seedauthpass",
		PrivProtocol: PrivAES128,
		PrivPass:     "seedprivpass",
	}
	encRaw, err := encodeV3Message(Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 5,
		VarBinds:  []VarBind{{OID: OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, Value: Null()}},
		V3: &V3Header{
			MsgID:         5,
			Flags:         v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID:      defaultAgentEngineID,
			EngineBoots:   1,
			EngineTime:    10,
			UserName:      encUser.Name,
			SecurityModel: v3SecurityUSM,
		},
	}, &encUser)
	if err != nil {
		f.Fatalf("seed encodeV3Message: %v", err)
	}
	f.Add(encRaw)
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x80, 0x00, 0x00})
	f.Add([]byte{0x30, 0xff, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = peekPacketVersion(data)

		pkt, err := UnmarshalPacket(data)
		if err != nil {
			return
		}

		ver, verr := peekPacketVersion(data)
		if verr != nil || ver != pkt.Version {
			t.Fatalf("peekPacketVersion = (%v, %v), want (%v, nil)", ver, verr, pkt.Version)
		}

		cloned := pkt.Clone()
		wire1, err := MarshalPacket(cloned)
		if err != nil {
			t.Fatalf("MarshalPacket failed on unmarshaled packet %+v: %v", pkt, err)
		}
		pkt2, err := UnmarshalPacket(wire1)
		if err != nil {
			t.Fatalf("UnmarshalPacket failed on re-marshaled wire %x: %v", wire1, err)
		}

		want := pkt.Clone()
		if want.Version == Version3 && want.V3 != nil && want.V3.MaxSize == 0 {
			want.V3.MaxSize = v3DefaultMaxSize
		}
		assertPacketsEqual(t, pkt2, want)

		wire2, err := MarshalPacket(pkt2)
		if err != nil {
			t.Fatalf("second MarshalPacket failed: %v", err)
		}
		if !bytes.Equal(wire1, wire2) {
			t.Fatalf("BER canonicalization not idempotent:\n wire1=%x\n wire2=%x", wire1, wire2)
		}
	})
}

func FuzzParseOID(f *testing.F) {
	seeds := []string{
		"",
		".",
		"..",
		"0.0",
		"0.39",
		"0.40",
		"1.0",
		"1.39",
		"1.40",
		"2.0",
		"2.40",
		"2.4294967295.0",
		"3.0",
		"1.3.6.1.2.1.1.1.0",
		".1.3.6.1.2.1.1.1.0",
		"2.999.128.16384.4294967295",
		"1.3.4294967296",
		"1.-3",
		"1.+3",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		oid, err := ParseOID(s)
		if err != nil {
			return
		}
		if err := validateOID(oid); err != nil {
			t.Fatalf("ParseOID(%q) returned invalid OID %v: %v", s, oid, err)
		}

		canon := oid.String()
		if canon == "" || canon[0] == '.' {
			t.Fatalf("non-canonical OID.String() = %q for %v", canon, oid)
		}

		rt1, err := ParseOID(canon)
		if err != nil {
			t.Fatalf("ParseOID(%q) round-trip error: %v", canon, err)
		}
		if !rt1.Equal(oid) || rt1.Compare(oid) != 0 || !rt1.HasPrefix(oid) || !oid.HasPrefix(rt1) {
			t.Fatalf("OID round-trip mismatch: got %v, want %v", rt1, oid)
		}

		rtDot, err := ParseOID("." + canon)
		if err != nil || !rtDot.Equal(oid) {
			t.Fatalf("ParseOID(.%q) = (%v, %v), want %v", canon, rtDot, err, oid)
		}

		berBytes, err := appendBEROID(nil, oid)
		if err != nil {
			t.Fatalf("appendBEROID(%v) failed: %v", oid, err)
		}
		r := newBERReader(berBytes)
		berOID, err := r.readOID()
		if err != nil || r.remaining() != 0 {
			t.Fatalf("readOID(%x) = (%v, rem=%d, err=%v)", berBytes, berOID, r.remaining(), err)
		}
		if !berOID.Equal(oid) {
			t.Fatalf("BER OID mismatch: got %v, want %v", berOID, oid)
		}

		berBytes2, err := appendBEROID(nil, berOID)
		if err != nil || !bytes.Equal(berBytes, berBytes2) {
			t.Fatalf("appendBEROID non-deterministic: %x vs %x (err=%v)", berBytes, berBytes2, err)
		}
	})
}

func FuzzV3MessageDecode(f *testing.F) {
	fuzzUSM := newUSMProcessor()
	engines := [][]byte{
		defaultAgentEngineID,
		defaultTrapEngineID,
		{0x80, 0x00, 0x1f, 0x88, 0x01, 0xaa, 0xbb},
	}
	users := []V3User{
		{Name: "u-none"},
		{Name: "u-md5", AuthProtocol: AuthMD5, AuthPass: "fuzzauthpass1"},
		{Name: "u-sha1-des", AuthProtocol: AuthSHA1, AuthPass: "fuzzauthpass1", PrivProtocol: PrivDES, PrivPass: "fuzzprivpass1"},
		{Name: "u-sha224", AuthProtocol: AuthSHA224, AuthPass: "fuzzauthpass2"},
		{Name: "u-sha256-aes", AuthProtocol: AuthSHA256, AuthPass: "fuzzauthpass1", PrivProtocol: PrivAES128, PrivPass: "fuzzprivpass1"},
		{Name: "u-sha384-des", AuthProtocol: AuthSHA384, AuthPass: "fuzzauthpass2", PrivProtocol: PrivDES, PrivPass: "fuzzprivpass2"},
		{Name: "u-sha512-aes", AuthProtocol: AuthSHA512, AuthPass: "fuzzauthpass2", PrivProtocol: PrivAES128, PrivPass: "fuzzprivpass2"},
	}
	userByName := make(map[string]V3User, len(users))
	for _, u := range users {
		userByName[u.Name] = u
	}

	for i, u := range users {
		pkt := Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: int32(100 + i),
			VarBinds:  []VarBind{{OID: OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, Value: OctetString("seed")}},
			V3: &V3Header{
				MsgID:           int32(200 + i),
				MaxSize:         v3DefaultMaxSize,
				Flags:           v3FlagReportable,
				SecurityModel:   v3SecurityUSM,
				EngineID:        defaultAgentEngineID,
				EngineBoots:     1,
				EngineTime:      50,
				UserName:        u.Name,
				ContextEngineID: defaultAgentEngineID,
				ContextName:     "ctx",
			},
		}
		var uPtr *V3User
		if u.AuthProtocol != AuthNone {
			uCopy := u
			uPtr = &uCopy
		}
		raw, err := fuzzUSM.encodeV3Message(pkt, uPtr)
		if err != nil {
			f.Fatalf("seed encodeV3Message(%s): %v", u.Name, err)
		}
		f.Add(raw, uint8(i))
	}
	f.Add([]byte{}, uint8(0))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x03}, uint8(1))

	f.Fuzz(func(t *testing.T, raw []byte, selector uint8) {
		lookup := func(userName string, _ []byte) (V3User, bool) {
			if u, ok := userByName[userName]; ok {
				return u, true
			}
			switch selector % 9 {
			case 0:
				return V3User{}, false
			case 8:
				return V3User{Name: ""}, true
			default:
				return users[int(selector%9)-1], true
			}
		}

		_, _ = fuzzUSM.decodeV3Message(raw, lookup)
		_, _, _ = fuzzUSM.decodeV3MessageWithUser(raw, lookup, selector&1 != 0)

		authEngine := engines[int(selector)%len(engines)]
		if parsed, err := parseV3Raw(raw); err == nil {
			u, hasUser := lookup(parsed.header.UserName, authEngine)
			if hasUser && u.Validate() != nil {
				hasUser = false
			}
			var stats usmStats
			res := fuzzUSM.verifyAuthoritativeV3(raw, parsed, usmEngine{id: authEngine, boots: 3, time: 200}, userIf(u, hasUser), &stats)
			if !res.ok && !res.malformed {
				repWire, err := fuzzUSM.encodeV3Message(res.report, res.reportUser)
				if err != nil {
					t.Fatalf("encodeV3Message on USM Report failed: %v", err)
				}
				var repLookup v3UserLookup
				if res.reportUser != nil {
					ru := *res.reportUser
					repLookup = func(name string, _ []byte) (V3User, bool) {
						return ru, name == ru.Name
					}
				}
				repPkt, err := fuzzUSM.decodeV3Message(repWire, repLookup)
				if err != nil || repPkt.PDUType != PDUReport || len(repPkt.VarBinds) != 1 {
					t.Fatalf("decoded USM Report = (%+v, %v)", repPkt, err)
				}
			}
		}

		u := users[int(selector)%len(users)]
		var reqID, boots, engTime int32
		if len(raw) >= 4 {
			reqID = int32(binary.BigEndian.Uint32(raw[:4]))
		}
		boots = int32(uint32(selector) % 100)
		engTime = int32(uint16(len(raw))*7) % 10000
		ctxName := ""
		payload := raw
		if len(payload) > 256 {
			payload = payload[:256]
		}
		if len(payload) > 0 && selector&0x80 != 0 {
			n := min(8, len(payload))
			ctxName = string(payload[:n])
		}

		flags := v3FlagReportable
		if u.AuthProtocol != AuthNone {
			flags |= v3FlagAuth
		}
		if u.PrivProtocol != PrivNone {
			flags |= v3FlagPriv
		}

		pkt := Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: reqID,
			VarBinds: []VarBind{
				{OID: OID{1, 3, 6, 1, 4, 1, 99999, 1, 0}, Value: Bytes(payload)},
			},
			V3: &V3Header{
				MsgID:           reqID ^ 0x55aa,
				MaxSize:         v3DefaultMaxSize,
				Flags:           flags,
				SecurityModel:   v3SecurityUSM,
				EngineID:        authEngine,
				EngineBoots:     boots,
				EngineTime:      engTime,
				UserName:        u.Name,
				ContextEngineID: authEngine,
				ContextName:     ctxName,
			},
		}

		encoded, err := fuzzUSM.encodeV3Message(pkt, &u)
		if err != nil {
			t.Fatalf("encodeV3Message(%s) failed: %v", u.Name, err)
		}
		exactLookup := func(name string, _ []byte) (V3User, bool) {
			return u, name == u.Name
		}
		decoded, err := fuzzUSM.decodeV3Message(encoded, exactLookup)
		if err != nil {
			t.Fatalf("decodeV3Message(%s) failed: %v", u.Name, err)
		}
		if decoded.PDUType != pkt.PDUType || decoded.RequestID != pkt.RequestID || decoded.V3.ContextName != ctxName {
			t.Fatalf("v3 round-trip header mismatch: got %+v, want %+v", decoded, pkt)
		}
		if len(decoded.VarBinds) != 1 || !decoded.VarBinds[0].Value.Equal(Bytes(payload)) {
			t.Fatalf("v3 round-trip payload mismatch")
		}

		parsedEnc, err := parseV3Raw(encoded)
		if err != nil {
			t.Fatalf("parseV3Raw(encoded) failed: %v", err)
		}
		var stats usmStats
		authRes := fuzzUSM.verifyAuthoritativeV3(encoded, parsedEnc, usmEngine{id: authEngine, boots: boots, time: engTime}, &u, &stats)
		if !authRes.ok || !authRes.packet.VarBinds[0].Value.Equal(Bytes(payload)) {
			t.Fatalf("verifyAuthoritativeV3(%s) failed: ok=%v err=%v", u.Name, authRes.ok, authRes.err)
		}
	})
}

func FuzzAgentCoreStep(f *testing.F) {
	oidRO := MustParseOID("1.3.6.1.2.1.1.1.0")
	oidRW := MustParseOID("1.3.6.1.4.1.9999.1.0")
	user := V3User{
		Name:         "fuzzv3",
		AuthProtocol: AuthSHA256,
		AuthPass:     "fuzz-auth-pass",
		PrivProtocol: PrivAES128,
		PrivPass:     "fuzz-priv-pass",
	}
	seedUSM := newUSMProcessorWithSeed(1)
	if raw, err := MarshalPacket(Packet{
		Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 1,
		VarBinds: []VarBind{{OID: oidRO, Value: Null()}},
	}); err == nil {
		f.Add(raw)
	}
	if raw, err := MarshalPacket(Packet{
		Version: Version2c, Community: "private", PDUType: PDUSetRequest, RequestID: 2,
		VarBinds: []VarBind{{OID: oidRW, Value: Integer(42)}},
	}); err == nil {
		f.Add(raw)
	}
	if raw, err := seedUSM.encodeV3Message(Packet{
		Version: Version3, PDUType: PDUGetRequest, RequestID: 3,
		VarBinds: []VarBind{{OID: oidRO, Value: Null()}},
		V3: &V3Header{
			MsgID: 3, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv,
			SecurityModel: v3SecurityUSM, EngineID: defaultAgentEngineID, EngineBoots: 1, EngineTime: 10,
			UserName: user.Name, ContextEngineID: defaultAgentEngineID,
		},
	}, &user); err == nil {
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x03})

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(10 * time.Second)
	peer := netip.MustParseAddrPort("127.0.0.1:49000")

	f.Fuzz(func(t *testing.T, raw []byte) {
		core := newAgentCore(newUSMProcessorWithSeed(1))
		core.startTime = t0
		core.mib.set(oidRO, OctetString("immutable"), true)
		core.mib.set(oidRW, Integer(1), false)
		core.setUser(user)

		res := core.step(now, peer, raw)
		if res.encodeErr != nil {
			t.Fatalf("agentCore.step encodeErr: %v", res.encodeErr)
		}
		if res.recorded != (len(core.requests) == 1) {
			t.Fatalf("recorded=%v but len(requests)=%d", res.recorded, len(core.requests))
		}
		if res.send {
			if len(res.wire) == 0 {
				t.Fatalf("send=true with empty wire")
			}
			ver, err := peekPacketVersion(res.wire)
			if err != nil {
				t.Fatalf("response wire invalid BER: %v", err)
			}
			if ver == Version3 {
				if _, err := parseV3Raw(res.wire); err != nil {
					t.Fatalf("v3 response wire invalid: %v", err)
				}
			} else {
				if _, err := UnmarshalPacket(res.wire); err != nil {
					t.Fatalf("v1/v2c response wire invalid: %v", err)
				}
			}
		}
		roEntry, ok := core.mib.getEntry(oidRO)
		if !ok || !roEntry.eval().Equal(OctetString("immutable")) {
			t.Fatalf("read-only OID mutated: ok=%v val=%v", ok, roEntry)
		}
	})
}

func FuzzTrapCoreStep(f *testing.F) {
	user := V3User{
		Name:         "fuzztrap",
		AuthProtocol: AuthSHA256,
		AuthPass:     "fuzz-trap-auth",
		PrivProtocol: PrivAES128,
		PrivPass:     "fuzz-trap-priv",
	}
	seedUSM := newUSMProcessorWithSeed(2)
	vbs := []VarBind{
		{OID: oidSysUpTime, Value: TimeTicks(123)},
		{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.1")},
	}
	if raw, err := MarshalPacket(Packet{
		Version: Version2c, Community: "public", PDUType: PDUInformRequest, RequestID: 1, VarBinds: vbs,
	}); err == nil {
		f.Add(raw)
	}
	if raw, err := seedUSM.encodeV3Message(Packet{
		Version: Version3, PDUType: PDUInformRequest, RequestID: 2, VarBinds: vbs,
		V3: &V3Header{
			MsgID: 2, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv,
			SecurityModel: v3SecurityUSM, EngineID: defaultTrapEngineID, EngineBoots: 1, EngineTime: 10,
			UserName: user.Name, ContextEngineID: defaultTrapEngineID,
		},
	}, &user); err == nil {
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add([]byte{0xff})

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(10 * time.Second)
	peer := netip.MustParseAddrPort("127.0.0.1:49001")

	f.Fuzz(func(t *testing.T, raw []byte) {
		core := newTrapCore(newUSMProcessorWithSeed(2))
		core.startTime = t0
		core.setUser(user)

		res := core.step(now, peer, raw)
		if res.immediateErr != nil || res.encodeErr != nil {
			t.Fatalf("trapCore.step encode error: immediate=%v resp=%v", res.immediateErr, res.encodeErr)
		}
		if res.recorded != (len(core.traps) == 1) {
			t.Fatalf("recorded=%v but len(traps)=%d", res.recorded, len(core.traps))
		}
		if res.recorded && !res.trap.ReceivedAt.Equal(now.UTC()) {
			t.Fatalf("trap ReceivedAt=%v, want %v", res.trap.ReceivedAt, now.UTC())
		}
		if len(res.immediateWire) > 0 {
			if _, err := parseV3Raw(res.immediateWire); err != nil {
				t.Fatalf("immediateWire invalid V3: %v", err)
			}
		}
		if res.send {
			if len(res.wire) == 0 {
				t.Fatalf("send=true with empty wire")
			}
			ver, err := peekPacketVersion(res.wire)
			if err != nil {
				t.Fatalf("trap response wire invalid BER: %v", err)
			}
			if ver == Version3 {
				if _, err := parseV3Raw(res.wire); err != nil {
					t.Fatalf("v3 trap response invalid: %v", err)
				}
			} else {
				if _, err := UnmarshalPacket(res.wire); err != nil {
					t.Fatalf("v1/v2c trap response invalid: %v", err)
				}
			}
		}
	})
}
