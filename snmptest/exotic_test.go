package snmptest

import (
	"bytes"
	"math"
	"net/netip"
	"testing"
	"time"
)

func TestSNMPv3MaxInt32EngineTimeBoundary(t *testing.T) {
	t.Parallel()

	// Advance clock to ~68 years (near and past math.MaxInt32 seconds) to verify
	// int32 saturation and ±150s time-window checks never wrap or overflow.
	t0 := time.Unix(1700000000, 0).UTC()
	peer := netip.MustParseAddrPort("192.0.2.68:50161")
	oid := MustParseOID("1.3.6.1.2.1.1.1.0")
	user := V3User{
		Name: "y68", AuthProtocol: AuthSHA256, AuthPass: "y68-auth-pass",
		PrivProtocol: PrivAES128, PrivPass: "y68-priv-pass",
	}
	lookup := func(name string, _ []byte) (V3User, bool) { return user, name == user.Name }

	cases := []struct {
		name           string
		elapsedSecs    int64
		clientEngTime  int32
		wantAuthorized bool
		wantEngTime    int32
	}{
		{"near_max_in_window", int64(math.MaxInt32) - 50, math.MaxInt32, true, math.MaxInt32 - 50},
		{"exact_max_in_window", int64(math.MaxInt32), math.MaxInt32 - 150, true, math.MaxInt32},
		{"exact_max_out_of_window", int64(math.MaxInt32), math.MaxInt32 - 151, false, math.MaxInt32},
		{"past_max_saturated", int64(math.MaxInt32) + 500, math.MaxInt32, true, math.MaxInt32},
		{"negative_client_time_vs_max", int64(math.MaxInt32), -1, false, math.MaxInt32},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			core := newAgentCore(newUSMProcessorWithSeed(68))
			core.startTime = t0
			core.mib.set(oid, OctetString("alive-at-68y"), false)
			core.setUser(user)

			// Compute now without overflowing time.Duration (int64 nanoseconds ~292 years).
			now := t0.Add(time.Duration(tc.elapsedSecs) * time.Second)
			clientUSM := newUSMProcessorWithSeed(69)
			raw, err := clientUSM.encodeV3Message(Packet{
				Version: Version3, PDUType: PDUGetRequest, RequestID: 68,
				VarBinds: []VarBind{{OID: oid, Value: Null()}},
				V3: &V3Header{
					MsgID: 68, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv,
					SecurityModel: v3SecurityUSM, EngineID: core.engineID, EngineBoots: 1, EngineTime: tc.clientEngTime,
					UserName: user.Name, ContextEngineID: core.engineID,
				},
			}, &user)
			if err != nil {
				t.Fatal(err)
			}

			res := core.step(now, peer, raw)
			if !res.send || res.encodeErr != nil {
				t.Fatalf("step failed: %+v", res)
			}
			resp, err := clientUSM.decodeV3Message(res.wire, lookup)
			if err != nil {
				t.Fatalf("decodeV3Message: %v", err)
			}
			if resp.V3.EngineTime != tc.wantEngTime {
				t.Fatalf("EngineTime = %d, want %d", resp.V3.EngineTime, tc.wantEngTime)
			}
			if tc.wantAuthorized {
				if resp.PDUType != PDUGetResponse {
					t.Fatalf("PDU = %v, want GetResponse", resp.PDUType)
				}
			} else {
				if resp.PDUType != PDUReport || !resp.VarBinds[0].OID.Equal(oidUsmStatsNotInTimeWindows) {
					t.Fatalf("PDU = %+v, want NotInTimeWindows Report", resp)
				}
			}
		})
	}
}

func TestAgentCoreAmplificationAndBombGuards(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	peer := netip.MustParseAddrPort("192.0.2.77:50161")
	core := newAgentCore(newUSMProcessorWithSeed(77))
	core.startTime = t0
	for i := uint32(1); i <= 50; i++ {
		core.mib.set(OID{1, 3, 6, 1, 4, 1, 9999, i}, OctetString(string(bytes.Repeat([]byte{'A'}, 120))), false)
	}

	// 1. GetBulk amplification bomb: MaxRepetitions = math.MaxInt32.
	bulkWire, err := (Packet{
		Version: Version2c, Community: "public", PDUType: PDUGetBulkRequest, RequestID: 900,
		NonRepeaters:   0,
		MaxRepetitions: math.MaxInt32,
		VarBinds:       []VarBind{{OID: OID{1, 3, 6, 1, 4, 1, 9999}, Value: Null()}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	res := core.step(t0, peer, bulkWire)
	if !res.send || res.encodeErr != nil {
		t.Fatalf("GetBulk bomb failed: %+v", res)
	}
	if len(res.wire) > defaultBulkMaxBytes+512 {
		t.Fatalf("GetBulk response amplified to %d bytes (limit ~%d)", len(res.wire), defaultBulkMaxBytes)
	}

	// 2. Deeply nested BER SEQUENCE bomb (200 levels).
	nested := []byte{0x05, 0x00}
	for range 200 {
		hdr := []byte{berTagSequence}
		if len(nested) < 128 {
			hdr = append(hdr, byte(len(nested)))
		} else {
			hdr = append(hdr, 0x82, byte(len(nested)>>8), byte(len(nested)))
		}
		nested = append(hdr, nested...)
	}
	bombRes := core.step(t0, peer, nested)
	if bombRes.send || bombRes.discardErr == nil {
		t.Fatalf("deeply nested BER bomb was not rejected: %+v", bombRes)
	}
}

func TestAgentCoreV3BitFlipAndTruncationSweep(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(10 * time.Second)
	peer := netip.MustParseAddrPort("192.0.2.88:50161")
	oid := MustParseOID("1.3.6.1.4.1.9999.1.0")
	user := V3User{
		Name: "sweep", AuthProtocol: AuthSHA256, AuthPass: "sweep-auth-pass",
		PrivProtocol: PrivAES128, PrivPass: "sweep-priv-pass",
	}

	clientUSM := newUSMProcessorWithSeed(88)
	validSetWire, err := clientUSM.encodeV3Message(Packet{
		Version: Version3, PDUType: PDUSetRequest, RequestID: 88,
		VarBinds: []VarBind{{OID: oid, Value: Integer(999)}},
		V3: &V3Header{
			MsgID: 88, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv,
			SecurityModel: v3SecurityUSM, EngineID: defaultAgentEngineID, EngineBoots: 1, EngineTime: 10,
			UserName: user.Name, ContextEngineID: defaultAgentEngineID,
		},
	}, &user)
	if err != nil {
		t.Fatal(err)
	}

	checkRejectsMutation := func(label string, mutated []byte) {
		core := newAgentCore(newUSMProcessorWithSeed(89))
		core.startTime = t0
		core.mib.set(oid, Integer(1), false)
		core.setUser(user)

		res := core.step(now, peer, mutated)
		if res.encodeErr != nil {
			t.Fatalf("%s: encodeErr=%v", label, res.encodeErr)
		}
		entry, ok := core.mib.getEntry(oid)
		if !ok || !entry.eval().Equal(Integer(1)) {
			t.Fatalf("%s: mutated SNMPv3 packet bypassed auth and modified MIB to %v", label, entry.eval())
		}
		if len(core.requests) == 1 && core.requests[0].Authenticated {
			t.Fatalf("%s: mutated SNMPv3 packet was marked Authenticated=true", label)
		}
	}

	// Truncation sweep: every prefix length 0..len-1.
	for cut := 0; cut < len(validSetWire); cut++ {
		checkRejectsMutation("truncate", validSetWire[:cut])
	}
	// Bit-flip sweep: flip LSB and MSB of every single byte.
	for i := range validSetWire {
		for _, mask := range []byte{0x01, 0x80} {
			flipped := bytes.Clone(validSetWire)
			flipped[i] ^= mask
			checkRejectsMutation("bitflip", flipped)
		}
	}
}

func FuzzAgentCoreV3AuthenticatedStructured(f *testing.F) {
	f.Add(uint8(0), int32(1), int32(0), int32(5), uint8(0), int32(42), "hello")
	f.Add(uint8(1), int32(2), int32(1), int32(10), uint8(1), int32(-1), "")
	f.Add(uint8(2), int32(3), int32(2), int32(100), uint8(2), int32(0), "world")
	f.Add(uint8(3), int32(4), int32(0), int32(0), uint8(3), int32(99), "setval")

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(20 * time.Second)
	peer := netip.MustParseAddrPort("127.0.0.1:50161")
	oids := []OID{
		MustParseOID("1.3.6.1.4.1.9999.1.0"),
		MustParseOID("1.3.6.1.4.1.9999.2.0"),
		MustParseOID("1.3.6.1.4.1.9999.3.0"),
		MustParseOID("1.3.6.1.4.1.9999.9.0"),
	}
	pdus := []PDUType{PDUGetRequest, PDUGetNextRequest, PDUGetBulkRequest, PDUSetRequest}
	user := V3User{
		Name: "structv3", AuthProtocol: AuthSHA256, AuthPass: "struct-auth-pass",
		PrivProtocol: PrivAES128, PrivPass: "struct-priv-pass",
	}
	lookup := func(name string, _ []byte) (V3User, bool) { return user, name == user.Name }

	serverUSM := newUSMProcessorWithSeed(1)
	clientUSM := newUSMProcessorWithSeed(2)

	f.Fuzz(func(t *testing.T, pduIdx uint8, reqID, nonRep, maxRep int32, vbSpec uint8, intVal int32, strVal string) {
		if len(strVal) > 512 {
			strVal = strVal[:512]
		}
		core := newAgentCore(serverUSM)
		core.startTime = t0
		core.mib.set(oids[0], Integer(10), true) // read-only invariant
		core.mib.set(oids[1], Integer(20), false)
		core.mib.set(oids[2], OctetString("init"), false)
		core.setUser(user)

		pduType := pdus[int(pduIdx)%len(pdus)]
		vbCount := 1 + int(vbSpec&0x03) // 1..4 varbinds (allows duplicate & mixed RO/RW OIDs)
		vbs := make([]VarBind, vbCount)
		for i := range vbCount {
			oidChoice := int((vbSpec>>uint(2+i))&0x03) % len(oids)
			val := Null()
			if pduType == PDUSetRequest {
				switch (int(vbSpec) + i) % 3 {
				case 0:
					val = Integer(intVal + int32(i))
				case 1:
					val = OctetString(strVal)
				case 2:
					val = NoSuchObject() // invalid SET value -> triggers atomic rollback
				}
			}
			vbs[i] = VarBind{OID: oids[oidChoice], Value: val}
		}

		beforeMIB := deepCloneMIBEntries(core.mib.snapshot())
		raw, err := clientUSM.encodeV3Message(Packet{
			Version: Version3, PDUType: pduType, RequestID: reqID,
			NonRepeaters: nonRep, MaxRepetitions: maxRep,
			VarBinds: vbs,
			V3: &V3Header{
				MsgID: reqID, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv,
				SecurityModel: v3SecurityUSM, EngineID: core.engineID, EngineBoots: 1, EngineTime: 20,
				UserName: user.Name, ContextEngineID: core.engineID,
			},
		}, &user)
		if err != nil {
			return
		}

		res := core.step(now, peer, raw)
		if !res.send || res.encodeErr != nil || !res.recorded || !core.requests[0].Authenticated {
			t.Fatalf("authenticated structured V3 step failed: res=%+v", res)
		}
		resp, err := clientUSM.decodeV3Message(res.wire, lookup)
		if err != nil || resp.PDUType != PDUGetResponse || resp.RequestID != reqID {
			t.Fatalf("structured V3 response invalid: (%+v, %v)", resp, err)
		}
		if pduType == PDUSetRequest && resp.ErrorStatus != ErrNoError {
			if !formalMIBEntriesEqual(beforeMIB, core.mib.snapshot()) {
				t.Fatalf("failed multi-VarBind V3 SET (%v) partially mutated MIB", resp.ErrorStatus)
			}
		}
		ro, ok := core.mib.getEntry(oids[0])
		if !ok || !ro.eval().Equal(Integer(10)) {
			t.Fatalf("read-only OID mutated: (%v, %v)", ro, ok)
		}
	})
}

func TestAgentCoreBlackBoxHookPrecedenceAndCopyIsolation(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	peer := netip.MustParseAddrPort("192.0.2.90:50161")
	oidRW := MustParseOID("1.3.6.1.4.1.9999.1.0")
	oidRO := MustParseOID("1.3.6.1.4.1.9999.2.0")

	setWire, err := (Packet{
		Version: Version2c, Community: "private", PDUType: PDUSetRequest, RequestID: 700,
		VarBinds: []VarBind{{OID: oidRW, Value: Integer(55)}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Drop -> SetError(ErrNoError, 0): last call wins, restores reply and commits SET.
	core := newAgentCore(newUSMProcessorWithSeed(1))
	core.startTime = t0
	core.mib.set(oidRW, Integer(1), false)
	core.onPacket = func(ex *Exchange) {
		ex.Drop()
		ex.SetError(ErrNoError, 0)
	}
	res := core.step(t0, peer, setWire)
	if !res.send || res.encodeErr != nil {
		t.Fatalf("Drop->SetError(ErrNoError) step=%+v", res)
	}
	if e, ok := core.mib.getEntry(oidRW); !ok || !e.eval().Equal(Integer(55)) {
		t.Fatalf("Drop->SetError(ErrNoError) did not commit SET: (%v, %v)", e, ok)
	}

	// 2. SendRaw defensive copy: mutating caller buffer after SendRaw must not alter wire.
	core2 := newAgentCore(newUSMProcessorWithSeed(2))
	core2.startTime = t0
	core2.mib.set(oidRW, Integer(1), false)
	buf := []byte("immutable-raw")
	core2.onPacket = func(ex *Exchange) {
		ex.SendRaw(buf)
		buf[0] = 'X'
	}
	res2 := core2.step(t0, peer, setWire)
	if !res2.send || !bytes.Equal(res2.wire, []byte("immutable-raw")) {
		t.Fatalf("SendRaw aliased caller slice: got %q", res2.wire)
	}
	if e, _ := core2.mib.getEntry(oidRW); !e.eval().Equal(Integer(1)) {
		t.Fatalf("SendRaw mutated MIB: got %v", e.eval())
	}

	// 3. SetError(ErrNoError, 0) on invalid read-only SET must never mutate read-only OID.
	roSetWire, _ := (Packet{
		Version: Version2c, Community: "private", PDUType: PDUSetRequest, RequestID: 701,
		VarBinds: []VarBind{{OID: oidRO, Value: Integer(99)}},
	}).MarshalBinary()
	core3 := newAgentCore(newUSMProcessorWithSeed(3))
	core3.startTime = t0
	core3.mib.set(oidRO, Integer(7), true)
	core3.onPacket = func(ex *Exchange) { ex.SetError(ErrNoError, 0) }
	_ = core3.step(t0, peer, roSetWire)
	if e, _ := core3.mib.getEntry(oidRO); !e.eval().Equal(Integer(7)) {
		t.Fatalf("SetError(ErrNoError) bypassed read-only guard: got %v", e.eval())
	}

	// 4. Snapshot deep-copy isolation: mutating Requests() snapshot must not corrupt stored requests.
	snap1 := core.requestsSnapshot()
	snap1[0].Raw[0] ^= 0xff
	snap1[0].Packet.VarBinds[0].OID[0] = 999
	snap2 := core.requestsSnapshot()
	if snap2[0].Raw[0] != setWire[0] || snap2[0].Packet.VarBinds[0].OID[0] != 1 {
		t.Fatalf("mutating Requests snapshot corrupted internal state")
	}

	// 5. Community string boundaries (empty, NUL byte, non-ASCII).
	for _, comm := range []string{"", "pub\x00lic", "社群-read"} {
		c := newAgentCore(newUSMProcessorWithSeed(4))
		c.readCommunity = comm
		c.writeCommunity = "wr-" + comm
		c.mib.set(oidRW, Integer(10), false)

		getW, _ := (Packet{
			Version: Version2c, Community: comm, PDUType: PDUGetRequest, RequestID: 1,
			VarBinds: []VarBind{{OID: oidRW, Value: Null()}},
		}).MarshalBinary()
		if r := c.step(t0, peer, getW); !r.send {
			t.Fatalf("GET with readCommunity %q was dropped", comm)
		}
		// Write community is also accepted for reads.
		getWithWrite, _ := (Packet{
			Version: Version2c, Community: "wr-" + comm, PDUType: PDUGetRequest, RequestID: 2,
			VarBinds: []VarBind{{OID: oidRW, Value: Null()}},
		}).MarshalBinary()
		if r := c.step(t0, peer, getWithWrite); !r.send {
			t.Fatalf("GET with writeCommunity %q was dropped", "wr-"+comm)
		}
		// Read community must NOT be accepted for SET.
		setWithRead, _ := (Packet{
			Version: Version2c, Community: comm, PDUType: PDUSetRequest, RequestID: 3,
			VarBinds: []VarBind{{OID: oidRW, Value: Integer(99)}},
		}).MarshalBinary()
		if r := c.step(t0, peer, setWithRead); r.send {
			t.Fatalf("SET with readCommunity %q should be dropped", comm)
		}
		if e, _ := c.mib.getEntry(oidRW); !e.eval().Equal(Integer(10)) {
			t.Fatalf("unauthorized SET with %q mutated MIB", comm)
		}
	}
}
