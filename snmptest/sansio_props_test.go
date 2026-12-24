package snmptest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestAgentCoreStatefulRandomWalk(t *testing.T) {
	t.Parallel()

	oids := []OID{
		MustParseOID("1.3.6.1.4.1.9999.1.0"),
		MustParseOID("1.3.6.1.4.1.9999.2.0"),
		MustParseOID("1.3.6.1.4.1.9999.3.0"),
		MustParseOID("1.3.6.1.4.1.9999.4.0"),
	}
	user := V3User{
		Name:         "walkuser",
		AuthProtocol: AuthSHA256,
		AuthPass:     "walk-auth-pass",
		PrivProtocol: PrivAES128,
		PrivPass:     "walk-priv-pass",
	}
	lookup := func(name string, _ []byte) (V3User, bool) {
		return user, name == user.Name
	}
	peer := netip.MustParseAddrPort("192.0.2.1:50161")

	type refEntry struct {
		val      int32
		readOnly bool
		present  bool
	}

	for _, seed := range []uint64{1, 2, 3, 4} {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		t0 := time.Unix(1700000000, 0).UTC()
		now := t0

		core := newAgentCore(newUSMProcessorWithSeed(seed + 100))
		core.startTime = t0
		core.setUser(user)
		clientUSM := newUSMProcessorWithSeed(seed + 200)

		var ref [4]refEntry
		clientEngTime := int32(0)

		for stepIdx := range 150 {
			switch rng.IntN(7) {
			case 0: // Direct MIB Set (writable)
				idx := rng.IntN(len(oids))
				v := int32(rng.IntN(100))
				core.mib.set(oids[idx], Integer(v), false)
				ref[idx] = refEntry{val: v, readOnly: false, present: true}

			case 1: // Direct MIB SetReadOnly
				idx := rng.IntN(len(oids))
				v := int32(rng.IntN(100))
				core.mib.set(oids[idx], Integer(v), true)
				ref[idx] = refEntry{val: v, readOnly: true, present: true}

			case 2: // Direct MIB Delete
				idx := rng.IntN(len(oids))
				core.mib.delete(oids[idx])
				ref[idx] = refEntry{}

			case 3: // Advance clock (sometimes crossing the 150s time window)
				delta := time.Duration(rng.IntN(220)) * time.Second
				now = now.Add(delta)
				if rng.IntN(2) == 0 {
					clientEngTime = int32(now.Sub(t0) / time.Second)
				}

			case 4: // V2c GET
				idx := rng.IntN(len(oids))
				raw, err := (Packet{
					Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: int32(stepIdx + 1),
					VarBinds: []VarBind{{OID: oids[idx], Value: Null()}},
				}).MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				res := core.step(now, peer, raw)
				if !res.send || res.encodeErr != nil {
					t.Fatalf("seed=%d step=%d V2c GET failed: %+v", seed, stepIdx, res)
				}
				resp, err := ParsePacket(res.wire)
				if err != nil {
					t.Fatal(err)
				}
				if ref[idx].present {
					if !resp.VarBinds[0].Value.Equal(Integer(ref[idx].val)) {
						t.Fatalf("seed=%d step=%d GET[%d]=%v, want %d", seed, stepIdx, idx, resp.VarBinds[0].Value, ref[idx].val)
					}
				} else if resp.VarBinds[0].Value.Type() != TypeNoSuchObject {
					t.Fatalf("seed=%d step=%d absent GET[%d]=%v, want NoSuchObject", seed, stepIdx, idx, resp.VarBinds[0].Value)
				}

			case 5: // V2c SET
				idx := rng.IntN(len(oids))
				newVal := int32(rng.IntN(100))
				raw, err := (Packet{
					Version: Version2c, Community: "private", PDUType: PDUSetRequest, RequestID: int32(stepIdx + 1),
					VarBinds: []VarBind{{OID: oids[idx], Value: Integer(newVal)}},
				}).MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				res := core.step(now, peer, raw)
				if !res.send || res.encodeErr != nil {
					t.Fatalf("seed=%d step=%d V2c SET failed: %+v", seed, stepIdx, res)
				}
				resp, err := ParsePacket(res.wire)
				if err != nil {
					t.Fatal(err)
				}
				if ref[idx].present && ref[idx].readOnly {
					if resp.ErrorStatus != ErrNotWritable {
						t.Fatalf("seed=%d step=%d SET read-only status=%v, want NotWritable", seed, stepIdx, resp.ErrorStatus)
					}
				} else {
					if resp.ErrorStatus != ErrNoError {
						t.Fatalf("seed=%d step=%d SET writable status=%v, want NoError", seed, stepIdx, resp.ErrorStatus)
					}
					ref[idx] = refEntry{val: newVal, readOnly: false, present: true}
				}

			case 6: // V3 authPriv GET (tests time-window boundary vs model)
				idx := rng.IntN(len(oids))
				raw, err := clientUSM.encodeV3Message(Packet{
					Version: Version3, PDUType: PDUGetRequest, RequestID: int32(stepIdx + 1),
					VarBinds: []VarBind{{OID: oids[idx], Value: Null()}},
					V3: &V3Header{
						MsgID: int32(stepIdx + 1), MaxSize: v3DefaultMaxSize,
						Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv, SecurityModel: v3SecurityUSM,
						EngineID: core.engineID, EngineBoots: core.engineBoots, EngineTime: clientEngTime,
						UserName: user.Name, ContextEngineID: core.engineID,
					},
				}, &user)
				if err != nil {
					t.Fatal(err)
				}
				res := core.step(now, peer, raw)
				if !res.send || res.encodeErr != nil {
					t.Fatalf("seed=%d step=%d V3 GET failed: %+v", seed, stepIdx, res)
				}
				resp, err := clientUSM.decodeV3Message(res.wire, lookup)
				if err != nil {
					t.Fatalf("seed=%d step=%d decode V3: %v", seed, stepIdx, err)
				}
				wantEngTime := int64(now.Sub(t0) / time.Second)
				diff := int64(clientEngTime) - wantEngTime
				if diff >= -150 && diff <= 150 {
					if resp.PDUType != PDUGetResponse {
						t.Fatalf("seed=%d step=%d in-window V3 PDU=%v, want GetResponse", seed, stepIdx, resp.PDUType)
					}
					if ref[idx].present && !resp.VarBinds[0].Value.Equal(Integer(ref[idx].val)) {
						t.Fatalf("seed=%d step=%d V3 GET[%d]=%v, want %d", seed, stepIdx, idx, resp.VarBinds[0].Value, ref[idx].val)
					}
				} else {
					if resp.PDUType != PDUReport || !resp.VarBinds[0].OID.Equal(oidUsmStatsNotInTimeWindows) {
						t.Fatalf("seed=%d step=%d out-of-window V3 PDU=%+v, want NotInTimeWindows", seed, stepIdx, resp)
					}
					clientEngTime = resp.V3.EngineTime
				}
			}

			// Verify full MIB matches reference model after every step.
			for i, oid := range oids {
				entry, ok := core.mib.getEntry(oid)
				if ok != ref[i].present {
					t.Fatalf("seed=%d step=%d oid[%d] present=%v, want %v", seed, stepIdx, i, ok, ref[i].present)
				}
				if ok && (!entry.eval().Equal(Integer(ref[i].val)) || entry.readOnly != ref[i].readOnly) {
					t.Fatalf("seed=%d step=%d oid[%d] got=(%v, ro=%v), want (%d, ro=%v)", seed, stepIdx, i, entry.eval(), entry.readOnly, ref[i].val, ref[i].readOnly)
				}
			}
		}
	}
}

func TestAgentCoreMetamorphicDeterminismAndReadIdempotency(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(33 * time.Second)
	peer := netip.MustParseAddrPort("192.0.2.2:50161")
	oid := MustParseOID("1.3.6.1.2.1.1.1.0")
	user := V3User{
		Name: "det", AuthProtocol: AuthSHA256, AuthPass: "det-auth-pass",
		PrivProtocol: PrivAES128, PrivPass: "det-priv-pass",
	}

	makeCore := func() *agentCore {
		c := newAgentCore(newUSMProcessorWithSeed(777))
		c.startTime = t0
		c.mib.set(oid, OctetString("deterministic-router"), false)
		c.setUser(user)
		return &c
	}

	clientUSM := newUSMProcessorWithSeed(888)
	v3Req, err := clientUSM.encodeV3Message(Packet{
		Version: Version3, PDUType: PDUGetRequest, RequestID: 55,
		VarBinds: []VarBind{{OID: oid, Value: Null()}},
		V3: &V3Header{
			MsgID: 55, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv,
			SecurityModel: v3SecurityUSM, EngineID: defaultAgentEngineID, EngineBoots: 1, EngineTime: 33,
			UserName: user.Name, ContextEngineID: defaultAgentEngineID,
		},
	}, &user)
	if err != nil {
		t.Fatal(err)
	}

	// Metamorphic property 1: identical (seed, now, raw) -> bit-for-bit identical AES-128 ciphertext.
	c1, c2 := makeCore(), makeCore()
	r1 := c1.step(now, peer, v3Req)
	r2 := c2.step(now, peer, v3Req)
	if !r1.send || !r2.send || !bytes.Equal(r1.wire, r2.wire) {
		t.Fatalf("identical seeded V3 steps produced different wire bytes: len1=%d len2=%d", len(r1.wire), len(r2.wire))
	}

	// Metamorphic property 2: repeated V2c GET is idempotent and does not mutate MIB.
	v2Req, err := (Packet{
		Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 56,
		VarBinds: []VarBind{{OID: oid, Value: Null()}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(c1.mib.snapshot())
	g1 := c1.step(now, peer, v2Req)
	g2 := c1.step(now, peer, v2Req)
	if !g1.send || !bytes.Equal(g1.wire, g2.wire) {
		t.Fatalf("repeated V2c GET not bit-for-bit idempotent")
	}
	after := c1.mib.snapshot()
	if len(before) != len(after) || !before[0].eval().Equal(after[0].eval()) {
		t.Fatalf("GET mutated MIB")
	}
}

func TestAgentCoreGoldenWireVectors(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(10 * time.Second)
	peer := netip.MustParseAddrPort("192.0.2.3:50161")
	oid := MustParseOID("1.3.6.1.2.1.1.1.0")
	user := V3User{
		Name: "golden", AuthProtocol: AuthSHA256, AuthPass: "golden-auth-pass",
		PrivProtocol: PrivAES128, PrivPass: "golden-priv-pass",
	}

	core := newAgentCore(newUSMProcessorWithSeed(42))
	core.startTime = t0
	core.mib.set(oid, OctetString("golden-sys"), false)
	core.setUser(user)

	v2Req, err := (Packet{
		Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 1,
		VarBinds: []VarBind{{OID: oid, Value: Null()}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	v2Res := core.step(now, peer, v2Req)
	if !v2Res.send || v2Res.encodeErr != nil {
		t.Fatalf("v2 golden step failed: %+v", v2Res)
	}
	v2Sum := sha256.Sum256(v2Res.wire)
	const wantV2SHA256 = "8d153294139da77ec1a568899ebf64374b640d70b98f9217cbe811ce9d7c9380"
	if got := hex.EncodeToString(v2Sum[:]); got != wantV2SHA256 {
		t.Fatalf("V2c golden wire SHA-256 = %s, want %s", got, wantV2SHA256)
	}

	clientUSM := newUSMProcessorWithSeed(7)
	v3Req, err := clientUSM.encodeV3Message(Packet{
		Version: Version3, PDUType: PDUGetRequest, RequestID: 2,
		VarBinds: []VarBind{{OID: oid, Value: Null()}},
		V3: &V3Header{
			MsgID: 2, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv,
			SecurityModel: v3SecurityUSM, EngineID: defaultAgentEngineID, EngineBoots: 1, EngineTime: 10,
			UserName: user.Name, ContextEngineID: defaultAgentEngineID,
		},
	}, &user)
	if err != nil {
		t.Fatal(err)
	}
	v3Res := core.step(now, peer, v3Req)
	if !v3Res.send || v3Res.encodeErr != nil {
		t.Fatalf("v3 golden step failed: %+v", v3Res)
	}
	v3Sum := sha256.Sum256(v3Res.wire)
	const wantV3SHA256 = "ed37a2968fc10d16231ae7100c6da96e71f63850daf68cd95ea08f4f18be9686"
	if got := hex.EncodeToString(v3Sum[:]); got != wantV3SHA256 {
		t.Fatalf("V3 golden wire SHA-256 = %s, want %s", got, wantV3SHA256)
	}
}

func TestAgentCoreStepAllocBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc bound check in short mode")
	}

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(5 * time.Second)
	peer := netip.MustParseAddrPort("192.0.2.4:50161")
	oid := MustParseOID("1.3.6.1.2.1.1.1.0")

	core := newAgentCore(newUSMProcessorWithSeed(1))
	core.startTime = t0
	core.mib.set(oid, OctetString("bench-router"), false)

	v2Req, err := (Packet{
		Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 1,
		VarBinds: []VarBind{{OID: oid, Value: Null()}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	malformedAllocs := testing.AllocsPerRun(200, func() {
		res := core.step(now, peer, []byte{0xff, 0x01})
		if res.send {
			t.Fatal("malformed sent")
		}
	})
	if malformedAllocs > 8 {
		t.Fatalf("malformed agentCore.step allocs = %.1f, want <= 8", malformedAllocs)
	}

	v2Allocs := testing.AllocsPerRun(200, func() {
		core.requests = core.requests[:0]
		res := core.step(now, peer, v2Req)
		if !res.send {
			t.Fatal("v2 GET did not send")
		}
	})
	if v2Allocs > 40 {
		t.Fatalf("v2c GET agentCore.step allocs = %.1f, want <= 40", v2Allocs)
	}
}

func BenchmarkAgentCoreStepV2c(b *testing.B) {
	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(5 * time.Second)
	peer := netip.MustParseAddrPort("192.0.2.4:50161")
	oid := MustParseOID("1.3.6.1.2.1.1.1.0")
	core := newAgentCore(newUSMProcessorWithSeed(1))
	core.startTime = t0
	core.mib.set(oid, OctetString("bench-router"), false)
	v2Req, _ := (Packet{
		Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 1,
		VarBinds: []VarBind{{OID: oid, Value: Null()}},
	}).MarshalBinary()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		core.requests = core.requests[:0]
		_ = core.step(now, peer, v2Req)
	}
}
