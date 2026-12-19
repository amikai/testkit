package snmptest

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestSansIOCoreHasNoIOOrClockDependencies(t *testing.T) {
	t.Parallel()

	coreFiles := []string{
		"ber.go",
		"oid.go",
		"value.go",
		"packet.go",
		"mib.go",
		"usm.go",
		"engine.go",
		"agent_core.go",
		"trap_core.go",
	}

	forbiddenImports := map[string]bool{
		"crypto/rand": true,
		"net":         true,
		"context":     true,
		"os":          true,
		"io":          true,
		"log":         true,
		"testing":     true,
	}

	forbiddenTimeCalls := map[string]bool{
		"Now":       true,
		"Since":     true,
		"Until":     true,
		"Sleep":     true,
		"After":     true,
		"AfterFunc": true,
		"NewTimer":  true,
		"NewTicker": true,
		"Tick":      true,
	}

	fset := token.NewFileSet()
	for _, filename := range coreFiles {
		file, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", filename, err)
		}

		timeAliases := map[string]bool{}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: unquote import %s: %v", filename, imp.Path.Value, err)
			}
			if forbiddenImports[path] {
				t.Errorf("%s imports forbidden I/O package %q", filename, path)
			}
			if path == "time" {
				if imp.Name != nil {
					timeAliases[imp.Name.Name] = true
				} else {
					timeAliases["time"] = true
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if timeAliases[ident.Name] && forbiddenTimeCalls[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls wall-clock/timer function %s.%s", filename, pos.Line, ident.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestAgentCoreSansIODeterministicStep(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	peer := netip.MustParseAddrPort("192.0.2.10:50000")
	oidDescr := MustParseOID("1.3.6.1.2.1.1.1.0")
	oidCount := MustParseOID("1.3.6.1.4.1.9999.1.0")

	user := V3User{
		Name:         "alice",
		AuthProtocol: AuthSHA256,
		AuthPass:     "auth-pass-1234",
		PrivProtocol: PrivAES128,
		PrivPass:     "priv-pass-1234",
	}

	newCore := func() *agentCore {
		c := newAgentCore(newUSMProcessorWithSeed(42))
		c.startTime = t0
		c.mib.set(oidDescr, OctetString("router-1"), false)
		c.mib.set(oidCount, Integer(7), false)
		c.setUser(user)
		c.delay = 25 * time.Millisecond
		return &c
	}

	t.Run("v2c_get_and_set_without_io", func(t *testing.T) {
		core := newCore()
		getWire, err := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "public",
			PDUType:   PDUGetRequest,
			RequestID: 101,
			VarBinds:  []VarBind{{OID: oidDescr, Value: Null()}},
		})
		if err != nil {
			t.Fatalf("MarshalPacket(GET): %v", err)
		}

		res := core.step(t0.Add(5*time.Second), peer, getWire)
		if !res.send || res.encodeErr != nil || res.discardReason != "" {
			t.Fatalf("unexpected step result: %+v", res)
		}
		if res.delay != 25*time.Millisecond {
			t.Fatalf("delay = %v, want 25ms", res.delay)
		}
		resp, err := UnmarshalPacket(res.wire)
		if err != nil {
			t.Fatalf("UnmarshalPacket: %v", err)
		}
		if len(resp.VarBinds) != 1 || !resp.VarBinds[0].Value.Equal(OctetString("router-1")) {
			t.Fatalf("unexpected GET response varbinds: %+v", resp.VarBinds)
		}

		setWire, err := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "private",
			PDUType:   PDUSetRequest,
			RequestID: 102,
			VarBinds:  []VarBind{{OID: oidCount, Value: Integer(99)}},
		})
		if err != nil {
			t.Fatalf("MarshalPacket(SET): %v", err)
		}
		res = core.step(t0.Add(6*time.Second), peer, setWire)
		if !res.send || res.encodeErr != nil {
			t.Fatalf("SET step failed: %+v", res)
		}
		entry, ok := core.mib.getEntry(oidCount)
		if !ok || !entry.eval().Equal(Integer(99)) {
			t.Fatalf("MIB after SET = (%v, %v), want Integer(99)", entry, ok)
		}
		if len(core.requests) != 2 || !core.requests[0].ReceivedAt.Equal(t0.Add(5*time.Second)) {
			t.Fatalf("unexpected recorded requests: %+v", core.requests)
		}
	})

	t.Run("v3_discovery_and_authpriv_deterministic_clock", func(t *testing.T) {
		core := newCore()
		clientUSM := newUSMProcessorWithSeed(7)
		discWire, err := clientUSM.encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 201,
			V3: &V3Header{
				MsgID:         1,
				MaxSize:       v3DefaultMaxSize,
				Flags:         v3FlagReportable,
				SecurityModel: v3SecurityUSM,
			},
		}, nil)
		if err != nil {
			t.Fatalf("encode discovery: %v", err)
		}

		discRes := core.step(t0.Add(12*time.Second), peer, discWire)
		if !discRes.send || discRes.encodeErr != nil {
			t.Fatalf("discovery step failed: %+v", discRes)
		}
		report, err := clientUSM.decodeV3Message(discRes.wire, nil)
		if err != nil {
			t.Fatalf("decode report: %v", err)
		}
		if report.PDUType != PDUReport || report.V3.EngineTime != 12 || !bytes.Equal(report.V3.EngineID, core.engineID) {
			t.Fatalf("unexpected discovery report: %+v", report)
		}

		reqWire, err := clientUSM.encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 202,
			VarBinds:  []VarBind{{OID: oidCount, Value: Null()}},
			V3: &V3Header{
				MsgID:           2,
				MaxSize:         v3DefaultMaxSize,
				Flags:           v3FlagReportable | v3FlagAuth | v3FlagPriv,
				SecurityModel:   v3SecurityUSM,
				EngineID:        bytes.Clone(report.V3.EngineID),
				EngineBoots:     report.V3.EngineBoots,
				EngineTime:      report.V3.EngineTime,
				UserName:        user.Name,
				ContextEngineID: bytes.Clone(report.V3.EngineID),
			},
		}, &user)
		if err != nil {
			t.Fatalf("encode v3 GET: %v", err)
		}

		getRes := core.step(t0.Add(15*time.Second), peer, reqWire)
		if !getRes.send || getRes.encodeErr != nil {
			t.Fatalf("v3 GET step failed: %+v", getRes)
		}
		lookup := func(name string, _ []byte) (V3User, bool) {
			if name == user.Name {
				return user, true
			}
			return V3User{}, false
		}
		resp, err := clientUSM.decodeV3Message(getRes.wire, lookup)
		if err != nil {
			t.Fatalf("decode v3 response: %v", err)
		}
		if resp.V3.EngineTime != 15 || len(resp.VarBinds) != 1 || !resp.VarBinds[0].Value.Equal(Integer(7)) {
			t.Fatalf("unexpected v3 GET response: %+v", resp)
		}
	})

	t.Run("hook_drop_and_sendraw_and_discard", func(t *testing.T) {
		core := newCore()
		disc := core.step(t0, peer, []byte{0x01, 0x02})
		if disc.send || disc.recorded || disc.discardReason == "" {
			t.Fatalf("expected malformed discard, got %+v", disc)
		}

		core.onPacket = func(ex *Exchange) {
			ex.Delay = 10 * time.Millisecond
			ex.SendRaw([]byte("raw-override"))
		}
		getWire, _ := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "public",
			PDUType:   PDUGetRequest,
			RequestID: 103,
			VarBinds:  []VarBind{{OID: oidDescr, Value: Null()}},
		})
		res := core.step(t0, peer, getWire)
		if !res.send || !bytes.Equal(res.wire, []byte("raw-override")) || res.delay != 35*time.Millisecond {
			t.Fatalf("unexpected SendRaw result: %+v", res)
		}

		core.onPacket = func(ex *Exchange) { ex.Drop() }
		res = core.step(t0, peer, getWire)
		if res.send || !res.recorded {
			t.Fatalf("expected dropped but recorded, got %+v", res)
		}
	})

	t.Run("commitset_revalidates_after_mib_becomes_readonly", func(t *testing.T) {
		core := newCore()
		// Simulate a concurrent MIB change to read-only between snapshot and commitSet.
		core.onPacket = func(_ *Exchange) {
			core.mib.set(oidCount, Integer(7), true)
		}
		setWire, err := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "private",
			PDUType:   PDUSetRequest,
			RequestID: 104,
			VarBinds:  []VarBind{{OID: oidCount, Value: Integer(88)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		res := core.step(t0, peer, setWire)
		if !res.send || res.encodeErr != nil {
			t.Fatalf("unexpected step result: %+v", res)
		}
		resp, err := UnmarshalPacket(res.wire)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ErrorStatus != ErrNotWritable || resp.ErrorIndex != 1 {
			t.Fatalf("re-validated SET status/index = (%v, %d), want (NotWritable, 1)", resp.ErrorStatus, resp.ErrorIndex)
		}
		entry, ok := core.mib.getEntry(oidCount)
		if !ok || !entry.eval().Equal(Integer(7)) {
			t.Fatalf("MIB was mutated despite becoming read-only: (%v, %v)", entry, ok)
		}
	})
}

func TestTrapCoreSansIODeterministicStep(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	peer := netip.MustParseAddrPort("192.0.2.20:51000")
	user := V3User{
		Name:         "trapuser",
		AuthProtocol: AuthSHA256,
		AuthPass:     "trap-auth-1234",
		PrivProtocol: PrivAES128,
		PrivPass:     "trap-priv-1234",
	}

	core := newTrapCore(newUSMProcessorWithSeed(99))
	core.startTime = t0
	core.setUser(user)

	informWire, err := MarshalPacket(Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUInformRequest,
		RequestID: 301,
		VarBinds: []VarBind{
			{OID: oidSysUpTime, Value: TimeTicks(12345)},
			{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")},
		},
	})
	if err != nil {
		t.Fatalf("MarshalPacket(Inform): %v", err)
	}

	res := core.step(t0.Add(3*time.Second), peer, informWire)
	if !res.recorded || !res.send || res.encodeErr != nil {
		t.Fatalf("v2c inform step failed: %+v", res)
	}
	if !res.trap.ReceivedAt.Equal(t0.Add(3*time.Second)) || res.trap.SysUpTime != 12345 {
		t.Fatalf("unexpected recorded trap: %+v", res.trap)
	}
	ack, err := UnmarshalPacket(res.wire)
	if err != nil || ack.PDUType != PDUGetResponse || ack.RequestID != 301 {
		t.Fatalf("unexpected Inform ACK: pkt=%+v err=%v", ack, err)
	}

	// V3 reportable discovery emits immediateWire without recording a trap.
	clientUSM := newUSMProcessorWithSeed(11)
	discWire, err := clientUSM.encodeV3Message(Packet{
		Version:   Version3,
		PDUType:   PDUInformRequest,
		RequestID: 302,
		V3: &V3Header{
			MsgID:         10,
			MaxSize:       v3DefaultMaxSize,
			Flags:         v3FlagReportable,
			SecurityModel: v3SecurityUSM,
		},
	}, nil)
	if err != nil {
		t.Fatalf("encode v3 inform discovery: %v", err)
	}
	discRes := core.step(t0.Add(8*time.Second), peer, discWire)
	if discRes.recorded || len(discRes.immediateWire) == 0 || discRes.immediateErr != nil {
		t.Fatalf("unexpected v3 discovery step: %+v", discRes)
	}
	report, err := clientUSM.decodeV3Message(discRes.immediateWire, nil)
	if err != nil || report.PDUType != PDUReport || report.V3.EngineTime != 8 {
		t.Fatalf("unexpected v3 trap receiver report: pkt=%+v err=%v", report, err)
	}

	// Malformed datagram is recorded with ParseErr and no response unless hook overrides.
	badRes := core.step(t0.Add(9*time.Second), peer, []byte{0xff})
	if !badRes.recorded || badRes.trap.ParseErr == nil || badRes.send {
		t.Fatalf("unexpected malformed trap step: %+v", badRes)
	}
}
