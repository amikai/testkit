package snmptest

import (
	"runtime"
	"strings"
	"testing"
)

// A failed SetFunc callback is reported and answered with genErr, and the agent
// keeps serving.
func TestAgentSetFuncFailureAnswersGenErr(t *testing.T) {
	const good, bad = "1.3.6.1.4.1.8072.1.0", "1.3.6.1.4.1.8072.2.0"
	badPrefix := MustParseOID("1.3.6.1.4.1.8072.2")

	for _, failure := range []struct {
		name string
		fn   func() Value
		want string
	}{
		{"panic", func() Value { panic("boom") }, "panicked: boom"},
		{"goexit", func() Value { runtime.Goexit(); return Null() }, "runtime.Goexit"},
		{"zero value", func() Value { return Value{} }, "unsupported value type"},
	} {
		for _, req := range []Packet{
			{Version: Version1, PDUType: PDUGetRequest, VarBinds: []VarBind{{OID: MustParseOID(good), Value: Null()}, {OID: MustParseOID(bad), Value: Null()}}},
			{Version: Version1, PDUType: PDUGetNextRequest, VarBinds: []VarBind{{OID: oidSysUpTime, Value: Null()}, {OID: badPrefix, Value: Null()}}},
			{Version: Version2c, PDUType: PDUGetRequest, VarBinds: []VarBind{{OID: MustParseOID(good), Value: Null()}, {OID: MustParseOID(bad), Value: Null()}}},
			{Version: Version2c, PDUType: PDUGetNextRequest, VarBinds: []VarBind{{OID: oidSysUpTime, Value: Null()}, {OID: badPrefix, Value: Null()}}},
			{Version: Version2c, PDUType: PDUGetBulkRequest, NonRepeaters: 1, MaxRepetitions: 3, VarBinds: []VarBind{{OID: oidSysUpTime, Value: Null()}, {OID: MustParseOID(good).Clone()[:9], Value: Null()}}},
			{Version: Version2c, PDUType: PDUGetBulkRequest, NonRepeaters: 2, VarBinds: []VarBind{{OID: oidSysUpTime, Value: Null()}, {OID: badPrefix, Value: Null()}}},
		} {
			t.Run(failure.name+"/"+req.Version.String()+"/"+req.PDUType.String(), func(t *testing.T) {
				spy := &spyTB{TB: t}
				agent := NewAgent(spy)
				agent.Set(good, Integer(1))
				agent.SetFunc(bad, failure.fn)
				conn := dialUDP(t, agent.Addr)

				req.Community, req.RequestID = "public", 7
				resp := roundTripPacket(t, conn, req)
				if resp.ErrorStatus != ErrGenErr || resp.ErrorIndex != 2 || len(resp.VarBinds) != 2 || !resp.VarBinds[1].OID.Equal(req.VarBinds[1].OID) {
					t.Errorf("response = %+v, want genErr with index 2 and the request varbinds", resp)
				}
				spy.mu.Lock()
				if len(spy.errors) != 1 || !strings.Contains(spy.errors[0], failure.want) || !strings.Contains(spy.errors[0], bad) {
					t.Errorf("reported errors = %q, want one that names %s and %q", spy.errors, bad, failure.want)
				}
				spy.mu.Unlock()

				alive := roundTripPacket(t, conn, Packet{
					Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 8,
					VarBinds: []VarBind{{OID: MustParseOID(good), Value: Null()}},
				})
				if alive.ErrorStatus != ErrNoError || !alive.VarBinds[0].Value.Equal(Integer(1)) {
					t.Errorf("request after the failure = %+v", alive)
				}
			})
		}
	}
}

func TestAgentSetRejectsUnencodableValue(t *testing.T) {
	const oid = "1.3.6.1.4.1.8072.1.0"
	agent := NewUnstartedAgent(t)
	for name, set := range map[string]func(Value){
		"Set":         func(v Value) { agent.Set(oid, v) },
		"SetOID":      func(v Value) { agent.SetOID(MustParseOID(oid), v) },
		"SetReadOnly": func(v Value) { agent.SetReadOnly(oid, v) },
	} {
		for _, v := range []Value{{}, OIDValue(nil)} {
			func() {
				defer func() {
					if recover() == nil {
						t.Errorf("%s(%#v) did not panic", name, v)
					}
				}()
				set(v)
			}()
		}
	}
	if _, ok := agent.Get(oid); ok {
		t.Error("a rejected value was stored")
	}
}
