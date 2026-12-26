package snmptest

import (
	"strings"
	"testing"
)

// RFC 3584 section 4.2.2.1: SNMPv1 has no Counter64.
func TestAgentV1HidesCounter64(t *testing.T) {
	spy := &spyTB{TB: t}
	agent := NewAgent(spy)
	column := OID{1, 3, 6, 1, 4, 1, 8072, 1}
	row := func(i uint32) OID { return append(column.Clone(), i) }
	agent.SetOID(row(1), Integer(1))
	agent.SetOID(row(2), Counter64(2))
	agent.SetFunc(row(3).String(), func() Value { return Counter64(3) })
	agent.SetOID(row(4), NoSuchInstance())
	agent.SetOID(row(5), NoSuchObject())
	agent.SetOID(row(6), Integer(6))
	agent.SetOID(row(7), Counter64(7))
	conn := dialUDP(t, agent.Addr)
	ask := func(pduType PDUType, oid OID) Packet {
		t.Helper()
		return roundTripPacket(t, conn, Packet{
			Version: Version1, Community: "public", PDUType: pduType, RequestID: 1,
			VarBinds: []VarBind{{OID: column, Value: Null()}, {OID: oid, Value: Null()}},
		})
	}
	single := func(pduType PDUType, oid OID) Packet {
		t.Helper()
		return roundTripPacket(t, conn, Packet{
			Version: Version1, Community: "public", PDUType: pduType, RequestID: 1,
			VarBinds: []VarBind{{OID: oid, Value: Null()}},
		})
	}

	for _, i := range []uint32{2, 3} {
		if resp := single(PDUGetRequest, row(i)); resp.ErrorStatus != ErrNoSuchName || resp.ErrorIndex != 1 || resp.VarBinds[0].Value.Type() != TypeNull {
			t.Errorf("Get of Counter64 %v = %+v, want noSuchName with the request varbinds", row(i), resp)
		}
	}
	if resp := ask(PDUGetNextRequest, row(1)); resp.ErrorStatus != ErrNoError || !resp.VarBinds[1].OID.Equal(row(6)) || !resp.VarBinds[1].Value.Equal(Integer(6)) {
		t.Errorf("GetNext over Counter64 and absent objects = %+v, want %v", resp, row(6))
	}
	if resp := ask(PDUGetNextRequest, row(6)); resp.ErrorStatus != ErrNoSuchName || resp.ErrorIndex != 2 {
		t.Errorf("GetNext with only Counter64 left = %+v, want noSuchName with index 2", resp)
	}

	wire, err := (Packet{
		Version: Version1, Community: "private", PDUType: PDUSetRequest, RequestID: 2,
		VarBinds: []VarBind{{OID: row(1), Value: Counter64(9)}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, wire)
	if v, _ := agent.Get(row(1).String()); !v.Equal(Integer(1)) {
		t.Errorf("value = %v (%v) after a SET of Counter64, want 1", v, v.Type())
	}
	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.logs) != 1 || !strings.Contains(spy.logs[0], "Counter64 value in SNMPv1 SetRequest") {
		t.Errorf("logs = %q, want one that names the discarded SET", spy.logs)
	}
}

func TestAgentV1GetBulkReachesHook(t *testing.T) {
	agent := NewAgent(t)
	bulk := Packet{
		Version: Version1, Community: "public", PDUType: PDUGetBulkRequest, RequestID: 4, MaxRepetitions: 2,
		VarBinds: []VarBind{{OID: oidSysUpTime, Value: Null()}},
	}
	wire, err := bulk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	conn := dialUDP(t, agent.Addr)

	seen := make(chan Packet, 1)
	agent.SetOnPacket(func(ex *Exchange) { seen <- ex.Request })
	expectNoReply(t, conn, wire)
	select {
	case req := <-seen:
		if req.PDUType != PDUGetBulkRequest || req.Version != Version1 {
			t.Errorf("hook got %+v", req)
		}
	default:
		t.Error("hook did not run")
	}

	agent.SetOnPacket(func(ex *Exchange) { ex.SetError(ErrGenErr, 1) })
	if resp := roundTripPacket(t, conn, bulk); resp.PDUType != PDUGetResponse || resp.RequestID != 4 || resp.ErrorStatus != ErrGenErr {
		t.Errorf("response set by the hook = %+v", resp)
	}
}
