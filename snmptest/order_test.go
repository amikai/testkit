package snmptest

import (
	"context"
	"testing"
	"time"
)

// Datagrams are recorded in arrival order even when they arrive back to back.
func TestRecordsFollowArrivalOrder(t *testing.T) {
	const packets = 50

	send := func(t *testing.T, addr string, pduType PDUType, varBinds []VarBind) {
		t.Helper()
		conn := dialUDP(t, addr)
		for i := range packets {
			wire, err := (Packet{
				Version:   Version2c,
				Community: "public",
				PDUType:   pduType,
				RequestID: int32(i + 1),
				VarBinds:  varBinds,
			}).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(wire); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(t *testing.T, i, seq int, requestID int32) {
		t.Helper()
		if seq != i+1 || requestID != int32(i+1) {
			t.Fatalf("record %d has Seq %d and RequestID %d, want both %d", i, seq, requestID, i+1)
		}
	}

	t.Run("TrapReceiver", func(t *testing.T) {
		recv := NewTrapReceiver(t)
		// A blocked hook must not hold up recording of later traps.
		release := make(chan struct{})
		defer close(release)
		recv.SetOnTrap(func(*TrapExchange) { <-release })
		send(t, recv.Addr, PDUTrapV2, []VarBind{
			{OID: oidSysUpTime, Value: TimeTicks(1)},
			{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.4.1.8072.0.5")},
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if _, err := recv.WaitFor(ctx, func(Trap) bool { return recv.Count() == packets }); err != nil {
			t.Fatal(err)
		}
		for i, tr := range recv.Traps() {
			check(t, i, tr.Seq, tr.RequestID)
		}
	})

	t.Run("Agent", func(t *testing.T) {
		agent := NewAgent(t)
		release := make(chan struct{})
		defer close(release)
		agent.SetOnPacket(func(*Exchange) { <-release })
		send(t, agent.Addr, PDUGetRequest, []VarBind{{OID: oidSysUpTime, Value: Null()}})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if _, err := agent.WaitForRequest(ctx, func(RecordedRequest) bool { return len(agent.Requests()) == packets }); err != nil {
			t.Fatal(err)
		}
		for i, req := range agent.Requests() {
			check(t, i, req.Seq, req.Packet.RequestID)
		}
	})
}

// A record stored before ctx ends is returned even if the waiter notices both
// at the same time.
func TestWaitReturnsRecordStoredBeforeCancel(t *testing.T) {
	// select picks at random when both channels are ready, so one round would
	// miss a waiter that prefers ctx half of the time.
	const rounds = 30

	send := func(t *testing.T, addr string, pduType PDUType, id int32) {
		t.Helper()
		wire, err := (Packet{Version: Version2c, Community: "public", PDUType: pduType, RequestID: id}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dialUDP(t, addr).Write(wire); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil := func(t *testing.T, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("record did not arrive")
			}
		}
	}

	t.Run("Agent", func(t *testing.T) {
		agent := NewAgent(t)
		for i := range rounds {
			agent.ResetRequests()
			send(t, agent.Addr, PDUGetRequest, 1)
			ctx, cancel := context.WithCancel(t.Context())
			_, err := agent.WaitForRequest(ctx, func(r RecordedRequest) bool {
				if r.Packet.RequestID == 1 {
					send(t, agent.Addr, PDUGetRequest, 2)
					waitUntil(t, func() bool { return len(agent.Requests()) == 2 })
					cancel()
				}
				return r.Packet.RequestID == 2
			})
			cancel()
			if err != nil {
				t.Fatalf("round %d: %v", i, err)
			}
		}
	})

	t.Run("TrapReceiver", func(t *testing.T) {
		recv := NewTrapReceiver(t)
		for i := range rounds {
			recv.Reset()
			send(t, recv.Addr, PDUTrapV2, 1)
			ctx, cancel := context.WithCancel(t.Context())
			_, err := recv.WaitFor(ctx, func(tr Trap) bool {
				if tr.RequestID == 1 {
					send(t, recv.Addr, PDUTrapV2, 2)
					waitUntil(t, func() bool { return recv.Count() == 2 })
					cancel()
				}
				return tr.RequestID == 2
			})
			cancel()
			if err != nil {
				t.Fatalf("round %d: %v", i, err)
			}
		}
	})
}
