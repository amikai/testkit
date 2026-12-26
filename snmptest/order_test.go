package snmptest

import (
	"context"
	"net"
	"runtime"
	"sync"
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

// scriptedConn delivers wires back to back and discards what the agent sends.
// It calls beforeRead on the receive loop with the number of datagrams handled
// so far.
type scriptedConn struct {
	net.PacketConn
	wires      [][]byte
	reads      int
	beforeRead func(handled int)
	closed     chan struct{}
}

func (c *scriptedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.beforeRead(c.reads)
	if c.reads == len(c.wires) {
		<-c.closed
		return 0, nil, net.ErrClosed
	}
	c.reads++
	return copy(p, c.wires[c.reads-1]), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, nil
}

func (c *scriptedConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *scriptedConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 161}
}
func (c *scriptedConn) Close() error { close(c.closed); return nil }

// A SET is committed when it is recorded, before the next datagram is read.
func TestSetCommitsInArrivalOrder(t *testing.T) {
	// With one P, a commit on another goroutine cannot run before the next read.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))

	const oid, sets = "1.3.6.1.4.1.8072.1.0", 10
	conn := &scriptedConn{closed: make(chan struct{})}
	for i := range sets {
		wire, err := (Packet{
			Version: Version2c, Community: "private", PDUType: PDUSetRequest, RequestID: int32(i + 1),
			VarBinds: []VarBind{{OID: MustParseOID(oid), Value: Integer(int32(i + 1))}},
		}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		conn.wires = append(conn.wires, wire)
	}

	agent := NewUnstartedAgent(t)
	agent.Set(oid, Integer(0))
	agent.Conn = conn
	conn.beforeRead = func(handled int) {
		if got := len(agent.Requests()); got != handled {
			t.Errorf("%d requests recorded after %d datagrams", got, handled)
		}
		if v, _ := agent.Get(oid); !v.Equal(Integer(int32(handled))) {
			t.Errorf("value = %v after SET %d was recorded", v, handled)
		}
	}
	agent.Start()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := agent.WaitForRequest(ctx, func(r RecordedRequest) bool { return r.Seq == sets }); err != nil {
		t.Fatal(err)
	}
	agent.Close()
	if v, _ := agent.Get(oid); !v.Equal(Integer(sets)) {
		t.Errorf("final value = %v, want the last SET %d", v, sets)
	}
}

// A hook decides about a SET, so the value changes after the hook returns and
// before the response is sent. A later SET does not wait for the hook.
func TestSetWithHookCommitsAfterHook(t *testing.T) {
	const oid = "1.3.6.1.4.1.8072.1.0"
	agent := NewAgent(t)
	agent.Set(oid, Integer(0))
	blocked := make(chan struct{})
	release := sync.OnceFunc(func() { close(blocked) })
	defer release()
	agent.SetOnPacket(func(ex *Exchange) {
		if ex.Request.RequestID == 1 {
			<-blocked
		}
	})
	set := func(id int32) Packet {
		return Packet{
			Version: Version2c, Community: "private", PDUType: PDUSetRequest, RequestID: id,
			VarBinds: []VarBind{{OID: MustParseOID(oid), Value: Integer(id)}},
		}
	}
	conn := dialUDP(t, agent.Addr)
	wire, err := set(1).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := agent.WaitForRequest(ctx, func(r RecordedRequest) bool { return r.Packet.RequestID == 1 }); err != nil {
		t.Fatal(err)
	}
	if v, _ := agent.Get(oid); !v.Equal(Integer(0)) {
		t.Errorf("value = %v while the hook runs, want 0", v)
	}

	if resp := roundTripPacket(t, dialUDP(t, agent.Addr), set(2)); resp.RequestID != 2 || resp.ErrorStatus != ErrNoError {
		t.Fatalf("second SET = %+v", resp)
	}
	if v, _ := agent.Get(oid); !v.Equal(Integer(2)) {
		t.Errorf("value = %v after the second response, want 2", v)
	}

	release()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1500)); err != nil {
		t.Fatal(err)
	}
	if v, _ := agent.Get(oid); !v.Equal(Integer(1)) {
		t.Errorf("value = %v after the first response, want 1", v)
	}
}
