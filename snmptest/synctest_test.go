package snmptest

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const memConnCap = 64

type memDatagram struct {
	data []byte
	from *net.UDPAddr
}

// memConn is an in-memory PacketConn backed by bubble-local channels and timers
// for deterministic testing/synctest tests.
type memConn struct {
	mu                  *sync.Mutex
	localAddr           *net.UDPAddr
	peer                *memConn
	closedCh            chan struct{}
	closed              bool
	queue               [memConnCap]memDatagram
	head, count         int
	readable, writable  chan struct{}
	readDeadline        time.Time
	writeDeadline       time.Time
	readWake, writeWake chan struct{}
}

func newMemConnPair() (srv, cli *memConn) {
	mu := &sync.Mutex{}
	newEnd := func(port int) *memConn {
		return &memConn{
			mu:        mu,
			localAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: port},
			closedCh:  make(chan struct{}),
			readable:  make(chan struct{}),
			writable:  make(chan struct{}),
			readWake:  make(chan struct{}),
			writeWake: make(chan struct{}),
		}
	}
	srv, cli = newEnd(16101), newEnd(16102)
	srv.peer, cli.peer = cli, srv
	return srv, cli
}

func notifyChan(ch *chan struct{}) {
	close(*ch)
	*ch = make(chan struct{})
}

func waitDeadline(dl time.Time, ch1, ch2, ch3, ch4 <-chan struct{}) bool {
	var timerC <-chan time.Time
	if !dl.IsZero() {
		wait := time.Until(dl)
		if wait <= 0 {
			return false
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		timerC = timer.C
	}
	select {
	case <-ch1:
		return true
	case <-ch2:
	case <-ch3:
	case <-ch4:
	case <-timerC:
	}
	return false
}

func (c *memConn) Read(b []byte) (int, error)  { n, _, err := c.ReadFrom(b); return n, err }
func (c *memConn) Write(b []byte) (int, error) { return c.WriteTo(b, c.peer.localAddr) }
func (c *memConn) LocalAddr() net.Addr         { return c.localAddr }
func (c *memConn) RemoteAddr() net.Addr        { return c.peer.localAddr }

func (c *memConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
			c.mu.Unlock()
			return 0, nil, os.ErrDeadlineExceeded
		}
		if c.count > 0 {
			msg := c.queue[c.head]
			c.queue[c.head] = memDatagram{}
			c.head = (c.head + 1) % memConnCap
			c.count--
			notifyChan(&c.writable)
			c.mu.Unlock()
			return copy(p, msg.data), &net.UDPAddr{IP: append(net.IP(nil), msg.from.IP...), Port: msg.from.Port}, nil
		}
		dl, readable, wake := c.readDeadline, c.readable, c.readWake
		c.mu.Unlock()
		if waitDeadline(dl, c.closedCh, readable, wake, nil) {
			return 0, nil, net.ErrClosed
		}
	}
}

func (c *memConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	msg := memDatagram{data: append([]byte(nil), p...), from: c.localAddr}
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if c.peer.closed {
			c.mu.Unlock()
			return len(p), nil
		}
		if c.peer.count < memConnCap {
			c.peer.queue[(c.peer.head+c.peer.count)%memConnCap] = msg
			c.peer.count++
			notifyChan(&c.peer.readable)
			c.mu.Unlock()
			return len(p), nil
		}
		dl, writable, wake := c.writeDeadline, c.peer.writable, c.writeWake
		c.mu.Unlock()
		if waitDeadline(dl, c.closedCh, c.peer.closedCh, writable, wake) {
			return 0, net.ErrClosed
		}
	}
}

func (c *memConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.queue = [memConnCap]memDatagram{}
		c.head, c.count = 0, 0
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *memConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline, c.writeDeadline = t, t
	notifyChan(&c.readWake)
	notifyChan(&c.writeWake)
	c.mu.Unlock()
	return nil
}

func (c *memConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	notifyChan(&c.readWake)
	c.mu.Unlock()
	return nil
}

func (c *memConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	notifyChan(&c.writeWake)
	c.mu.Unlock()
	return nil
}

func TestSynctestAgentDelayAndCloseCancelsDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := newMemConnPair()
		defer cliConn.Close()

		agent := NewUnstartedAgent()
		agent.Conn = srvConn
		agent.Set("1.3.6.1.2.1.1.1.0", OctetString("virtual-clock"))
		agent.SetDelay(5 * time.Second)
		agent.SetOnPacket(func(ex *Exchange) {
			if ex.Request.RequestID == 1 {
				ex.Delay = 3 * time.Second
			} else {
				ex.Delay = time.Hour
			}
		})
		agent.Start()
		defer agent.Close()

		wire, err := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "public",
			PDUType:   PDUGetRequest,
			RequestID: 1,
			VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		})
		if err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		if _, err := cliConn.Write(wire); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, readBufferSize)
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		if elapsed != 8*time.Second {
			t.Fatalf("delayed reply elapsed = %v, want 8s", elapsed)
		}
		resp, err := UnmarshalPacket(buf[:n])
		if err != nil || resp.VarBinds[0].Value.String() != "virtual-clock" {
			t.Fatalf("unexpected delayed response: (%+v, %v)", resp, err)
		}

		// Second request sleeps for 1h; Close must cancel it immediately at virtual time +0.
		wire2, _ := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "public",
			PDUType:   PDUGetRequest,
			RequestID: 2,
			VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		})
		if _, err := cliConn.Write(wire2); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		closeStart := time.Now()
		agent.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("Close waited %v for active delay, want 0", d)
		}
	})
}

func TestSynctestAgentWaitForRequestTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := newMemConnPair()
		defer cliConn.Close()

		agent := NewUnstartedAgent()
		agent.Conn = srvConn
		agent.Start()
		defer agent.Close()

		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, err := agent.WaitForRequest(ctx, func(RecordedRequest) bool { return true })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WaitForRequest err = %v, want context.DeadlineExceeded", err)
		}
		if d := time.Since(start); d != 10*time.Second {
			t.Fatalf("WaitForRequest timeout elapsed = %v, want 10s", d)
		}
	})
}

func TestSynctestAgentV3EngineTimeWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := newMemConnPair()
		defer cliConn.Close()

		user := V3User{
			Name:         "clockuser",
			AuthProtocol: AuthSHA256,
			AuthPass:     "clockauth123",
			PrivProtocol: PrivAES128,
			PrivPass:     "clockpriv123",
		}

		agent := NewUnstartedAgent()
		agent.Conn = srvConn
		agent.Set("1.3.6.1.2.1.1.1.0", OctetString("tick"))
		agent.SetUser(user)
		agent.Start()
		defer agent.Close()

		lookup := func(name string, _ []byte) (V3User, bool) {
			return user, name == user.Name
		}
		sendV3 := func(req Packet, u *V3User) Packet {
			t.Helper()
			wire, err := encodeV3Message(req, u)
			if err != nil {
				t.Fatalf("encodeV3Message: %v", err)
			}
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatalf("Write: %v", err)
			}
			buf := make([]byte, readBufferSize)
			n, err := cliConn.Read(buf)
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			resp, err := decodeV3Message(buf[:n], lookup)
			if err != nil {
				t.Fatalf("decodeV3Message: %v", err)
			}
			return resp
		}

		// Discover at virtual t=0.
		disc := sendV3(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 1,
			V3:        &V3Header{MsgID: 1, Flags: v3FlagReportable},
		}, nil)
		if disc.V3.EngineTime != 0 {
			t.Fatalf("initial EngineTime = %d, want 0", disc.V3.EngineTime)
		}

		// Advance 100s (within 150s window): request with EngineTime=0 succeeds.
		time.Sleep(100 * time.Second)
		resp := sendV3(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 2,
			VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
			V3: &V3Header{
				MsgID:       2,
				Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
				EngineID:    disc.V3.EngineID,
				EngineBoots: disc.V3.EngineBoots,
				EngineTime:  0,
				UserName:    user.Name,
			},
		}, &user)
		if resp.PDUType != PDUGetResponse || resp.V3.EngineTime != 100 {
			t.Fatalf("at t=100s got (%v, engTime=%d), want (GetResponse, 100)", resp.PDUType, resp.V3.EngineTime)
		}

		// Advance another 100s (total 200s > 150s window): stale EngineTime=0 triggers usmStatsNotInTimeWindows.
		time.Sleep(100 * time.Second)
		rep := sendV3(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 3,
			VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
			V3: &V3Header{
				MsgID:       3,
				Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
				EngineID:    disc.V3.EngineID,
				EngineBoots: disc.V3.EngineBoots,
				EngineTime:  0,
				UserName:    user.Name,
			},
		}, &user)
		if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsNotInTimeWindows) {
			t.Fatalf("at t=200s expected usmStatsNotInTimeWindows Report, got %+v", rep)
		}
		if rep.V3.EngineTime != 200 || rep.V3.Flags != v3FlagAuth {
			t.Fatalf("Report EngineTime/Flags = (%d, 0x%02x), want (200, 0x%02x)", rep.V3.EngineTime, rep.V3.Flags, v3FlagAuth)
		}

		// Retry with synchronized EngineTime=200 succeeds.
		resp2 := sendV3(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 4,
			VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
			V3: &V3Header{
				MsgID:       4,
				Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
				EngineID:    disc.V3.EngineID,
				EngineBoots: disc.V3.EngineBoots,
				EngineTime:  rep.V3.EngineTime,
				UserName:    user.Name,
			},
		}, &user)
		if resp2.PDUType != PDUGetResponse || resp2.VarBinds[0].Value.String() != "tick" {
			t.Fatalf("synchronized retry = %+v", resp2)
		}
	})
}

func TestSynctestTrapReceiverInformDelayAndWaitFor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := newMemConnPair()
		defer cliConn.Close()

		recv := NewUnstartedTrapReceiver()
		recv.Conn = srvConn
		recv.SetOnTrap(func(ex *TrapExchange) {
			ex.Delay = 5 * time.Second
		})
		recv.Start()
		defer recv.Close()

		informWire, err := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "public",
			PDUType:   PDUInformRequest,
			RequestID: 77,
			VarBinds: []VarBind{
				{OID: oidSysUpTime, Value: TimeTicks(100)},
				{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.1")},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		if _, err := cliConn.Write(informWire); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, readBufferSize)
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d != 5*time.Second {
			t.Fatalf("Inform ACK delay = %v, want 5s", d)
		}
		ack, err := UnmarshalPacket(buf[:n])
		if err != nil || ack.PDUType != PDUGetResponse || ack.RequestID != 77 {
			t.Fatalf("Inform ACK = (%+v, %v)", ack, err)
		}

		// WaitFor timeout under virtual time.
		waitStart := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		_, err = recv.WaitFor(ctx, func(tr Trap) bool { return tr.RequestID == 999 })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WaitFor err = %v, want context.DeadlineExceeded", err)
		}
		if d := time.Since(waitStart); d != 15*time.Second {
			t.Fatalf("WaitFor timeout elapsed = %v, want 15s", d)
		}

		// Close wakes blocked WaitFor with ErrClosed.
		errCh := make(chan error, 1)
		go func() {
			_, err := recv.WaitFor(t.Context(), func(Trap) bool { return false })
			errCh <- err
		}()
		synctest.Wait()
		recv.Close()
		if err := <-errCh; !errors.Is(err, ErrClosed) {
			t.Fatalf("WaitFor after Close = %v, want ErrClosed", err)
		}
	})
}
