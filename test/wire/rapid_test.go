package wire_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"pgregory.net/rapid"
)

const packetQueueCap = 64

type connState uint8

const (
	stateOpen connState = iota
	stateDisconnected
	stateClosed
)

func notifyChan(ch *chan struct{}) {
	close(*ch)
	*ch = make(chan struct{})
}

type trackedPacketConn struct {
	net.PacketConn
	closeCalls atomic.Int32
	closeErr   error
}

func (c *trackedPacketConn) Close() error {
	c.closeCalls.Add(1)
	_ = c.PacketConn.Close()
	return c.closeErr
}

type trackedConn struct {
	net.Conn
	closeCalls atomic.Int32
	readBytes  atomic.Int64
	closeErr   error
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.readBytes.Add(int64(n))
	}
	return n, err
}

func (c *trackedConn) Close() error {
	c.closeCalls.Add(1)
	_ = c.Conn.Close()
	return c.closeErr
}

type trackedListener struct {
	*wiretest.PipeListener
	closeCalls atomic.Int32
	closeErr   error
}

func (l *trackedListener) Close() error {
	l.closeCalls.Add(1)
	_ = l.PipeListener.Close()
	return l.closeErr
}

func drawDirection(rt *rapid.T, label string) wiretest.Direction {
	return wiretest.Direction(rapid.IntRange(int(wiretest.DirBoth), int(wiretest.DirOutbound)).Draw(rt, label))
}

func skipOrNoop(rt *rapid.T, useSkip bool, reason string) bool {
	if useSkip {
		rt.Skip(reason)
	}
	return true
}

func makePayload(seq uint32, length int) []byte {
	b := make([]byte, length)
	for i := range b {
		b[i] = byte(1 + (int(seq)*31+i*17)%126)
	}
	return b
}

type packetWriteResult struct {
	n   int
	err error
}

type pendingPacketWrite struct {
	payload []byte
	done    chan packetWriteResult
}

type packetEndpointModel struct {
	conn          *wiretest.PacketConn
	addr          string
	queue         [][]byte
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time
	blockedWrite  *pendingPacketWrite
}

func (e *packetEndpointModel) readExpired(now time.Time) bool {
	return !e.readDeadline.IsZero() && !now.Before(e.readDeadline)
}

func (e *packetEndpointModel) writeExpired(now time.Time) bool {
	return !e.writeDeadline.IsZero() && !now.Before(e.writeDeadline)
}

type packetConnMachine struct {
	ends    [2]*packetEndpointModel
	nextSeq uint32
	useSkip bool
}

func newPacketConnMachine(useSkip bool) *packetConnMachine {
	srv, cli := wiretest.NewPacketPair(5140, 5141)
	return &packetConnMachine{
		ends: [2]*packetEndpointModel{
			{conn: srv, addr: srv.LocalAddr().String()},
			{conn: cli, addr: cli.LocalAddr().String()},
		},
		useSkip: useSkip,
	}
}

func (m *packetConnMachine) teardown() {
	for _, e := range m.ends {
		_ = e.conn.Close()
	}
	for _, e := range m.ends {
		if e.blockedWrite != nil {
			<-e.blockedWrite.done
			e.blockedWrite = nil
		}
	}
}

func (m *packetConnMachine) settleBlockedWrites(rt *rapid.T) {
	synctest.Wait()
	now := time.Now()
	for i := range 2 {
		self := m.ends[i]
		peer := m.ends[1-i]
		bw := self.blockedWrite
		if bw == nil {
			continue
		}
		switch {
		case self.closed:
			res := <-bw.done
			self.blockedWrite = nil
			if res.n != 0 || !errors.Is(res.err, net.ErrClosed) {
				rt.Fatalf("blocked write after self close: got (%d, %v), want (0, net.ErrClosed)", res.n, res.err)
			}
		case self.writeExpired(now):
			res := <-bw.done
			self.blockedWrite = nil
			if res.n != 0 || !errors.Is(res.err, os.ErrDeadlineExceeded) {
				rt.Fatalf("blocked write after deadline: got (%d, %v), want (0, os.ErrDeadlineExceeded)", res.n, res.err)
			}
		case peer.closed:
			res := <-bw.done
			self.blockedWrite = nil
			if res.n != len(bw.payload) || res.err != nil {
				rt.Fatalf("blocked write after peer close: got (%d, %v), want (%d, nil)", res.n, res.err, len(bw.payload))
			}
		case len(peer.queue) < packetQueueCap:
			res := <-bw.done
			self.blockedWrite = nil
			if res.n != len(bw.payload) || res.err != nil {
				rt.Fatalf("blocked write unblocked by read: got (%d, %v), want (%d, nil)", res.n, res.err, len(bw.payload))
			}
			peer.queue = append(peer.queue, bw.payload)
		}
	}
}

func (m *packetConnMachine) Write(rt *rapid.T) {
	var eligible []int
	for i := range 2 {
		if m.ends[i].blockedWrite == nil {
			eligible = append(eligible, i)
		}
	}
	if len(eligible) == 0 && skipOrNoop(rt, m.useSkip, "both endpoints have blocked writers") {
		return
	}
	idx := eligible[0]
	if len(eligible) == 2 {
		idx = rapid.IntRange(0, 1).Draw(rt, "end")
	}
	size := rapid.IntRange(0, 32).Draw(rt, "payloadLen")
	useWrite := rapid.Bool().Draw(rt, "useWrite")

	self := m.ends[idx]
	peer := m.ends[1-idx]
	m.nextSeq++
	payload := makePayload(m.nextSeq, size)
	buf := append([]byte(nil), payload...)
	now := time.Now()

	if !self.closed && !self.writeExpired(now) && !peer.closed && len(peer.queue) == packetQueueCap {
		bw := &pendingPacketWrite{
			payload: payload,
			done:    make(chan packetWriteResult, 1),
		}
		self.blockedWrite = bw
		go func() {
			var n int
			var err error
			if useWrite {
				n, err = self.conn.Write(buf)
			} else {
				n, err = self.conn.WriteTo(buf, peer.conn.LocalAddr())
			}
			bw.done <- packetWriteResult{n: n, err: err}
		}()
		synctest.Wait()
		select {
		case res := <-bw.done:
			self.blockedWrite = nil
			rt.Fatalf("write on full queue did not block: returned (%d, %v)", res.n, res.err)
		default:
		}
		return
	}

	var n int
	var err error
	if useWrite {
		n, err = self.conn.Write(buf)
	} else {
		n, err = self.conn.WriteTo(buf, peer.conn.LocalAddr())
	}
	for i := range buf {
		buf[i] ^= 0xFF
	}

	switch {
	case self.closed:
		if n != 0 || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("write on closed conn: got (%d, %v), want (0, net.ErrClosed)", n, err)
		}
	case self.writeExpired(now):
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("write past deadline: got (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
		}
	case peer.closed:
		if n != len(payload) || err != nil {
			rt.Fatalf("write to closed peer: got (%d, %v), want (%d, nil)", n, err, len(payload))
		}
	default:
		if n != len(payload) || err != nil {
			rt.Fatalf("write to open peer: got (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		peer.queue = append(peer.queue, payload)
	}
}

func (m *packetConnMachine) FillQueue(rt *rapid.T) {
	now := time.Now()
	var eligible []int
	for i := range 2 {
		self := m.ends[i]
		peer := m.ends[1-i]
		if !self.closed && !peer.closed && !self.writeExpired(now) && self.blockedWrite == nil && len(peer.queue) < packetQueueCap {
			eligible = append(eligible, i)
		}
	}
	if len(eligible) == 0 && skipOrNoop(rt, m.useSkip, "no endpoint can fill peer queue") {
		return
	}
	idx := eligible[0]
	if len(eligible) == 2 {
		idx = rapid.IntRange(0, 1).Draw(rt, "end")
	}
	self := m.ends[idx]
	peer := m.ends[1-idx]
	for len(peer.queue) < packetQueueCap {
		m.nextSeq++
		payload := makePayload(m.nextSeq, 4)
		n, err := self.conn.WriteTo(payload, peer.conn.LocalAddr())
		if n != len(payload) || err != nil {
			rt.Fatalf("fill write failed at len %d: got (%d, %v)", len(peer.queue), n, err)
		}
		peer.queue = append(peer.queue, payload)
	}
}

func (m *packetConnMachine) Read(rt *rapid.T) {
	now := time.Now()
	var eligible []int
	for i := range 2 {
		e := m.ends[i]
		if e.closed || e.readExpired(now) || len(e.queue) > 0 || !e.readDeadline.IsZero() {
			eligible = append(eligible, i)
		}
	}
	if len(eligible) == 0 && skipOrNoop(rt, m.useSkip, "no endpoint can complete read without blocking forever") {
		return
	}
	idx := eligible[0]
	if len(eligible) == 2 {
		idx = rapid.IntRange(0, 1).Draw(rt, "end")
	}
	bufLen := rapid.IntRange(0, 40).Draw(rt, "bufLen")
	useRead := rapid.Bool().Draw(rt, "useRead")

	self := m.ends[idx]
	peer := m.ends[1-idx]
	buf := bytes.Repeat([]byte{0xAA}, bufLen)

	var n int
	var addr net.Addr
	var err error
	if useRead {
		n, err = self.conn.Read(buf)
	} else {
		n, addr, err = self.conn.ReadFrom(buf)
	}

	switch {
	case self.closed:
		if n != 0 || addr != nil || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("read on closed conn: got (%d, %v, %v), want (0, nil, net.ErrClosed)", n, addr, err)
		}
	case self.readExpired(now):
		if n != 0 || addr != nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("read past deadline: got (%d, %v, %v), want (0, nil, os.ErrDeadlineExceeded)", n, addr, err)
		}
	case len(self.queue) > 0:
		want := self.queue[0]
		self.queue = self.queue[1:]
		wantN := min(bufLen, len(want))
		if err != nil || n != wantN {
			rt.Fatalf("read datagram: got (%d, %v), want (%d, nil)", n, err, wantN)
		}
		if !useRead && (addr == nil || addr.String() != peer.addr) {
			rt.Fatalf("read source addr: got %v, want %s", addr, peer.addr)
		}
		if !bytes.Equal(buf[:n], want[:wantN]) {
			rt.Fatalf("read payload mismatch: got %x, want %x", buf[:n], want[:wantN])
		}
		for i := n; i < len(buf); i++ {
			if buf[i] != 0xAA {
				rt.Fatalf("read corrupted tail byte at %d: got 0x%02x, want 0xAA", i, buf[i])
			}
		}
		m.settleBlockedWrites(rt)
	default:
		if n != 0 || addr != nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("read timeout on empty queue: got (%d, %v, %v), want (0, nil, os.ErrDeadlineExceeded)", n, addr, err)
		}
		if time.Now().Before(self.readDeadline) {
			rt.Fatalf("read timeout returned early: now=%v < deadline=%v", time.Now(), self.readDeadline)
		}
		m.settleBlockedWrites(rt)
	}
}

func (m *packetConnMachine) SetDeadline(rt *rapid.T) {
	idx := rapid.IntRange(0, 1).Draw(rt, "end")
	which := rapid.IntRange(0, 2).Draw(rt, "which")
	kind := rapid.IntRange(0, 3).Draw(rt, "dlKind")

	now := time.Now()
	var dl time.Time
	switch kind {
	case 0:
		dl = time.Time{}
	case 1:
		dl = now.Add(-time.Millisecond)
	case 2:
		dl = now
	case 3:
		dl = now.Add(time.Duration(rapid.IntRange(5, 50).Draw(rt, "dlMs")) * time.Millisecond)
	}

	e := m.ends[idx]
	switch which {
	case 0:
		if err := e.conn.SetReadDeadline(dl); err != nil {
			rt.Fatalf("SetReadDeadline error: %v", err)
		}
		e.readDeadline = dl
	case 1:
		if err := e.conn.SetWriteDeadline(dl); err != nil {
			rt.Fatalf("SetWriteDeadline error: %v", err)
		}
		e.writeDeadline = dl
	case 2:
		if err := e.conn.SetDeadline(dl); err != nil {
			rt.Fatalf("SetDeadline error: %v", err)
		}
		e.readDeadline = dl
		e.writeDeadline = dl
	}
	m.settleBlockedWrites(rt)
}

func (m *packetConnMachine) Sleep(rt *rapid.T) {
	d := time.Duration(rapid.IntRange(1, 60).Draw(rt, "sleepMs")) * time.Millisecond
	time.Sleep(d)
	m.settleBlockedWrites(rt)
}

func (m *packetConnMachine) Close(rt *rapid.T) {
	idx := rapid.IntRange(0, 1).Draw(rt, "end")
	e := m.ends[idx]
	if err := e.conn.Close(); err != nil {
		rt.Fatalf("Close error: %v", err)
	}
	e.closed = true
	e.queue = nil
	m.settleBlockedWrites(rt)
}

func (m *packetConnMachine) Check(rt *rapid.T) {
	synctest.Wait()
	for i := range 2 {
		e := m.ends[i]
		peer := m.ends[1-i]
		if e.conn.LocalAddr().String() != e.addr {
			rt.Fatalf("LocalAddr changed: got %s, want %s", e.conn.LocalAddr().String(), e.addr)
		}
		if e.conn.RemoteAddr().String() != peer.addr {
			rt.Fatalf("RemoteAddr changed: got %s, want %s", e.conn.RemoteAddr().String(), peer.addr)
		}
		if len(e.queue) > packetQueueCap {
			rt.Fatalf("queue overflow: %d > %d", len(e.queue), packetQueueCap)
		}
		if e.closed && len(e.queue) != 0 {
			rt.Fatalf("closed endpoint retains %d queued datagrams", len(e.queue))
		}
		if e.blockedWrite != nil {
			select {
			case res := <-e.blockedWrite.done:
				e.blockedWrite = nil
				rt.Fatalf("blocked writer exited unexpectedly: (%d, %v)", res.n, res.err)
			default:
			}
		}
	}
}

func runPacketConnProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newPacketConnMachine(useSkip)
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

func TestRapidPacketConn(t *testing.T) {
	rapid.Check(t, runPacketConnProp(true))
}

func FuzzRapidPacketConn(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runPacketConnProp(false)))
}

type faultPacketConnMachine struct {
	peer          *wiretest.PacketConn
	tracked       *trackedPacketConn
	fpc           *wiretest.FaultPacketConn
	closeErr      error
	state         connState
	fault         wiretest.PacketFault
	inDropped     int
	outDropped    int
	delivered     int
	readDeadline  time.Time
	writeDeadline time.Time
	inQueue       [][]byte
	hasPending    bool
	pendingData   []byte
	deliverAt     time.Time
	nextSeq       uint32
	useSkip       bool
}

func drawDeterministicPacketFault(rt *rapid.T, prefix string) wiretest.PacketFault {
	delayOpts := []time.Duration{0, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond}
	dropRates := []float64{0, 1}
	truncOpts := []int{0, 4, 8, 16}
	discOpts := []int{0, 1, 2, 3}
	return wiretest.PacketFault{
		Delay:           rapid.SampledFrom(delayOpts).Draw(rt, prefix+"Delay"),
		DropFirst:       rapid.IntRange(0, 2).Draw(rt, prefix+"DropFirst"),
		DropRate:        rapid.SampledFrom(dropRates).Draw(rt, prefix+"DropRate"),
		TruncateAt:      rapid.SampledFrom(truncOpts).Draw(rt, prefix+"TruncateAt"),
		DisconnectAfter: rapid.SampledFrom(discOpts).Draw(rt, prefix+"DisconnectAfter"),
		Direction:       drawDirection(rt, prefix+"Dir"),
		Seed:            rapid.Uint64().Draw(rt, prefix+"Seed"),
	}
}

func newFaultPacketConnMachine(rt *rapid.T, useSkip bool) *faultPacketConnMachine {
	peer, raw := wiretest.NewPacketPair(5240, 5241)
	var closeErr error
	if rapid.Bool().Draw(rt, "closeReturnsErr") {
		closeErr = errors.New("underlying packet close failed")
	}
	tracked := &trackedPacketConn{PacketConn: raw, closeErr: closeErr}
	fault := drawDeterministicPacketFault(rt, "init")
	return &faultPacketConnMachine{
		peer:     peer,
		tracked:  tracked,
		fpc:      wiretest.WrapPacketConn(tracked, fault),
		closeErr: closeErr,
		fault:    fault,
		useSkip:  useSkip,
	}
}

func (m *faultPacketConnMachine) teardown() {
	_ = m.fpc.Close()
	_ = m.peer.Close()
}

func (m *faultPacketConnMachine) readExpired(now time.Time) bool {
	return !m.readDeadline.IsZero() && !now.Before(m.readDeadline)
}

func (m *faultPacketConnMachine) writeExpired(now time.Time) bool {
	return !m.writeDeadline.IsZero() && !now.Before(m.writeDeadline)
}

func (m *faultPacketConnMachine) inboundEnabled() bool {
	return m.fault.Direction == wiretest.DirBoth || m.fault.Direction == wiretest.DirInbound
}

func (m *faultPacketConnMachine) outboundEnabled() bool {
	return m.fault.Direction == wiretest.DirBoth || m.fault.Direction == wiretest.DirOutbound
}

func (m *faultPacketConnMachine) readWouldBlockForever(now time.Time) bool {
	if m.state != stateOpen || m.readExpired(now) || m.hasPending || !m.readDeadline.IsZero() {
		return false
	}
	if len(m.inQueue) == 0 {
		return true
	}
	if !m.inboundEnabled() {
		return false
	}
	if m.fault.DropRate >= 1 {
		return true
	}
	remDrops := max(0, m.fault.DropFirst-m.inDropped)
	return len(m.inQueue) <= remDrops
}

func (m *faultPacketConnMachine) modelRecordDelivered(inbound bool) {
	dirMatch := m.outboundEnabled()
	if inbound {
		dirMatch = m.inboundEnabled()
	}
	if dirMatch && m.fault.DisconnectAfter > 0 {
		m.delivered++
		if m.delivered >= m.fault.DisconnectAfter && m.state == stateOpen {
			m.state = stateDisconnected
		}
	}
}

func (m *faultPacketConnMachine) PeerSend(rt *rapid.T) {
	if m.state == stateOpen && len(m.inQueue) >= packetQueueCap && skipOrNoop(rt, m.useSkip, "inbound queue is full") {
		return
	}
	size := rapid.IntRange(0, 24).Draw(rt, "sendLen")
	m.nextSeq++
	payload := makePayload(m.nextSeq, size)
	n, err := m.peer.WriteTo(payload, m.fpc.LocalAddr())
	if n != len(payload) || err != nil {
		rt.Fatalf("peer WriteTo failed: got (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	if m.state == stateOpen {
		m.inQueue = append(m.inQueue, payload)
	}
}

func (m *faultPacketConnMachine) ReadFrom(rt *rapid.T) {
	now := time.Now()
	if m.readWouldBlockForever(now) && skipOrNoop(rt, m.useSkip, "ReadFrom would block indefinitely") {
		return
	}
	bufLen := rapid.IntRange(0, 28).Draw(rt, "bufLen")
	buf := bytes.Repeat([]byte{0xAA}, bufLen)
	n, addr, err := m.fpc.ReadFrom(buf)

	if m.state == stateClosed {
		if n != 0 || addr != nil || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("ReadFrom closed: got (%d, %v, %v), want (0, nil, net.ErrClosed)", n, addr, err)
		}
		return
	}
	if m.state == stateDisconnected {
		if n != 0 || addr != nil || !errors.Is(err, wiretest.ErrDisconnected) {
			rt.Fatalf("ReadFrom disconnected: got (%d, %v, %v), want (0, nil, ErrDisconnected)", n, addr, err)
		}
		return
	}
	if m.readExpired(now) {
		if n != 0 || addr != nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("ReadFrom past deadline: got (%d, %v, %v), want (0, nil, os.ErrDeadlineExceeded)", n, addr, err)
		}
		return
	}

	wasPending := m.hasPending
	droppedInCall := false
	rawReadLen := 0
	if !m.hasPending {
		for len(m.inQueue) > 0 {
			rawMsg := m.inQueue[0]
			m.inQueue = m.inQueue[1:]
			rawN := min(bufLen, len(rawMsg))
			if !m.inboundEnabled() {
				if err != nil || n != rawN || addr == nil || addr.String() != m.peer.LocalAddr().String() {
					rt.Fatalf("ReadFrom bypass: got (%d, %v, %v), want (%d, %s, nil)", n, addr, err, rawN, m.peer.LocalAddr())
				}
				if !bytes.Equal(buf[:n], rawMsg[:rawN]) {
					rt.Fatalf("ReadFrom bypass payload mismatch: got %x, want %x", buf[:n], rawMsg[:rawN])
				}
				for i := n; i < len(buf); i++ {
					if buf[i] != 0xAA {
						rt.Fatalf("ReadFrom bypass corrupted tail at %d: 0x%02x", i, buf[i])
					}
				}
				return
			}
			if m.inDropped < m.fault.DropFirst {
				m.inDropped++
				droppedInCall = true
				continue
			}
			if m.fault.DropRate >= 1 {
				droppedInCall = true
				continue
			}
			rawReadLen = rawN
			wantN := rawN
			if m.fault.TruncateAt > 0 && wantN > m.fault.TruncateAt {
				wantN = m.fault.TruncateAt
			}
			if m.fault.Delay > 0 {
				m.hasPending = true
				m.pendingData = append([]byte(nil), rawMsg[:wantN]...)
				m.deliverAt = now.Add(m.fault.Delay)
				break
			}
			if err != nil || n != wantN || addr == nil || addr.String() != m.peer.LocalAddr().String() {
				rt.Fatalf("ReadFrom immediate: got (%d, %v, %v), want (%d, %s, nil)", n, addr, err, wantN, m.peer.LocalAddr())
			}
			if !bytes.Equal(buf[:n], rawMsg[:wantN]) {
				rt.Fatalf("ReadFrom immediate payload mismatch: got %x, want %x", buf[:n], rawMsg[:wantN])
			}
			for i := wantN; i < rawN; i++ {
				if buf[i] != 0 {
					rt.Fatalf("ReadFrom leaked truncated byte at %d: 0x%02x", i, buf[i])
				}
			}
			if !droppedInCall {
				for i := rawN; i < len(buf); i++ {
					if buf[i] != 0xAA {
						rt.Fatalf("ReadFrom corrupted sentinel at %d: 0x%02x", i, buf[i])
					}
				}
			}
			m.modelRecordDelivered(true)
			return
		}
		if !m.hasPending {
			if n != 0 || addr != nil || !errors.Is(err, os.ErrDeadlineExceeded) {
				rt.Fatalf("ReadFrom empty/dropped timeout: got (%d, %v, %v), want (0, nil, os.ErrDeadlineExceeded)", n, addr, err)
			}
			if !time.Now().Equal(m.readDeadline) {
				rt.Fatalf("ReadFrom timeout clock: got %v, want %v", time.Now(), m.readDeadline)
			}
			return
		}
	}

	if !m.readDeadline.IsZero() && !m.deliverAt.Before(m.readDeadline) {
		if n != 0 || addr != nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("ReadFrom interrupted pending delay: got (%d, %v, %v), want (0, nil, os.ErrDeadlineExceeded)", n, addr, err)
		}
		if !time.Now().Equal(m.readDeadline) {
			rt.Fatalf("ReadFrom interrupted delay clock: got %v, want %v", time.Now(), m.readDeadline)
		}
		return
	}

	wantTime := now
	if m.deliverAt.After(wantTime) {
		wantTime = m.deliverAt
	}
	if !time.Now().Equal(wantTime) {
		rt.Fatalf("ReadFrom pending delivery time: got %v, want %v", time.Now(), wantTime)
	}
	data := m.pendingData
	m.hasPending = false
	m.pendingData = nil
	m.deliverAt = time.Time{}

	wantN := min(bufLen, len(data))
	if err != nil || n != wantN || addr == nil || addr.String() != m.peer.LocalAddr().String() {
		rt.Fatalf("ReadFrom pending delivery: got (%d, %v, %v), want (%d, %s, nil)", n, addr, err, wantN, m.peer.LocalAddr())
	}
	if !bytes.Equal(buf[:n], data[:wantN]) {
		rt.Fatalf("ReadFrom pending payload mismatch: got %x, want %x", buf[:n], data[:wantN])
	}
	if wasPending {
		for i := n; i < len(buf); i++ {
			if buf[i] != 0xAA {
				rt.Fatalf("ReadFrom retained pending corrupted sentinel at %d: 0x%02x", i, buf[i])
			}
		}
	} else {
		for i := n; i < rawReadLen; i++ {
			if buf[i] != 0 {
				rt.Fatalf("ReadFrom delayed truncated byte leaked at %d: 0x%02x", i, buf[i])
			}
		}
		if !droppedInCall {
			for i := rawReadLen; i < len(buf); i++ {
				if buf[i] != 0xAA {
					rt.Fatalf("ReadFrom delayed corrupted sentinel at %d: 0x%02x", i, buf[i])
				}
			}
		}
	}
	m.modelRecordDelivered(true)
}

func (m *faultPacketConnMachine) WriteTo(rt *rapid.T) {
	size := rapid.IntRange(0, 24).Draw(rt, "writeLen")
	m.nextSeq++
	payload := makePayload(m.nextSeq, size)
	now := time.Now()
	n, err := m.fpc.WriteTo(payload, m.peer.LocalAddr())

	if m.state == stateClosed {
		if n != 0 || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("WriteTo closed: got (%d, %v), want (0, net.ErrClosed)", n, err)
		}
		return
	}
	if m.state == stateDisconnected {
		if n != 0 || !errors.Is(err, wiretest.ErrDisconnected) {
			rt.Fatalf("WriteTo disconnected: got (%d, %v), want (0, ErrDisconnected)", n, err)
		}
		return
	}
	if m.writeExpired(now) {
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("WriteTo past deadline: got (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
		}
		return
	}

	if !m.outboundEnabled() {
		if n != len(payload) || err != nil {
			rt.Fatalf("WriteTo bypass: got (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		m.assertPeerReceives(rt, payload)
		return
	}

	if m.outDropped < m.fault.DropFirst {
		m.outDropped++
		if n != len(payload) || err != nil {
			rt.Fatalf("WriteTo DropFirst: got (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		m.assertPeerEmpty(rt)
		return
	}
	if m.fault.DropRate >= 1 {
		if n != len(payload) || err != nil {
			rt.Fatalf("WriteTo DropRate=1: got (%d, %v), want (%d, nil)", n, err, len(payload))
		}
		m.assertPeerEmpty(rt)
		return
	}

	if m.fault.Delay > 0 {
		target := now.Add(m.fault.Delay)
		if !m.writeDeadline.IsZero() && !target.Before(m.writeDeadline) {
			if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				rt.Fatalf("WriteTo delay deadline: got (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
			if !time.Now().Equal(m.writeDeadline) {
				rt.Fatalf("WriteTo deadline clock: got %v, want %v", time.Now(), m.writeDeadline)
			}
			m.assertPeerEmpty(rt)
			return
		}
		if !time.Now().Equal(target) {
			rt.Fatalf("WriteTo delay clock: got %v, want %v", time.Now(), target)
		}
	}

	if n != len(payload) || err != nil {
		rt.Fatalf("WriteTo delivered: got (%d, %v), want (%d, nil)", n, err, len(payload))
	}
	wantPayload := payload
	if m.fault.TruncateAt > 0 && len(wantPayload) > m.fault.TruncateAt {
		wantPayload = wantPayload[:m.fault.TruncateAt]
	}
	m.assertPeerReceives(rt, wantPayload)
	m.modelRecordDelivered(false)
}

func (m *faultPacketConnMachine) assertPeerReceives(rt *rapid.T, want []byte) {
	if err := m.peer.SetReadDeadline(time.Now().Add(time.Nanosecond)); err != nil {
		rt.Fatalf("peer SetReadDeadline: %v", err)
	}
	var got [64]byte
	n, addr, err := m.peer.ReadFrom(got[:])
	_ = m.peer.SetReadDeadline(time.Time{})
	if err != nil {
		rt.Fatalf("peer expected datagram %x, got err %v", want, err)
	}
	if addr.String() != m.fpc.LocalAddr().String() {
		rt.Fatalf("peer got addr %v, want %s", addr, m.fpc.LocalAddr())
	}
	if !bytes.Equal(got[:n], want) {
		rt.Fatalf("peer payload mismatch: got %x, want %x", got[:n], want)
	}
}

func (m *faultPacketConnMachine) assertPeerEmpty(rt *rapid.T) {
	if err := m.peer.SetReadDeadline(time.Now()); err != nil {
		rt.Fatalf("peer SetReadDeadline: %v", err)
	}
	var got [64]byte
	n, _, err := m.peer.ReadFrom(got[:])
	_ = m.peer.SetReadDeadline(time.Time{})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		rt.Fatalf("peer unexpectedly received %d bytes (err=%v)", n, err)
	}
}

func (m *faultPacketConnMachine) SetFault(rt *rapid.T) {
	f := drawDeterministicPacketFault(rt, "next")
	m.fpc.SetFault(f)
	m.fault = f
	m.inDropped = 0
	m.outDropped = 0
	m.delivered = 0
}

func (m *faultPacketConnMachine) SetReadDeadline(rt *rapid.T) {
	dl := drawDeadline(rt, "readDl")
	if err := m.fpc.SetReadDeadline(dl); err != nil {
		rt.Fatalf("SetReadDeadline: %v", err)
	}
	m.readDeadline = dl
}

func (m *faultPacketConnMachine) SetWriteDeadline(rt *rapid.T) {
	dl := drawDeadline(rt, "writeDl")
	if err := m.fpc.SetWriteDeadline(dl); err != nil {
		rt.Fatalf("SetWriteDeadline: %v", err)
	}
	m.writeDeadline = dl
}

func (m *faultPacketConnMachine) Sleep(rt *rapid.T) {
	d := time.Duration(rapid.IntRange(1, 60).Draw(rt, "sleepMs")) * time.Millisecond
	time.Sleep(d)
}

func (m *faultPacketConnMachine) Close(rt *rapid.T) {
	err := m.fpc.Close()
	if err != m.closeErr {
		rt.Fatalf("Close returned %v, want %v", err, m.closeErr)
	}
	m.state = stateClosed
	m.hasPending = false
	m.pendingData = nil
	m.deliverAt = time.Time{}
	m.inQueue = nil
}

func (m *faultPacketConnMachine) Check(rt *rapid.T) {
	calls := m.tracked.closeCalls.Load()
	if m.state == stateOpen {
		if calls != 0 {
			rt.Fatalf("underlying Close called %d times while open", calls)
		}
	} else {
		if calls != 1 {
			rt.Fatalf("underlying Close called %d times in state %d, want 1", calls, m.state)
		}
	}
}

func drawDeadline(rt *rapid.T, label string) time.Time {
	now := time.Now()
	switch rapid.IntRange(0, 3).Draw(rt, label+"Kind") {
	case 0:
		return time.Time{}
	case 1:
		return now.Add(-time.Millisecond)
	case 2:
		return now
	default:
		return now.Add(time.Duration(rapid.IntRange(5, 60).Draw(rt, label+"Ms")) * time.Millisecond)
	}
}

func runFaultPacketConnProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newFaultPacketConnMachine(rt, useSkip)
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

type packetScriptOp struct {
	kind uint8
	size int
}

type packetTranscriptEntry struct {
	opIdx   int
	n       int
	payload string
	errStr  string
	elapsed time.Duration
}

func runPacketDeterminismBubble(rt *rapid.T, fault wiretest.PacketFault, ops []packetScriptOp) []packetTranscriptEntry {
	var out []packetTranscriptEntry
	rapid.SyncTest(rt, func(rt *rapid.T) {
		peer, raw := wiretest.NewPacketPair(5340, 5341)
		fpc := wiretest.WrapPacketConn(raw, fault)
		defer fpc.Close()
		defer peer.Close()

		start := time.Now()
		var seq uint32
		for idx, op := range ops {
			switch op.kind {
			case 0:
				seq++
				p := makePayload(seq, op.size)
				n, err := fpc.WriteTo(p, peer.LocalAddr())
				var recv string
				_ = peer.SetReadDeadline(time.Now())
				var buf [64]byte
				if rn, _, rerr := peer.ReadFrom(buf[:]); rerr == nil {
					recv = string(buf[:rn])
				}
				_ = peer.SetReadDeadline(time.Time{})
				out = append(out, packetTranscriptEntry{
					opIdx:   idx,
					n:       n,
					payload: recv,
					errStr:  fmt.Sprint(err),
					elapsed: time.Since(start),
				})
			case 1:
				seq++
				p := makePayload(seq, op.size)
				_, _ = peer.WriteTo(p, fpc.LocalAddr())
				_ = fpc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				var buf [64]byte
				n, _, err := fpc.ReadFrom(buf[:])
				_ = fpc.SetReadDeadline(time.Time{})
				out = append(out, packetTranscriptEntry{
					opIdx:   idx,
					n:       n,
					payload: string(buf[:n]),
					errStr:  fmt.Sprint(err),
					elapsed: time.Since(start),
				})
			}
		}
	})
	return out
}

func TestRapidFaultPacketConn(t *testing.T) {
	t.Run("StateMachine", rapid.MakeCheck(runFaultPacketConnProp(true)))

	t.Run("SeedDeterminism", rapid.MakeCheck(func(rt *rapid.T) {
		fault := wiretest.PacketFault{
			Delay:           time.Duration(rapid.IntRange(0, 20).Draw(rt, "delayMs")) * time.Millisecond,
			Jitter:          time.Duration(rapid.IntRange(1, 30).Draw(rt, "jitterMs")) * time.Millisecond,
			DropFirst:       rapid.IntRange(0, 2).Draw(rt, "dropFirst"),
			DropRate:        rapid.Float64Range(0.1, 0.9).Draw(rt, "dropRate"),
			TruncateAt:      rapid.IntRange(0, 12).Draw(rt, "truncateAt"),
			DisconnectAfter: rapid.IntRange(0, 8).Draw(rt, "disconnectAfter"),
			Direction:       drawDirection(rt, "dir"),
			Seed:            rapid.Uint64().Draw(rt, "seed"),
		}
		nOps := rapid.IntRange(4, 16).Draw(rt, "nOps")
		ops := make([]packetScriptOp, nOps)
		for i := range ops {
			ops[i] = packetScriptOp{
				kind: uint8(rapid.IntRange(0, 1).Draw(rt, "opKind")),
				size: rapid.IntRange(1, 20).Draw(rt, "opSize"),
			}
		}

		t1 := runPacketDeterminismBubble(rt, fault, ops)
		t2 := runPacketDeterminismBubble(rt, fault, ops)
		if len(t1) != len(t2) {
			rt.Fatalf("transcript length mismatch: %d vs %d", len(t1), len(t2))
		}
		for i := range t1 {
			if t1[i] != t2[i] {
				rt.Fatalf("transcript[%d] diverged:\n  run1=%+v\n  run2=%+v", i, t1[i], t2[i])
			}
		}
	}))
}

func FuzzRapidFaultPacketConn(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runFaultPacketConnProp(false)))
}

type streamPeer struct {
	conn       net.Conn
	mu         sync.Mutex
	toSend     []byte
	sentCount  int
	delivered  int
	closed     bool
	wakeWrite  chan struct{}
	received   []byte
	chunkSizes []int
	readDone   chan struct{}
	writeDone  chan struct{}
}

func newStreamPeer(conn net.Conn) *streamPeer {
	p := &streamPeer{
		conn:      conn,
		wakeWrite: make(chan struct{}),
		readDone:  make(chan struct{}),
		writeDone: make(chan struct{}),
	}
	go p.readLoop()
	go p.writeLoop()
	return p
}

func (p *streamPeer) readLoop() {
	defer close(p.readDone)
	var buf [4096]byte
	for {
		n, err := p.conn.Read(buf[:])
		if n > 0 {
			p.mu.Lock()
			p.received = append(p.received, buf[:n]...)
			p.chunkSizes = append(p.chunkSizes, n)
			p.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (p *streamPeer) writeLoop() {
	defer close(p.writeDone)
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		if len(p.toSend) == 0 {
			wake := p.wakeWrite
			p.mu.Unlock()
			<-wake
			continue
		}
		chunk := p.toSend
		p.toSend = nil
		p.mu.Unlock()

		n, err := p.conn.Write(chunk)
		if n > 0 {
			p.mu.Lock()
			p.delivered += n
			p.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (p *streamPeer) enqueue(data []byte) {
	p.mu.Lock()
	if !p.closed {
		p.toSend = append(p.toSend, data...)
		p.sentCount += len(data)
		notifyChan(&p.wakeWrite)
	}
	p.mu.Unlock()
}

func (p *streamPeer) closePeer() int {
	p.mu.Lock()
	p.closed = true
	notifyChan(&p.wakeWrite)
	p.mu.Unlock()
	_ = p.conn.Close()
	<-p.writeDone
	p.mu.Lock()
	d := p.delivered
	p.mu.Unlock()
	return d
}

func (p *streamPeer) teardown() {
	p.mu.Lock()
	p.closed = true
	notifyChan(&p.wakeWrite)
	p.mu.Unlock()
	_ = p.conn.Close()
	<-p.writeDone
	<-p.readDone
}

func (p *streamPeer) receivedSnapshot() ([]byte, []int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := append([]byte(nil), p.received...)
	c := append([]int(nil), p.chunkSizes...)
	return b, c
}

type faultConnMachine struct {
	peer            *streamPeer
	tracked         *trackedConn
	fc              *wiretest.FaultConn
	closeErr        error
	state           connState
	peerClosed      bool
	peerDelivered   int
	fault           wiretest.StreamFault
	transferred     int64
	readDeadline    time.Time
	writeDeadline   time.Time
	peerSent        []byte
	inRead          []byte
	outWritten      []byte
	hasPendingSeg   bool
	pendingSegBytes int
	pendingDeliver  time.Time
	nextSeq         uint32
	useSkip         bool
}

func drawDeterministicStreamFault(rt *rapid.T, prefix string) wiretest.StreamFault {
	delayOpts := []time.Duration{0, 10 * time.Millisecond, 25 * time.Millisecond}
	segOpts := []int{0, 3, 7, 16}
	discOpts := []int64{0, 8, 16, 32}
	return wiretest.StreamFault{
		Delay:                rapid.SampledFrom(delayOpts).Draw(rt, prefix+"Delay"),
		MaxSegment:           rapid.SampledFrom(segOpts).Draw(rt, prefix+"MaxSegment"),
		DisconnectAfterBytes: rapid.SampledFrom(discOpts).Draw(rt, prefix+"DisconnectAfterBytes"),
		Direction:            drawDirection(rt, prefix+"Dir"),
		Seed:                 rapid.Uint64().Draw(rt, prefix+"Seed"),
	}
}

func newFaultConnMachine(rt *rapid.T, useSkip bool) *faultConnMachine {
	rawCli, rawSrv := net.Pipe()
	var closeErr error
	if rapid.Bool().Draw(rt, "closeReturnsErr") {
		closeErr = errors.New("underlying conn close failed")
	}
	tracked := &trackedConn{Conn: rawCli, closeErr: closeErr}
	fault := drawDeterministicStreamFault(rt, "init")
	return &faultConnMachine{
		peer:     newStreamPeer(rawSrv),
		tracked:  tracked,
		fc:       wiretest.WrapConn(tracked, fault),
		closeErr: closeErr,
		fault:    fault,
		useSkip:  useSkip,
	}
}

func (m *faultConnMachine) teardown() {
	_ = m.fc.Close()
	m.peer.teardown()
}

func (m *faultConnMachine) readExpired(now time.Time) bool {
	return !m.readDeadline.IsZero() && !now.Before(m.readDeadline)
}

func (m *faultConnMachine) writeExpired(now time.Time) bool {
	return !m.writeDeadline.IsZero() && !now.Before(m.writeDeadline)
}

func (m *faultConnMachine) inboundEnabled() bool {
	return m.fault.Direction == wiretest.DirBoth || m.fault.Direction == wiretest.DirInbound
}

func (m *faultConnMachine) outboundEnabled() bool {
	return m.fault.Direction == wiretest.DirBoth || m.fault.Direction == wiretest.DirOutbound
}

func (m *faultConnMachine) unreadPeerBytes() int {
	return len(m.peerSent) - int(m.tracked.readBytes.Load())
}

func (m *faultConnMachine) PeerWrite(rt *rapid.T) {
	if (m.peerClosed || m.state != stateOpen) && skipOrNoop(rt, m.useSkip, "peer or conn is closed") {
		return
	}
	if m.unreadPeerBytes() >= 128 && skipOrNoop(rt, m.useSkip, "peer send backlog limit reached") {
		return
	}
	size := rapid.IntRange(1, 20).Draw(rt, "peerWriteLen")
	m.nextSeq++
	data := makePayload(m.nextSeq, size)
	m.peerSent = append(m.peerSent, data...)
	m.peer.enqueue(data)
	synctest.Wait()
}

func (m *faultConnMachine) Read(rt *rapid.T) {
	now := time.Now()
	canComplete := m.state != stateOpen ||
		m.readExpired(now) ||
		!m.readDeadline.IsZero() ||
		m.hasPendingSeg ||
		m.unreadPeerBytes() > 0 ||
		m.peerClosed
	if !canComplete && skipOrNoop(rt, m.useSkip, "Read would block indefinitely") {
		return
	}

	bufLen := rapid.IntRange(1, 24).Draw(rt, "readLen")
	buf := make([]byte, bufLen)
	beforeWire := m.tracked.readBytes.Load()
	n, err := m.fc.Read(buf)
	afterWire := m.tracked.readBytes.Load()
	deltaWire := int(afterWire - beforeWire)

	if m.state == stateClosed {
		if n != 0 || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("Read closed: got (%d, %v), want (0, net.ErrClosed)", n, err)
		}
		return
	}
	if m.state == stateDisconnected {
		if n != 0 || !errors.Is(err, wiretest.ErrDisconnected) {
			rt.Fatalf("Read disconnected: got (%d, %v), want (0, ErrDisconnected)", n, err)
		}
		return
	}
	if m.readExpired(now) {
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("Read past deadline: got (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
		}
		return
	}

	if errors.Is(err, os.ErrDeadlineExceeded) {
		if n != 0 {
			rt.Fatalf("Read timeout returned %d bytes", n)
		}
		if m.readDeadline.IsZero() || time.Now().Before(m.readDeadline) {
			rt.Fatalf("Read timeout returned early: now=%v deadline=%v", time.Now(), m.readDeadline)
		}
		if deltaWire > 0 {
			m.hasPendingSeg = true
			m.pendingSegBytes = deltaWire
			m.pendingDeliver = now.Add(m.fault.Delay)
		}
		return
	}

	if errors.Is(err, io.EOF) {
		if n != 0 {
			rt.Fatalf("Read EOF with non-zero n=%d over net.Pipe", n)
		}
		if !m.peerClosed {
			rt.Fatalf("unexpected io.EOF before PeerClose")
		}
		if m.hasPendingSeg {
			rt.Fatalf("io.EOF arrived while %d pending seg bytes remained", m.pendingSegBytes)
		}
		if len(m.inRead) != m.peerDelivered {
			rt.Fatalf("inbound byte conservation failed at EOF: read %d, peer delivered %d", len(m.inRead), m.peerDelivered)
		}
		return
	}

	if err != nil {
		rt.Fatalf("unexpected Read error: %v", err)
	}
	if n <= 0 || n > bufLen {
		rt.Fatalf("invalid Read byte count: %d (bufLen=%d)", n, bufLen)
	}

	prevRead := len(m.inRead)
	if prevRead+n > len(m.peerSent) {
		rt.Fatalf("Read exceeded total peerSent: %d+%d > %d", prevRead, n, len(m.peerSent))
	}
	if !bytes.Equal(buf[:n], m.peerSent[prevRead:prevRead+n]) {
		rt.Fatalf("Read payload mismatch at offset %d: got %x, want %x", prevRead, buf[:n], m.peerSent[prevRead:prevRead+n])
	}
	m.inRead = append(m.inRead, buf[:n]...)

	if m.hasPendingSeg {
		if !m.pendingDeliver.IsZero() && time.Now().Before(m.pendingDeliver) {
			rt.Fatalf("pending seg delivered early: now=%v < deliverAt=%v", time.Now(), m.pendingDeliver)
		}
		if m.inboundEnabled() && m.fault.MaxSegment > 0 && n > m.fault.MaxSegment {
			rt.Fatalf("pending seg read %d > MaxSegment %d", n, m.fault.MaxSegment)
		}
		m.pendingSegBytes -= n
		if m.pendingSegBytes == 0 {
			m.hasPendingSeg = false
			m.pendingDeliver = time.Time{}
		} else {
			m.pendingDeliver = time.Time{}
		}
		if m.inboundEnabled() && m.fault.DisconnectAfterBytes > 0 {
			m.transferred += int64(n)
			if m.transferred > m.fault.DisconnectAfterBytes {
				rt.Fatalf("transferred %d exceeded DisconnectAfterBytes %d", m.transferred, m.fault.DisconnectAfterBytes)
			}
			if m.transferred == m.fault.DisconnectAfterBytes {
				m.state = stateDisconnected
			}
		}
		return
	}

	if m.inboundEnabled() {
		if m.fault.MaxSegment > 0 && n > m.fault.MaxSegment {
			rt.Fatalf("Read %d > MaxSegment %d", n, m.fault.MaxSegment)
		}
		if m.fault.Delay > 0 && time.Since(now) < m.fault.Delay {
			rt.Fatalf("Read delay %v < %v", time.Since(now), m.fault.Delay)
		}
		if m.fault.DisconnectAfterBytes > 0 {
			m.transferred += int64(n)
			if m.transferred > m.fault.DisconnectAfterBytes {
				rt.Fatalf("transferred %d exceeded DisconnectAfterBytes %d", m.transferred, m.fault.DisconnectAfterBytes)
			}
			if m.transferred == m.fault.DisconnectAfterBytes {
				m.state = stateDisconnected
			}
		}
	}
}

func (m *faultConnMachine) Write(rt *rapid.T) {
	size := rapid.IntRange(1, 24).Draw(rt, "writeLen")
	m.nextSeq++
	payload := makePayload(m.nextSeq, size)
	now := time.Now()
	_, prevChunks := m.peer.receivedSnapshot()
	prevChunkCount := len(prevChunks)

	n, err := m.fc.Write(payload)
	synctest.Wait()

	if m.state == stateClosed {
		if n != 0 || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("Write closed: got (%d, %v), want (0, net.ErrClosed)", n, err)
		}
		return
	}
	if m.state == stateDisconnected {
		if n != 0 || !errors.Is(err, wiretest.ErrDisconnected) {
			rt.Fatalf("Write disconnected: got (%d, %v), want (0, ErrDisconnected)", n, err)
		}
		return
	}
	if m.writeExpired(now) {
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("Write past deadline: got (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
		}
		return
	}

	if n > 0 {
		m.outWritten = append(m.outWritten, payload[:n]...)
	}

	recv, allChunks := m.peer.receivedSnapshot()
	if !bytes.Equal(recv, m.outWritten) {
		rt.Fatalf("outbound byte conservation failed: peer received %d bytes, written %d bytes", len(recv), len(m.outWritten))
	}
	newChunks := allChunks[prevChunkCount:]
	if m.outboundEnabled() && m.fault.MaxSegment > 0 {
		for i, sz := range newChunks {
			if sz <= 0 || sz > m.fault.MaxSegment {
				rt.Fatalf("outbound chunk[%d] size %d exceeds MaxSegment %d", i, sz, m.fault.MaxSegment)
			}
		}
	}

	if m.outboundEnabled() && m.fault.DisconnectAfterBytes > 0 && n > 0 {
		m.transferred += int64(n)
		if m.transferred > m.fault.DisconnectAfterBytes {
			rt.Fatalf("outbound transferred %d > DisconnectAfterBytes %d", m.transferred, m.fault.DisconnectAfterBytes)
		}
		if m.transferred == m.fault.DisconnectAfterBytes {
			m.state = stateDisconnected
		}
	}

	switch {
	case m.state == stateDisconnected:
		if n < len(payload) && !errors.Is(err, wiretest.ErrDisconnected) {
			rt.Fatalf("partial Write hitting DisconnectAfterBytes: got (%d/%d, %v), want ErrDisconnected", n, len(payload), err)
		}
		if n == len(payload) && err != nil {
			rt.Fatalf("exact Write hitting DisconnectAfterBytes: got (%d/%d, %v), want nil", n, len(payload), err)
		}
	case m.peerClosed:
		if !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("Write to closed peer: got (%d, %v), want io.ErrClosedPipe or deadline", n, err)
		}
	case !m.writeDeadline.IsZero() && errors.Is(err, os.ErrDeadlineExceeded):
		if time.Now().Before(m.writeDeadline) {
			rt.Fatalf("Write deadline fired early: now=%v < %v", time.Now(), m.writeDeadline)
		}
	default:
		if err != nil || n != len(payload) {
			rt.Fatalf("Write open peer: got (%d, %v), want (%d, nil)", n, err, len(payload))
		}
	}
}

func (m *faultConnMachine) SetFault(rt *rapid.T) {
	f := drawDeterministicStreamFault(rt, "next")
	m.fc.SetFault(f)
	m.fault = f
	m.transferred = 0
}

func (m *faultConnMachine) SetReadDeadline(rt *rapid.T) {
	dl := drawDeadline(rt, "readDl")
	err := m.fc.SetReadDeadline(dl)
	if err == nil {
		m.readDeadline = dl
		return
	}
	if m.state == stateOpen && !m.peerClosed {
		rt.Fatalf("SetReadDeadline failed on open pipe: %v", err)
	}
	if !errors.Is(err, io.ErrClosedPipe) {
		rt.Fatalf("SetReadDeadline error on closed pipe: got %v, want io.ErrClosedPipe", err)
	}
}

func (m *faultConnMachine) SetWriteDeadline(rt *rapid.T) {
	dl := drawDeadline(rt, "writeDl")
	err := m.fc.SetWriteDeadline(dl)
	if err == nil {
		m.writeDeadline = dl
		return
	}
	if m.state == stateOpen && !m.peerClosed {
		rt.Fatalf("SetWriteDeadline failed on open pipe: %v", err)
	}
	if !errors.Is(err, io.ErrClosedPipe) {
		rt.Fatalf("SetWriteDeadline error on closed pipe: got %v, want io.ErrClosedPipe", err)
	}
}

func (m *faultConnMachine) Sleep(rt *rapid.T) {
	d := time.Duration(rapid.IntRange(1, 50).Draw(rt, "sleepMs")) * time.Millisecond
	time.Sleep(d)
}

func (m *faultConnMachine) PeerClose(rt *rapid.T) {
	if m.peerClosed && skipOrNoop(rt, m.useSkip, "peer already closed") {
		return
	}
	m.peerClosed = true
	m.peerDelivered = m.peer.closePeer()
	synctest.Wait()
}

func (m *faultConnMachine) Close(rt *rapid.T) {
	err := m.fc.Close()
	if err != m.closeErr {
		rt.Fatalf("Close returned %v, want %v", err, m.closeErr)
	}
	m.state = stateClosed
	m.hasPendingSeg = false
	m.pendingSegBytes = 0
	m.pendingDeliver = time.Time{}
}

func (m *faultConnMachine) Check(rt *rapid.T) {
	calls := m.tracked.closeCalls.Load()
	if m.state == stateOpen {
		if calls != 0 {
			rt.Fatalf("underlying Close called %d times while open", calls)
		}
	} else {
		if calls != 1 {
			rt.Fatalf("underlying Close called %d times in state %d, want 1", calls, m.state)
		}
	}
	if len(m.inRead) > int(m.tracked.readBytes.Load()) {
		rt.Fatalf("inRead %d > wireRead %d", len(m.inRead), m.tracked.readBytes.Load())
	}
}

func runFaultConnProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newFaultConnMachine(rt, useSkip)
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

type eofTailConn struct {
	net.Conn
	data []byte
	read bool
}

func (c *eofTailConn) Read(p []byte) (int, error) {
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	n := copy(p, c.data)
	return n, io.EOF
}

func (c *eofTailConn) SetReadDeadline(time.Time) error  { return nil }
func (c *eofTailConn) SetWriteDeadline(time.Time) error { return nil }
func (c *eofTailConn) SetDeadline(time.Time) error      { return nil }
func (c *eofTailConn) Close() error                     { return nil }

type streamTranscriptEntry struct {
	opIdx   int
	n       int
	data    string
	errStr  string
	elapsed time.Duration
}

func runStreamDeterminismBubble(rt *rapid.T, fault wiretest.StreamFault, writes [][]byte, peerWrites [][]byte) []streamTranscriptEntry {
	var out []streamTranscriptEntry
	rapid.SyncTest(rt, func(rt *rapid.T) {
		rawCli, rawSrv := net.Pipe()
		fc := wiretest.WrapConn(rawCli, fault)
		peer := newStreamPeer(rawSrv)
		defer func() {
			_ = fc.Close()
			peer.teardown()
		}()

		start := time.Now()
		step := 0
		for i := range max(len(writes), len(peerWrites)) {
			if i < len(writes) {
				n, err := fc.Write(writes[i])
				out = append(out, streamTranscriptEntry{
					opIdx:   step,
					n:       n,
					errStr:  fmt.Sprint(err),
					elapsed: time.Since(start),
				})
				step++
			}
			if i < len(peerWrites) {
				peer.enqueue(peerWrites[i])
				synctest.Wait()
				buf := make([]byte, len(peerWrites[i])+8)
				n, err := fc.Read(buf)
				out = append(out, streamTranscriptEntry{
					opIdx:   step,
					n:       n,
					data:    string(buf[:n]),
					errStr:  fmt.Sprint(err),
					elapsed: time.Since(start),
				})
				step++
			}
		}
	})
	return out
}

func TestRapidFaultConn(t *testing.T) {
	t.Run("StateMachine", rapid.MakeCheck(runFaultConnProp(true)))

	t.Run("RetainedPayloadAndEOF", rapid.MakeCheck(func(rt *rapid.T) {
		payloadLen := rapid.IntRange(1, 20).Draw(rt, "payloadLen")
		delayMs := rapid.IntRange(10, 50).Draw(rt, "delayMs")
		cutMs := rapid.IntRange(1, delayMs-1).Draw(rt, "cutMs")
		payload := makePayload(7, payloadLen)

		rapid.SyncTest(rt, func(rt *rapid.T) {
			rawCli, rawSrv := net.Pipe()
			defer rawCli.Close()
			defer rawSrv.Close()
			base := &eofTailConn{Conn: rawCli, data: payload}
			delay := time.Duration(delayMs) * time.Millisecond
			fc := wiretest.WrapConn(base, wiretest.StreamFault{
				Delay:     delay,
				Direction: wiretest.DirInbound,
			})
			defer fc.Close()

			start := time.Now()
			wantDeliverAt := start.Add(delay)
			if err := fc.SetReadDeadline(start.Add(time.Duration(cutMs) * time.Millisecond)); err != nil {
				rt.Fatalf("SetReadDeadline: %v", err)
			}
			buf := make([]byte, payloadLen+4)
			n, err := fc.Read(buf)
			if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				rt.Fatalf("interrupted Read: got (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}

			if err := fc.SetReadDeadline(time.Time{}); err != nil {
				rt.Fatalf("clear ReadDeadline: %v", err)
			}

			got := make([]byte, payloadLen+4)
			n, err = fc.Read(got)
			if !time.Now().Equal(wantDeliverAt) {
				rt.Fatalf("retained delivery time: got %v, want %v", time.Now(), wantDeliverAt)
			}
			if n != payloadLen || !errors.Is(err, io.EOF) {
				rt.Fatalf("retained Read: got (%d, %v), want (%d, io.EOF)", n, err, payloadLen)
			}
			if !bytes.Equal(got[:n], payload) {
				rt.Fatalf("retained payload mismatch: got %x, want %x", got[:n], payload)
			}

			n, err = fc.Read(got)
			if n != 0 || !errors.Is(err, io.EOF) {
				rt.Fatalf("post-retained Read: got (%d, %v), want (0, io.EOF)", n, err)
			}
		})
	}))

	t.Run("SeedDeterminism", rapid.MakeCheck(func(rt *rapid.T) {
		fault := wiretest.StreamFault{
			Delay:                time.Duration(rapid.IntRange(1, 15).Draw(rt, "delayMs")) * time.Millisecond,
			Jitter:               time.Duration(rapid.IntRange(1, 25).Draw(rt, "jitterMs")) * time.Millisecond,
			MaxSegment:           rapid.IntRange(1, 8).Draw(rt, "maxSeg"),
			DisconnectAfterBytes: rapid.Int64Range(0, 64).Draw(rt, "discBytes"),
			Direction:            drawDirection(rt, "dir"),
			Seed:                 rapid.Uint64().Draw(rt, "seed"),
		}
		nOps := rapid.IntRange(2, 8).Draw(rt, "nOps")
		writes := make([][]byte, nOps)
		peerWrites := make([][]byte, nOps)
		for i := range nOps {
			writes[i] = makePayload(uint32(i+1), rapid.IntRange(1, 16).Draw(rt, "wLen"))
			peerWrites[i] = makePayload(uint32(i+101), rapid.IntRange(1, 16).Draw(rt, "rLen"))
		}

		t1 := runStreamDeterminismBubble(rt, fault, writes, peerWrites)
		t2 := runStreamDeterminismBubble(rt, fault, writes, peerWrites)
		if len(t1) != len(t2) {
			rt.Fatalf("transcript length mismatch: %d vs %d", len(t1), len(t2))
		}
		for i := range t1 {
			if t1[i] != t2[i] {
				rt.Fatalf("transcript[%d] diverged:\n  run1=%+v\n  run2=%+v", i, t1[i], t2[i])
			}
		}
	}))
}

func FuzzRapidFaultConn(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runFaultConnProp(false)))
}

type dialResult struct {
	conn net.Conn
	err  error
}

type pendingDial struct {
	deadline time.Time
	cancel   context.CancelFunc
	done     chan dialResult
}

type pendingAccept struct {
	done chan dialResult
}

type acceptedPair struct {
	cli net.Conn
	srv net.Conn
}

type listenerMachine struct {
	withFault      bool
	tracked        *trackedListener
	fln            *wiretest.FaultListener
	ln             net.Listener
	dialer         func(context.Context, string, string) (net.Conn, error)
	closeErr       error
	closed         bool
	pendingDials   []*pendingDial
	pendingAccepts []*pendingAccept
	openPairs      []acceptedPair
	nextToken      uint64
	useSkip        bool
}

func drawListenerFault(rt *rapid.T, prefix string) wiretest.StreamFault {
	return wiretest.StreamFault{
		Delay:                time.Duration(rapid.SampledFrom([]int{0, 5, 10}).Draw(rt, prefix+"DelayMs")) * time.Millisecond,
		MaxSegment:           rapid.SampledFrom([]int{0, 4, 8}).Draw(rt, prefix+"MaxSeg"),
		DisconnectAfterBytes: rapid.SampledFrom([]int64{0, 24, 32}).Draw(rt, prefix+"DiscBytes"),
		Direction:            drawDirection(rt, prefix+"Dir"),
		Seed:                 rapid.Uint64().Draw(rt, prefix+"Seed"),
	}
}

func newListenerMachine(rt *rapid.T, withFault, useSkip bool) *listenerMachine {
	raw := wiretest.NewPipeListener()
	m := &listenerMachine{withFault: withFault, useSkip: useSkip}
	if withFault {
		var closeErr error
		if rapid.Bool().Draw(rt, "closeReturnsErr") {
			closeErr = errors.New("underlying listener close failed")
		}
		m.tracked = &trackedListener{PipeListener: raw, closeErr: closeErr}
		m.closeErr = closeErr
		m.fln = wiretest.WrapListener(m.tracked, drawListenerFault(rt, "init"))
		m.ln = m.fln
		m.dialer = m.fln.DialContext
	} else {
		m.ln = raw
		m.dialer = raw.DialContext
	}
	return m
}

func (m *listenerMachine) teardown() {
	_ = m.ln.Close()
	for _, d := range m.pendingDials {
		if d.cancel != nil {
			d.cancel()
		}
		res := <-d.done
		if res.conn != nil {
			_ = res.conn.Close()
		}
	}
	m.pendingDials = nil
	for _, a := range m.pendingAccepts {
		res := <-a.done
		if res.conn != nil {
			_ = res.conn.Close()
		}
	}
	m.pendingAccepts = nil
	for _, p := range m.openPairs {
		_ = p.cli.Close()
		_ = p.srv.Close()
	}
	m.openPairs = nil
}

func (m *listenerMachine) verifyBijection(rt *rapid.T, cli, srv net.Conn) {
	m.nextToken++
	var token [8]byte
	binary.BigEndian.PutUint64(token[:], m.nextToken)

	writeDone := make(chan error, 1)
	go func() {
		n, err := cli.Write(token[:])
		if err == nil && n != len(token) {
			err = io.ErrShortWrite
		}
		writeDone <- err
	}()

	var got [8]byte
	_, rerr := io.ReadFull(srv, got[:])
	werr := <-writeDone
	if werr != nil || rerr != nil {
		rt.Fatalf("bijection exchange failed: writeErr=%v readErr=%v", werr, rerr)
	}
	if got != token {
		rt.Fatalf("bijection token mismatch: got %x, want %x", got, token)
	}
	m.settleExpiredDials(rt)
}

func (m *listenerMachine) settleExpiredDials(rt *rapid.T) {
	synctest.Wait()
	now := time.Now()
	kept := m.pendingDials[:0]
	for _, d := range m.pendingDials {
		if !d.deadline.IsZero() && !now.Before(d.deadline) {
			res := <-d.done
			if d.cancel != nil {
				d.cancel()
			}
			if res.conn != nil || !errors.Is(res.err, context.DeadlineExceeded) {
				rt.Fatalf("expired DialTimeout: got (%v, %v), want (nil, context.DeadlineExceeded)", res.conn, res.err)
			}
			continue
		}
		kept = append(kept, d)
	}
	m.pendingDials = kept
}

func (m *listenerMachine) popCompletedAccept(rt *rapid.T) net.Conn {
	synctest.Wait()
	var matched net.Conn
	found := -1
	for i, a := range m.pendingAccepts {
		select {
		case res := <-a.done:
			if found != -1 {
				rt.Fatalf("single Dial woke multiple Accept waiters")
			}
			if res.err != nil || res.conn == nil {
				rt.Fatalf("Accept handoff failed: got (%v, %v)", res.conn, res.err)
			}
			matched = res.conn
			found = i
		default:
		}
	}
	if found == -1 {
		rt.Fatalf("Dial returned conn but no Accept waiter completed")
	}
	m.pendingAccepts = append(m.pendingAccepts[:found], m.pendingAccepts[found+1:]...)
	return matched
}

func (m *listenerMachine) popCompletedDial(rt *rapid.T) net.Conn {
	synctest.Wait()
	var matched net.Conn
	found := -1
	for i, d := range m.pendingDials {
		select {
		case res := <-d.done:
			if found != -1 {
				rt.Fatalf("single Accept woke multiple Dial waiters")
			}
			if d.cancel != nil {
				d.cancel()
			}
			if res.err != nil || res.conn == nil {
				rt.Fatalf("Dial handoff failed: got (%v, %v)", res.conn, res.err)
			}
			matched = res.conn
			found = i
		default:
		}
	}
	if found == -1 {
		rt.Fatalf("Accept returned conn but no Dial waiter completed")
	}
	m.pendingDials = append(m.pendingDials[:found], m.pendingDials[found+1:]...)
	return matched
}

func (m *listenerMachine) DialNormal(rt *rapid.T) {
	if len(m.pendingDials) >= 8 && skipOrNoop(rt, m.useSkip, "pending dial cap reached") {
		return
	}
	if m.closed {
		c, err := m.dialer(context.Background(), "pipe", m.ln.Addr().String())
		if c != nil || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("DialNormal on closed listener: got (%v, %v), want (nil, net.ErrClosed)", c, err)
		}
		return
	}
	if len(m.pendingAccepts) > 0 {
		cli, err := m.dialer(context.Background(), "pipe", m.ln.Addr().String())
		if err != nil || cli == nil {
			rt.Fatalf("DialNormal rendezvous failed: got (%v, %v)", cli, err)
		}
		srv := m.popCompletedAccept(rt)
		m.verifyBijection(rt, cli, srv)
		m.openPairs = append(m.openPairs, acceptedPair{cli: cli, srv: srv})
		return
	}
	pd := &pendingDial{done: make(chan dialResult, 1)}
	go func() {
		c, err := m.dialer(context.Background(), "pipe", m.ln.Addr().String())
		pd.done <- dialResult{conn: c, err: err}
	}()
	synctest.Wait()
	select {
	case res := <-pd.done:
		if res.conn != nil {
			_ = res.conn.Close()
		}
		rt.Fatalf("DialNormal without Accept did not block: got (%v, %v)", res.conn, res.err)
	default:
	}
	m.pendingDials = append(m.pendingDials, pd)
}

func (m *listenerMachine) DialPreCanceled(rt *rapid.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, err := m.dialer(ctx, "pipe", m.ln.Addr().String())
	if c != nil {
		_ = c.Close()
		rt.Fatalf("DialPreCanceled returned non-nil conn")
	}
	if m.closed {
		if !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("DialPreCanceled on closed listener: got %v, want net.ErrClosed", err)
		}
	} else if !errors.Is(err, context.Canceled) {
		rt.Fatalf("DialPreCanceled on open listener: got %v, want context.Canceled", err)
	}
	synctest.Wait()
	for _, a := range m.pendingAccepts {
		select {
		case res := <-a.done:
			if res.conn != nil {
				_ = res.conn.Close()
			}
			rt.Fatalf("DialPreCanceled woke Accept with (%v, %v)", res.conn, res.err)
		default:
		}
	}
}

func (m *listenerMachine) DialTimeout(rt *rapid.T) {
	if len(m.pendingDials) >= 8 && skipOrNoop(rt, m.useSkip, "pending dial cap reached") {
		return
	}
	timeout := time.Duration(rapid.IntRange(5, 50).Draw(rt, "timeoutMs")) * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	if m.closed {
		defer cancel()
		c, err := m.dialer(ctx, "pipe", m.ln.Addr().String())
		if c != nil || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("DialTimeout on closed listener: got (%v, %v), want (nil, net.ErrClosed)", c, err)
		}
		return
	}
	if len(m.pendingAccepts) > 0 {
		cli, err := m.dialer(ctx, "pipe", m.ln.Addr().String())
		cancel()
		if err != nil || cli == nil {
			rt.Fatalf("DialTimeout rendezvous failed: got (%v, %v)", cli, err)
		}
		srv := m.popCompletedAccept(rt)
		m.verifyBijection(rt, cli, srv)
		m.openPairs = append(m.openPairs, acceptedPair{cli: cli, srv: srv})
		return
	}
	pd := &pendingDial{
		deadline: time.Now().Add(timeout),
		cancel:   cancel,
		done:     make(chan dialResult, 1),
	}
	go func() {
		c, err := m.dialer(ctx, "pipe", m.ln.Addr().String())
		pd.done <- dialResult{conn: c, err: err}
	}()
	synctest.Wait()
	select {
	case res := <-pd.done:
		cancel()
		if res.conn != nil {
			_ = res.conn.Close()
		}
		rt.Fatalf("DialTimeout without Accept did not block: got (%v, %v)", res.conn, res.err)
	default:
	}
	m.pendingDials = append(m.pendingDials, pd)
}

func (m *listenerMachine) Accept(rt *rapid.T) {
	if len(m.pendingAccepts) >= 8 && skipOrNoop(rt, m.useSkip, "pending accept cap reached") {
		return
	}
	if m.closed {
		c, err := m.ln.Accept()
		if c != nil || !errors.Is(err, net.ErrClosed) {
			rt.Fatalf("Accept on closed listener: got (%v, %v), want (nil, net.ErrClosed)", c, err)
		}
		return
	}
	if len(m.pendingDials) > 0 {
		srv, err := m.ln.Accept()
		if err != nil || srv == nil {
			rt.Fatalf("Accept rendezvous failed: got (%v, %v)", srv, err)
		}
		cli := m.popCompletedDial(rt)
		m.verifyBijection(rt, cli, srv)
		m.openPairs = append(m.openPairs, acceptedPair{cli: cli, srv: srv})
		return
	}
	pa := &pendingAccept{done: make(chan dialResult, 1)}
	go func() {
		c, err := m.ln.Accept()
		pa.done <- dialResult{conn: c, err: err}
	}()
	synctest.Wait()
	select {
	case res := <-pa.done:
		if res.conn != nil {
			_ = res.conn.Close()
		}
		rt.Fatalf("Accept without Dial did not block: got (%v, %v)", res.conn, res.err)
	default:
	}
	m.pendingAccepts = append(m.pendingAccepts, pa)
}

func (m *listenerMachine) SetFault(rt *rapid.T) {
	if !m.withFault && skipOrNoop(rt, m.useSkip, "PipeListener has no SetFault") {
		return
	}
	m.fln.SetFault(drawListenerFault(rt, "next"))
}

func (m *listenerMachine) Sleep(rt *rapid.T) {
	d := time.Duration(rapid.IntRange(5, 60).Draw(rt, "sleepMs")) * time.Millisecond
	time.Sleep(d)
	m.settleExpiredDials(rt)
}

func (m *listenerMachine) Close(rt *rapid.T) {
	err := m.ln.Close()
	if err != m.closeErr {
		rt.Fatalf("Close returned %v, want %v", err, m.closeErr)
	}
	if m.withFault && m.tracked.closeCalls.Load() != 1 {
		rt.Fatalf("FaultListener underlying Close called %d times, want 1", m.tracked.closeCalls.Load())
	}
	wasOpen := !m.closed
	m.closed = true
	if !wasOpen {
		return
	}
	synctest.Wait()
	for _, d := range m.pendingDials {
		res := <-d.done
		if d.cancel != nil {
			d.cancel()
		}
		if res.conn != nil || !errors.Is(res.err, net.ErrClosed) {
			rt.Fatalf("pending Dial after Close: got (%v, %v), want (nil, net.ErrClosed)", res.conn, res.err)
		}
	}
	m.pendingDials = nil
	for _, a := range m.pendingAccepts {
		res := <-a.done
		if res.conn != nil || !errors.Is(res.err, net.ErrClosed) {
			rt.Fatalf("pending Accept after Close: got (%v, %v), want (nil, net.ErrClosed)", res.conn, res.err)
		}
	}
	m.pendingAccepts = nil
	if len(m.openPairs) > 0 {
		p := m.openPairs[0]
		m.verifyBijection(rt, p.cli, p.srv)
		_ = p.cli.Close()
		_ = p.srv.Close()
		m.openPairs = m.openPairs[1:]
	}
}

func (m *listenerMachine) Check(rt *rapid.T) {
	synctest.Wait()
	if m.ln.Addr().Network() != "pipe" || m.ln.Addr().String() != "localhost:0" {
		rt.Fatalf("unexpected Addr: %s %s", m.ln.Addr().Network(), m.ln.Addr().String())
	}
	if len(m.pendingDials) > 0 && len(m.pendingAccepts) > 0 {
		rt.Fatalf("simultaneous pending dials (%d) and accepts (%d)", len(m.pendingDials), len(m.pendingAccepts))
	}
	if m.closed && (len(m.pendingDials) > 0 || len(m.pendingAccepts) > 0) {
		rt.Fatalf("closed listener still has waiters")
	}
	for _, d := range m.pendingDials {
		select {
		case res := <-d.done:
			rt.Fatalf("pending Dial exited prematurely: (%v, %v)", res.conn, res.err)
		default:
		}
	}
	for _, a := range m.pendingAccepts {
		select {
		case res := <-a.done:
			rt.Fatalf("pending Accept exited prematurely: (%v, %v)", res.conn, res.err)
		default:
		}
	}
}

func runListenerProp(withFault, useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newListenerMachine(rt, withFault, useSkip)
			defer m.teardown()
			actions := rapid.StateMachineActions(m)
			if !withFault {
				delete(actions, "SetFault")
			}
			rt.Repeat(actions)
		})
	}
}

func measureListenerDelays(rt *rapid.T, seed uint64, connCount, chunksPerConn int) [][]time.Duration {
	var delays [][]time.Duration
	rapid.SyncTest(rt, func(rt *rapid.T) {
		ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
			Delay:      time.Millisecond,
			Jitter:     20 * time.Millisecond,
			MaxSegment: 4,
			Direction:  wiretest.DirOutbound,
			Seed:       seed,
		})
		defer ln.Close()

		delays = make([][]time.Duration, connCount)
		for i := range connCount {
			srvCh := make(chan net.Conn, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					srvCh <- nil
					return
				}
				srvCh <- c
			}()
			cli, err := ln.DialContext(context.Background(), "pipe", ln.Addr().String())
			if err != nil {
				rt.Fatalf("DialContext[%d]: %v", i, err)
			}
			srv := <-srvCh
			if srv == nil {
				_ = cli.Close()
				rt.Fatalf("Accept[%d] failed", i)
			}

			drainDone := make(chan struct{})
			go func() {
				defer close(drainDone)
				var buf [64]byte
				for {
					if _, err := cli.Read(buf[:]); err != nil {
						return
					}
				}
			}()

			payload := []byte("abcd")
			seq := make([]time.Duration, chunksPerConn)
			for j := range chunksPerConn {
				t0 := time.Now()
				if _, err := srv.Write(payload); err != nil {
					rt.Fatalf("conn[%d] write[%d]: %v", i, j, err)
				}
				seq[j] = time.Since(t0)
			}
			delays[i] = seq
			_ = srv.Close()
			_ = cli.Close()
			<-drainDone
		}
	})
	return delays
}

func TestRapidPipeAndFaultListener(t *testing.T) {
	t.Run("PipeListener", rapid.MakeCheck(runListenerProp(false, true)))
	t.Run("FaultListener", rapid.MakeCheck(runListenerProp(true, true)))

	t.Run("FaultListenerPerConnIsolation", rapid.MakeCheck(func(rt *rapid.T) {
		budget := rapid.Int64Range(4, 16).Draw(rt, "budget")
		connCount := rapid.IntRange(2, 4).Draw(rt, "connCount")
		seed := rapid.Uint64().Draw(rt, "seed")

		rapid.SyncTest(rt, func(rt *rapid.T) {
			ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
				DisconnectAfterBytes: budget,
				Direction:            wiretest.DirOutbound,
				Seed:                 seed,
			})
			defer ln.Close()

			pairs := make([]acceptedPair, connCount)
			defer func() {
				for _, p := range pairs {
					if p.cli != nil {
						_ = p.cli.Close()
					}
					if p.srv != nil {
						_ = p.srv.Close()
					}
				}
			}()

			for i := range connCount {
				srvCh := make(chan net.Conn, 1)
				go func() {
					c, _ := ln.Accept()
					srvCh <- c
				}()
				cli, err := ln.DialContext(context.Background(), "pipe", ln.Addr().String())
				if err != nil {
					rt.Fatalf("DialContext[%d]: %v", i, err)
				}
				srv := <-srvCh
				pairs[i] = acceptedPair{cli: cli, srv: srv}
			}

			for i, p := range pairs {
				payload := makePayload(uint32(i+1), int(budget)+4)
				readDone := make(chan []byte, 1)
				go func() {
					got, _ := io.ReadAll(p.cli)
					readDone <- got
				}()
				n, err := p.srv.Write(payload)
				got := <-readDone
				if int64(n) != budget || !errors.Is(err, wiretest.ErrDisconnected) {
					rt.Fatalf("conn[%d] Write: got (%d, %v), want (%d, ErrDisconnected)", i, n, err, budget)
				}
				if !bytes.Equal(got, payload[:budget]) {
					rt.Fatalf("conn[%d] bytes mismatch: got %x, want %x", i, got, payload[:budget])
				}
			}
		})

		d1 := measureListenerDelays(rt, seed, connCount, 6)
		d2 := measureListenerDelays(rt, seed, connCount, 6)
		for i := range connCount {
			for j := range d1[i] {
				if d1[i][j] != d2[i][j] {
					rt.Fatalf("seed determinism failed for conn %d chunk %d: %v vs %v", i, j, d1[i][j], d2[i][j])
				}
			}
		}
		same := true
		for j := range d1[0] {
			if d1[0][j] != d1[1][j] {
				same = false
				break
			}
		}
		if same {
			rt.Fatalf("conn 0 and conn 1 produced identical 6-chunk jitter streams: %v", d1[0])
		}
	}))
}

func TestRapidPipeConnReset(t *testing.T) {
	t.Run("DirectResetDiscardsUnreadAndReturnsECONNRESET", rapid.MakeCheck(func(rt *rapid.T) {
		bufSize := rapid.IntRange(16, 128).Draw(rt, "bufSize")
		srvPayloadLen := rapid.IntRange(0, bufSize).Draw(rt, "srvPayloadLen")
		cliPayloadLen := rapid.IntRange(0, bufSize).Draw(rt, "cliPayloadLen")
		closeWriteFirst := rapid.Bool().Draw(rt, "closeWriteFirst")
		srvPayload := makePayload(1, srvPayloadLen)
		cliPayload := makePayload(2, cliPayloadLen)

		rapid.SyncTest(rt, func(rt *rapid.T) {
			srv, cli := wiretest.NewPipePair()
			defer srv.Close()
			defer cli.Close()
			if err := srv.SetReadBufferSize(bufSize); err != nil {
				rt.Fatalf("srv.SetReadBufferSize: %v", err)
			}
			if err := cli.SetReadBufferSize(bufSize); err != nil {
				rt.Fatalf("cli.SetReadBufferSize: %v", err)
			}

			if len(srvPayload) > 0 {
				if _, err := srv.Write(srvPayload); err != nil {
					rt.Fatalf("srv.Write: %v", err)
				}
			}
			if len(cliPayload) > 0 {
				if _, err := cli.Write(cliPayload); err != nil {
					rt.Fatalf("cli.Write: %v", err)
				}
			}
			if closeWriteFirst {
				if err := srv.CloseWrite(); err != nil {
					rt.Fatalf("srv.CloseWrite: %v", err)
				}
			}

			if err := srv.Reset(); err != nil {
				rt.Fatalf("srv.Reset: %v", err)
			}
			if err := srv.Close(); err != nil {
				rt.Fatalf("srv.Close after Reset: %v", err)
			}

			if _, err := srv.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
				rt.Fatalf("local Read after Reset = %v, want net.ErrClosed", err)
			}
			if _, err := srv.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				rt.Fatalf("local Write after Reset = %v, want net.ErrClosed", err)
			}

			n, err := cli.Read(make([]byte, bufSize+1))
			if n != 0 || !errors.Is(err, syscall.ECONNRESET) {
				rt.Fatalf("peer Read after Reset = (%d, %v), want (0, ECONNRESET)", n, err)
			}
			n, err = cli.Write([]byte("after"))
			if n != 0 || !errors.Is(err, syscall.ECONNRESET) {
				rt.Fatalf("peer Write after Reset = (%d, %v), want (0, ECONNRESET)", n, err)
			}
		})
	}))

	t.Run("ResetOnDisconnectTriggersPeerECONNRESET", rapid.MakeCheck(func(rt *rapid.T) {
		budget := rapid.Int64Range(1, 32).Draw(rt, "budget")
		extra := rapid.IntRange(0, 16).Draw(rt, "extra")
		maxSeg := rapid.SampledFrom([]int{0, 1, 4, 8}).Draw(rt, "maxSeg")
		delayMs := rapid.SampledFrom([]int{0, 5, 15}).Draw(rt, "delayMs")
		payload := makePayload(9, int(budget)+extra)

		rapid.SyncTest(rt, func(rt *rapid.T) {
			peer, local := wiretest.NewPipePair()
			defer peer.Close()

			fc := wiretest.WrapConn(local, wiretest.StreamFault{
				Delay:                time.Duration(delayMs) * time.Millisecond,
				MaxSegment:           maxSeg,
				DisconnectAfterBytes: budget,
				ResetOnDisconnect:    true,
				Direction:            wiretest.DirOutbound,
			})
			defer fc.Close()

			n, err := fc.Write(payload)
			if extra > 0 {
				if int64(n) != budget || !errors.Is(err, wiretest.ErrDisconnected) {
					rt.Fatalf("Write(>budget) = (%d, %v), want (%d, ErrDisconnected)", n, err, budget)
				}
			} else {
				if int64(n) != budget || err != nil {
					rt.Fatalf("Write(==budget) = (%d, %v), want (%d, nil)", n, err, budget)
				}
				if _, err := fc.Write([]byte("!")); !errors.Is(err, wiretest.ErrDisconnected) {
					rt.Fatalf("post-budget Write = %v, want ErrDisconnected", err)
				}
			}

			rn, rerr := peer.Read(make([]byte, len(payload)+8))
			if rn != 0 || !errors.Is(rerr, syscall.ECONNRESET) {
				rt.Fatalf("peer Read after ResetOnDisconnect = (%d, %v), want (0, ECONNRESET)", rn, rerr)
			}
			wn, werr := peer.Write([]byte("x"))
			if wn != 0 || !errors.Is(werr, syscall.ECONNRESET) {
				rt.Fatalf("peer Write after ResetOnDisconnect = (%d, %v), want (0, ECONNRESET)", wn, werr)
			}
		})
	}))
}

func FuzzRapidPipeListener(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runListenerProp(false, false)))
}
