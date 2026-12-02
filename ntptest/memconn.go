package ntptest

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

const memoryConnInboxCap = 64

var (
	_ net.PacketConn = (*MemoryConn)(nil)
	_ net.Conn       = (*MemoryConn)(nil)
)

var (
	// ErrMemoryConnNotInitialized is returned when an operation is invoked on a
	// zero-value or nil MemoryConn instead of one constructed by
	// NewMemoryPacketConnPair or NewMemoryTestServer.
	ErrMemoryConnNotInitialized = errors.New("ntptest: MemoryConn not initialized; use NewMemoryPacketConnPair")

	// ErrInvalidPeerAddr is returned by MemoryConn.WriteTo when the destination
	// address is nil, not a *net.UDPAddr, or does not match the connected peer.
	ErrInvalidPeerAddr = errors.New("ntptest: destination address does not match MemoryConn peer")
)

type memoryDatagram struct {
	data []byte
	from *net.UDPAddr
}

// MemoryConn is an in-memory datagram connection implementing both
// net.PacketConn and net.Conn using only goroutine-local channels and timers so
// it works inside testing/synctest bubbles.
//
// A MemoryConn must be created via NewMemoryPacketConnPair (or
// NewMemoryTestServer); a zero-value MemoryConn is not usable and returns
// ErrMemoryConnNotInitialized on I/O and control methods.
//
// When created inside a testing/synctest bubble, all I/O (Read, ReadFrom,
// Write, WriteTo), deadline setters (SetDeadline, SetReadDeadline,
// SetWriteDeadline), and Close must be called inside that same bubble;
// operating on a synctest-owned channel from outside its bubble is a fatal
// runtime error.
//
// Writing to a closed peer silently drops the datagram and returns
// (len(p), nil), matching real UDP sockets. Writing to a peer whose 64-datagram
// inbox is full blocks (until space opens, a write deadline expires, or either
// side closes) rather than dropping packets, ensuring deterministic delivery
// under testing/synctest even with GOMAXPROCS > 1.
type MemoryConn struct {
	mu        *sync.Mutex
	localAddr *net.UDPAddr
	peer      *MemoryConn

	closedCh chan struct{}
	closed   bool

	queue    [memoryConnInboxCap]memoryDatagram
	head     int
	count    int
	readable chan struct{}
	writable chan struct{}

	readDeadline  time.Time
	writeDeadline time.Time
	readWake      chan struct{}
	writeWake     chan struct{}
}

// NewMemoryPacketConnPair returns a connected pair of in-memory loopback UDP
// connections. When used with testing/synctest, call NewMemoryPacketConnPair,
// Server.Start, all MemoryConn I/O and deadline setters, Server.Close, and
// MemoryConn.Close inside the same synctest bubble (or use NewMemoryTestServer
// with the inner *testing.T passed to synctest.Test's callback).
func NewMemoryPacketConnPair() (server, client *MemoryConn) {
	pairMu := &sync.Mutex{}
	server = &MemoryConn{
		mu:        pairMu,
		localAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 12301},
		closedCh:  make(chan struct{}),
		readable:  make(chan struct{}),
		writable:  make(chan struct{}),
		readWake:  make(chan struct{}),
		writeWake: make(chan struct{}),
	}
	client = &MemoryConn{
		mu:        pairMu,
		localAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 12302},
		closedCh:  make(chan struct{}),
		readable:  make(chan struct{}),
		writable:  make(chan struct{}),
		readWake:  make(chan struct{}),
		writeWake: make(chan struct{}),
	}
	server.peer = client
	client.peer = server
	return server, client
}

func (c *MemoryConn) initialized() bool {
	return c != nil && c.mu != nil && c.closedCh != nil && c.peer != nil
}

func notifyChan(ch *chan struct{}) {
	close(*ch)
	*ch = make(chan struct{})
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	cp := *a
	if a.IP != nil {
		cp.IP = append(net.IP(nil), a.IP...)
	}
	return &cp
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil || a.Port != b.Port || a.Zone != b.Zone {
		return false
	}
	ipA, okA := netip.AddrFromSlice(a.IP)
	ipB, okB := netip.AddrFromSlice(b.IP)
	if !okA || !okB {
		return false
	}
	return ipA.Unmap() == ipB.Unmap()
}

// Read receives the next datagram from the connected peer.
func (c *MemoryConn) Read(b []byte) (int, error) {
	if !c.initialized() {
		return 0, ErrMemoryConnNotInitialized
	}
	n, _, err := c.ReadFrom(b)
	return n, err
}

// Write sends b as a single datagram to the connected peer.
func (c *MemoryConn) Write(b []byte) (int, error) {
	if !c.initialized() {
		return 0, ErrMemoryConnNotInitialized
	}
	return c.WriteTo(b, c.peer.localAddr)
}

// ReadFrom receives the next datagram and returns a copy of the peer's UDP address.
func (c *MemoryConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if !c.initialized() {
		return 0, nil, ErrMemoryConnNotInitialized
	}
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
			c.queue[c.head] = memoryDatagram{}
			c.head = (c.head + 1) % memoryConnInboxCap
			c.count--
			notifyChan(&c.writable)
			c.mu.Unlock()
			n := copy(p, msg.data)
			return n, cloneUDPAddr(msg.from), nil
		}
		dl := c.readDeadline
		readWait := c.readable
		wake := c.readWake
		c.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				continue
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-readWait:
			if timer != nil {
				timer.Stop()
			}
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
		}
	}
}

// WriteTo sends a copy of p as a single datagram to the peer connection.
//
// addr must be a non-nil *net.UDPAddr matching the peer's address; otherwise
// WriteTo returns a *net.OpError wrapping ErrInvalidPeerAddr.
//
// If c is closed, WriteTo returns net.ErrClosed. If the peer is closed, WriteTo
// silently drops the datagram and returns (len(p), nil) to match UDP semantics.
// If the peer's 64-datagram inbox is full, WriteTo blocks until space becomes
// available, the write deadline expires, or either side closes; blocking avoids
// scheduler-dependent packet loss under testing/synctest with GOMAXPROCS > 1.
func (c *MemoryConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if !c.initialized() {
		return 0, ErrMemoryConnNotInitialized
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || !sameUDPAddr(udpAddr, c.peer.localAddr) {
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(c.localAddr),
			Addr:   addr,
			Err:    ErrInvalidPeerAddr,
		}
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	msg := memoryDatagram{data: cp, from: c.localAddr}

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
		if c.peer.count < memoryConnInboxCap {
			idx := (c.peer.head + c.peer.count) % memoryConnInboxCap
			c.peer.queue[idx] = msg
			c.peer.count++
			notifyChan(&c.peer.readable)
			c.mu.Unlock()
			return len(p), nil
		}
		dl := c.writeDeadline
		writeWait := c.peer.writable
		wake := c.writeWake
		c.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				continue
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		select {
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-c.peer.closedCh:
			if timer != nil {
				timer.Stop()
			}
		case <-writeWait:
			if timer != nil {
				timer.Stop()
			}
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case <-timerC:
		}
	}
}

// Close closes the connection and unblocks any pending reads or writes.
// When c was created inside a testing/synctest bubble, Close must be called
// inside that same bubble.
func (c *MemoryConn) Close() error {
	if !c.initialized() {
		return ErrMemoryConnNotInitialized
	}
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.queue = [memoryConnInboxCap]memoryDatagram{}
		c.head = 0
		c.count = 0
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

// LocalAddr returns a copy of the local loopback *net.UDPAddr of c.
func (c *MemoryConn) LocalAddr() net.Addr {
	if c == nil || c.localAddr == nil {
		return nil
	}
	return cloneUDPAddr(c.localAddr)
}

// RemoteAddr returns a copy of the peer loopback *net.UDPAddr of c.
func (c *MemoryConn) RemoteAddr() net.Addr {
	if c == nil || c.peer == nil || c.peer.localAddr == nil {
		return nil
	}
	return cloneUDPAddr(c.peer.localAddr)
}

// SetDeadline sets both the read and write deadlines associated with c.
func (c *MemoryConn) SetDeadline(t time.Time) error {
	if !c.initialized() {
		return ErrMemoryConnNotInitialized
	}
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	notifyChan(&c.readWake)
	notifyChan(&c.writeWake)
	c.mu.Unlock()
	return nil
}

// SetReadDeadline sets the deadline for future and in-progress Read and ReadFrom calls.
func (c *MemoryConn) SetReadDeadline(t time.Time) error {
	if !c.initialized() {
		return ErrMemoryConnNotInitialized
	}
	c.mu.Lock()
	c.readDeadline = t
	notifyChan(&c.readWake)
	c.mu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for future and in-progress Write and WriteTo calls.
func (c *MemoryConn) SetWriteDeadline(t time.Time) error {
	if !c.initialized() {
		return ErrMemoryConnNotInitialized
	}
	c.mu.Lock()
	c.writeDeadline = t
	notifyChan(&c.writeWake)
	c.mu.Unlock()
	return nil
}
