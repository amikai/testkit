package wiretest

import (
	"net"
	"os"
	"time"

	"github.com/amikai/testkit/internal/lock"
)

const queueCap = 64

var (
	_ net.PacketConn = (*PacketConn)(nil)
	_ net.Conn       = (*PacketConn)(nil)
)

type datagram struct {
	data []byte
	from *net.UDPAddr
}

// PacketConn is an in-memory datagram connection implementing [net.PacketConn]
// and [net.Conn], backed by bubble-local channels and timers for
// [testing/synctest]. Each endpoint buffers up to 64 datagrams in a ring buffer
// before writes block.
type PacketConn struct {
	mu                  *lock.Mutex
	localAddr           *net.UDPAddr
	peer                *PacketConn
	closedCh            chan struct{}
	closed              bool
	queue               [queueCap]datagram
	head, count         int
	readable, writable  chan struct{}
	readDeadline        time.Time
	writeDeadline       time.Time
	readWake, writeWake chan struct{}
}

// NewPacketPair returns a connected pair of in-memory loopback UDP endpoints
// bound to srvPort and cliPort.
func NewPacketPair(srvPort, cliPort int) (srv, cli *PacketConn) {
	return NewPacketPairWithAddrs(
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: srvPort},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: cliPort},
	)
}

// NewPacketPairWithAddrs returns a connected pair of in-memory UDP endpoints
// with explicit local addresses. Both addresses must be non-nil.
func NewPacketPairWithAddrs(srvAddr, cliAddr *net.UDPAddr) (srv, cli *PacketConn) {
	if srvAddr == nil || cliAddr == nil {
		panic("wiretest: NewPacketPairWithAddrs requires non-nil addresses")
	}
	mu := &lock.Mutex{}
	newEnd := func(addr *net.UDPAddr) *PacketConn {
		return &PacketConn{
			mu:        mu,
			localAddr: cloneUDPAddr(addr),
			closedCh:  make(chan struct{}),
			readable:  make(chan struct{}),
			writable:  make(chan struct{}),
			readWake:  make(chan struct{}),
			writeWake: make(chan struct{}),
		}
	}
	srv, cli = newEnd(srvAddr), newEnd(cliAddr)
	srv.peer, cli.peer = cli, srv
	return srv, cli
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	return &net.UDPAddr{
		IP:   append(net.IP(nil), addr.IP...),
		Port: addr.Port,
		Zone: addr.Zone,
	}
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

func (c *PacketConn) Read(b []byte) (int, error)  { n, _, err := c.ReadFrom(b); return n, err }
func (c *PacketConn) Write(b []byte) (int, error) { return c.WriteTo(b, c.peer.localAddr) }
func (c *PacketConn) LocalAddr() net.Addr         { return cloneUDPAddr(c.localAddr) }
func (c *PacketConn) RemoteAddr() net.Addr        { return cloneUDPAddr(c.peer.localAddr) }

// ReadFrom receives the next queued datagram into p. A zero-length p still
// consumes one queued datagram and returns its source address.
func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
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
			c.queue[c.head] = datagram{}
			c.head = (c.head + 1) % queueCap
			c.count--
			notifyChan(&c.writable)
			c.mu.Unlock()
			return copy(p, msg.data), cloneUDPAddr(msg.from), nil
		}
		dl, readable, wake := c.readDeadline, c.readable, c.readWake
		c.mu.Unlock()
		if waitDeadline(dl, c.closedCh, readable, wake, nil) {
			return 0, nil, net.ErrClosed
		}
	}
}

// WriteTo queues p for delivery to the paired endpoint, ignoring addr.
func (c *PacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	msg := datagram{data: append([]byte(nil), p...), from: c.localAddr}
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
		if c.peer.count < queueCap {
			c.peer.queue[(c.peer.head+c.peer.count)%queueCap] = msg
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

func (c *PacketConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.queue = [queueCap]datagram{}
		c.head, c.count = 0, 0
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *PacketConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline, c.writeDeadline = t, t
	notifyChan(&c.readWake)
	notifyChan(&c.writeWake)
	c.mu.Unlock()
	return nil
}

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	notifyChan(&c.readWake)
	c.mu.Unlock()
	return nil
}

func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	notifyChan(&c.writeWake)
	c.mu.Unlock()
	return nil
}
