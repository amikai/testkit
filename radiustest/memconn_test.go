package radiustest

import (
	"net"
	"os"
	"sync"
	"time"
)

const memConnCap = 64

type memDatagram struct {
	data []byte
	from *net.UDPAddr
}

// memConn is an in-memory datagram connection backed by bubble-local channels
// and timers for deterministic testing/synctest tests in this package.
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
	srv, cli = newEnd(18121), newEnd(18122)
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
