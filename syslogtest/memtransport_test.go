package syslogtest

import (
	"net"
	"sync"
	"time"
)

// memPacketConn is an in-memory datagram endpoint backed by bubble-local
// channels for deterministic testing/synctest tests.
type memPacketConn struct {
	mu        *sync.Mutex
	localAddr *net.UDPAddr
	peer      *memPacketConn
	closedCh  chan struct{}
	closed    bool
	queue     []memDatagram
	readable  chan struct{}
}

type memDatagram struct {
	data []byte
	from *net.UDPAddr
}

func newMemPacketConnPair() (srv, cli *memPacketConn) {
	mu := &sync.Mutex{}
	newEnd := func(port int) *memPacketConn {
		return &memPacketConn{
			mu:        mu,
			localAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: port},
			closedCh:  make(chan struct{}),
			readable:  make(chan struct{}),
		}
	}
	srv, cli = newEnd(51401), newEnd(51402)
	srv.peer, cli.peer = cli, srv
	return srv, cli
}

func (c *memPacketConn) LocalAddr() net.Addr              { return c.localAddr }
func (c *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		if len(c.queue) > 0 {
			d := c.queue[0]
			c.queue = c.queue[1:]
			c.mu.Unlock()
			return copy(p, d.data), &net.UDPAddr{IP: append(net.IP(nil), d.from.IP...), Port: d.from.Port}, nil
		}
		ch := c.readable
		c.mu.Unlock()

		select {
		case <-c.closedCh:
			return 0, nil, net.ErrClosed
		case <-ch:
		}
	}
}

func (c *memPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.peer.closed {
		return len(p), nil
	}
	c.peer.queue = append(c.peer.queue, memDatagram{
		data: append([]byte(nil), p...),
		from: c.localAddr,
	})
	close(c.peer.readable)
	c.peer.readable = make(chan struct{})
	return len(p), nil
}

func (c *memPacketConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

// memListener is an in-memory net.Listener backed by net.Pipe for
// deterministic testing/synctest stream and TLS tests.
type memListener struct {
	addr   net.Addr
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemListener() *memListener {
	return &memListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 6514},
		accept: make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memListener) Addr() net.Addr { return l.addr }

func (l *memListener) Dial() (net.Conn, error) {
	srvConn, cliConn := net.Pipe()
	select {
	case l.accept <- srvConn:
		return cliConn, nil
	case <-l.closed:
		_ = srvConn.Close()
		_ = cliConn.Close()
		return nil, net.ErrClosed
	}
}
