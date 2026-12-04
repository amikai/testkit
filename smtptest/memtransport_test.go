package smtptest_test

import (
	"net"
	"sync"
)

type memListener struct {
	addr   net.Addr
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemListener() *memListener {
	return &memListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 2525},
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
