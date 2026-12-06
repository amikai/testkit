package netconftest

import (
	"net"
	"sync"
)

// queuedConn makes Write non-blocking by handing bytes to a flusher
// goroutine. Both SSH peers send their version line and KEXINIT before
// reading, so over an unbuffered transport such as net.Pipe (and
// wiretest.PipeListener) two blocking writers deadlock. Queueing the
// server side breaks the cycle for any client.
type queuedConn struct {
	net.Conn

	mu      sync.Mutex
	pending []byte
	err     error

	wake      chan struct{} // capacity 1
	done      chan struct{}
	closeOnce sync.Once
}

func newQueuedConn(c net.Conn) *queuedConn {
	return &queuedConn{Conn: c, wake: make(chan struct{}, 1), done: make(chan struct{})}
}

func (c *queuedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return 0, err
	}
	c.pending = append(c.pending, p...)
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return len(p), nil
}

// flush runs until Close or the first write error.
func (c *queuedConn) flush() {
	for {
		select {
		case <-c.wake:
		case <-c.done:
			return
		}
		c.mu.Lock()
		b := c.pending
		c.pending = nil
		c.mu.Unlock()
		if len(b) == 0 {
			continue
		}
		if _, err := c.Conn.Write(b); err != nil {
			c.mu.Lock()
			c.err = err
			c.mu.Unlock()
			// A transport that cannot write is dead; closing it wakes the
			// SSH reader so every session on it ends and releases its locks.
			_ = c.Conn.Close()
			return
		}
	}
}

func (c *queuedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		err = c.Conn.Close()
	})
	return err
}
