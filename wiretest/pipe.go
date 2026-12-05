package wiretest

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

var _ net.Listener = (*PipeListener)(nil)

// PipeListener is an in-memory net.Listener whose connections are unbuffered
// net.Pipe pairs. Accept and DialContext block only on channels, so they are
// durably blocking inside a testing/synctest bubble and let the bubble's fake
// clock advance. Create the listener inside the bubble that uses it.
//
// Because net.Pipe is unbuffered, writes synchronize directly with peer reads.
// When combined with FaultConn or FaultListener using StreamFault.MaxSegment,
// peers must read and write concurrently; a synchronous echo or write-before-
// read peer will deadlock.
type PipeListener struct {
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

// NewPipeListener returns an open PipeListener.
func NewPipeListener() *PipeListener {
	return &PipeListener{
		accept: make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

// Accept waits for a DialContext call and returns the server end of its pipe.
// After Close it returns net.ErrClosed.
func (l *PipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close stops the listener and unblocks pending Accept and DialContext calls
// with net.ErrClosed. Connections already accepted stay open. Close is
// idempotent.
func (l *PipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

// Addr returns a fixed address with network "pipe" and string "localhost:0".
func (l *PipeListener) Addr() net.Addr { return pipeAddr{} }

// DialContext waits for Accept and returns the client end of a new pipe,
// ignoring network and address. The connection is always raw, so TLS clients
// perform their own handshake. It returns net.ErrClosed after Close, or
// ctx.Err() if ctx ends before Accept takes the connection. Canceling ctx
// after DialContext returns does not affect the connection. Inside a
// testing/synctest bubble, if ctx.Done() is non-nil, the cancellation channel
// must have been created inside the same bubble (deriving via context.WithValue
// from a parent created outside the bubble still inherits the parent's Done
// channel); context.Background and context.TODO remain safe.
func (l *PipeListener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rawSrv, rawCli := net.Pipe()
	srvConn := newPipeConn(rawSrv)
	cliConn := newPipeConn(rawCli)
	srvConn.peerClosed = cliConn.gate.closedCh
	cliConn.peerClosed = srvConn.gate.closedCh
	var err error
	select {
	case l.accept <- srvConn:
		return cliConn, nil
	case <-l.closed:
		err = net.ErrClosed
	case <-ctx.Done():
		err = ctx.Err()
	}
	_ = srvConn.Close()
	_ = cliConn.Close()
	return nil, err
}

type pipeConn struct {
	net.Conn
	gate       faultGate
	peerClosed <-chan struct{}
}

func newPipeConn(c net.Conn) *pipeConn {
	return &pipeConn{
		Conn: c,
		gate: newFaultGate(),
	}
}

func (c *pipeConn) Write(p []byte) (int, error) {
	release, err := c.gate.acquireTurn(false, c.peerClosed, io.ErrClosedPipe)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, &net.OpError{Op: "write", Net: "pipe", Err: err}
		}
		return 0, err
	}
	defer release()

	return c.Conn.Write(p)
}

func (c *pipeConn) Close() error {
	c.gate.mu.Lock()
	c.gate.closeLocked()
	c.gate.mu.Unlock()
	return c.Conn.Close()
}

func (c *pipeConn) SetDeadline(t time.Time) error {
	return c.gate.setDeadline(t, c.Conn.SetDeadline)
}

func (c *pipeConn) SetReadDeadline(t time.Time) error {
	return c.gate.setReadDeadline(t, c.Conn.SetReadDeadline)
}

func (c *pipeConn) SetWriteDeadline(t time.Time) error {
	return c.gate.setWriteDeadline(t, c.Conn.SetWriteDeadline)
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "localhost:0" }
