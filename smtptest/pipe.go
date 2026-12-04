package smtptest

import (
	"context"
	"net"
	"sync"
)

// PipeListener is an in-memory net.Listener whose connections are net.Pipe
// pairs. Accept and DialContext block only on channels, so they are durably
// blocking inside a testing/synctest bubble and let the bubble's fake clock
// advance. Create the listener inside the bubble that uses it.
//
// Assign a PipeListener to Server.Listener before Start or StartTLS, and pass
// its DialContext to the client as the dial function. Server.Addr then reads
// "localhost:0", a placeholder for clients that require an address.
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

// Accept waits for a DialContext call and returns the server end of its
// pipe. After Close it returns net.ErrClosed.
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
// ignoring network and address. The connection is always raw: for implicit
// TLS the client performs the handshake, for example with tls.Client. It
// returns net.ErrClosed after Close, or ctx.Err() if ctx ends before Accept
// takes the connection. Canceling ctx after DialContext returns does not
// affect the connection.
func (l *PipeListener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	srvConn, cliConn := net.Pipe()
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

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "localhost:0" }
