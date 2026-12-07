package wiretest

import (
	"bytes"
	"context"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultPipeBufferSize is the default per-direction read buffer capacity in
// bytes for connections created by NewPipePair and NewPipeListener.
const DefaultPipeBufferSize = 64 << 10

type pipeStreamConn interface {
	net.Conn
	CloseRead() error
	CloseWrite() error
	SetReadBufferSize(int) error
}

var (
	_ net.Listener   = (*PipeListener)(nil)
	_ pipeStreamConn = (*PipeConn)(nil)
	_ pipeStreamConn = (*FaultConn)(nil)
)

func normalizeBufferSize(size int) int {
	if size < 0 {
		return math.MaxInt
	}
	return size
}

// PipeListener is an in-memory net.Listener whose Accept and DialContext
// methods pair callers over buffered, full-duplex PipeConn streams. Accept and
// DialContext block only on channels, so they are durably blocking inside a
// testing/synctest bubble and let the bubble's fake clock advance. Create the
// listener inside the bubble that uses it.
type PipeListener struct {
	accept  chan net.Conn
	closed  chan struct{}
	once    sync.Once
	bufSize atomic.Int64
}

// NewPipeListener returns an open PipeListener whose connections start with
// DefaultPipeBufferSize read buffers.
func NewPipeListener() *PipeListener {
	l := &PipeListener{
		accept: make(chan net.Conn),
		closed: make(chan struct{}),
	}
	l.bufSize.Store(int64(DefaultPipeBufferSize))
	return l
}

// SetReadBufferSize sets the initial read buffer size applied to connections
// created by subsequent DialContext calls. A negative size removes the buffer
// limit; zero blocks non-empty peer writes until PipeConn.SetReadBufferSize
// increases the limit.
func (l *PipeListener) SetReadBufferSize(size int) {
	l.bufSize.Store(int64(normalizeBufferSize(size)))
}

// Accept waits for a DialContext call and returns the server end (*PipeConn)
// of the paired stream. After Close it returns net.ErrClosed.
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

// DialContext waits for Accept and returns the client end (*PipeConn) of a new
// buffered stream, ignoring network and address. The connection is always raw,
// so TLS clients perform their own handshake. It returns net.ErrClosed after
// Close, or ctx.Err() if ctx ends before Accept takes the connection.
// Canceling ctx after DialContext returns does not affect the connection.
// Inside a testing/synctest bubble, if ctx.Done() is non-nil, the cancellation
// channel must have been created inside the same bubble (deriving via
// context.WithValue from a parent created outside the bubble still inherits
// the parent's Done channel); context.Background and context.TODO remain safe.
func (l *PipeListener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	srvConn, cliConn := newPipePair(int(l.bufSize.Load()))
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

// NewPipePair returns a connected pair of buffered in-memory stream
// connections initialized with DefaultPipeBufferSize read buffers.
func NewPipePair() (srv, cli *PipeConn) {
	return newPipePair(DefaultPipeBufferSize)
}

func newPipePair(bufSize int) (srv, cli *PipeConn) {
	size := normalizeBufferSize(bufSize)
	hSrvToCli := newPipeHalf(size)
	hCliToSrv := newPipeHalf(size)
	srv = &PipeConn{r: hCliToSrv, w: hSrvToCli, dlTurn: make(chan struct{}, 1)}
	cli = &PipeConn{r: hSrvToCli, w: hCliToSrv, dlTurn: make(chan struct{}, 1)}
	return srv, cli
}

// PipeConn is a buffered, full-duplex in-memory net.Conn supporting TCP
// half-close semantics (CloseRead and CloseWrite) and dynamic read-buffer
// backpressure. Concurrent Read and Write calls execute independently on
// opposite halves; concurrent calls in the same direction serialize in FIFO
// order via bubble-safe turn queues, and blocking waits use bubble-local
// channels and timers so they remain durably blocking under testing/synctest.
type PipeConn struct {
	r, w   *pipeHalf
	dlTurn chan struct{}
}

// Read reads from the connection's inbound half, draining any buffered bytes
// written before peer CloseWrite or Close before returning io.EOF. Error
// checks prioritize local read close (net.ErrClosed), then an expired read
// deadline (os.ErrDeadlineExceeded, even if unread data or peer close is
// present), before reading buffered data or returning io.EOF.
func (c *PipeConn) Read(b []byte) (int, error) {
	n, err := c.r.read(b)
	if err != nil && err != io.EOF {
		return n, &net.OpError{Op: "read", Net: "pipe", Source: pipeAddr{}, Addr: pipeAddr{}, Err: err}
	}
	return n, err
}

// Write writes p to the peer's inbound half, blocking when the peer's read
// buffer is full until space is drained, buffer size grows, a deadline expires,
// or either side closes. Error checks prioritize local write close
// (net.ErrClosed), then peer read close (io.ErrClosedPipe), then an expired
// write deadline (os.ErrDeadlineExceeded); zero-length writes still pass
// through the write turn queue and observe closed and deadline errors.
func (c *PipeConn) Write(p []byte) (int, error) {
	n, err := c.w.write(p)
	if err != nil {
		return n, &net.OpError{Op: "write", Net: "pipe", Source: pipeAddr{}, Addr: pipeAddr{}, Err: err}
	}
	return n, nil
}

// CloseRead shuts down the reading side of the connection, discards unread
// buffered bytes, wakes blocked local readers with net.ErrClosed, and wakes
// blocked peer writers with io.ErrClosedPipe. CloseRead is idempotent.
func (c *PipeConn) CloseRead() error {
	c.r.closeRead()
	return nil
}

// CloseWrite shuts down the writing side of the connection without discarding
// already-buffered peer reads, waking local writers with net.ErrClosed and
// allowing the peer to drain buffered data before observing io.EOF. CloseWrite
// is idempotent.
func (c *PipeConn) CloseWrite() error {
	c.w.closeWrite()
	return nil
}

// Close shuts down both halves of the connection, discarding unread local
// inbound bytes while preserving already-delivered outbound bytes for the peer
// to drain before io.EOF. Close is idempotent and always returns nil.
func (c *PipeConn) Close() error {
	c.r.closeRead()
	c.w.closeWrite()
	return nil
}

func (c *PipeConn) LocalAddr() net.Addr  { return pipeAddr{} }
func (c *PipeConn) RemoteAddr() net.Addr { return pipeAddr{} }

// SetDeadline sets both the read and write deadlines atomically with respect
// to concurrent deadline setters on this connection. It returns nil even after
// Close.
func (c *PipeConn) SetDeadline(t time.Time) error {
	c.dlTurn <- struct{}{}
	defer func() { <-c.dlTurn }()
	c.r.setReadDeadline(t)
	c.w.setWriteDeadline(t)
	return nil
}

// SetReadDeadline sets the deadline for future and pending Read calls. It
// returns nil even after Close.
func (c *PipeConn) SetReadDeadline(t time.Time) error {
	c.dlTurn <- struct{}{}
	defer func() { <-c.dlTurn }()
	c.r.setReadDeadline(t)
	return nil
}

// SetWriteDeadline sets the deadline for future and pending Write calls. It
// returns nil even after Close.
func (c *PipeConn) SetWriteDeadline(t time.Time) error {
	c.dlTurn <- struct{}{}
	defer func() { <-c.dlTurn }()
	c.w.setWriteDeadline(t)
	return nil
}

// SetReadBufferSize dynamically adjusts the inbound read buffer capacity in
// bytes. Negative values remove the limit; zero blocks peer writes until
// increased. Shrinking preserves already-buffered unread bytes and applies
// backpressure until drained below size; growing wakes blocked peer writers.
// SetReadBufferSize always returns nil.
func (c *PipeConn) SetReadBufferSize(size int) error {
	c.r.setBufferSize(normalizeBufferSize(size))
	return nil
}

type pipeHalf struct {
	mu            sync.Mutex
	buf           bytes.Buffer
	bufMax        int
	readClosed    bool
	writeClosed   bool
	readClosedCh  chan struct{}
	writeClosedCh chan struct{}
	readable      chan struct{}
	writable      chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
	readWake      chan struct{}
	writeWake     chan struct{}
	readQueue     turnQueue
	writeQueue    turnQueue
}

func newPipeHalf(bufMax int) *pipeHalf {
	return &pipeHalf{
		bufMax:        bufMax,
		readClosedCh:  make(chan struct{}),
		writeClosedCh: make(chan struct{}),
		readable:      make(chan struct{}),
		writable:      make(chan struct{}),
		readWake:      make(chan struct{}),
		writeWake:     make(chan struct{}),
	}
}

func (h *pipeHalf) localReadErrLocked() error {
	if h.readClosed {
		return net.ErrClosed
	}
	if !h.readDeadline.IsZero() && !time.Now().Before(h.readDeadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (h *pipeHalf) writeErrLocked() error {
	if h.writeClosed {
		return net.ErrClosed
	}
	if h.readClosed {
		return io.ErrClosedPipe
	}
	if !h.writeDeadline.IsZero() && !time.Now().Before(h.writeDeadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (h *pipeHalf) releaseTurn(q *turnQueue) {
	h.mu.Lock()
	q.releaseLocked()
	h.mu.Unlock()
}

func (h *pipeHalf) acquireTurn(isRead bool) (func(), error) {
	var (
		q      *turnQueue
		check  func() error
		abort1 <-chan struct{}
		abort2 <-chan struct{}
	)
	if isRead {
		q = &h.readQueue
		check = h.localReadErrLocked
		abort1 = h.readClosedCh
	} else {
		q = &h.writeQueue
		check = h.writeErrLocked
		abort1 = h.writeClosedCh
		abort2 = h.readClosedCh
	}

	h.mu.Lock()
	if err := check(); err != nil {
		h.mu.Unlock()
		return nil, err
	}
	if !q.held {
		q.held = true
		h.mu.Unlock()
		return func() { h.releaseTurn(q) }, nil
	}
	w := &turnWaiter{grant: make(chan struct{})}
	q.waiters = append(q.waiters, w)
	h.mu.Unlock()

	for {
		h.mu.Lock()
		if err := check(); err != nil {
			q.cancelOrReleaseLocked(w)
			h.mu.Unlock()
			return nil, err
		}
		dl, wake := h.writeDeadline, h.writeWake
		if isRead {
			dl, wake = h.readDeadline, h.readWake
		}
		h.mu.Unlock()

		var timerC <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				continue
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}

		granted := false
		select {
		case <-w.grant:
			granted = true
		case <-abort1:
		case <-abort2:
		case <-wake:
		case <-timerC:
		}
		if timer != nil {
			timer.Stop()
		}
		if !granted {
			continue
		}

		h.mu.Lock()
		if err := check(); err != nil {
			q.releaseLocked()
			h.mu.Unlock()
			return nil, err
		}
		h.mu.Unlock()
		return func() { h.releaseTurn(q) }, nil
	}
}

func (h *pipeHalf) read(b []byte) (int, error) {
	release, err := h.acquireTurn(true)
	if err != nil {
		return 0, err
	}
	defer release()

	for {
		h.mu.Lock()
		if err := h.localReadErrLocked(); err != nil {
			h.mu.Unlock()
			return 0, err
		}
		if h.buf.Len() > 0 {
			n, _ := h.buf.Read(b)
			if n > 0 && h.buf.Len() < h.bufMax {
				notifyChan(&h.writable)
			}
			h.mu.Unlock()
			return n, nil
		}
		if h.writeClosed {
			h.mu.Unlock()
			return 0, io.EOF
		}
		dl, readable, wake := h.readDeadline, h.readable, h.readWake
		h.mu.Unlock()

		waitDeadline(dl, h.readClosedCh, h.writeClosedCh, readable, wake)
	}
}

func (h *pipeHalf) write(p []byte) (int, error) {
	release, err := h.acquireTurn(false)
	if err != nil {
		return 0, err
	}
	defer release()

	total := 0
	for {
		h.mu.Lock()
		if err := h.writeErrLocked(); err != nil {
			h.mu.Unlock()
			return total, err
		}
		if total == len(p) {
			h.mu.Unlock()
			return total, nil
		}
		if avail := h.bufMax - h.buf.Len(); avail > 0 {
			chunk := min(avail, len(p)-total)
			n, _ := h.buf.Write(p[total : total+chunk])
			total += n
			notifyChan(&h.readable)
			if total == len(p) {
				h.mu.Unlock()
				return total, nil
			}
		}
		dl, writable, wake := h.writeDeadline, h.writable, h.writeWake
		h.mu.Unlock()

		waitDeadline(dl, h.writeClosedCh, h.readClosedCh, writable, wake)
	}
}

func (h *pipeHalf) closeRead() {
	h.mu.Lock()
	if !h.readClosed {
		h.readClosed = true
		h.buf = bytes.Buffer{}
		close(h.readClosedCh)
	}
	h.mu.Unlock()
}

func (h *pipeHalf) closeWrite() {
	h.mu.Lock()
	if !h.writeClosed {
		h.writeClosed = true
		close(h.writeClosedCh)
	}
	h.mu.Unlock()
}

func (h *pipeHalf) setBufferSize(size int) {
	h.mu.Lock()
	h.bufMax = size
	if h.buf.Len() < h.bufMax {
		notifyChan(&h.writable)
	}
	h.mu.Unlock()
}

func (h *pipeHalf) setReadDeadline(t time.Time) {
	h.mu.Lock()
	h.readDeadline = t
	notifyChan(&h.readWake)
	h.mu.Unlock()
}

func (h *pipeHalf) setWriteDeadline(t time.Time) {
	h.mu.Lock()
	h.writeDeadline = t
	notifyChan(&h.writeWake)
	h.mu.Unlock()
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "localhost:0" }
