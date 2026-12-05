package wiretest

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"
)

// ErrDisconnected is returned by FaultPacketConn and FaultConn operations
// after an injected DisconnectAfter or DisconnectAfterBytes threshold closes
// the connection. Calling Close explicitly produces net.ErrClosed instead.
var ErrDisconnected = errors.New("wiretest: disconnected")

var (
	_ net.PacketConn = (*FaultPacketConn)(nil)
	_ net.Conn       = (*FaultConn)(nil)
	_ net.Listener   = (*FaultListener)(nil)
)

// Direction selects which traffic direction a fault applies to.
type Direction uint8

const (
	// DirBoth applies faults to reads and writes. It is the zero value.
	DirBoth Direction = iota
	// DirInbound applies faults only to reads.
	DirInbound
	// DirOutbound applies faults only to writes.
	DirOutbound
)

func (d Direction) valid() bool    { return d <= DirOutbound }
func (d Direction) inbound() bool  { return d == DirBoth || d == DirInbound }
func (d Direction) outbound() bool { return d == DirBoth || d == DirOutbound }

// PacketFault configures deterministic faults for a FaultPacketConn.
type PacketFault struct {
	// Delay is the fixed delay added to each non-dropped datagram. Delay and
	// Jitter block the caller synchronously using bubble-local timers, do not
	// reorder datagrams, and apply once per enabled direction (DirBoth applies
	// to both reads and writes).
	Delay time.Duration

	// Jitter is the uniform random delay in [0, Jitter) added to Delay.
	Jitter time.Duration

	// DropFirst is the number of initial datagrams silently dropped. When
	// Direction is DirBoth, DropFirst applies independently to reads and
	// writes.
	DropFirst int

	// DropRate is the probability in [0, 1] of dropping a datagram after
	// DropFirst.
	DropRate float64

	// TruncateAt truncates datagrams longer than TruncateAt bytes when
	// positive.
	TruncateAt int

	// DisconnectAfter closes the connection after this many delivered
	// datagrams when positive. Subsequent operations return ErrDisconnected.
	// With DirBoth, delivered inbound and outbound datagrams count toward the
	// same total; use DirInbound or DirOutbound for a single-direction cutoff.
	DisconnectAfter int

	// Direction selects which traffic direction this fault affects.
	Direction Direction

	// Seed seeds the deterministic math/rand/v2 PCG generators (separate
	// streams for inbound and outbound).
	Seed uint64
}

// StreamFault configures deterministic faults for a FaultConn or FaultListener.
type StreamFault struct {
	// Delay is the fixed delay added to each read or write chunk. Delay and
	// Jitter block the caller synchronously using bubble-local timers, do not
	// reorder chunks, and apply once per enabled direction (DirBoth applies to
	// both reads and writes).
	Delay time.Duration

	// Jitter is the uniform random delay in [0, Jitter) added to Delay.
	Jitter time.Duration

	// MaxSegment caps each read and write chunk to MaxSegment bytes when
	// positive.
	MaxSegment int

	// DisconnectAfterBytes closes the connection after transferring this many
	// bytes when positive. Subsequent operations return ErrDisconnected. Under
	// concurrent Read and Write with DirBoth, both operations may observe
	// remaining DisconnectAfterBytes simultaneously; use DirInbound or
	// DirOutbound for an exact single-direction byte cutoff.
	DisconnectAfterBytes int64

	// Direction selects which traffic direction this fault affects.
	Direction Direction

	// Seed seeds the deterministic math/rand/v2 PCG generators (separate
	// streams for inbound and outbound).
	Seed uint64
}

func validatePacketFault(f PacketFault) {
	if f.Delay < 0 {
		panic("wiretest: negative Delay")
	}
	if f.Jitter < 0 {
		panic("wiretest: negative Jitter")
	}
	if f.DropFirst < 0 {
		panic("wiretest: negative DropFirst")
	}
	if math.IsNaN(f.DropRate) || f.DropRate < 0 || f.DropRate > 1 {
		panic("wiretest: DropRate must be in [0, 1]")
	}
	if f.TruncateAt < 0 {
		panic("wiretest: negative TruncateAt")
	}
	if f.DisconnectAfter < 0 {
		panic("wiretest: negative DisconnectAfter")
	}
	if !f.Direction.valid() {
		panic("wiretest: invalid Direction")
	}
}

func validateStreamFault(f StreamFault) {
	if f.Delay < 0 {
		panic("wiretest: negative Delay")
	}
	if f.Jitter < 0 {
		panic("wiretest: negative Jitter")
	}
	if f.MaxSegment < 0 {
		panic("wiretest: negative MaxSegment")
	}
	if f.DisconnectAfterBytes < 0 {
		panic("wiretest: negative DisconnectAfterBytes")
	}
	if !f.Direction.valid() {
		panic("wiretest: invalid Direction")
	}
}

func newRNG(seed, stream uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, stream))
}

func nextDelay(rng *rand.Rand, delay, jitter time.Duration) time.Duration {
	if jitter > 0 {
		delay += time.Duration(rng.Int64N(int64(jitter)))
	}
	return delay
}

type gateState uint8

const (
	gateOpen gateState = iota
	gateClosed
	gateDisconnected
)

type faultGate struct {
	mu            sync.Mutex
	state         gateState
	closedCh      chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
	readWake      chan struct{}
	writeWake     chan struct{}
}

func newFaultGate() faultGate {
	return faultGate{
		closedCh:  make(chan struct{}),
		readWake:  make(chan struct{}),
		writeWake: make(chan struct{}),
	}
}

func (g *faultGate) stateErrLocked() error {
	switch g.state {
	case gateClosed:
		return net.ErrClosed
	case gateDisconnected:
		return ErrDisconnected
	default:
		return nil
	}
}

func (g *faultGate) gateErr() error {
	g.mu.Lock()
	err := g.stateErrLocked()
	g.mu.Unlock()
	return err
}

func (g *faultGate) checkLocked(isRead bool) error {
	if err := g.stateErrLocked(); err != nil {
		return err
	}
	dl := g.writeDeadline
	if isRead {
		dl = g.readDeadline
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (g *faultGate) closeLocked() bool {
	wasOpen := g.state == gateOpen
	g.state = gateClosed
	if wasOpen {
		close(g.closedCh)
	}
	return wasOpen
}

func (g *faultGate) disconnectLocked() bool {
	if g.state != gateOpen {
		return false
	}
	g.state = gateDisconnected
	close(g.closedCh)
	return true
}

func (g *faultGate) setDeadline(t time.Time) {
	g.mu.Lock()
	g.readDeadline, g.writeDeadline = t, t
	notifyChan(&g.readWake)
	notifyChan(&g.writeWake)
	g.mu.Unlock()
}

func (g *faultGate) setReadDeadline(t time.Time) {
	g.mu.Lock()
	g.readDeadline = t
	notifyChan(&g.readWake)
	g.mu.Unlock()
}

func (g *faultGate) setWriteDeadline(t time.Time) {
	g.mu.Lock()
	g.writeDeadline = t
	notifyChan(&g.writeWake)
	g.mu.Unlock()
}

func (g *faultGate) waitDelay(d time.Duration, isRead bool) error {
	if d <= 0 {
		return nil
	}
	return g.waitUntil(time.Now().Add(d), isRead)
}

func (g *faultGate) waitUntil(target time.Time, isRead bool) error {
	if target.IsZero() {
		return nil
	}
	for {
		g.mu.Lock()
		if err := g.stateErrLocked(); err != nil {
			g.mu.Unlock()
			return err
		}
		var dl time.Time
		var wake <-chan struct{}
		if isRead {
			dl, wake = g.readDeadline, g.readWake
		} else {
			dl, wake = g.writeDeadline, g.writeWake
		}
		closedCh := g.closedCh
		g.mu.Unlock()

		now := time.Now()
		if !dl.IsZero() && !now.Before(dl) {
			return os.ErrDeadlineExceeded
		}
		if !now.Before(target) {
			return nil
		}
		until := target
		if !dl.IsZero() && dl.Before(until) {
			until = dl
		}
		if waitDeadline(until, closedCh, wake, nil, nil) {
			return g.gateErr()
		}
	}
}

// FaultPacketConn wraps a net.PacketConn with deterministic packet faults.
type FaultPacketConn struct {
	faultGate
	pc         net.PacketConn
	fault      PacketFault
	inRNG      *rand.Rand
	outRNG     *rand.Rand
	inDropped  int
	outDropped int
	delivered  int
	gen        uint64

	hasPending        bool
	pendingData       []byte
	pendingAddr       net.Addr
	pendingTruncateAt int
	deliverAt         time.Time
	pendingGen        uint64
}

// WrapPacketConn returns a FaultPacketConn that applies fault to pc.
func WrapPacketConn(pc net.PacketConn, fault PacketFault) *FaultPacketConn {
	if pc == nil {
		panic("wiretest: WrapPacketConn requires non-nil PacketConn")
	}
	validatePacketFault(fault)
	return &FaultPacketConn{
		faultGate: newFaultGate(),
		pc:        pc,
		fault:     fault,
		inRNG:     newRNG(fault.Seed, 0),
		outRNG:    newRNG(fault.Seed, 1),
	}
}

// SetFault replaces the active fault configuration, re-seeds the PRNGs, and
// resets DropFirst and DisconnectAfter counters. Any inbound datagram already
// buffered from an interrupted delayed read remains intact with its original
// delivery time and does not count against the new fault's counters.
func (f *FaultPacketConn) SetFault(fault PacketFault) {
	validatePacketFault(fault)
	f.mu.Lock()
	f.fault = fault
	f.inRNG = newRNG(fault.Seed, 0)
	f.outRNG = newRNG(fault.Seed, 1)
	f.inDropped = 0
	f.outDropped = 0
	f.delivered = 0
	f.gen++
	f.mu.Unlock()
}

func (f *FaultPacketConn) shouldDropLocked(inbound bool) bool {
	dropped := &f.outDropped
	rng := f.outRNG
	if inbound {
		dropped = &f.inDropped
		rng = f.inRNG
	}
	if *dropped < f.fault.DropFirst {
		*dropped++
		return true
	}
	return f.fault.DropRate > 0 && rng.Float64() < f.fault.DropRate
}

func (f *FaultPacketConn) recordDelivered(gen uint64) {
	f.mu.Lock()
	needClose := false
	if f.gen == gen && f.fault.DisconnectAfter > 0 {
		f.delivered++
		if f.delivered >= f.fault.DisconnectAfter {
			needClose = f.disconnectLocked()
		}
	}
	f.mu.Unlock()
	if needClose {
		_ = f.pc.Close()
	}
}

func (f *FaultPacketConn) deliverPending(p []byte) (int, net.Addr, error, bool) {
	f.mu.Lock()
	if err := f.stateErrLocked(); err != nil {
		f.mu.Unlock()
		return 0, nil, err, true
	}
	if !f.hasPending {
		f.mu.Unlock()
		return 0, nil, nil, false
	}
	data := f.pendingData
	addr := f.pendingAddr
	truncateAt := f.pendingTruncateAt
	gen := f.pendingGen
	f.hasPending = false
	f.pendingData = nil
	f.pendingAddr = nil
	f.pendingTruncateAt = 0
	f.deliverAt = time.Time{}
	f.mu.Unlock()

	if truncateAt > 0 && len(data) > truncateAt {
		data = data[:truncateAt]
	}
	n := copy(p, data)
	f.recordDelivered(gen)
	return n, addr, nil, true
}

func (f *FaultPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		f.mu.Lock()
		if err := f.checkLocked(true); err != nil {
			f.mu.Unlock()
			return 0, nil, err
		}
		if f.hasPending {
			deliverAt := f.deliverAt
			f.mu.Unlock()
			if err := f.waitUntil(deliverAt, true); err != nil {
				return 0, nil, err
			}
			n, addr, err, ok := f.deliverPending(p)
			if !ok {
				continue
			}
			return n, addr, err
		}
		f.mu.Unlock()

		n, addr, err := f.pc.ReadFrom(p)
		if err != nil {
			if gateErr := f.gateErr(); gateErr != nil {
				return 0, nil, gateErr
			}
			return n, addr, err
		}

		f.mu.Lock()
		if gateErr := f.stateErrLocked(); gateErr != nil {
			f.mu.Unlock()
			return 0, nil, gateErr
		}
		if !f.fault.Direction.inbound() {
			f.mu.Unlock()
			return n, addr, nil
		}
		if f.shouldDropLocked(true) {
			f.mu.Unlock()
			continue
		}
		delay := nextDelay(f.inRNG, f.fault.Delay, f.fault.Jitter)
		truncateAt := f.fault.TruncateAt
		gen := f.gen
		if delay > 0 {
			f.hasPending = true
			f.pendingData = append([]byte(nil), p[:n]...)
			f.pendingAddr = addr
			f.pendingTruncateAt = truncateAt
			f.deliverAt = time.Now().Add(delay)
			f.pendingGen = gen
			f.mu.Unlock()
			continue
		}
		f.mu.Unlock()

		if truncateAt > 0 && n > truncateAt {
			n = truncateAt
		}
		f.recordDelivered(gen)
		return n, addr, nil
	}
}

func (f *FaultPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.mu.Lock()
	if err := f.checkLocked(false); err != nil {
		f.mu.Unlock()
		return 0, err
	}
	enabled := f.fault.Direction.outbound()
	var delay time.Duration
	var truncateAt int
	gen := f.gen
	if enabled {
		if f.shouldDropLocked(false) {
			f.mu.Unlock()
			return len(p), nil
		}
		delay = nextDelay(f.outRNG, f.fault.Delay, f.fault.Jitter)
		truncateAt = f.fault.TruncateAt
	}
	f.mu.Unlock()

	if err := f.waitDelay(delay, false); err != nil {
		return 0, err
	}

	payload := p
	truncated := truncateAt > 0 && len(payload) > truncateAt
	if truncated {
		payload = payload[:truncateAt]
	}
	n, err := f.pc.WriteTo(payload, addr)
	if err != nil {
		if gateErr := f.gateErr(); gateErr != nil {
			return 0, gateErr
		}
		return n, err
	}

	if enabled {
		f.recordDelivered(gen)
	}
	if truncated {
		return len(p), nil
	}
	return n, nil
}

func (f *FaultPacketConn) Close() error {
	f.mu.Lock()
	f.closeLocked()
	f.hasPending = false
	f.pendingData = nil
	f.pendingAddr = nil
	f.pendingTruncateAt = 0
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	return f.pc.Close()
}

func (f *FaultPacketConn) LocalAddr() net.Addr { return f.pc.LocalAddr() }

func (f *FaultPacketConn) SetDeadline(t time.Time) error {
	f.setDeadline(t)
	return f.pc.SetDeadline(t)
}

func (f *FaultPacketConn) SetReadDeadline(t time.Time) error {
	f.setReadDeadline(t)
	return f.pc.SetReadDeadline(t)
}

func (f *FaultPacketConn) SetWriteDeadline(t time.Time) error {
	f.setWriteDeadline(t)
	return f.pc.SetWriteDeadline(t)
}

// FaultConn wraps a net.Conn with deterministic stream faults.
type FaultConn struct {
	faultGate
	c           net.Conn
	fault       StreamFault
	inRNG       *rand.Rand
	outRNG      *rand.Rand
	baseStream  uint64
	transferred int64
	gen         uint64

	pending    []byte
	pendingErr error
	deliverAt  time.Time
	pendingGen uint64
}

// WrapConn returns a FaultConn that applies fault to c.
func WrapConn(c net.Conn, fault StreamFault) *FaultConn {
	return wrapConn(c, fault, 0)
}

func wrapConn(c net.Conn, fault StreamFault, baseStream uint64) *FaultConn {
	if c == nil {
		panic("wiretest: WrapConn requires non-nil Conn")
	}
	validateStreamFault(fault)
	return &FaultConn{
		faultGate:  newFaultGate(),
		c:          c,
		fault:      fault,
		inRNG:      newRNG(fault.Seed, baseStream),
		outRNG:     newRNG(fault.Seed, baseStream+1),
		baseStream: baseStream,
	}
}

// SetFault replaces the active fault configuration, re-seeds the PRNGs, and
// resets the transferred byte counter. Any inbound bytes already buffered from
// an interrupted delayed read remain intact with their original delivery time
// and do not count against the new fault's byte budget.
func (f *FaultConn) SetFault(fault StreamFault) {
	validateStreamFault(fault)
	f.mu.Lock()
	f.fault = fault
	f.inRNG = newRNG(fault.Seed, f.baseStream)
	f.outRNG = newRNG(fault.Seed, f.baseStream+1)
	f.transferred = 0
	f.gen++
	f.mu.Unlock()
}

func (f *FaultConn) clampLenLocked(bufLen int) (int, bool) {
	limit := bufLen
	if f.fault.MaxSegment > 0 && limit > f.fault.MaxSegment {
		limit = f.fault.MaxSegment
	}
	if f.fault.DisconnectAfterBytes > 0 {
		rem := f.fault.DisconnectAfterBytes - f.transferred
		if rem <= 0 {
			return 0, true
		}
		if int64(limit) > rem {
			limit = int(rem)
		}
	}
	return limit, false
}

func (f *FaultConn) recordTransferred(gen uint64, n int) {
	f.mu.Lock()
	needClose := false
	if f.gen == gen && f.fault.DisconnectAfterBytes > 0 {
		f.transferred += int64(n)
		if f.transferred >= f.fault.DisconnectAfterBytes {
			needClose = f.disconnectLocked()
		}
	}
	f.mu.Unlock()
	if needClose {
		_ = f.c.Close()
	}
}

func (f *FaultConn) drainPending(b []byte) (int, error, bool) {
	f.mu.Lock()
	if err := f.stateErrLocked(); err != nil {
		f.mu.Unlock()
		return 0, err, true
	}
	if len(f.pending) == 0 && f.pendingErr == nil {
		f.mu.Unlock()
		return 0, nil, false
	}
	f.deliverAt = time.Time{}
	var k int
	var err error
	gen := f.pendingGen
	if len(f.pending) > 0 {
		k = copy(b, f.pending)
		f.pending = f.pending[k:]
		if len(f.pending) == 0 {
			f.pending = nil
		}
	}
	if len(f.pending) == 0 {
		err = f.pendingErr
		f.pendingErr = nil
	}
	f.mu.Unlock()

	if k > 0 {
		f.recordTransferred(gen, k)
	}
	return k, err, true
}

func (f *FaultConn) Read(b []byte) (int, error) {
	for {
		f.mu.Lock()
		if err := f.checkLocked(true); err != nil {
			f.mu.Unlock()
			return 0, err
		}
		if len(f.pending) > 0 || f.pendingErr != nil {
			deliverAt := f.deliverAt
			f.mu.Unlock()
			if err := f.waitUntil(deliverAt, true); err != nil {
				return 0, err
			}
			n, err, ok := f.drainPending(b)
			if !ok {
				continue
			}
			return n, err
		}
		readBuf := b
		if f.fault.Direction.inbound() && len(readBuf) > 0 {
			clamped, exhausted := f.clampLenLocked(len(readBuf))
			if exhausted {
				needClose := f.disconnectLocked()
				f.mu.Unlock()
				if needClose {
					_ = f.c.Close()
				}
				return 0, ErrDisconnected
			}
			readBuf = readBuf[:clamped]
		}
		f.mu.Unlock()

		n, err := f.c.Read(readBuf)
		if n == 0 && err != nil {
			if gateErr := f.gateErr(); gateErr != nil {
				return 0, gateErr
			}
			return 0, err
		}

		f.mu.Lock()
		if gateErr := f.stateErrLocked(); gateErr != nil {
			f.mu.Unlock()
			return 0, gateErr
		}
		enabled := f.fault.Direction.inbound()
		var delay time.Duration
		gen := f.gen
		if enabled && n > 0 {
			delay = nextDelay(f.inRNG, f.fault.Delay, f.fault.Jitter)
		}
		if delay > 0 {
			f.pending = append([]byte(nil), readBuf[:n]...)
			f.pendingErr = err
			f.deliverAt = time.Now().Add(delay)
			f.pendingGen = gen
			f.mu.Unlock()
			continue
		}
		f.mu.Unlock()

		if enabled && n > 0 {
			f.recordTransferred(gen, n)
		}
		return n, err
	}
}

func (f *FaultConn) Write(p []byte) (int, error) {
	totalWritten := 0
	for {
		f.mu.Lock()
		if err := f.checkLocked(false); err != nil {
			f.mu.Unlock()
			return totalWritten, err
		}
		enabled := f.fault.Direction.outbound()
		chunkLen := len(p) - totalWritten
		var delay time.Duration
		gen := f.gen
		if enabled && chunkLen > 0 {
			clamped, exhausted := f.clampLenLocked(chunkLen)
			if exhausted {
				needClose := f.disconnectLocked()
				f.mu.Unlock()
				if needClose {
					_ = f.c.Close()
				}
				return totalWritten, ErrDisconnected
			}
			chunkLen = clamped
			delay = nextDelay(f.outRNG, f.fault.Delay, f.fault.Jitter)
		}
		f.mu.Unlock()

		if err := f.waitDelay(delay, false); err != nil {
			return totalWritten, err
		}

		n, err := f.c.Write(p[totalWritten : totalWritten+chunkLen])
		totalWritten += n
		if enabled && n > 0 {
			f.recordTransferred(gen, n)
		}
		if err != nil {
			if gateErr := f.gateErr(); gateErr != nil {
				return totalWritten, gateErr
			}
			return totalWritten, err
		}
		if totalWritten >= len(p) {
			return totalWritten, nil
		}
	}
}

func (f *FaultConn) Close() error {
	f.mu.Lock()
	f.closeLocked()
	f.pending = nil
	f.pendingErr = nil
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	return f.c.Close()
}

func (f *FaultConn) LocalAddr() net.Addr  { return f.c.LocalAddr() }
func (f *FaultConn) RemoteAddr() net.Addr { return f.c.RemoteAddr() }

func (f *FaultConn) SetDeadline(t time.Time) error {
	f.setDeadline(t)
	return f.c.SetDeadline(t)
}

func (f *FaultConn) SetReadDeadline(t time.Time) error {
	f.setReadDeadline(t)
	return f.c.SetReadDeadline(t)
}

func (f *FaultConn) SetWriteDeadline(t time.Time) error {
	f.setWriteDeadline(t)
	return f.c.SetWriteDeadline(t)
}

type contextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// FaultListener wraps a net.Listener and wraps each accepted net.Conn in a
// FaultConn with an independent byte counter and per-connection PCG streams
// derived from Seed and the connection sequence number.
type FaultListener struct {
	ln      net.Listener
	mu      sync.Mutex
	fault   StreamFault
	connSeq uint64
}

// WrapListener returns a FaultListener that applies fault to connections
// accepted from ln.
func WrapListener(ln net.Listener, fault StreamFault) *FaultListener {
	if ln == nil {
		panic("wiretest: WrapListener requires non-nil Listener")
	}
	validateStreamFault(fault)
	return &FaultListener{ln: ln, fault: fault}
}

// SetFault replaces the fault configuration applied to future accepted
// connections.
func (l *FaultListener) SetFault(fault StreamFault) {
	validateStreamFault(fault)
	l.mu.Lock()
	l.fault = fault
	l.mu.Unlock()
}

// DialContext forwards to the underlying listener's DialContext method if it
// implements one, such as PipeListener. The returned client-side connection is
// unwrapped; faults apply to the server-side connection returned by Accept. If
// the underlying listener does not implement DialContext, DialContext returns
// an error wrapping errors.ErrUnsupported.
func (l *FaultListener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d, ok := l.ln.(contextDialer)
	if !ok {
		return nil, fmt.Errorf("wiretest: underlying listener does not support DialContext: %w", errors.ErrUnsupported)
	}
	return d.DialContext(ctx, network, address)
}

func (l *FaultListener) Accept() (net.Conn, error) {
	c, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	fault := l.fault
	baseStream := l.connSeq * 2
	l.connSeq++
	l.mu.Unlock()
	return wrapConn(c, fault, baseStream), nil
}

func (l *FaultListener) Close() error   { return l.ln.Close() }
func (l *FaultListener) Addr() net.Addr { return l.ln.Addr() }
