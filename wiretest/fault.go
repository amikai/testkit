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
	// same total, and concurrent ReadFrom and WriteTo calls may both complete
	// before disconnect triggers; use DirInbound or DirOutbound for an exact
	// single-direction cutoff.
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
	// positive. Over an unbuffered transport such as net.Pipe, peers must read
	// and write concurrently when MaxSegment is set; buffered transports such
	// as PipeListener accept up to their read buffer size before blocking.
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
	if f.Jitter > 0 && f.Delay > math.MaxInt64-(f.Jitter-1) {
		panic("wiretest: Delay + Jitter overflows time.Duration")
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
	if f.Jitter > 0 && f.Delay > math.MaxInt64-(f.Jitter-1) {
		panic("wiretest: Delay + Jitter overflows time.Duration")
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

type onceClose struct {
	mu      sync.Mutex
	started bool
	done    chan struct{}
	err     error
}

func newOnceClose() onceClose {
	return onceClose{done: make(chan struct{})}
}

func (o *onceClose) Do(fn func() error) error {
	o.mu.Lock()
	if !o.started {
		o.started = true
		o.mu.Unlock()
		defer close(o.done)
		o.err = fn()
		return o.err
	}
	o.mu.Unlock()
	<-o.done
	return o.err
}

type turnWaiter struct {
	grant chan struct{}
}

type turnQueue struct {
	held    bool
	waiters []*turnWaiter
}

func (q *turnQueue) releaseLocked() {
	if len(q.waiters) > 0 {
		next := q.waiters[0]
		copy(q.waiters, q.waiters[1:])
		q.waiters[len(q.waiters)-1] = nil
		q.waiters = q.waiters[:len(q.waiters)-1]
		close(next.grant)
		return
	}
	q.held = false
}

func (q *turnQueue) cancelOrReleaseLocked(w *turnWaiter) {
	for i, cur := range q.waiters {
		if cur == w {
			copy(q.waiters[i:], q.waiters[i+1:])
			q.waiters[len(q.waiters)-1] = nil
			q.waiters = q.waiters[:len(q.waiters)-1]
			return
		}
	}
	// Already popped and granted while we were locking; pass the turn on.
	select {
	case <-w.grant:
		q.releaseLocked()
	default:
	}
}

type faultGate struct {
	dlTurn        chan struct{}
	mu            sync.Mutex
	state         gateState
	closedCh      chan struct{}
	readClosed    bool
	writeClosed   bool
	readClosedCh  chan struct{}
	writeClosedCh chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
	readWake      chan struct{}
	writeWake     chan struct{}
	readQueue     turnQueue
	writeQueue    turnQueue
}

func newFaultGate() faultGate {
	return faultGate{
		dlTurn:        make(chan struct{}, 1),
		closedCh:      make(chan struct{}),
		readClosedCh:  make(chan struct{}),
		writeClosedCh: make(chan struct{}),
		readWake:      make(chan struct{}),
		writeWake:     make(chan struct{}),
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

func (g *faultGate) dirStateErrLocked(isRead bool) error {
	if err := g.stateErrLocked(); err != nil {
		return err
	}
	if isRead && g.readClosed || !isRead && g.writeClosed {
		return net.ErrClosed
	}
	return nil
}

func (g *faultGate) gateErr() error {
	g.mu.Lock()
	err := g.stateErrLocked()
	g.mu.Unlock()
	return err
}

func (g *faultGate) dirErr(isRead bool) error {
	g.mu.Lock()
	err := g.dirStateErrLocked(isRead)
	g.mu.Unlock()
	return err
}

func (g *faultGate) dirClosedChLocked(isRead bool) <-chan struct{} {
	if isRead {
		return g.readClosedCh
	}
	return g.writeClosedCh
}

func (g *faultGate) checkLocked(isRead bool) error {
	if err := g.dirStateErrLocked(isRead); err != nil {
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

func (g *faultGate) closeReadLocked() {
	if !g.readClosed {
		g.readClosed = true
		close(g.readClosedCh)
	}
}

func (g *faultGate) closeWriteLocked() {
	if !g.writeClosed {
		g.writeClosed = true
		close(g.writeClosedCh)
	}
}

func (g *faultGate) closeLocked() {
	if g.state == gateOpen {
		close(g.closedCh)
	}
	g.state = gateClosed
	g.closeReadLocked()
	g.closeWriteLocked()
}

func (g *faultGate) disconnectLocked() bool {
	if g.state != gateOpen {
		return false
	}
	g.state = gateDisconnected
	close(g.closedCh)
	return true
}

func (g *faultGate) deadlineLocked(isRead bool) (time.Time, <-chan struct{}) {
	if isRead {
		return g.readDeadline, g.readWake
	}
	return g.writeDeadline, g.writeWake
}

func (g *faultGate) turnQueue(isRead bool) *turnQueue {
	if isRead {
		return &g.readQueue
	}
	return &g.writeQueue
}

func (g *faultGate) releaseTurn(q *turnQueue) {
	g.mu.Lock()
	q.releaseLocked()
	g.mu.Unlock()
}

func (g *faultGate) acquireTurn(isRead bool) (func(), error) {
	q := g.turnQueue(isRead)
	g.mu.Lock()
	if err := g.checkLocked(isRead); err != nil {
		g.mu.Unlock()
		return nil, err
	}
	if !q.held {
		q.held = true
		g.mu.Unlock()
		return func() { g.releaseTurn(q) }, nil
	}
	w := &turnWaiter{grant: make(chan struct{})}
	q.waiters = append(q.waiters, w)
	g.mu.Unlock()

	for {
		g.mu.Lock()
		if err := g.checkLocked(isRead); err != nil {
			q.cancelOrReleaseLocked(w)
			g.mu.Unlock()
			return nil, err
		}
		dl, wake := g.deadlineLocked(isRead)
		closedCh := g.closedCh
		dirClosedCh := g.dirClosedChLocked(isRead)
		g.mu.Unlock()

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
		case <-closedCh:
		case <-dirClosedCh:
		case <-wake:
		case <-timerC:
		}
		if timer != nil {
			timer.Stop()
		}
		if !granted {
			continue
		}

		g.mu.Lock()
		if err := g.checkLocked(isRead); err != nil {
			q.releaseLocked()
			g.mu.Unlock()
			return nil, err
		}
		g.mu.Unlock()
		return func() { g.releaseTurn(q) }, nil
	}
}

func (g *faultGate) setDeadline(t time.Time, fn func(time.Time) error) error {
	g.dlTurn <- struct{}{}
	defer func() { <-g.dlTurn }()
	if err := fn(t); err != nil {
		return err
	}
	g.mu.Lock()
	g.readDeadline, g.writeDeadline = t, t
	notifyChan(&g.readWake)
	notifyChan(&g.writeWake)
	g.mu.Unlock()
	return nil
}

func (g *faultGate) setReadDeadline(t time.Time, fn func(time.Time) error) error {
	g.dlTurn <- struct{}{}
	defer func() { <-g.dlTurn }()
	if err := fn(t); err != nil {
		return err
	}
	g.mu.Lock()
	g.readDeadline = t
	notifyChan(&g.readWake)
	g.mu.Unlock()
	return nil
}

func (g *faultGate) setWriteDeadline(t time.Time, fn func(time.Time) error) error {
	g.dlTurn <- struct{}{}
	defer func() { <-g.dlTurn }()
	if err := fn(t); err != nil {
		return err
	}
	g.mu.Lock()
	g.writeDeadline = t
	notifyChan(&g.writeWake)
	g.mu.Unlock()
	return nil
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
		if err := g.dirStateErrLocked(isRead); err != nil {
			g.mu.Unlock()
			return err
		}
		dl, wake := g.deadlineLocked(isRead)
		closedCh := g.closedCh
		dirClosedCh := g.dirClosedChLocked(isRead)
		now := time.Now()
		if !dl.IsZero() && !now.Before(dl) {
			g.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		if !now.Before(target) {
			g.mu.Unlock()
			return nil
		}
		g.mu.Unlock()

		until := target
		if !dl.IsZero() && dl.Before(until) {
			until = dl
		}
		if waitDeadline(until, closedCh, dirClosedCh, wake, nil) {
			return g.dirErr(isRead)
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
	closer     onceClose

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
		closer:    newOnceClose(),
	}
}

// SetFault replaces the active fault configuration, re-seeds the PRNGs, and
// resets DropFirst and DisconnectAfter counters. SetFault does not wake an
// active delay wait; an in-flight WriteTo finishes its current delay and then
// re-evaluates the new fault before sending. Any inbound datagram already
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

func (f *FaultPacketConn) closeUnderlying() error {
	return f.closer.Do(f.pc.Close)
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
		_ = f.closeUnderlying()
	}
}

func (f *FaultPacketConn) deliverPending(p []byte) (int, net.Addr, error) {
	f.mu.Lock()
	if err := f.stateErrLocked(); err != nil {
		f.mu.Unlock()
		return 0, nil, err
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
	return n, addr, nil
}

// ReadFrom reads a datagram with inbound faults applied. Concurrent ReadFrom
// calls are serialized in FIFO order with a bubble-safe turn queue. If an
// inbound delay is interrupted by a read deadline, the bytes already read into
// p are retained for a later ReadFrom; any truncation caused by a caller buffer
// smaller than the datagram cannot be undone on retry.
func (f *FaultPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	release, err := f.acquireTurn(true)
	if err != nil {
		return 0, nil, err
	}
	defer release()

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
			return f.deliverPending(p)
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
			if truncateAt > 0 && n > truncateAt {
				clear(p[truncateAt:n])
			}
			continue
		}
		f.mu.Unlock()

		if truncateAt > 0 && n > truncateAt {
			clear(p[truncateAt:n])
			n = truncateAt
		}
		f.recordDelivered(gen)
		return n, addr, nil
	}
}

// WriteTo writes a datagram with outbound faults applied. Concurrent WriteTo
// calls are serialized in FIFO order with a bubble-safe turn queue.
func (f *FaultPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	release, err := f.acquireTurn(false)
	if err != nil {
		return 0, err
	}
	defer release()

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

	if delay > 0 {
		if err := f.waitDelay(delay, false); err != nil {
			return 0, err
		}
		f.mu.Lock()
		if err := f.checkLocked(false); err != nil {
			f.mu.Unlock()
			return 0, err
		}
		if f.gen != gen {
			gen = f.gen
			enabled = f.fault.Direction.outbound()
			truncateAt = 0
			if enabled {
				if f.shouldDropLocked(false) {
					f.mu.Unlock()
					return len(p), nil
				}
				truncateAt = f.fault.TruncateAt
			}
		}
		f.mu.Unlock()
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

// Close closes the underlying PacketConn at most once and unblocks pending
// operations with net.ErrClosed. Close is safe to call concurrently and returns
// the cached result of the underlying Close call, including when an injected
// DisconnectAfter closed it earlier.
func (f *FaultPacketConn) Close() error {
	f.mu.Lock()
	f.closeLocked()
	f.hasPending = false
	f.pendingData = nil
	f.pendingAddr = nil
	f.pendingTruncateAt = 0
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	return f.closeUnderlying()
}

func (f *FaultPacketConn) LocalAddr() net.Addr { return f.pc.LocalAddr() }

func (f *FaultPacketConn) SetDeadline(t time.Time) error {
	return f.setDeadline(t, f.pc.SetDeadline)
}

func (f *FaultPacketConn) SetReadDeadline(t time.Time) error {
	return f.setReadDeadline(t, f.pc.SetReadDeadline)
}

func (f *FaultPacketConn) SetWriteDeadline(t time.Time) error {
	return f.setWriteDeadline(t, f.pc.SetWriteDeadline)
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
	closer      onceClose

	seg       []byte
	segErr    error
	deliverAt time.Time
	segGen    uint64

	rawBuf []byte
	rawErr error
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
		closer:     newOnceClose(),
	}
}

// SetFault replaces the active fault configuration, re-seeds the PRNGs, and
// resets the transferred byte counter. SetFault does not wake an active delay
// wait. An in-flight Write finishes its current delay and re-evaluates the new
// fault before writing; an in-flight Read buffers bytes read under the prior
// generation so each delivered segment applies the new fault's MaxSegment,
// Delay, Jitter, and DisconnectAfterBytes. A delayed segment already scheduled
// before SetFault keeps its original delivery time and does not count against
// the new fault's byte budget.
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

func (f *FaultConn) clampLenLocked(bufLen int) int {
	limit := bufLen
	if f.fault.MaxSegment > 0 && limit > f.fault.MaxSegment {
		limit = f.fault.MaxSegment
	}
	if f.fault.DisconnectAfterBytes > 0 {
		rem := f.fault.DisconnectAfterBytes - f.transferred
		if int64(limit) > rem {
			limit = int(rem)
		}
	}
	return limit
}

func (f *FaultConn) closeUnderlying() error {
	return f.closer.Do(f.c.Close)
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
		_ = f.closeUnderlying()
	}
}

func (f *FaultConn) drainSeg(b []byte) (int, error) {
	f.mu.Lock()
	if err := f.dirStateErrLocked(true); err != nil {
		f.mu.Unlock()
		return 0, err
	}
	f.deliverAt = time.Time{}
	maxCopy := len(b)
	chargeGen := f.segGen
	if chargeGen == f.gen && f.fault.Direction.inbound() && maxCopy > 0 {
		maxCopy = f.clampLenLocked(maxCopy)
	}
	k := copy(b[:maxCopy], f.seg)
	f.seg = f.seg[k:]
	var err error
	if len(f.seg) == 0 {
		f.seg = nil
		err = f.segErr
		f.segErr = nil
	}
	f.mu.Unlock()

	if k > 0 {
		f.recordTransferred(chargeGen, k)
	}
	return k, err
}

// Read reads from the connection with inbound faults applied. Concurrent Read
// calls are serialized in FIFO order with a bubble-safe turn queue. If an
// inbound delay is interrupted by a read deadline, the buffered segment (and
// any trailing io.EOF) is retained with its original delivery time for a later
// Read.
func (f *FaultConn) Read(b []byte) (int, error) {
	release, err := f.acquireTurn(true)
	if err != nil {
		return 0, err
	}
	defer release()

	for {
		f.mu.Lock()
		if err := f.checkLocked(true); err != nil {
			f.mu.Unlock()
			return 0, err
		}
		if len(f.seg) > 0 {
			deliverAt := f.deliverAt
			f.mu.Unlock()
			if err := f.waitUntil(deliverAt, true); err != nil {
				return 0, err
			}
			return f.drainSeg(b)
		}
		if len(f.rawBuf) > 0 {
			if len(b) == 0 {
				f.mu.Unlock()
				return 0, nil
			}
			chunkLen := min(len(b), len(f.rawBuf))
			enabled := f.fault.Direction.inbound()
			gen := f.gen
			var delay time.Duration
			if enabled {
				chunkLen = f.clampLenLocked(chunkLen)
				delay = nextDelay(f.inRNG, f.fault.Delay, f.fault.Jitter)
			}
			chunk := f.rawBuf[:chunkLen]
			f.rawBuf = f.rawBuf[chunkLen:]
			var chunkErr error
			if len(f.rawBuf) == 0 {
				f.rawBuf = nil
				chunkErr = f.rawErr
				f.rawErr = nil
			}
			if delay > 0 {
				f.seg = chunk
				f.segErr = chunkErr
				f.deliverAt = time.Now().Add(delay)
				f.segGen = gen
				f.mu.Unlock()
				continue
			}
			f.mu.Unlock()

			k := copy(b, chunk)
			if enabled && k > 0 {
				f.recordTransferred(gen, k)
			}
			return k, chunkErr
		}
		startGen := f.gen
		readBuf := b
		if f.fault.Direction.inbound() && len(readBuf) > 0 {
			readBuf = readBuf[:f.clampLenLocked(len(readBuf))]
		}
		f.mu.Unlock()

		n, err := f.c.Read(readBuf)
		if n == 0 && err != nil {
			if gateErr := f.dirErr(true); gateErr != nil {
				return 0, gateErr
			}
			return 0, err
		}

		f.mu.Lock()
		if gateErr := f.dirStateErrLocked(true); gateErr != nil {
			f.mu.Unlock()
			return 0, gateErr
		}
		enabled := f.fault.Direction.inbound()
		gen := f.gen
		if enabled && n > 0 && (gen != startGen || f.fault.Delay > 0 || f.fault.Jitter > 0) {
			f.rawBuf = append([]byte(nil), readBuf[:n]...)
			f.rawErr = err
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

// Write writes to the connection with outbound faults applied. Concurrent Write
// calls are serialized in FIFO order with a bubble-safe turn queue.
func (f *FaultConn) Write(p []byte) (int, error) {
	release, err := f.acquireTurn(false)
	if err != nil {
		return 0, err
	}
	defer release()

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
			chunkLen = f.clampLenLocked(chunkLen)
			delay = nextDelay(f.outRNG, f.fault.Delay, f.fault.Jitter)
		}
		f.mu.Unlock()

		if delay > 0 {
			if err := f.waitDelay(delay, false); err != nil {
				return totalWritten, err
			}
			f.mu.Lock()
			if err := f.checkLocked(false); err != nil {
				f.mu.Unlock()
				return totalWritten, err
			}
			if f.gen != gen {
				gen = f.gen
				enabled = f.fault.Direction.outbound()
				chunkLen = len(p) - totalWritten
			}
			if enabled && chunkLen > 0 {
				chunkLen = f.clampLenLocked(chunkLen)
			}
			f.mu.Unlock()
		}

		n, err := f.c.Write(p[totalWritten : totalWritten+chunkLen])
		totalWritten += n
		if enabled && n > 0 {
			f.recordTransferred(gen, n)
		}
		if err != nil {
			if gateErr := f.dirErr(false); gateErr != nil {
				return totalWritten, gateErr
			}
			return totalWritten, err
		}
		if totalWritten >= len(p) {
			return totalWritten, nil
		}
	}
}

// Close closes the underlying Conn at most once and unblocks pending operations
// with net.ErrClosed. Close is safe to call concurrently and returns the cached
// result of the underlying Close call, including when an injected
// DisconnectAfterBytes closed it earlier.
func (f *FaultConn) Close() error {
	f.mu.Lock()
	f.closeLocked()
	f.seg = nil
	f.segErr = nil
	f.deliverAt = time.Time{}
	f.rawBuf = nil
	f.rawErr = nil
	f.mu.Unlock()
	return f.closeUnderlying()
}

type (
	readCloserConn  interface{ CloseRead() error }
	writeCloserConn interface{ CloseWrite() error }
	readBufferSizer interface{ SetReadBufferSize(int) error }
)

// CloseRead forwards CloseRead to the underlying net.Conn and, on success,
// marks the inbound half of FaultConn closed, discards any staged FaultConn
// read buffers, and wakes pending inbound fault waits with net.ErrClosed. If
// an in-flight underlying Read is woken by the underlying CloseRead before
// FaultConn updates its gate state, it may return the underlying error;
// subsequent Read calls return net.ErrClosed (or ErrDisconnected after an
// injected disconnect). If the underlying Conn lacks CloseRead or returns an
// error, FaultConn state is left unchanged.
func (f *FaultConn) CloseRead() error {
	cr, ok := f.c.(readCloserConn)
	if !ok {
		return fmt.Errorf("wiretest: underlying conn does not support CloseRead: %w", errors.ErrUnsupported)
	}
	if err := cr.CloseRead(); err != nil {
		return err
	}
	f.mu.Lock()
	f.closeReadLocked()
	f.seg = nil
	f.segErr = nil
	f.deliverAt = time.Time{}
	f.rawBuf = nil
	f.rawErr = nil
	f.mu.Unlock()
	return nil
}

// CloseWrite forwards CloseWrite to the underlying net.Conn and, on success,
// marks the outbound half of FaultConn closed and wakes pending outbound fault
// waits with net.ErrClosed. If an in-flight underlying Write is woken by the
// underlying CloseWrite before FaultConn updates its gate state, it may return
// the underlying error; subsequent Write calls return net.ErrClosed (or
// ErrDisconnected after an injected disconnect). If the underlying Conn lacks
// CloseWrite or returns an error, FaultConn state is left unchanged.
func (f *FaultConn) CloseWrite() error {
	cw, ok := f.c.(writeCloserConn)
	if !ok {
		return fmt.Errorf("wiretest: underlying conn does not support CloseWrite: %w", errors.ErrUnsupported)
	}
	if err := cw.CloseWrite(); err != nil {
		return err
	}
	f.mu.Lock()
	f.closeWriteLocked()
	f.mu.Unlock()
	return nil
}

// SetReadBufferSize forwards dynamic read-buffer sizing to the underlying
// net.Conn when supported, or returns errors.ErrUnsupported.
func (f *FaultConn) SetReadBufferSize(size int) error {
	rs, ok := f.c.(readBufferSizer)
	if !ok {
		return fmt.Errorf("wiretest: underlying conn does not support SetReadBufferSize: %w", errors.ErrUnsupported)
	}
	return rs.SetReadBufferSize(size)
}

func (f *FaultConn) LocalAddr() net.Addr  { return f.c.LocalAddr() }
func (f *FaultConn) RemoteAddr() net.Addr { return f.c.RemoteAddr() }

func (f *FaultConn) SetDeadline(t time.Time) error {
	return f.setDeadline(t, f.c.SetDeadline)
}

func (f *FaultConn) SetReadDeadline(t time.Time) error {
	return f.setReadDeadline(t, f.c.SetReadDeadline)
}

func (f *FaultConn) SetWriteDeadline(t time.Time) error {
	return f.setWriteDeadline(t, f.c.SetWriteDeadline)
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
	closer  onceClose
}

// WrapListener returns a FaultListener that applies fault to connections
// accepted from ln.
func WrapListener(ln net.Listener, fault StreamFault) *FaultListener {
	if ln == nil {
		panic("wiretest: WrapListener requires non-nil Listener")
	}
	validateStreamFault(fault)
	return &FaultListener{ln: ln, fault: fault, closer: newOnceClose()}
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

// Close closes the underlying Listener at most once. Close is safe to call
// concurrently and returns the cached result of the underlying Close call.
func (l *FaultListener) Close() error {
	return l.closer.Do(l.ln.Close)
}
func (l *FaultListener) Addr() net.Addr { return l.ln.Addr() }
