package wiretest

import (
	"math"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"
)

var (
	_ net.PacketConn = (*FaultPacketConn)(nil)
	_ net.Conn       = (*FaultConn)(nil)
	_ net.Listener   = (*FaultListener)(nil)
)

// Direction selects which traffic direction a fault applies to.
type Direction uint8

const (
	// Both applies faults to reads and writes. It is the zero value.
	Both Direction = iota
	// Inbound applies faults only to reads.
	Inbound
	// Outbound applies faults only to writes.
	Outbound
)

func (d Direction) valid() bool    { return d <= Outbound }
func (d Direction) inbound() bool  { return d == Both || d == Inbound }
func (d Direction) outbound() bool { return d == Both || d == Outbound }

// PacketFault configures deterministic faults for a FaultPacketConn.
type PacketFault struct {
	Delay           time.Duration // Fixed delay added to each non-dropped datagram.
	Jitter          time.Duration // Uniform random delay in [0, Jitter) added to Delay.
	DropFirst       int           // Number of initial datagrams silently dropped.
	DropRate        float64       // Probability in [0, 1] of dropping a datagram after DropFirst.
	MTU             int           // If positive, truncate datagrams longer than MTU bytes.
	DisconnectAfter int           // If positive, close the connection after this many delivered datagrams.
	Direction       Direction     // Traffic direction affected by this fault.
	Seed            uint64        // Seed for the deterministic math/rand/v2 PCG generator.
}

// StreamFault configures deterministic faults for a FaultConn or FaultListener.
type StreamFault struct {
	Delay                time.Duration // Fixed delay added to each read or write chunk.
	Jitter               time.Duration // Uniform random delay in [0, Jitter) added to Delay.
	MaxSegment           int           // If positive, cap each read and write chunk to MaxSegment bytes.
	DisconnectAfterBytes int64         // If positive, close the connection after transferring this many bytes.
	Direction            Direction     // Traffic direction affected by this fault.
	Seed                 uint64        // Seed for the deterministic math/rand/v2 PCG generator.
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
	if f.MTU < 0 {
		panic("wiretest: negative MTU")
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

func newRNG(seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, 0))
}

func nextDelay(rng *rand.Rand, delay, jitter time.Duration) time.Duration {
	if jitter > 0 {
		delay += time.Duration(rng.Int64N(int64(jitter)))
	}
	return delay
}

type faultGate struct {
	mu            sync.Mutex
	closed        bool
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

func (g *faultGate) isClosed() bool {
	g.mu.Lock()
	closed := g.closed
	g.mu.Unlock()
	return closed
}

func (g *faultGate) checkLocked(isRead bool) error {
	if g.closed {
		return net.ErrClosed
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
	if g.closed {
		return false
	}
	g.closed = true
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
	target := time.Now().Add(d)
	for {
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return net.ErrClosed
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
		wait := target.Sub(now)
		if wait <= 0 {
			return nil
		}
		if !dl.IsZero() {
			if untilDL := dl.Sub(now); untilDL < wait {
				wait = untilDL
			}
		}

		timer := time.NewTimer(wait)
		select {
		case <-closedCh:
			timer.Stop()
			return net.ErrClosed
		case <-wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// FaultPacketConn wraps a net.PacketConn with deterministic packet faults.
type FaultPacketConn struct {
	faultGate
	pc        net.PacketConn
	fault     PacketFault
	rng       *rand.Rand
	dropped   int
	delivered int
	gen       uint64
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
		rng:       newRNG(fault.Seed),
	}
}

// SetFault replaces the active fault configuration, re-seeds the PRNG, and
// resets DropFirst and DisconnectAfter counters.
func (f *FaultPacketConn) SetFault(fault PacketFault) {
	validatePacketFault(fault)
	f.mu.Lock()
	f.fault = fault
	f.rng = newRNG(fault.Seed)
	f.dropped = 0
	f.delivered = 0
	f.gen++
	f.mu.Unlock()
}

func (f *FaultPacketConn) shouldDropLocked() bool {
	if f.dropped < f.fault.DropFirst {
		f.dropped++
		return true
	}
	if f.fault.DropRate == 0 {
		return false
	}
	return f.fault.DropRate == 1 || f.rng.Float64() < f.fault.DropRate
}

func (f *FaultPacketConn) recordDelivered(gen uint64) {
	f.mu.Lock()
	needClose := false
	if f.gen == gen && f.fault.DisconnectAfter > 0 {
		f.delivered++
		if f.delivered >= f.fault.DisconnectAfter {
			needClose = f.closeLocked()
		}
	}
	f.mu.Unlock()
	if needClose {
		_ = f.pc.Close()
	}
}

func (f *FaultPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		f.mu.Lock()
		if err := f.checkLocked(true); err != nil {
			f.mu.Unlock()
			return 0, nil, err
		}
		f.mu.Unlock()

		n, addr, err := f.pc.ReadFrom(p)
		if err != nil {
			if f.isClosed() {
				return 0, nil, net.ErrClosed
			}
			return n, addr, err
		}

		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		if !f.fault.Direction.inbound() {
			f.mu.Unlock()
			return n, addr, nil
		}
		if f.shouldDropLocked() {
			f.mu.Unlock()
			continue
		}
		delay := nextDelay(f.rng, f.fault.Delay, f.fault.Jitter)
		mtu := f.fault.MTU
		gen := f.gen
		f.mu.Unlock()

		if err := f.waitDelay(delay, true); err != nil {
			return 0, nil, err
		}
		if mtu > 0 && n > mtu {
			n = mtu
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
	var mtu int
	gen := f.gen
	if enabled {
		if f.shouldDropLocked() {
			f.mu.Unlock()
			return len(p), nil
		}
		delay = nextDelay(f.rng, f.fault.Delay, f.fault.Jitter)
		mtu = f.fault.MTU
	}
	f.mu.Unlock()

	if err := f.waitDelay(delay, false); err != nil {
		return 0, err
	}

	payload := p
	truncated := mtu > 0 && len(payload) > mtu
	if truncated {
		payload = payload[:mtu]
	}
	n, err := f.pc.WriteTo(payload, addr)
	if err != nil {
		if f.isClosed() {
			return 0, net.ErrClosed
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
	rng         *rand.Rand
	transferred int64
	gen         uint64
}

// WrapConn returns a FaultConn that applies fault to c.
func WrapConn(c net.Conn, fault StreamFault) *FaultConn {
	if c == nil {
		panic("wiretest: WrapConn requires non-nil Conn")
	}
	validateStreamFault(fault)
	return &FaultConn{
		faultGate: newFaultGate(),
		c:         c,
		fault:     fault,
		rng:       newRNG(fault.Seed),
	}
}

// SetFault replaces the active fault configuration, re-seeds the PRNG, and
// resets the transferred byte counter.
func (f *FaultConn) SetFault(fault StreamFault) {
	validateStreamFault(fault)
	f.mu.Lock()
	f.fault = fault
	f.rng = newRNG(fault.Seed)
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

func (f *FaultConn) recordTransferred(gen uint64, n int) bool {
	f.mu.Lock()
	disconnected := false
	needClose := false
	if f.gen == gen && f.fault.DisconnectAfterBytes > 0 {
		f.transferred += int64(n)
		if f.transferred >= f.fault.DisconnectAfterBytes {
			disconnected = true
			needClose = f.closeLocked()
		}
	}
	f.mu.Unlock()
	if needClose {
		_ = f.c.Close()
	}
	return disconnected
}

func (f *FaultConn) Read(b []byte) (int, error) {
	f.mu.Lock()
	if err := f.checkLocked(true); err != nil {
		f.mu.Unlock()
		return 0, err
	}
	readBuf := b
	if f.fault.Direction.inbound() && len(readBuf) > 0 {
		clamped, exhausted := f.clampLenLocked(len(readBuf))
		if exhausted {
			needClose := f.closeLocked()
			f.mu.Unlock()
			if needClose {
				_ = f.c.Close()
			}
			return 0, net.ErrClosed
		}
		readBuf = readBuf[:clamped]
	}
	f.mu.Unlock()

	n, err := f.c.Read(readBuf)
	if n == 0 && err != nil {
		if f.isClosed() {
			return 0, net.ErrClosed
		}
		return 0, err
	}

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return 0, net.ErrClosed
	}
	enabled := f.fault.Direction.inbound()
	var delay time.Duration
	gen := f.gen
	if enabled && n > 0 {
		delay = nextDelay(f.rng, f.fault.Delay, f.fault.Jitter)
	}
	f.mu.Unlock()

	if errDelay := f.waitDelay(delay, true); errDelay != nil {
		return 0, errDelay
	}
	if enabled && n > 0 {
		f.recordTransferred(gen, n)
	}
	return n, err
}

func (f *FaultConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		f.mu.Lock()
		err := f.checkLocked(false)
		f.mu.Unlock()
		if err != nil {
			return 0, err
		}
		n, err := f.c.Write(p)
		if err != nil && f.isClosed() {
			return 0, net.ErrClosed
		}
		return n, err
	}

	totalWritten := 0
	for totalWritten < len(p) {
		f.mu.Lock()
		if err := f.checkLocked(false); err != nil {
			f.mu.Unlock()
			return totalWritten, err
		}
		enabled := f.fault.Direction.outbound()
		chunkLen := len(p) - totalWritten
		var delay time.Duration
		gen := f.gen
		if enabled {
			clamped, exhausted := f.clampLenLocked(chunkLen)
			if exhausted {
				needClose := f.closeLocked()
				f.mu.Unlock()
				if needClose {
					_ = f.c.Close()
				}
				return totalWritten, net.ErrClosed
			}
			chunkLen = clamped
			delay = nextDelay(f.rng, f.fault.Delay, f.fault.Jitter)
		}
		f.mu.Unlock()

		if err := f.waitDelay(delay, false); err != nil {
			return totalWritten, err
		}

		n, err := f.c.Write(p[totalWritten : totalWritten+chunkLen])
		totalWritten += n
		if enabled && n > 0 {
			disconnected := f.recordTransferred(gen, n)
			if disconnected {
				if err != nil {
					return totalWritten, err
				}
				if totalWritten < len(p) {
					return totalWritten, net.ErrClosed
				}
				return totalWritten, nil
			}
		}
		if err != nil {
			if f.isClosed() {
				return totalWritten, net.ErrClosed
			}
			return totalWritten, err
		}
	}
	return totalWritten, nil
}

func (f *FaultConn) Close() error {
	f.mu.Lock()
	f.closeLocked()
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

// FaultListener wraps a net.Listener and wraps each accepted net.Conn in a
// FaultConn with an independent byte counter and derived seed.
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

func (l *FaultListener) Accept() (net.Conn, error) {
	c, err := l.ln.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	fault := l.fault
	fault.Seed += l.connSeq
	l.connSeq++
	l.mu.Unlock()
	return WrapConn(c, fault), nil
}

func (l *FaultListener) Close() error   { return l.ln.Close() }
func (l *FaultListener) Addr() net.Addr { return l.ln.Addr() }
