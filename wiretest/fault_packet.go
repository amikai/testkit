package wiretest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"github.com/amikai/antlion/wiretest/internal/streamctl"
)

var (
	_ net.PacketConn = (*FaultPacketConn)(nil)
	_ net.Conn       = (*FaultPacketConn)(nil)
)

type contextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// FaultPacketConn wraps a [net.PacketConn] with deterministic packet faults.
type FaultPacketConn struct {
	wrapperGate
	pc         net.PacketConn
	fault      PacketFault
	inRNG      *rand.PCG
	outRNG     *rand.PCG
	inDropped  int
	outDropped int
	delivered  int
	closeOnce  closeOnce

	hasPending  bool
	pendingData []byte
	pendingAddr net.Addr
	pendingErr  error
	deliverAt   time.Time
}

// WrapPacketConn returns a [FaultPacketConn] that applies fault to pc.
func WrapPacketConn(pc net.PacketConn, fault PacketFault) *FaultPacketConn {
	if pc == nil {
		panic("wiretest: WrapPacketConn requires non-nil PacketConn")
	}
	validatePacketFault(fault)
	f := &FaultPacketConn{
		pc:     pc,
		fault:  fault,
		inRNG:  newPCG(fault.Seed, 0),
		outRNG: newPCG(fault.Seed, 1),
	}
	f.wrapperGate = newWrapperGate(f, false)
	return f
}

// SetFault replaces the active fault configuration, re-seeds the PRNGs, and
// resets DropFirst and DisconnectAfter counters. Call SetFault between
// operations; it does not wake an active delay wait. If called while an
// operation is already in flight, [FaultPacketConn.WriteTo] does not
// re-evaluate its captured drop, delay, or truncation, any buffered inbound
// datagram retains its scheduled delivery time, and delivered datagrams count
// toward the active fault's DisconnectAfter threshold.
func (f *FaultPacketConn) SetFault(fault PacketFault) {
	validatePacketFault(fault)
	f.mu.Lock()
	f.fault = fault
	f.inRNG = newPCG(fault.Seed, 0)
	f.outRNG = newPCG(fault.Seed, 1)
	f.inDropped = 0
	f.outDropped = 0
	f.delivered = 0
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
	return f.fault.DropRate > 0 && rollProb(rng, f.fault.DropRate)
}

func (f *FaultPacketConn) closeUnderlying() error {
	return f.closeOnce.do(f.pc.Close)
}

func (f *FaultPacketConn) recordDelivered(inbound bool) {
	f.mu.Lock()
	needClose := false
	dirMatch := f.fault.Direction.includesWrite()
	if inbound {
		dirMatch = f.fault.Direction.includesRead()
	}
	if dirMatch && f.fault.DisconnectAfter > 0 {
		f.delivered++
		if f.delivered >= f.fault.DisconnectAfter {
			needClose = f.gate.MarkDisconnected()
		}
	}
	f.mu.Unlock()
	if needClose {
		_ = f.closeUnderlying()
	}
}

func (f *FaultPacketConn) deliverPending(p []byte) (int, net.Addr, error) {
	f.mu.Lock()
	if err := stateErr(f.gate.Inspect(streamctl.Snapshot{})); err != nil {
		f.mu.Unlock()
		return 0, nil, err
	}
	data := f.pendingData
	addr := f.pendingAddr
	perr := f.pendingErr
	f.hasPending = false
	f.pendingData = nil
	f.pendingAddr = nil
	f.pendingErr = nil
	f.deliverAt = time.Time{}
	f.mu.Unlock()

	n := copy(p, data)
	f.recordDelivered(true)
	return n, addr, perr
}

// ReadFrom reads a datagram with inbound faults applied. Concurrent ReadFrom
// calls are serialized without guaranteeing strict FIFO order. If an inbound
// delay is interrupted by a read deadline, the datagram already read from the
// underlying connection is staged internally for a later ReadFrom without
// modifying p; any truncation caused by a caller buffer smaller than the
// datagram cannot be undone on retry.
func (f *FaultPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if err := f.acquireDir(true); err != nil {
		return 0, nil, err
	}
	defer f.releaseDir(true)

	var buf []byte
	if len(p) > 0 {
		buf = make([]byte, len(p))
	}

	for {
		f.mu.Lock()
		if _, err := f.checkLocked(true); err != nil {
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

		n, addr, err := f.pc.ReadFrom(buf)
		if n == 0 && err != nil {
			if gateErr := f.gateErr(); gateErr != nil {
				return 0, nil, gateErr
			}
			return 0, addr, err
		}

		f.mu.Lock()
		if gateErr := stateErr(f.gate.Inspect(streamctl.Snapshot{})); gateErr != nil {
			f.mu.Unlock()
			return 0, nil, gateErr
		}
		if !f.fault.Direction.includesRead() {
			f.mu.Unlock()
			copy(p, buf[:n])
			return n, addr, err
		}
		if f.shouldDropLocked(true) {
			f.mu.Unlock()
			clear(buf[:n])
			if err != nil {
				return 0, nil, err
			}
			continue
		}
		delay := nextDelay(f.inRNG, f.fault.Delay, f.fault.Jitter, f.fault.TailRate, f.fault.TailDelay)
		truncateAt := f.fault.TruncateAt
		if delay > 0 {
			stored := buf[:n]
			if truncateAt > 0 && n > truncateAt {
				stored = buf[:truncateAt]
			}
			f.hasPending = true
			f.pendingData = append([]byte(nil), stored...)
			f.pendingAddr = addr
			f.pendingErr = err
			f.deliverAt = time.Now().Add(delay)
			f.mu.Unlock()
			clear(buf[:n])
			continue
		}
		f.mu.Unlock()

		if truncateAt > 0 && n > truncateAt {
			n = truncateAt
		}
		copy(p, buf[:n])
		f.recordDelivered(true)
		return n, addr, err
	}
}

// Read reads a datagram into b with inbound faults applied.
func (f *FaultPacketConn) Read(b []byte) (int, error) {
	n, _, err := f.ReadFrom(b)
	return n, err
}

func (f *FaultPacketConn) writePacket(p []byte, preflight func() error, send func([]byte) (int, error)) (int, error) {
	if err := f.acquireDir(false); err != nil {
		return 0, err
	}
	defer f.releaseDir(false)

	if preflight != nil {
		if err := preflight(); err != nil {
			if gateErr := f.gateErr(); gateErr != nil {
				return 0, gateErr
			}
			return 0, err
		}
	}

	f.mu.Lock()
	if _, err := f.checkLocked(false); err != nil {
		f.mu.Unlock()
		return 0, err
	}
	enabled := f.fault.Direction.includesWrite()
	var delay time.Duration
	var truncateAt int
	if enabled {
		if f.shouldDropLocked(false) {
			f.mu.Unlock()
			return len(p), nil
		}
		delay = nextDelay(f.outRNG, f.fault.Delay, f.fault.Jitter, f.fault.TailRate, f.fault.TailDelay)
		truncateAt = f.fault.TruncateAt
	}
	f.mu.Unlock()

	if delay > 0 {
		if err := f.waitDelay(delay, false); err != nil {
			return 0, err
		}
		if err := f.checkDir(false); err != nil {
			return 0, err
		}
	}

	payload := p
	truncated := truncateAt > 0 && len(payload) > truncateAt
	if truncated {
		payload = payload[:truncateAt]
	}
	n, err := send(payload)
	if err != nil {
		if gateErr := f.gateErr(); gateErr != nil {
			return 0, gateErr
		}
		return n, err
	}

	f.recordDelivered(false)
	if truncated && n == len(payload) {
		return len(p), nil
	}
	return n, nil
}

func (f *FaultPacketConn) preflightWriteTo(p []byte, addr net.Addr) error {
	for cur := f; ; {
		if err := cur.checkDir(false); err != nil {
			return err
		}
		next, ok := cur.pc.(*FaultPacketConn)
		if !ok {
			var err error
			if ep, ok := cur.pc.(*PacketEndpoint); ok {
				if ep.RemoteAddr() != nil {
					_, err = ep.WriteTo(p, addr)
				}
			} else if u, ok := cur.pc.(*net.UDPConn); ok && u.RemoteAddr() != nil {
				_, err = u.WriteTo(p, addr)
			}
			if err != nil {
				if gateErr := cur.gateErr(); gateErr != nil {
					return gateErr
				}
			}
			return err
		}
		cur = next
	}
}

func (f *FaultPacketConn) preflightWrite(b []byte) error {
	for cur := f; ; {
		if err := cur.checkDir(false); err != nil {
			return err
		}
		next, ok := cur.pc.(*FaultPacketConn)
		if !ok {
			var err error
			if ep, ok := cur.pc.(*PacketEndpoint); ok {
				if ep.RemoteAddr() == nil {
					_, err = ep.Write(b)
				}
			} else if u, ok := cur.pc.(*net.UDPConn); ok {
				if u.RemoteAddr() == nil {
					_, err = u.Write(b)
				}
			} else if _, ok := cur.pc.(net.Conn); !ok {
				netName := "udp"
				var src net.Addr
				if la := cur.pc.LocalAddr(); la != nil {
					src = la
					if la.Network() != "" {
						netName = la.Network()
					}
				}
				err = &net.OpError{Op: "write", Net: netName, Source: src, Err: errors.ErrUnsupported}
			}
			if err != nil {
				if gateErr := cur.gateErr(); gateErr != nil {
					return gateErr
				}
			}
			return err
		}
		cur = next
	}
}

// WriteTo writes a datagram with outbound faults applied. Concurrent WriteTo
// calls are serialized without guaranteeing strict FIFO order.
func (f *FaultPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return f.writePacket(p, func() error {
		return f.preflightWriteTo(p, addr)
	}, func(payload []byte) (int, error) {
		return f.pc.WriteTo(payload, addr)
	})
}

// Write writes a datagram with outbound faults applied when the underlying
// [net.PacketConn] also implements [net.Conn], such as a connected
// [PacketEndpoint] or [PacketConn]. Otherwise Write returns a [*net.OpError]
// wrapping [errors.ErrUnsupported].
func (f *FaultPacketConn) Write(b []byte) (int, error) {
	return f.writePacket(b, func() error {
		return f.preflightWrite(b)
	}, func(payload []byte) (int, error) {
		return f.pc.(net.Conn).Write(payload)
	})
}

// Close closes the underlying [net.PacketConn] at most once and unblocks
// pending operations with [net.ErrClosed]. Close is safe to call concurrently
// and returns the cached result of the underlying Close call, including when an
// injected [PacketFault.DisconnectAfter] closed it earlier.
func (f *FaultPacketConn) Close() error {
	f.mu.Lock()
	f.gate.MarkClosed()
	f.hasPending = false
	f.pendingData = nil
	f.pendingAddr = nil
	f.pendingErr = nil
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	return f.closeUnderlying()
}

// LocalAddr returns the underlying packet connection's local network address.
func (f *FaultPacketConn) LocalAddr() net.Addr { return f.pc.LocalAddr() }

// RemoteAddr forwards to the underlying connection's RemoteAddr when it
// implements [net.Conn], or returns nil otherwise.
func (f *FaultPacketConn) RemoteAddr() net.Addr {
	if conn, ok := f.pc.(net.Conn); ok {
		return conn.RemoteAddr()
	}
	return nil
}

// DialContext forwards to the underlying [net.PacketConn]'s DialContext method
// if it implements one, such as [PacketEndpoint] or [PacketConn]. The returned
// client-side connection is unwrapped; faults apply to the server-side
// [FaultPacketConn]. If the underlying connection does not implement
// DialContext, DialContext returns an error wrapping [errors.ErrUnsupported].
func (f *FaultPacketConn) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d, ok := f.pc.(contextDialer)
	if !ok {
		return nil, fmt.Errorf("wiretest: underlying packet conn does not support DialContext: %w", errors.ErrUnsupported)
	}
	return d.DialContext(ctx, network, address)
}

// SetDeadline forwards t to the underlying [net.PacketConn] and, on success,
// updates the wrapper's read and write deadlines. Concurrent deadline updates
// are not serialized across the underlying connection and the wrapper.
func (f *FaultPacketConn) SetDeadline(t time.Time) error {
	return f.setDeadline(t, f.pc.SetDeadline)
}

// SetReadDeadline forwards t to the underlying [net.PacketConn] and, on
// success, updates the wrapper's read deadline. Concurrent deadline updates are
// not serialized across the underlying connection and the wrapper.
func (f *FaultPacketConn) SetReadDeadline(t time.Time) error {
	return f.setReadDeadline(t, f.pc.SetReadDeadline)
}

// SetWriteDeadline forwards t to the underlying [net.PacketConn] and, on
// success, updates the wrapper's write deadline. Concurrent deadline updates are
// not serialized across the underlying connection and the wrapper.
func (f *FaultPacketConn) SetWriteDeadline(t time.Time) error {
	return f.setWriteDeadline(t, f.pc.SetWriteDeadline)
}
