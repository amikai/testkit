package wiretest

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"syscall"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/wiretest/internal/streamctl"
)

var _ net.Conn = (*FaultConn)(nil)

// FaultConn wraps any [net.Conn] (including real OS sockets or virtual pipes)
// with deterministic [StreamFault] rules and live directional controls
// ([FaultConn.Stall], [FaultConn.Fail], [FaultConn.DropNext], and
// [FaultConn.Reset]).
//
// After [FaultConn.CloseRead] or [FaultConn.CloseWrite], subsequent local Read
// or Write calls return [net.ErrClosed] even when wrapping a real
// [*net.TCPConn]. Unlike [StreamConn], [FaultConn.Write] waits synchronously on
// the caller's goroutine for outbound [StreamFault.Delay] and
// [StreamFault.Bandwidth]; inside [testing/synctest.Test], create FaultConn
// within the bubble and avoid holding a [sync.Mutex] across a delayed Write, or
// enable outbound delay via [FaultConn.SetFault] after handshake completes.
type FaultConn struct {
	wrapperGate
	c                net.Conn
	fault            StreamFault
	inRNG            *rand.PCG
	outRNG           *rand.PCG
	baseStream       uint64
	transferred      int64
	disconnectReset  bool
	closeMu          lock.Mutex
	lingerMu         lock.ChanMutex
	closeInFlight    chan struct{}
	closedUnderlying bool
	closeErr         error

	pending       []byte
	pendingErr    error
	pendingMaxSeg int
	deliverAt     time.Time
}

// WrapConn returns a [FaultConn] that applies fault to c.
func WrapConn(c net.Conn, fault StreamFault) *FaultConn {
	return newFaultConn(c, fault, 0)
}

func newFaultConn(c net.Conn, fault StreamFault, baseStream uint64) *FaultConn {
	if c == nil {
		panic("wiretest: WrapConn requires non-nil Conn")
	}
	validateStreamFault(fault)
	f := &FaultConn{
		c:          c,
		fault:      fault,
		inRNG:      newPCG(fault.Seed, baseStream),
		outRNG:     newPCG(fault.Seed, baseStream+1),
		baseStream: baseStream,
		lingerMu:   lock.NewChanMutex(),
	}
	f.wrapperGate = newWrapperGate(f, true)
	f.gate.SetDisconnectResetHook(f.disconnectResetConn)
	streamctl.Register(f, f.gate)
	return f
}

// SetFault replaces the active fault configuration, re-seeds the PRNGs, and
// resets the transferred byte counter. Call SetFault between operations; it
// does not wake an active delay wait. If called while an operation is already
// in flight, an active [FaultConn.Write] chunk does not re-evaluate its
// captured delay or chunk size, an active or buffered [FaultConn.Read] does not
// retroactively re-segment or re-delay already-read bytes, and completed bytes
// count toward the active fault's DisconnectAfterBytes threshold.
func (f *FaultConn) SetFault(fault StreamFault) {
	validateStreamFault(fault)
	f.mu.Lock()
	f.fault = fault
	f.inRNG = newPCG(fault.Seed, f.baseStream)
	f.outRNG = newPCG(fault.Seed, f.baseStream+1)
	f.transferred = 0
	f.mu.Unlock()
}

// Fault returns a copy of the active [StreamFault] configuration.
func (f *FaultConn) Fault() StreamFault {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fault
}

func (f *FaultConn) clampDisconnectLocked(bufLen int) int {
	limit := bufLen
	if f.fault.DisconnectAfterBytes > 0 {
		rem := f.fault.DisconnectAfterBytes - f.transferred
		if rem < 0 {
			rem = 0
		}
		if int64(limit) > rem {
			limit = int(rem)
		}
	}
	return limit
}

func (f *FaultConn) clampLenLocked(bufLen int) int {
	limit := f.clampDisconnectLocked(bufLen)
	if f.fault.MaxSegment > 0 && limit > f.fault.MaxSegment {
		limit = f.fault.MaxSegment
	}
	return limit
}

func (f *FaultConn) waitStallUnlock(isRead bool) {
	snap := f.gate.Inspect(streamctl.Snapshot{})
	ds := dirSnapOf(snap, isRead)
	if !ds.Stalled || snap.Gate != streamctl.GateOpen || ds.Closed {
		f.mu.Unlock()
		return
	}
	dl, localWake := f.deadlineLocked(isRead)
	closedCh := snap.ClosedCh
	dirClosedCh := ds.ClosedCh
	gateWake := ds.Wake
	f.mu.Unlock()
	waitDeadline(dl, closedCh, dirClosedCh, localWake, gateWake)
}

func (f *FaultConn) disconnectResetConn() error {
	f.mu.Lock()
	if f.gate.MarkDisconnected() || f.gate.Inspect(streamctl.Snapshot{}).Gate == streamctl.GateDisconnected {
		f.disconnectReset = true
	}
	f.pending = nil
	f.pendingErr = nil
	f.pendingMaxSeg = 0
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	_, err := f.teardownUnderlying(true, true)
	return err
}

func (f *FaultConn) disconnectDropLocked(action DropAction) (needClose, useReset bool) {
	needClose = f.gate.MarkDisconnected()
	if needClose && action == DropReset {
		f.disconnectReset = true
		useReset = true
	}
	f.pending = nil
	f.pendingErr = nil
	f.pendingMaxSeg = 0
	f.deliverAt = time.Time{}
	return needClose, useReset
}

func (f *FaultConn) teardownDropUnlock(action DropAction) {
	needClose, useReset := f.disconnectDropLocked(action)
	f.mu.Unlock()
	if needClose {
		_, _ = f.teardownUnderlying(useReset, true)
	}
}

func (f *FaultConn) finishDropUnlock(action DropAction) error {
	f.teardownDropUnlock(action)
	if action == DropReset {
		return syscall.ECONNRESET
	}
	return io.EOF
}

// Fail sets dir to return err immediately on subsequent reads or writes until
// cleared with a nil error or replaced by [FaultConn.Stall]. Passing nil
// restores normal traffic (clearing either a failure error or a stall) and
// wakes any stalled operations in dir. Closed connections and expired deadlines
// still take precedence over the injected error.
//
// In-flight underlying Read or Write calls and active [StreamFault] delay
// waits are not interrupted; a delay wait checks Fail before issuing the next
// underlying transfer. Fail does not reset [StreamFault] counters or PRNG
// state, and [FaultConn.SetFault] leaves Fail state intact. Fail panics if dir
// is invalid.
func (f *FaultConn) Fail(dir Direction, err error) {
	validateDirection(dir)
	if dir.includesRead() {
		f.gate.Fail(true, err)
	}
	if dir.includesWrite() {
		f.gate.Fail(false, err)
	}
}

// Stall blocks subsequent reads or writes in dir until cleared with on=false,
// replaced by [FaultConn.Fail], interrupted by the direction's deadline, or
// woken by closing or resetting the connection. The other direction continues
// normally. Calling Stall(dir, false) clears an active stall without clearing
// an injected [FaultConn.Fail] error.
//
// In-flight underlying Read or Write calls and active [StreamFault] delay
// waits are not interrupted. Stall does not reset [StreamFault] counters or
// PRNG state, and [FaultConn.SetFault] leaves Stall state intact. Stall panics
// if dir is invalid.
func (f *FaultConn) Stall(dir Direction, on bool) {
	validateDirection(dir)
	if dir.includesRead() {
		f.gate.Stall(true, on)
	}
	if dir.includesWrite() {
		f.gate.Stall(false, on)
	}
}

// DropNext arms a one-shot drop for the next non-empty transfer in dir. With
// [DirBoth], inbound and outbound drops arm independently. Passing [DropNone]
// disarms dir.
//
// On [DirOutbound], the next non-empty Write payload is not forwarded to the
// underlying connection: [DropSilent] returns (len(p), nil) (even if an earlier
// [StreamFault.MaxSegment] chunk already wrote bytes) and keeps the connection
// open, while [DropClose] and [DropReset] close or reset the connection and
// return any previously written byte count with [ErrDisconnected].
//
// On [DirInbound], the next non-empty Read waits for data from the underlying
// connection (or consumes staged delay bytes without interrupting an active
// delay wait), ignores [StreamFault.MaxSegment] while reading, discards those
// bytes without writing into the caller's slice (or scrubs them with zeros if
// DropNext was armed after Read was already blocked in the underlying
// connection), and either continues reading ([DropSilent], or returns the
// underlying error if the same Read also returned one) or closes or resets the
// connection and returns (0, [io.EOF]) for [DropClose] or
// (0, [syscall.ECONNRESET]) for [DropReset] (even when an underlying
// connection without Reset or SetLinger falls back to Close). A Read that
// returns (0, [io.EOF]) or another error with 0 bytes does not consume the
// armed drop. Subsequent operations observe [ErrDisconnected].
//
// Dropped bytes do not count toward [StreamFault.DisconnectAfterBytes].
// DropNext leaves [FaultConn.Fail] and [FaultConn.Stall] state intact, and
// [FaultConn.SetFault] leaves armed drops intact. DropNext panics if dir or
// action is invalid.
func (f *FaultConn) DropNext(dir Direction, action DropAction) {
	validateDirection(dir)
	validateDropAction(action)
	if dir.includesRead() {
		f.gate.ArmDrop(true, uint8(action))
	}
	if dir.includesWrite() {
		f.gate.ArmDrop(false, uint8(action))
	}
}

func (f *FaultConn) teardownUnderlying(useReset, allowFallback bool) (bool, error) {
	for {
		f.closeMu.Lock()
		if f.closedUnderlying {
			err := f.closeErr
			f.closeMu.Unlock()
			return true, err
		}
		if wait := f.closeInFlight; wait != nil {
			f.closeMu.Unlock()
			<-wait
			continue
		}
		resetFn, hasReset := resetUnderlyingConn(f.c)
		if useReset && !hasReset && !allowFallback {
			f.closeMu.Unlock()
			return false, fmt.Errorf("wiretest: underlying conn does not support Reset: %w", errors.ErrUnsupported)
		}
		inFlight := make(chan struct{})
		f.closeInFlight = inFlight
		f.closeMu.Unlock()

		return f.runTeardown(inFlight, useReset, allowFallback, resetFn, hasReset)
	}
}

func (f *FaultConn) runTeardown(inFlight chan struct{}, useReset, allowFallback bool, resetFn func() (bool, error), hasReset bool) (closed bool, err error) {
	defer func() {
		f.closeMu.Lock()
		if closed {
			f.closedUnderlying = true
			f.closeErr = err
		}
		f.closeInFlight = nil
		close(inFlight)
		f.closeMu.Unlock()
	}()
	f.lingerMu.Lock()
	defer f.lingerMu.Unlock()
	if useReset && hasReset {
		var unsupported bool
		unsupported, err = resetFn()
		if !unsupported {
			return true, err
		}
		if !allowFallback {
			return false, err
		}
	}
	return true, f.c.Close()
}

func (f *FaultConn) recordTransferred(inbound bool, n int) {
	f.mu.Lock()
	needClose := false
	useReset := false
	dirMatch := f.fault.Direction.includesWrite()
	if inbound {
		dirMatch = f.fault.Direction.includesRead()
	}
	if dirMatch && f.fault.DisconnectAfterBytes > 0 {
		f.transferred += int64(n)
		if f.transferred >= f.fault.DisconnectAfterBytes {
			needClose = f.gate.MarkDisconnected()
			if needClose {
				f.disconnectReset = f.fault.ResetOnDisconnect
				useReset = f.disconnectReset
			}
		}
	}
	f.mu.Unlock()
	if needClose {
		_, _ = f.teardownUnderlying(useReset, true)
	}
}

func (f *FaultConn) drainPendingLocked(b []byte) (int, error) {
	f.deliverAt = time.Time{}
	maxCopy := len(b)
	if f.fault.Direction.includesRead() && maxCopy > 0 {
		maxCopy = f.clampDisconnectLocked(maxCopy)
	}
	if f.pendingMaxSeg > 0 && maxCopy > f.pendingMaxSeg {
		maxCopy = f.pendingMaxSeg
	}
	k := copy(b[:maxCopy], f.pending)
	f.pending = f.pending[k:]
	var err error
	if len(f.pending) == 0 {
		f.pending = nil
		f.pendingMaxSeg = 0
		err = f.pendingErr
		f.pendingErr = nil
	}
	return k, err
}

// Read reads from the connection with inbound faults applied. Concurrent Read
// calls are serialized without guaranteeing strict FIFO order. If an inbound
// delay is interrupted by a read deadline, the buffered bytes (and any
// trailing [io.EOF]) are retained with their original delivery time for a later
// Read.
//
// Bytes already read from the underlying connection into the inbound delay
// staging buffer drain before a subsequent peer Reset or network isolation
// takes effect on the next underlying read. Local [FaultConn.Close],
// [FaultConn.Reset], [FaultConn.CloseRead], or an injected disconnect discards
// staged bytes immediately.
func (f *FaultConn) Read(b []byte) (int, error) {
	dirSnap, err := f.gate.AcquireDir(true, f.inspectDeadlines)
	if err != nil {
		return 0, err
	}
	defer f.releaseDir(true)

	if pre := f.gate.PreTransferHook(); pre != nil {
		handled, n, perr := pre(true, b, dirSnap)
		if handled {
			return n, perr
		}
	}

	for {
		f.mu.Lock()
		snap, err := f.checkLocked(true)
		if err != nil {
			f.mu.Unlock()
			return 0, err
		}
		if snap.Read.Failing {
			err := snap.Read.FailErr
			f.mu.Unlock()
			return 0, err
		}
		if snap.Read.Stalled {
			f.waitStallUnlock(true)
			continue
		}
		drop := DropAction(snap.Read.PendingDrop)
		if len(f.pending) > 0 {
			if drop != DropNone && len(b) > 0 {
				if rawAct, consumed := f.gate.TakeDrop(true); rawAct != 0 {
					if consumed != nil {
						consumed.Store(true)
					}
					act := DropAction(rawAct)
					if act == DropSilent {
						err := f.pendingErr
						f.pending = nil
						f.pendingErr = nil
						f.pendingMaxSeg = 0
						f.deliverAt = time.Time{}
						f.mu.Unlock()
						if err != nil {
							return 0, err
						}
						continue
					}
					return 0, f.finishDropUnlock(act)
				}
			}
			deliverAt := f.deliverAt
			f.mu.Unlock()
			if err := f.waitUntil(deliverAt, true); err != nil {
				return 0, err
			}
			f.mu.Lock()
			snap, err = f.checkLocked(true)
			if err != nil {
				f.mu.Unlock()
				return 0, err
			}
			if snap.Read.Failing || snap.Read.Stalled || (snap.Read.PendingDrop != 0 && len(b) > 0) {
				f.mu.Unlock()
				continue
			}
			k, err := f.drainPendingLocked(b)
			f.mu.Unlock()
			if k > 0 {
				f.recordTransferred(true, k)
			}
			return k, err
		}
		inboundEnabled := f.fault.Direction.includesRead()
		mayDelay := inboundEnabled && (f.fault.Delay > 0 || f.fault.Jitter > 0 || (f.fault.TailRate > 0 && f.fault.TailDelay > 0) || f.fault.Bandwidth > 0)
		readForDrop := drop != DropNone && len(b) > 0
		readBuf := b
		useScratch := (readForDrop || mayDelay) && len(b) > 0
		if useScratch {
			scratchLen := len(b)
			if !readForDrop && inboundEnabled {
				scratchLen = f.clampLenLocked(scratchLen)
			}
			readBuf = make([]byte, scratchLen)
		} else if inboundEnabled && len(readBuf) > 0 {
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
		snap = f.gate.Inspect(streamctl.Snapshot{})
		if gateErr := dirStateErr(snap, true); gateErr != nil {
			if !useScratch && n > 0 {
				clear(readBuf[:n])
			}
			f.mu.Unlock()
			return 0, gateErr
		}
		if snap.Read.PendingDrop != 0 && len(b) > 0 && n > 0 {
			if rawAct, consumed := f.gate.TakeDrop(true); rawAct != 0 {
				if consumed != nil {
					consumed.Store(true)
				}
				act := DropAction(rawAct)
				clear(readBuf[:n])
				if act == DropSilent {
					f.mu.Unlock()
					if err != nil {
						return 0, err
					}
					continue
				}
				return 0, f.finishDropUnlock(act)
			}
		}
		enabled := f.fault.Direction.includesRead()
		var delay time.Duration
		if enabled && n > 0 {
			delay = nextDelay(f.inRNG, f.fault.Delay, f.fault.Jitter, f.fault.TailRate, f.fault.TailDelay)
			if txDur := serializationDuration(n, f.fault.Bandwidth); txDur > 0 {
				if delay > math.MaxInt64-txDur {
					delay = math.MaxInt64
				} else {
					delay += txDur
				}
			}
		}
		if delay > 0 {
			f.pending = append([]byte(nil), readBuf[:n]...)
			if !useScratch && n > 0 {
				clear(readBuf[:n])
			}
			f.pendingErr = err
			if readForDrop && enabled {
				f.pendingMaxSeg = f.fault.MaxSegment
			} else {
				f.pendingMaxSeg = 0
			}
			f.deliverAt = time.Now().Add(delay)
			f.mu.Unlock()
			continue
		}
		retN := n
		retErr := err
		if readForDrop && enabled && n > 0 {
			retN = f.clampLenLocked(n)
			if retN < n {
				f.pending = append([]byte(nil), readBuf[retN:n]...)
				f.pendingErr = err
				f.pendingMaxSeg = f.fault.MaxSegment
				f.deliverAt = time.Time{}
				retErr = nil
			}
		}
		f.mu.Unlock()

		if useScratch && retN > 0 {
			copy(b, readBuf[:retN])
		}
		if retN > 0 {
			f.recordTransferred(true, retN)
		}
		return retN, retErr
	}
}

// Write writes to the connection with outbound faults applied. Concurrent Write
// calls are serialized without guaranteeing strict FIFO order.
func (f *FaultConn) Write(p []byte) (int, error) {
	dirSnap, err := f.gate.AcquireDir(false, f.inspectDeadlines)
	if err != nil {
		return 0, err
	}
	defer f.releaseDir(false)

	if pre := f.gate.PreTransferHook(); pre != nil {
		handled, n, perr := pre(false, p, dirSnap)
		if handled {
			return n, perr
		}
	}

	totalWritten := 0
	for {
		f.mu.Lock()
		snap, err := f.checkLocked(false)
		if err != nil {
			f.mu.Unlock()
			return totalWritten, err
		}
		if snap.Write.Failing {
			err := snap.Write.FailErr
			f.mu.Unlock()
			return totalWritten, err
		}
		if snap.Write.Stalled {
			f.waitStallUnlock(false)
			continue
		}
		remaining := len(p) - totalWritten
		if snap.Write.PendingDrop != 0 && remaining > 0 {
			if rawAct, consumed := f.gate.TakeDrop(false); rawAct != 0 {
				if consumed != nil {
					consumed.Store(true)
				}
				act := DropAction(rawAct)
				if act == DropSilent {
					f.mu.Unlock()
					return len(p), nil
				}
				f.teardownDropUnlock(act)
				return totalWritten, ErrDisconnected
			}
		}
		enabled := f.fault.Direction.includesWrite()
		chunkLen := remaining
		var delay time.Duration
		if enabled && chunkLen > 0 {
			chunkLen = f.clampLenLocked(chunkLen)
			delay = nextDelay(f.outRNG, f.fault.Delay, f.fault.Jitter, f.fault.TailRate, f.fault.TailDelay)
			if txDur := serializationDuration(chunkLen, f.fault.Bandwidth); txDur > 0 {
				if delay > math.MaxInt64-txDur {
					delay = math.MaxInt64
				} else {
					delay += txDur
				}
			}
		}
		f.mu.Unlock()

		if delay > 0 {
			if err := f.waitDelay(delay, false); err != nil {
				return totalWritten, err
			}
			for {
				f.mu.Lock()
				snap, err = f.checkLocked(false)
				if err != nil {
					f.mu.Unlock()
					return totalWritten, err
				}
				if snap.Write.Failing {
					err := snap.Write.FailErr
					f.mu.Unlock()
					return totalWritten, err
				}
				if snap.Write.Stalled {
					f.waitStallUnlock(false)
					continue
				}
				if snap.Write.PendingDrop != 0 && remaining > 0 {
					if rawAct, consumed := f.gate.TakeDrop(false); rawAct != 0 {
						if consumed != nil {
							consumed.Store(true)
						}
						act := DropAction(rawAct)
						if act == DropSilent {
							f.mu.Unlock()
							return len(p), nil
						}
						f.teardownDropUnlock(act)
						return totalWritten, ErrDisconnected
					}
				}
				f.mu.Unlock()
				break
			}
		}

		n, err := f.c.Write(p[totalWritten : totalWritten+chunkLen])
		totalWritten += n
		if n > 0 {
			f.recordTransferred(false, n)
		}
		if err != nil {
			if gateErr := f.dirErr(false); gateErr != nil {
				return totalWritten, gateErr
			}
			return totalWritten, err
		}
		if n == 0 && chunkLen > 0 {
			return totalWritten, io.ErrShortWrite
		}
		if totalWritten >= len(p) {
			return totalWritten, nil
		}
	}
}

// Close closes the underlying [net.Conn] at most once and unblocks pending
// operations with [net.ErrClosed]. Close is safe to call concurrently and
// returns the cached result of the underlying Close call, including when an
// injected [StreamFault.DisconnectAfterBytes] or [FaultConn.DropNext]
// ([DropClose] or [DropReset]) closed it earlier.
func (f *FaultConn) Close() error {
	f.mu.Lock()
	useReset := f.disconnectReset
	f.gate.MarkClosed()
	f.pending = nil
	f.pendingErr = nil
	f.pendingMaxSeg = 0
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	_, err := f.teardownUnderlying(useReset, true)
	return err
}

type (
	readCloserConn  interface{ CloseRead() error }
	writeCloserConn interface{ CloseWrite() error }
	resetterConn    interface{ Reset() error }
	lingerConn      interface{ SetLinger(int) error }
	readBufferSizer interface{ SetReadBufferSize(int) error }
)

func resetUnderlyingConn(c net.Conn) (func() (bool, error), bool) {
	if rc, ok := c.(resetterConn); ok {
		return func() (bool, error) {
			err := rc.Reset()
			return errors.Is(err, errors.ErrUnsupported), err
		}, true
	}
	if lc, ok := c.(lingerConn); ok {
		return func() (bool, error) {
			if err := lc.SetLinger(0); err != nil {
				if errors.Is(err, errors.ErrUnsupported) {
					return true, err
				}
				return false, errors.Join(err, c.Close())
			}
			return false, c.Close()
		}, true
	}
	return nil, false
}

// Reset aborts the connection by forwarding Reset to the underlying [net.Conn]
// when supported (calling Reset() error if implemented, or SetLinger(0)
// followed by Close() for connections such as [*net.TCPConn] that implement
// SetLinger(int) error), marking [FaultConn] closed, discarding any staged
// [FaultConn] read buffers, and waking pending operations with [net.ErrClosed].
// The peer observes [syscall.ECONNRESET] and loses unread buffered data. Like
// [FaultConn.Close], the underlying Close or Reset runs at most once and its
// result is cached. If the underlying Conn supports neither method or its Reset
// or SetLinger(0) returns an error matching [errors.ErrUnsupported], Reset
// returns an error wrapping [errors.ErrUnsupported] and leaves [FaultConn]
// state unchanged.
func (f *FaultConn) Reset() error {
	closed, err := f.teardownUnderlying(true, false)
	if !closed {
		return err
	}
	f.mu.Lock()
	f.gate.MarkClosed()
	f.pending = nil
	f.pendingErr = nil
	f.pendingMaxSeg = 0
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	return err
}

// CloseRead forwards CloseRead to the underlying [net.Conn] and, on success,
// marks the inbound half of [FaultConn] closed, discards any staged [FaultConn]
// read buffers, and wakes pending inbound fault waits with [net.ErrClosed]. If
// an in-flight underlying Read wakes before [FaultConn] marks its inbound half
// closed, that call may return the underlying error; subsequent
// [FaultConn.Read] calls return [net.ErrClosed] (or [ErrDisconnected] after an
// injected disconnect). If the underlying Conn lacks CloseRead or returns an
// error, [FaultConn] state is left unchanged.
func (f *FaultConn) CloseRead() error {
	cr, ok := f.c.(readCloserConn)
	if !ok {
		return fmt.Errorf("wiretest: underlying conn does not support CloseRead: %w", errors.ErrUnsupported)
	}
	if err := cr.CloseRead(); err != nil {
		return err
	}
	f.mu.Lock()
	f.gate.MarkReadClosed()
	f.pending = nil
	f.pendingErr = nil
	f.pendingMaxSeg = 0
	f.deliverAt = time.Time{}
	f.mu.Unlock()
	return nil
}

// CloseWrite forwards CloseWrite to the underlying [net.Conn] and, on success,
// marks the outbound half of [FaultConn] closed and wakes pending outbound
// fault waits with [net.ErrClosed]. If an in-flight underlying Write wakes
// before [FaultConn] marks its outbound half closed, that call may return the
// underlying error; subsequent [FaultConn.Write] calls return [net.ErrClosed]
// (or [ErrDisconnected] after an injected disconnect). If the underlying Conn
// lacks CloseWrite or returns an error, [FaultConn] state is left unchanged.
func (f *FaultConn) CloseWrite() error {
	cw, ok := f.c.(writeCloserConn)
	if !ok {
		return fmt.Errorf("wiretest: underlying conn does not support CloseWrite: %w", errors.ErrUnsupported)
	}
	if err := cw.CloseWrite(); err != nil {
		return err
	}
	f.mu.Lock()
	f.gate.MarkWriteClosed()
	f.mu.Unlock()
	return nil
}

// SetLinger forwards linger configuration to the underlying [net.Conn] when
// supported, or returns [errors.ErrUnsupported]. It serializes with underlying
// teardown so a concurrent SetLinger cannot overwrite SetLinger(0) before
// Close runs during a fallback reset.
func (f *FaultConn) SetLinger(sec int) error {
	lc, ok := f.c.(lingerConn)
	if !ok {
		return fmt.Errorf("wiretest: underlying conn does not support SetLinger: %w", errors.ErrUnsupported)
	}
	f.lingerMu.Lock()
	defer f.lingerMu.Unlock()
	return lc.SetLinger(sec)
}

// SetReadBufferSize forwards dynamic read-buffer sizing to the underlying
// [net.Conn] when supported, or returns [errors.ErrUnsupported].
func (f *FaultConn) SetReadBufferSize(size int) error {
	rs, ok := f.c.(readBufferSizer)
	if !ok {
		return fmt.Errorf("wiretest: underlying conn does not support SetReadBufferSize: %w", errors.ErrUnsupported)
	}
	return rs.SetReadBufferSize(size)
}

// NetConn returns the underlying [net.Conn] wrapped by f, allowing helpers such
// as [Net.ConnInfo] to unwrap layered connections.
func (f *FaultConn) NetConn() net.Conn { return f.c }

// LocalAddr returns the underlying connection's local network address.
func (f *FaultConn) LocalAddr() net.Addr { return f.c.LocalAddr() }

// RemoteAddr returns the underlying connection's remote network address.
func (f *FaultConn) RemoteAddr() net.Addr { return f.c.RemoteAddr() }

// SetDeadline forwards t to the underlying [net.Conn] and, on success, updates
// the wrapper's read and write deadlines. Concurrent deadline updates are not
// serialized across the underlying connection and the wrapper.
func (f *FaultConn) SetDeadline(t time.Time) error {
	return f.setDeadline(t, f.c.SetDeadline)
}

// SetReadDeadline forwards t to the underlying [net.Conn] and, on success,
// updates the wrapper's read deadline. Concurrent deadline updates are not
// serialized across the underlying connection and the wrapper.
func (f *FaultConn) SetReadDeadline(t time.Time) error {
	return f.setReadDeadline(t, f.c.SetReadDeadline)
}

// SetWriteDeadline forwards t to the underlying [net.Conn] and, on success,
// updates the wrapper's write deadline. Concurrent deadline updates are not
// serialized across the underlying connection and the wrapper.
func (f *FaultConn) SetWriteDeadline(t time.Time) error {
	return f.setWriteDeadline(t, f.c.SetWriteDeadline)
}
