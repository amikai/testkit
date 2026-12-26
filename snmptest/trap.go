package snmptest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/lock"
)

var (
	oidSysUpTime = OID{1, 3, 6, 1, 2, 1, 1, 3, 0}
	oidSnmpTrap  = OID{1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0}
	oidSnmpTraps = OID{1, 3, 6, 1, 6, 3, 1, 1, 5}
)

// Trap represents an SNMPv1 Trap, SNMPv2c/v3 Trap, or SNMPv2c/v3 Inform
// captured by a [TrapReceiver].
type Trap struct {
	Seq           int            // 1-based monotonic sequence since [TrapReceiver.Start]
	ReceivedAt    time.Time      // UTC arrival time recorded by the receiver
	RemoteAddr    netip.AddrPort // unmapped sender address and port
	Version       Version        // SNMP protocol version on the wire
	PDUType       PDUType        // PDU tag ([PDUTrapV1], [PDUTrapV2], or [PDUInformRequest]; others only with ParseErr)
	Community     string         // SNMPv1 and SNMPv2c only
	UserName      string         // SNMPv3 only
	SecurityLevel SecurityLevel  // SNMPv3 only
	EngineID      []byte         // SNMPv3 only
	RequestID     int32          // SNMPv2c and SNMPv3 only
	SysUpTime     uint32         // sysUpTime.0 varbind, or [V1TrapPDU.Timestamp] for SNMPv1
	TrapOID       OID            // snmpTrapOID.0 varbind, or RFC 3584 mapping for SNMPv1 (nil if GenericTrap is 6 and Enterprise is empty)
	Enterprise    OID            // SNMPv1 only
	AgentAddr     netip.Addr     // SNMPv1 only
	GenericTrap   int32          // SNMPv1 only
	SpecificTrap  int32          // SNMPv1 only
	VarBinds      []VarBind      // all varbinds as received, including sysUpTime.0 and snmpTrapOID.0 on SNMPv2c and SNMPv3
	Raw           []byte         // full received datagram bytes
	ParseErr      error          // non-nil for malformed datagrams, failed SNMPv3 USM verification, or a PDU that is no trap or inform in Version
}

func cloneTrap(t Trap) Trap {
	out := t
	out.EngineID = bytes.Clone(t.EngineID)
	out.TrapOID = t.TrapOID.Clone()
	out.Enterprise = t.Enterprise.Clone()
	out.VarBinds = cloneVarBinds(t.VarBinds)
	out.Raw = bytes.Clone(t.Raw)
	return out
}

// TrapExchange describes a received Trap or Inform and its mutable ACK reply
// plan passed to the hook set by [TrapReceiver.SetOnTrap].
//
// Hooks run concurrently across per-packet goroutines. Do not block, do not
// call [TrapReceiver.Close], and do not retain [*TrapExchange] after returning.
type TrapExchange struct {
	Trap Trap

	// Response is pre-filled with the default GetResponse ACK for
	// PDUInformRequest, or empty for unacknowledged traps.
	Response Packet

	// Delay adds a close-aware wait before transmitting an Inform ACK.
	// Ignored when [TrapExchange.Drop] is called or when no response is
	// scheduled.
	Delay time.Duration

	action  exchangeAction
	rawResp []byte
}

// Drop suppresses the Inform ACK (or any scheduled response) and skips Delay.
// The last call among Drop, [TrapExchange.SendRaw], and [TrapExchange.SetError]
// wins.
func (e *TrapExchange) Drop() {
	e.action = actionDrop
	e.rawResp = nil
}

// SendRaw transmits a copy of b verbatim instead of encoding Response.
// The last call among [TrapExchange.Drop], SendRaw, and [TrapExchange.SetError]
// wins.
func (e *TrapExchange) SendRaw(b []byte) {
	e.action = actionRaw
	e.rawResp = bytes.Clone(b)
}

// SetError sets Response.ErrorStatus and Response.ErrorIndex and schedules
// Response to be transmitted. The last call among [TrapExchange.Drop],
// [TrapExchange.SendRaw], and SetError wins.
func (e *TrapExchange) SetError(status ErrorStatus, index int32) {
	e.Response.ErrorStatus = status
	e.Response.ErrorIndex = index
	e.action = actionReply
	e.rawResp = nil
}

// TrapReceiver is an in-process SNMPv1/v2c/v3 Trap and Inform receiver test
// double. It automatically acknowledges v2c and v3 InformRequests (including
// SNMPv3 engine discovery and USM authentication/encryption).
//
// [NewTrapReceiver] and [TrapReceiver.Start] with a nil
// [TrapReceiver.Conn] bind real UDP sockets and must not be used inside a
// [testing/synctest] bubble. See the package documentation for use inside a
// bubble.
type TrapReceiver struct {
	// Addr is the dialable UDP address populated by [TrapReceiver.Start]
	// (read-only afterward). Unspecified addresses rewrite to 127.0.0.1:<port>
	// or [::1]:<port>.
	Addr string

	// Conn is an optional [net.PacketConn] configured before
	// [TrapReceiver.Start]. If nil, [TrapReceiver.Start] binds udp4 127.0.0.1:0
	// (falling back to udp6 [::1]:0).
	Conn net.PacketConn

	t testing.TB

	mu        lock.Mutex
	started   bool
	closed    bool
	serveErr  error
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	notify    chan struct{}
	wg        sync.WaitGroup

	core trapCore
}

// NewTrapReceiver starts a [TrapReceiver] bound to t, registers
// [TrapReceiver.Close] with t.Cleanup, and reports panics in the hook set by
// [TrapReceiver.SetOnTrap] and unexpected socket errors via t.Errorf. Do not
// call inside a [testing/synctest] bubble.
func NewTrapReceiver(t testing.TB) *TrapReceiver {
	t.Helper()
	r := NewUnstartedTrapReceiver(t)
	r.Start()
	return r
}

// NewUnstartedTrapReceiver returns an unstarted [TrapReceiver] with a default
// RFC 3411 EngineID and EngineBoots set to 1. Configure [TrapReceiver.Conn],
// users, or hooks before calling [TrapReceiver.Start].
//
// Errors are reported on t, and [TrapReceiver.Close] is registered with t.Cleanup.
// Pass nil outside a test: errors then go to the [log] package and the caller
// must call Close.
func NewUnstartedTrapReceiver(t testing.TB) *TrapReceiver {
	r := &TrapReceiver{
		core:   newTrapCore(newUSMProcessor()),
		notify: make(chan struct{}),
	}
	r.t = t
	if t != nil {
		t.Cleanup(r.Close)
	}
	return r
}

// Start binds a loopback UDP socket if Conn is nil and begins receiving traps
// and informs. Start panics if already started, closed, or Conn.LocalAddr
// returns nil.
func (r *TrapReceiver) Start() {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.started {
		panic("snmptest: TrapReceiver already started")
	}
	if r.closed {
		panic("snmptest: TrapReceiver already closed")
	}
	if r.notify == nil {
		r.notify = make(chan struct{})
	}
	r.core.ensureDefaults(newUSMProcessor())
	if r.Conn == nil {
		r.Conn = listenLoopbackUDP()
	}
	localAddr := r.Conn.LocalAddr()
	if localAddr == nil {
		panic("snmptest: TrapReceiver.Conn.LocalAddr returned nil")
	}

	r.Addr = dialableAddr(localAddr)
	r.core.startTime = time.Now()
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.started = true
	r.wg.Add(1)
	go r.serve(r.ctx, r.Conn)
}

// Close cancels active delays, closes Conn, wakes blocked
// [TrapReceiver.WaitFor] callers, and waits for all goroutines. Close is
// idempotent and safe on unstarted receivers and across goroutines.
func (r *TrapReceiver) Close() {
	r.mu.Lock()
	if r.closed {
		done := r.closeDone
		r.mu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	wasStarted := r.started
	r.closed = true
	closeDone := make(chan struct{})
	r.closeDone = closeDone
	cancel, conn := r.cancel, r.Conn
	r.broadcastLocked()
	r.mu.Unlock()

	defer close(closeDone)
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	if wasStarted {
		r.wg.Wait()
	}
}

// Host returns the host portion of r.Addr, or "" if unstarted or unparseable.
func (r *TrapReceiver) Host() string {
	return splitHost(r.Addr)
}

// Port returns the UDP port of r.Addr, or 0 if unstarted or unparseable.
func (r *TrapReceiver) Port() uint16 {
	return splitPort(r.Addr)
}

// SetUser registers or replaces an SNMPv3 USM user. For SNMPv3 Traps, users
// with a non-empty EngineID match that sender EngineID first, falling back to a
// user with an empty EngineID. Panics if [V3User.Validate] returns an error.
func (r *TrapReceiver) SetUser(u V3User) {
	if err := u.Validate(); err != nil {
		panic(err)
	}
	cloned := u.Clone()
	r.mu.Lock()
	r.core.setUser(cloned)
	r.mu.Unlock()
}

// DeleteUser removes all SNMPv3 USM user entries with the given name.
func (r *TrapReceiver) DeleteUser(name string) {
	r.mu.Lock()
	delete(r.core.users, name)
	r.mu.Unlock()
}

// SetEngineID replaces the receiver's authoritative SNMPv3 EngineID (used for
// SNMPv3 InformRequests). It panics if id is empty.
func (r *TrapReceiver) SetEngineID(id []byte) {
	if len(id) == 0 {
		panic("snmptest: EngineID must not be empty")
	}
	r.mu.Lock()
	r.core.engineID = bytes.Clone(id)
	r.mu.Unlock()
}

// EngineID returns a copy of the receiver's authoritative SNMPv3 EngineID.
func (r *TrapReceiver) EngineID() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.core.engineID)
}

// SetEngineBoots sets the receiver's SNMPv3 snmpEngineBoots value.
func (r *TrapReceiver) SetEngineBoots(boots int32) {
	r.mu.Lock()
	r.core.engineBoots = boots
	r.mu.Unlock()
}

// Traps returns a deep-copied snapshot of all traps and informs recorded since
// [TrapReceiver.Start] or the last [TrapReceiver.Reset].
func (r *TrapReceiver) Traps() []Trap {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.core.trapsSnapshot()
}

// Count returns the number of traps and informs recorded since
// [TrapReceiver.Start] or the last [TrapReceiver.Reset], including records with
// a [Trap.ParseErr].
func (r *TrapReceiver) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.core.traps)
}

// Reset clears recorded traps and resets [TrapReceiver.Count] to 0. [Trap.Seq]
// continues increasing monotonically from [TrapReceiver.Start]. Active
// [TrapReceiver.WaitFor] callers are woken.
func (r *TrapReceiver) Reset() {
	r.mu.Lock()
	r.core.reset()
	r.broadcastLocked()
	r.mu.Unlock()
}

// SetOnTrap sets a per-packet hook invoked concurrently across per-packet
// goroutines after each trap or inform is recorded. Pass nil to clear the hook.
// Hooks must not block or call [TrapReceiver.Close].
func (r *TrapReceiver) SetOnTrap(fn func(*TrapExchange)) {
	r.mu.Lock()
	r.core.onTrap = fn
	r.mu.Unlock()
}

// WaitFor blocks until a recorded trap satisfies pred, or until ctx is
// canceled, the [TrapReceiver] is closed, or the receive loop fails.
// Already-recorded traps are checked first in arrival order. pred is evaluated
// outside the receiver mutex on detached copies. Calling [TrapReceiver.Reset]
// concurrently with WaitFor may still return a trap snapshotted before the
// reset; call [TrapReceiver.Reset] before starting the next WaitFor to separate
// test phases. Panics if pred is nil.
func (r *TrapReceiver) WaitFor(ctx context.Context, pred func(Trap) bool) (Trap, error) {
	if pred == nil {
		panic("snmptest: WaitFor predicate is nil")
	}

	scannedIdx := 0
	var gen uint64
	haveGen := false

	for {
		// Read before the scan, so a record stored before ctx ended still wins.
		ctxErr := ctx.Err()
		r.mu.Lock()
		if !haveGen {
			gen = r.core.gen
			haveGen = true
		} else if r.core.gen != gen {
			gen = r.core.gen
			scannedIdx = 0
		}

		var batch []Trap
		if scannedIdx < len(r.core.traps) {
			batch = make([]Trap, len(r.core.traps)-scannedIdx)
			for i, t := range r.core.traps[scannedIdx:] {
				batch[i] = cloneTrap(t)
			}
			scannedIdx = len(r.core.traps)
		}
		closed := r.closed
		serveErr := r.serveErr
		ch := r.waitChanLocked()
		r.mu.Unlock()

		for _, t := range batch {
			if pred(t) {
				return t, nil
			}
		}

		if closed {
			return Trap{}, fmt.Errorf("snmptest: WaitFor aborted: %w: %w", ErrClosed, net.ErrClosed)
		}
		if serveErr != nil {
			return Trap{}, fmt.Errorf("snmptest: WaitFor aborted: %w", serveErr)
		}
		if ctxErr != nil {
			return Trap{}, fmt.Errorf("snmptest: WaitFor failed: %w", ctxErr)
		}

		select {
		case <-ch:
		case <-ctx.Done():
		}
	}
}

func (r *TrapReceiver) waitChanLocked() <-chan struct{} {
	if r.notify == nil {
		r.notify = make(chan struct{})
	}
	return r.notify
}

func (r *TrapReceiver) broadcastLocked() {
	if r.notify != nil {
		close(r.notify)
		r.notify = make(chan struct{})
	}
}

func (r *TrapReceiver) failServe(err error) {
	r.mu.Lock()
	if !r.closed && r.serveErr == nil {
		r.serveErr = err
		r.broadcastLocked()
	}
	r.mu.Unlock()
}

func (r *TrapReceiver) recordTrap(t Trap) (Trap, func(*TrapExchange)) {
	now := time.Now()
	r.mu.Lock()
	recorded, onTrap := r.core.recordTrap(now, !r.closed, t)
	if !r.closed {
		r.broadcastLocked()
	}
	r.mu.Unlock()
	return recorded, onTrap
}

func (r *TrapReceiver) serve(ctx context.Context, conn net.PacketConn) {
	defer r.wg.Done()
	buf := make([]byte, readBufferSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 {
			r.handleDatagram(ctx, conn, bytes.Clone(buf[:n]), addr)
		}
		if err != nil {
			if !wasClosing {
				r.failServe(err)
				r.reportError("snmptest: TrapReceiver receive loop exited on ReadFrom error: %v", err)
			}
			return
		}
	}
}

// handleDatagram records one datagram on the receive loop, so Seq and Traps
// follow arrival order, and answers it on its own goroutine, so a slow hook or
// Delay does not hold up later datagrams.
func (r *TrapReceiver) handleDatagram(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr) {
	remoteAP, _ := addrToAddrPort(addr)
	parsed := parseTrapDatagram(raw)

	now := time.Now()
	r.mu.Lock()
	snap := r.core.snapshotFor(now, parsed)
	r.mu.Unlock()

	ev := evalTrapDatagram(&r.core.stats, parsed, snap, remoteAP, raw)
	var onTrap func(*TrapExchange)
	if ev.record {
		ev.ex.Trap, onTrap = r.recordTrap(ev.trap)
	}
	r.wg.Add(1)
	go r.respond(ctx, conn, addr, snap.usm, ev, onTrap)
}

func (r *TrapReceiver) respond(ctx context.Context, conn net.PacketConn, addr net.Addr, usm *usmProcessor, ev trapEvalResult, onTrap func(*TrapExchange)) {
	defer r.wg.Done()

	if ev.immediateErr != nil {
		if ctx.Err() == nil {
			r.reportError("snmptest: TrapReceiver encode Report failed: %v", ev.immediateErr)
		}
	} else if ev.immediateWire != nil {
		r.writeWire(ctx, conn, addr, ev.immediateWire)
	}
	if !ev.record {
		return
	}

	if onTrap != nil && !r.invokeOnTrap(onTrap, ev.ex) {
		return
	}

	if ev.ex.action == actionDrop {
		return
	}
	if !sleepContext(ctx, max(ev.ex.Delay, 0)) {
		return
	}

	wire, _, send, err := encodeTrapExchange(usm, ev.ex, ev.respUser)
	if err != nil {
		if ctx.Err() == nil {
			r.reportError("snmptest: TrapReceiver encode response failed: %v", err)
		}
		return
	}
	if !send {
		return
	}
	r.writeWire(ctx, conn, addr, wire)
}

func (r *TrapReceiver) writeWire(ctx context.Context, conn net.PacketConn, addr net.Addr, wire []byte) {
	n, err := conn.WriteTo(wire, addr)
	if err == nil && n != len(wire) {
		err = io.ErrShortWrite
	}
	if err != nil && ctx.Err() == nil {
		r.reportError("snmptest: TrapReceiver write response failed: %v", err)
	}
}

func (r *TrapReceiver) invokeOnTrap(fn func(*TrapExchange), ex *TrapExchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			r.reportError("snmptest: panic in OnTrap: %v", rec)
			ok = false
		} else if !normalReturn {
			r.reportError("snmptest: OnTrap exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
}

func (r *TrapReceiver) reportError(format string, args ...any) {
	if r.t != nil {
		r.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
