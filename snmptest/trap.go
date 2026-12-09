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
	PDUType       PDUType        // PDU tag ([PDUTrapV1], [PDUTrapV2], or [PDUInformRequest])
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
	ParseErr      error          // non-nil for malformed datagrams or failed SNMPv3 USM verification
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
// [NewTrapReceiver], [NewTestTrapReceiver], and [TrapReceiver.Start] with a nil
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

	mu        sync.Mutex
	started   bool
	closed    bool
	serveErr  error
	startTime time.Time
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	notify    chan struct{}
	wg        sync.WaitGroup

	engineID    []byte
	engineBoots int32
	users       map[string][]V3User
	usm         *usmProcessor
	stats       usmStats

	onTrap func(*TrapExchange)

	seq   int
	gen   uint64
	traps []Trap
}

// NewTrapReceiver starts and returns a [TrapReceiver] bound to a loopback UDP
// port. Do not call inside a [testing/synctest] bubble.
func NewTrapReceiver() *TrapReceiver {
	r := NewUnstartedTrapReceiver()
	r.Start()
	return r
}

// NewTestTrapReceiver starts a [TrapReceiver] bound to t, registers
// [TrapReceiver.Close] with t.Cleanup, and reports panics in the hook set by
// [TrapReceiver.SetOnTrap] and unexpected socket errors via t.Errorf. Do not
// call inside a [testing/synctest] bubble.
func NewTestTrapReceiver(t testing.TB) *TrapReceiver {
	t.Helper()
	r := NewUnstartedTrapReceiver()
	r.t = t
	r.Start()
	t.Cleanup(r.Close)
	return r
}

// NewUnstartedTrapReceiver returns an unstarted [TrapReceiver] with a default
// RFC 3411 EngineID and EngineBoots set to 1. Configure [TrapReceiver.Conn],
// users, or hooks before calling [TrapReceiver.Start].
func NewUnstartedTrapReceiver() *TrapReceiver {
	return &TrapReceiver{
		engineID:    bytes.Clone(defaultTrapEngineID),
		engineBoots: 1,
		usm:         newUSMProcessor(),
		notify:      make(chan struct{}),
	}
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
	if r.usm == nil {
		r.usm = newUSMProcessor()
	}
	if len(r.engineID) == 0 {
		r.engineID = bytes.Clone(defaultTrapEngineID)
	}
	if r.Conn == nil {
		r.Conn = listenLoopbackUDP()
	}
	localAddr := r.Conn.LocalAddr()
	if localAddr == nil {
		panic("snmptest: TrapReceiver.Conn.LocalAddr returned nil")
	}

	r.Addr = dialableAddr(localAddr)
	r.startTime = time.Now()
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
	if r.users == nil {
		r.users = make(map[string][]V3User)
	}
	list := r.users[cloned.Name]
	replaced := false
	for i := range list {
		if bytes.Equal(list[i].EngineID, cloned.EngineID) {
			list[i] = cloned
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, cloned)
	}
	r.users[cloned.Name] = list
	r.mu.Unlock()
}

// DeleteUser removes all SNMPv3 USM user entries with the given name.
func (r *TrapReceiver) DeleteUser(name string) {
	r.mu.Lock()
	delete(r.users, name)
	r.mu.Unlock()
}

// SetEngineID replaces the receiver's authoritative SNMPv3 EngineID (used for
// SNMPv3 InformRequests). It panics if id is empty.
func (r *TrapReceiver) SetEngineID(id []byte) {
	if len(id) == 0 {
		panic("snmptest: EngineID must not be empty")
	}
	r.mu.Lock()
	r.engineID = bytes.Clone(id)
	r.mu.Unlock()
}

// EngineID returns a copy of the receiver's authoritative SNMPv3 EngineID.
func (r *TrapReceiver) EngineID() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.engineID)
}

// SetEngineBoots sets the receiver's SNMPv3 snmpEngineBoots value.
func (r *TrapReceiver) SetEngineBoots(boots int32) {
	r.mu.Lock()
	r.engineBoots = boots
	r.mu.Unlock()
}

// Traps returns a deep-copied snapshot of all traps and informs recorded since
// [TrapReceiver.Start] or the last [TrapReceiver.Reset].
func (r *TrapReceiver) Traps() []Trap {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.traps) == 0 {
		return nil
	}
	out := make([]Trap, len(r.traps))
	for i, t := range r.traps {
		out[i] = cloneTrap(t)
	}
	return out
}

// Count returns the number of traps and informs recorded since
// [TrapReceiver.Start] or the last [TrapReceiver.Reset].
func (r *TrapReceiver) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.traps)
}

// Reset clears recorded traps and resets [TrapReceiver.Count] to 0. [Trap.Seq]
// continues increasing monotonically from [TrapReceiver.Start]. Active
// [TrapReceiver.WaitFor] callers are woken.
func (r *TrapReceiver) Reset() {
	r.mu.Lock()
	r.traps = nil
	r.gen++
	r.broadcastLocked()
	r.mu.Unlock()
}

// SetOnTrap sets a per-packet hook invoked concurrently across per-packet
// goroutines after each trap or inform is recorded. Pass nil to clear the hook.
// Hooks must not block or call [TrapReceiver.Close].
func (r *TrapReceiver) SetOnTrap(fn func(*TrapExchange)) {
	r.mu.Lock()
	r.onTrap = fn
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
		r.mu.Lock()
		if !haveGen {
			gen = r.gen
			haveGen = true
		} else if r.gen != gen {
			gen = r.gen
			scannedIdx = 0
		}

		var batch []Trap
		if scannedIdx < len(r.traps) {
			batch = make([]Trap, len(r.traps)-scannedIdx)
			for i, t := range r.traps[scannedIdx:] {
				batch[i] = cloneTrap(t)
			}
			scannedIdx = len(r.traps)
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

		select {
		case <-ch:
		case <-ctx.Done():
			return Trap{}, fmt.Errorf("snmptest: WaitFor failed: %w", ctx.Err())
		}
	}
}

func (r *TrapReceiver) lookupUser(name string, engineID []byte) (V3User, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookupUserLocked(name, engineID)
}

func (r *TrapReceiver) lookupUserLocked(name string, engineID []byte) (V3User, bool) {
	list := r.users[name]
	if len(list) == 0 {
		return V3User{}, false
	}
	if len(engineID) > 0 {
		for _, u := range list {
			if bytes.Equal(u.EngineID, engineID) {
				return u.Clone(), true
			}
		}
	}
	for _, u := range list {
		if len(u.EngineID) == 0 {
			return u.Clone(), true
		}
	}
	if len(engineID) == 0 {
		return list[0].Clone(), true
	}
	return V3User{}, false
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
	t.ReceivedAt = time.Now().UTC()
	r.mu.Lock()
	r.seq++
	t.Seq = r.seq
	onTrap := r.onTrap
	if !r.closed {
		r.traps = append(r.traps, cloneTrap(t))
		r.broadcastLocked()
	}
	r.mu.Unlock()
	return t, onTrap
}

func (r *TrapReceiver) serve(ctx context.Context, conn net.PacketConn) {
	defer r.wg.Done()
	buf := make([]byte, readBufferSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 {
			raw := bytes.Clone(buf[:n])
			r.wg.Add(1)
			go r.handleDatagram(ctx, conn, raw, addr)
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

func (r *TrapReceiver) handleDatagram(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr) {
	defer r.wg.Done()

	remoteAP, _ := addrToAddrPort(addr)
	ver, err := peekPacketVersion(raw)
	if err != nil {
		t, onTrap := r.recordTrap(Trap{
			RemoteAddr: remoteAP,
			Raw:        bytes.Clone(raw),
			ParseErr:   err,
		})
		r.finishTrapExchange(ctx, conn, addr, &TrapExchange{Trap: t, action: actionDrop}, nil, onTrap)
		return
	}

	switch ver {
	case Version1, Version2c:
		r.handleV1V2c(ctx, conn, raw, addr, remoteAP, ver)
	case Version3:
		r.handleV3(ctx, conn, raw, addr, remoteAP)
	default:
		t, onTrap := r.recordTrap(Trap{
			RemoteAddr: remoteAP,
			Version:    ver,
			Raw:        bytes.Clone(raw),
			ParseErr:   fmt.Errorf("snmptest: unsupported SNMP version %d", ver),
		})
		r.finishTrapExchange(ctx, conn, addr, &TrapExchange{Trap: t, action: actionDrop}, nil, onTrap)
	}
}

func (r *TrapReceiver) handleV1V2c(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr, remoteAP netip.AddrPort, ver Version) {
	pkt, err := UnmarshalPacket(raw)
	if err != nil {
		t, onTrap := r.recordTrap(Trap{
			RemoteAddr: remoteAP,
			Version:    ver,
			Raw:        bytes.Clone(raw),
			ParseErr:   err,
		})
		r.finishTrapExchange(ctx, conn, addr, &TrapExchange{Trap: t, action: actionDrop}, nil, onTrap)
		return
	}

	trap := trapFromPacket(remoteAP, pkt, raw)
	ex := &TrapExchange{action: actionDrop}
	if pkt.PDUType == PDUInformRequest {
		ex.action = actionReply
		ex.Response = Packet{
			Version:   pkt.Version,
			Community: pkt.Community,
			PDUType:   PDUGetResponse,
			RequestID: pkt.RequestID,
			VarBinds:  cloneVarBinds(pkt.VarBinds),
		}
	}

	recorded, onTrap := r.recordTrap(trap)
	ex.Trap = recorded
	r.finishTrapExchange(ctx, conn, addr, ex, nil, onTrap)
}

func (r *TrapReceiver) handleV3(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr, remoteAP netip.AddrPort) {
	parsed, err := parseV3Raw(raw)
	if err != nil {
		t, onTrap := r.recordTrap(Trap{
			RemoteAddr: remoteAP,
			Version:    Version3,
			Raw:        bytes.Clone(raw),
			ParseErr:   err,
		})
		r.finishTrapExchange(ctx, conn, addr, &TrapExchange{Trap: t, action: actionDrop}, nil, onTrap)
		return
	}

	h := parsed.header
	if h.Flags&v3FlagReportable != 0 {
		r.handleV3Reportable(ctx, conn, raw, addr, remoteAP, parsed)
		return
	}

	pkt, matchedUser, err := r.usm.decodeV3MessageWithUser(raw, r.lookupUser, true)
	if err != nil {
		t, onTrap := r.recordTrap(Trap{
			RemoteAddr:    remoteAP,
			Version:       Version3,
			UserName:      h.UserName,
			SecurityLevel: SecurityLevel(h.Flags & (v3FlagAuth | v3FlagPriv)),
			EngineID:      bytes.Clone(h.EngineID),
			Raw:           bytes.Clone(raw),
			ParseErr:      err,
		})
		r.finishTrapExchange(ctx, conn, addr, &TrapExchange{Trap: t, action: actionDrop}, nil, onTrap)
		return
	}

	trap := trapFromPacket(remoteAP, pkt, raw)
	ex := &TrapExchange{action: actionDrop}
	var respUser *V3User
	if pkt.PDUType == PDUInformRequest {
		ex.action = actionReply
		ctxEngineID := pkt.V3.ContextEngineID
		if len(ctxEngineID) == 0 {
			ctxEngineID = pkt.V3.EngineID
		}
		ex.Response = Packet{
			Version:   Version3,
			PDUType:   PDUGetResponse,
			RequestID: pkt.RequestID,
			VarBinds:  cloneVarBinds(pkt.VarBinds),
			V3: &V3Header{
				MsgID:           pkt.V3.MsgID,
				MaxSize:         v3DefaultMaxSize,
				Flags:           pkt.V3.Flags & (v3FlagAuth | v3FlagPriv),
				SecurityModel:   v3SecurityUSM,
				EngineID:        bytes.Clone(pkt.V3.EngineID),
				EngineBoots:     pkt.V3.EngineBoots,
				EngineTime:      pkt.V3.EngineTime,
				UserName:        pkt.V3.UserName,
				ContextEngineID: bytes.Clone(ctxEngineID),
				ContextName:     pkt.V3.ContextName,
			},
		}
		if pkt.V3.Flags&(v3FlagAuth|v3FlagPriv) != 0 {
			respUser = matchedUser
		}
	}

	recorded, onTrap := r.recordTrap(trap)
	ex.Trap = recorded
	r.finishTrapExchange(ctx, conn, addr, ex, respUser, onTrap)
}

func (r *TrapReceiver) handleV3Reportable(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr, remoteAP netip.AddrPort, parsed parsedV3Raw) {
	h := parsed.header

	r.mu.Lock()
	engineID := bytes.Clone(r.engineID)
	boots := r.engineBoots
	engTime := elapsedEngineTime(r.startTime)
	user, hasUser := r.lookupUserLocked(h.UserName, engineID)
	r.mu.Unlock()

	res := r.usm.verifyAuthoritativeV3(raw, parsed, engineID, boots, engTime, user, hasUser, &r.stats)
	if !res.ok {
		if !res.malformed {
			wire, err := r.usm.encodeV3Message(res.report, res.reportUser)
			if err != nil {
				if ctx.Err() == nil {
					r.reportError("snmptest: TrapReceiver encode Report failed: %v", err)
				}
			} else {
				r.writeWire(ctx, conn, addr, wire)
			}
		}
		if !res.isHandshake() {
			t, onTrap := r.recordTrap(Trap{
				RemoteAddr:    remoteAP,
				Version:       Version3,
				UserName:      h.UserName,
				SecurityLevel: SecurityLevel(h.Flags & (v3FlagAuth | v3FlagPriv)),
				EngineID:      bytes.Clone(h.EngineID),
				Raw:           bytes.Clone(raw),
				ParseErr:      res.err,
			})
			r.finishTrapExchange(ctx, conn, addr, &TrapExchange{Trap: t, action: actionDrop}, nil, onTrap)
		}
		return
	}

	pkt := res.packet
	if pkt.PDUType != PDUInformRequest && pkt.PDUType != PDUTrapV2 {
		return
	}

	trap := trapFromPacket(remoteAP, pkt, raw)
	ex := &TrapExchange{action: actionDrop}
	var respUser *V3User

	if pkt.PDUType == PDUInformRequest {
		ctxEngineID := pkt.V3.ContextEngineID
		if len(ctxEngineID) == 0 {
			ctxEngineID = engineID
		}
		ex.action = actionReply
		ex.Response = Packet{
			Version:   Version3,
			PDUType:   PDUGetResponse,
			RequestID: pkt.RequestID,
			VarBinds:  cloneVarBinds(pkt.VarBinds),
			V3: &V3Header{
				MsgID:           pkt.V3.MsgID,
				MaxSize:         v3DefaultMaxSize,
				Flags:           pkt.V3.Flags & (v3FlagAuth | v3FlagPriv),
				SecurityModel:   v3SecurityUSM,
				EngineID:        bytes.Clone(engineID),
				EngineBoots:     boots,
				EngineTime:      engTime,
				UserName:        res.user.Name,
				ContextEngineID: bytes.Clone(ctxEngineID),
				ContextName:     pkt.V3.ContextName,
			},
		}
		if pkt.V3.Flags&(v3FlagAuth|v3FlagPriv) != 0 {
			u := res.user
			respUser = &u
		}
	}

	recorded, onTrap := r.recordTrap(trap)
	ex.Trap = recorded
	r.finishTrapExchange(ctx, conn, addr, ex, respUser, onTrap)
}

func (r *TrapReceiver) finishTrapExchange(
	ctx context.Context,
	conn net.PacketConn,
	addr net.Addr,
	ex *TrapExchange,
	respUser *V3User,
	onTrap func(*TrapExchange),
) {
	if onTrap != nil && !r.invokeOnTrap(onTrap, ex) {
		return
	}
	if ex.action == actionDrop {
		return
	}
	if !sleepContext(ctx, max(ex.Delay, 0)) {
		return
	}

	var wire []byte
	if ex.action == actionRaw {
		wire = ex.rawResp
	} else {
		var err error
		if ex.Response.Version == Version3 {
			wire, err = r.usm.encodeV3Message(ex.Response, respUser)
		} else {
			wire, err = MarshalPacket(ex.Response)
		}
		if err != nil {
			if ctx.Err() == nil {
				r.reportError("snmptest: TrapReceiver encode response failed: %v", err)
			}
			return
		}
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
	if r.t == nil {
		fn(ex)
		return true
	}
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			r.t.Errorf("snmptest: panic in OnTrap: %v", rec)
			ok = false
		} else if !normalReturn {
			r.t.Errorf("snmptest: OnTrap exited via runtime.Goexit")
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

func trapFromPacket(remoteAP netip.AddrPort, pkt Packet, raw []byte) Trap {
	t := Trap{
		RemoteAddr: remoteAP,
		Version:    pkt.Version,
		PDUType:    pkt.PDUType,
		Community:  pkt.Community,
		RequestID:  pkt.RequestID,
		VarBinds:   cloneVarBinds(pkt.VarBinds),
		Raw:        bytes.Clone(raw),
	}
	if pkt.V3 != nil {
		t.UserName = pkt.V3.UserName
		t.SecurityLevel = SecurityLevel(pkt.V3.Flags & (v3FlagAuth | v3FlagPriv))
		t.EngineID = bytes.Clone(pkt.V3.EngineID)
	}

	if pkt.PDUType == PDUTrapV1 && pkt.TrapV1 != nil {
		t.Enterprise = pkt.TrapV1.Enterprise.Clone()
		t.AgentAddr = pkt.TrapV1.AgentAddr
		t.GenericTrap = pkt.TrapV1.GenericTrap
		t.SpecificTrap = pkt.TrapV1.SpecificTrap
		t.SysUpTime = pkt.TrapV1.Timestamp
		switch {
		case pkt.TrapV1.GenericTrap >= 0 && pkt.TrapV1.GenericTrap <= 5:
			t.TrapOID = append(oidSnmpTraps.Clone(), uint32(pkt.TrapV1.GenericTrap+1))
		case pkt.TrapV1.GenericTrap == 6 && len(pkt.TrapV1.Enterprise) > 0 && pkt.TrapV1.SpecificTrap >= 0:
			t.TrapOID = append(append(pkt.TrapV1.Enterprise.Clone(), 0), uint32(pkt.TrapV1.SpecificTrap))
		}
		return t
	}

	for _, vb := range pkt.VarBinds {
		if vb.OID.Equal(oidSysUpTime) && vb.Value.Type() == TypeTimeTicks {
			t.SysUpTime, _ = vb.Value.Uint32()
		} else if vb.OID.Equal(oidSnmpTrap) && vb.Value.Type() == TypeObjectIdentifier {
			t.TrapOID, _ = vb.Value.OID()
		}
	}
	return t
}
