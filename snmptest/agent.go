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

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
)

// Exchange describes a received SNMP request and its mutable reply plan passed
// to the hook set by [Agent.SetOnPacket].
//
// Hooks run concurrently across per-packet goroutines. Do not block, do not
// call [Agent.Close], and do not retain [*Exchange] after the hook returns.
type Exchange struct {
	Seq           int            // 1-based request sequence
	RemoteAddr    netip.AddrPort // unmapped client address and port
	Request       Packet         // decoded SNMP request (header-only when v3 decryption failed)
	RequestRaw    []byte         // fresh copy of the full received datagram
	Authenticated bool           // true if community or SNMPv3 USM credentials matched
	IsDiscovery   bool           // true for SNMPv3 empty-engineID discovery probes

	// Response is pre-filled with the default GetResponse or SNMPv3 Report PDU.
	// The agent drops a request with a wrong community, an SNMPv1 GetBulk, and
	// an invalid SNMPv3 message without the reportable flag, unless the hook
	// calls SendRaw or SetError.
	Response Packet

	// Delay is the close-aware wait before transmitting Response. It is
	// pre-populated from [Agent.SetDelay] before the [Agent.SetOnPacket] hook
	// runs; hooks may add to it (ex.Delay += d), override it (ex.Delay = d), or
	// clear it (ex.Delay = 0). Negative values clamp to 0, and [Exchange.Drop]
	// skips the delay.
	Delay time.Duration

	action  exchangeAction
	rawResp []byte
}

// Drop discards the request without sending a reply and skips any SET mutation
// and response delay. The last call among Drop, [Exchange.SendRaw], and
// [Exchange.SetError] wins.
func (e *Exchange) Drop() {
	e.action = actionDrop
	e.rawResp = nil
}

// SendRaw transmits a copy of b verbatim instead of encoding Response, and
// skips any SET mutation. Passing nil or an empty slice sends a 0-byte UDP
// datagram. The last call among [Exchange.Drop], SendRaw, and
// [Exchange.SetError] wins.
func (e *Exchange) SendRaw(b []byte) {
	e.action = actionRaw
	e.rawResp = bytes.Clone(b)
}

// SetError sets Response.ErrorStatus and Response.ErrorIndex and schedules
// Response to be transmitted. A non-zero status prevents SET mutations.
// The last call among [Exchange.Drop], [Exchange.SendRaw], and SetError wins.
func (e *Exchange) SetError(status ErrorStatus, index int32) {
	e.Response.ErrorStatus = status
	e.Response.ErrorIndex = index
	e.action = actionReply
	e.rawResp = nil
}

// RecordedRequest captures a request received by an [Agent].
type RecordedRequest struct {
	Seq           int            // 1-based monotonic sequence since [Agent.Start]
	ReceivedAt    time.Time      // UTC arrival time recorded by the agent
	RemoteAddr    netip.AddrPort // unmapped sender address and port
	Packet        Packet         // decoded SNMP request (header-only when SNMPv3 decryption failed)
	Raw           []byte         // full received datagram bytes
	Authenticated bool           // true if community or SNMPv3 USM credentials matched
	IsDiscovery   bool           // true for SNMPv3 empty-engineID discovery probes
}

func cloneRecordedRequest(r RecordedRequest) RecordedRequest {
	out := r
	out.Packet = r.Packet.Clone()
	out.Raw = bytes.Clone(r.Raw)
	return out
}

// Agent is an in-process SNMPv1, SNMPv2c, and SNMPv3 Command Responder test
// double backed by an ordered in-memory MIB store.
//
// Agent serves Get, GetNext, GetBulk, and atomic two-phase Set over UDP for
// SNMPv1 (RFC 1157), SNMPv2c (RFC 3416), and SNMPv3 USM (RFC 3412, RFC 3414,
// RFC 3826, and RFC 7860) with MD5, SHA-1, SHA-224, SHA-256, SHA-384, and
// SHA-512 authentication and DES, AES-128, AES-192, and AES-256 privacy
// (Blumenthal and Reeder key-extension variants). Agent handles SNMPv3
// engineID discovery and timeliness Report PDUs automatically. GetBulk caps
// its accumulated varbind payload at 8192 bytes by default (or lower when the
// SNMPv3 client's msgMaxSize minus envelope overhead is smaller), always
// including non-repeaters and at least one repetition row before applying the
// final UDP/msgMaxSize trim. When a response exceeds the UDP size limit or the
// client's msgMaxSize, GetBulk returns fewer variable bindings (down to 0
// varbinds with [ErrNoError] if even the first varbind exceeds the limit) and
// other requests return [ErrTooBig].
//
// Agent is intentionally lenient for test setups. A SET may create a new
// object or change an existing object's value type. SNMPv3 requests are
// answered for any contextEngineID and contextName and for msgID or msgMaxSize
// values outside RFC 3412 section 6 (clamping msgMaxSize values from 1 through
// 483 to 484). A request with privacy enabled without authentication receives
// a Report PDU instead of silent discard. MIB file parsing, VACM access
// control, and SNMP over TCP or DTLS are out of scope.
//
// # testing/synctest
//
// [NewAgent] and [Agent.Start] with a nil [Agent.PacketConn] bind real UDP
// sockets and must not be used inside a [testing/synctest] bubble. Inside a
// bubble, construct an Agent with [NewUnstartedAgent] and assign an in-memory
// UDP endpoint from [github.com/amikai/antlion/wiretest] to [Agent.PacketConn]
// before calling [Agent.Start].
type Agent struct {
	// Addr is the dialable UDP address populated by [Agent.Start] (read-only
	// afterward). Unspecified addresses rewrite to 127.0.0.1:<port> or
	// [::1]:<port>.
	Addr string

	// PacketConn is an optional [net.PacketConn] configured before [Agent.Start]. If
	// nil, [Agent.Start] binds udp4 127.0.0.1:0 (falling back to udp6 [::1]:0).
	PacketConn net.PacketConn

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

	core agentCore
}

// NewAgent starts an [Agent] bound to t, registers [Agent.Close] with
// t.Cleanup, reports panics in the hook set by [Agent.SetOnPacket], failed
// [Agent.SetFunc] callbacks, and unexpected socket errors via t.Errorf, and logs
// discarded datagrams via t.Logf. Do not call inside a [testing/synctest] bubble.
func NewAgent(t testing.TB) *Agent {
	t.Helper()
	a := NewUnstartedAgent(t)
	a.Start()
	return a
}

// NewUnstartedAgent returns an unstarted [Agent] with default communities
// ("public" for reads, "private" for writes), a deterministic RFC 3411
// EngineID, and EngineBoots set to 1. Configure [Agent.PacketConn], MIB entries,
// users, or hooks before calling [Agent.Start].
//
// Errors are reported on t, and [Agent.Close] is registered with t.Cleanup.
// Pass nil outside a test: errors then go to the [log] package and the caller
// must call Close.
func NewUnstartedAgent(t testing.TB) *Agent {
	a := &Agent{
		core:   newAgentCore(newUSMProcessor()),
		notify: make(chan struct{}),
	}
	a.t = t
	if t != nil {
		t.Cleanup(a.Close)
	}
	return a
}

// Start binds a loopback UDP socket if PacketConn is nil and starts serving requests.
// Start panics if already started, closed, or PacketConn.LocalAddr returns nil.
func (a *Agent) Start() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.started {
		panic("snmptest: Agent already started")
	}
	if a.closed {
		panic("snmptest: Agent already closed")
	}
	if a.notify == nil {
		a.notify = make(chan struct{})
	}
	a.core.ensureDefaults(newUSMProcessor())
	if a.PacketConn == nil {
		a.PacketConn = nettest.ListenLoopbackUDP("snmptest")
	} else {
		a.PacketConn = nettest.AllowMaxDatagram(a.PacketConn)
	}
	localAddr := a.PacketConn.LocalAddr()
	if localAddr == nil {
		panic("snmptest: Agent.PacketConn.LocalAddr returned nil")
	}

	a.Addr = nettest.DialableAddr(localAddr)
	a.core.startTime = time.Now()
	a.ctx, a.cancel = context.WithCancel(context.Background())
	a.started = true
	a.wg.Add(1)
	go a.serve(a.ctx, a.PacketConn)
}

// Close cancels active delays, closes PacketConn, wakes blocked
// [Agent.WaitForRequest] callers, and waits for all goroutines. Close is
// idempotent and safe on unstarted agents and across goroutines.
func (a *Agent) Close() {
	a.mu.Lock()
	if a.closed {
		done := a.closeDone
		a.mu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	wasStarted := a.started
	a.closed = true
	closeDone := make(chan struct{})
	a.closeDone = closeDone
	cancel, conn := a.cancel, a.PacketConn
	a.broadcastLocked()
	a.mu.Unlock()

	defer close(closeDone)
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	if wasStarted {
		a.wg.Wait()
	}
}

// Host returns the host portion of a.Addr, or "" if unstarted or unparseable.
func (a *Agent) Host() string {
	return splitHost(a.Addr)
}

// Port returns the UDP port of a.Addr, or 0 if unstarted or unparseable.
func (a *Agent) Port() uint16 {
	return splitPort(a.Addr)
}

// Set stores a writable static value at oid. It panics if oid is invalid or v
// has no wire encoding, such as the zero [Value].
func (a *Agent) Set(oid string, v Value) {
	a.SetOID(MustParseOID(oid), v)
}

// SetOID stores a writable static value at oid. It panics if oid is invalid or v
// has no wire encoding, such as the zero [Value].
func (a *Agent) SetOID(oid OID, v Value) {
	if err := validateOID(oid); err != nil {
		panic(fmt.Sprintf("snmptest: invalid OID %v: %v", oid, err))
	}
	mustEncodable(oid, v)
	a.mu.Lock()
	a.core.mib.set(oid, v, false)
	a.mu.Unlock()
}

// SetReadOnly stores a read-only static value at oid. SNMP SetRequests targeting
// oid fail with error-status [ErrNotWritable] (v2c/v3) or [ErrReadOnly] (v1).
// RFC 3584 section 4.4 maps notWritable to noSuchName for v1; to test a client
// against such an agent, call [Exchange.SetError] with [ErrNoSuchName] in a hook.
// It panics if oid is invalid or v has no wire encoding, such as the zero
// [Value].
func (a *Agent) SetReadOnly(oid string, v Value) {
	parsed := MustParseOID(oid)
	mustEncodable(parsed, v)
	a.mu.Lock()
	a.core.mib.set(parsed, v, true)
	a.mu.Unlock()
}

func mustEncodable(oid OID, v Value) {
	if _, err := appendBERValue(nil, v); err != nil {
		panic(fmt.Sprintf("snmptest: invalid value for %v: %v", oid, err))
	}
}

// SetFunc stores a dynamic value callback at oid. The callback runs outside the
// agent mutex on each read. Entries registered with SetFunc are read-only for
// SNMP SetRequests until overwritten with [Agent.Set] or [Agent.SetOID]. It
// panics if oid is invalid or fn is nil.
//
// The agent handles requests in arrival order, so a slow callback delays every
// later request, also those from other clients. The callback must not call
// [Agent.Close]. If it panics, calls [runtime.Goexit] (as t.Fatal does), or
// returns a value without a wire encoding, the agent reports an error and
// answers the request with [ErrGenErr].
func (a *Agent) SetFunc(oid string, fn func() Value) {
	parsed := MustParseOID(oid)
	if fn == nil {
		panic("snmptest: SetFunc callback is nil")
	}
	a.mu.Lock()
	a.core.mib.setFunc(parsed, fn)
	a.mu.Unlock()
}

// Delete removes oid from the agent's MIB. It panics if oid is invalid.
func (a *Agent) Delete(oid string) {
	parsed := MustParseOID(oid)
	a.mu.Lock()
	a.core.mib.delete(parsed)
	a.mu.Unlock()
}

// Get returns the current value stored at oid, invoking any dynamic
// [Agent.SetFunc] callback outside the agent mutex without recovering panics
// (unlike wire requests, which catch callback panics and answer [ErrGenErr]).
// It panics if oid is invalid.
func (a *Agent) Get(oid string) (Value, bool) {
	parsed := MustParseOID(oid)
	a.mu.Lock()
	entry, ok := a.core.mib.getEntry(parsed)
	a.mu.Unlock()
	if !ok {
		return Value{}, false
	}
	return entry.eval(), true
}

// SetCommunity sets both the read and write community strings for SNMPv1/v2c.
func (a *Agent) SetCommunity(community string) {
	a.mu.Lock()
	a.core.readCommunity = community
	a.core.writeCommunity = community
	a.mu.Unlock()
}

// SetReadCommunity sets the read community string for SNMPv1/v2c read requests.
// The write community is also accepted for reads.
func (a *Agent) SetReadCommunity(community string) {
	a.mu.Lock()
	a.core.readCommunity = community
	a.mu.Unlock()
}

// SetWriteCommunity sets the write community string for SNMPv1/v2c SET requests
// (and read requests).
func (a *Agent) SetWriteCommunity(community string) {
	a.mu.Lock()
	a.core.writeCommunity = community
	a.mu.Unlock()
}

// SetUser registers or replaces an SNMPv3 USM user. [V3User.EngineID] is
// ignored by Agent.SetUser (it applies only to [TrapReceiver.SetUser]). It
// panics if [V3User.Validate] returns an error.
func (a *Agent) SetUser(u V3User) {
	if err := u.Validate(); err != nil {
		panic(err)
	}
	cloned := u.Clone()
	a.mu.Lock()
	a.core.setUser(cloned)
	a.mu.Unlock()
}

// DeleteUser removes the SNMPv3 USM user with the given name.
func (a *Agent) DeleteUser(name string) {
	a.mu.Lock()
	delete(a.core.users, name)
	a.mu.Unlock()
}

// SetEngineID replaces the agent's authoritative SNMPv3 EngineID. It panics if
// id is empty.
func (a *Agent) SetEngineID(id []byte) {
	if len(id) == 0 {
		panic("snmptest: EngineID must not be empty")
	}
	a.mu.Lock()
	a.core.engineID = bytes.Clone(id)
	a.mu.Unlock()
}

// EngineID returns a copy of the agent's authoritative SNMPv3 EngineID.
func (a *Agent) EngineID() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return bytes.Clone(a.core.engineID)
}

// SetEngineBoots sets the agent's SNMPv3 snmpEngineBoots value. Panics if
// boots < 0 (RFC 3414 section 2.2 requires 0..2147483647).
func (a *Agent) SetEngineBoots(boots int32) {
	if boots < 0 {
		panic(fmt.Sprintf("snmptest: EngineBoots must be non-negative, got %d", boots))
	}
	a.mu.Lock()
	a.core.engineBoots = boots
	a.mu.Unlock()
}

// SetDelay configures a fixed close-aware response delay applied to non-dropped
// replies. It pre-populates [Exchange.Delay] before the [Agent.SetOnPacket]
// hook runs. Negative durations clamp to 0.
func (a *Agent) SetDelay(d time.Duration) {
	a.mu.Lock()
	a.core.delay = max(d, 0)
	a.mu.Unlock()
}

// SetOnPacket sets a per-packet hook invoked concurrently across per-packet
// goroutines for each request in [Agent.Requests], except a valid SNMPv3 message
// with another PDU, such as an inform. Pass nil to restore default behavior.
// Hooks must not block or call [Agent.Close].
//
// Without a hook, a SetRequest changes the MIB in arrival order and before
// [Agent.WaitForRequest] can return it. A hook can veto the change, so with one
// the MIB changes after the hook returns and before the response is sent:
// [Agent.WaitForRequest] can return a SetRequest whose change is still pending,
// and SetRequests sent without waiting for the response can take effect in any
// order.
func (a *Agent) SetOnPacket(fn func(*Exchange)) {
	a.mu.Lock()
	a.core.onPacket = fn
	a.mu.Unlock()
}

// Requests returns a deep-copied snapshot of all requests received since
// [Agent.Start] or the last [Agent.ResetRequests].
func (a *Agent) Requests() []RecordedRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.core.requestsSnapshot()
}

// ResetRequests clears recorded requests while keeping [RecordedRequest.Seq]
// monotonically increasing. Active [Agent.WaitForRequest] callers are woken,
// reset their cursor, and continue waiting for subsequent matching requests
// (ResetRequests does not cause WaitForRequest to return an error).
func (a *Agent) ResetRequests() {
	a.mu.Lock()
	a.core.resetRequests()
	a.broadcastLocked()
	a.mu.Unlock()
}

// WaitForRequest blocks until a recorded request satisfies pred, or until ctx
// is canceled, the [Agent] is closed, or the receive loop fails.
// Already-recorded requests are checked first in arrival order. The change made
// by a returned SetRequest is visible to [Agent.Get], unless a hook is set (see
// [Agent.SetOnPacket]). pred is evaluated outside the agent mutex on detached
// copies. Calling [Agent.ResetRequests] concurrently with WaitForRequest may
// still return a request snapshotted before the reset; call
// [Agent.ResetRequests] before starting the next WaitForRequest to separate test
// phases. Panics if pred is nil.
func (a *Agent) WaitForRequest(ctx context.Context, pred func(RecordedRequest) bool) (RecordedRequest, error) {
	if pred == nil {
		panic("snmptest: WaitForRequest predicate is nil")
	}

	scannedIdx := 0
	var gen uint64
	haveGen := false

	for {
		// Read before the scan, so a record stored before ctx ended still wins.
		ctxErr := ctx.Err()
		a.mu.Lock()
		if !haveGen {
			gen = a.core.reqGen
			haveGen = true
		} else if a.core.reqGen != gen {
			gen = a.core.reqGen
			scannedIdx = 0
		}

		var batch []RecordedRequest
		if scannedIdx < len(a.core.requests) {
			batch = make([]RecordedRequest, len(a.core.requests)-scannedIdx)
			for i, r := range a.core.requests[scannedIdx:] {
				batch[i] = cloneRecordedRequest(r)
			}
			scannedIdx = len(a.core.requests)
		}
		closed := a.closed
		serveErr := a.serveErr
		ch := a.waitChanLocked()
		a.mu.Unlock()

		for _, r := range batch {
			if pred(r) {
				return r, nil
			}
		}

		if closed {
			return RecordedRequest{}, fmt.Errorf("snmptest: WaitForRequest aborted: %w: %w", ErrClosed, net.ErrClosed)
		}
		if serveErr != nil {
			return RecordedRequest{}, fmt.Errorf("snmptest: WaitForRequest aborted: %w", serveErr)
		}
		if ctxErr != nil {
			return RecordedRequest{}, fmt.Errorf("snmptest: WaitForRequest failed: %w", ctxErr)
		}

		select {
		case <-ch:
		case <-ctx.Done():
		}
	}
}

func (a *Agent) waitChanLocked() <-chan struct{} {
	if a.notify == nil {
		a.notify = make(chan struct{})
	}
	return a.notify
}

func (a *Agent) broadcastLocked() {
	if a.notify != nil {
		close(a.notify)
		a.notify = make(chan struct{})
	}
}

func (a *Agent) failServe(err error) {
	a.mu.Lock()
	if !a.closed && a.serveErr == nil {
		a.serveErr = err
		a.broadcastLocked()
	}
	a.mu.Unlock()
}

func (a *Agent) serve(ctx context.Context, conn net.PacketConn) {
	defer a.wg.Done()
	buf := make([]byte, readBufferSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 {
			a.handleDatagram(ctx, conn, bytes.Clone(buf[:n]), addr)
		}
		if err != nil {
			if !wasClosing {
				a.failServe(err)
				a.reportError("snmptest: Agent receive loop exited on ReadFrom error: %v", err)
			}
			return
		}
	}
}

// handleDatagram evaluates and records one datagram on the receive loop, so Seq,
// Requests, and SETs without a hook follow arrival order, and answers it on its
// own goroutine, so a slow hook or Delay does not hold up later datagrams.
func (a *Agent) handleDatagram(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr) {
	parsed, err := parseAgentDatagram(raw)
	if err != nil {
		a.logDiscard("from=%v: %v", addr, err)
		return
	}

	now := time.Now()
	a.mu.Lock()
	snap := a.core.snapshotFor(now, parsed)
	a.mu.Unlock()

	ev := evalAgentDatagram(&a.core.stats, parsed, snap, raw)
	if ev.discardErr != nil {
		a.logDiscard("from=%v: %v", addr, ev.discardErr)
		return
	}

	if ev.callbackErr != nil {
		a.reportError("%v", ev.callbackErr)
	}

	remoteAP, _ := nettest.AddrToAddrPort(addr)
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	ex := a.core.accept(ev, snap.onPacket != nil, snap.delay, time.Now(), remoteAP, raw)
	a.broadcastLocked()
	a.mu.Unlock()
	if ex == nil {
		return
	}

	a.wg.Add(1)
	go a.respond(ctx, conn, addr, snap, ev, ex)
}

func (a *Agent) respond(ctx context.Context, conn net.PacketConn, addr net.Addr, snap agentSnapshot, ev agentEvalResult, ex *Exchange) {
	defer a.wg.Done()

	if snap.onPacket != nil && !a.invokeOnPacket(snap.onPacket, ex) {
		return
	}
	if ex.action == actionDrop {
		return
	}

	if snap.onPacket != nil && shouldCommitAgentSet(ev, ex) {
		a.mu.Lock()
		a.core.commitSet(ev.req, ex)
		a.mu.Unlock()
	}

	totalDelay := max(ex.Delay, 0)
	if !nettest.SleepContext(ctx, totalDelay) {
		return
	}

	wire, err := encodeAgentExchange(snap.usm, ex, ev.respUser)
	if err != nil {
		if ctx.Err() == nil {
			a.reportError("snmptest: Agent encode response failed: %v", err)
		}
		return
	}

	n, err := conn.WriteTo(wire, addr)
	if err == nil && n != len(wire) {
		err = io.ErrShortWrite
	}
	if err != nil && ctx.Err() == nil {
		a.reportError("snmptest: Agent write response failed: %v", err)
	}
}

func (a *Agent) invokeOnPacket(fn func(*Exchange), ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			a.reportError("snmptest: panic in OnPacket: %v", rec)
			ok = false
		} else if !normalReturn {
			a.reportError("snmptest: OnPacket exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
}

func (a *Agent) logDiscard(format string, args ...any) {
	if a.t != nil {
		a.t.Logf("snmptest: discarding datagram ("+format+")", args...)
	}
}

func (a *Agent) reportError(format string, args ...any) {
	if a.t != nil {
		a.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
