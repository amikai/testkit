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
	Response Packet

	// Delay adds a close-aware wait on top of Agent's configured delay before
	// transmitting Response. Ignored if [Exchange.Drop] is called.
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
// skips any SET mutation. The last call among [Exchange.Drop], SendRaw, and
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

// Agent is an in-process SNMPv1/v2c/v3 Command Responder test double backed by
// an ordered in-memory MIB store.
//
// [NewAgent], [NewTestAgent], and [Agent.Start] with a nil [Agent.Conn] bind
// real UDP sockets and must not be used inside a [testing/synctest] bubble.
// See the package documentation for use inside a bubble.
type Agent struct {
	// Addr is the dialable UDP address populated by [Agent.Start] (read-only
	// afterward). Unspecified addresses rewrite to 127.0.0.1:<port> or
	// [::1]:<port>.
	Addr string

	// Conn is an optional [net.PacketConn] configured before [Agent.Start]. If
	// nil, [Agent.Start] binds udp4 127.0.0.1:0 (falling back to udp6 [::1]:0).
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

	mib            mibStore
	readCommunity  string
	writeCommunity string
	engineID       []byte
	engineBoots    int32
	users          map[string]V3User
	usm            *usmProcessor
	stats          usmStats

	delay    time.Duration
	onPacket func(*Exchange)

	seq      int
	reqGen   uint64
	requests []RecordedRequest
}

// NewAgent starts and returns an [Agent] bound to a loopback UDP port.
// Do not call inside a [testing/synctest] bubble.
func NewAgent() *Agent {
	a := NewUnstartedAgent()
	a.Start()
	return a
}

// NewTestAgent starts an [Agent] bound to t, registers [Agent.Close] with
// t.Cleanup, reports panics in the hook set by [Agent.SetOnPacket] and
// unexpected socket errors via t.Errorf, and logs discarded datagrams via
// t.Logf. Do not call inside a [testing/synctest] bubble.
func NewTestAgent(t testing.TB) *Agent {
	t.Helper()
	a := NewUnstartedAgent()
	a.t = t
	a.Start()
	t.Cleanup(a.Close)
	return a
}

// NewUnstartedAgent returns an unstarted [Agent] with default communities
// ("public" for reads, "private" for writes), a deterministic RFC 3411
// EngineID, and EngineBoots set to 1. Configure [Agent.Conn], MIB entries,
// users, or hooks before calling [Agent.Start].
func NewUnstartedAgent() *Agent {
	return &Agent{
		readCommunity:  "public",
		writeCommunity: "private",
		engineID:       bytes.Clone(defaultAgentEngineID),
		engineBoots:    1,
		usm:            newUSMProcessor(),
		notify:         make(chan struct{}),
	}
}

// Start binds a loopback UDP socket if Conn is nil and starts serving requests.
// Start panics if already started, closed, or Conn.LocalAddr returns nil.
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
	if a.usm == nil {
		a.usm = newUSMProcessor()
	}
	if len(a.engineID) == 0 {
		a.engineID = bytes.Clone(defaultAgentEngineID)
	}
	if a.Conn == nil {
		a.Conn = listenLoopbackUDP()
	}
	localAddr := a.Conn.LocalAddr()
	if localAddr == nil {
		panic("snmptest: Agent.Conn.LocalAddr returned nil")
	}

	a.Addr = dialableAddr(localAddr)
	a.startTime = time.Now()
	a.ctx, a.cancel = context.WithCancel(context.Background())
	a.started = true
	a.wg.Add(1)
	go a.serve(a.ctx, a.Conn)
}

// Close cancels active delays, closes Conn, wakes blocked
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
	cancel, conn := a.cancel, a.Conn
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

// Set stores a writable static value at oid. It panics if oid is invalid.
func (a *Agent) Set(oid string, v Value) {
	a.SetOID(MustParseOID(oid), v)
}

// SetOID stores a writable static value at oid. It panics if oid is invalid.
func (a *Agent) SetOID(oid OID, v Value) {
	if err := validateOID(oid); err != nil {
		panic(fmt.Sprintf("snmptest: invalid OID %v: %v", oid, err))
	}
	a.mu.Lock()
	a.mib.set(oid, v, false)
	a.mu.Unlock()
}

// SetReadOnly stores a read-only static value at oid. SNMP SetRequests targeting
// oid fail with error-status [ErrNotWritable] (v2c/v3) or [ErrReadOnly] (v1).
// It panics if oid is invalid.
func (a *Agent) SetReadOnly(oid string, v Value) {
	parsed := MustParseOID(oid)
	a.mu.Lock()
	a.mib.set(parsed, v, true)
	a.mu.Unlock()
}

// SetFunc stores a dynamic value callback at oid. The callback runs outside the
// agent mutex on each read. Entries registered with SetFunc are read-only for
// SNMP SetRequests until overwritten with [Agent.Set] or [Agent.SetOID]. It
// panics if oid is invalid or fn is nil.
func (a *Agent) SetFunc(oid string, fn func() Value) {
	parsed := MustParseOID(oid)
	if fn == nil {
		panic("snmptest: SetFunc callback is nil")
	}
	a.mu.Lock()
	a.mib.setFunc(parsed, fn)
	a.mu.Unlock()
}

// Delete removes oid from the agent's MIB. It panics if oid is invalid.
func (a *Agent) Delete(oid string) {
	parsed := MustParseOID(oid)
	a.mu.Lock()
	a.mib.delete(parsed)
	a.mu.Unlock()
}

// Get returns the current value stored at oid, invoking any dynamic
// [Agent.SetFunc] callback outside the agent mutex. It panics if oid is
// invalid.
func (a *Agent) Get(oid string) (Value, bool) {
	parsed := MustParseOID(oid)
	a.mu.Lock()
	entry, ok := a.mib.getEntry(parsed)
	a.mu.Unlock()
	if !ok {
		return Value{}, false
	}
	return entry.eval(), true
}

// SetCommunity sets both the read and write community strings for SNMPv1/v2c.
func (a *Agent) SetCommunity(community string) {
	a.mu.Lock()
	a.readCommunity = community
	a.writeCommunity = community
	a.mu.Unlock()
}

// SetReadCommunity sets the read community string for SNMPv1/v2c read requests.
// The write community is also accepted for reads.
func (a *Agent) SetReadCommunity(community string) {
	a.mu.Lock()
	a.readCommunity = community
	a.mu.Unlock()
}

// SetWriteCommunity sets the write community string for SNMPv1/v2c SET requests
// (and read requests).
func (a *Agent) SetWriteCommunity(community string) {
	a.mu.Lock()
	a.writeCommunity = community
	a.mu.Unlock()
}

// SetUser registers or replaces an SNMPv3 USM user. It panics if
// [V3User.Validate] returns an error.
func (a *Agent) SetUser(u V3User) {
	if err := u.Validate(); err != nil {
		panic(err)
	}
	cloned := u.Clone()
	a.mu.Lock()
	if a.users == nil {
		a.users = make(map[string]V3User)
	}
	a.users[cloned.Name] = cloned
	a.mu.Unlock()
}

// DeleteUser removes the SNMPv3 USM user with the given name.
func (a *Agent) DeleteUser(name string) {
	a.mu.Lock()
	delete(a.users, name)
	a.mu.Unlock()
}

// SetEngineID replaces the agent's authoritative SNMPv3 EngineID. It panics if
// id is empty.
func (a *Agent) SetEngineID(id []byte) {
	if len(id) == 0 {
		panic("snmptest: EngineID must not be empty")
	}
	a.mu.Lock()
	a.engineID = bytes.Clone(id)
	a.mu.Unlock()
}

// EngineID returns a copy of the agent's authoritative SNMPv3 EngineID.
func (a *Agent) EngineID() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return bytes.Clone(a.engineID)
}

// SetEngineBoots sets the agent's SNMPv3 snmpEngineBoots value.
func (a *Agent) SetEngineBoots(boots int32) {
	a.mu.Lock()
	a.engineBoots = boots
	a.mu.Unlock()
}

// SetDelay configures a fixed close-aware response delay applied to non-dropped
// replies. Negative durations clamp to 0.
func (a *Agent) SetDelay(d time.Duration) {
	a.mu.Lock()
	a.delay = max(d, 0)
	a.mu.Unlock()
}

// SetOnPacket sets a per-packet hook invoked concurrently across per-packet
// goroutines for each decoded request. Pass nil to restore default behavior.
// Hooks must not block or call [Agent.Close].
func (a *Agent) SetOnPacket(fn func(*Exchange)) {
	a.mu.Lock()
	a.onPacket = fn
	a.mu.Unlock()
}

// Requests returns a deep-copied snapshot of all requests received since
// [Agent.Start] or the last [Agent.ResetRequests].
func (a *Agent) Requests() []RecordedRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.requests) == 0 {
		return nil
	}
	out := make([]RecordedRequest, len(a.requests))
	for i, r := range a.requests {
		out[i] = cloneRecordedRequest(r)
	}
	return out
}

// ResetRequests clears recorded requests while keeping [RecordedRequest.Seq]
// monotonically increasing. Active [Agent.WaitForRequest] callers are woken.
func (a *Agent) ResetRequests() {
	a.mu.Lock()
	a.requests = nil
	a.reqGen++
	a.broadcastLocked()
	a.mu.Unlock()
}

// WaitForRequest blocks until a recorded request satisfies pred, or until ctx
// is canceled, the [Agent] is closed, or the receive loop fails.
// Already-recorded requests are checked first in arrival order. pred is
// evaluated outside the agent mutex on detached copies. Calling
// [Agent.ResetRequests] concurrently with WaitForRequest may still return a
// request snapshotted before the reset; call [Agent.ResetRequests] before
// starting the next WaitForRequest to separate test phases. Panics if pred is
// nil.
func (a *Agent) WaitForRequest(ctx context.Context, pred func(RecordedRequest) bool) (RecordedRequest, error) {
	if pred == nil {
		panic("snmptest: WaitForRequest predicate is nil")
	}

	scannedIdx := 0
	var gen uint64
	haveGen := false

	for {
		a.mu.Lock()
		if !haveGen {
			gen = a.reqGen
			haveGen = true
		} else if a.reqGen != gen {
			gen = a.reqGen
			scannedIdx = 0
		}

		var batch []RecordedRequest
		if scannedIdx < len(a.requests) {
			batch = make([]RecordedRequest, len(a.requests)-scannedIdx)
			for i, r := range a.requests[scannedIdx:] {
				batch[i] = cloneRecordedRequest(r)
			}
			scannedIdx = len(a.requests)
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

		select {
		case <-ch:
		case <-ctx.Done():
			return RecordedRequest{}, fmt.Errorf("snmptest: WaitForRequest failed: %w", ctx.Err())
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

func (a *Agent) recordRequest(remoteAP netip.AddrPort, pkt Packet, raw []byte, authenticated, isDiscovery bool) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	seq := a.seq
	if !a.closed {
		a.requests = append(a.requests, RecordedRequest{
			Seq:           seq,
			ReceivedAt:    time.Now().UTC(),
			RemoteAddr:    remoteAP,
			Packet:        pkt.Clone(),
			Raw:           bytes.Clone(raw),
			Authenticated: authenticated,
			IsDiscovery:   isDiscovery,
		})
		a.broadcastLocked()
	}
	return seq
}

func (a *Agent) serve(ctx context.Context, conn net.PacketConn) {
	defer a.wg.Done()
	buf := make([]byte, readBufferSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 {
			raw := bytes.Clone(buf[:n])
			a.wg.Add(1)
			go a.handleDatagram(ctx, conn, raw, addr)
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

func (a *Agent) handleDatagram(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr) {
	defer a.wg.Done()

	ver, err := peekPacketVersion(raw)
	if err != nil {
		a.logDiscard("from=%v: %v (len=%d)", addr, err, len(raw))
		return
	}

	remoteAP, _ := addrToAddrPort(addr)
	switch ver {
	case Version1, Version2c:
		a.handleV1V2c(ctx, conn, raw, addr, remoteAP)
	case Version3:
		a.handleV3(ctx, conn, raw, addr, remoteAP)
	default:
		a.logDiscard("from=%v: unsupported SNMP version %d", addr, ver)
	}
}

func (a *Agent) handleV1V2c(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr, remoteAP netip.AddrPort) {
	req, err := UnmarshalPacket(raw)
	if err != nil {
		a.logDiscard("from=%v: %v (len=%d)", addr, err, len(raw))
		return
	}

	a.mu.Lock()
	readComm := a.readCommunity
	writeComm := a.writeCommunity
	delay := a.delay
	onPacket := a.onPacket
	entries := a.mib.snapshot()
	a.mu.Unlock()

	var authenticated bool
	switch req.PDUType {
	case PDUGetRequest, PDUGetNextRequest, PDUGetBulkRequest:
		authenticated = req.Community == readComm || req.Community == writeComm
	case PDUSetRequest:
		authenticated = req.Community == writeComm
	default:
		a.logDiscard("from=%v: unsupported request PDU %v", addr, req.PDUType)
		return
	}

	if req.Version == Version1 && req.PDUType == PDUGetBulkRequest {
		a.recordRequest(remoteAP, req, raw, authenticated, false)
		return
	}

	resp := Packet{
		Version:   req.Version,
		Community: req.Community,
		PDUType:   PDUGetResponse,
		RequestID: req.RequestID,
		VarBinds:  cloneVarBinds(req.VarBinds),
	}

	action := actionDrop
	setValid := false
	if authenticated {
		action = actionReply
		switch req.PDUType {
		case PDUGetRequest:
			resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGet(entries, req.Version, req.VarBinds)
		case PDUGetNextRequest:
			resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGetNext(entries, req.Version, req.VarBinds)
		case PDUGetBulkRequest:
			resp.VarBinds = evalGetBulk(entries, req.NonRepeaters, req.MaxRepetitions, defaultBulkMaxBytes, req.VarBinds)
		case PDUSetRequest:
			resp.ErrorStatus, resp.ErrorIndex = validateSet(entries, req.Version, req.VarBinds)
			setValid = resp.ErrorStatus == ErrNoError
		}
	}

	seq := a.recordRequest(remoteAP, req, raw, authenticated, false)
	ex := &Exchange{
		Seq:           seq,
		RemoteAddr:    remoteAP,
		Request:       req.Clone(),
		RequestRaw:    bytes.Clone(raw),
		Authenticated: authenticated,
		Response:      resp,
		action:        action,
	}

	a.finishExchange(ctx, conn, addr, ex, req, nil, delay, onPacket, setValid)
}

func (a *Agent) handleV3(ctx context.Context, conn net.PacketConn, raw []byte, addr net.Addr, remoteAP netip.AddrPort) {
	parsed, err := parseV3Raw(raw)
	if err != nil {
		a.logDiscard("from=%v: %v (len=%d)", addr, err, len(raw))
		return
	}

	h := parsed.header
	reportable := h.Flags&v3FlagReportable != 0

	a.mu.Lock()
	engineID := bytes.Clone(a.engineID)
	boots := a.engineBoots
	engTime := elapsedEngineTime(a.startTime)
	delay := a.delay
	onPacket := a.onPacket
	user, hasUser := a.users[h.UserName]
	if hasUser {
		user = user.Clone()
	}
	entries := a.mib.snapshot()
	a.mu.Unlock()

	res := a.usm.verifyAuthoritativeV3(raw, parsed, engineID, boots, engTime, user, hasUser, &a.stats)
	if res.malformed {
		a.logDiscard("from=%v: %v", addr, res.err)
		return
	}
	if !res.ok {
		action := actionReply
		if !reportable {
			action = actionDrop
		}
		seq := a.recordRequest(remoteAP, res.packet, raw, false, res.isDiscovery)
		ex := &Exchange{
			Seq:           seq,
			RemoteAddr:    remoteAP,
			Request:       res.packet.Clone(),
			RequestRaw:    bytes.Clone(raw),
			Authenticated: false,
			IsDiscovery:   res.isDiscovery,
			Response:      res.report,
			action:        action,
		}
		a.finishExchange(ctx, conn, addr, ex, res.packet, res.reportUser, delay, onPacket, false)
		return
	}

	req := res.packet
	if req.PDUType != PDUGetRequest && req.PDUType != PDUGetNextRequest && req.PDUType != PDUGetBulkRequest && req.PDUType != PDUSetRequest {
		a.recordRequest(remoteAP, req, raw, true, false)
		return
	}

	ctxEngineID := req.V3.ContextEngineID
	if len(ctxEngineID) == 0 {
		ctxEngineID = engineID
	}
	resp := Packet{
		Version:   Version3,
		PDUType:   PDUGetResponse,
		RequestID: req.RequestID,
		VarBinds:  cloneVarBinds(req.VarBinds),
		V3: &V3Header{
			MsgID:           req.V3.MsgID,
			MaxSize:         v3DefaultMaxSize,
			Flags:           req.V3.Flags & (v3FlagAuth | v3FlagPriv),
			SecurityModel:   v3SecurityUSM,
			EngineID:        bytes.Clone(engineID),
			EngineBoots:     boots,
			EngineTime:      engTime,
			UserName:        res.user.Name,
			ContextEngineID: bytes.Clone(ctxEngineID),
			ContextName:     req.V3.ContextName,
		},
	}

	setValid := false
	switch req.PDUType {
	case PDUGetRequest:
		resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGet(entries, Version3, req.VarBinds)
	case PDUGetNextRequest:
		resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGetNext(entries, Version3, req.VarBinds)
	case PDUGetBulkRequest:
		maxBytes := defaultBulkMaxBytes
		if req.V3.MaxSize > 256 {
			maxBytes = min(int(req.V3.MaxSize)-256, defaultBulkMaxBytes)
		}
		resp.VarBinds = evalGetBulk(entries, req.NonRepeaters, req.MaxRepetitions, maxBytes, req.VarBinds)
	case PDUSetRequest:
		resp.ErrorStatus, resp.ErrorIndex = validateSet(entries, Version3, req.VarBinds)
		setValid = resp.ErrorStatus == ErrNoError
	}

	var respUser *V3User
	if req.V3.Flags&(v3FlagAuth|v3FlagPriv) != 0 {
		u := res.user
		respUser = &u
	}

	seq := a.recordRequest(remoteAP, req, raw, true, false)
	ex := &Exchange{
		Seq:           seq,
		RemoteAddr:    remoteAP,
		Request:       req.Clone(),
		RequestRaw:    bytes.Clone(raw),
		Authenticated: true,
		Response:      resp,
		action:        actionReply,
	}

	a.finishExchange(ctx, conn, addr, ex, req, respUser, delay, onPacket, setValid)
}

func (a *Agent) finishExchange(
	ctx context.Context,
	conn net.PacketConn,
	addr net.Addr,
	ex *Exchange,
	req Packet,
	respUser *V3User,
	serverDelay time.Duration,
	onPacket func(*Exchange),
	setValid bool,
) {
	if onPacket != nil && !a.invokeOnPacket(onPacket, ex) {
		return
	}
	if ex.action == actionDrop {
		return
	}

	if req.PDUType == PDUSetRequest && setValid && ex.Authenticated && ex.action == actionReply && ex.Response.ErrorStatus == ErrNoError {
		a.mu.Lock()
		status, idx := validateSet(a.mib.entries, req.Version, req.VarBinds)
		if status == ErrNoError {
			for _, vb := range req.VarBinds {
				a.mib.set(vb.OID, vb.Value, false)
			}
		} else {
			ex.Response.ErrorStatus = status
			ex.Response.ErrorIndex = idx
		}
		a.mu.Unlock()
	}

	totalDelay := serverDelay + max(ex.Delay, 0)
	if !sleepContext(ctx, totalDelay) {
		return
	}

	var wire []byte
	if ex.action == actionRaw {
		wire = ex.rawResp
	} else {
		var err error
		if ex.Response.Version == Version3 {
			wire, err = a.usm.encodeV3Message(ex.Response, respUser)
		} else {
			wire, err = MarshalPacket(ex.Response)
		}
		if err != nil {
			if ctx.Err() == nil {
				a.reportError("snmptest: Agent encode response failed: %v", err)
			}
			return
		}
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
	if a.t == nil {
		fn(ex)
		return true
	}
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			a.t.Errorf("snmptest: panic in OnPacket: %v", rec)
			ok = false
		} else if !normalReturn {
			a.t.Errorf("snmptest: OnPacket exited via runtime.Goexit")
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
