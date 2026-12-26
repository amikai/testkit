package snmptest

import (
	"bytes"
	"crypto/des"
	"fmt"
	"net/netip"
	"time"
)

type agentCore struct {
	startTime time.Time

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

func newAgentCore(usm *usmProcessor) agentCore {
	return agentCore{
		readCommunity:  "public",
		writeCommunity: "private",
		engineID:       bytes.Clone(defaultAgentEngineID),
		engineBoots:    1,
		usm:            usm,
	}
}

func (c *agentCore) ensureDefaults(usm *usmProcessor) {
	if c.usm == nil {
		c.usm = usm
	}
	if len(c.engineID) == 0 {
		c.engineID = bytes.Clone(defaultAgentEngineID)
	}
}

func (c *agentCore) setUser(u V3User) {
	if c.users == nil {
		c.users = make(map[string]V3User)
	}
	c.users[u.Name] = u
}

func (c *agentCore) requestsSnapshot() []RecordedRequest {
	if len(c.requests) == 0 {
		return nil
	}
	out := make([]RecordedRequest, len(c.requests))
	for i, r := range c.requests {
		out[i] = cloneRecordedRequest(r)
	}
	return out
}

func (c *agentCore) resetRequests() {
	c.requests = nil
	c.reqGen++
}

func (c *agentCore) recordRequest(r RecordedRequest) int {
	seq := c.nextSeq()
	r = cloneRecordedRequest(r)
	r.Seq = seq
	c.requests = append(c.requests, r)
	return seq
}

func (c *agentCore) nextSeq() int {
	c.seq++
	return c.seq
}

// accept records the evaluated datagram and returns the exchange to answer, or
// nil if there is none. Without a hook it also commits a SET, so the change is
// visible as soon as the request is, and before the next datagram is evaluated.
// A hook can still veto the SET, so with one the caller commits afterwards.
func (c *agentCore) accept(ev agentEvalResult, hooked bool, now time.Time, remoteAP netip.AddrPort, raw []byte) *Exchange {
	var seq int
	if ev.record {
		seq = c.recordRequest(ev.recordedRequest(now, remoteAP, raw))
	}
	if !ev.hasExchange {
		return nil
	}
	ex := buildAgentExchange(seq, remoteAP, raw, ev)
	if !hooked && shouldCommitAgentSet(ev, ex) {
		c.commitSet(ev.req, ex)
	}
	return ex
}

func (c *agentCore) commitSet(req Packet, ex *Exchange) {
	status, idx := validateSet(c.mib.entries, req.Version, req.VarBinds)
	if status == ErrNoError {
		for _, vb := range req.VarBinds {
			c.mib.set(vb.OID, vb.Value, false)
		}
		return
	}
	ex.Response.ErrorStatus = status
	ex.Response.ErrorIndex = idx
}

type agentParsedDatagram struct {
	version Version
	v1v2    Packet
	v3      parsedV3Raw
}

func parseAgentDatagram(raw []byte) (agentParsedDatagram, error) {
	ver, err := peekPacketVersion(raw)
	if err != nil {
		return agentParsedDatagram{}, fmt.Errorf("%w (len=%d)", err, len(raw))
	}
	switch ver {
	case Version1, Version2c:
		req, err := ParsePacket(raw)
		if err != nil {
			return agentParsedDatagram{}, fmt.Errorf("%w (len=%d)", err, len(raw))
		}
		return agentParsedDatagram{version: ver, v1v2: req}, nil
	case Version3:
		parsed, err := parseV3Raw(raw)
		if err != nil {
			return agentParsedDatagram{}, fmt.Errorf("%w (len=%d)", err, len(raw))
		}
		return agentParsedDatagram{version: Version3, v3: parsed}, nil
	default:
		return agentParsedDatagram{}, fmt.Errorf("unsupported SNMP version %d", ver)
	}
}

type agentSnapshot struct {
	readCommunity  string
	writeCommunity string
	engine         usmEngine
	user           *V3User // nil when the user name is unknown
	delay          time.Duration
	onPacket       func(*Exchange)
	entries        []mibEntry
	usm            *usmProcessor
}

func (c *agentCore) snapshotFor(now time.Time, p agentParsedDatagram) agentSnapshot {
	snap := agentSnapshot{
		delay:    c.delay,
		onPacket: c.onPacket,
		entries:  c.mib.snapshot(),
		usm:      c.usm,
	}
	if p.version == Version3 {
		snap.engine = usmEngine{
			id:    bytes.Clone(c.engineID),
			boots: c.engineBoots,
			time:  elapsedEngineTime(c.startTime, now),
		}
		if u, ok := c.users[p.v3.header.UserName]; ok {
			u = u.Clone()
			snap.user = &u
		}
	} else {
		snap.readCommunity = c.readCommunity
		snap.writeCommunity = c.writeCommunity
	}
	return snap
}

type agentEvalResult struct {
	discardErr    error
	record        bool
	hasExchange   bool
	req           Packet
	authenticated bool
	isDiscovery   bool
	resp          Packet
	action        exchangeAction
	respUser      *V3User
	setValid      bool
	callbackErr   error // failed SetFunc callback, answered with genErr
}

func (ev agentEvalResult) recordedRequest(now time.Time, remoteAP netip.AddrPort, raw []byte) RecordedRequest {
	return RecordedRequest{
		ReceivedAt:    now.UTC(),
		RemoteAddr:    remoteAP,
		Packet:        ev.req,
		Raw:           raw,
		Authenticated: ev.authenticated,
		IsDiscovery:   ev.isDiscovery,
	}
}

func evalAgentDatagram(stats *usmStats, p agentParsedDatagram, snap agentSnapshot, raw []byte) agentEvalResult {
	if p.version == Version3 {
		return evalAgentV3(stats, p.v3, snap, raw)
	}
	return evalAgentV1V2c(p.v1v2, snap)
}

func evalAgentV1V2c(req Packet, snap agentSnapshot) agentEvalResult {
	var authenticated bool
	switch req.PDUType {
	case PDUGetRequest, PDUGetNextRequest, PDUGetBulkRequest:
		authenticated = req.Community == snap.readCommunity || req.Community == snap.writeCommunity
	case PDUSetRequest:
		authenticated = req.Community == snap.writeCommunity
	default:
		return agentEvalResult{discardErr: fmt.Errorf("unsupported request PDU %v", req.PDUType)}
	}

	if req.Version == Version1 && hasCounter64(req.VarBinds) {
		// RFC 3584 section 4.2.2.1 calls the request ill-formed and forbids a response.
		return agentEvalResult{discardErr: fmt.Errorf("Counter64 value in SNMPv1 %v", req.PDUType)}
	}

	if req.Version == Version1 && req.PDUType == PDUGetBulkRequest {
		return agentEvalResult{
			record:        true,
			req:           req,
			authenticated: authenticated,
		}
	}

	resp := Packet{
		Version:   req.Version,
		Community: req.Community,
		PDUType:   PDUGetResponse,
		RequestID: req.RequestID,
		VarBinds:  cloneVarBinds(req.VarBinds),
	}

	action := actionDrop
	var callbackErr error
	if authenticated {
		action = actionReply
		switch req.PDUType {
		case PDUGetRequest:
			resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex, callbackErr = evalGet(snap.entries, req.Version, req.VarBinds)
		case PDUGetNextRequest:
			resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex, callbackErr = evalGetNext(snap.entries, req.Version, req.VarBinds)
		case PDUGetBulkRequest:
			resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex, callbackErr = evalGetBulk(snap.entries, req.NonRepeaters, req.MaxRepetitions, defaultBulkMaxBytes, req.VarBinds)
		case PDUSetRequest:
			resp.ErrorStatus, resp.ErrorIndex = validateSet(snap.entries, req.Version, req.VarBinds)
		}
		var fits bool
		resp, fits = limitResponse(req, resp, maxUDPPayload, func(p Packet) (int, error) {
			b, err := p.MarshalBinary()
			return len(b), err
		})
		if !fits {
			action = actionDrop
		}
	}

	return agentEvalResult{
		record:        true,
		hasExchange:   true,
		req:           req,
		authenticated: authenticated,
		resp:          resp,
		action:        action,
		setValid:      authenticated && resp.ErrorStatus == ErrNoError,
		callbackErr:   callbackErr,
	}
}

func evalAgentV3(stats *usmStats, parsed parsedV3Raw, snap agentSnapshot, raw []byte) agentEvalResult {
	reportable := parsed.header.Flags&v3FlagReportable != 0
	res := snap.usm.verifyAuthoritativeV3(raw, parsed, snap.engine, snap.user, stats)
	if res.malformed {
		return agentEvalResult{discardErr: res.err}
	}
	if !res.ok {
		action := actionReply
		if !reportable {
			action = actionDrop
		}
		return agentEvalResult{
			record:        true,
			hasExchange:   true,
			req:           res.packet,
			authenticated: false,
			isDiscovery:   res.isDiscovery,
			resp:          res.report,
			action:        action,
			respUser:      res.reportUser,
		}
	}

	req := res.packet
	if req.PDUType != PDUGetRequest && req.PDUType != PDUGetNextRequest && req.PDUType != PDUGetBulkRequest && req.PDUType != PDUSetRequest {
		return agentEvalResult{
			record:        true,
			req:           req,
			authenticated: true,
		}
	}

	ctxEngineID := req.V3.ContextEngineID
	if len(ctxEngineID) == 0 {
		ctxEngineID = snap.engine.id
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
			EngineID:        bytes.Clone(snap.engine.id),
			EngineBoots:     snap.engine.boots,
			EngineTime:      snap.engine.time,
			UserName:        res.user.Name,
			ContextEngineID: bytes.Clone(ctxEngineID),
			ContextName:     req.V3.ContextName,
		},
	}

	var callbackErr error
	switch req.PDUType {
	case PDUGetRequest:
		resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex, callbackErr = evalGet(snap.entries, Version3, req.VarBinds)
	case PDUGetNextRequest:
		resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex, callbackErr = evalGetNext(snap.entries, Version3, req.VarBinds)
	case PDUGetBulkRequest:
		maxBytes := defaultBulkMaxBytes
		if req.V3.MaxSize > 0 {
			overhead, err := v3ResponseOverhead(resp, res.user)
			if err != nil {
				return agentEvalResult{discardErr: err}
			}
			maxBytes = min(int(req.V3.MaxSize)-overhead, defaultBulkMaxBytes)
		}
		resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex, callbackErr = evalGetBulk(snap.entries, req.NonRepeaters, req.MaxRepetitions, maxBytes, req.VarBinds)
	case PDUSetRequest:
		resp.ErrorStatus, resp.ErrorIndex = validateSet(snap.entries, Version3, req.VarBinds)
	}

	limit := maxUDPPayload
	if req.V3.MaxSize > 0 {
		limit = min(max(int(req.V3.MaxSize), v3MinMaxSize), maxUDPPayload)
	}
	action := actionReply
	resp, fits := limitResponse(req, resp, limit, func(p Packet) (int, error) {
		return v3MessageLen(p, res.user)
	})
	if !fits {
		action = actionDrop
	}

	var respUser *V3User
	if req.V3.Flags&(v3FlagAuth|v3FlagPriv) != 0 {
		u := res.user
		respUser = &u
	}

	return agentEvalResult{
		record:        true,
		hasExchange:   true,
		req:           req,
		authenticated: true,
		resp:          resp,
		action:        action,
		respUser:      respUser,
		setValid:      resp.ErrorStatus == ErrNoError,
		callbackErr:   callbackErr,
	}
}

// v3ResponseOverhead returns an upper bound on the bytes that a response to user
// needs besides its VarBinds.
func v3ResponseOverhead(resp Packet, user V3User) (int, error) {
	// VarBinds can lengthen the BER headers of the message, the encrypted
	// scopedPDU, the scopedPDU, the PDU, and the VarBind list from 2 to 4 bytes
	// each. DES can add 7 bytes of padding.
	const growth = 5*2 + 7

	resp.VarBinds = nil
	n, err := v3MessageLen(resp, user)
	return n + growth, err
}

// v3MessageLen returns the length of resp once it is encrypted and signed for
// user, without using up a privacy salt.
func v3MessageLen(resp Packet, user V3User) (int, error) {
	h := resp.V3.Clone()
	msgData, err := marshalScopedPDU(h.ContextEngineID, h.ContextName, resp)
	if err != nil {
		return 0, err
	}
	if h.Flags&v3FlagAuth != 0 {
		h.AuthParams = make([]byte, authDigestLen(user.AuthProtocol))
	}
	if h.Flags&v3FlagPriv != 0 {
		h.PrivParams = make([]byte, 8)
		if rem := len(msgData) % des.BlockSize; user.PrivProtocol == PrivDES && rem != 0 {
			msgData = append(msgData, make([]byte, des.BlockSize-rem)...)
		}
		msgData = appendBEROctetString(nil, berTagOctetString, msgData)
	}
	raw, _, _, err := marshalV3Envelope(h, msgData)
	return len(raw), err
}

// limitResponse makes resp fit in limit bytes, as RFC 3416 section 4.2 and
// RFC 1157 section 4.1 describe: GetBulk loses varbinds from the end, and every
// other request gets tooBig. It reports false if even that does not fit.
func limitResponse(req, resp Packet, limit int, size func(Packet) (int, error)) (Packet, bool) {
	probe := resp
	if req.PDUType == PDUSetRequest {
		// The check comes before the assignment, so it has to leave room for any
		// error-status and error-index.
		probe.ErrorStatus, probe.ErrorIndex = ErrInconsistentName, int32(len(req.VarBinds))
	}
	n, err := size(probe)
	if err != nil || n <= limit {
		return resp, true // an encoding error is reported when resp is sent
	}

	if req.PDUType == PDUGetBulkRequest && resp.ErrorStatus == ErrNoError {
		for n > limit && len(resp.VarBinds) > 0 {
			for excess := n - limit; excess > 0 && len(resp.VarBinds) > 0; {
				last := len(resp.VarBinds) - 1
				excess -= encodedVarBindLen(resp.VarBinds[last])
				resp.VarBinds = resp.VarBinds[:last]
			}
			if n, err = size(resp); err != nil {
				return resp, true
			}
		}
		return resp, n <= limit
	}

	resp.ErrorStatus, resp.ErrorIndex = ErrTooBig, 0
	resp.VarBinds = nil
	if resp.Version == Version1 {
		resp.VarBinds = cloneVarBinds(req.VarBinds)
	}
	n, err = size(resp)
	return resp, err != nil || n <= limit
}

func buildAgentExchange(seq int, remoteAP netip.AddrPort, raw []byte, ev agentEvalResult) *Exchange {
	return &Exchange{
		Seq:           seq,
		RemoteAddr:    remoteAP,
		Request:       ev.req.Clone(),
		RequestRaw:    bytes.Clone(raw),
		Authenticated: ev.authenticated,
		IsDiscovery:   ev.isDiscovery,
		Response:      ev.resp,
		action:        ev.action,
	}
}

func shouldCommitAgentSet(ev agentEvalResult, ex *Exchange) bool {
	return ev.req.PDUType == PDUSetRequest &&
		ev.setValid &&
		ex.Authenticated &&
		ex.action == actionReply &&
		ex.Response.ErrorStatus == ErrNoError
}

func encodeAgentExchange(usm *usmProcessor, ex *Exchange, respUser *V3User) ([]byte, error) {
	if ex.action == actionRaw {
		return ex.rawResp, nil
	}
	if ex.Response.Version == Version3 {
		return usm.encodeV3Message(ex.Response, respUser)
	}
	return ex.Response.MarshalBinary()
}

type agentStepResult struct {
	discardErr  error
	callbackErr error
	recorded    bool
	wire        []byte
	delay       time.Duration
	send        bool
	encodeErr   error
}

func (c *agentCore) step(now time.Time, remoteAP netip.AddrPort, raw []byte) agentStepResult {
	parsed, err := parseAgentDatagram(raw)
	if err != nil {
		return agentStepResult{discardErr: err}
	}
	snap := c.snapshotFor(now, parsed)
	ev := evalAgentDatagram(&c.stats, parsed, snap, raw)
	if ev.discardErr != nil {
		return agentStepResult{discardErr: ev.discardErr}
	}
	hooked := snap.onPacket != nil
	ex := c.accept(ev, hooked, now, remoteAP, raw)
	if ex == nil {
		return agentStepResult{recorded: ev.record, callbackErr: ev.callbackErr}
	}
	if hooked {
		snap.onPacket(ex)
	}
	if ex.action == actionDrop {
		return agentStepResult{recorded: ev.record, callbackErr: ev.callbackErr}
	}
	if hooked && shouldCommitAgentSet(ev, ex) {
		c.commitSet(ev.req, ex)
	}
	delay := snap.delay + max(ex.Delay, 0)
	wire, err := encodeAgentExchange(snap.usm, ex, ev.respUser)
	return agentStepResult{
		callbackErr: ev.callbackErr,
		recorded:    ev.record,
		wire:        wire,
		delay:       delay,
		send:        err == nil,
		encodeErr:   err,
	}
}
