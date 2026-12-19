package snmptest

import (
	"bytes"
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

func (c *agentCore) recordRequest(now time.Time, store bool, remoteAP netip.AddrPort, pkt Packet, raw []byte, authenticated, isDiscovery bool) int {
	c.seq++
	seq := c.seq
	if store {
		c.requests = append(c.requests, RecordedRequest{
			Seq:           seq,
			ReceivedAt:    now.UTC(),
			RemoteAddr:    remoteAP,
			Packet:        pkt.Clone(),
			Raw:           bytes.Clone(raw),
			Authenticated: authenticated,
			IsDiscovery:   isDiscovery,
		})
	}
	return seq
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

func parseAgentDatagram(raw []byte) (agentParsedDatagram, string) {
	ver, err := peekPacketVersion(raw)
	if err != nil {
		return agentParsedDatagram{}, fmt.Sprintf("%v (len=%d)", err, len(raw))
	}
	switch ver {
	case Version1, Version2c:
		req, err := UnmarshalPacket(raw)
		if err != nil {
			return agentParsedDatagram{}, fmt.Sprintf("%v (len=%d)", err, len(raw))
		}
		return agentParsedDatagram{version: ver, v1v2: req}, ""
	case Version3:
		parsed, err := parseV3Raw(raw)
		if err != nil {
			return agentParsedDatagram{}, fmt.Sprintf("%v (len=%d)", err, len(raw))
		}
		return agentParsedDatagram{version: Version3, v3: parsed}, ""
	default:
		return agentParsedDatagram{}, fmt.Sprintf("unsupported SNMP version %d", ver)
	}
}

type agentSnapshot struct {
	readCommunity  string
	writeCommunity string
	engineID       []byte
	engineBoots    int32
	engTime        int32
	user           V3User
	hasUser        bool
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
		snap.engineID = bytes.Clone(c.engineID)
		snap.engineBoots = c.engineBoots
		snap.engTime = elapsedEngineTime(c.startTime, now)
		if u, ok := c.users[p.v3.header.UserName]; ok {
			snap.user = u.Clone()
			snap.hasUser = true
		}
	} else {
		snap.readCommunity = c.readCommunity
		snap.writeCommunity = c.writeCommunity
	}
	return snap
}

type agentEvalResult struct {
	discardReason string
	record        bool
	hasExchange   bool
	req           Packet
	authenticated bool
	isDiscovery   bool
	resp          Packet
	action        exchangeAction
	respUser      *V3User
	setValid      bool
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
		return agentEvalResult{discardReason: fmt.Sprintf("unsupported request PDU %v", req.PDUType)}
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
	setValid := false
	if authenticated {
		action = actionReply
		switch req.PDUType {
		case PDUGetRequest:
			resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGet(snap.entries, req.Version, req.VarBinds)
		case PDUGetNextRequest:
			resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGetNext(snap.entries, req.Version, req.VarBinds)
		case PDUGetBulkRequest:
			resp.VarBinds = evalGetBulk(snap.entries, req.NonRepeaters, req.MaxRepetitions, defaultBulkMaxBytes, req.VarBinds)
		case PDUSetRequest:
			resp.ErrorStatus, resp.ErrorIndex = validateSet(snap.entries, req.Version, req.VarBinds)
			setValid = resp.ErrorStatus == ErrNoError
		}
	}

	return agentEvalResult{
		record:        true,
		hasExchange:   true,
		req:           req,
		authenticated: authenticated,
		resp:          resp,
		action:        action,
		setValid:      setValid,
	}
}

func evalAgentV3(stats *usmStats, parsed parsedV3Raw, snap agentSnapshot, raw []byte) agentEvalResult {
	reportable := parsed.header.Flags&v3FlagReportable != 0
	res := snap.usm.verifyAuthoritativeV3(raw, parsed, snap.engineID, snap.engineBoots, snap.engTime, snap.user, snap.hasUser, stats)
	if res.malformed {
		return agentEvalResult{discardReason: res.err.Error()}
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
		ctxEngineID = snap.engineID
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
			EngineID:        bytes.Clone(snap.engineID),
			EngineBoots:     snap.engineBoots,
			EngineTime:      snap.engTime,
			UserName:        res.user.Name,
			ContextEngineID: bytes.Clone(ctxEngineID),
			ContextName:     req.V3.ContextName,
		},
	}

	setValid := false
	switch req.PDUType {
	case PDUGetRequest:
		resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGet(snap.entries, Version3, req.VarBinds)
	case PDUGetNextRequest:
		resp.VarBinds, resp.ErrorStatus, resp.ErrorIndex = evalGetNext(snap.entries, Version3, req.VarBinds)
	case PDUGetBulkRequest:
		maxBytes := defaultBulkMaxBytes
		if req.V3.MaxSize > 256 {
			maxBytes = min(int(req.V3.MaxSize)-256, defaultBulkMaxBytes)
		}
		resp.VarBinds = evalGetBulk(snap.entries, req.NonRepeaters, req.MaxRepetitions, maxBytes, req.VarBinds)
	case PDUSetRequest:
		resp.ErrorStatus, resp.ErrorIndex = validateSet(snap.entries, Version3, req.VarBinds)
		setValid = resp.ErrorStatus == ErrNoError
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
		action:        actionReply,
		respUser:      respUser,
		setValid:      setValid,
	}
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

func encodeAgentExchange(usm *usmProcessor, ex *Exchange, respUser *V3User, serverDelay time.Duration) (wire []byte, delay time.Duration, send bool, err error) {
	if ex.action == actionDrop {
		return nil, 0, false, nil
	}
	delay = serverDelay + max(ex.Delay, 0)
	if ex.action == actionRaw {
		return ex.rawResp, delay, true, nil
	}
	if ex.Response.Version == Version3 {
		wire, err = usm.encodeV3Message(ex.Response, respUser)
	} else {
		wire, err = MarshalPacket(ex.Response)
	}
	if err != nil {
		return nil, delay, false, err
	}
	return wire, delay, true, nil
}

type agentStepResult struct {
	discardReason string
	recorded      bool
	wire          []byte
	delay         time.Duration
	send          bool
	encodeErr     error
}

func (c *agentCore) step(now time.Time, remoteAP netip.AddrPort, raw []byte) agentStepResult {
	parsed, discard := parseAgentDatagram(raw)
	if discard != "" {
		return agentStepResult{discardReason: discard}
	}
	snap := c.snapshotFor(now, parsed)
	ev := evalAgentDatagram(&c.stats, parsed, snap, raw)
	if ev.discardReason != "" {
		return agentStepResult{discardReason: ev.discardReason}
	}
	var seq int
	if ev.record {
		seq = c.recordRequest(now, true, remoteAP, ev.req, raw, ev.authenticated, ev.isDiscovery)
	}
	if !ev.hasExchange {
		return agentStepResult{recorded: ev.record}
	}
	ex := buildAgentExchange(seq, remoteAP, raw, ev)
	if snap.onPacket != nil {
		snap.onPacket(ex)
	}
	if ex.action == actionDrop {
		return agentStepResult{recorded: ev.record}
	}
	if shouldCommitAgentSet(ev, ex) {
		c.commitSet(ev.req, ex)
	}
	wire, delay, send, err := encodeAgentExchange(snap.usm, ex, ev.respUser, snap.delay)
	return agentStepResult{
		recorded:  ev.record,
		wire:      wire,
		delay:     delay,
		send:      send,
		encodeErr: err,
	}
}
