package snmptest

import (
	"bytes"
	"fmt"
	"net/netip"
	"time"
)

type trapCore struct {
	startTime time.Time

	engineID    []byte
	engineBoots int32
	users       map[string][]V3User
	usm         *usmProcessor
	stats       usmStats
	senders     engineClocks // used only on the receive loop

	onTrap func(*TrapExchange)

	seq   int
	gen   uint64
	traps []Trap
}

func newTrapCore(usm *usmProcessor) trapCore {
	return trapCore{
		engineID:    bytes.Clone(defaultTrapEngineID),
		engineBoots: 1,
		usm:         usm,
		senders:     make(engineClocks),
	}
}

func (c *trapCore) ensureDefaults(usm *usmProcessor) {
	if c.usm == nil {
		c.usm = usm
	}
	if c.senders == nil {
		c.senders = make(engineClocks)
	}
	if len(c.engineID) == 0 {
		c.engineID = bytes.Clone(defaultTrapEngineID)
	}
}

func (c *trapCore) setUser(u V3User) {
	if c.users == nil {
		c.users = make(map[string][]V3User)
	}
	list := c.users[u.Name]
	replaced := false
	for i := range list {
		if bytes.Equal(list[i].EngineID, u.EngineID) {
			list[i] = u
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, u)
	}
	c.users[u.Name] = list
}

func (c *trapCore) lookupUser(name string, engineID []byte) (V3User, bool) {
	list := c.users[name]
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
	return V3User{}, false
}

func (c *trapCore) trapsSnapshot() []Trap {
	if len(c.traps) == 0 {
		return nil
	}
	out := make([]Trap, len(c.traps))
	for i, t := range c.traps {
		out[i] = cloneTrap(t)
	}
	return out
}

func (c *trapCore) reset() {
	c.traps = nil
	c.gen++
}

func (c *trapCore) recordTrap(now time.Time, store bool, t Trap) (Trap, func(*TrapExchange)) {
	t.ReceivedAt = now.UTC()
	c.seq++
	t.Seq = c.seq
	onTrap := c.onTrap
	if store {
		c.traps = append(c.traps, cloneTrap(t))
	}
	return t, onTrap
}

type trapParsedKind uint8

const (
	trapKindParseErr trapParsedKind = iota
	trapKindV1V2
	trapKindV3Reportable
	trapKindV3NonReportable
)

type trapParsedDatagram struct {
	kind    trapParsedKind
	version Version
	err     error
	v1v2    Packet
	v3      parsedV3Raw
}

func parseTrapDatagram(raw []byte) trapParsedDatagram {
	ver, err := peekPacketVersion(raw)
	if err != nil {
		return trapParsedDatagram{kind: trapKindParseErr, err: err}
	}
	switch ver {
	case Version1, Version2c:
		pkt, err := ParsePacket(raw)
		if err != nil {
			return trapParsedDatagram{kind: trapKindParseErr, version: ver, err: err}
		}
		return trapParsedDatagram{kind: trapKindV1V2, version: ver, v1v2: pkt}
	case Version3:
		parsed, err := parseV3Raw(raw)
		if err != nil {
			return trapParsedDatagram{kind: trapKindParseErr, version: Version3, err: err}
		}
		if parsed.header.Flags&v3FlagReportable != 0 {
			return trapParsedDatagram{kind: trapKindV3Reportable, version: Version3, v3: parsed}
		}
		return trapParsedDatagram{kind: trapKindV3NonReportable, version: Version3, v3: parsed}
	default:
		return trapParsedDatagram{
			kind:    trapKindParseErr,
			version: ver,
			err:     fmt.Errorf("snmptest: unsupported SNMP version %d", ver),
		}
	}
}

type trapSnapshot struct {
	now     time.Time
	engine  usmEngine
	user    *V3User // nil when no registered user matches
	usm     *usmProcessor
	senders engineClocks
}

func (c *trapCore) snapshotFor(now time.Time, p trapParsedDatagram) trapSnapshot {
	snap := trapSnapshot{now: now, usm: c.usm, senders: c.senders}
	switch p.kind {
	case trapKindV3Reportable, trapKindV3NonReportable:
		snap.engine = usmEngine{
			id:    bytes.Clone(c.engineID),
			boots: c.engineBoots,
			time:  elapsedEngineTime(c.startTime, now),
		}
		// If the engine in the message is not the receiver, only a trap gets as
		// far as the user check, and its user belongs to the sender's engine.
		if u, ok := c.lookupUser(p.v3.header.UserName, p.v3.header.EngineID); ok {
			snap.user = &u
		}
	}
	return snap
}

func (s trapSnapshot) lookup(string, []byte) (V3User, bool) {
	if s.user == nil {
		return V3User{}, false
	}
	return s.user.Clone(), true
}

// inTimeWindow checks the engine boots and time of an authentic message.
func (s trapSnapshot) inTimeWindow(h *V3Header, pduType PDUType) bool {
	if h.EngineBoots < 0 || h.EngineTime < 0 {
		return false
	}
	if !bytes.Equal(h.EngineID, s.engine.id) {
		return s.senders.check(s.now, h.EngineID, h.EngineBoots, h.EngineTime)
	}
	// Tests commonly send traps with the engine ID of the receiver and made-up
	// boots and time. Without the reportable flag, accept TrapV2 without
	// checking the receiver's clock, but always enforce timeliness for
	// InformRequest.
	if pduType == PDUTrapV2 && h.Flags&v3FlagReportable == 0 {
		return true
	}
	return s.engine.accepts(h)
}

// carriesTrapV2 reports whether the PDU of a reportable message can be decoded
// and is a trap.
func (s trapSnapshot) carriesTrapV2(parsed parsedV3Raw, raw []byte) bool {
	var pkt Packet
	var err error
	if parsed.encrypted {
		pkt, _, err = s.usm.decodeV3MessageWithUser(raw, s.lookup, true)
	} else {
		_, _, pkt, err = unmarshalScopedPDU(parsed.msgDataTLV, false)
	}
	return err == nil && pkt.PDUType == PDUTrapV2
}

type trapEvalResult struct {
	immediateWire []byte
	immediateErr  error
	record        bool
	trap          Trap
	ex            *TrapExchange
	respUser      *V3User
}

func evalTrapDatagram(stats *usmStats, p trapParsedDatagram, snap trapSnapshot, remoteAP netip.AddrPort, raw []byte) trapEvalResult {
	switch p.kind {
	case trapKindParseErr:
		return trapEvalResult{
			record: true,
			trap: Trap{
				RemoteAddr: remoteAP,
				Version:    p.version,
				Raw:        bytes.Clone(raw),
				ParseErr:   p.err,
			},
			ex: &TrapExchange{action: actionDrop},
		}
	case trapKindV1V2:
		return evalTrapV1V2c(p.v1v2, remoteAP, raw)
	case trapKindV3Reportable:
		// RFC 3412 section 6.4: a trap is processed as if the flag were zero.
		if snap.carriesTrapV2(p.v3, raw) {
			return evalTrapV3NonReportable(p.v3, snap, remoteAP, raw)
		}
		return evalTrapV3Reportable(stats, p.v3, snap, remoteAP, raw)
	case trapKindV3NonReportable:
		return evalTrapV3NonReportable(p.v3, snap, remoteAP, raw)
	default:
		return trapEvalResult{}
	}
}

// checkNotification returns an error if the version of pkt does not allow its PDU
// as a trap or inform: only Trap-PDU in RFC 1157, and only SNMPv2-Trap-PDU and
// InformRequest-PDU in RFC 3416.
func checkNotification(pkt Packet) error {
	ok := pkt.PDUType == PDUTrapV2 || pkt.PDUType == PDUInformRequest
	if pkt.Version == Version1 {
		ok = pkt.PDUType == PDUTrapV1
	}
	if !ok {
		return fmt.Errorf("snmptest: %v is not a trap or inform in %v", pkt.PDUType, pkt.Version)
	}
	return nil
}

func evalTrapV1V2c(pkt Packet, remoteAP netip.AddrPort, raw []byte) trapEvalResult {
	trap := trapFromPacket(remoteAP, pkt, raw)
	trap.ParseErr = checkNotification(pkt)
	ex := &TrapExchange{action: actionDrop}
	if trap.ParseErr == nil && pkt.PDUType == PDUInformRequest {
		ex.action = actionReply
		ex.Response = Packet{
			Version:   pkt.Version,
			Community: pkt.Community,
			PDUType:   PDUGetResponse,
			RequestID: pkt.RequestID,
			VarBinds:  cloneVarBinds(pkt.VarBinds),
		}
	}
	return trapEvalResult{
		record: true,
		trap:   trap,
		ex:     ex,
	}
}

func evalTrapV3NonReportable(parsed parsedV3Raw, snap trapSnapshot, remoteAP netip.AddrPort, raw []byte) trapEvalResult {
	h := parsed.header
	pkt, matchedUser, err := snap.usm.decodeV3MessageWithUser(raw, snap.lookup, true)
	if err != nil {
		return trapEvalResult{
			record: true,
			trap: Trap{
				RemoteAddr:    remoteAP,
				Version:       Version3,
				UserName:      h.UserName,
				SecurityLevel: SecurityLevel(h.Flags & (v3FlagAuth | v3FlagPriv)),
				EngineID:      bytes.Clone(h.EngineID),
				Raw:           bytes.Clone(raw),
				ParseErr:      err,
			},
			ex: &TrapExchange{action: actionDrop},
		}
	}

	trap := trapFromPacket(remoteAP, pkt, raw)
	trap.ParseErr = checkNotification(pkt)
	if trap.ParseErr == nil && h.Flags&v3FlagAuth != 0 && !snap.inTimeWindow(h, pkt.PDUType) {
		trap.ParseErr = ErrNotInTimeWindow
	}
	ex := &TrapExchange{action: actionDrop}
	var respUser *V3User
	if trap.ParseErr == nil && pkt.PDUType == PDUInformRequest {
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
	return trapEvalResult{
		record:   true,
		trap:     trap,
		ex:       ex,
		respUser: respUser,
	}
}

func evalTrapV3Reportable(stats *usmStats, parsed parsedV3Raw, snap trapSnapshot, remoteAP netip.AddrPort, raw []byte) trapEvalResult {
	h := parsed.header
	res := snap.usm.verifyAuthoritativeV3(raw, parsed, snap.engine, snap.user, stats)
	if !res.ok {
		var out trapEvalResult
		if !res.malformed {
			wire, err := snap.usm.encodeV3Message(res.report, res.reportUser)
			if err != nil {
				out.immediateErr = err
			} else {
				out.immediateWire = wire
			}
		}
		if !res.isHandshake() {
			out.record = true
			out.trap = Trap{
				RemoteAddr:    remoteAP,
				Version:       Version3,
				UserName:      h.UserName,
				SecurityLevel: SecurityLevel(h.Flags & (v3FlagAuth | v3FlagPriv)),
				EngineID:      bytes.Clone(h.EngineID),
				Raw:           bytes.Clone(raw),
				ParseErr:      res.err,
			}
			out.ex = &TrapExchange{action: actionDrop}
		}
		return out
	}

	pkt := res.packet
	trap := trapFromPacket(remoteAP, pkt, raw)
	if pkt.PDUType != PDUInformRequest {
		trap.ParseErr = checkNotification(pkt)
		if trap.ParseErr == nil {
			trap.ParseErr = fmt.Errorf("snmptest: %v is not a trap or inform in %v", pkt.PDUType, pkt.Version)
		}
		return trapEvalResult{
			record: true,
			trap:   trap,
			ex:     &TrapExchange{action: actionDrop},
		}
	}

	ex := &TrapExchange{action: actionDrop}
	var respUser *V3User
	if pkt.PDUType == PDUInformRequest {
		ctxEngineID := pkt.V3.ContextEngineID
		if len(ctxEngineID) == 0 {
			ctxEngineID = snap.engine.id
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
				EngineID:        bytes.Clone(snap.engine.id),
				EngineBoots:     snap.engine.boots,
				EngineTime:      snap.engine.time,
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

	return trapEvalResult{
		record:   true,
		trap:     trap,
		ex:       ex,
		respUser: respUser,
	}
}

func encodeTrapExchange(usm *usmProcessor, ex *TrapExchange, respUser *V3User) (wire []byte, delay time.Duration, send bool, err error) {
	if ex.action == actionDrop {
		return nil, 0, false, nil
	}
	delay = max(ex.Delay, 0)
	if ex.action == actionRaw {
		return ex.rawResp, delay, true, nil
	}
	if ex.Response.Version == Version3 {
		wire, err = usm.encodeV3Message(ex.Response, respUser)
	} else {
		wire, err = ex.Response.MarshalBinary()
	}
	if err != nil {
		return nil, delay, false, err
	}
	return wire, delay, true, nil
}

type trapStepResult struct {
	immediateWire []byte
	immediateErr  error
	recorded      bool
	trap          Trap
	wire          []byte
	delay         time.Duration
	send          bool
	encodeErr     error
}

func (c *trapCore) step(now time.Time, remoteAP netip.AddrPort, raw []byte) trapStepResult {
	parsed := parseTrapDatagram(raw)
	snap := c.snapshotFor(now, parsed)
	ev := evalTrapDatagram(&c.stats, parsed, snap, remoteAP, raw)
	res := trapStepResult{
		immediateWire: ev.immediateWire,
		immediateErr:  ev.immediateErr,
	}
	if !ev.record {
		return res
	}
	recorded, onTrap := c.recordTrap(now, true, ev.trap)
	res.recorded = true
	res.trap = recorded
	ev.ex.Trap = recorded
	if onTrap != nil {
		onTrap(ev.ex)
	}
	wire, delay, send, err := encodeTrapExchange(snap.usm, ev.ex, ev.respUser)
	res.wire = wire
	res.delay = delay
	res.send = send
	res.encodeErr = err
	return res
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
