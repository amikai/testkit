package snmptest

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"time"
)

var (
	defaultAgentEngineID = []byte{0x80, 0x00, 0x1f, 0x88, 0x80, 0x74, 0x65, 0x73, 0x74, 0x6b, 0x69, 0x74}
	defaultTrapEngineID  = []byte{0x80, 0x00, 0x1f, 0x88, 0x80, 0x74, 0x72, 0x61, 0x70, 0x6b, 0x69, 0x74}

	oidUsmStatsUnsupportedSecLevels = OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0}
	oidUsmStatsNotInTimeWindows     = OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0}
	oidUsmStatsUnknownUserNames     = OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0}
	oidUsmStatsUnknownEngineIDs     = OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0}
	oidUsmStatsWrongDigests         = OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0}
	oidUsmStatsDecryptionErrors     = OID{1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0}
)

type exchangeAction uint8

const (
	actionReply exchangeAction = iota
	actionDrop
	actionRaw
)

type usmStats struct {
	unsupportedSecLevels atomic.Uint32
	notInTimeWindows     atomic.Uint32
	unknownUserNames     atomic.Uint32
	unknownEngineIDs     atomic.Uint32
	wrongDigests         atomic.Uint32
	decryptionErrors     atomic.Uint32
}

type authoritativeV3Result struct {
	ok          bool
	packet      Packet
	user        V3User
	isDiscovery bool
	isEngineErr bool
	isTimeSync  bool
	report      Packet
	reportUser  *V3User
	err         error
	malformed   bool
}

func (r authoritativeV3Result) isHandshake() bool {
	return r.isEngineErr || r.isTimeSync
}

// usmEngine is the authoritative SNMPv3 engine state used to check a message.
type usmEngine struct {
	id    []byte
	boots int32
	time  int32
}

// accepts reports whether h is in the time window of e (RFC 3414 section 3.2
// step 7a). Negative EngineBoots or EngineTime are rejected per RFC 3414
// section 2.2.
func (e usmEngine) accepts(h *V3Header) bool {
	if h.EngineBoots < 0 || h.EngineTime < 0 {
		return false
	}
	return e.boots != math.MaxInt32 && h.EngineBoots == e.boots && inTimeWindow(h.EngineTime, e.time)
}

// verifyAuthoritativeV3 checks a message sent to engine. known is the
// registered user named in the message, or nil if there is none.
func (p *usmProcessor) verifyAuthoritativeV3(
	raw []byte,
	parsed parsedV3Raw,
	engine usmEngine,
	known *V3User,
	stats *usmStats,
) authoritativeV3Result {
	h := parsed.header
	auth := h.Flags&v3FlagAuth != 0
	priv := h.Flags&v3FlagPriv != 0

	var plaintextPkt Packet
	var hasPlaintext bool
	if !parsed.encrypted {
		if ctxEngineID, ctxName, pkt, perr := unmarshalScopedPDU(parsed.msgDataTLV, false); perr == nil {
			h.ContextEngineID = ctxEngineID
			h.ContextName = ctxName
			pkt.Version = Version3
			pkt.V3 = h.Clone()
			plaintextPkt = pkt
			hasPlaintext = true
		}
	}

	reqForRecord := Packet{Version: Version3, V3: h.Clone()}
	var reqID int32
	if hasPlaintext {
		reqForRecord = plaintextPkt
		reqID = plaintextPkt.RequestID
	}

	makeReport := func(statOID OID, count uint32, err error, authUser *V3User) authoritativeV3Result {
		return authoritativeV3Result{
			ok:         false,
			packet:     reqForRecord,
			report:     buildV3Report(h, reqID, engine, statOID, count, authUser != nil),
			reportUser: authUser,
			err:        err,
		}
	}

	if len(h.EngineID) == 0 || !bytes.Equal(h.EngineID, engine.id) {
		count := stats.unknownEngineIDs.Add(1)
		res := makeReport(oidUsmStatsUnknownEngineIDs, count, errors.New("snmptest: unknown SNMPv3 engine ID"), nil)
		res.isEngineErr = true
		res.isDiscovery = len(h.EngineID) == 0
		return res
	}

	if known == nil {
		count := stats.unknownUserNames.Add(1)
		return makeReport(oidUsmStatsUnknownUserNames, count, ErrUnknownUserName, nil)
	}
	user := *known

	if (priv && !auth) ||
		(auth && user.AuthProtocol == AuthNone) ||
		(priv && user.PrivProtocol == PrivNone) ||
		(!auth && !priv && user.AuthProtocol != AuthNone) {
		count := stats.unsupportedSecLevels.Add(1)
		return makeReport(oidUsmStatsUnsupportedSecLevels, count, ErrUnsupportedSecurityLevel, nil)
	}

	if auth {
		authKul, kerr := p.localizedKey(user.AuthProtocol, user.AuthPass, engine.id)
		if kerr != nil {
			count := stats.wrongDigests.Add(1)
			return makeReport(oidUsmStatsWrongDigests, count, ErrAuthenticationFailure, nil)
		}
		expectedMAC, merr := computeUSMMAC(user.AuthProtocol, authKul, raw, parsed.authOffset, parsed.authLen)
		if merr != nil || subtle.ConstantTimeCompare(h.AuthParams, expectedMAC) != 1 {
			count := stats.wrongDigests.Add(1)
			return makeReport(oidUsmStatsWrongDigests, count, ErrAuthenticationFailure, nil)
		}

		if !engine.accepts(h) {
			count := stats.notInTimeWindows.Add(1)
			u := user
			res := makeReport(oidUsmStatsNotInTimeWindows, count, ErrNotInTimeWindow, &u)
			res.isTimeSync = true
			return res
		}
	}

	// Enforce user's privacy requirement after time-window sync so authNoPriv
	// time-sync probes still receive usmStatsNotInTimeWindows.
	if user.PrivProtocol != PrivNone && !priv {
		count := stats.unsupportedSecLevels.Add(1)
		return makeReport(oidUsmStatsUnsupportedSecLevels, count, ErrUnsupportedSecurityLevel, nil)
	}

	if priv {
		if !parsed.encrypted {
			count := stats.decryptionErrors.Add(1)
			return makeReport(oidUsmStatsDecryptionErrors, count, ErrDecryptionFailure, nil)
		}
		scopedBytes, derr := p.decryptScopedPDU(user, engine.id, h.EngineBoots, h.EngineTime, h.PrivParams, parsed.msgDataContent)
		if derr != nil {
			count := stats.decryptionErrors.Add(1)
			return makeReport(oidUsmStatsDecryptionErrors, count, derr, nil)
		}
		ctxEngineID, ctxName, pkt, perr := unmarshalScopedPDU(scopedBytes, true)
		if perr != nil {
			count := stats.decryptionErrors.Add(1)
			return makeReport(oidUsmStatsDecryptionErrors, count, fmt.Errorf("%w: %v", ErrDecryptionFailure, perr), nil)
		}
		h.ContextEngineID = ctxEngineID
		h.ContextName = ctxName
		pkt.Version = Version3
		pkt.V3 = h.Clone()
		return authoritativeV3Result{ok: true, packet: pkt, user: user}
	}

	if parsed.encrypted {
		count := stats.decryptionErrors.Add(1)
		return makeReport(oidUsmStatsDecryptionErrors, count, ErrDecryptionFailure, nil)
	}
	if !hasPlaintext {
		return authoritativeV3Result{
			ok:        false,
			packet:    reqForRecord,
			malformed: true,
			err:       errors.New("snmptest: malformed SNMPv3 ScopedPDU"),
		}
	}
	return authoritativeV3Result{ok: true, packet: plaintextPkt, user: user}
}

func buildV3Report(reqHeader *V3Header, reqID int32, engine usmEngine, statOID OID, count uint32, authenticated bool) Packet {
	var flags byte
	if authenticated {
		flags = v3FlagAuth
	}
	return Packet{
		Version:   Version3,
		PDUType:   PDUReport,
		RequestID: reqID,
		VarBinds: []VarBind{
			{OID: statOID.Clone(), Value: Counter32(count)},
		},
		V3: &V3Header{
			MsgID:           reqHeader.MsgID,
			MaxSize:         v3DefaultMaxSize,
			Flags:           flags,
			SecurityModel:   v3SecurityUSM,
			EngineID:        bytes.Clone(engine.id),
			EngineBoots:     engine.boots,
			EngineTime:      engine.time,
			UserName:        reqHeader.UserName,
			ContextEngineID: bytes.Clone(engine.id),
		},
	}
}

func peekPacketVersion(raw []byte) (Version, error) {
	r := newBERReader(raw)
	seq, _, err := r.readSequence()
	if err != nil {
		return 0, err
	}
	if r.remaining() != 0 {
		return 0, errBERTrailingData
	}
	v, err := seq.readInt32()
	if err != nil {
		return 0, fmt.Errorf("snmptest: version: %w", err)
	}
	return Version(v), nil
}

// engineClock is the local notion of the clock of a remote authoritative engine.
type engineClock struct {
	boots int32
	time  int32 // latest received engine time
	at    time.Time
}

// engineClocks holds an engineClock for each engine ID that sent an authentic
// message.
type engineClocks map[string]engineClock

// check updates the clock of engine id from an authentic message received at now
// and reports whether the message is in the time window. It implements RFC 3414
// section 3.2 step 7b and rejects negative boots or engTime per RFC 3414
// section 2.2.
func (c engineClocks) check(now time.Time, id []byte, boots, engTime int32) bool {
	if boots < 0 || engTime < 0 {
		return false
	}
	clock, known := c[string(id)]
	if !known || boots > clock.boots || (boots == clock.boots && engTime > clock.time) {
		clock = engineClock{boots: boots, time: engTime, at: now}
		c[string(id)] = clock
	}
	if clock.boots == math.MaxInt32 || boots < clock.boots {
		return false
	}
	return int64(engTime) >= int64(clock.time)+int64(elapsedEngineTime(clock.at, now))-150
}

func inTimeWindow(reqTime, engTime int32) bool {
	diff := int64(reqTime) - int64(engTime)
	return diff >= -150 && diff <= 150
}

func elapsedEngineTime(start, now time.Time) int32 {
	if start.IsZero() {
		return 0
	}
	elapsed := now.Sub(start)
	if elapsed < 0 {
		return 0
	}
	secs := int64(elapsed / time.Second)
	if secs > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(secs)
}
