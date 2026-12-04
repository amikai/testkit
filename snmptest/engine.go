package snmptest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"
)

const readBufferSize = 65536

// ErrClosed is returned by WaitFor and WaitForRequest when the server is closed
// before a matching packet arrives.
var ErrClosed = errors.New("snmptest: server closed")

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

// verifyAuthoritativeV3 runs RFC 3414 §3.2 USM processing for an authoritative
// SNMPv3 engine (used by both Agent and TrapReceiver Inform handling).
func (p *usmProcessor) verifyAuthoritativeV3(
	raw []byte,
	parsed parsedV3Raw,
	engineID []byte,
	boots int32,
	engTime int32,
	user V3User,
	hasUser bool,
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
			report:     buildV3Report(h, reqID, engineID, boots, engTime, statOID, count, authUser != nil),
			reportUser: authUser,
			err:        err,
		}
	}

	// RFC 3414 §3.2 step 3: authoritative EngineID check.
	if len(h.EngineID) == 0 || !bytes.Equal(h.EngineID, engineID) {
		count := stats.unknownEngineIDs.Add(1)
		res := makeReport(oidUsmStatsUnknownEngineIDs, count, errors.New("snmptest: unknown SNMPv3 engine ID"), nil)
		res.isEngineErr = true
		res.isDiscovery = len(h.EngineID) == 0
		return res
	}

	// RFC 3414 §3.2 step 4: user lookup.
	if !hasUser {
		count := stats.unknownUserNames.Add(1)
		return makeReport(oidUsmStatsUnknownUserNames, count, ErrUnknownUserName, nil)
	}

	// RFC 3414 §3.2 step 5 (pre-auth): invalid flags or security level mismatch.
	if (priv && !auth) ||
		(auth && user.AuthProtocol == AuthNone) ||
		(priv && user.PrivProtocol == PrivNone) ||
		(!auth && !priv && user.AuthProtocol != AuthNone) {
		count := stats.unsupportedSecLevels.Add(1)
		return makeReport(oidUsmStatsUnsupportedSecLevels, count, ErrUnsupportedSecurityLevel, nil)
	}

	// RFC 3414 §3.2 step 6: HMAC verification.
	if auth {
		authKul, kerr := p.localizedKey(user.AuthProtocol, user.AuthPass, engineID)
		if kerr != nil {
			count := stats.wrongDigests.Add(1)
			return makeReport(oidUsmStatsWrongDigests, count, ErrAuthenticationFailure, nil)
		}
		expectedMAC, merr := computeUSMMAC(user.AuthProtocol, authKul, raw, parsed.authOffset, parsed.authLen)
		if merr != nil || subtle.ConstantTimeCompare(h.AuthParams, expectedMAC) != 1 {
			count := stats.wrongDigests.Add(1)
			return makeReport(oidUsmStatsWrongDigests, count, ErrAuthenticationFailure, nil)
		}

		// RFC 3414 §3.2 step 7: timeliness check (reply with authenticated Report).
		if boots == math.MaxInt32 || h.EngineBoots != boots || !inTimeWindow(h.EngineTime, engTime) {
			count := stats.notInTimeWindows.Add(1)
			u := user
			res := makeReport(oidUsmStatsNotInTimeWindows, count, errors.New("snmptest: SNMPv3 message not in time window"), &u)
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

	// RFC 3414 §3.2 step 8: decryption and ScopedPDU parsing.
	if priv {
		if !parsed.encrypted {
			count := stats.decryptionErrors.Add(1)
			return makeReport(oidUsmStatsDecryptionErrors, count, ErrDecryptionFailure, nil)
		}
		privKul, kerr := p.localizedKey(user.AuthProtocol, user.PrivPass, engineID)
		if kerr != nil {
			count := stats.decryptionErrors.Add(1)
			return makeReport(oidUsmStatsDecryptionErrors, count, ErrDecryptionFailure, nil)
		}
		var scopedBytes []byte
		allowPadding := false
		var derr error
		switch user.PrivProtocol {
		case PrivDES:
			scopedBytes, derr = decryptDES(privKul, h.PrivParams, parsed.msgDataContent)
			allowPadding = true
		case PrivAES128:
			scopedBytes, derr = decryptAES128(privKul, h.EngineBoots, h.EngineTime, h.PrivParams, parsed.msgDataContent)
		default:
			derr = ErrUnsupportedSecurityLevel
		}
		if derr != nil {
			count := stats.decryptionErrors.Add(1)
			return makeReport(oidUsmStatsDecryptionErrors, count, derr, nil)
		}
		ctxEngineID, ctxName, pkt, perr := unmarshalScopedPDU(scopedBytes, allowPadding)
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

func buildV3Report(reqHeader *V3Header, reqID int32, engineID []byte, boots, engTime int32, statOID OID, count uint32, authenticated bool) Packet {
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
			EngineID:        bytes.Clone(engineID),
			EngineBoots:     boots,
			EngineTime:      engTime,
			UserName:        reqHeader.UserName,
			ContextEngineID: bytes.Clone(engineID),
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

func inTimeWindow(reqTime, engTime int32) bool {
	diff := int64(reqTime) - int64(engTime)
	return diff >= -150 && diff <= 150
}

func elapsedEngineTime(start time.Time) int32 {
	if start.IsZero() {
		return 0
	}
	elapsed := time.Since(start)
	if elapsed < 0 {
		return 0
	}
	secs := int64(elapsed / time.Second)
	if secs > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(secs)
}

func listenLoopbackUDP() net.PacketConn {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err == nil {
		return conn
	}
	conn6, err6 := net.ListenPacket("udp6", "[::1]:0")
	if err6 == nil {
		return conn6
	}
	panic(fmt.Sprintf("snmptest: failed to listen on loopback UDP: %v; %v", err, err6))
}

func dialableAddr(addr net.Addr) string {
	if ap, ok := addrToAddrPort(addr); ok && ap.Addr().IsUnspecified() {
		host := "::1"
		if ap.Addr().Is4() {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, strconv.Itoa(int(ap.Port())))
	}
	return addr.String()
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		if ap := udp.AddrPort(); ap.IsValid() {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
		}
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func splitHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return host
}

func splitPort(addr string) uint16 {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(p)
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
