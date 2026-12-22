package ntptest

import (
	"bytes"
	"fmt"
	"net/netip"
	"time"
)

// RecordedRequest captures a valid Mode 3 client request handled by [Server].
// Malformed datagrams and requests discarded by authentication checks increment
// [Server.RequestCount] without producing a RecordedRequest.
type RecordedRequest struct {
	Seq           int            // 1-based monotonic sequence matching [Exchange.Seq]
	ReceivedAt    time.Time      // UTC arrival time (sampled after toServerDelay)
	RemoteAddr    netip.AddrPort // unmapped sender address and port
	Packet        Packet         // decoded 48-byte NTP client request header
	Raw           []byte         // full received datagram bytes (including extensions/MAC)
	KeyID         uint32         // verified symmetric key ID (0 if unauthenticated)
	Authenticated bool           // true if request carried a valid symmetric MAC
	Response      Packet         // final 48-byte response header (zero if Dropped or unparseable SendRaw)
	Dropped       bool           // true if [Exchange.Drop] suppressed the reply
	CryptoNAK     bool           // true if [Exchange.CryptoNAK] was sent
}

func cloneRecordedRequest(r RecordedRequest) RecordedRequest {
	r.Raw = bytes.Clone(r.Raw)
	return r
}

// ntpOrigRequest snapshots pre-hook request metadata and takes ownership of raw
// so later mutations to [*Exchange] inside OnPacket cannot corrupt RecordedRequest.
type ntpOrigRequest struct {
	seq           int
	receivedAt    time.Time
	remoteAddr    netip.AddrPort
	packet        Packet
	raw           []byte
	keyID         uint32
	authenticated bool
}

type serverCore struct {
	offset        time.Duration
	toServerDelay time.Duration
	toClientDelay time.Duration
	requireAuth   bool
	keys          map[uint32]symKey
	onPacket      func(*Exchange)
	reqCount      int

	reqGen   uint64
	requests []RecordedRequest
}

type ntpSnapshot struct {
	offset        time.Duration
	toServerDelay time.Duration
	toClientDelay time.Duration
	requireAuth   bool
	keys          map[uint32]symKey
	onPacket      func(*Exchange)
}

func (c *serverCore) snapshot() ntpSnapshot {
	return ntpSnapshot{
		offset:        c.offset,
		toServerDelay: c.toServerDelay,
		toClientDelay: c.toClientDelay,
		requireAuth:   c.requireAuth,
		keys:          cloneKeyTable(c.keys),
		onPacket:      c.onPacket,
	}
}

func (c *serverCore) requestsSnapshot() []RecordedRequest {
	if len(c.requests) == 0 {
		return nil
	}
	out := make([]RecordedRequest, len(c.requests))
	for i, r := range c.requests {
		out[i] = cloneRecordedRequest(r)
	}
	return out
}

func (c *serverCore) resetRequests() {
	c.requests = nil
	c.reqGen++
}

func finishRecordedNTPRequest(orig ntpOrigRequest, ex *Exchange) RecordedRequest {
	rec := RecordedRequest{
		Seq:           orig.seq,
		ReceivedAt:    orig.receivedAt.UTC(),
		RemoteAddr:    orig.remoteAddr,
		Packet:        orig.packet,
		Raw:           orig.raw,
		KeyID:         orig.keyID,
		Authenticated: orig.authenticated,
	}
	switch ex.action {
	case actionDrop:
		rec.Dropped = true
	case actionRaw:
		if parsed, err := ParsePacket(ex.rawResp); err == nil {
			rec.Response = parsed
		}
	case actionCryptoNAK:
		rec.CryptoNAK = true
		rec.Response = ex.Response
	default:
		rec.Response = ex.Response
	}
	return rec
}

func (c *serverCore) recordRequest(store bool, rec RecordedRequest) {
	if !store {
		return
	}
	c.requests = append(c.requests, rec)
}

func (c *serverCore) setKey(keyID uint32, algo AuthAlgorithm, secret []byte) {
	if err := validateSymKey(keyID, algo, secret); err != nil {
		panic(err.Error())
	}
	if c.keys == nil {
		c.keys = make(map[uint32]symKey)
	}
	cp := make([]byte, len(secret))
	copy(cp, secret)
	c.keys[keyID] = symKey{algo: algo, secret: cp}
}

func parseNTPDatagram(data []byte) (Packet, string) {
	req, err := ParsePacket(data)
	if err != nil {
		return Packet{}, fmt.Sprintf("%v (len=%d)", err, len(data))
	}
	if req.Version < 1 || req.Version > 4 {
		return Packet{}, fmt.Sprintf("unsupported NTP version %d", req.Version)
	}
	if req.Mode != ModeClient {
		return Packet{}, fmt.Sprintf("unsupported NTP mode %d", req.Mode)
	}
	return req, ""
}

func buildNTPExchange(seq int, remoteAP netip.AddrPort, req Packet, raw []byte, receiveNow time.Time, offset time.Duration, keyID uint32, authed bool, respDigestLen int) (ex *Exchange, t2 time.Time, defaultT3 Timestamp) {
	t2 = receiveNow.UTC().Add(offset)
	defaultT3 = nonZeroWireTimestamp(t2)
	defaultResp := Packet{
		Leap:           LeapNoWarning,
		Version:        req.Version,
		Mode:           ModeServer,
		Stratum:        1,
		Poll:           req.Poll,
		Precision:      defaultPrecision,
		RootDispersion: ShortFormatFromDuration(time.Millisecond),
		ReferenceID:    defaultRefID,
		ReferenceTime:  nonZeroWireTimestamp(t2.Add(-64 * time.Second)),
		OriginTime:     req.TransmitTime,
		ReceiveTime:    defaultT3,
		TransmitTime:   defaultT3,
	}
	ex = &Exchange{
		Seq:           seq,
		RemoteAddr:    remoteAP,
		Request:       req,
		RequestRaw:    raw,
		KeyID:         keyID,
		Authenticated: authed,
		ResponseKeyID: keyID,
		Response:      defaultResp,
		origReq:       req,
		defaultResp:   defaultResp,
		origKeyID:     keyID,
		respDigestLen: respDigestLen,
	}
	return ex, t2, defaultT3
}

func applyNTPProcessingDelay(ex *Exchange, t2 time.Time, defaultT3 Timestamp) {
	if ex.ProcessingDelay > 0 && (ex.action == actionReply || ex.action == actionCryptoNAK) && ex.Response.TransmitTime == defaultT3 {
		ex.Response.TransmitTime = nonZeroWireTimestamp(t2.Add(ex.ProcessingDelay))
	}
}

func encodeNTPExchange(ex *Exchange, keys map[uint32]symKey) (wire []byte, send bool, err error) {
	if ex.action == actionDrop {
		return nil, false, nil
	}
	if ex.action == actionRaw {
		return ex.rawResp, true, nil
	}
	wire, err = ex.Response.MarshalBinary()
	if err != nil {
		return nil, false, err
	}
	if ex.action == actionCryptoNAK {
		nak := make([]byte, len(wire)+4)
		copy(nak, wire)
		return nak, true, nil
	}
	if ex.ResponseKeyID != 0 {
		k, ok := keys[ex.ResponseKeyID]
		if !ok {
			return nil, false, fmt.Errorf("%w: unknown ResponseKeyID %d", ErrInvalidAuthKey, ex.ResponseKeyID)
		}
		dLen := 0
		if ex.ResponseKeyID == ex.origKeyID && ex.respDigestLen > 0 {
			dLen = ex.respDigestLen
		}
		wire, err = appendMACWithLen(wire, ex.ResponseKeyID, k.algo, k.secret, dLen)
		if err != nil {
			return nil, false, err
		}
	}
	return wire, true, nil
}

func nonZeroWireTimestamp(t time.Time) Timestamp {
	if ts := TimestampFromTime(t); ts != 0 || t.IsZero() {
		return ts
	}
	return 1
}

type ntpStepResult struct {
	seq             int
	discardReason   string
	exchange        *Exchange
	wire            []byte
	toServerDelay   time.Duration
	processingDelay time.Duration
	toClientDelay   time.Duration
	send            bool
	encodeErr       error
}

func (c *serverCore) step(arrivalNow time.Time, remoteAP netip.AddrPort, raw []byte) ntpStepResult {
	c.reqCount++
	seq := c.reqCount

	req, discard := parseNTPDatagram(raw)
	if discard != "" {
		return ntpStepResult{seq: seq, discardReason: discard}
	}

	snap := c.snapshot()
	keyID, authed, digestLen, macDiscard := verifyIncomingMAC(raw, req.Version, snap.keys, snap.requireAuth)
	if macDiscard != "" {
		return ntpStepResult{seq: seq, discardReason: macDiscard}
	}

	receiveNow := arrivalNow.Add(snap.toServerDelay)
	orig := ntpOrigRequest{
		seq:           seq,
		receivedAt:    receiveNow,
		remoteAddr:    remoteAP,
		packet:        req,
		raw:           bytes.Clone(raw),
		keyID:         keyID,
		authenticated: authed,
	}
	ex, t2, defaultT3 := buildNTPExchange(seq, remoteAP, req, bytes.Clone(raw), receiveNow, snap.offset, keyID, authed, digestLen)
	if snap.onPacket != nil {
		snap.onPacket(ex)
	}
	applyNTPProcessingDelay(ex, t2, defaultT3)
	c.recordRequest(true, finishRecordedNTPRequest(orig, ex))
	if ex.action == actionDrop {
		return ntpStepResult{
			seq:           seq,
			exchange:      ex,
			toServerDelay: snap.toServerDelay,
		}
	}

	wire, send, err := encodeNTPExchange(ex, snap.keys)
	return ntpStepResult{
		seq:             seq,
		exchange:        ex,
		wire:            wire,
		toServerDelay:   snap.toServerDelay,
		processingDelay: max(ex.ProcessingDelay, 0),
		toClientDelay:   snap.toClientDelay,
		send:            send,
		encodeErr:       err,
	}
}
