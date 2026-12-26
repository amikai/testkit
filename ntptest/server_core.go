package ntptest

import (
	"bytes"
	"cmp"
	"fmt"
	"net/netip"
	"slices"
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
	seq        int
	receivedAt time.Time
	remoteAddr netip.AddrPort
	packet     Packet
	raw        []byte
	mac        macInfo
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
		KeyID:         orig.mac.keyID,
		Authenticated: orig.mac.authenticated,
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

// recordRequest inserts rec by Seq because concurrent hooks finish in any order.
func (c *serverCore) recordRequest(rec RecordedRequest) {
	n := len(c.requests)
	if n == 0 || c.requests[n-1].Seq <= rec.Seq {
		c.requests = append(c.requests, rec)
		return
	}
	idx, _ := slices.BinarySearchFunc(c.requests, rec.Seq, func(elem RecordedRequest, target int) int {
		return cmp.Compare(elem.Seq, target)
	})
	c.requests = slices.Insert(c.requests, idx, rec)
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

func parseNTPDatagram(data []byte) (Packet, error) {
	req, err := ParsePacket(data)
	if err != nil {
		return Packet{}, fmt.Errorf("%w (len=%d)", err, len(data))
	}
	if req.Version < 1 || req.Version > 4 {
		return Packet{}, fmt.Errorf("unsupported NTP version %d", req.Version)
	}
	if req.Mode != ModeClient {
		return Packet{}, fmt.Errorf("unsupported NTP mode %d", req.Mode)
	}
	return req, nil
}

// buildNTPExchange returns the default exchange for orig. raw becomes
// [Exchange.RequestRaw], so it must not alias orig.raw when a hook can see it.
func buildNTPExchange(orig ntpOrigRequest, raw []byte, offset time.Duration) *Exchange {
	req := orig.packet
	t2 := orig.receivedAt.UTC().Add(offset)
	wireT2 := nonZeroWireTimestamp(t2)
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
		ReceiveTime:    wireT2,
		TransmitTime:   wireT2,
	}
	return &Exchange{
		Seq:           orig.seq,
		RemoteAddr:    orig.remoteAddr,
		Request:       req,
		RequestRaw:    raw,
		KeyID:         orig.mac.keyID,
		Authenticated: orig.mac.authenticated,
		ResponseKeyID: orig.mac.keyID,
		Response:      defaultResp,
		origReq:       req,
		defaultResp:   defaultResp,
		origKeyID:     orig.mac.keyID,
		respDigestLen: orig.mac.digestLen,
		serverRecvAt:  t2,
	}
}

// applyNTPProcessingDelay moves the transmit timestamp by ex.Delay unless the
// hook already changed it.
func applyNTPProcessingDelay(ex *Exchange) {
	if ex.Delay > 0 && (ex.action == actionReply || ex.action == actionCryptoNAK) && ex.Response.TransmitTime == ex.defaultResp.TransmitTime {
		ex.Response.TransmitTime = nonZeroWireTimestamp(ex.serverRecvAt.Add(ex.Delay))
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
	discardErr      error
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

	req, err := parseNTPDatagram(raw)
	if err != nil {
		return ntpStepResult{seq: seq, discardErr: err}
	}

	snap := c.snapshot()
	mac, err := verifyIncomingMAC(raw, req.Version, snap.keys, snap.requireAuth)
	if err != nil {
		return ntpStepResult{seq: seq, discardErr: err}
	}

	orig := ntpOrigRequest{
		seq:        seq,
		receivedAt: arrivalNow.Add(snap.toServerDelay),
		remoteAddr: remoteAP,
		packet:     req,
		raw:        bytes.Clone(raw),
		mac:        mac,
	}
	ex := buildNTPExchange(orig, bytes.Clone(raw), snap.offset)
	if snap.onPacket != nil {
		snap.onPacket(ex)
	}
	applyNTPProcessingDelay(ex)
	c.recordRequest(finishRecordedNTPRequest(orig, ex))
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
		processingDelay: max(ex.Delay, 0),
		toClientDelay:   snap.toClientDelay,
		send:            send,
		encodeErr:       err,
	}
}
