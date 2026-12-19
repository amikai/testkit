package ntptest

import (
	"fmt"
	"net/netip"
	"time"
)

type serverCore struct {
	offset        time.Duration
	toServerDelay time.Duration
	toClientDelay time.Duration
	onPacket      func(*Exchange)
	reqCount      int
}

type ntpSnapshot struct {
	offset        time.Duration
	toServerDelay time.Duration
	toClientDelay time.Duration
	onPacket      func(*Exchange)
}

func (c *serverCore) snapshot() ntpSnapshot {
	return ntpSnapshot{
		offset:        c.offset,
		toServerDelay: c.toServerDelay,
		toClientDelay: c.toClientDelay,
		onPacket:      c.onPacket,
	}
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

func buildNTPExchange(seq int, remoteAP netip.AddrPort, req Packet, raw []byte, receiveNow time.Time, offset time.Duration) (ex *Exchange, t2 time.Time, defaultT3 Timestamp) {
	t2 = receiveNow.UTC().Add(offset)
	defaultT3 = nonZeroWireTimestamp(t2)
	ex = &Exchange{
		Seq:        seq,
		RemoteAddr: remoteAP,
		Request:    req,
		RequestRaw: raw,
		origReq:    req,
		Response: Packet{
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
		},
	}
	return ex, t2, defaultT3
}

func applyNTPProcessingDelay(ex *Exchange, t2 time.Time, defaultT3 Timestamp) {
	if ex.ProcessingDelay > 0 && ex.action == actionReply && ex.Response.TransmitTime == defaultT3 {
		ex.Response.TransmitTime = nonZeroWireTimestamp(t2.Add(ex.ProcessingDelay))
	}
}

func encodeNTPExchange(ex *Exchange) (wire []byte, send bool, err error) {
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

	rawCopy := make([]byte, len(raw))
	copy(rawCopy, raw)

	snap := c.snapshot()
	receiveNow := arrivalNow.Add(snap.toServerDelay)
	ex, t2, defaultT3 := buildNTPExchange(seq, remoteAP, req, rawCopy, receiveNow, snap.offset)
	if snap.onPacket != nil {
		snap.onPacket(ex)
	}
	if ex.action == actionDrop {
		return ntpStepResult{
			seq:           seq,
			exchange:      ex,
			toServerDelay: snap.toServerDelay,
		}
	}

	applyNTPProcessingDelay(ex, t2, defaultT3)
	wire, send, err := encodeNTPExchange(ex)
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
