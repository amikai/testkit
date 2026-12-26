package radiustest

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

// RecordedRequest captures a verified RADIUS request handled by [Server] over
// UDP, TCP, or RadSec TLS. Malformed frames and packets failing authenticator
// checks increment [Server.RequestCount] without producing a RecordedRequest.
type RecordedRequest struct {
	Seq           int                  // 1-based monotonic sequence matching [Exchange.Seq]
	ReceivedAt    time.Time            // UTC arrival time recorded by the server
	RemoteAddr    netip.AddrPort       // unmapped client address and port
	Network       string               // "udp", "tcp", or "tls"
	TLS           *tls.ConnectionState // non-nil when Network is "tls"
	Packet        Packet               // decoded RADIUS request (deep-copied Attributes)
	Raw           []byte               // full received RADIUS packet bytes
	AuthMethod    AuthMethod           // detected authentication method for Access-Request
	UserName      string               // User-Name attribute value, if present
	Authenticated bool                 // true if credentials matched a registered user
	ResponseCode  Code                 // final reply code (0 if Dropped or unparseable SendRaw)
	Dropped       bool                 // true if [Exchange.Drop] suppressed the reply
}

func clonePacket(p Packet) Packet {
	p.Attributes = cloneAttrs(p.Attributes)
	return p
}

func cloneRecordedRequest(r RecordedRequest) RecordedRequest {
	r.TLS = tlstest.CloneConnectionState(r.TLS)
	r.Packet = clonePacket(r.Packet)
	r.Raw = bytes.Clone(r.Raw)
	return r
}

// radiusOrigRequest snapshots pre-hook request metadata and owns packet and raw
// so later mutations to [*Exchange] inside OnPacket cannot corrupt RecordedRequest.
type radiusOrigRequest struct {
	seq           int
	receivedAt    time.Time
	remoteAddr    netip.AddrPort
	network       string
	tls           *tls.ConnectionState
	packet        Packet
	raw           []byte
	authMethod    AuthMethod
	userName      string
	authenticated bool
}

type serverCore struct {
	secret             string
	delay              time.Duration
	requireMessageAuth bool
	onPacket           func(*Exchange)
	users              map[string]user
	reqCount           int

	reqGen   uint64
	requests []RecordedRequest
}

func (c *serverCore) setUser(username, password string, reply []Attribute) {
	if c.users == nil {
		c.users = make(map[string]user)
	}
	c.users[username] = user{
		Password: password,
		Reply:    cloneAttrs(reply),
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

func finishRecordedRadiusRequest(orig radiusOrigRequest, ex *Exchange) RecordedRequest {
	var recvAt time.Time
	if !orig.receivedAt.IsZero() {
		recvAt = orig.receivedAt.UTC()
	}
	rec := RecordedRequest{
		Seq:           orig.seq,
		ReceivedAt:    recvAt,
		RemoteAddr:    orig.remoteAddr,
		Network:       orig.network,
		TLS:           orig.tls,
		Packet:        orig.packet,
		Raw:           orig.raw,
		AuthMethod:    orig.authMethod,
		UserName:      orig.userName,
		Authenticated: orig.authenticated,
	}
	switch ex.action {
	case actionDrop:
		rec.Dropped = true
	case actionRaw:
		if parsed, err := ParsePacket(ex.rawResp); err == nil {
			rec.ResponseCode = parsed.Code
		}
	default:
		rec.ResponseCode = ex.Response.Code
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

type radiusSnapshot struct {
	delay              time.Duration
	requireMessageAuth bool
	onPacket           func(*Exchange)
	user               user
	hasUser            bool
}

func (c *serverCore) snapshotFor(userName string) radiusSnapshot {
	snap := radiusSnapshot{
		delay:              c.delay,
		requireMessageAuth: c.requireMessageAuth,
		onPacket:           c.onPacket,
	}
	if u, ok := c.users[userName]; ok {
		u.Reply = cloneAttrs(u.Reply)
		snap.user = u
		snap.hasUser = true
	}
	return snap
}

type radiusParsedDatagram struct {
	req      Packet
	userName string
	hasMA    bool
}

func isSupportedRequestCode(c Code) bool {
	switch c {
	case CodeAccessRequest, CodeAccountingRequest, CodeStatusServer, CodeDisconnectRequest, CodeCoARequest:
		return true
	default:
		return false
	}
}

func parseRadiusDatagram(data []byte, secret string) (radiusParsedDatagram, error) {
	req, err := ParsePacket(data)
	if err != nil {
		return radiusParsedDatagram{}, fmt.Errorf("%w (len=%d)", err, len(data))
	}
	if !isSupportedRequestCode(req.Code) {
		return radiusParsedDatagram{}, fmt.Errorf("unsupported RADIUS code %v", req.Code)
	}
	if err := VerifyRequest(data, secret); err != nil {
		return radiusParsedDatagram{}, err
	}
	userName, _ := req.GetString(AttrUserName)
	_, hasMA := req.Get(AttrMessageAuthenticator)
	return radiusParsedDatagram{
		req:      req,
		userName: userName,
		hasMA:    hasMA,
	}, nil
}

// radiusInput is one parsed request together with the server state it is
// evaluated against.
type radiusInput struct {
	seq      int
	remoteAP netip.AddrPort
	network  string
	parsed   radiusParsedDatagram
	raw      []byte
	secret   string
	snap     radiusSnapshot
}

func buildRadiusExchange(in radiusInput) (*Exchange, error) {
	parsed, snap, network := in.parsed, in.snap, in.network
	if parsed.req.Code == CodeStatusServer && !parsed.hasMA {
		return nil, errors.New("missing required Message-Authenticator on Status-Server")
	}
	if snap.requireMessageAuth && parsed.req.Code == CodeAccessRequest && !parsed.hasMA {
		return nil, errors.New("missing required Message-Authenticator")
	}
	if network == "" {
		network = "udp"
	}

	var proxyStates []Attribute
	for _, a := range parsed.req.Attributes {
		if a.Type == AttrProxyState {
			proxyStates = append(proxyStates, cloneAttr(a))
		}
	}

	ex := &Exchange{
		Seq:             in.seq,
		RemoteAddr:      in.remoteAP,
		Network:         network,
		Request:         parsed.req,
		RequestRaw:      in.raw,
		UserName:        parsed.userName,
		ResponseSecret:  in.secret,
		SignMessageAuth: parsed.hasMA || parsed.req.Code == CodeStatusServer || (snap.requireMessageAuth && parsed.req.Code == CodeAccessRequest),
		proxyStates:     proxyStates,
		Response: Packet{
			Identifier: parsed.req.Identifier,
		},
	}

	switch parsed.req.Code {
	case CodeAccessRequest:
		res := authenticateRequest(parsed.req, in.secret, parsed.userName, snap.user, snap.hasUser)
		ex.AuthMethod = res.method
		ex.Password = res.password
		ex.Authenticated = res.authenticated
		if res.authenticated {
			ex.Response.Code = CodeAccessAccept
			ex.Response.Attributes = make([]Attribute, 0, len(snap.user.Reply)+len(proxyStates)+1)
			ex.Response.Attributes = append(ex.Response.Attributes, snap.user.Reply...)
			if res.msSuccess != nil {
				ex.Response.Attributes = append(ex.Response.Attributes, *res.msSuccess)
			}
			ex.Response.Attributes = append(ex.Response.Attributes, cloneAttrs(proxyStates)...)
		} else {
			ex.Response.Code = CodeAccessReject
			ex.Response.Attributes = cloneAttrs(proxyStates)
		}
	case CodeAccountingRequest:
		ex.Response.Code = CodeAccountingResponse
		ex.Response.Attributes = cloneAttrs(proxyStates)
	case CodeStatusServer:
		ex.Response.Code = CodeAccessAccept
		ex.Response.Attributes = cloneAttrs(proxyStates)
	case CodeDisconnectRequest:
		ex.Response.Code = CodeDisconnectACK
		ex.Response.Attributes = cloneAttrs(proxyStates)
	case CodeCoARequest:
		ex.Response.Code = CodeCoAACK
		ex.Response.Attributes = cloneAttrs(proxyStates)
	}

	return ex, nil
}

func radiusResponseDelay(ex *Exchange, serverDelay time.Duration) time.Duration {
	proc := max(ex.Delay, 0)
	srv := max(serverDelay, 0)
	if proc > time.Duration(math.MaxInt64)-srv {
		return time.Duration(math.MaxInt64)
	}
	return proc + srv
}

func encodeRadiusExchange(reqAuth [16]byte, ex *Exchange) ([]byte, error) {
	if ex.action == actionRaw {
		return ex.rawResp, nil
	}
	return ex.Response.SignResponse(reqAuth, ex.ResponseSecret, ex.SignMessageAuth)
}

type radiusStepResult struct {
	seq        int
	discardErr error
	exchange   *Exchange
	wire       []byte
	delay      time.Duration
	send       bool
	encodeErr  error
}

func (c *serverCore) step(remoteAP netip.AddrPort, raw []byte) radiusStepResult {
	return c.stepAt(time.Time{}, remoteAP, "udp", raw)
}

func (c *serverCore) stepAt(now time.Time, remoteAP netip.AddrPort, network string, raw []byte) radiusStepResult {
	c.reqCount++
	seq := c.reqCount

	parsed, err := parseRadiusDatagram(raw, c.secret)
	if err != nil {
		return radiusStepResult{seq: seq, discardErr: err}
	}

	snap := c.snapshotFor(parsed.userName)
	origPkt := clonePacket(parsed.req)
	ex, err := buildRadiusExchange(radiusInput{
		seq:      seq,
		remoteAP: remoteAP,
		network:  network,
		parsed:   parsed,
		raw:      bytes.Clone(raw),
		secret:   c.secret,
		snap:     snap,
	})
	if err != nil {
		return radiusStepResult{seq: seq, discardErr: err}
	}
	orig := radiusOrigRequest{
		seq:           seq,
		receivedAt:    now,
		remoteAddr:    remoteAP,
		network:       ex.Network,
		packet:        origPkt,
		raw:           bytes.Clone(raw),
		authMethod:    ex.AuthMethod,
		userName:      ex.UserName,
		authenticated: ex.Authenticated,
	}

	if snap.onPacket != nil {
		snap.onPacket(ex)
	}
	c.recordRequest(finishRecordedRadiusRequest(orig, ex))
	if ex.action == actionDrop {
		return radiusStepResult{seq: seq, exchange: ex}
	}

	delay := radiusResponseDelay(ex, snap.delay)
	wire, err := encodeRadiusExchange(parsed.req.Authenticator, ex)
	return radiusStepResult{
		seq:       seq,
		exchange:  ex,
		wire:      wire,
		delay:     delay,
		send:      err == nil,
		encodeErr: err,
	}
}
