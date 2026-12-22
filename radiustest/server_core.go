package radiustest

import (
	"fmt"
	"math"
	"net/netip"
	"time"
)

type serverCore struct {
	secret             string
	delay              time.Duration
	requireMessageAuth bool
	onPacket           func(*Exchange)
	users              map[string]user
	reqCount           int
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

func parseRadiusDatagram(data []byte, secret string) (radiusParsedDatagram, string) {
	req, err := ParsePacket(data)
	if err != nil {
		return radiusParsedDatagram{}, fmt.Sprintf("%v (len=%d)", err, len(data))
	}
	if !isSupportedRequestCode(req.Code) {
		return radiusParsedDatagram{}, fmt.Sprintf("unsupported RADIUS code %v", req.Code)
	}
	if err := VerifyRequest(data, secret); err != nil {
		return radiusParsedDatagram{}, err.Error()
	}
	userName, _ := req.GetString(AttrUserName)
	_, hasMA := req.Get(AttrMessageAuthenticator)
	return radiusParsedDatagram{
		req:      req,
		userName: userName,
		hasMA:    hasMA,
	}, ""
}

func buildRadiusExchange(seq int, remoteAP netip.AddrPort, parsed radiusParsedDatagram, raw []byte, secret string, snap radiusSnapshot) (*Exchange, string) {
	if parsed.req.Code == CodeStatusServer && !parsed.hasMA {
		return nil, "missing required Message-Authenticator on Status-Server"
	}
	if snap.requireMessageAuth && parsed.req.Code == CodeAccessRequest && !parsed.hasMA {
		return nil, "missing required Message-Authenticator"
	}

	var proxyStates []Attribute
	for _, a := range parsed.req.Attributes {
		if a.Type == AttrProxyState {
			proxyStates = append(proxyStates, cloneAttr(a))
		}
	}

	ex := &Exchange{
		Seq:             seq,
		RemoteAddr:      remoteAP,
		Request:         parsed.req,
		RequestRaw:      raw,
		UserName:        parsed.userName,
		ResponseSecret:  secret,
		SignMessageAuth: parsed.hasMA || parsed.req.Code == CodeStatusServer || (snap.requireMessageAuth && parsed.req.Code == CodeAccessRequest),
		proxyStates:     proxyStates,
		Response: Packet{
			Identifier: parsed.req.Identifier,
		},
	}

	switch parsed.req.Code {
	case CodeAccessRequest:
		res := authenticateRequest(parsed.req, secret, parsed.userName, snap.user, snap.hasUser)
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

	return ex, ""
}

func radiusResponseDelay(ex *Exchange, serverDelay time.Duration) time.Duration {
	proc := max(ex.ProcessingDelay, 0)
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
	seq           int
	discardReason string
	exchange      *Exchange
	wire          []byte
	delay         time.Duration
	send          bool
	encodeErr     error
}

func (c *serverCore) step(remoteAP netip.AddrPort, raw []byte) radiusStepResult {
	c.reqCount++
	seq := c.reqCount

	parsed, discard := parseRadiusDatagram(raw, c.secret)
	if discard != "" {
		return radiusStepResult{seq: seq, discardReason: discard}
	}

	rawCopy := make([]byte, len(raw))
	copy(rawCopy, raw)

	snap := c.snapshotFor(parsed.userName)
	ex, discard := buildRadiusExchange(seq, remoteAP, parsed, rawCopy, c.secret, snap)
	if discard != "" {
		return radiusStepResult{seq: seq, discardReason: discard}
	}

	if snap.onPacket != nil {
		snap.onPacket(ex)
	}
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
