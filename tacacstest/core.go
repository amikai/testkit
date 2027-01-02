package tacacstest

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/amikai/antlion/internal/tlstest"
)

const chapMinDataLen = 1 + 16 // 1-byte PPP ID + 16-byte MD5 response (challenge may be 0+ bytes)

type userRecord struct {
	Password   string
	AuthorArgs []string
}

func cloneUserRecord(u userRecord) userRecord {
	u.AuthorArgs = slices.Clone(u.AuthorArgs)
	return u
}

type authenPhase uint8

const (
	phaseIdle authenPhase = iota
	phaseAwaitUser
	phaseAwaitPass
	phaseDone
)

type sessionState struct {
	typ           PacketType
	nextClientSeq uint8
	phase         authenPhase
	service       AuthenService
	authenType    AuthenType
	user          string
	port          string
	remAddr       string
}

type connState struct {
	negotiated    bool
	singleConnect bool
	sessions      map[uint32]*sessionState
}

func newConnState() *connState {
	return &connState{
		sessions: make(map[uint32]*sessionState),
	}
}

type exchangeAction uint8

const (
	actionReply exchangeAction = iota
	actionDrop
	actionAbort
	actionRaw
)

// Exchange describes a received TACACS+ request and its mutable reply plan
// passed to the hook registered with [Server.SetOnRequest].
//
// AuthenStart, AuthenContinue, AuthorRequest, and AcctRequest are nil unless
// the body was decoded as that type. All four are nil when the server rejects
// the packet before decoding its body or cannot decode it, for example because
// the client used a different secret.
//
// Hooks must not block, must not call [Server.Close], and must not retain
// [*Exchange] after returning.
//
// Typed reply helpers panic if called on an Exchange whose Header.Type does not
// match: authentication helpers ([Exchange.Pass], [Exchange.Fail],
// [Exchange.GetUser], [Exchange.GetPass], [Exchange.GetData],
// [Exchange.AuthenError], [Exchange.SetAuthenReply]) require
// [TypeAuthentication], authorization helpers ([Exchange.AuthorPassAdd],
// [Exchange.AuthorPassRepl], [Exchange.AuthorFail], [Exchange.AuthorError],
// [Exchange.SetAuthorResponse]) require [TypeAuthorization], and accounting
// helpers ([Exchange.AcctSuccess], [Exchange.AcctError],
// [Exchange.SetAcctReply]) require [TypeAccounting].
type Exchange struct {
	Seq            int
	RemoteAddr     netip.AddrPort
	Header         Header
	BodyRaw        []byte
	WireRaw        []byte
	AuthenStart    *AuthenStart
	AuthenContinue *AuthenContinue
	AuthorRequest  *AuthorRequest
	AcctRequest    *AcctRequest
	User           string
	// Authenticated is the server's own verdict on the request. Changing the
	// reply does not update it. See [RecordedRequest.Authenticated].
	Authenticated bool
	TLS           *tls.ConnectionState // non-nil on TLS connections

	// ResponseHeader is the 12-byte TACACS+ header encoded for structured
	// replies. Over TLS, clearing [FlagUnencrypted] is intentionally allowed
	// so hooks can inject non-compliant MD5-obfuscated replies for negative
	// testing.
	ResponseHeader Header
	ResponseSecret string

	// Delay controls the close-aware wait before sending a non-dropped,
	// non-aborted reply. It is pre-populated from [Server.SetDelay] (clamped
	// to >= 0) before the hook runs; the hook may overwrite, clear to 0, or
	// adjust it (for example, ex.Delay += d). Negative values clamp to 0.
	Delay time.Duration

	closeConnOverride *bool
	defaultClose      bool
	hasSession        bool
	defaultPhaseDone  bool
	allowSingleConn   bool
	connNegotiated    bool
	connSingleConn    bool
	action            exchangeAction
	authenResp        *AuthenReply
	authorResp        *AuthorResponse
	acctResp          *AcctReply
	rawResp           []byte
}

func (e *Exchange) effectiveSingleConnect() bool {
	if e.connNegotiated {
		return e.connSingleConn
	}
	reply := e.ResponseHeader
	if e.action == actionRaw {
		reply, _ = ParseHeader(e.rawResp)
	}
	return e.allowSingleConn && e.Header.Flags&reply.Flags&FlagSingleConnect != 0
}

func (e *Exchange) effectivePhaseDone() bool {
	if e.action == actionReply && e.Header.Type == TypeAuthentication && e.authenResp != nil {
		switch e.authenResp.Status {
		case AuthenStatusGetUser, AuthenStatusGetPass, AuthenStatusGetData:
			return false
		default:
			return true
		}
	}
	if e.Header.Type != TypeAuthentication || e.action == actionAbort {
		return true
	}
	return e.defaultPhaseDone
}

// CloseConn reports whether the server will close the TCP/TLS connection after
// processing this exchange under the currently planned reply or action. It
// reflects any active [Exchange.SetCloseConn] override, [Exchange.Drop],
// [FlagSingleConnect] negotiation, terminal session state, and sequence-number
// exhaustion (Header.SeqNo >= 253 on a non-terminal reply).
func (e *Exchange) CloseConn() bool {
	if e.closeConnOverride != nil {
		return *e.closeConnOverride
	}
	if e.action == actionDrop {
		return false
	}
	if !e.hasSession {
		return e.defaultClose
	}
	phaseDone := e.effectivePhaseDone()
	seqExhausted := e.Header.SeqNo >= 253 && !phaseDone
	return seqExhausted || (phaseDone && !e.effectiveSingleConnect())
}

func (e *Exchange) clearReplies() {
	e.authenResp = nil
	e.authorResp = nil
	e.acctResp = nil
	e.rawResp = nil
}

// Pass replaces the reply with an Authentication PASS reply.
// Panics if Header.Type is not [TypeAuthentication].
func (e *Exchange) Pass(msg string, data ...byte) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusPass,
		ServerMsg: msg,
		Data:      bytes.Clone(data),
	})
}

// Fail replaces the reply with an Authentication FAIL reply.
// Panics if Header.Type is not [TypeAuthentication].
func (e *Exchange) Fail(msg string, data ...byte) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusFail,
		ServerMsg: msg,
		Data:      bytes.Clone(data),
	})
}

// GetUser replaces the reply with an Authentication GETUSER prompt.
// Panics if Header.Type is not [TypeAuthentication].
func (e *Exchange) GetUser(msg string) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusGetUser,
		ServerMsg: msg,
	})
}

// GetPass replaces the reply with an Authentication GETPASS prompt.
// Panics if Header.Type is not [TypeAuthentication].
func (e *Exchange) GetPass(msg string, noEcho bool) {
	var flags uint8
	if noEcho {
		flags = AuthenReplyFlagNoEcho
	}
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusGetPass,
		Flags:     flags,
		ServerMsg: msg,
	})
}

// GetData replaces the reply with an Authentication GETDATA prompt.
// Panics if Header.Type is not [TypeAuthentication].
func (e *Exchange) GetData(msg string, noEcho bool) {
	var flags uint8
	if noEcho {
		flags = AuthenReplyFlagNoEcho
	}
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusGetData,
		Flags:     flags,
		ServerMsg: msg,
	})
}

// AuthenError replaces the reply with an Authentication ERROR reply.
// Panics if Header.Type is not [TypeAuthentication].
func (e *Exchange) AuthenError(msg string) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusError,
		ServerMsg: msg,
	})
}

// SetAuthenReply sets a custom Authentication REPLY body.
// Panics if Header.Type is not [TypeAuthentication].
func (e *Exchange) SetAuthenReply(r AuthenReply) {
	if e.Header.Type != TypeAuthentication {
		panic(fmt.Sprintf("tacacstest: authentication reply helper called on %s exchange", e.Header.Type))
	}
	r.Data = bytes.Clone(r.Data)
	e.clearReplies()
	e.authenResp = &r
	e.action = actionReply
}

// AuthorPassAdd replaces the reply with an Authorization PASS_ADD response.
// Panics if Header.Type is not [TypeAuthorization].
func (e *Exchange) AuthorPassAdd(args ...string) {
	e.SetAuthorResponse(AuthorResponse{
		Status: AuthorStatusPassAdd,
		Args:   slices.Clone(args),
	})
}

// AuthorPassRepl replaces the reply with an Authorization PASS_REPL response.
// Panics if Header.Type is not [TypeAuthorization].
func (e *Exchange) AuthorPassRepl(args ...string) {
	e.SetAuthorResponse(AuthorResponse{
		Status: AuthorStatusPassRepl,
		Args:   slices.Clone(args),
	})
}

// AuthorFail replaces the reply with an Authorization FAIL response.
// Panics if Header.Type is not [TypeAuthorization].
func (e *Exchange) AuthorFail(msg string) {
	e.SetAuthorResponse(AuthorResponse{
		Status:    AuthorStatusFail,
		ServerMsg: msg,
	})
}

// AuthorError replaces the reply with an Authorization ERROR response.
// Panics if Header.Type is not [TypeAuthorization].
func (e *Exchange) AuthorError(msg string) {
	e.SetAuthorResponse(AuthorResponse{
		Status:    AuthorStatusError,
		ServerMsg: msg,
	})
}

// SetAuthorResponse sets a custom Authorization RESPONSE body.
// Panics if Header.Type is not [TypeAuthorization].
func (e *Exchange) SetAuthorResponse(r AuthorResponse) {
	if e.Header.Type != TypeAuthorization {
		panic(fmt.Sprintf("tacacstest: authorization reply helper called on %s exchange", e.Header.Type))
	}
	r.Data = bytes.Clone(r.Data)
	r.Args = slices.Clone(r.Args)
	e.clearReplies()
	e.authorResp = &r
	e.action = actionReply
}

// AcctSuccess replaces the reply with an Accounting SUCCESS reply.
// Panics if Header.Type is not [TypeAccounting].
func (e *Exchange) AcctSuccess(msg string) {
	e.SetAcctReply(AcctReply{
		Status:    AcctStatusSuccess,
		ServerMsg: msg,
	})
}

// AcctError replaces the reply with an Accounting ERROR reply.
// Panics if Header.Type is not [TypeAccounting].
func (e *Exchange) AcctError(msg string) {
	e.SetAcctReply(AcctReply{
		Status:    AcctStatusError,
		ServerMsg: msg,
	})
}

// SetAcctReply sets a custom Accounting REPLY body.
// Panics if Header.Type is not [TypeAccounting].
func (e *Exchange) SetAcctReply(r AcctReply) {
	if e.Header.Type != TypeAccounting {
		panic(fmt.Sprintf("tacacstest: accounting reply helper called on %s exchange", e.Header.Type))
	}
	r.Data = bytes.Clone(r.Data)
	e.clearReplies()
	e.acctResp = &r
	e.action = actionReply
}

// SetCloseConn forces whether the server closes the connection after this
// exchange regardless of the chosen reply or [FlagSingleConnect] mode. Calling
// [Exchange.Drop] clears a prior SetCloseConn override; call SetCloseConn again
// after Drop to force closing on a dropped packet. Calling SetCloseConn(false)
// on a non-terminal reply at client sequence number 253 still terminates the
// TACACS+ session (because sequence 255 cannot receive a non-wrapping reply)
// while keeping the underlying TCP/TLS connection open.
func (e *Exchange) SetCloseConn(closeConn bool) {
	v := closeConn
	e.closeConnOverride = &v
}

// Drop silently discards the packet without replying and skips delays.
// It clears any prior [Exchange.SetCloseConn] override and leaves the
// connection open unless [Exchange.SetCloseConn](true) is called after Drop.
// Calling a reply helper after Drop restores the default close behavior for
// that reply unless [Exchange.SetCloseConn] is called again.
func (e *Exchange) Drop() {
	e.clearReplies()
	e.action = actionDrop
	e.closeConnOverride = nil
}

// SendRaw transmits a copy of b verbatim instead of encoding a structured reply.
func (e *Exchange) SendRaw(b []byte) {
	e.clearReplies()
	e.action = actionRaw
	e.rawResp = bytes.Clone(b)
}

// RecordedRequest is an immutable snapshot of a processed TACACS+ request
// returned by [Server.Requests] and [Server.WaitForRequest].
type RecordedRequest struct {
	Seq           int
	ReceivedAt    time.Time
	RemoteAddr    netip.AddrPort
	TLS           *tls.ConnectionState // non-nil on TLS connections
	Header        Header
	User          string
	Port          string
	RemAddr       string
	Args          []string
	AcctFlags     AcctFlags
	AuthenType    AuthenType
	AuthenService AuthenService
	// Authenticated reports whether a structured authentication reply had
	// status PASS. The reply wins over a value the hook assigns to
	// [Exchange.Authenticated]. That field is copied unchanged for
	// [Exchange.Drop], [Exchange.SendRaw], authorization (where the default is
	// whether the user is registered), and accounting.
	Authenticated bool
	Status        uint8 // status of the structured reply; zero if none was sent
	Dropped       bool  // true if [Exchange.Drop] suppressed the reply
}

func cloneRecordedRequest(r RecordedRequest) RecordedRequest {
	r.TLS = tlstest.CloneConnectionState(r.TLS)
	r.Args = slices.Clone(r.Args)
	return r
}

type coreConfig struct {
	secret             string
	allowUnencrypted   bool
	allowSingleConnect bool
	users              map[string]userRecord
	enablePassword     string
	hasEnablePassword  bool
	delay              time.Duration
	onRequest          func(*Exchange)
}

type packetPlan struct {
	exchange *Exchange
	request  RecordedRequest
	err      error
	sess     *sessionState
}

func (c *coreConfig) checkUserPassword(username, password string) bool {
	u, ok := c.users[username]
	if !ok {
		return false
	}
	return constantTimeEqualString(u.Password, password)
}

func constantTimeEqualString(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (c *coreConfig) defaultAuthorArgs(username string) ([]string, bool) {
	u, ok := c.users[username]
	if !ok {
		return nil, false
	}
	return slices.Clone(u.AuthorArgs), true
}

func (c *coreConfig) processPacket(
	seq int,
	remote netip.AddrPort,
	conn *connState,
	hdr Header,
	wireRaw, bodyRaw []byte,
	isTLS bool,
) packetPlan {
	rec := RecordedRequest{
		Seq:        seq,
		RemoteAddr: remote,
		Header:     hdr,
	}

	if hdr.Major() != MajorVersion {
		return packetPlan{request: rec, err: fmt.Errorf("%w: got %d", ErrBadVersion, hdr.Major())}
	}
	switch hdr.Type {
	case TypeAuthentication, TypeAuthorization, TypeAccounting:
	default:
		return packetPlan{request: rec, err: fmt.Errorf("%w: %s", ErrBadPacketType, hdr.Type)}
	}

	// Client sequence numbers must be odd (1, 3, 5, ...). Reject >= 254 so
	// reply seq_no = req.SeqNo + 1 never wraps uint8.
	if hdr.SeqNo == 0 || hdr.SeqNo%2 == 0 || hdr.SeqNo >= 254 {
		return packetPlan{request: rec, err: fmt.Errorf("%w: %d", ErrBadSequence, hdr.SeqNo)}
	}

	allowUnenc := isTLS || c.allowUnencrypted
	var replyFlags uint8
	// RFC 8907 §4.3 fixes the mode with the first request/reply pair.
	// Keep echoing the negotiated value for compatibility with existing clients.
	singleConnect := conn.singleConnect
	if !conn.negotiated {
		singleConnect = c.allowSingleConnect && hdr.Flags&FlagSingleConnect != 0
	}
	if singleConnect {
		replyFlags |= FlagSingleConnect
	}
	if isTLS && hdr.Flags&FlagUnencrypted != 0 {
		replyFlags |= FlagUnencrypted
	} else if c.allowUnencrypted && hdr.Flags&FlagUnencrypted != 0 {
		replyFlags |= FlagUnencrypted
	}

	respHdr := Header{
		Version:   hdr.Version,
		Type:      hdr.Type,
		SeqNo:     hdr.SeqNo + 1,
		Flags:     replyFlags,
		SessionID: hdr.SessionID,
	}

	if isTLS && hdr.Flags&FlagUnencrypted == 0 {
		// RFC 9887 §4: TLS packets lacking FlagUnencrypted must receive an
		// unencrypted protocol error reply and terminate the session.
		// Never echo FlagSingleConnect on a rejected first packet.
		if !conn.negotiated {
			respHdr.Flags &^= FlagSingleConnect
		}
		respHdr.Flags |= FlagUnencrypted
		ex := &Exchange{
			Seq:             seq,
			RemoteAddr:      remote,
			Header:          hdr,
			BodyRaw:         bytes.Clone(bodyRaw),
			WireRaw:         bytes.Clone(wireRaw),
			ResponseHeader:  respHdr,
			ResponseSecret:  c.secret,
			Delay:           max(c.delay, 0),
			defaultClose:    true,
			allowSingleConn: c.allowSingleConnect,
			connNegotiated:  conn.negotiated,
			connSingleConn:  conn.singleConnect,
		}
		setProtocolError(ex, hdr.Type, ErrUnencryptedRequired.Error())
		return packetPlan{exchange: ex, request: rec, err: ErrUnencryptedRequired}
	}

	if hdr.Flags&FlagUnencrypted != 0 && !allowUnenc {
		// Never emit an unencrypted reply when plain TCP forbids FlagUnencrypted,
		// and never echo FlagSingleConnect on a rejected first packet.
		if !conn.negotiated {
			respHdr.Flags &^= FlagSingleConnect
		}
		respHdr.Flags &^= FlagUnencrypted
		ex := &Exchange{
			Seq:             seq,
			RemoteAddr:      remote,
			Header:          hdr,
			BodyRaw:         bytes.Clone(bodyRaw),
			WireRaw:         bytes.Clone(wireRaw),
			ResponseHeader:  respHdr,
			ResponseSecret:  c.secret,
			Delay:           max(c.delay, 0),
			defaultClose:    true,
			allowSingleConn: c.allowSingleConnect,
			connNegotiated:  conn.negotiated,
			connSingleConn:  conn.singleConnect,
		}
		setProtocolError(ex, hdr.Type, ErrUnencryptedDisallowed.Error())
		return packetPlan{exchange: ex, request: rec, err: ErrUnencryptedDisallowed}
	}

	sess, exists := conn.sessions[hdr.SessionID]
	if hdr.SeqNo == 1 {
		if exists {
			return packetPlan{request: rec, err: fmt.Errorf("%w: duplicate session start %d", ErrBadSequence, hdr.SessionID)}
		}
		sess = &sessionState{
			typ:           hdr.Type,
			nextClientSeq: 1,
			phase:         phaseIdle,
		}
	} else {
		if !exists {
			return packetPlan{request: rec, err: fmt.Errorf("%w: session %d seq %d", ErrSessionNotFound, hdr.SessionID, hdr.SeqNo)}
		}
		// Work on a copy so hook Drop rolls back all tentative session mutations.
		cp := *sess
		sess = &cp
		if sess.typ != hdr.Type {
			return packetPlan{request: rec, err: fmt.Errorf("%w: session %d packet type %s does not match %s", ErrBadPacketType, hdr.SessionID, hdr.Type, sess.typ)}
		}
		if hdr.SeqNo != sess.nextClientSeq {
			return packetPlan{request: rec, err: fmt.Errorf("%w: got %d want %d", ErrBadSequence, hdr.SeqNo, sess.nextClientSeq)}
		}
	}

	ex := &Exchange{
		Seq:             seq,
		RemoteAddr:      remote,
		Header:          hdr,
		BodyRaw:         bytes.Clone(bodyRaw),
		WireRaw:         bytes.Clone(wireRaw),
		ResponseHeader:  respHdr,
		ResponseSecret:  c.secret,
		Delay:           max(c.delay, 0),
		hasSession:      true,
		allowSingleConn: c.allowSingleConnect,
		connNegotiated:  conn.negotiated,
		connSingleConn:  conn.singleConnect,
		action:          actionReply,
	}

	switch hdr.Type {
	case TypeAuthentication:
		if hdr.SeqNo == 1 {
			start, err := ParseAuthenStart(bodyRaw)
			if err != nil {
				return rejectBody(conn, ex, rec, err)
			}
			ex.AuthenStart = &start
			ex.User = start.User
			sess.service = start.Service
			sess.authenType = start.Type
			sess.user = start.User
			sess.port = start.Port
			sess.remAddr = start.RemAddr

			rec.User = start.User
			rec.Port = start.Port
			rec.RemAddr = start.RemAddr
			rec.AuthenType = start.Type
			rec.AuthenService = start.Service

			c.handleAuthenStart(ex, sess, start)
		} else {
			cont, err := ParseAuthenContinue(bodyRaw)
			if err != nil {
				return rejectBody(conn, ex, rec, err)
			}
			ex.AuthenContinue = &cont
			ex.User = sess.user

			rec.User = sess.user
			rec.Port = sess.port
			rec.RemAddr = sess.remAddr
			rec.AuthenType = sess.authenType
			rec.AuthenService = sess.service

			c.handleAuthenContinue(ex, sess, cont)
		}

	case TypeAuthorization:
		if hdr.SeqNo != 1 {
			return packetPlan{request: rec, err: fmt.Errorf("%w: authorization expects seq 1, got %d", ErrBadSequence, hdr.SeqNo)}
		}
		req, err := ParseAuthorRequest(bodyRaw)
		if err != nil {
			return rejectBody(conn, ex, rec, err)
		}
		ex.AuthorRequest = &req
		ex.User = req.User
		sess.user = req.User
		sess.port = req.Port
		sess.remAddr = req.RemAddr
		sess.authenType = req.AuthenType
		sess.service = req.AuthenService
		sess.phase = phaseDone

		rec.User = req.User
		rec.Port = req.Port
		rec.RemAddr = req.RemAddr
		rec.Args = slices.Clone(req.Args)
		rec.AuthenType = req.AuthenType
		rec.AuthenService = req.AuthenService

		if args, ok := c.defaultAuthorArgs(req.User); ok {
			ex.Authenticated = true
			ex.AuthorPassAdd(args...)
		} else {
			ex.AuthorFail("unknown user")
		}

	case TypeAccounting:
		if hdr.SeqNo != 1 {
			return packetPlan{request: rec, err: fmt.Errorf("%w: accounting expects seq 1, got %d", ErrBadSequence, hdr.SeqNo)}
		}
		req, err := ParseAcctRequest(bodyRaw)
		if err != nil {
			return rejectBody(conn, ex, rec, err)
		}
		ex.AcctRequest = &req
		ex.User = req.User
		sess.user = req.User
		sess.port = req.Port
		sess.remAddr = req.RemAddr
		sess.authenType = req.AuthenType
		sess.service = req.AuthenService
		sess.phase = phaseDone

		rec.User = req.User
		rec.Port = req.Port
		rec.RemAddr = req.RemAddr
		rec.Args = slices.Clone(req.Args)
		rec.AcctFlags = req.Flags
		rec.AuthenType = req.AuthenType
		rec.AuthenService = req.AuthenService

		ex.AcctSuccess("")
	}

	ex.defaultPhaseDone = sess.phase == phaseDone

	return packetPlan{
		exchange: ex,
		request:  rec,
		sess:     sess,
	}
}

// rejectBody answers a body that does not parse, which usually means the client
// uses a different secret, with ERROR and closes the connection (RFC 8907 §4.5
// and §10.5.1).
func rejectBody(conn *connState, ex *Exchange, rec RecordedRequest, err error) packetPlan {
	if !conn.negotiated {
		ex.ResponseHeader.Flags &^= FlagSingleConnect
	}
	ex.hasSession = false
	ex.defaultClose = true
	setProtocolError(ex, ex.Header.Type, err.Error())
	return packetPlan{exchange: ex, request: rec, err: err}
}

func setProtocolError(ex *Exchange, typ PacketType, msg string) {
	switch typ {
	case TypeAuthentication:
		ex.AuthenError(msg)
	case TypeAuthorization:
		ex.AuthorError(msg)
	case TypeAccounting:
		ex.AcctError(msg)
	}
}

func (c *coreConfig) handleAuthenStart(ex *Exchange, sess *sessionState, start AuthenStart) {
	if start.Action != AuthenActionLogin {
		// RFC 8907 §5.4.2: an option the server does not implement gets FAIL.
		sess.phase = phaseDone
		ex.Fail(fmt.Sprintf("unsupported authentication action %d", start.Action))
		return
	}
	switch start.Type {
	case AuthenTypeASCII:
		if start.Service == AuthenServiceEnable {
			sess.phase = phaseAwaitPass
			ex.GetPass("Password: ", true)
			return
		}
		if start.User == "" {
			sess.phase = phaseAwaitUser
			ex.GetUser("Username: ")
			return
		}
		sess.phase = phaseAwaitPass
		ex.GetPass("Password: ", true)

	case AuthenTypePAP:
		sess.phase = phaseDone
		if c.checkUserPassword(start.User, string(start.Data)) {
			ex.Authenticated = true
			ex.Pass("")
		} else {
			ex.Fail("authentication failed")
		}

	case AuthenTypeCHAP:
		sess.phase = phaseDone
		if len(start.Data) < chapMinDataLen {
			ex.Fail("invalid CHAP data")
			return
		}
		u, ok := c.users[start.User]
		if !ok {
			ex.Fail("authentication failed")
			return
		}
		pppID := start.Data[0]
		challenge := start.Data[1 : len(start.Data)-16]
		response := start.Data[len(start.Data)-16:]
		if VerifyCHAP(pppID, u.Password, challenge, response) {
			ex.Authenticated = true
			ex.Pass("")
		} else {
			ex.Fail("authentication failed")
		}

	default:
		sess.phase = phaseDone
		ex.AuthenError(fmt.Sprintf("unsupported authentication type %d", start.Type))
	}
}

func (c *coreConfig) handleAuthenContinue(ex *Exchange, sess *sessionState, cont AuthenContinue) {
	if cont.Flags&AuthenContinueFlagAbort != 0 {
		// RFC 8907 §5.3: client-initiated abort terminates the session with no reply.
		sess.phase = phaseDone
		ex.clearReplies()
		ex.action = actionAbort
		return
	}

	switch sess.phase {
	case phaseAwaitUser:
		sess.user = cont.UserMsg
		ex.User = sess.user
		sess.phase = phaseAwaitPass
		ex.GetPass("Password: ", true)

	case phaseAwaitPass:
		sess.phase = phaseDone
		if sess.service == AuthenServiceEnable {
			if c.hasEnablePassword && constantTimeEqualString(c.enablePassword, cont.UserMsg) {
				ex.Authenticated = true
				ex.Pass("")
			} else {
				ex.Fail("enable authentication failed")
			}
			return
		}
		if c.checkUserPassword(sess.user, cont.UserMsg) {
			ex.Authenticated = true
			ex.Pass("")
		} else {
			ex.Fail("authentication failed")
		}

	default:
		sess.phase = phaseDone
		ex.AuthenError("unexpected continue packet")
	}
}

// commitPlan applies the final (possibly hook-modified) Exchange back to conn
// and returns the encoded wire frame (nil if dropped), updated RecordedRequest,
// and whether the connection should be closed.
func (c *coreConfig) commitPlan(conn *connState, plan packetPlan) ([]byte, RecordedRequest, bool, error) {
	ex := plan.exchange
	rec := plan.request
	if ex == nil {
		return nil, rec, true, plan.err
	}

	rec.User = ex.User
	rec.Authenticated = ex.Authenticated

	if ex.action == actionDrop {
		// Hook Drop leaves session state intact to simulate silent packet loss.
		rec.Dropped = true
		return nil, rec, ex.CloseConn(), nil
	}
	if ex.action == actionAbort {
		// RFC 8907 §5.3 abort terminates the session without sending a reply.
		if plan.sess != nil {
			delete(conn.sessions, ex.Header.SessionID)
		}
		return nil, rec, ex.CloseConn(), nil
	}

	// A hook can drop the first request or change the first reply's flag.
	// Rejected first packets (plan.err != nil) never negotiate single-connect.
	if !conn.negotiated {
		if plan.err != nil {
			conn.singleConnect = false
		} else {
			conn.singleConnect = ex.effectiveSingleConnect()
		}
		conn.negotiated = true
	}

	closeConn := ex.CloseConn()
	// Register/update session state based on the final reply.
	if plan.sess != nil {
		sess := plan.sess
		sess.nextClientSeq = ex.Header.SeqNo + 2

		if ex.action == actionReply && ex.Header.Type == TypeAuthentication && ex.authenResp != nil {
			switch ex.authenResp.Status {
			case AuthenStatusGetUser:
				sess.phase = phaseAwaitUser
			case AuthenStatusGetPass, AuthenStatusGetData:
				sess.phase = phaseAwaitPass
			default:
				sess.phase = phaseDone
			}
		} else if ex.Header.Type != TypeAuthentication {
			sess.phase = phaseDone
		}

		if ex.Header.SeqNo >= 253 && sess.phase != phaseDone {
			// Cannot process seq 255 without wrapping reply seq_no to 0.
			sess.phase = phaseDone
		}

		if sess.phase == phaseDone {
			delete(conn.sessions, ex.Header.SessionID)
		} else {
			conn.sessions[ex.Header.SessionID] = sess
		}
	}

	if ex.action == actionRaw {
		return bytes.Clone(ex.rawResp), rec, closeConn, nil
	}

	// A reply that cannot be encoded never reaches the client.
	unsent := rec
	unsent.Authenticated = rec.Authenticated && ex.authenResp == nil

	var body []byte
	var err error
	switch {
	case ex.authenResp != nil:
		rec.Status = uint8(ex.authenResp.Status)
		rec.Authenticated = ex.authenResp.Status == AuthenStatusPass
		body, err = ex.authenResp.MarshalBinary()
	case ex.authorResp != nil:
		rec.Status = uint8(ex.authorResp.Status)
		body, err = ex.authorResp.MarshalBinary()
	case ex.acctResp != nil:
		rec.Status = uint8(ex.acctResp.Status)
		body, err = ex.acctResp.MarshalBinary()
	default:
		return nil, unsent, closeConn, errors.New("tacacstest: no response body configured")
	}
	if err != nil {
		return nil, unsent, closeConn, err
	}

	wire, err := MarshalPacket(ex.ResponseHeader, ex.ResponseSecret, body)
	if err != nil {
		return nil, unsent, closeConn, err
	}
	return wire, rec, closeConn, nil
}
