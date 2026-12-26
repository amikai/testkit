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

	"github.com/amikai/testkit/internal/tlstest"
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

	ResponseHeader Header
	ResponseSecret string
	Delay          time.Duration
	// CloseConn starts as whether the planned reply ends the connection. If the
	// hook leaves it at that value, the server decides again from the final
	// reply, so assigning the same value has no effect. Use
	// [Exchange.SetCloseConn] to force either outcome.
	CloseConn bool

	closeSet   bool
	action     exchangeAction
	authenResp *AuthenReply
	authorResp *AuthorResponse
	acctResp   *AcctReply
	rawResp    []byte
}

func (e *Exchange) clearReplies() {
	e.authenResp = nil
	e.authorResp = nil
	e.acctResp = nil
	e.rawResp = nil
}

// Pass replaces the reply with an Authentication PASS reply.
func (e *Exchange) Pass(msg string, data ...byte) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusPass,
		ServerMsg: msg,
		Data:      bytes.Clone(data),
	})
}

// Fail replaces the reply with an Authentication FAIL reply.
func (e *Exchange) Fail(msg string, data ...byte) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusFail,
		ServerMsg: msg,
		Data:      bytes.Clone(data),
	})
}

// GetUser replaces the reply with an Authentication GETUSER prompt.
func (e *Exchange) GetUser(msg string) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusGetUser,
		ServerMsg: msg,
	})
}

// GetPass replaces the reply with an Authentication GETPASS prompt.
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
func (e *Exchange) AuthenError(msg string) {
	e.SetAuthenReply(AuthenReply{
		Status:    AuthenStatusError,
		ServerMsg: msg,
	})
}

// SetAuthenReply sets a custom Authentication REPLY body.
func (e *Exchange) SetAuthenReply(r AuthenReply) {
	r.Data = bytes.Clone(r.Data)
	e.clearReplies()
	e.authenResp = &r
	e.action = actionReply
}

// AuthorPassAdd replaces the reply with an Authorization PASS_ADD response.
func (e *Exchange) AuthorPassAdd(args ...string) {
	e.SetAuthorResponse(AuthorResponse{
		Status: AuthorStatusPassAdd,
		Args:   slices.Clone(args),
	})
}

// AuthorPassRepl replaces the reply with an Authorization PASS_REPL response.
func (e *Exchange) AuthorPassRepl(args ...string) {
	e.SetAuthorResponse(AuthorResponse{
		Status: AuthorStatusPassRepl,
		Args:   slices.Clone(args),
	})
}

// AuthorFail replaces the reply with an Authorization FAIL response.
func (e *Exchange) AuthorFail(msg string) {
	e.SetAuthorResponse(AuthorResponse{
		Status:    AuthorStatusFail,
		ServerMsg: msg,
	})
}

// AuthorError replaces the reply with an Authorization ERROR response.
func (e *Exchange) AuthorError(msg string) {
	e.SetAuthorResponse(AuthorResponse{
		Status:    AuthorStatusError,
		ServerMsg: msg,
	})
}

// SetAuthorResponse sets a custom Authorization RESPONSE body.
func (e *Exchange) SetAuthorResponse(r AuthorResponse) {
	r.Data = bytes.Clone(r.Data)
	r.Args = slices.Clone(r.Args)
	e.clearReplies()
	e.authorResp = &r
	e.action = actionReply
}

// AcctSuccess replaces the reply with an Accounting SUCCESS reply.
func (e *Exchange) AcctSuccess(msg string) {
	e.SetAcctReply(AcctReply{
		Status:    AcctStatusSuccess,
		ServerMsg: msg,
	})
}

// AcctError replaces the reply with an Accounting ERROR reply.
func (e *Exchange) AcctError(msg string) {
	e.SetAcctReply(AcctReply{
		Status:    AcctStatusError,
		ServerMsg: msg,
	})
}

// SetAcctReply sets a custom Accounting REPLY body.
func (e *Exchange) SetAcctReply(r AcctReply) {
	r.Data = bytes.Clone(r.Data)
	e.clearReplies()
	e.acctResp = &r
	e.action = actionReply
}

// SetCloseConn sets CloseConn and makes it final: the connection is closed
// after the reply, or kept open, whatever reply the hook chooses.
func (e *Exchange) SetCloseConn(closeConn bool) {
	e.CloseConn = closeConn
	e.closeSet = true
}

// Drop silently discards the packet without replying and skips delays.
// It leaves the connection open unless the hook sets CloseConn = true or calls
// SetCloseConn(true) after Drop.
func (e *Exchange) Drop() {
	e.clearReplies()
	e.action = actionDrop
	e.CloseConn = false
	e.closeSet = false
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
		respHdr.Flags |= FlagUnencrypted
		ex := &Exchange{
			Seq:            seq,
			RemoteAddr:     remote,
			Header:         hdr,
			BodyRaw:        bytes.Clone(bodyRaw),
			WireRaw:        bytes.Clone(wireRaw),
			ResponseHeader: respHdr,
			ResponseSecret: c.secret,
			CloseConn:      true,
		}
		setProtocolError(ex, hdr.Type, ErrUnencryptedRequired.Error())
		return packetPlan{exchange: ex, request: rec, err: ErrUnencryptedRequired}
	}

	if hdr.Flags&FlagUnencrypted != 0 && !allowUnenc {
		// Never emit an unencrypted reply when plain TCP forbids FlagUnencrypted.
		respHdr.Flags &^= FlagUnencrypted
		ex := &Exchange{
			Seq:            seq,
			RemoteAddr:     remote,
			Header:         hdr,
			BodyRaw:        bytes.Clone(bodyRaw),
			WireRaw:        bytes.Clone(wireRaw),
			ResponseHeader: respHdr,
			ResponseSecret: c.secret,
			CloseConn:      true,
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
		if sess.typ != hdr.Type || hdr.SeqNo != sess.nextClientSeq {
			return packetPlan{request: rec, err: fmt.Errorf("%w: got %d want %d", ErrBadSequence, hdr.SeqNo, sess.nextClientSeq)}
		}
	}

	ex := &Exchange{
		Seq:            seq,
		RemoteAddr:     remote,
		Header:         hdr,
		BodyRaw:        bytes.Clone(bodyRaw),
		WireRaw:        bytes.Clone(wireRaw),
		ResponseHeader: respHdr,
		ResponseSecret: c.secret,
		action:         actionReply,
	}

	switch hdr.Type {
	case TypeAuthentication:
		if hdr.SeqNo == 1 {
			start, err := ParseAuthenStart(bodyRaw)
			if err != nil {
				return rejectBody(ex, rec, err)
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
				return rejectBody(ex, rec, err)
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
			return rejectBody(ex, rec, err)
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
			return rejectBody(ex, rec, err)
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

	// Pre-fill CloseConn based on default reply terminal state and single-connect.
	ex.CloseConn = sess.phase == phaseDone && !singleConnect
	if hdr.SeqNo >= 253 && sess.phase != phaseDone {
		// Next client seq would be 255 which cannot receive a non-wrapping reply.
		ex.CloseConn = true
	}

	return packetPlan{
		exchange: ex,
		request:  rec,
		sess:     sess,
	}
}

// rejectBody answers a body that does not parse, which usually means the client
// uses a different secret, with ERROR and closes the connection (RFC 8907 §4.5
// and §10.5.1).
func rejectBody(ex *Exchange, rec RecordedRequest, err error) packetPlan {
	setProtocolError(ex, ex.Header.Type, err.Error())
	ex.CloseConn = true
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
func (c *coreConfig) commitPlan(conn *connState, plan packetPlan, defaultClose bool) ([]byte, RecordedRequest, bool, error) {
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
		return nil, rec, ex.CloseConn, nil
	}
	if ex.action == actionAbort {
		// RFC 8907 §5.3 abort terminates the session without sending a reply.
		if plan.sess != nil {
			delete(conn.sessions, ex.Header.SessionID)
		}
		return nil, rec, ex.CloseConn, nil
	}

	// A hook can drop the first request or change the first reply's flag.
	if !conn.negotiated {
		reply := ex.ResponseHeader
		if ex.action == actionRaw {
			reply, _ = ParseHeader(ex.rawResp)
		}
		conn.singleConnect = c.allowSingleConnect && rec.Header.Flags&reply.Flags&FlagSingleConnect != 0
		conn.negotiated = true
	}

	closeConn := ex.CloseConn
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

		seqExhausted := ex.Header.SeqNo >= 253 && sess.phase != phaseDone
		if seqExhausted {
			// Cannot process seq 255 without wrapping reply seq_no to 0.
			sess.phase = phaseDone
		}

		if sess.phase == phaseDone {
			delete(conn.sessions, ex.Header.SessionID)
		} else {
			conn.sessions[ex.Header.SessionID] = sess
		}

		// Both structured and raw replies may change the negotiated flag.
		if !ex.closeSet && closeConn == defaultClose {
			closeConn = seqExhausted || (sess.phase == phaseDone && !conn.singleConnect)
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
		return nil, rec, closeConn, errors.New("tacacstest: no response body configured")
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
