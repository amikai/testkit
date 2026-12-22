package tacacstest

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

const chapMinDataLen = 1 + 16 // 1-byte PPP ID + 16-byte MD5 response (challenge may be 0+ bytes)

type userRecord struct {
	Password     string
	PrivLevel    uint8
	HasPrivLevel bool
	AuthorArgs   []string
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
	singleConnect bool
}

type connState struct {
	sessions map[uint32]*sessionState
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

// Exchange describes a received TACACS+ packet and its mutable reply plan
// passed to the hook registered with [Server.SetOnPacket].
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
	Authenticated  bool
	TLS            bool
	TLSState       *tls.ConnectionState // non-nil on TLS connections

	ResponseHeader  Header
	ResponseSecret  string
	ProcessingDelay time.Duration
	CloseConn       bool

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

// Drop silently discards the packet without replying and skips delays.
// It leaves the connection open unless the hook explicitly sets CloseConn = true.
func (e *Exchange) Drop() {
	e.clearReplies()
	e.action = actionDrop
	e.CloseConn = false
}

// SendRaw transmits a copy of b verbatim instead of encoding a structured reply.
func (e *Exchange) SendRaw(b []byte) {
	e.clearReplies()
	e.action = actionRaw
	e.rawResp = bytes.Clone(b)
}

// Record is an immutable snapshot of a processed packet returned by
// [Server.Records] and [Server.WaitFor].
type Record struct {
	Seq           int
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
	Authenticated bool
	Status        uint8
}

func cloneRecord(r Record) Record {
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
	onPacket           func(*Exchange)
}

type packetPlan struct {
	exchange *Exchange
	record   Record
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

func hasPrivLvlArg(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "priv-lvl=") || strings.HasPrefix(a, "priv-lvl*") {
			return true
		}
	}
	return false
}

func (c *coreConfig) defaultAuthorArgs(username string) ([]string, bool) {
	u, ok := c.users[username]
	if !ok {
		return nil, false
	}
	args := slices.Clone(u.AuthorArgs)
	if u.HasPrivLevel && !hasPrivLvlArg(args) {
		args = append(args, fmt.Sprintf("priv-lvl=%d", u.PrivLevel))
	}
	return args, true
}

func (c *coreConfig) processPacket(
	seq int,
	remote netip.AddrPort,
	conn *connState,
	hdr Header,
	wireRaw, bodyRaw []byte,
	isTLS bool,
) packetPlan {
	rec := Record{
		Seq:        seq,
		RemoteAddr: remote,
		Header:     hdr,
	}

	if hdr.Major() != MajorVersion {
		return packetPlan{record: rec, err: fmt.Errorf("%w: got %d", ErrBadVersion, hdr.Major())}
	}
	switch hdr.Type {
	case TypeAuthentication, TypeAuthorization, TypeAccounting:
	default:
		return packetPlan{record: rec, err: fmt.Errorf("%w: %s", ErrBadPacketType, hdr.Type)}
	}

	// Client sequence numbers must be odd (1, 3, 5, ...). Reject >= 254 so
	// reply seq_no = req.SeqNo + 1 never wraps uint8.
	if hdr.SeqNo == 0 || hdr.SeqNo%2 == 0 || hdr.SeqNo >= 254 {
		return packetPlan{record: rec, err: fmt.Errorf("%w: %d", ErrBadSequence, hdr.SeqNo)}
	}

	allowUnenc := isTLS || c.allowUnencrypted
	var replyFlags uint8
	if c.allowSingleConnect && hdr.Flags&FlagSingleConnect != 0 {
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
			TLS:            true,
			ResponseHeader: respHdr,
			ResponseSecret: c.secret,
			CloseConn:      true,
		}
		setProtocolError(ex, hdr.Type, ErrUnencryptedRequired.Error())
		return packetPlan{exchange: ex, record: rec, err: ErrUnencryptedRequired}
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
			TLS:            isTLS,
			ResponseHeader: respHdr,
			ResponseSecret: c.secret,
			CloseConn:      true,
		}
		setProtocolError(ex, hdr.Type, ErrUnencryptedDisallowed.Error())
		return packetPlan{exchange: ex, record: rec, err: ErrUnencryptedDisallowed}
	}

	sess, exists := conn.sessions[hdr.SessionID]
	if hdr.SeqNo == 1 {
		if exists {
			return packetPlan{record: rec, err: fmt.Errorf("%w: duplicate session start %d", ErrBadSequence, hdr.SessionID)}
		}
		sess = &sessionState{
			typ:           hdr.Type,
			nextClientSeq: 1,
			phase:         phaseIdle,
			singleConnect: c.allowSingleConnect && hdr.Flags&FlagSingleConnect != 0,
		}
	} else {
		if !exists {
			return packetPlan{record: rec, err: fmt.Errorf("%w: session %d seq %d", ErrSessionNotFound, hdr.SessionID, hdr.SeqNo)}
		}
		// Work on a copy so hook Drop rolls back all tentative session mutations.
		cp := *sess
		sess = &cp
		if sess.typ != hdr.Type || hdr.SeqNo != sess.nextClientSeq {
			return packetPlan{record: rec, err: fmt.Errorf("%w: got %d want %d", ErrBadSequence, hdr.SeqNo, sess.nextClientSeq)}
		}
		if c.allowSingleConnect && hdr.Flags&FlagSingleConnect != 0 {
			sess.singleConnect = true
		}
	}

	ex := &Exchange{
		Seq:            seq,
		RemoteAddr:     remote,
		Header:         hdr,
		BodyRaw:        bytes.Clone(bodyRaw),
		WireRaw:        bytes.Clone(wireRaw),
		TLS:            isTLS,
		ResponseHeader: respHdr,
		ResponseSecret: c.secret,
		action:         actionReply,
	}

	switch hdr.Type {
	case TypeAuthentication:
		if hdr.SeqNo == 1 {
			start, err := DecodeAuthenStart(bodyRaw)
			if err != nil {
				return packetPlan{record: rec, err: err}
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
			cont, err := DecodeAuthenContinue(bodyRaw)
			if err != nil {
				return packetPlan{record: rec, err: err}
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
			return packetPlan{record: rec, err: fmt.Errorf("%w: authorization expects seq 1, got %d", ErrBadSequence, hdr.SeqNo)}
		}
		req, err := DecodeAuthorRequest(bodyRaw)
		if err != nil {
			return packetPlan{record: rec, err: err}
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
			return packetPlan{record: rec, err: fmt.Errorf("%w: accounting expects seq 1, got %d", ErrBadSequence, hdr.SeqNo)}
		}
		req, err := DecodeAcctRequest(bodyRaw)
		if err != nil {
			return packetPlan{record: rec, err: err}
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
	ex.CloseConn = sess.phase == phaseDone && !(c.allowSingleConnect && sess.singleConnect)
	if hdr.SeqNo >= 253 && sess.phase != phaseDone {
		// Next client seq would be 255 which cannot receive a non-wrapping reply.
		ex.CloseConn = true
	}
	if c.allowSingleConnect && sess.singleConnect {
		ex.ResponseHeader.Flags |= FlagSingleConnect
	}

	return packetPlan{
		exchange: ex,
		record:   rec,
		sess:     sess,
	}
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
// and returns the encoded wire frame (nil if dropped), updated Record, and
// whether the connection should be closed.
func (c *coreConfig) commitPlan(conn *connState, plan packetPlan, defaultClose bool) ([]byte, Record, bool, error) {
	ex := plan.exchange
	rec := plan.record
	if ex == nil {
		return nil, rec, true, plan.err
	}

	rec.User = ex.User
	rec.Authenticated = ex.Authenticated

	if ex.action == actionDrop {
		// Hook Drop leaves session state intact to simulate silent packet loss.
		return nil, rec, ex.CloseConn, nil
	}
	if ex.action == actionAbort {
		// RFC 8907 §5.3 abort terminates the session without sending a reply.
		if plan.sess != nil {
			delete(conn.sessions, ex.Header.SessionID)
		}
		return nil, rec, ex.CloseConn, nil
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

		if ex.action == actionReply && closeConn == defaultClose {
			closeConn = seqExhausted || (sess.phase == phaseDone && !(c.allowSingleConnect && sess.singleConnect))
		}
	}

	if ex.action == actionRaw {
		return bytes.Clone(ex.rawResp), rec, closeConn, nil
	}

	var body []byte
	var err error
	switch {
	case ex.authenResp != nil:
		rec.Status = uint8(ex.authenResp.Status)
		body, err = ex.authenResp.Encode()
	case ex.authorResp != nil:
		rec.Status = uint8(ex.authorResp.Status)
		body, err = ex.authorResp.Encode()
	case ex.acctResp != nil:
		rec.Status = uint8(ex.acctResp.Status)
		body, err = ex.acctResp.Encode()
	default:
		return nil, rec, closeConn, errors.New("tacacstest: no response body configured")
	}
	if err != nil {
		return nil, rec, closeConn, err
	}

	wire, err := EncodePacket(ex.ResponseHeader, ex.ResponseSecret, body)
	if err != nil {
		return nil, rec, closeConn, err
	}
	return wire, rec, closeConn, nil
}
