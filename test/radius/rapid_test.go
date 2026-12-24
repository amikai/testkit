package radius_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/vendors/microsoft"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/radiustest"
	"github.com/amikai/testkit/wiretest"
)

type modelUser struct {
	password       string
	replyMsg       string
	filterID       string
	sessionTimeout uint32
}

func (u modelUser) attrs() []radiustest.Attribute {
	return []radiustest.Attribute{
		radiustest.StringAttr(radiustest.AttrReplyMessage, u.replyMsg),
		radiustest.StringAttr(radiustest.AttrFilterID, u.filterID),
		radiustest.Uint32Attr(radiustest.AttrSessionTimeout, u.sessionTimeout),
	}
}

type radiusModel struct {
	secret         string
	users          map[string]modelUser
	requireMsgAuth bool
	challenges     map[string][]byte

	srv      *radiustest.Server
	cli      *wiretest.PacketConn
	delay    time.Duration
	reqCount int
	nextID   uint8
	useSkip  bool
}

func newRadiusModel(rt *rapid.T, useSkip bool) *radiusModel {
	secret := rapid.SampledFrom([]string{"testing123", "xyzzy5461", "rad-s3cr3t!"}).Draw(rt, "secret")
	srvConn, cliConn := wiretest.NewPacketPair(18120, 18121)
	srv := radiustest.NewUnstartedServer(nil)
	srv.Secret = secret
	srv.Conn = srvConn
	srv.Start()

	m := &radiusModel{
		secret:     secret,
		users:      make(map[string]modelUser),
		challenges: make(map[string][]byte),
		srv:        srv,
		cli:        cliConn,
		useSkip:    useSkip,
	}
	initUser := modelUser{
		password:       testPass,
		replyMsg:       "hello-alice",
		filterID:       "admins",
		sessionTimeout: 1800,
	}
	m.users["alice"] = initUser
	m.srv.SetUser("alice", initUser.password, initUser.attrs()...)
	m.users[`CORP\alice`] = initUser
	m.srv.SetUser(`CORP\alice`, initUser.password, initUser.attrs()...)
	return m
}

func (m *radiusModel) teardown() {
	m.srv.Close()
	_ = m.cli.Close()
}

func (m *radiusModel) drawUserName(rt *rapid.T, label string) string {
	pool := []string{
		"alice",
		"bob",
		"svc-account",
		`CORP\alice`,
		`ACME\bob`,
		`SUB\DOM\charlie`,
	}
	return rapid.SampledFrom(pool).Draw(rt, label)
}

func (m *radiusModel) drawPassword(rt *rapid.T, label string) string {
	pool := []string{
		"",
		"s3cret",
		"0123456789abcdef",
		"0123456789abcdef0123456789abcdef",
		"0123456789abcdef0123456789abcdef12345",
		unicodePass,
	}
	return rapid.SampledFrom(pool).Draw(rt, label)
}

func (m *radiusModel) nextIdentifier() uint8 {
	m.nextID++
	return m.nextID
}

func (m *radiusModel) sendAndVerify(
	rt *rapid.T,
	req *radius.Packet,
	withMA bool,
	expectDiscard bool,
) (*radius.Packet, radiustest.Packet) {
	req.Identifier = m.nextIdentifier()
	if withMA {
		if err := signMessageAuth(req, []byte(m.secret)); err != nil {
			rt.Fatalf("signMessageAuth: %v", err)
		}
	}
	reqWire, err := req.Encode()
	if err != nil {
		rt.Fatalf("req.Encode: %v", err)
	}
	var reqAuth [16]byte
	copy(reqAuth[:], reqWire[4:20])

	m.reqCount++
	start := time.Now()
	if _, err := m.cli.Write(reqWire); err != nil {
		rt.Fatalf("write request: %v", err)
	}

	buf := make([]byte, radiustest.MaxPacketLength)
	if expectDiscard {
		waitDur := m.delay + 20*time.Millisecond
		_ = m.cli.SetReadDeadline(time.Now().Add(waitDur))
		n, err := m.cli.Read(buf)
		_ = m.cli.SetReadDeadline(time.Time{})
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("expected discard timeout, got (%d, %v)", n, err)
		}
		return nil, radiustest.Packet{}
	}

	_ = m.cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := m.cli.Read(buf)
	_ = m.cli.SetReadDeadline(time.Time{})
	if err != nil {
		rt.Fatalf("read response: %v", err)
	}
	respWire := bytes.Clone(buf[:n])

	if elapsed := time.Since(start); elapsed != m.delay {
		rt.Fatalf("virtual delay = %v, want %v", elapsed, m.delay)
	}

	if !radius.IsAuthenticResponse(respWire, reqWire, []byte(m.secret)) {
		rt.Fatal("layeh radius.IsAuthenticResponse returned false")
	}
	layehResp, err := radius.Parse(respWire, []byte(m.secret))
	if err != nil {
		rt.Fatalf("layeh radius.Parse failed: %v", err)
	}
	rtResp, err := radiustest.ParsePacket(respWire)
	if err != nil {
		rt.Fatalf("radiustest.ParsePacket failed: %v", err)
	}

	if uint8(layehResp.Code) != uint8(rtResp.Code) || layehResp.Identifier != rtResp.Identifier || rtResp.Identifier != req.Identifier {
		rt.Fatalf("header mismatch: layeh=(%v,%d) radiustest=(%v,%d) reqID=%d",
			layehResp.Code, layehResp.Identifier, rtResp.Code, rtResp.Identifier, req.Identifier)
	}

	wantRespMA := withMA || (m.requireMsgAuth && req.Code == radius.CodeAccessRequest)
	_, hasRTMA := rtResp.Get(radiustest.AttrMessageAuthenticator)
	if hasRTMA != wantRespMA {
		rt.Fatalf("response Message-Authenticator presence = %v, want %v", hasRTMA, wantRespMA)
	}
	if wantRespMA {
		if len(layehResp.Attributes) == 0 || layehResp.Attributes[0].Type != rfc2869.MessageAuthenticator_Type {
			rt.Fatalf("Message-Authenticator must be first attribute, got %+v", layehResp.Attributes)
		}
		if err := verifyMessageAuth(respWire, reqAuth, []byte(m.secret)); err != nil {
			rt.Fatalf("verifyMessageAuth failed: %v", err)
		}
	}

	return layehResp, rtResp
}

func (m *radiusModel) assertUserReplyAttrs(rt *rapid.T, layehResp *radius.Packet, rtResp radiustest.Packet, u modelUser) {
	gotMsg, err := rfc2865.ReplyMessage_LookupString(layehResp)
	if err != nil || gotMsg != u.replyMsg {
		rt.Fatalf("layeh Reply-Message = (%q, %v), want %q", gotMsg, err, u.replyMsg)
	}
	gotFilter, err := rfc2865.FilterID_LookupString(layehResp)
	if err != nil || gotFilter != u.filterID {
		rt.Fatalf("layeh Filter-Id = (%q, %v), want %q", gotFilter, err, u.filterID)
	}
	gotTimeout, err := rfc2865.SessionTimeout_Lookup(layehResp)
	if err != nil || uint32(gotTimeout) != u.sessionTimeout {
		rt.Fatalf("layeh Session-Timeout = (%d, %v), want %d", gotTimeout, err, u.sessionTimeout)
	}
	if s, ok := rtResp.GetString(radiustest.AttrReplyMessage); !ok || s != u.replyMsg {
		rt.Fatalf("radiustest Reply-Message = (%q, %v), want %q", s, ok, u.replyMsg)
	}
}

func (m *radiusModel) SetUser(rt *rapid.T) {
	name := m.drawUserName(rt, "user")
	u := modelUser{
		password:       m.drawPassword(rt, "pass"),
		replyMsg:       fmt.Sprintf("welcome-%s", name),
		filterID:       rapid.SampledFrom([]string{"staff", "ops", "neteng"}).Draw(rt, "filter"),
		sessionTimeout: rapid.SampledFrom([]uint32{600, 1800, 3600}).Draw(rt, "timeout"),
	}
	m.users[name] = u
	m.srv.SetUser(name, u.password, u.attrs()...)
}

func (m *radiusModel) DeleteUser(rt *rapid.T) {
	if rapid.IntRange(0, 5).Draw(rt, "clearAll") == 0 {
		clear(m.users)
		m.srv.ClearUsers()
		return
	}
	name := m.drawUserName(rt, "delUser")
	delete(m.users, name)
	m.srv.DeleteUser(name)
}

func (m *radiusModel) SetRequireMessageAuthenticator(rt *rapid.T) {
	reqMA := rapid.Bool().Draw(rt, "requireMA")
	m.requireMsgAuth = reqMA
	m.srv.SetRequireMessageAuthenticator(reqMA)

	d := rapid.SampledFrom([]time.Duration{-5 * time.Millisecond, 0, 5 * time.Millisecond, 15 * time.Millisecond}).Draw(rt, "delay")
	m.srv.SetDelay(d)
	m.delay = max(d, 0)
}

func (m *radiusModel) PAPAuth(rt *rapid.T) {
	name := m.drawUserName(rt, "user")
	u, exists := m.users[name]
	pass := m.drawPassword(rt, "attemptPass")
	if exists && rapid.Bool().Draw(rt, "useCorrectPass") {
		pass = u.password
	}
	withMA := rapid.Bool().Draw(rt, "withMA")

	req := radius.New(radius.CodeAccessRequest, []byte(m.secret))
	if err := rfc2865.UserName_SetString(req, name); err != nil {
		rt.Fatalf("UserName_SetString: %v", err)
	}
	if err := rfc2865.UserPassword_SetString(req, pass); err != nil {
		rt.Fatalf("UserPassword_SetString: %v", err)
	}

	expectDiscard := m.requireMsgAuth && !withMA
	layehResp, rtResp := m.sendAndVerify(rt, req, withMA, expectDiscard)
	if expectDiscard {
		return
	}

	wantAccept := exists && u.password == pass
	if wantAccept {
		if layehResp.Code != radius.CodeAccessAccept {
			rt.Fatalf("PAP valid credentials got %v, want Access-Accept", layehResp.Code)
		}
		m.assertUserReplyAttrs(rt, layehResp, rtResp, u)
	} else {
		if layehResp.Code != radius.CodeAccessReject {
			rt.Fatalf("PAP invalid credentials got %v, want Access-Reject", layehResp.Code)
		}
		if _, ok := rtResp.Get(radiustest.AttrFilterID); ok {
			rt.Fatal("Access-Reject leaked user Filter-Id attribute")
		}
	}
}

func (m *radiusModel) CHAPAuth(rt *rapid.T) {
	name := m.drawUserName(rt, "user")
	u, exists := m.users[name]
	pass := m.drawPassword(rt, "attemptPass")
	if exists && rapid.Bool().Draw(rt, "useCorrectPass") {
		pass = u.password
	}
	withMA := rapid.Bool().Draw(rt, "withMA")
	explicitChallenge := rapid.Bool().Draw(rt, "explicitChallenge")
	ident := uint8(rapid.IntRange(0, 255).Draw(rt, "chapIdent"))

	req := radius.New(radius.CodeAccessRequest, []byte(m.secret))
	if err := rfc2865.UserName_SetString(req, name); err != nil {
		rt.Fatalf("UserName_SetString: %v", err)
	}
	challenge := req.Authenticator[:]
	if explicitChallenge {
		challenge = []byte(fmt.Sprintf("chap-chall-%03d", ident))
		if err := rfc2865.CHAPChallenge_Set(req, challenge); err != nil {
			rt.Fatalf("CHAPChallenge_Set: %v", err)
		}
	}
	if err := rfc2865.CHAPPassword_Set(req, chapPassword(ident, pass, challenge)); err != nil {
		rt.Fatalf("CHAPPassword_Set: %v", err)
	}

	expectDiscard := m.requireMsgAuth && !withMA
	layehResp, rtResp := m.sendAndVerify(rt, req, withMA, expectDiscard)
	if expectDiscard {
		return
	}

	if exists && u.password == pass {
		if layehResp.Code != radius.CodeAccessAccept {
			rt.Fatalf("CHAP valid credentials got %v, want Access-Accept", layehResp.Code)
		}
		m.assertUserReplyAttrs(rt, layehResp, rtResp, u)
	} else {
		if layehResp.Code != radius.CodeAccessReject {
			rt.Fatalf("CHAP invalid credentials got %v, want Access-Reject", layehResp.Code)
		}
	}
}

func (m *radiusModel) MSCHAPv2Auth(rt *rapid.T) {
	name := m.drawUserName(rt, "user")
	u, exists := m.users[name]
	pass := m.drawPassword(rt, "attemptPass")
	if exists && rapid.Bool().Draw(rt, "useCorrectPass") {
		pass = u.password
	}
	withMA := rapid.Bool().Draw(rt, "withMA")
	ident := uint8(rapid.IntRange(0, 255).Draw(rt, "msIdent"))

	var authChall, peerChall [16]byte
	seed := rapid.Uint64().Draw(rt, "challSeed")
	for i := range 16 {
		authChall[i] = byte(seed>>(uint(i%8)*8)) ^ byte(i*13+7)
		peerChall[i] = byte(seed>>(uint((i+3)%8)*8)) ^ byte(i*29+3)
	}

	ex := mschapv2Exchange{
		UserName:      name,
		Password:      pass,
		Ident:         ident,
		AuthChallenge: authChall,
		PeerChallenge: peerChall,
	}

	req := radius.New(radius.CodeAccessRequest, []byte(m.secret))
	if err := rfc2865.UserName_SetString(req, name); err != nil {
		rt.Fatalf("UserName_SetString: %v", err)
	}
	if err := microsoft.MSCHAPChallenge_Set(req, ex.MSCHAPChallengeAttr()); err != nil {
		rt.Fatalf("MSCHAPChallenge_Set: %v", err)
	}
	if err := microsoft.MSCHAP2Response_Set(req, ex.MSCHAP2ResponseAttr()); err != nil {
		rt.Fatalf("MSCHAP2Response_Set: %v", err)
	}

	expectDiscard := m.requireMsgAuth && !withMA
	layehResp, rtResp := m.sendAndVerify(rt, req, withMA, expectDiscard)
	if expectDiscard {
		return
	}

	if exists && u.password == pass {
		if layehResp.Code != radius.CodeAccessAccept {
			rt.Fatalf("MS-CHAPv2 valid credentials (%q) got %v, want Access-Accept", name, layehResp.Code)
		}
		successAttr, err := microsoft.MSCHAP2Success_Lookup(layehResp)
		if err != nil {
			rt.Fatalf("MS-CHAP2-Success missing in layeh response: %v", err)
		}
		if err := ex.VerifySuccess(successAttr); err != nil {
			rt.Fatalf("MS-CHAP2-Success digest verification failed: %v", err)
		}
		rtSuccess, ok := rtResp.GetVSA(radiustest.VendorMicrosoft, 26)
		if !ok || !bytes.Equal(rtSuccess, successAttr) {
			rt.Fatalf("radiustest GetVSA MS-CHAP2-Success mismatch: (%x, %v) vs %x", rtSuccess, ok, successAttr)
		}
		m.assertUserReplyAttrs(rt, layehResp, rtResp, u)
	} else {
		if layehResp.Code != radius.CodeAccessReject {
			rt.Fatalf("MS-CHAPv2 invalid credentials got %v, want Access-Reject", layehResp.Code)
		}
		if _, err := microsoft.MSCHAP2Success_Lookup(layehResp); !errors.Is(err, radius.ErrNoAttribute) {
			rt.Fatalf("MS-CHAP2-Success unexpectedly present on reject: %v", err)
		}
	}
}

func (m *radiusModel) ChallengeFlow(rt *rapid.T) {
	name := m.drawUserName(rt, "challUser")
	token := []byte(fmt.Sprintf("state-%s-%d", name, m.reqCount+1))
	withMA := m.requireMsgAuth || rapid.Bool().Draw(rt, "withMA")

	m.challenges[name] = token
	defer m.srv.SetOnPacket(nil)

	m.srv.SetOnPacket(func(ex *radiustest.Exchange) {
		gotState, hasState := ex.Request.Get(radiustest.AttrState)
		if !hasState {
			ex.Challenge(token, radiustest.StringAttr(radiustest.AttrReplyMessage, "OTP required"))
			return
		}
		if bytes.Equal(gotState, token) && ex.Password == "654321" {
			ex.Accept(radiustest.StringAttr(radiustest.AttrReplyMessage, "OTP ok"))
			return
		}
		ex.Reject(radiustest.StringAttr(radiustest.AttrReplyMessage, "OTP bad"))
	})

	step1 := radius.New(radius.CodeAccessRequest, []byte(m.secret))
	_ = rfc2865.UserName_SetString(step1, name)
	_ = rfc2865.UserPassword_SetString(step1, "initial")
	_ = rfc2865.ProxyState_Add(step1, []byte("chall-ps"))

	resp1, _ := m.sendAndVerify(rt, step1, withMA, false)
	if resp1.Code != radius.CodeAccessChallenge {
		rt.Fatalf("ChallengeFlow step 1 got %v, want Access-Challenge", resp1.Code)
	}
	echoedState, err := rfc2865.State_Lookup(resp1)
	if err != nil || !bytes.Equal(echoedState, token) {
		rt.Fatalf("Access-Challenge State = (%q, %v), want %q", echoedState, err, token)
	}

	validEcho := rapid.Bool().Draw(rt, "validStateEcho")
	sentState := echoedState
	if !validEcho {
		sentState = []byte("tampered-state")
	}
	validOTP := rapid.Bool().Draw(rt, "validOTP")
	otp := "654321"
	if !validOTP {
		otp = "000000"
	}

	step2 := radius.New(radius.CodeAccessRequest, []byte(m.secret))
	_ = rfc2865.UserName_SetString(step2, name)
	_ = rfc2865.UserPassword_SetString(step2, otp)
	_ = rfc2865.State_Set(step2, sentState)

	resp2, _ := m.sendAndVerify(rt, step2, withMA, false)
	delete(m.challenges, name)

	if validEcho && validOTP {
		if resp2.Code != radius.CodeAccessAccept {
			rt.Fatalf("ChallengeFlow step 2 valid got %v, want Access-Accept", resp2.Code)
		}
	} else {
		if resp2.Code != radius.CodeAccessReject {
			rt.Fatalf("ChallengeFlow step 2 invalid got %v, want Access-Reject", resp2.Code)
		}
	}
}

func (m *radiusModel) AccountingRequest(rt *rapid.T) {
	status := rapid.SampledFrom([]rfc2866.AcctStatusType{
		rfc2866.AcctStatusType_Value_Start,
		rfc2866.AcctStatusType_Value_InterimUpdate,
		rfc2866.AcctStatusType_Value_Stop,
	}).Draw(rt, "acctStatus")
	withMA := rapid.Bool().Draw(rt, "acctWithMA")
	badSecret := rapid.IntRange(0, 4).Draw(rt, "badAcctSecret") == 0

	secretUsed := m.secret
	if badSecret {
		secretUsed = wrongSecret
	}
	req := radius.New(radius.CodeAccountingRequest, []byte(secretUsed))
	_ = rfc2865.UserName_SetString(req, m.drawUserName(rt, "acctUser"))
	_ = rfc2866.AcctStatusType_Set(req, status)
	_ = rfc2866.AcctSessionID_SetString(req, fmt.Sprintf("sess-%d", m.reqCount+1))

	if badSecret {
		req.Identifier = m.nextIdentifier()
		wire, err := req.Encode()
		if err != nil {
			rt.Fatalf("encode bad acct: %v", err)
		}
		m.reqCount++
		if _, err := m.cli.Write(wire); err != nil {
			rt.Fatalf("write bad acct: %v", err)
		}
		buf := make([]byte, radiustest.MaxPacketLength)
		_ = m.cli.SetReadDeadline(time.Now().Add(m.delay + 20*time.Millisecond))
		n, err := m.cli.Read(buf)
		_ = m.cli.SetReadDeadline(time.Time{})
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			rt.Fatalf("bad Accounting-Request Authenticator was not discarded: (%d, %v)", n, err)
		}
		return
	}

	layehResp, _ := m.sendAndVerify(rt, req, withMA, false)
	if layehResp.Code != radius.CodeAccountingResponse {
		rt.Fatalf("Accounting-Request got %v, want Accounting-Response", layehResp.Code)
	}
}

func (m *radiusModel) ProxyStateEcho(rt *rapid.T) {
	count := rapid.IntRange(1, 4).Draw(rt, "psCount")
	wantStates := make([][]byte, count)
	for i := range count {
		wantStates[i] = []byte(fmt.Sprintf("hop-%d-seq-%d", i, m.reqCount))
	}

	useAcct := rapid.Bool().Draw(rt, "psOnAcct")
	var req *radius.Packet
	withMA := m.requireMsgAuth || rapid.Bool().Draw(rt, "psWithMA")

	if useAcct {
		req = radius.New(radius.CodeAccountingRequest, []byte(m.secret))
		_ = rfc2866.AcctStatusType_Set(req, rfc2866.AcctStatusType_Value_Start)
		_ = rfc2866.AcctSessionID_SetString(req, "ps-acct")
	} else {
		name := m.drawUserName(rt, "psUser")
		pass := "wrong"
		if u, ok := m.users[name]; ok && rapid.Bool().Draw(rt, "psAccept") {
			pass = u.password
		}
		req = radius.New(radius.CodeAccessRequest, []byte(m.secret))
		_ = rfc2865.UserName_SetString(req, name)
		_ = rfc2865.UserPassword_SetString(req, pass)
	}
	for _, ps := range wantStates {
		if err := rfc2865.ProxyState_Add(req, ps); err != nil {
			rt.Fatalf("ProxyState_Add: %v", err)
		}
	}

	layehResp, rtResp := m.sendAndVerify(rt, req, withMA, false)
	gotLayeh, err := rfc2865.ProxyState_Gets(layehResp)
	if err != nil {
		rt.Fatalf("ProxyState_Gets: %v", err)
	}
	gotRT := rtResp.GetAll(radiustest.AttrProxyState)
	if !slices.EqualFunc(gotLayeh, wantStates, bytes.Equal) {
		rt.Fatalf("layeh Proxy-State order = %q, want %q", gotLayeh, wantStates)
	}
	if !slices.EqualFunc(gotRT, wantStates, bytes.Equal) {
		rt.Fatalf("radiustest Proxy-State order = %q, want %q", gotRT, wantStates)
	}
}

func (m *radiusModel) Check(rt *rapid.T) {
	synctest.Wait()
	if got := m.srv.RequestCount(); got != m.reqCount {
		rt.Fatalf("RequestCount() = %d, want %d", got, m.reqCount)
	}
	if len(m.challenges) != 0 {
		rt.Fatalf("dangling challenges after step: %v", m.challenges)
	}
}

func runRADIUSStateMachineProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newRadiusModel(rt, useSkip)
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

func TestRapidRADIUSStateMachine(t *testing.T) {
	rapid.Check(t, runRADIUSStateMachineProp(true))
}

func FuzzRapidRADIUSStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runRADIUSStateMachineProp(false)))
}
