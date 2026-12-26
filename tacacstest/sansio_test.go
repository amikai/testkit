package tacacstest

import (
	"crypto/md5"
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func testRemote() netip.AddrPort {
	return netip.MustParseAddrPort("127.0.0.1:45678")
}

func runStep(t *testing.T, cfg *coreConfig, conn *connState, seq int, hdr Header, body []byte, isTLS bool, hook func(*Exchange)) (Header, []byte, bool, error) {
	t.Helper()
	wire, err := MarshalPacket(hdr, cfg.secret, body)
	if err != nil {
		t.Fatal(err)
	}
	plan := cfg.processPacket(seq, testRemote(), conn, hdr, wire, body, isTLS)
	if plan.exchange == nil {
		return Header{}, nil, true, plan.err
	}
	defaultClose := plan.exchange.CloseConn
	if hook != nil {
		hook(plan.exchange)
	}
	replyWire, _, closeConn, err := cfg.commitPlan(conn, plan, defaultClose)
	if err != nil {
		return Header{}, nil, closeConn, err
	}
	if replyWire == nil {
		return Header{}, nil, closeConn, plan.err
	}
	rHdr, rBody, err := ParsePacket(replyWire, plan.exchange.ResponseSecret, MaxBodyLength)
	if err != nil {
		return Header{}, nil, closeConn, err
	}
	return rHdr, rBody, closeConn, plan.err
}

func TestSansIOASCIILoginEmptyAndPrefilledUser(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{
		secret:             "s3cr3t",
		allowSingleConnect: true,
		users: map[string]userRecord{
			"alice": {Password: "wonderland"},
		},
	}

	t.Run("empty user", func(t *testing.T) {
		conn := newConnState()
		start, _ := (AuthenStart{
			Action:  AuthenActionLogin,
			Type:    AuthenTypeASCII,
			Service: AuthenServiceLogin,
		}).MarshalBinary()
		hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, SessionID: 10}
		rh, rb, closeConn, err := runStep(t, cfg, conn, 1, hdr, start, false, nil)
		if err != nil || closeConn || rh.SeqNo != 2 {
			t.Fatalf("step1: rh=%+v close=%v err=%v", rh, closeConn, err)
		}
		rep, _ := ParseAuthenReply(rb)
		if rep.Status != AuthenStatusGetUser {
			t.Fatalf("step1 status=%d, want GetUser", rep.Status)
		}

		hdr.SeqNo = 3
		hdr.Flags = FlagSingleConnect // Too late to negotiate (RFC 8907 §4.3).
		c1, _ := (AuthenContinue{UserMsg: "alice"}).MarshalBinary()
		rh, rb, closeConn, err = runStep(t, cfg, conn, 2, hdr, c1, false, nil)
		if err != nil || closeConn || rh.SeqNo != 4 {
			t.Fatalf("step2: rh=%+v close=%v err=%v", rh, closeConn, err)
		}
		rep, _ = ParseAuthenReply(rb)
		if rep.Status != AuthenStatusGetPass || rep.Flags&AuthenReplyFlagNoEcho == 0 {
			t.Fatalf("step2 reply=%+v", rep)
		}

		hdr.SeqNo = 5
		hdr.Flags = 0
		c2, _ := (AuthenContinue{UserMsg: "wonderland"}).MarshalBinary()
		rh, rb, closeConn, err = runStep(t, cfg, conn, 3, hdr, c2, false, nil)
		if err != nil || !closeConn || rh.SeqNo != 6 {
			t.Fatalf("step3: rh=%+v close=%v err=%v", rh, closeConn, err)
		}
		rep, _ = ParseAuthenReply(rb)
		if rep.Status != AuthenStatusPass {
			t.Fatalf("step3 status=%d, want Pass", rep.Status)
		}
		if len(conn.sessions) != 0 {
			t.Fatalf("session not cleaned up: %+v", conn.sessions)
		}
	})

	t.Run("prefilled user and single connect", func(t *testing.T) {
		conn := newConnState()
		start, _ := (AuthenStart{
			Action:  AuthenActionLogin,
			Type:    AuthenTypeASCII,
			Service: AuthenServiceLogin,
			User:    "alice",
		}).MarshalBinary()
		hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, Flags: FlagSingleConnect, SessionID: 11}
		rh, rb, closeConn, err := runStep(t, cfg, conn, 1, hdr, start, false, nil)
		if err != nil || closeConn || rh.Flags&FlagSingleConnect == 0 {
			t.Fatalf("step1: rh=%+v close=%v err=%v", rh, closeConn, err)
		}
		rep, _ := ParseAuthenReply(rb)
		if rep.Status != AuthenStatusGetPass {
			t.Fatalf("step1 status=%d, want GetPass", rep.Status)
		}

		// Omit FlagSingleConnect on CONTINUE — connection mode is already fixed.
		hdr.SeqNo = 3
		hdr.Flags = 0
		c1, _ := (AuthenContinue{UserMsg: "wrong"}).MarshalBinary()
		rh, rb, closeConn, err = runStep(t, cfg, conn, 2, hdr, c1, false, nil)
		if err != nil || closeConn || rh.Flags&FlagSingleConnect == 0 {
			t.Fatalf("step2: rh=%+v close=%v err=%v", rh, closeConn, err)
		}
		rep, _ = ParseAuthenReply(rb)
		if rep.Status != AuthenStatusFail {
			t.Fatalf("step2 status=%d, want Fail", rep.Status)
		}
		if len(conn.sessions) != 0 {
			t.Fatalf("session not cleaned up")
		}
	})

	t.Run("abort flag", func(t *testing.T) {
		conn := newConnState()
		start, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin, User: "alice"}).MarshalBinary()
		hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, SessionID: 12}
		if _, _, _, err := runStep(t, cfg, conn, 1, hdr, start, false, nil); err != nil {
			t.Fatal(err)
		}
		hdr.SeqNo = 3
		c, _ := (AuthenContinue{Flags: AuthenContinueFlagAbort}).MarshalBinary()
		plan := cfg.processPacket(2, netip.AddrPort{}, conn, hdr, nil, c, false)
		wire, _, closeConn, err := cfg.commitPlan(conn, plan, plan.exchange.CloseConn)
		if err != nil || !closeConn || len(wire) != 0 {
			t.Fatalf("abort: wireLen=%d close=%v err=%v", len(wire), closeConn, err)
		}
		if len(conn.sessions) != 0 {
			t.Fatalf("abort session not cleaned up: %+v", conn.sessions)
		}
	})
}

func TestSansIOEnablePAPCHAPAndUnsupported(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{
		secret:            "s",
		enablePassword:    "enpw",
		hasEnablePassword: true,
		users: map[string]userRecord{
			"alice": {Password: "pw123"},
		},
	}

	// Enable service.
	conn := newConnState()
	start, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceEnable, User: "alice"}).MarshalBinary()
	hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, SessionID: 20}
	_, rb, closeConn, err := runStep(t, cfg, conn, 1, hdr, start, false, nil)
	if err != nil || closeConn {
		t.Fatalf("enable start: close=%v err=%v", closeConn, err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusGetPass {
		t.Fatalf("enable status=%d", rep.Status)
	}
	hdr.SeqNo = 3
	c, _ := (AuthenContinue{UserMsg: "enpw"}).MarshalBinary()
	_, rb, closeConn, err = runStep(t, cfg, conn, 2, hdr, c, false, nil)
	if err != nil || !closeConn {
		t.Fatalf("enable cont: close=%v err=%v", closeConn, err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusPass {
		t.Fatalf("enable final status=%d", rep.Status)
	}

	// PAP pass and fail.
	for _, tc := range []struct {
		pw   string
		want AuthenStatus
	}{{"pw123", AuthenStatusPass}, {"bad", AuthenStatusFail}} {
		conn = newConnState()
		b, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypePAP, Service: AuthenServiceLogin, User: "alice", Data: []byte(tc.pw)}).MarshalBinary()
		h := Header{Version: VersionByte(MajorVersion, MinorVersionOne), Type: TypeAuthentication, SeqNo: 1, SessionID: 21}
		_, rb, _, err = runStep(t, cfg, conn, 1, h, b, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rep, _ := ParseAuthenReply(rb); rep.Status != tc.want {
			t.Fatalf("PAP %q status=%d, want %d", tc.pw, rep.Status, tc.want)
		}
	}

	// CHAP pass, fail, and short data.
	pppID := byte(5)
	challenge := []byte("chal-bytes")
	digest := md5.Sum(append(append([]byte{pppID}, "pw123"...), challenge...))
	chapData := append(append([]byte{pppID}, challenge...), digest[:]...)
	conn = newConnState()
	b, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeCHAP, Service: AuthenServiceLogin, User: "alice", Data: chapData}).MarshalBinary()
	h := Header{Version: VersionByte(MajorVersion, MinorVersionOne), Type: TypeAuthentication, SeqNo: 1, SessionID: 22}
	_, rb, _, err = runStep(t, cfg, conn, 1, h, b, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusPass {
		t.Fatalf("CHAP valid status=%d", rep.Status)
	}
	shortB, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeCHAP, Service: AuthenServiceLogin, User: "alice", Data: []byte{1, 2}}).MarshalBinary()
	_, rb, _, err = runStep(t, cfg, newConnState(), 1, h, shortB, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusFail {
		t.Fatalf("CHAP short status=%d", rep.Status)
	}

	// Unsupported auth type.
	arapB, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeARAP, Service: AuthenServiceLogin, User: "alice"}).MarshalBinary()
	_, rb, _, err = runStep(t, cfg, newConnState(), 1, h, arapB, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusError {
		t.Fatalf("ARAP status=%d, want Error", rep.Status)
	}
}

func TestSansIOAuthorAndAcct(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{
		secret: "k",
		users: map[string]userRecord{
			"alice": {Password: "p", AuthorArgs: []string{"service=shell", "priv-lvl=15"}},
			"bob":   {Password: "p", AuthorArgs: []string{"priv-lvl=7"}},
		},
	}

	for _, tc := range []struct {
		user       string
		wantStatus AuthorStatus
		wantArgs   []string
	}{
		{"alice", AuthorStatusPassAdd, []string{"service=shell", "priv-lvl=15"}},
		{"bob", AuthorStatusPassAdd, []string{"priv-lvl=7"}},
		{"unknown", AuthorStatusFail, nil},
	} {
		b, _ := (AuthorRequest{User: tc.user, Args: []string{"service=shell"}}).MarshalBinary()
		h := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthorization, SeqNo: 1, SessionID: 30}
		_, rb, _, err := runStep(t, cfg, newConnState(), 1, h, b, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := ParseAuthorResponse(rb)
		if resp.Status != tc.wantStatus || !reflect.DeepEqual(resp.Args, tc.wantArgs) {
			t.Fatalf("user %s: got %+v, want status=%d args=%v", tc.user, resp, tc.wantStatus, tc.wantArgs)
		}
	}

	for _, flag := range []AcctFlags{AcctFlagStart, AcctFlagStop, AcctFlagWatchdog} {
		b, _ := (AcctRequest{Flags: flag, User: "alice", Args: []string{"task_id=1"}}).MarshalBinary()
		h := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAccounting, SeqNo: 1, SessionID: 31}
		_, rb, _, err := runStep(t, cfg, newConnState(), 1, h, b, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := ParseAcctReply(rb)
		if resp.Status != AcctStatusSuccess {
			t.Fatalf("acct flag %d: status=%d", flag, resp.Status)
		}
	}
}

func TestSansIOSequenceAndUnencryptedPolicies(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{secret: "k", allowUnencrypted: false}
	start, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin, User: "alice"}).MarshalBinary()

	// Even seq_no rejected.
	h := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 2, SessionID: 40}
	if _, _, _, err := runStep(t, cfg, newConnState(), 1, h, start, false, nil); !errors.Is(err, ErrBadSequence) {
		t.Fatalf("even seq err = %v", err)
	}

	// Seq 255 rejected to prevent reply uint8 wrap.
	h.SeqNo = 255
	if _, _, _, err := runStep(t, cfg, newConnState(), 1, h, start, false, nil); !errors.Is(err, ErrBadSequence) {
		t.Fatalf("seq 255 err = %v", err)
	}

	// Unknown session with seq 3 rejected.
	h.SeqNo = 3
	if _, _, _, err := runStep(t, cfg, newConnState(), 1, h, nil, false, nil); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing session err = %v", err)
	}

	// Plain TCP with FlagUnencrypted rejected with encrypted Error reply and closeConn=true.
	h.SeqNo = 1
	h.Flags = FlagUnencrypted
	rh, rb, closeConn, err := runStep(t, cfg, newConnState(), 1, h, start, false, nil)
	if !errors.Is(err, ErrUnencryptedDisallowed) || !closeConn || rh.Flags&FlagUnencrypted != 0 {
		t.Fatalf("unenc TCP: rh=%+v close=%v err=%v", rh, closeConn, err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusError {
		t.Fatalf("unenc TCP reply status=%d", rep.Status)
	}

	// TLS always allows FlagUnencrypted.
	rh, rb, closeConn, err = runStep(t, cfg, newConnState(), 1, h, start, true, nil)
	if err != nil || closeConn || rh.Flags&FlagUnencrypted == 0 {
		t.Fatalf("unenc TLS: rh=%+v close=%v err=%v", rh, closeConn, err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusGetPass {
		t.Fatalf("unenc TLS reply status=%d", rep.Status)
	}

	// RFC 9887 §4: TLS without FlagUnencrypted must return an unencrypted ERROR and close.
	h.Flags = 0
	rh, rb, closeConn, err = runStep(t, cfg, newConnState(), 1, h, start, true, nil)
	if !errors.Is(err, ErrUnencryptedRequired) || !closeConn || rh.Flags&FlagUnencrypted == 0 {
		t.Fatalf("obf TLS: rh=%+v close=%v err=%v", rh, closeConn, err)
	}
	if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusError {
		t.Fatalf("obf TLS reply status=%d", rep.Status)
	}
}

func TestSansIOHookPrecedenceAndCopyIsolation(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{
		secret: "k",
		users:  map[string]userRecord{"alice": {Password: "p", AuthorArgs: []string{"a=1"}}},
	}
	conn := newConnState()
	start, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin, User: "alice"}).MarshalBinary()
	hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, SessionID: 50}

	// Hook short-circuits GetPass -> Pass: session is removed and closeConn becomes true.
	_, rb, closeConn, err := runStep(t, cfg, conn, 1, hdr, start, false, func(ex *Exchange) {
		ex.Fail("no")
		ex.Pass("hooked", 0x01, 0x02)
		ex.BodyRaw[0] ^= 0xff // must not affect session or caller slice
	})
	if err != nil || !closeConn {
		t.Fatalf("hook pass: close=%v err=%v", closeConn, err)
	}
	rep, _ := ParseAuthenReply(rb)
	if rep.Status != AuthenStatusPass || rep.ServerMsg != "hooked" || !bytesEqual(rep.Data, []byte{0x01, 0x02}) {
		t.Fatalf("unexpected hook reply: %+v", rep)
	}
	if len(conn.sessions) != 0 {
		t.Fatalf("hooked terminal reply leaked session")
	}
}

func bytesEqual(a, b []byte) bool {
	return reflect.DeepEqual(a, b)
}

func TestSendRawFirstReplyDeclinesSingleConnect(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{secret: "test", allowSingleConnect: true}
	req, _ := (AcctRequest{Flags: AcctFlagStart, User: "alice"}).MarshalBinary()
	hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAccounting, SeqNo: 1, Flags: FlagSingleConnect, SessionID: 42}
	rh, _, closeConn, err := runStep(t, cfg, newConnState(), 1, hdr, req, false, func(ex *Exchange) {
		reply := ex.ResponseHeader
		reply.Flags &^= FlagSingleConnect
		body, _ := (AcctReply{Status: AcctStatusSuccess}).MarshalBinary()
		raw, err := MarshalPacket(reply, cfg.secret, body)
		if err != nil {
			t.Fatal(err)
		}
		ex.SendRaw(raw)
	})
	if err != nil || rh.Flags&FlagSingleConnect != 0 || !closeConn {
		t.Fatalf("raw reply flags=%x close=%v err=%v", rh.Flags, closeConn, err)
	}
}

func TestSansIOAuthenActionOtherThanLoginFails(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{
		secret: "k",
		users:  map[string]userRecord{"alice": {Password: "pw"}},
	}
	for _, tc := range []struct {
		name   string
		action AuthenAction
		typ    AuthenType
		minor  uint8
		data   []byte
	}{
		{"ChPassASCII", AuthenActionChPass, AuthenTypeASCII, MinorVersionDefault, nil},
		{"SendAuthPAP", AuthenActionSendAuth, AuthenTypePAP, MinorVersionOne, []byte("pw")},
		{"UndefinedPAP", AuthenAction(0x99), AuthenTypePAP, MinorVersionOne, []byte("pw")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newConnState()
			body, _ := (AuthenStart{Action: tc.action, Type: tc.typ, Service: AuthenServiceLogin, User: "alice", Data: tc.data}).MarshalBinary()
			hdr := Header{Version: VersionByte(MajorVersion, tc.minor), Type: TypeAuthentication, SeqNo: 1, SessionID: 60}
			_, rb, closeConn, err := runStep(t, cfg, conn, 1, hdr, body, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			if rep, _ := ParseAuthenReply(rb); rep.Status != AuthenStatusFail {
				t.Fatalf("action %#x status = %d, want Fail", uint8(tc.action), rep.Status)
			}
			if !closeConn || len(conn.sessions) != 0 {
				t.Fatalf("close = %v, open sessions = %d, want a finished session", closeConn, len(conn.sessions))
			}
		})
	}
}

func TestSansIOSetCloseConnIsFinal(t *testing.T) {
	t.Parallel()
	cfg := &coreConfig{
		secret:             "k",
		allowSingleConnect: true,
		users:              map[string]userRecord{"alice": {Password: "pw"}},
	}
	for _, tc := range []struct {
		name  string
		typ   AuthenType
		flags uint8
		hook  func(*Exchange)
		want  bool
	}{
		// The default is to close after a PAP reply.
		{"PromptStaysOpen", AuthenTypePAP, 0, func(ex *Exchange) { ex.GetPass("again: ", true) }, false},
		{"PromptForcedClose", AuthenTypePAP, 0, func(ex *Exchange) { ex.GetPass("again: ", true); ex.SetCloseConn(true) }, true},
		{"ForcedCloseBeforePrompt", AuthenTypePAP, 0, func(ex *Exchange) { ex.SetCloseConn(true); ex.GetPass("again: ", true) }, true},
		// The default is to stay open after an ASCII prompt.
		{"PassCloses", AuthenTypeASCII, 0, func(ex *Exchange) { ex.Pass("") }, true},
		{"PassForcedOpen", AuthenTypeASCII, 0, func(ex *Exchange) { ex.Pass(""); ex.SetCloseConn(false) }, false},
		{"SingleConnectForcedClose", AuthenTypeASCII, FlagSingleConnect, func(ex *Exchange) { ex.SetCloseConn(true) }, true},
		{"DropResets", AuthenTypePAP, 0, func(ex *Exchange) { ex.SetCloseConn(true); ex.Drop() }, false},
		{"DropThenForcedClose", AuthenTypePAP, 0, func(ex *Exchange) { ex.Drop(); ex.SetCloseConn(true) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := (AuthenStart{Action: AuthenActionLogin, Type: tc.typ, Service: AuthenServiceLogin, User: "alice", Data: []byte("pw")}).MarshalBinary()
			hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, Flags: tc.flags, SessionID: 61}
			_, _, closeConn, err := runStep(t, cfg, newConnState(), 1, hdr, body, false, tc.hook)
			if err != nil {
				t.Fatal(err)
			}
			if closeConn != tc.want {
				t.Fatalf("close = %v, want %v", closeConn, tc.want)
			}
		})
	}
}
