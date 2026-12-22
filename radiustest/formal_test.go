package radiustest

import (
	"bytes"
	"crypto/md5"
	"net/netip"
	"testing"
)

func TestFormalRadiusProtocolMatrix(t *testing.T) {
	t.Parallel()

	const secret = "formal-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.88:49100")
	reqAuth := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01}

	papEncOK, err := EncryptUserPassword("correct-pw", reqAuth, secret)
	if err != nil {
		t.Fatal(err)
	}
	papEncBad, err := EncryptUserPassword("wrong-pw", reqAuth, secret)
	if err != nil {
		t.Fatal(err)
	}

	chapID := byte(5)
	chapChal := []byte("0123456789abcdef")
	chapSumOK := md5.Sum(append(append([]byte{chapID}, []byte("correct-pw")...), chapChal...))
	chapRespOK := append([]byte{chapID}, chapSumOK[:]...)
	chapRespBad := append([]byte{chapID}, make([]byte, 16)...)

	msAuthChal := []byte{0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28}
	msPeerChal := []byte{0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x3a, 0x33, 0x7c, 0x7e}
	msNTOK := generateNTResponse(msAuthChal, msPeerChal, []byte("alice"), []byte("correct-pw"))
	buildMSResp := func(nt [24]byte) []byte {
		b := make([]byte, 50)
		b[0] = 0x07
		copy(b[2:18], msPeerChal)
		copy(b[26:50], nt[:])
		return b
	}
	msRespOK := buildMSResp(msNTOK)
	msRespBad := buildMSResp([24]byte{})

	type reqCase struct {
		name          string
		code          Code
		userName      string
		attrs         []Attribute
		wantDiscard   bool
		wantAuth      bool
		wantMethod    AuthMethod
		wantMSSuccess bool
		badAcctAuth   bool
		rawOverride   []byte
	}

	reqCases := []reqCase{
		{
			name:       "pap_valid",
			code:       CodeAccessRequest,
			userName:   "alice",
			attrs:      []Attribute{StringAttr(AttrUserName, "alice"), {Type: AttrUserPassword, Value: papEncOK}},
			wantAuth:   true,
			wantMethod: AuthPAP,
		},
		{
			name:       "pap_wrong_password",
			code:       CodeAccessRequest,
			userName:   "alice",
			attrs:      []Attribute{StringAttr(AttrUserName, "alice"), {Type: AttrUserPassword, Value: papEncBad}},
			wantAuth:   false,
			wantMethod: AuthPAP,
		},
		{
			name:       "pap_unknown_user",
			code:       CodeAccessRequest,
			userName:   "nobody",
			attrs:      []Attribute{StringAttr(AttrUserName, "nobody"), {Type: AttrUserPassword, Value: papEncOK}},
			wantAuth:   false,
			wantMethod: AuthPAP,
		},
		{
			name:     "chap_valid",
			code:     CodeAccessRequest,
			userName: "alice",
			attrs: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrCHAPChallenge, Value: chapChal},
				{Type: AttrCHAPPassword, Value: chapRespOK},
			},
			wantAuth:   true,
			wantMethod: AuthCHAP,
		},
		{
			name:     "chap_wrong_digest",
			code:     CodeAccessRequest,
			userName: "alice",
			attrs: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrCHAPChallenge, Value: chapChal},
				{Type: AttrCHAPPassword, Value: chapRespBad},
			},
			wantAuth:   false,
			wantMethod: AuthCHAP,
		},
		{
			name:     "mschapv2_domain_valid",
			code:     CodeAccessRequest,
			userName: `CORP\alice`,
			attrs: []Attribute{
				StringAttr(AttrUserName, `CORP\alice`),
				VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAPChallenge, Value: msAuthChal}),
				VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAP2Response, Value: msRespOK}),
			},
			wantAuth:      true,
			wantMethod:    AuthMSCHAPv2,
			wantMSSuccess: true,
		},
		{
			name:     "mschapv2_bad_nt",
			code:     CodeAccessRequest,
			userName: `CORP\alice`,
			attrs: []Attribute{
				StringAttr(AttrUserName, `CORP\alice`),
				VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAPChallenge, Value: msAuthChal}),
				VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAP2Response, Value: msRespBad}),
			},
			wantAuth:   false,
			wantMethod: AuthMSCHAPv2,
		},
		{
			name:     "accounting_valid",
			code:     CodeAccountingRequest,
			userName: "alice",
			attrs:    []Attribute{StringAttr(AttrUserName, "alice"), Uint32Attr(AttrAcctStatusType, 1)},
		},
		{
			name:        "accounting_bad_auth",
			code:        CodeAccountingRequest,
			userName:    "alice",
			attrs:       []Attribute{StringAttr(AttrUserName, "alice"), Uint32Attr(AttrAcctStatusType, 1)},
			badAcctAuth: true,
			wantDiscard: true,
		},
		{
			name:     "status_server_valid",
			code:     CodeStatusServer,
			userName: "alice",
		},
		{
			name:     "disconnect_valid",
			code:     CodeDisconnectRequest,
			userName: "alice",
			attrs:    []Attribute{StringAttr(AttrUserName, "alice"), StringAttr(AttrAcctSessionID, "sess-1")},
		},
		{
			name:        "disconnect_bad_auth",
			code:        CodeDisconnectRequest,
			userName:    "alice",
			attrs:       []Attribute{StringAttr(AttrUserName, "alice")},
			badAcctAuth: true,
			wantDiscard: true,
		},
		{
			name:     "coa_valid",
			code:     CodeCoARequest,
			userName: "alice",
			attrs:    []Attribute{StringAttr(AttrUserName, "alice"), Uint32Attr(AttrSessionTimeout, 600)},
		},
		{
			name:        "coa_bad_auth",
			code:        CodeCoARequest,
			userName:    "alice",
			attrs:       []Attribute{StringAttr(AttrUserName, "alice")},
			badAcctAuth: true,
			wantDiscard: true,
		},
		{
			name:        "unsupported_code",
			code:        CodeAccessAccept,
			wantDiscard: true,
		},
		{
			name:        "malformed_short",
			rawOverride: []byte{0x01, 0x02, 0x03},
			wantDiscard: true,
		},
	}

	type maMode uint8
	const (
		maNone maMode = iota
		maValid
		maCorrupt
		maModeCount
	)

	type hookKind uint8
	const (
		hookNone hookKind = iota
		hookAccept
		hookReject
		hookChallenge
		hookDisconnectNAK
		hookCoANAK
		hookDrop
		hookSendRaw
		hookKindCount
	)

	var (
		totalCases    int
		discarded     int
		sentSigned    int
		sentRaw       int
		droppedByHook int
		msSuccessSeen int
	)

	for _, rc := range reqCases {
		for _, requireMA := range []bool{false, true} {
			for mode := maMode(0); mode < maModeCount; mode++ {
				if rc.rawOverride != nil && mode != maNone {
					continue
				}
				for _, proxyCount := range []int{0, 2} {
					if rc.rawOverride != nil && proxyCount != 0 {
						continue
					}
					for hk := hookKind(0); hk < hookKindCount; hk++ {
						totalCases++

						core := &serverCore{
							secret:             secret,
							requireMessageAuth: requireMA,
						}
						core.setUser("alice", "correct-pw", []Attribute{StringAttr(AttrReplyMessage, "ok")})
						core.setUser(`CORP\alice`, "correct-pw", []Attribute{StringAttr(AttrReplyMessage, "ok-corp")})

						var raw []byte
						var expectedReqAuth [16]byte
						if rc.rawOverride != nil {
							raw = rc.rawOverride
						} else {
							attrs := cloneAttrs(rc.attrs)
							for i := 0; i < proxyCount; i++ {
								attrs = append(attrs, Attribute{Type: AttrProxyState, Value: []byte{byte('A' + i)}})
							}
							pkt := Packet{
								Code:          rc.code,
								Identifier:    42,
								Authenticator: reqAuth,
								Attributes:    attrs,
							}
							if hasComputedRequestAuthenticator(rc.code) {
								var signErr error
								raw, signErr = pkt.SignRequest(secret, mode != maNone)
								if signErr != nil {
									t.Fatal(signErr)
								}
								if mode == maCorrupt {
									raw[HeaderSize+2] ^= 0xff
									var zeros [16]byte
									h := md5.New()
									h.Write(raw[:4])
									h.Write(zeros[:])
									h.Write(raw[HeaderSize:])
									h.Write([]byte(secret))
									copy(raw[4:20], h.Sum(nil))
								}
								if rc.badAcctAuth {
									raw[4] ^= 0xff
								}
								copy(expectedReqAuth[:], raw[4:20])
							} else {
								raw = makeSignedAccessRequest(t, pkt, secret, mode != maNone)
								if mode == maCorrupt {
									raw[len(raw)-1] ^= 0xff
								}
								expectedReqAuth = reqAuth
							}
						}

						hookCalled := false
						switch hk {
						case hookAccept:
							core.onPacket = func(ex *Exchange) {
								hookCalled = true
								ex.Accept(StringAttr(AttrReplyMessage, "hook-accept"))
							}
						case hookReject:
							core.onPacket = func(ex *Exchange) {
								hookCalled = true
								ex.Reject(StringAttr(AttrReplyMessage, "hook-reject"))
							}
						case hookChallenge:
							core.onPacket = func(ex *Exchange) {
								hookCalled = true
								ex.Challenge([]byte("st-42"), StringAttr(AttrReplyMessage, "hook-chal"))
							}
						case hookDisconnectNAK:
							core.onPacket = func(ex *Exchange) {
								hookCalled = true
								ex.DisconnectNAK(ErrorCauseSessionContextNotFound)
							}
						case hookCoANAK:
							core.onPacket = func(ex *Exchange) {
								hookCalled = true
								ex.CoANAK(ErrorCauseAdministrativelyProhibited)
							}
						case hookDrop:
							core.onPacket = func(ex *Exchange) {
								hookCalled = true
								ex.Drop()
							}
						case hookSendRaw:
							core.onPacket = func(ex *Exchange) {
								hookCalled = true
								ex.SendRaw([]byte("raw-radius"))
							}
						}

						res := core.step(peer, raw)
						if res.seq != 1 || core.reqCount != 1 {
							t.Fatalf("%s: seq=%d reqCount=%d, want 1", rc.name, res.seq, core.reqCount)
						}
						if res.encodeErr != nil {
							t.Fatalf("%s: unexpected encodeErr=%v", rc.name, res.encodeErr)
						}

						wantDiscard := rc.wantDiscard ||
							mode == maCorrupt ||
							(rc.code == CodeStatusServer && mode == maNone) ||
							(requireMA && rc.code == CodeAccessRequest && mode == maNone)

						if wantDiscard {
							if res.discardReason == "" || res.send || hookCalled {
								t.Fatalf("%s requireMA=%v mode=%d hk=%d: expected discard, got res=%+v hook=%v",
									rc.name, requireMA, mode, hk, res, hookCalled)
							}
							discarded++
							continue
						}

						if res.discardReason != "" {
							t.Fatalf("%s: unexpected discard %q", rc.name, res.discardReason)
						}
						if hk != hookNone && !hookCalled {
							t.Fatalf("%s hk=%d: expected hook invocation", rc.name, hk)
						}
						if rc.code == CodeAccessRequest {
							if res.exchange.Authenticated != rc.wantAuth || res.exchange.AuthMethod != rc.wantMethod {
								t.Fatalf("%s: auth=(%v,%v), want (%v,%v)", rc.name, res.exchange.Authenticated, res.exchange.AuthMethod, rc.wantAuth, rc.wantMethod)
							}
						}

						switch hk {
						case hookDrop:
							if res.send {
								t.Fatalf("%s: hookDrop still sent", rc.name)
							}
							droppedByHook++
						case hookSendRaw:
							if !res.send || !bytes.Equal(res.wire, []byte("raw-radius")) {
								t.Fatalf("%s: hookSendRaw got %+v", rc.name, res)
							}
							sentRaw++
						default:
							if !res.send {
								t.Fatalf("%s hk=%d: expected send=true", rc.name, hk)
							}
							wantMA := mode == maValid || rc.code == CodeStatusServer || (requireMA && rc.code == CodeAccessRequest)
							resp := verifySignedResponse(t, res.wire, expectedReqAuth, secret, wantMA)
							sentSigned++

							var wantCode Code
							switch hk {
							case hookAccept:
								wantCode = CodeAccessAccept
							case hookReject:
								wantCode = CodeAccessReject
							case hookChallenge:
								wantCode = CodeAccessChallenge
							case hookDisconnectNAK:
								wantCode = CodeDisconnectNAK
							case hookCoANAK:
								wantCode = CodeCoANAK
							case hookNone:
								switch rc.code {
								case CodeAccountingRequest:
									wantCode = CodeAccountingResponse
								case CodeStatusServer:
									wantCode = CodeAccessAccept
								case CodeDisconnectRequest:
									wantCode = CodeDisconnectACK
								case CodeCoARequest:
									wantCode = CodeCoAACK
								default:
									if rc.wantAuth {
										wantCode = CodeAccessAccept
									} else {
										wantCode = CodeAccessReject
									}
								}
							}
							if resp.Code != wantCode {
								t.Fatalf("%s hk=%d: resp.Code=%v, want %v", rc.name, hk, resp.Code, wantCode)
							}
							ps := resp.GetAll(AttrProxyState)
							if len(ps) != proxyCount {
								t.Fatalf("%s hk=%d: Proxy-State count=%d, want %d", rc.name, hk, len(ps), proxyCount)
							}
							for i := range ps {
								if len(ps[i]) != 1 || ps[i][0] != byte('A'+i) {
									t.Fatalf("%s hk=%d: Proxy-State[%d]=%x, want %x", rc.name, hk, i, ps[i], byte('A'+i))
								}
							}
							if hk == hookNone && rc.wantMSSuccess {
								if _, ok := resp.GetVSA(VendorMicrosoft, msAttrCHAP2Success); !ok {
									t.Fatalf("%s: missing MS-CHAP2-Success VSA", rc.name)
								}
								msSuccessSeen++
							}
						}
					}
				}
			}
		}
	}

	if discarded == 0 || sentSigned == 0 || sentRaw == 0 || droppedByHook == 0 || msSuccessSeen == 0 {
		t.Fatalf("vacuous RADIUS matrix coverage: total=%d discard=%d signed=%d raw=%d drop=%d ms=%d",
			totalCases, discarded, sentSigned, sentRaw, droppedByHook, msSuccessSeen)
	}
}
