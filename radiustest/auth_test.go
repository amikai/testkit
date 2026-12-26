package radiustest

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"testing"
)

func TestAuthMethodString(t *testing.T) {
	cases := []struct {
		m    AuthMethod
		want string
	}{
		{AuthNone, "None"},
		{AuthPAP, "PAP"},
		{AuthCHAP, "CHAP"},
		{AuthMSCHAPv2, "MS-CHAPv2"},
		{AuthMethod(77), "AuthMethod(77)"},
	}
	for _, tc := range cases {
		if got := tc.m.String(); got != tc.want {
			t.Errorf("AuthMethod(%d).String() = %q, want %q", tc.m, got, tc.want)
		}
	}
}

func TestMD4RFC1320Vectors(t *testing.T) {
	vectors := []struct {
		in   string
		want string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
		{"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"},
		{"12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536"},
	}
	for _, tc := range vectors {
		sum := md4Sum([]byte(tc.in))
		if got := hex.EncodeToString(sum[:]); got != tc.want {
			t.Errorf("md4(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestMSCHAPv2RFC2759Vector(t *testing.T) {
	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("hex %q: %v", s, err)
		}
		return b
	}

	userName := []byte("User")
	password := []byte("clientPass")
	authChallenge := mustHex("5b5d7c7d7b3f2f3e3c2c602132262628")
	peerChallenge := mustHex("21402324255e262a28295f2b3a337c7e")
	wantChallengeHash := mustHex("d02e4386bce91226")
	wantPasswordHash := mustHex("44ebba8d5312b8d611474411f56989ae")
	wantNTResponse := mustHex("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
	wantPasswordHashHash := mustHex("41c00c584bd2d91c4017a2a12fa59f3f")
	wantAuthResponse := "S=407A5589115FD0D6209F510FE9C04566932CDA56"

	gotCH := challengeHash(peerChallenge, authChallenge, userName)
	if !bytes.Equal(gotCH[:], wantChallengeHash) {
		t.Fatalf("ChallengeHash = %x, want %x", gotCH, wantChallengeHash)
	}
	gotPH := ntPasswordHash(password)
	if !bytes.Equal(gotPH[:], wantPasswordHash) {
		t.Fatalf("NtPasswordHash = %x, want %x", gotPH, wantPasswordHash)
	}
	gotPHH := md4Sum(gotPH[:])
	if !bytes.Equal(gotPHH[:], wantPasswordHashHash) {
		t.Fatalf("HashNtPasswordHash = %x, want %x", gotPHH, wantPasswordHashHash)
	}
	gotNT := generateNTResponse(authChallenge, peerChallenge, userName, password)
	if !bytes.Equal(gotNT[:], wantNTResponse) {
		t.Fatalf("NTResponse = %x, want %x", gotNT, wantNTResponse)
	}
	gotAR := generateAuthenticatorResponse(password, gotNT[:], peerChallenge, authChallenge, userName)
	if gotAR != wantAuthResponse {
		t.Fatalf("AuthenticatorResponse = %q, want %q", gotAR, wantAuthResponse)
	}

	msResp := make([]byte, 50)
	msResp[0] = 0x2a
	copy(msResp[2:18], peerChallenge)
	copy(msResp[26:50], wantNTResponse)

	req := Packet{
		Code: CodeAccessRequest,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "User"),
			VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: authChallenge},
				VendorAttribute{Type: msAttrCHAP2Response, Value: msResp},
			),
		},
	}
	res := authenticateRequest(req, "secret", "User", user{Password: "clientPass"}, true)
	if res.method != AuthMSCHAPv2 || !res.authenticated || res.msSuccess == nil {
		t.Fatalf("authenticateRequest(MS-CHAPv2) = %+v", res)
	}
	vid, subs, err := ParseVSA(*res.msSuccess)
	if err != nil || vid != VendorMicrosoft || len(subs) != 1 || subs[0].Type != msAttrCHAP2Success {
		t.Fatalf("msSuccess VSA = (%d, %+v, %v)", vid, subs, err)
	}
	if subs[0].Value[0] != 0x2a || string(subs[0].Value[1:]) != wantAuthResponse {
		t.Fatalf("MS-CHAP2-Success = ident=%#x str=%q, want ident=0x2a str=%q", subs[0].Value[0], subs[0].Value[1:], wantAuthResponse)
	}

	domainReq := Packet{
		Code: CodeAccessRequest,
		Attributes: []Attribute{
			StringAttr(AttrUserName, `CORP\User`),
			VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: authChallenge},
				VendorAttribute{Type: msAttrCHAP2Response, Value: msResp},
			),
		},
	}
	domainRes := authenticateRequest(domainReq, "secret", `CORP\User`, user{Password: "clientPass"}, true)
	if domainRes.method != AuthMSCHAPv2 || !domainRes.authenticated || domainRes.msSuccess == nil {
		t.Fatalf("authenticateRequest(CORP\\User) = %+v", domainRes)
	}
	_, dSubs, err := ParseVSA(*domainRes.msSuccess)
	if err != nil || len(dSubs) != 1 || string(dSubs[0].Value[1:]) != wantAuthResponse {
		t.Fatalf("domain MS-CHAP2-Success = %+v, want %q", dSubs, wantAuthResponse)
	}
}

func TestAuthenticateRequestPAPCHAPAndEdgeCases(t *testing.T) {
	secret := "shared"
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	u := user{Password: "hunter2"}

	encOK, _ := EncryptUserPassword("hunter2", reqAuth, secret)
	papReq := Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes:    []Attribute{StringAttr(AttrUserName, "alice"), {Type: AttrUserPassword, Value: encOK}},
	}
	if res := authenticateRequest(papReq, secret, "alice", u, true); res.method != AuthPAP || !res.authenticated || res.password != "hunter2" {
		t.Fatalf("PAP valid = %+v", res)
	}
	if res := authenticateRequest(papReq, secret, "alice", user{}, false); res.method != AuthPAP || res.authenticated || res.password != "hunter2" {
		t.Fatalf("PAP unknown user = %+v", res)
	}
	if res := authenticateRequest(papReq, secret, "alice", user{Password: "wrong"}, true); res.method != AuthPAP || res.authenticated || res.password != "hunter2" {
		t.Fatalf("PAP wrong pw = %+v", res)
	}
	badPAP := Packet{Code: CodeAccessRequest, Authenticator: reqAuth, Attributes: []Attribute{{Type: AttrUserPassword, Value: []byte("short")}}}
	if res := authenticateRequest(badPAP, secret, "alice", u, true); res.method != AuthPAP || res.authenticated || res.password != "" {
		t.Fatalf("PAP malformed = %+v", res)
	}

	challenge := []byte("explicit-chap-challenge")
	chapHash := func(id byte, pw string, ch []byte) []byte {
		h := md5.New()
		h.Write([]byte{id})
		h.Write([]byte(pw))
		h.Write(ch)
		return append([]byte{id}, h.Sum(nil)...)
	}
	chapExplicit := Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			{Type: AttrCHAPPassword, Value: chapHash(5, "hunter2", challenge)},
			{Type: AttrCHAPChallenge, Value: challenge},
		},
	}
	if res := authenticateRequest(chapExplicit, secret, "alice", u, true); res.method != AuthCHAP || !res.authenticated {
		t.Fatalf("CHAP explicit = %+v", res)
	}

	chapFallback := Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes:    []Attribute{{Type: AttrCHAPPassword, Value: chapHash(6, "hunter2", reqAuth[:])}},
	}
	if res := authenticateRequest(chapFallback, secret, "alice", u, true); res.method != AuthCHAP || !res.authenticated {
		t.Fatalf("CHAP fallback = %+v", res)
	}
	if res := authenticateRequest(chapFallback, secret, "alice", user{Password: "other"}, true); res.method != AuthCHAP || res.authenticated {
		t.Fatalf("CHAP wrong pw = %+v", res)
	}

	badCHAP := Packet{Code: CodeAccessRequest, Attributes: []Attribute{{Type: AttrCHAPPassword, Value: make([]byte, 16)}}}
	if res := authenticateRequest(badCHAP, secret, "alice", u, true); res.method != AuthCHAP || res.authenticated {
		t.Fatalf("CHAP malformed = %+v", res)
	}
	emptyChallCHAP := Packet{
		Code: CodeAccessRequest,
		Attributes: []Attribute{
			{Type: AttrCHAPPassword, Value: chapHash(6, "hunter2", reqAuth[:])},
			{Type: AttrCHAPChallenge, Value: []byte{}},
		},
	}
	if res := authenticateRequest(emptyChallCHAP, secret, "alice", u, true); res.method != AuthCHAP || res.authenticated {
		t.Fatalf("CHAP empty challenge = %+v", res)
	}
	dupChallCHAP := Packet{
		Code: CodeAccessRequest,
		Attributes: []Attribute{
			{Type: AttrCHAPPassword, Value: chapHash(6, "hunter2", challenge)},
			{Type: AttrCHAPChallenge, Value: challenge},
			{Type: AttrCHAPChallenge, Value: challenge},
		},
	}
	if res := authenticateRequest(dupChallCHAP, secret, "alice", u, true); res.method != AuthCHAP || res.authenticated {
		t.Fatalf("CHAP duplicate challenge = %+v", res)
	}

	badMSCases := []Packet{
		{
			Code: CodeAccessRequest,
			Attributes: []Attribute{VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: make([]byte, 16)},
				VendorAttribute{Type: msAttrCHAP2Response, Value: make([]byte, 50)},
			)},
		},
		{
			Code: CodeAccessRequest,
			Attributes: []Attribute{VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: make([]byte, 8)},
				VendorAttribute{Type: msAttrCHAP2Response, Value: make([]byte, 50)},
			)},
		},
		{
			Code: CodeAccessRequest,
			Attributes: []Attribute{VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: make([]byte, 16)},
				VendorAttribute{Type: msAttrCHAP2Response, Value: make([]byte, 49)},
			)},
		},
		{
			Code: CodeAccessRequest,
			Attributes: []Attribute{VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAP2Response, Value: make([]byte, 50)},
			)},
		},
	}
	for i, pkt := range badMSCases {
		if res := authenticateRequest(pkt, secret, "alice", u, true); res.method != AuthMSCHAPv2 || res.authenticated {
			t.Fatalf("bad MS-CHAPv2 case %d = %+v, want unauthenticated MS-CHAPv2", i, res)
		}
	}

	conflict := Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			{Type: AttrUserPassword, Value: encOK},
			{Type: AttrCHAPPassword, Value: chapHash(6, "hunter2", reqAuth[:])},
		},
	}
	if res := authenticateRequest(conflict, secret, "alice", u, true); res.method != AuthCHAP || res.authenticated {
		t.Fatalf("conflict CHAP+PAP = %+v, want CHAP unauthenticated", res)
	}

	msAndPAP := Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			{Type: AttrUserPassword, Value: encOK},
			VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: make([]byte, 16)},
				VendorAttribute{Type: msAttrCHAP2Response, Value: make([]byte, 50)},
			),
		},
	}
	if res := authenticateRequest(msAndPAP, secret, "alice", u, true); res.method != AuthMSCHAPv2 || res.authenticated {
		t.Fatalf("conflict MS-CHAPv2+PAP = %+v, want MS-CHAPv2 unauthenticated", res)
	}

	authCh := []byte("0123456789abcdef")
	peerCh := []byte("fedcba9876543210")
	ntResp := generateNTResponse(authCh, peerCh, []byte("alice"), []byte("hunter2"))
	validMSResp := make([]byte, 50)
	validMSResp[0] = 1
	copy(validMSResp[2:18], peerCh)
	copy(validMSResp[26:50], ntResp[:])
	threeWayConflict := Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			{Type: AttrUserPassword, Value: encOK},
			{Type: AttrCHAPPassword, Value: chapHash(6, "hunter2", reqAuth[:])},
			VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: authCh},
				VendorAttribute{Type: msAttrCHAP2Response, Value: validMSResp},
			),
		},
	}
	if res := authenticateRequest(threeWayConflict, secret, "alice", u, true); res.method != AuthMSCHAPv2 || res.authenticated {
		t.Fatalf("three-way conflict MS-CHAPv2+CHAP+PAP = %+v, want unauthenticated", res)
	}

	noneReq := Packet{Code: CodeAccessRequest, Attributes: []Attribute{StringAttr(AttrUserName, "alice")}}
	if res := authenticateRequest(noneReq, secret, "alice", u, true); res.method != AuthNone || res.authenticated {
		t.Fatalf("AuthNone = %+v", res)
	}
}

func TestMSCHAPv1RequestIsNotReportedAsMSCHAPv2(t *testing.T) {
	const secret = "secret"
	reqAuth := [16]byte{1, 2, 3}
	u := user{Password: "hunter2"}
	// RFC 2548 §2.1.3: vendor type 1 is the MS-CHAP (v1) MS-CHAP-Response.
	v1 := VSA(VendorMicrosoft,
		VendorAttribute{Type: msAttrCHAPChallenge, Value: make([]byte, 8)},
		VendorAttribute{Type: 1, Value: make([]byte, 50)},
	)

	alone := Packet{Code: CodeAccessRequest, Authenticator: reqAuth, Attributes: []Attribute{v1}}
	if res := authenticateRequest(alone, secret, "alice", u, true); res.method != AuthNone || res.authenticated {
		t.Errorf("MS-CHAPv1 = (%v, authenticated=%v), want (None, false)", res.method, res.authenticated)
	}

	// A correct PAP password next to MS-CHAPv1 credentials is still a conflict.
	enc, err := EncryptUserPassword("hunter2", reqAuth, secret)
	if err != nil {
		t.Fatal(err)
	}
	withPAP := Packet{Code: CodeAccessRequest, Authenticator: reqAuth, Attributes: []Attribute{
		{Type: AttrUserPassword, Value: enc}, v1,
	}}
	if res := authenticateRequest(withPAP, secret, "alice", u, true); res.method != AuthPAP || res.authenticated {
		t.Errorf("MS-CHAPv1+PAP = (%v, authenticated=%v), want (PAP, false)", res.method, res.authenticated)
	}

	// MS-CHAP-Response (Type 1) without MS-CHAP-Challenge still conflicts with PAP.
	v1RespOnly := VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAPResponse, Value: make([]byte, 50)})
	withPAPRespOnly := Packet{Code: CodeAccessRequest, Authenticator: reqAuth, Attributes: []Attribute{
		{Type: AttrUserPassword, Value: enc}, v1RespOnly,
	}}
	if res := authenticateRequest(withPAPRespOnly, secret, "alice", u, true); res.method != AuthPAP || res.authenticated {
		t.Errorf("MS-CHAPv1(resp-only)+PAP = (%v, authenticated=%v), want (PAP, false)", res.method, res.authenticated)
	}

	// MS-CHAP-Response (Type 1) also conflicts with valid MS-CHAPv2 credentials.
	authCh := []byte("0123456789abcdef")
	peerCh := []byte("fedcba9876543210")
	ntResp := generateNTResponse(authCh, peerCh, []byte("alice"), []byte("hunter2"))
	validMSResp := make([]byte, 50)
	validMSResp[0] = 1
	copy(validMSResp[2:18], peerCh)
	copy(validMSResp[26:50], ntResp[:])
	withV2 := Packet{Code: CodeAccessRequest, Authenticator: reqAuth, Attributes: []Attribute{
		VSA(VendorMicrosoft,
			VendorAttribute{Type: msAttrCHAPChallenge, Value: authCh},
			VendorAttribute{Type: msAttrCHAP2Response, Value: validMSResp},
			VendorAttribute{Type: msAttrCHAPResponse, Value: make([]byte, 50)},
		),
	}}
	if res := authenticateRequest(withV2, secret, "alice", u, true); res.method != AuthMSCHAPv2 || res.authenticated {
		t.Errorf("MS-CHAPv1+MS-CHAPv2 = (%v, authenticated=%v), want (MS-CHAPv2, false)", res.method, res.authenticated)
	}
}
