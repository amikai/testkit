package radiustest

import (
	"bytes"
	"crypto/md5"
	"net/netip"
	"testing"
)

func TestRadiusCoreBitFlipAndTruncationSweep(t *testing.T) {
	t.Parallel()

	const secret = "sweep-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.89:18120")
	reqAuth := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	enc, err := EncryptUserPassword("pw", reqAuth, secret)
	if err != nil {
		t.Fatal(err)
	}
	validAccess := makeSignedAccessRequest(t, Packet{
		Code: CodeAccessRequest, Identifier: 9, Authenticator: reqAuth,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			{Type: AttrUserPassword, Value: enc},
		},
	}, secret, true)
	validAcct := makeSignedAccountingRequest(t, Packet{
		Code: CodeAccountingRequest, Identifier: 10,
		Attributes: []Attribute{StringAttr(AttrUserName, "alice"), Uint32Attr(AttrAcctStatusType, 1)},
	}, secret)

	sweep := func(name string, valid []byte) {
		checkRejected := func(kind string, mutated []byte) {
			core := &serverCore{secret: secret, requireMessageAuth: true}
			core.setUser("alice", "pw", nil)
			res := core.step(peer, mutated)
			if res.send || res.discardReason == "" {
				t.Fatalf("%s (%s): mutated signed packet bypassed verification! res=%+v", name, kind, res)
			}
		}
		for cut := 0; cut < len(valid); cut++ {
			checkRejected("truncate", valid[:cut])
		}
		for i := range valid {
			for _, mask := range []byte{0x01, 0x80} {
				flipped := bytes.Clone(valid)
				flipped[i] ^= mask
				checkRejected("bitflip", flipped)
			}
		}
	}

	sweep("Access-Request+MA", validAccess)
	sweep("Accounting-Request", validAcct)
}

func FuzzRadiusCoreAuthenticatedStructured(f *testing.F) {
	f.Add(uint8(0), uint8(1), "alice", "pw", uint8(2), "extra", true)
	f.Add(uint8(1), uint8(2), "alice", "pw", uint8(1), "chap", true)
	f.Add(uint8(2), uint8(3), `CORP\alice`, "pw", uint8(2), "mschap", true)
	f.Add(uint8(3), uint8(4), "bob", "wrong", uint8(0), "acct", false)

	const secret = "struct-radius-secret"
	peer := netip.MustParseAddrPort("127.0.0.1:18120")

	f.Fuzz(func(t *testing.T, mode uint8, id byte, userName, pw string, proxyCount uint8, replyMsg string, withMA bool) {
		if len(userName) > 64 {
			userName = userName[:64]
		}
		if len(pw) > 64 {
			pw = pw[:64]
		}
		if len(replyMsg) > 100 {
			replyMsg = replyMsg[:100]
		}
		proxyCount %= 5

		core := &serverCore{secret: secret}
		core.setUser("alice", "pw", []Attribute{StringAttr(AttrReplyMessage, replyMsg)})
		core.setUser(`CORP\alice`, "pw", []Attribute{StringAttr(AttrReplyMessage, replyMsg)})

		var reqAuth [16]byte
		reqAuth[0] = id
		reqAuth[15] = mode

		var attrs []Attribute
		if userName != "" {
			attrs = append(attrs, StringAttr(AttrUserName, userName))
		}
		for i := range proxyCount {
			attrs = append(attrs, Attribute{Type: AttrProxyState, Value: []byte{byte('0' + i)}})
		}
		if len(replyMsg) > 0 && len(replyMsg) <= 40 {
			attrs = append(attrs, VSA(9999, VendorAttribute{Type: 1, Value: []byte(replyMsg)}))
		}

		var raw []byte
		var expectMSSuccess bool
		switch mode % 4 {
		case 0: // PAP
			enc, err := EncryptUserPassword(pw, reqAuth, secret)
			if err != nil {
				return
			}
			attrs = append(attrs, Attribute{Type: AttrUserPassword, Value: enc})
			raw = makeSignedAccessRequest(t, Packet{
				Code: CodeAccessRequest, Identifier: id, Authenticator: reqAuth, Attributes: attrs,
			}, secret, withMA)

		case 1: // CHAP
			chal := []byte("0123456789abcdef")
			sum := md5.Sum(append(append([]byte{id}, []byte(pw)...), chal...))
			chapResp := append([]byte{id}, sum[:]...)
			attrs = append(attrs,
				Attribute{Type: AttrCHAPChallenge, Value: chal},
				Attribute{Type: AttrCHAPPassword, Value: chapResp},
			)
			raw = makeSignedAccessRequest(t, Packet{
				Code: CodeAccessRequest, Identifier: id, Authenticator: reqAuth, Attributes: attrs,
			}, secret, withMA)

		case 2: // MS-CHAPv2
			authChal := []byte{0x5b, 0x5d, 0x7c, 0x7d, 0x7b, 0x3f, 0x2f, 0x3e, 0x3c, 0x2c, 0x60, 0x21, 0x32, 0x26, 0x26, 0x28}
			peerChal := []byte{0x21, 0x40, 0x23, 0x24, 0x25, 0x5e, 0x26, 0x2a, 0x28, 0x29, 0x5f, 0x2b, 0x3a, 0x33, 0x7c, 0x7e}
			bareName := userName
			if idx := bytes.IndexByte([]byte(bareName), '\\'); idx >= 0 {
				bareName = bareName[idx+1:]
			}
			nt := generateNTResponse(authChal, peerChal, []byte(bareName), []byte(pw))
			msResp := make([]byte, 50)
			msResp[0] = id
			copy(msResp[2:18], peerChal)
			copy(msResp[26:50], nt[:])
			attrs = append(attrs,
				VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAPChallenge, Value: authChal}),
				VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAP2Response, Value: msResp}),
			)
			raw = makeSignedAccessRequest(t, Packet{
				Code: CodeAccessRequest, Identifier: id, Authenticator: reqAuth, Attributes: attrs,
			}, secret, withMA)
			expectMSSuccess = (userName == "alice" || userName == `CORP\alice`) && pw == "pw"

		case 3: // Accounting
			attrs = append(attrs, Uint32Attr(AttrAcctStatusType, 1))
			raw = makeSignedAccountingRequest(t, Packet{
				Code: CodeAccountingRequest, Identifier: id, Attributes: attrs,
			}, secret)
			copy(reqAuth[:], raw[4:20])
			withMA = false
		}

		res := core.step(peer, raw)
		if !res.send || res.encodeErr != nil || res.discardReason != "" {
			t.Fatalf("structured signed RADIUS step failed: %+v", res)
		}
		resp := verifySignedResponse(t, res.wire, reqAuth, secret, withMA)
		if resp.Identifier != id {
			t.Fatalf("resp.Identifier=%d, want %d", resp.Identifier, id)
		}
		if gotPS := resp.GetAll(AttrProxyState); len(gotPS) != int(proxyCount) {
			t.Fatalf("Proxy-State count=%d, want %d", len(gotPS), proxyCount)
		}
		if expectMSSuccess {
			if resp.Code != CodeAccessAccept {
				t.Fatalf("valid MS-CHAPv2 got %v, want Access-Accept", resp.Code)
			}
			if _, ok := resp.GetVSA(VendorMicrosoft, msAttrCHAP2Success); !ok {
				t.Fatalf("valid MS-CHAPv2 Accept missing MS-CHAP2-Success VSA")
			}
		}
	})
}

func TestRadiusCoreBlackBoxHookPrecedenceAndCopyIsolation(t *testing.T) {
	t.Parallel()

	const secret = "bb-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.91:18120")
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	enc, err := EncryptUserPassword("pw", reqAuth, secret)
	if err != nil {
		t.Fatal(err)
	}
	raw := makeSignedAccessRequest(t, Packet{
		Code: CodeAccessRequest, Identifier: 33, Authenticator: reqAuth,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			{Type: AttrUserPassword, Value: enc},
			{Type: AttrProxyState, Value: []byte("ps-bb")},
		},
	}, secret, true)

	// 1. Last call wins: Drop -> Reject -> Challenge -> Accept -> SendRaw, plus post-return slice mutation.
	core := &serverCore{secret: secret}
	core.setUser("alice", "pw", nil)
	buf := []byte("raw-copy-check")
	core.onPacket = func(ex *Exchange) {
		ex.Drop()
		ex.Reject()
		ex.Challenge([]byte("s"))
		ex.Accept(StringAttr(AttrReplyMessage, "ok"))
		ex.SendRaw(buf)
		buf[0] = 'Z'
	}
	res := core.step(peer, raw)
	if !res.send || !bytes.Equal(res.wire, []byte("raw-copy-check")) {
		t.Fatalf("SendRaw last-call-wins/copy isolation failed: got %q", res.wire)
	}

	// 2. ResponseSecret override (wrong secret & empty secret) only affects response signing, not Authenticated.
	for _, respSecret := range []string{"wrong-reply-secret", ""} {
		c := &serverCore{secret: secret}
		c.setUser("alice", "pw", nil)
		c.onPacket = func(ex *Exchange) {
			ex.ResponseSecret = respSecret
		}
		r := c.step(peer, raw)
		if !r.send || r.encodeErr != nil || !r.exchange.Authenticated {
			t.Fatalf("ResponseSecret=%q step failed: %+v", respSecret, r)
		}
		resp := verifySignedResponse(t, r.wire, reqAuth, respSecret, true)
		if resp.Code != CodeAccessAccept {
			t.Fatalf("ResponseSecret=%q code=%v, want Accept", respSecret, resp.Code)
		}
	}
}
