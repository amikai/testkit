package radiustest

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestCodeString(t *testing.T) {
	cases := []struct {
		code Code
		want string
	}{
		{CodeAccessRequest, "Access-Request"},
		{CodeAccessAccept, "Access-Accept"},
		{CodeAccessReject, "Access-Reject"},
		{CodeAccountingRequest, "Accounting-Request"},
		{CodeAccountingResponse, "Accounting-Response"},
		{CodeAccessChallenge, "Access-Challenge"},
		{Code(99), "Code(99)"},
	}
	for _, tc := range cases {
		if got := tc.code.String(); got != tc.want {
			t.Errorf("Code(%d).String() = %q, want %q", tc.code, got, tc.want)
		}
	}
}

func TestPacketMarshalParseAndTrailingPadding(t *testing.T) {
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	pkt := Packet{
		Code:          CodeAccessRequest,
		Identifier:    42,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			Uint32Attr(AttrNASPort, 5000),
			IPv4Attr(AttrNASIPAddress, netip.MustParseAddr("192.0.2.1")),
			StringAttr(AttrProxyState, "p1"),
			StringAttr(AttrProxyState, "p2"),
		},
	}

	wire, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if gotLen := int(binary.BigEndian.Uint16(wire[2:4])); gotLen != len(wire) {
		t.Fatalf("header length = %d, wire len = %d", gotLen, len(wire))
	}

	padded := append(append([]byte(nil), wire...), 0xde, 0xad, 0xbe, 0xef)
	parsed, err := ParsePacket(padded)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	for i := range padded {
		padded[i] = 0xff
	}

	if parsed.Code != CodeAccessRequest || parsed.Identifier != 42 || parsed.Authenticator != reqAuth {
		t.Fatalf("parsed header = %+v, want Code=1 ID=42", parsed)
	}
	if user, ok := parsed.GetString(AttrUserName); !ok || user != "alice" {
		t.Fatalf("User-Name = %q (%v), want alice", user, ok)
	}
	if nasPort, ok := parsed.Get(AttrNASPort); !ok || binary.BigEndian.Uint32(nasPort) != 5000 {
		t.Fatalf("NAS-Port = %x (%v), want 5000", nasPort, ok)
	}
	if nasIP, ok := parsed.Get(AttrNASIPAddress); !ok || !bytes.Equal(nasIP, []byte{192, 0, 2, 1}) {
		t.Fatalf("NAS-IP-Address = %x (%v), want 192.0.2.1", nasIP, ok)
	}
	states := parsed.GetAll(AttrProxyState)
	if len(states) != 2 || string(states[0]) != "p1" || string(states[1]) != "p2" {
		t.Fatalf("Proxy-State = %q, want [p1 p2]", states)
	}
}

func TestPacketHelpersAndMutations(t *testing.T) {
	var p Packet
	p.Add(StringAttr(AttrFilterID, "a"))
	p.Add(StringAttr(AttrFilterID, "b"))
	p.Add(StringAttr(AttrReplyMessage, "hi"))

	if all := p.GetAll(AttrFilterID); len(all) != 2 || string(all[0]) != "a" || string(all[1]) != "b" {
		t.Fatalf("GetAll(Filter-Id) = %q, want [a b]", all)
	}
	p.Set(StringAttr(AttrFilterID, "only"))
	if all := p.GetAll(AttrFilterID); len(all) != 1 || string(all[0]) != "only" {
		t.Fatalf("after Set, GetAll(Filter-Id) = %q, want [only]", all)
	}
	p.Set(StringAttr(AttrClass, "cls"))
	if got, ok := p.GetString(AttrClass); !ok || got != "cls" {
		t.Fatalf("GetString(Class) = %q (%v), want cls", got, ok)
	}
	p.Del(AttrFilterID)
	if _, ok := p.Get(AttrFilterID); ok {
		t.Fatal("Filter-Id still present after Del")
	}

	for _, bad := range []netip.Addr{{}, netip.MustParseAddr("::1"), netip.MustParseAddr("::ffff:127.0.0.1")} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("IPv4Attr(%v) did not panic", bad)
				}
			}()
			_ = IPv4Attr(AttrNASIPAddress, bad)
		}()
	}
}

func TestVSAEncodeDecode(t *testing.T) {
	vsa := VSA(VendorMicrosoft,
		VendorAttribute{Type: 11, Value: []byte("0123456789abcdef")},
		VendorAttribute{Type: 26, Value: []byte("success")},
	)
	vid, subs, ok := ParseVSA(vsa)
	if !ok || vid != VendorMicrosoft || len(subs) != 2 {
		t.Fatalf("ParseVSA = (%d, %+v, %v)", vid, subs, ok)
	}
	if subs[0].Type != 11 || string(subs[0].Value) != "0123456789abcdef" {
		t.Fatalf("sub[0] = %+v", subs[0])
	}
	if subs[1].Type != 26 || string(subs[1].Value) != "success" {
		t.Fatalf("sub[1] = %+v", subs[1])
	}

	pkt := Packet{Attributes: []Attribute{vsa}}
	if val, ok := pkt.GetVSA(VendorMicrosoft, 26); !ok || string(val) != "success" {
		t.Fatalf("GetVSA(311, 26) = %q (%v), want success", val, ok)
	}
	if _, ok := pkt.GetVSA(VendorMicrosoft, 99); ok {
		t.Fatal("GetVSA(311, 99) unexpectedly matched")
	}
	if _, ok := pkt.GetVSA(9, 11); ok {
		t.Fatal("GetVSA(9, 11) unexpectedly matched")
	}

	// Exact 253-byte VSA value and empty-value sub-attribute round-trip.
	maxVSA := VSA(VendorMicrosoft, VendorAttribute{Type: 1, Value: bytes.Repeat([]byte{'m'}, 247)})
	if len(maxVSA.Value) != maxAttrValueLen {
		t.Fatalf("maxVSA len = %d, want %d", len(maxVSA.Value), maxAttrValueLen)
	}
	if vid2, subs2, ok2 := ParseVSA(maxVSA); !ok2 || vid2 != VendorMicrosoft || len(subs2) != 1 || len(subs2[0].Value) != 247 {
		t.Fatalf("ParseVSA(maxVSA) = (%d, len=%d, %v)", vid2, len(subs2), ok2)
	}
	emptySubVSA := VSA(VendorMicrosoft, VendorAttribute{Type: 7, Value: nil})
	if vid3, subs3, ok3 := ParseVSA(emptySubVSA); !ok3 || vid3 != VendorMicrosoft || len(subs3) != 1 || subs3[0].Type != 7 || len(subs3[0].Value) != 0 {
		t.Fatalf("ParseVSA(emptySubVSA) = (%d, %+v, %v)", vid3, subs3, ok3)
	}
	if vid4, subs4, ok4 := ParseVSA(Attribute{Type: AttrVendorSpecific, Value: []byte{0, 0, 1, 55}}); !ok4 || vid4 != VendorMicrosoft || len(subs4) != 0 {
		t.Fatalf("ParseVSA(4-byte vendor-only) = (%d, %+v, %v)", vid4, subs4, ok4)
	}

	for _, bad := range []Attribute{
		{Type: AttrUserName, Value: vsa.Value},
		{Type: AttrVendorSpecific, Value: []byte{1, 2, 3}},
		{Type: AttrVendorSpecific, Value: []byte{0, 0, 1, 55, 11}},
		{Type: AttrVendorSpecific, Value: []byte{0, 0, 1, 55, 11, 1}},
		{Type: AttrVendorSpecific, Value: []byte{0, 0, 1, 55, 11, 10, 0}},
	} {
		if _, _, ok := ParseVSA(bad); ok {
			t.Errorf("ParseVSA(%+v) unexpectedly succeeded", bad)
		}
	}

	assertVSAPanics := func(name string, fn func()) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("VSA(%s) did not panic", name)
				}
			}()
			fn()
		})
	}
	assertVSAPanics("no_sub_attrs", func() { _ = VSA(VendorMicrosoft) })
	assertVSAPanics("single_sub_over_253", func() {
		_ = VSA(VendorMicrosoft, VendorAttribute{Type: 1, Value: make([]byte, 254)})
	})
	assertVSAPanics("aggregate_over_253", func() {
		_ = VSA(VendorMicrosoft, VendorAttribute{Type: 1, Value: make([]byte, 248)})
	})
	assertVSAPanics("multi_sub_attrs_over_253", func() {
		_ = VSA(VendorMicrosoft,
			VendorAttribute{Type: 1, Value: make([]byte, 130)},
			VendorAttribute{Type: 2, Value: make([]byte, 120)},
		)
	})
}

func TestRFC2865Section71GoldenVector(t *testing.T) {
	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
		if err != nil {
			t.Fatalf("hex: %v", err)
		}
		return b
	}

	const secret = "xyzzy5461"
	reqWire := mustHex(
		"01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb " +
			"98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d " +
			"93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8 " +
			"01 10 05 06 00 00 00 03",
	)
	wantRespWire := mustHex(
		"02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf " +
			"9b 55 e0 b2 06 06 00 00 00 01 0f 06 00 00 00 00 " +
			"0e 06 c0 a8 01 03",
	)

	req, err := ParsePacket(reqWire)
	if err != nil {
		t.Fatalf("ParsePacket(RFC 2865 §7.1): %v", err)
	}
	if user, _ := req.GetString(AttrUserName); user != "nemo" {
		t.Fatalf("User-Name = %q, want nemo", user)
	}
	encPW, ok := req.Get(AttrUserPassword)
	if !ok {
		t.Fatal("missing User-Password in RFC 2865 §7.1 vector")
	}
	gotPW, err := DecryptUserPassword(encPW, req.Authenticator, secret)
	if err != nil || gotPW != "arctangent" {
		t.Fatalf("DecryptUserPassword = (%q, %v), want arctangent", gotPW, err)
	}
	reEnc, err := EncryptUserPassword("arctangent", req.Authenticator, secret)
	if err != nil || !bytes.Equal(reEnc, encPW) {
		t.Fatalf("EncryptUserPassword = (%x, %v), want %x", reEnc, err, encPW)
	}

	resp := Packet{
		Code:       CodeAccessAccept,
		Identifier: req.Identifier,
		Attributes: []Attribute{
			Uint32Attr(AttrServiceType, 1),
			Uint32Attr(15, 0),
			IPv4Attr(14, netip.MustParseAddr("192.168.1.3")),
		},
	}
	gotRespWire, err := resp.SignResponse(req.Authenticator, secret, false)
	if err != nil {
		t.Fatalf("SignResponse: %v", err)
	}
	if !bytes.Equal(gotRespWire, wantRespWire) {
		t.Fatalf("Access-Accept wire =\n%x\nwant\n%x", gotRespWire, wantRespWire)
	}
}

func TestPacketErrors(t *testing.T) {
	if _, err := ParsePacket(make([]byte, 19)); !errors.Is(err, ErrPacketTooShort) {
		t.Fatalf("short packet err = %v, want ErrPacketTooShort", err)
	}
	for _, badLen := range []uint16{0, 19, 4097} {
		b := make([]byte, 24)
		binary.BigEndian.PutUint16(b[2:4], badLen)
		if _, err := ParsePacket(b); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("bad length %d err = %v, want ErrInvalidLength", badLen, err)
		}
	}
	trunc := make([]byte, 24)
	binary.BigEndian.PutUint16(trunc[2:4], 30)
	if _, err := ParsePacket(trunc); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("truncated err = %v, want ErrInvalidLength", err)
	}

	malformedAttrs := []struct {
		name string
		raw  []byte
	}{
		{"truncated_header", []byte{1}},
		{"length_below_two", []byte{1, 1}},
		{"length_past_packet", []byte{1, 5, 0, 0}},
	}
	for _, tc := range malformedAttrs {
		t.Run(tc.name, func(t *testing.T) {
			b := make([]byte, HeaderSize+len(tc.raw))
			binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
			copy(b[HeaderSize:], tc.raw)
			if _, err := ParsePacket(b); !errors.Is(err, ErrInvalidAttribute) {
				t.Fatalf("bad attrs %x err = %v, want ErrInvalidAttribute", tc.raw, err)
			}
		})
	}

	tooBigAttr := Packet{
		Code:       CodeAccessRequest,
		Attributes: []Attribute{{Type: AttrReplyMessage, Value: make([]byte, 254)}},
	}
	if _, err := tooBigAttr.MarshalBinary(); !errors.Is(err, ErrInvalidAttribute) {
		t.Fatalf("oversized attr err = %v, want ErrInvalidAttribute", err)
	}

	var many []Attribute
	for range 20 {
		many = append(many, Attribute{Type: AttrReplyMessage, Value: make([]byte, 250)})
	}
	tooLong := Packet{Code: CodeAccessAccept, Attributes: many}
	if _, err := tooLong.MarshalBinary(); !errors.Is(err, ErrPacketTooLong) {
		t.Fatalf("oversized packet err = %v, want ErrPacketTooLong", err)
	}

	// Exact boundary successes: 253-byte attribute, 0-byte attribute, and 4096-byte packet.
	boundaryAttrs := make([]Attribute, 0, 18)
	boundaryAttrs = append(boundaryAttrs, Attribute{Type: AttrReplyMessage, Value: bytes.Repeat([]byte{'a'}, 253)})
	boundaryAttrs = append(boundaryAttrs, Attribute{Type: AttrClass, Value: nil})
	for range 15 {
		boundaryAttrs = append(boundaryAttrs, Attribute{Type: AttrReplyMessage, Value: bytes.Repeat([]byte{'b'}, 252)})
	}
	boundaryAttrs = append(boundaryAttrs, Attribute{Type: AttrReplyMessage, Value: bytes.Repeat([]byte{'c'}, 7)})
	exact4096 := Packet{Code: CodeAccessRequest, Identifier: 99, Attributes: boundaryAttrs}
	wire4096, err := exact4096.MarshalBinary()
	if err != nil || len(wire4096) != MaxPacketLength {
		t.Fatalf("MarshalBinary(exact4096) = (len=%d, err=%v), want (%d, nil)", len(wire4096), err, MaxPacketLength)
	}
	parsed4096, err := ParsePacket(wire4096)
	if err != nil || len(parsed4096.Attributes) != len(boundaryAttrs) || len(parsed4096.Attributes[1].Value) != 0 {
		t.Fatalf("ParsePacket(exact4096) = (attrs=%d, err=%v)", len(parsed4096.Attributes), err)
	}
	if err := VerifyRequest(wire4096, "secret"); err != nil {
		t.Fatalf("VerifyRequest(exact4096) = %v, want nil", err)
	}
}

func TestUserPasswordEncryptDecrypt(t *testing.T) {
	reqAuth := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01}
	secret := "testing123"

	passwords := []string{
		"",
		"a",
		"shortpass",
		"exactly16bytes!!",
		"seventeen-byte-pw",
		"multi-block-password-longer-than-thirty-two-bytes-0123456789",
		strings.Repeat("x", 128),
	}
	for _, pw := range passwords {
		enc, err := EncryptUserPassword(pw, reqAuth, secret)
		if err != nil {
			t.Fatalf("EncryptUserPassword(len=%d): %v", len(pw), err)
		}
		if len(enc) == 0 || len(enc)%16 != 0 || len(enc) > 128 {
			t.Fatalf("encrypted len = %d for pw len %d", len(enc), len(pw))
		}
		dec, err := DecryptUserPassword(enc, reqAuth, secret)
		if err != nil {
			t.Fatalf("DecryptUserPassword(len=%d): %v", len(pw), err)
		}
		if dec != pw {
			t.Fatalf("roundtrip = %q, want %q", dec, pw)
		}
	}

	if _, err := EncryptUserPassword(strings.Repeat("a", 129), reqAuth, secret); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("encrypt >128 err = %v, want ErrInvalidPassword", err)
	}
	for _, bad := range [][]byte{nil, {}, make([]byte, 15), make([]byte, 17), make([]byte, 144)} {
		if _, err := DecryptUserPassword(bad, reqAuth, secret); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("decrypt len=%d err = %v, want ErrInvalidPassword", len(bad), err)
		}
	}
}

func TestSignResponseAndVerifyRequest(t *testing.T) {
	reqAuth := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	secret := "s3cr3t"

	resp := Packet{
		Code:       CodeAccessAccept,
		Identifier: 7,
		Attributes: []Attribute{
			StringAttr(AttrReplyMessage, "ok"),
			{Type: AttrMessageAuthenticator, Value: bytes.Repeat([]byte{0xff}, 16)},
		},
	}
	wire, err := resp.SignResponse(reqAuth, secret, true)
	if err != nil {
		t.Fatalf("SignResponse: %v", err)
	}
	parsed, err := ParsePacket(wire)
	if err != nil {
		t.Fatalf("ParsePacket(response): %v", err)
	}
	if len(parsed.Attributes) != 2 || parsed.Attributes[0].Type != AttrMessageAuthenticator {
		t.Fatalf("response attrs = %+v, want Message-Authenticator first", parsed.Attributes)
	}
	if parsed.Attributes[1].Type != AttrReplyMessage || string(parsed.Attributes[1].Value) != "ok" {
		t.Fatalf("response attrs[1] = %+v, want Reply-Message=ok", parsed.Attributes[1])
	}
	h := md5.New()
	h.Write(wire[:4])
	h.Write(reqAuth[:])
	h.Write(wire[HeaderSize:])
	h.Write([]byte(secret))
	if !bytes.Equal(wire[4:20], h.Sum(nil)) {
		t.Fatal("Response Authenticator mismatch")
	}
	check := append([]byte(nil), wire...)
	copy(check[4:20], reqAuth[:])
	clear(check[HeaderSize+2 : HeaderSize+18])
	mac := hmac.New(md5.New, []byte(secret))
	mac.Write(check)
	if !bytes.Equal(wire[HeaderSize+2:HeaderSize+18], mac.Sum(nil)) {
		t.Fatal("Response Message-Authenticator mismatch")
	}

	req := Packet{
		Code:          CodeAccessRequest,
		Identifier:    9,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			{Type: AttrMessageAuthenticator, Value: make([]byte, 16)},
		},
	}
	reqWire := signAccessRequestMA(t, req, secret)
	if err := VerifyRequest(reqWire, secret); err != nil {
		t.Fatalf("VerifyRequest valid MA: %v", err)
	}
	if err := VerifyRequest(append(append([]byte(nil), reqWire...), 0x01, 0x02), secret); err != nil {
		t.Fatalf("VerifyRequest with trailing padding: %v", err)
	}
	if err := VerifyRequest(reqWire, "wrong-secret"); !errors.Is(err, ErrBadMessageAuthenticator) {
		t.Fatalf("VerifyRequest wrong secret = %v, want ErrBadMessageAuthenticator", err)
	}

	badLenReq, _ := (Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes:    []Attribute{{Type: AttrMessageAuthenticator, Value: make([]byte, 12)}},
	}).MarshalBinary()
	if err := VerifyRequest(badLenReq, secret); !errors.Is(err, ErrBadMessageAuthenticator) {
		t.Fatalf("bad MA len err = %v, want ErrBadMessageAuthenticator", err)
	}

	dupReq, _ := (Packet{
		Code:          CodeAccessRequest,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			{Type: AttrMessageAuthenticator, Value: make([]byte, 16)},
			{Type: AttrMessageAuthenticator, Value: make([]byte, 16)},
		},
	}).MarshalBinary()
	if err := VerifyRequest(dupReq, secret); !errors.Is(err, ErrBadMessageAuthenticator) {
		t.Fatalf("duplicate MA err = %v, want ErrBadMessageAuthenticator", err)
	}

	acct := Packet{
		Code:       CodeAccountingRequest,
		Identifier: 11,
		Attributes: []Attribute{
			Uint32Attr(AttrAcctStatusType, 1),
			StringAttr(AttrAcctSessionID, "sess-1"),
		},
	}
	acctWire := signAccountingRequest(t, acct, secret)
	if err := VerifyRequest(acctWire, secret); err != nil {
		t.Fatalf("VerifyRequest valid Accounting-Request: %v", err)
	}
	if err := VerifyRequest(acctWire, "wrong"); !errors.Is(err, ErrBadAuthenticator) {
		t.Fatalf("VerifyRequest bad Accounting-Request = %v, want ErrBadAuthenticator", err)
	}

	acctMA := Packet{
		Code:       CodeAccountingRequest,
		Identifier: 12,
		Attributes: []Attribute{
			Uint32Attr(AttrAcctStatusType, 1),
			StringAttr(AttrAcctSessionID, "sess-ma"),
			{Type: AttrMessageAuthenticator, Value: make([]byte, 16)},
		},
	}
	acctMAWire := signAccountingRequestMA(t, acctMA, secret)
	if err := VerifyRequest(acctMAWire, secret); err != nil {
		t.Fatalf("VerifyRequest valid Accounting-Request with MA: %v", err)
	}
	tampered := append([]byte(nil), acctMAWire...)
	tampered[len(tampered)-1] ^= 0x01
	h2 := md5.New()
	h2.Write(tampered[:4])
	h2.Write(make([]byte, 16))
	h2.Write(tampered[HeaderSize:])
	h2.Write([]byte(secret))
	copy(tampered[4:20], h2.Sum(nil))
	if err := VerifyRequest(tampered, secret); !errors.Is(err, ErrBadMessageAuthenticator) {
		t.Fatalf("VerifyRequest tampered Accounting-Request MA = %v, want ErrBadMessageAuthenticator", err)
	}

	// Direct VerifyRequest header and attribute boundary validation.
	if err := VerifyRequest(make([]byte, HeaderSize-1), secret); !errors.Is(err, ErrPacketTooShort) {
		t.Fatalf("VerifyRequest(19B) = %v, want ErrPacketTooShort", err)
	}
	minWire, _ := (Packet{Code: CodeAccessRequest, Identifier: 1}).MarshalBinary()
	if err := VerifyRequest(minWire, secret); err != nil {
		t.Fatalf("VerifyRequest(20B valid) = %v, want nil", err)
	}
	for _, badLen := range []uint16{0, 19, 4097} {
		b := make([]byte, 24)
		b[0] = byte(CodeAccessRequest)
		binary.BigEndian.PutUint16(b[2:4], badLen)
		if err := VerifyRequest(b, secret); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("VerifyRequest(badLen=%d) = %v, want ErrInvalidLength", badLen, err)
		}
	}
	truncReq := make([]byte, 24)
	truncReq[0] = byte(CodeAccessRequest)
	binary.BigEndian.PutUint16(truncReq[2:4], 30)
	if err := VerifyRequest(truncReq, secret); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("VerifyRequest(truncated) = %v, want ErrInvalidLength", err)
	}

	emptyAttrWire, _ := (Packet{
		Code:       CodeAccessRequest,
		Attributes: []Attribute{{Type: AttrReplyMessage, Value: nil}},
	}).MarshalBinary()
	if parsedEmpty, err := ParsePacket(emptyAttrWire); err != nil || len(parsedEmpty.Attributes) != 1 || len(parsedEmpty.Attributes[0].Value) != 0 {
		t.Fatalf("ParsePacket(trailing empty attr) = (%+v, %v)", parsedEmpty, err)
	}
	if err := VerifyRequest(emptyAttrWire, secret); err != nil {
		t.Fatalf("VerifyRequest(empty attr len=2) = %v, want nil", err)
	}
	for _, rawAttr := range [][]byte{{1}, {1, 1}, {1, 5, 0, 0}} {
		b := make([]byte, HeaderSize+len(rawAttr))
		b[0] = byte(CodeAccessRequest)
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		copy(b[HeaderSize:], rawAttr)
		if err := VerifyRequest(b, secret); !errors.Is(err, ErrInvalidAttribute) {
			t.Fatalf("VerifyRequest(bad attr %x) = %v, want ErrInvalidAttribute", rawAttr, err)
		}
	}
}

func signAccessRequestMA(t testing.TB, p Packet, secret string) []byte {
	t.Helper()
	wire, err := p.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	for off := HeaderSize; off < len(wire); {
		attrLen := int(wire[off+1])
		if AttrType(wire[off]) == AttrMessageAuthenticator {
			clear(wire[off+2 : off+18])
			mac := hmac.New(md5.New, []byte(secret))
			mac.Write(wire)
			copy(wire[off+2:off+18], mac.Sum(nil))
			return wire
		}
		off += attrLen
	}
	t.Fatal("signAccessRequestMA: packet missing AttrMessageAuthenticator")
	return nil
}

func signAccountingRequest(t testing.TB, p Packet, secret string) []byte {
	t.Helper()
	p.Authenticator = [16]byte{}
	wire, err := p.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	h := md5.New()
	h.Write(wire)
	h.Write([]byte(secret))
	copy(wire[4:20], h.Sum(nil))
	return wire
}

func signAccountingRequestMA(t testing.TB, p Packet, secret string) []byte {
	t.Helper()
	p.Authenticator = [16]byte{}
	wire, err := p.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	found := false
	for off := HeaderSize; off < len(wire); {
		attrLen := int(wire[off+1])
		if AttrType(wire[off]) == AttrMessageAuthenticator {
			clear(wire[off+2 : off+18])
			mac := hmac.New(md5.New, []byte(secret))
			mac.Write(wire)
			copy(wire[off+2:off+18], mac.Sum(nil))
			found = true
			break
		}
		off += attrLen
	}
	if !found {
		t.Fatal("signAccountingRequestMA: packet missing AttrMessageAuthenticator")
	}
	h := md5.New()
	h.Write(wire)
	h.Write([]byte(secret))
	copy(wire[4:20], h.Sum(nil))
	return wire
}
