package radiustest

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func FuzzParsePacket(f *testing.F) {
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	secret := "fuzz-secret"

	f.Add([]byte{}, secret)
	f.Add(make([]byte, HeaderSize-1), secret)

	if emptyReq, err := (Packet{Code: CodeAccessRequest, Identifier: 1, Authenticator: reqAuth}).MarshalBinary(); err == nil {
		f.Add(emptyReq, secret)
	}
	if encPW, err := EncryptUserPassword("hunter2", reqAuth, secret); err == nil {
		papPkt := Packet{
			Code:          CodeAccessRequest,
			Identifier:    2,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encPW},
				VSA(VendorMicrosoft, VendorAttribute{Type: 1, Value: []byte("ms")}),
				{Type: AttrMessageAuthenticator, Value: make([]byte, 16)},
			},
		}
		if raw, err := papPkt.MarshalBinary(); err == nil {
			mac := hmac.New(md5.New, []byte(secret))
			mac.Write(raw)
			copy(raw[len(raw)-16:], mac.Sum(nil))
			f.Add(raw, secret)
		}
	}
	acctPkt := Packet{
		Code:       CodeAccountingRequest,
		Identifier: 3,
		Attributes: []Attribute{
			Uint32Attr(AttrAcctStatusType, 1),
			StringAttr(AttrAcctSessionID, "sess-fuzz"),
		},
	}
	if raw, err := acctPkt.MarshalBinary(); err == nil {
		h := md5.New()
		h.Write(raw)
		h.Write([]byte(secret))
		copy(raw[4:20], h.Sum(nil))
		f.Add(raw, secret)
	}

	f.Fuzz(func(t *testing.T, data []byte, secret string) {
		verifyErr := VerifyRequest(data, secret)
		pkt, parseErr := ParsePacket(data)

		if parseErr != nil {
			switch {
			case errors.Is(parseErr, ErrPacketTooShort):
				if !errors.Is(verifyErr, ErrPacketTooShort) {
					t.Fatalf("ParsePacket returned ErrPacketTooShort, VerifyRequest returned %v", verifyErr)
				}
			case errors.Is(parseErr, ErrInvalidLength):
				if !errors.Is(verifyErr, ErrInvalidLength) {
					t.Fatalf("ParsePacket returned ErrInvalidLength, VerifyRequest returned %v", verifyErr)
				}
			case errors.Is(parseErr, ErrInvalidAttribute):
				if !errors.Is(verifyErr, ErrInvalidAttribute) && !errors.Is(verifyErr, ErrBadMessageAuthenticator) {
					t.Fatalf("ParsePacket returned ErrInvalidAttribute, VerifyRequest returned %v", verifyErr)
				}
			}
			return
		}

		wire, err := pkt.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary failed after ParsePacket: %v", err)
		}
		if !bytes.Equal(wire, data[:len(wire)]) {
			t.Fatalf("MarshalBinary wire mismatch:\n got: %x\nwant: %x", wire, data[:len(wire)])
		}

		reparsed, err := ParsePacket(wire)
		if err != nil {
			t.Fatalf("ParsePacket(MarshalBinary) failed: %v", err)
		}
		if reparsed.Code != pkt.Code || reparsed.Identifier != pkt.Identifier || reparsed.Authenticator != pkt.Authenticator || len(reparsed.Attributes) != len(pkt.Attributes) {
			t.Fatalf("reparsed packet header mismatch: got %+v, want %+v", reparsed, pkt)
		}
		for i := range pkt.Attributes {
			if reparsed.Attributes[i].Type != pkt.Attributes[i].Type || !bytes.Equal(reparsed.Attributes[i].Value, pkt.Attributes[i].Value) {
				t.Fatalf("attr[%d] mismatch: got %+v, want %+v", i, reparsed.Attributes[i], pkt.Attributes[i])
			}
		}

		for _, a := range pkt.Attributes {
			vid, subs, err := ParseVSA(a)
			if a.Type != AttrVendorSpecific && err == nil {
				t.Fatalf("ParseVSA succeeded on non-VSA type %d", a.Type)
			}
			if err == nil && len(subs) > 0 {
				rebuilt := VSA(vid, subs...)
				if !bytes.Equal(rebuilt.Value, a.Value) {
					t.Fatalf("VSA round-trip mismatch:\n got: %x\nwant: %x", rebuilt.Value, a.Value)
				}
				if _, found := pkt.GetVSA(vid, subs[0].Type); !found {
					t.Fatalf("GetVSA(%d, %d) returned false on valid VSA", vid, subs[0].Type)
				}
			}
		}

		userName, _ := pkt.GetString(AttrUserName)
		_ = authenticateRequest(pkt, secret, userName, user{Password: "fuzz-pass"}, true)

		if respWire, err := pkt.SignResponse(pkt.Authenticator, secret, false); err == nil {
			if _, err := ParsePacket(respWire); err != nil {
				t.Fatalf("ParsePacket(SignResponse no-MA) failed: %v", err)
			}
		}
		if len(wire)+18 <= MaxPacketLength {
			if respWire, err := pkt.SignResponse(pkt.Authenticator, secret, true); err == nil {
				respPkt, err := ParsePacket(respWire)
				if err != nil {
					t.Fatalf("ParsePacket(SignResponse with-MA) failed: %v", err)
				}
				if len(respPkt.Attributes) == 0 || respPkt.Attributes[0].Type != AttrMessageAuthenticator || len(respPkt.Attributes[0].Value) != 16 {
					t.Fatalf("SignResponse(withMessageAuth=true) missing leading 16-byte Message-Authenticator: %+v", respPkt.Attributes)
				}
			}
		}
	})
}

func FuzzUserPasswordRoundTrip(f *testing.F) {
	auth0 := make([]byte, 16)
	auth1 := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	f.Add("", auth0, "secret")
	f.Add("a", auth1, "xyzzy5461")
	f.Add("exactly16bytes!!", auth1, "testing123")
	f.Add("seventeen-byte-pw", auth1, "s")
	f.Add(strings.Repeat("p", maxPasswordLen), auth1, "long-secret-key")
	f.Add(strings.Repeat("z", maxPasswordLen+1), auth1, "secret")

	f.Fuzz(func(t *testing.T, password string, authBytes []byte, secret string) {
		var reqAuth [16]byte
		copy(reqAuth[:], authBytes)

		enc, err := EncryptUserPassword(password, reqAuth, secret)
		if len(password) > maxPasswordLen {
			if !errors.Is(err, ErrInvalidPassword) {
				t.Fatalf("len=%d: EncryptUserPassword err = %v, want ErrInvalidPassword", len(password), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("len=%d: EncryptUserPassword unexpected err: %v", len(password), err)
		}

		wantBlocks := 16
		if len(password) > 0 {
			wantBlocks = ((len(password) + 15) / 16) * 16
		}
		if len(enc) != wantBlocks {
			t.Fatalf("encrypted len = %d, want %d", len(enc), wantBlocks)
		}

		dec, err := DecryptUserPassword(enc, reqAuth, secret)
		if err != nil {
			t.Fatalf("DecryptUserPassword unexpected err: %v", err)
		}
		wantPlain := strings.TrimRight(password, "\x00")
		if dec != wantPlain {
			t.Fatalf("DecryptUserPassword = %q, want %q", dec, wantPlain)
		}

		enc2, err := EncryptUserPassword(dec, reqAuth, secret)
		if err != nil {
			t.Fatalf("re-encrypt unexpected err: %v", err)
		}
		if len(enc2) == len(enc) && !bytes.Equal(enc2, enc) {
			t.Fatalf("re-encrypt ciphertext mismatch:\n got: %x\nwant: %x", enc2, enc)
		}
	})
}

func FuzzVSARoundTrip(f *testing.F) {
	f.Add(VendorMicrosoft, []byte{11, 4, 1, 2, 3, 4, 26, 3, 'S', '=', '1'})
	f.Add(uint32(0), []byte{1, 0})
	f.Add(uint32(9), []byte{1, 10, 'c', 'i', 's', 'c', 'o', '-', 'a', 'v', 'p', '!'})
	f.Add(uint32(0xffffffff), []byte{255, 247})

	f.Fuzz(func(t *testing.T, vendorID uint32, spec []byte) {
		var subs []VendorAttribute
		budget := maxAttrValueLen - 4
		for i := 0; i < len(spec) && budget >= 2; {
			subType := spec[i]
			i++
			valLen := 0
			if i < len(spec) {
				valLen = int(spec[i]) % (budget - 2 + 1)
				i++
			}
			val := make([]byte, valLen)
			n := copy(val, spec[i:])
			i += n
			subs = append(subs, VendorAttribute{Type: subType, Value: val})
			budget -= 2 + valLen
		}
		if len(subs) == 0 {
			subs = []VendorAttribute{{Type: 1, Value: []byte{}}}
		}

		attr := VSA(vendorID, subs...)
		if attr.Type != AttrVendorSpecific {
			t.Fatalf("VSA Type = %d, want %d", attr.Type, AttrVendorSpecific)
		}
		if len(attr.Value) > maxAttrValueLen {
			t.Fatalf("VSA Value len = %d exceeds %d", len(attr.Value), maxAttrValueLen)
		}

		gotVID, gotSubs, err := ParseVSA(attr)
		if err != nil {
			t.Fatalf("ParseVSA failed on VSA(%d, %d subs)", vendorID, len(subs))
		}
		if gotVID != vendorID {
			t.Fatalf("vendorID = %d, want %d", gotVID, vendorID)
		}
		if len(gotSubs) != len(subs) {
			t.Fatalf("len(subs) = %d, want %d", len(gotSubs), len(subs))
		}
		for i := range subs {
			if gotSubs[i].Type != subs[i].Type || !bytes.Equal(gotSubs[i].Value, subs[i].Value) {
				t.Fatalf("sub[%d] = (%d, %x), want (%d, %x)", i, gotSubs[i].Type, gotSubs[i].Value, subs[i].Type, subs[i].Value)
			}
		}

		pkt := Packet{Code: CodeAccessAccept, Identifier: 1, Attributes: []Attribute{attr}}
		wire, err := pkt.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary(VSA) failed: %v", err)
		}
		parsed, err := ParsePacket(wire)
		if err != nil {
			t.Fatalf("ParsePacket(VSA) failed: %v", err)
		}
		gotFirst, found := parsed.GetVSA(vendorID, subs[0].Type)
		if !found || !bytes.Equal(gotFirst, subs[0].Value) {
			t.Fatalf("GetVSA(%d, %d) = (%x, %v), want (%x, true)", vendorID, subs[0].Type, gotFirst, found, subs[0].Value)
		}
	})
}

func FuzzServerCoreStep(f *testing.F) {
	const secret = "fuzz-radius-secret"
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	if enc, err := EncryptUserPassword("pw", reqAuth, secret); err == nil {
		pkt := Packet{
			Code:          CodeAccessRequest,
			Identifier:    1,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: enc},
			},
		}
		if raw, err := pkt.MarshalBinary(); err == nil {
			f.Add(raw)
		}
		pktMA := pkt
		pktMA.Attributes = append(cloneAttrs(pkt.Attributes), Attribute{Type: AttrMessageAuthenticator, Value: make([]byte, 16)})
		if raw, err := pktMA.MarshalBinary(); err == nil {
			mac := hmac.New(md5.New, []byte(secret))
			mac.Write(raw)
			copy(raw[len(raw)-16:], mac.Sum(nil))
			f.Add(raw)
		}
	}
	acct := Packet{
		Code:       CodeAccountingRequest,
		Identifier: 2,
		Attributes: []Attribute{StringAttr(AttrUserName, "alice")},
	}
	if raw, err := acct.MarshalBinary(); err == nil {
		h := md5.New()
		h.Write(raw)
		h.Write([]byte(secret))
		copy(raw[4:20], h.Sum(nil))
		f.Add(raw)
	}
	f.Add([]byte{})
	f.Add(make([]byte, HeaderSize))

	peer := netip.MustParseAddrPort("127.0.0.1:49111")

	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, requireMA := range []bool{false, true} {
			core := &serverCore{
				secret:             secret,
				requireMessageAuth: requireMA,
			}
			core.setUser("alice", "pw", []Attribute{StringAttr(AttrReplyMessage, "ok")})

			res := core.step(peer, raw)
			if res.seq != 1 || core.reqCount != 1 {
				t.Fatalf("seq=%d reqCount=%d, want 1", res.seq, core.reqCount)
			}
			if res.encodeErr != nil {
				t.Fatalf("serverCore.step encodeErr: %v", res.encodeErr)
			}
			if res.send {
				if len(res.wire) < HeaderSize {
					t.Fatalf("send=true with short wire len=%d", len(res.wire))
				}
				if _, err := ParsePacket(res.wire); err != nil {
					t.Fatalf("response wire failed ParsePacket: %v", err)
				}
			}
		}
	})
}
