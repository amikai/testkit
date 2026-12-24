package radius_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"

	"github.com/amikai/testkit/radiustest"
)

type radFuzzCursor struct {
	b   []byte
	pos int
}

func (c *radFuzzCursor) u8() byte {
	if len(c.b) == 0 {
		return 0
	}
	v := c.b[c.pos%len(c.b)]
	c.pos++
	return v
}

func (c *radFuzzCursor) u32() uint32 {
	return uint32(c.u8())<<24 | uint32(c.u8())<<16 | uint32(c.u8())<<8 | uint32(c.u8())
}

func (c *radFuzzCursor) take(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c.u8()
	}
	return out
}

func assertRADIUSPacketsAgree(t *testing.T, label string, wire []byte, rtPkt radiustest.Packet, layehPkt *radius.Packet) {
	t.Helper()
	if uint8(rtPkt.Code) != uint8(layehPkt.Code) {
		t.Fatalf("%s: Code = %v vs %v", label, rtPkt.Code, layehPkt.Code)
	}
	if rtPkt.Identifier != layehPkt.Identifier {
		t.Fatalf("%s: Identifier = %d vs %d", label, rtPkt.Identifier, layehPkt.Identifier)
	}
	if rtPkt.Authenticator != layehPkt.Authenticator {
		t.Fatalf("%s: Authenticator = %x vs %x", label, rtPkt.Authenticator, layehPkt.Authenticator)
	}
	if len(rtPkt.Attributes) != len(layehPkt.Attributes) {
		t.Fatalf("%s: len(Attributes) = %d vs %d", label, len(rtPkt.Attributes), len(layehPkt.Attributes))
	}
	for i, a := range rtPkt.Attributes {
		la := layehPkt.Attributes[i]
		if uint8(a.Type) != uint8(la.Type) {
			t.Fatalf("%s: attr[%d].Type = %d vs %d", label, i, a.Type, la.Type)
		}
		if !bytes.Equal(a.Value, la.Attribute) {
			t.Fatalf("%s: attr[%d].Value = %x vs %x", label, i, a.Value, la.Attribute)
		}
	}

	rtWire, err := rtPkt.MarshalBinary()
	if err != nil {
		t.Fatalf("%s: radiustest MarshalBinary failed: %v", label, err)
	}
	layehWire, err := layehPkt.MarshalBinary()
	if err != nil {
		t.Fatalf("%s: layeh MarshalBinary failed: %v", label, err)
	}
	if !bytes.Equal(rtWire, layehWire) || !bytes.Equal(rtWire, wire[:len(rtWire)]) {
		t.Fatalf("%s: MarshalBinary divergence:\nrt:    %x\nlayeh: %x\nwire:  %x", label, rtWire, layehWire, wire[:len(rtWire)])
	}
}

func FuzzDiffRADIUSWireAndCrypto(f *testing.F) {
	seedAuth := [16]byte{0x0f, 0x40, 0x3f, 0x94, 0x73, 0x97, 0x80, 0x57, 0xbd, 0x83, 0xd5, 0xcb, 0x98, 0xf4, 0x22, 0x7a}

	f.Add([]byte{}, "xyzzy5461")
	f.Add(make([]byte, 19), "testing123")
	f.Add([]byte{1, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, "")
	f.Add([]byte{1, 0, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0xde, 0xad}, "testing123")

	if encPW, err := radiustest.EncryptUserPassword("arctangent", seedAuth, "xyzzy5461"); err == nil {
		pkt := radiustest.Packet{
			Code:          radiustest.CodeAccessRequest,
			Identifier:    0,
			Authenticator: seedAuth,
			Attributes: []radiustest.Attribute{
				radiustest.StringAttr(radiustest.AttrUserName, "nemo"),
				{Type: radiustest.AttrUserPassword, Value: encPW},
				radiustest.VSA(radiustest.VendorMicrosoft,
					radiustest.VendorAttribute{Type: 11, Value: []byte("0123456789abcdef")},
					radiustest.VendorAttribute{Type: 7, Value: nil},
				),
				{Type: radiustest.AttrClass, Value: nil},
				{Type: radiustest.AttrMessageAuthenticator, Value: make([]byte, 16)},
			},
		}
		if raw, err := pkt.MarshalBinary(); err == nil {
			mac := hmac.New(md5.New, []byte("xyzzy5461"))
			mac.Write(raw)
			copy(raw[len(raw)-16:], mac.Sum(nil))
			f.Add(raw, "xyzzy5461")
			f.Add(append(bytes.Clone(raw), 0xaa, 0xbb, 0xcc), "xyzzy5461")
		}
	}

	acctSeed := radiustest.Packet{
		Code:       radiustest.CodeAccountingRequest,
		Identifier: 7,
		Attributes: []radiustest.Attribute{
			radiustest.Uint32Attr(radiustest.AttrAcctStatusType, 1),
			radiustest.StringAttr(radiustest.AttrAcctSessionID, "acct-seed-1"),
		},
	}
	if raw, err := acctSeed.MarshalBinary(); err == nil {
		h := md5.New()
		h.Write(raw)
		h.Write([]byte("acct-secret"))
		copy(raw[4:20], h.Sum(nil))
		f.Add(raw, "acct-secret")
	}

	f.Fuzz(func(t *testing.T, data []byte, secret string) {
		rtPkt, rtErr := radiustest.ParsePacket(data)
		layehPkt, layehErr := radius.Parse(data, []byte(secret))
		if (rtErr == nil) != (layehErr == nil) {
			t.Fatalf("ParsePacket vs radius.Parse disagreement on full data (%x): rtErr=%v layehErr=%v", data, rtErr, layehErr)
		}

		if len(data) >= radiustest.HeaderSize {
			hdrLen := int(binary.BigEndian.Uint16(data[2:4]))
			if hdrLen >= radiustest.HeaderSize && hdrLen <= len(data) {
				exact := data[:hdrLen]
				rtExact, rtExactErr := radiustest.ParsePacket(exact)
				layehExact, layehExactErr := radius.Parse(exact, []byte(secret))
				if (rtExactErr == nil) != (layehExactErr == nil) {
					t.Fatalf("ParsePacket vs radius.Parse disagreement on exact slice (%x): rtErr=%v layehErr=%v", exact, rtExactErr, layehExactErr)
				}
				if rtExactErr == nil {
					assertRADIUSPacketsAgree(t, "exact", exact, rtExact, layehExact)
				}
			}
		}

		if rtErr == nil {
			assertRADIUSPacketsAgree(t, "full", data, rtPkt, layehPkt)

			hasMA := false
			for _, a := range rtPkt.Attributes {
				if a.Type == radiustest.AttrMessageAuthenticator {
					hasMA = true
				}
				if a.Type == radiustest.AttrVendorSpecific {
					vid, subs, err := radiustest.ParseVSA(a)
					ok := err == nil
					lVID, lVal, vErr := radius.VendorSpecific(radius.Attribute(a.Value))
					if len(a.Value) < 4 {
						if ok || vErr == nil {
							t.Fatalf("short VSA accepted: len=%d ok=%v vErr=%v", len(a.Value), ok, vErr)
						}
					} else if len(a.Value) == 4 {
						if !ok || len(subs) != 0 || vErr == nil {
							t.Fatalf("4-byte VSA unexpected: ok=%v subs=%d vErr=%v", ok, len(subs), vErr)
						}
					} else {
						if vErr != nil {
							t.Fatalf("layeh VendorSpecific failed on len=%d: %v", len(a.Value), vErr)
						}
						if ok {
							if vid != lVID {
								t.Fatalf("VSA vendorID = %d vs %d", vid, lVID)
							}
							rebuilt := radiustest.VSA(vid, subs...)
							if !bytes.Equal(rebuilt.Value, a.Value) {
								t.Fatalf("VSA round-trip = %x, want %x", rebuilt.Value, a.Value)
							}
							lNew, err := radius.NewVendorSpecific(vid, lVal)
							if err != nil || !bytes.Equal(lNew, rebuilt.Value) {
								t.Fatalf("NewVendorSpecific = (%x, %v), want %x", lNew, err, rebuilt.Value)
							}
						}
					}
				}
			}

			if secret != "" && rtPkt.Code == radiustest.CodeAccountingRequest && !hasMA {
				hdrLen := int(binary.BigEndian.Uint16(data[2:4]))
				vErr := radiustest.VerifyRequest(data, secret)
				isAuth := radius.IsAuthenticRequest(data[:hdrLen], []byte(secret))
				if (vErr == nil) != isAuth {
					t.Fatalf("Accounting-Request authenticator check mismatch: VerifyRequest=%v IsAuthenticRequest=%v", vErr, isAuth)
				}
			}
		}

		cur := &radFuzzCursor{b: data}
		var reqAuth [16]byte
		copy(reqAuth[:], cur.take(16))

		nonEmptySecret := secret
		if nonEmptySecret == "" {
			if _, err := radiustest.EncryptUserPassword("pw", reqAuth, ""); err != nil {
				t.Fatalf("EncryptUserPassword with empty secret failed: %v", err)
			}
			nonEmptySecret = "s"
		}

		pwLen := int(cur.u8() % 136)
		pw := string(cur.take(pwLen))
		rtEnc, rtEncErr := radiustest.EncryptUserPassword(pw, reqAuth, nonEmptySecret)
		lp := &radius.Packet{
			Code:          radius.CodeAccessRequest,
			Identifier:    cur.u8(),
			Authenticator: reqAuth,
			Secret:        []byte(nonEmptySecret),
		}
		layehEncErr := rfc2865.UserPassword_Set(lp, []byte(pw))
		if (rtEncErr == nil) != (layehEncErr == nil) {
			t.Fatalf("UserPassword encrypt err mismatch (len=%d): rt=%v layeh=%v", len(pw), rtEncErr, layehEncErr)
		}
		if rtEncErr == nil {
			layehEnc := lp.Get(rfc2865.UserPassword_Type)
			if !bytes.Equal(rtEnc, layehEnc) {
				t.Fatalf("UserPassword ciphertext mismatch:\nrt:    %x\nlayeh: %x", rtEnc, layehEnc)
			}
			rtDec, rtDecErr := radiustest.DecryptUserPassword(rtEnc, reqAuth, nonEmptySecret)
			layehDec, layehDecErr := rfc2865.UserPassword_Lookup(lp)
			if rtDecErr != nil || layehDecErr != nil {
				t.Fatalf("UserPassword decrypt failed: rt=%v layeh=%v", rtDecErr, layehDecErr)
			}
			if rtDec != strings.TrimRight(pw, "\x00") {
				t.Fatalf("radiustest DecryptUserPassword = %q, want %q", rtDec, strings.TrimRight(pw, "\x00"))
			}
			firstNulCut := strings.SplitN(rtDec, "\x00", 2)[0]
			if firstNulCut != string(layehDec) {
				t.Fatalf("UserPassword plaintext mismatch: rt(pre-NUL)=%q layeh=%q", firstNulCut, string(layehDec))
			}
		}

		rawCipher := data
		if len(rawCipher) > 160 {
			rawCipher = rawCipher[:160]
		}
		rtRawDec, rtRawErr := radiustest.DecryptUserPassword(rawCipher, reqAuth, nonEmptySecret)
		layehRawDec, layehRawErr := radius.UserPassword(radius.Attribute(rawCipher), []byte(nonEmptySecret), reqAuth[:])
		if (rtRawErr == nil) != (layehRawErr == nil) {
			t.Fatalf("raw DecryptUserPassword vs radius.UserPassword err mismatch (len=%d): rt=%v layeh=%v", len(rawCipher), rtRawErr, layehRawErr)
		}
		if rtRawErr == nil {
			if strings.SplitN(rtRawDec, "\x00", 2)[0] != string(layehRawDec) {
				t.Fatalf("raw UserPassword plaintext mismatch: rt=%q layeh=%q", rtRawDec, string(layehRawDec))
			}
		}

		vendorID := cur.u32()
		subCount := 1 + int(cur.u8()%5)
		budget := 249
		var subs []radiustest.VendorAttribute
		var layehSubBuf []byte
		for range subCount {
			if budget < 2 {
				break
			}
			st := cur.u8()
			maxVal := min(budget-2, 80)
			vLen := int(cur.u8()) % (maxVal + 1)
			val := cur.take(vLen)
			subs = append(subs, radiustest.VendorAttribute{Type: st, Value: val})
			if vLen > 0 {
				tlv, err := radius.NewTLV(st, radius.Attribute(val))
				if err != nil {
					t.Fatalf("radius.NewTLV failed: %v", err)
				}
				gotType, gotVal, err := radius.TLV(tlv)
				if err != nil || gotType != st || !bytes.Equal(gotVal, val) {
					t.Fatalf("radius.TLV round-trip = (%d, %x, %v)", gotType, gotVal, err)
				}
				layehSubBuf = append(layehSubBuf, tlv...)
			} else {
				layehSubBuf = append(layehSubBuf, st, 2)
			}
			budget -= 2 + vLen
		}
		vsa := radiustest.VSA(vendorID, subs...)
		layehVSA, err := radius.NewVendorSpecific(vendorID, radius.Attribute(layehSubBuf))
		if err != nil || !bytes.Equal(vsa.Value, layehVSA) {
			t.Fatalf("VSA vs NewVendorSpecific mismatch: rt=%x layeh=%x err=%v", vsa.Value, layehVSA, err)
		}
		gotVID, gotSubs, err := radiustest.ParseVSA(vsa)
		if err != nil || gotVID != vendorID || len(gotSubs) != len(subs) {
			t.Fatalf("ParseVSA round-trip failed: err=%v vid=%d subs=%d", err, gotVID, len(gotSubs))
		}

		isAcct := cur.u8()&1 != 0
		reqCode := radius.CodeAccessRequest
		if isAcct {
			reqCode = radius.CodeAccountingRequest
		}
		lReq := &radius.Packet{
			Code:          reqCode,
			Identifier:    cur.u8(),
			Authenticator: reqAuth,
			Secret:        []byte(nonEmptySecret),
		}
		userVal := cur.take(1 + int(cur.u8()%32))
		lReq.Add(rfc2865.UserName_Type, radius.Attribute(userVal))
		lReq.Add(rfc2865.VendorSpecific_Type, layehVSA)
		if err := signMessageAuth(lReq, []byte(nonEmptySecret)); err != nil {
			t.Fatalf("signMessageAuth failed: %v", err)
		}
		reqWire, err := lReq.Encode()
		if err != nil {
			t.Fatalf("lReq.Encode failed: %v", err)
		}
		if err := radiustest.VerifyRequest(reqWire, nonEmptySecret); err != nil {
			t.Fatalf("radiustest.VerifyRequest rejected layeh-signed request (%v): %v", reqCode, err)
		}
		if !radius.IsAuthenticRequest(reqWire, []byte(nonEmptySecret)) {
			t.Fatalf("radius.IsAuthenticRequest rejected layeh-signed request")
		}

		tampered := bytes.Clone(reqWire)
		tampered[len(tampered)-1] ^= 0x01
		if err := radiustest.VerifyRequest(tampered, nonEmptySecret); !errors.Is(err, radiustest.ErrBadMessageAuthenticator) && !errors.Is(err, radiustest.ErrBadAuthenticator) {
			t.Fatalf("VerifyRequest on tampered wire = %v, want authenticator error", err)
		}

		var wireReqAuth [16]byte
		copy(wireReqAuth[:], reqWire[4:20])

		respCodes := []radiustest.Code{
			radiustest.CodeAccessAccept,
			radiustest.CodeAccessReject,
			radiustest.CodeAccessChallenge,
			radiustest.CodeAccountingResponse,
		}
		respCode := respCodes[int(cur.u8())%len(respCodes)]
		replyVal := cur.take(int(cur.u8() % 48))
		rtResp := radiustest.Packet{
			Code:       respCode,
			Identifier: lReq.Identifier,
			Attributes: []radiustest.Attribute{
				{Type: radiustest.AttrReplyMessage, Value: replyVal},
				vsa,
			},
		}

		withMA := cur.u8()&1 != 0
		respWire, err := rtResp.SignResponse(wireReqAuth, nonEmptySecret, withMA)
		if err != nil {
			t.Fatalf("SignResponse(withMA=%v) failed: %v", withMA, err)
		}
		if !radius.IsAuthenticResponse(respWire, reqWire, []byte(nonEmptySecret)) {
			t.Fatalf("radius.IsAuthenticResponse rejected SignResponse(withMA=%v)", withMA)
		}
		if withMA {
			if err := verifyMessageAuth(respWire, wireReqAuth, []byte(nonEmptySecret)); err != nil {
				t.Fatalf("verifyMessageAuth rejected SignResponse(withMA=true): %v", err)
			}
		} else {
			lReqParsed, err := radius.Parse(reqWire, []byte(nonEmptySecret))
			if err != nil {
				t.Fatalf("radius.Parse(reqWire) failed: %v", err)
			}
			lResp := lReqParsed.Response(radius.Code(respCode))
			lResp.Add(rfc2865.ReplyMessage_Type, radius.Attribute(replyVal))
			lResp.Add(rfc2865.VendorSpecific_Type, layehVSA)
			lRespWire, err := lResp.Encode()
			if err != nil {
				t.Fatalf("lResp.Encode failed: %v", err)
			}
			if !bytes.Equal(respWire, lRespWire) {
				t.Fatalf("SignResponse(withMA=false) vs layeh Response.Encode mismatch:\nrt:    %x\nlayeh: %x", respWire, lRespWire)
			}
		}

		_ = rfc2869.MessageAuthenticator_Type
	})
}
