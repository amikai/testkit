package radius_test

import (
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/crypto/md4"

	"layeh.com/radius"
	"layeh.com/radius/rfc2869"

	"github.com/amikai/testkit/radiustest"
)

const (
	testSecret         = "testing123"
	wrongSecret        = "wrong-secret"
	testUser           = "alice"
	testPass           = "s3cret"
	unicodePass        = "pässwörd-密碼-123"
	testReplyMsg       = "welcome alice"
	testFilterID       = "staff"
	testClass          = "cls-1"
	testSessionTimeout = uint32(3600)
)

var (
	msMagic1 = []byte("Magic server to client signing constant")
	msMagic2 = []byte("Pad to make it do more than one iteration")
)

type mschapv2Exchange struct {
	UserName      string
	Password      string
	Ident         byte
	AuthChallenge [16]byte
	PeerChallenge [16]byte
}

func (m mschapv2Exchange) bareUser() []byte {
	s := m.UserName
	if idx := strings.LastIndexByte(s, '\\'); idx >= 0 {
		s = s[idx+1:]
	}
	return []byte(s)
}

func (m mschapv2Exchange) challengeHash() [8]byte {
	h := sha1.New()
	h.Write(m.PeerChallenge[:])
	h.Write(m.AuthChallenge[:])
	h.Write(m.bareUser())
	var out [8]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (m mschapv2Exchange) ntPasswordHash() [16]byte {
	units := utf16.Encode([]rune(m.Password))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	h := md4.New()
	h.Write(buf)
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func desEncryptBlock(dst, src, key7 []byte) {
	var key8 [8]byte
	key8[0] = key7[0] & 0xfe
	key8[1] = (key7[0]<<7 | key7[1]>>1) & 0xfe
	key8[2] = (key7[1]<<6 | key7[2]>>2) & 0xfe
	key8[3] = (key7[2]<<5 | key7[3]>>3) & 0xfe
	key8[4] = (key7[3]<<4 | key7[4]>>4) & 0xfe
	key8[5] = (key7[4]<<3 | key7[5]>>5) & 0xfe
	key8[6] = (key7[5]<<2 | key7[6]>>6) & 0xfe
	key8[7] = (key7[6] << 1) & 0xfe
	for i, b := range key8 {
		if bits.OnesCount8(b)%2 == 0 {
			key8[i] = b | 1
		}
	}
	block, err := des.NewCipher(key8[:])
	if err != nil {
		panic(err)
	}
	block.Encrypt(dst, src)
}

func (m mschapv2Exchange) ntResponse() [24]byte {
	ch := m.challengeHash()
	pwHash := m.ntPasswordHash()
	var zHash [21]byte
	copy(zHash[:16], pwHash[:])

	var out [24]byte
	desEncryptBlock(out[0:8], ch[:], zHash[0:7])
	desEncryptBlock(out[8:16], ch[:], zHash[7:14])
	desEncryptBlock(out[16:24], ch[:], zHash[14:21])
	return out
}

func (m mschapv2Exchange) MSCHAPChallengeAttr() []byte {
	out := make([]byte, len(m.AuthChallenge))
	copy(out, m.AuthChallenge[:])
	return out
}

func (m mschapv2Exchange) MSCHAP2ResponseAttr() []byte {
	ntResp := m.ntResponse()
	out := make([]byte, 50)
	out[0] = m.Ident
	out[1] = 0
	copy(out[2:18], m.PeerChallenge[:])
	copy(out[26:50], ntResp[:])
	return out
}

func (m mschapv2Exchange) expectedAuthenticatorResponse() string {
	pwHash := m.ntPasswordHash()
	hMD4 := md4.New()
	hMD4.Write(pwHash[:])
	pwHashHash := hMD4.Sum(nil)

	ntResp := m.ntResponse()
	h1 := sha1.New()
	h1.Write(pwHashHash)
	h1.Write(ntResp[:])
	h1.Write(msMagic1)
	digest := h1.Sum(nil)

	ch := m.challengeHash()
	h2 := sha1.New()
	h2.Write(digest)
	h2.Write(ch[:])
	h2.Write(msMagic2)
	return "S=" + strings.ToUpper(hex.EncodeToString(h2.Sum(nil)))
}

func (m mschapv2Exchange) VerifySuccess(attr []byte) error {
	if len(attr) != 43 {
		return fmt.Errorf("MS-CHAP2-Success length %d, want 43", len(attr))
	}
	if attr[0] != m.Ident {
		return fmt.Errorf("MS-CHAP2-Success ident %#x, want %#x", attr[0], m.Ident)
	}
	want := m.expectedAuthenticatorResponse()
	got := string(attr[1:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("MS-CHAP2-Success response %q, want %q", got, want)
	}
	return nil
}

func signMessageAuth(p *radius.Packet, secret []byte) error {
	var zeros [16]byte
	if err := rfc2869.MessageAuthenticator_Set(p, zeros[:]); err != nil {
		return err
	}
	wire, err := p.MarshalBinary()
	if err != nil {
		return err
	}
	if p.Code == radius.CodeAccountingRequest || p.Code == radius.CodeDisconnectRequest || p.Code == radius.CodeCoARequest {
		clear(wire[4:20])
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(wire)
	return rfc2869.MessageAuthenticator_Set(p, mac.Sum(nil))
}

func verifyMessageAuth(rawResp []byte, reqAuth [16]byte, secret []byte) error {
	const headerLen = 20
	const maAttrLen = 18
	if len(rawResp) < headerLen+maAttrLen {
		return fmt.Errorf("response too short (%d bytes)", len(rawResp))
	}
	if rawResp[headerLen] != byte(rfc2869.MessageAuthenticator_Type) || rawResp[headerLen+1] != maAttrLen {
		return fmt.Errorf("first attribute at offset 20 is type=%d len=%d, want type=80 len=18",
			rawResp[headerLen], rawResp[headerLen+1])
	}
	pkt := make([]byte, len(rawResp))
	copy(pkt, rawResp)
	copy(pkt[4:20], reqAuth[:])
	clear(pkt[headerLen+2 : headerLen+maAttrLen])

	mac := hmac.New(md5.New, secret)
	mac.Write(pkt)
	want := mac.Sum(nil)
	got := rawResp[headerLen+2 : headerLen+maAttrLen]
	if !hmac.Equal(got, want) {
		return errors.New("Message-Authenticator HMAC-MD5 mismatch")
	}
	return nil
}

func chapPassword(ident byte, pass string, challenge []byte) []byte {
	h := md5.New()
	h.Write([]byte{ident})
	h.Write([]byte(pass))
	h.Write(challenge)
	return append([]byte{ident}, h.Sum(nil)...)
}

func testReplyAttrs() []radiustest.Attribute {
	return []radiustest.Attribute{
		radiustest.StringAttr(radiustest.AttrReplyMessage, testReplyMsg),
		radiustest.StringAttr(radiustest.AttrFilterID, testFilterID),
		{Type: radiustest.AttrClass, Value: []byte(testClass)},
		radiustest.Uint32Attr(radiustest.AttrSessionTimeout, testSessionTimeout),
	}
}

func newTestServer(t *testing.T) *radiustest.Server {
	t.Helper()
	srv := radiustest.NewTestServer(t, testSecret)
	reply := testReplyAttrs()
	srv.SetUser(testUser, testPass, reply...)
	srv.SetUser(`CORP\`+testUser, testPass, reply...)
	return srv
}
