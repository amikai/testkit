package dst_test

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
	"math/rand/v2"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"

	"github.com/amikai/testkit/radiustest"
)

var (
	dstMSMagic1 = []byte("Magic server to client signing constant")
	dstMSMagic2 = []byte("Pad to make it do more than one iteration")
)

type dstMSCHAPv2 struct {
	user          string
	pass          string
	ident         byte
	authChallenge [16]byte
	peerChallenge [16]byte
}

func (m dstMSCHAPv2) bareUser() []byte {
	s := m.user
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		s = s[i+1:]
	}
	return []byte(s)
}

func (m dstMSCHAPv2) challengeHash() [8]byte {
	h := sha1.New()
	h.Write(m.peerChallenge[:])
	h.Write(m.authChallenge[:])
	h.Write(m.bareUser())
	var out [8]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (m dstMSCHAPv2) ntPasswordHash() [16]byte {
	units := utf16.Encode([]rune(m.pass))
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

func dstDESBlock(dst, src, key7 []byte) {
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

func (m dstMSCHAPv2) ntResponse() [24]byte {
	ch := m.challengeHash()
	pwHash := m.ntPasswordHash()
	var z [21]byte
	copy(z[:16], pwHash[:])
	var out [24]byte
	dstDESBlock(out[0:8], ch[:], z[0:7])
	dstDESBlock(out[8:16], ch[:], z[7:14])
	dstDESBlock(out[16:24], ch[:], z[14:21])
	return out
}

func (m dstMSCHAPv2) attrs() []radiustest.Attribute {
	ntResp := m.ntResponse()
	resp := make([]byte, 50)
	resp[0] = m.ident
	copy(resp[2:18], m.peerChallenge[:])
	copy(resp[26:50], ntResp[:])
	return []radiustest.Attribute{
		radiustest.VSA(radiustest.VendorMicrosoft,
			radiustest.VendorAttribute{Type: 11, Value: m.authChallenge[:]},
			radiustest.VendorAttribute{Type: 25, Value: resp},
		),
	}
}

func (m dstMSCHAPv2) verifySuccess(pkt radiustest.Packet) error {
	val, ok := pkt.GetVSA(radiustest.VendorMicrosoft, 26)
	if !ok || len(val) != 43 || val[0] != m.ident {
		return fmt.Errorf("missing or invalid MS-CHAP2-Success (ok=%v len=%d)", ok, len(val))
	}
	pwHash := m.ntPasswordHash()
	h4 := md4.New()
	h4.Write(pwHash[:])
	pwHashHash := h4.Sum(nil)
	ntResp := m.ntResponse()

	h1 := sha1.New()
	h1.Write(pwHashHash)
	h1.Write(ntResp[:])
	h1.Write(dstMSMagic1)
	d1 := h1.Sum(nil)

	ch := m.challengeHash()
	h2 := sha1.New()
	h2.Write(d1)
	h2.Write(ch[:])
	h2.Write(dstMSMagic2)
	want := "S=" + strings.ToUpper(hex.EncodeToString(h2.Sum(nil)))
	if subtle.ConstantTimeCompare(val[1:], []byte(want)) != 1 {
		return fmt.Errorf("MS-CHAP2-Success mismatch: got %q, want %q", string(val[1:]), want)
	}
	return nil
}

func drawBytes16(rng *rand.Rand) [16]byte {
	var out [16]byte
	binary.LittleEndian.PutUint64(out[0:8], rng.Uint64())
	binary.LittleEndian.PutUint64(out[8:16], rng.Uint64())
	return out
}

func buildRadiusRequest(
	code radiustest.Code,
	id uint8,
	reqAuth [16]byte,
	secret string,
	attrs []radiustest.Attribute,
	withMessageAuth bool,
) ([]byte, [16]byte, error) {
	p := radiustest.Packet{
		Code:          code,
		Identifier:    id,
		Authenticator: reqAuth,
		Attributes:    make([]radiustest.Attribute, 0, len(attrs)+1),
	}
	if code == radiustest.CodeAccountingRequest {
		p.Authenticator = [16]byte{}
	}
	p.Attributes = append(p.Attributes, attrs...)
	maAttrIdx := -1
	if withMessageAuth {
		maAttrIdx = len(p.Attributes)
		p.Attributes = append(p.Attributes, radiustest.Attribute{
			Type:  radiustest.AttrMessageAuthenticator,
			Value: make([]byte, 16),
		})
	}
	wire, err := p.MarshalBinary()
	if err != nil {
		return nil, [16]byte{}, err
	}
	if maAttrIdx >= 0 {
		// Locate zeroed Message-Authenticator value at end of packet.
		maOff := len(wire) - 16
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(wire)
		copy(wire[maOff:], mac.Sum(nil))
	}
	sentAuth := p.Authenticator
	if code == radiustest.CodeAccountingRequest {
		h := md5.New()
		h.Write(wire[:4])
		var zeros [16]byte
		h.Write(zeros[:])
		h.Write(wire[radiustest.HeaderSize:])
		h.Write([]byte(secret))
		sum := h.Sum(nil)
		copy(wire[4:20], sum)
		copy(sentAuth[:], sum)
	}
	return wire, sentAuth, nil
}

// verifyRadiusReply validates wire framing, RFC 2865 Response Authenticator
// against reqAuth, and RFC 3579 Message-Authenticator HMAC-MD5 when present or
// required.
func verifyRadiusReply(raw []byte, wantID uint8, reqAuth [16]byte, secret string, requireMA bool) (radiustest.Packet, error) {
	pkt, err := radiustest.ParsePacket(raw)
	if err != nil {
		return radiustest.Packet{}, err
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	wire := raw[:length]
	if pkt.Identifier != wantID {
		return radiustest.Packet{}, fmt.Errorf("identifier %d != %d", pkt.Identifier, wantID)
	}

	h := md5.New()
	h.Write(wire[:4])
	h.Write(reqAuth[:])
	h.Write(wire[radiustest.HeaderSize:])
	h.Write([]byte(secret))
	if subtle.ConstantTimeCompare(h.Sum(nil), wire[4:20]) != 1 {
		return radiustest.Packet{}, errors.New("response authenticator MD5 mismatch")
	}

	_, hasMA := pkt.Get(radiustest.AttrMessageAuthenticator)
	if requireMA && !hasMA {
		return radiustest.Packet{}, errors.New("missing required Message-Authenticator in reply")
	}
	if hasMA {
		// Verify Message-Authenticator is attribute #0 of length 18 and valid HMAC-MD5.
		if len(wire) < radiustest.HeaderSize+18 ||
			radiustest.AttrType(wire[radiustest.HeaderSize]) != radiustest.AttrMessageAuthenticator ||
			wire[radiustest.HeaderSize+1] != 18 {
			return radiustest.Packet{}, errors.New("malformed Message-Authenticator placement")
		}
		tmp := make([]byte, len(wire))
		copy(tmp, wire)
		copy(tmp[4:20], reqAuth[:])
		clear(tmp[radiustest.HeaderSize+2 : radiustest.HeaderSize+18])
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(tmp)
		if !hmac.Equal(mac.Sum(nil), wire[radiustest.HeaderSize+2:radiustest.HeaderSize+18]) {
			return radiustest.Packet{}, errors.New("reply Message-Authenticator HMAC-MD5 mismatch")
		}
	}
	return pkt, nil
}
