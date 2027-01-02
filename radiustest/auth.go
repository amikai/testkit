package radiustest

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
	"strings"
	"unicode/utf16"
)

const (
	msAttrCHAPResponse  uint8 = 1
	msAttrCHAPChallenge uint8 = 11
	msAttrCHAP2Response uint8 = 25
	msAttrCHAP2Success  uint8 = 26
)

var (
	msMagic1 = []byte("Magic server to client signing constant")
	msMagic2 = []byte("Pad to make it do more than one iteration")
)

// AuthMethod identifies the authentication mechanism carried in an Access-Request.
// Mechanisms that [Server] does not support, such as MS-CHAPv1 and EAP, are
// reported as [AuthNone]. When an Access-Request mixes multiple authentication
// mechanisms, [Server] rejects the request and reports the highest-precedence
// detected method with precedence [AuthMSCHAPv2] > [AuthCHAP] > [AuthPAP]
// (or [AuthNone] when only unsupported mechanisms are present).
type AuthMethod uint8

const (
	AuthNone AuthMethod = iota
	AuthPAP
	AuthCHAP
	AuthMSCHAPv2
)

// String returns the standard authentication method name.
func (m AuthMethod) String() string {
	switch m {
	case AuthNone:
		return "None"
	case AuthPAP:
		return "PAP"
	case AuthCHAP:
		return "CHAP"
	case AuthMSCHAPv2:
		return "MS-CHAPv2"
	default:
		return fmt.Sprintf("AuthMethod(%d)", uint8(m))
	}
}

type authResult struct {
	method        AuthMethod
	password      string
	authenticated bool
	msSuccess     *Attribute
}

func authenticateRequest(req Packet, secret, userName string, u user, hasUser bool) authResult {
	var (
		hasMSCHAPv1  bool
		msChallenges [][]byte
		msResponses  [][]byte
	)
	for _, a := range req.Attributes {
		if a.Type != AttrVendorSpecific {
			continue
		}
		vid, subs, err := ParseVSA(a)
		if err != nil || vid != VendorMicrosoft {
			continue
		}
		for _, sa := range subs {
			switch sa.Type {
			case msAttrCHAPResponse:
				hasMSCHAPv1 = true
			case msAttrCHAPChallenge:
				msChallenges = append(msChallenges, sa.Value)
			case msAttrCHAP2Response:
				msResponses = append(msResponses, sa.Value)
			}
		}
	}

	chapPasswords := req.GetAll(AttrCHAPPassword)
	papPasswords := req.GetAll(AttrUserPassword)

	// MS-CHAPv1 sends the same MS-CHAP-Challenge attribute, so only an
	// MS-CHAP2-Response identifies v2. A v1 response or a bare challenge still
	// counts as a method below, so that it conflicts with other credentials.
	hasMSCHAPv2 := len(msResponses) > 0
	hasCHAP := len(chapPasswords) > 0
	hasPAP := len(papPasswords) > 0

	methodsPresent := 0
	if hasMSCHAPv1 {
		methodsPresent++
	}
	if hasMSCHAPv2 || (!hasMSCHAPv1 && len(msChallenges) > 0) {
		methodsPresent++
	}
	if hasCHAP {
		methodsPresent++
	}
	if hasPAP {
		methodsPresent++
	}

	var method AuthMethod
	switch {
	case hasMSCHAPv2:
		method = AuthMSCHAPv2
	case hasCHAP:
		method = AuthCHAP
	case hasPAP:
		method = AuthPAP
	default:
		return authResult{method: AuthNone}
	}

	if methodsPresent > 1 {
		return authResult{method: method}
	}

	switch method {
	case AuthPAP:
		if len(papPasswords) != 1 {
			return authResult{method: AuthPAP}
		}
		plain, err := DecryptUserPassword(papPasswords[0], req.Authenticator, secret)
		if err != nil {
			return authResult{method: AuthPAP}
		}
		ok := hasUser && subtle.ConstantTimeCompare([]byte(plain), []byte(u.Password)) == 1
		return authResult{
			method:        AuthPAP,
			password:      plain,
			authenticated: ok,
		}

	case AuthCHAP:
		if len(chapPasswords) != 1 || len(chapPasswords[0]) != 17 {
			return authResult{method: AuthCHAP}
		}
		chapChallenges := req.GetAll(AttrCHAPChallenge)
		var challenge []byte
		switch len(chapChallenges) {
		case 0:
			challenge = req.Authenticator[:]
		case 1:
			if len(chapChallenges[0]) == 0 {
				return authResult{method: AuthCHAP}
			}
			challenge = chapChallenges[0]
		default:
			return authResult{method: AuthCHAP}
		}
		if !hasUser {
			return authResult{method: AuthCHAP}
		}
		ident := chapPasswords[0][0]
		digest := chapPasswords[0][1:17]
		h := md5.New()
		h.Write([]byte{ident})
		h.Write([]byte(u.Password))
		h.Write(challenge)
		ok := subtle.ConstantTimeCompare(h.Sum(nil), digest) == 1
		return authResult{
			method:        AuthCHAP,
			authenticated: ok,
		}

	default:
		if len(msChallenges) != 1 || len(msResponses) != 1 {
			return authResult{method: AuthMSCHAPv2}
		}
		authChallenge := msChallenges[0]
		resp := msResponses[0]
		if len(authChallenge) != 16 || len(resp) != 50 {
			return authResult{method: AuthMSCHAPv2}
		}
		if !hasUser {
			return authResult{method: AuthMSCHAPv2}
		}
		ident := resp[0]
		peerChallenge := resp[2:18]
		ntResp := resp[26:50]
		bareUser := []byte(userName[strings.LastIndexByte(userName, '\\')+1:])
		expected := generateNTResponse(authChallenge, peerChallenge, bareUser, []byte(u.Password))
		if subtle.ConstantTimeCompare(expected[:], ntResp) != 1 {
			return authResult{method: AuthMSCHAPv2}
		}
		authResp := generateAuthenticatorResponse([]byte(u.Password), expected[:], peerChallenge, authChallenge, bareUser)
		val := make([]byte, 1+len(authResp))
		val[0] = ident
		copy(val[1:], authResp)
		attr := VSA(VendorMicrosoft, VendorAttribute{Type: msAttrCHAP2Success, Value: val})
		return authResult{
			method:        AuthMSCHAPv2,
			authenticated: true,
			msSuccess:     &attr,
		}
	}
}

func generateNTResponse(authChallenge, peerChallenge, userName, password []byte) [24]byte {
	challenge := challengeHash(peerChallenge, authChallenge, userName)
	pwHash := ntPasswordHash(password)
	return challengeResponse(challenge, pwHash)
}

func generateAuthenticatorResponse(password, ntResponse, peerChallenge, authChallenge, userName []byte) string {
	pwHash := ntPasswordHash(password)
	pwHashHash := md4Sum(pwHash[:])

	h1 := sha1.New()
	h1.Write(pwHashHash[:])
	h1.Write(ntResponse)
	h1.Write(msMagic1)
	digest := h1.Sum(nil)

	challenge := challengeHash(peerChallenge, authChallenge, userName)
	h2 := sha1.New()
	h2.Write(digest)
	h2.Write(challenge[:])
	h2.Write(msMagic2)
	return "S=" + strings.ToUpper(hex.EncodeToString(h2.Sum(nil)))
}

func challengeHash(peerChallenge, authChallenge, userName []byte) [8]byte {
	h := sha1.New()
	h.Write(peerChallenge)
	h.Write(authChallenge)
	h.Write(userName)
	var out [8]byte
	copy(out[:], h.Sum(nil))
	return out
}

func ntPasswordHash(password []byte) [16]byte {
	u16 := utf16.Encode([]rune(string(password)))
	buf := make([]byte, len(u16)*2)
	for i, c := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], c)
	}
	return md4Sum(buf)
}

func challengeResponse(challenge [8]byte, passwordHash [16]byte) [24]byte {
	var zHash [21]byte
	copy(zHash[:16], passwordHash[:])

	var out [24]byte
	desEncrypt(out[0:8], challenge[:], zHash[0:7])
	desEncrypt(out[8:16], challenge[:], zHash[7:14])
	desEncrypt(out[16:24], challenge[:], zHash[14:21])
	return out
}

func desEncrypt(dst, clear, key7 []byte) {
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
	block.Encrypt(dst, clear)
}

func md4Sum(data []byte) [16]byte {
	bitLen := uint64(len(data)) * 8
	padLen := (56 - (len(data)+1)%64 + 64) % 64
	msg := make([]byte, len(data)+1+padLen+8)
	copy(msg, data)
	msg[len(data)] = 0x80
	binary.LittleEndian.PutUint64(msg[len(msg)-8:], bitLen)

	var (
		a uint32 = 0x67452301
		b uint32 = 0xefcdab89
		c uint32 = 0x98badcfe
		d uint32 = 0x10325476
		x [16]uint32
	)
	for off := 0; off < len(msg); off += 64 {
		for i := range 16 {
			x[i] = binary.LittleEndian.Uint32(msg[off+i*4:])
		}
		aa, bb, cc, dd := a, b, c, d

		for i := 0; i < 16; i += 4 {
			a = bits.RotateLeft32(a+((b&c)|(^b&d))+x[i], 3)
			d = bits.RotateLeft32(d+((a&b)|(^a&c))+x[i+1], 7)
			c = bits.RotateLeft32(c+((d&a)|(^d&b))+x[i+2], 11)
			b = bits.RotateLeft32(b+((c&d)|(^c&a))+x[i+3], 19)
		}
		for i := range 4 {
			a = bits.RotateLeft32(a+((b&c)|(b&d)|(c&d))+x[i]+0x5a827999, 3)
			d = bits.RotateLeft32(d+((a&b)|(a&c)|(b&c))+x[i+4]+0x5a827999, 5)
			c = bits.RotateLeft32(c+((d&a)|(d&b)|(a&b))+x[i+8]+0x5a827999, 9)
			b = bits.RotateLeft32(b+((c&d)|(c&a)|(d&a))+x[i+12]+0x5a827999, 13)
		}
		for _, i := range [4]int{0, 2, 1, 3} {
			a = bits.RotateLeft32(a+(b^c^d)+x[i]+0x6ed9eba1, 3)
			d = bits.RotateLeft32(d+(a^b^c)+x[i+8]+0x6ed9eba1, 9)
			c = bits.RotateLeft32(c+(d^a^b)+x[i+4]+0x6ed9eba1, 11)
			b = bits.RotateLeft32(b+(c^d^a)+x[i+12]+0x6ed9eba1, 15)
		}

		a += aa
		b += bb
		c += cc
		d += dd
	}

	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], a)
	binary.LittleEndian.PutUint32(out[4:8], b)
	binary.LittleEndian.PutUint32(out[8:12], c)
	binary.LittleEndian.PutUint32(out[12:16], d)
	return out
}
