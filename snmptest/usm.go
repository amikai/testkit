package snmptest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync/atomic"

	"github.com/amikai/testkit/internal/lock"
)

// AuthProtocol identifies an SNMPv3 USM authentication protocol (RFC 3414, RFC 7860).
type AuthProtocol uint8

const (
	AuthNone AuthProtocol = iota
	AuthMD5
	AuthSHA1
	AuthSHA224
	AuthSHA256
	AuthSHA384
	AuthSHA512
)

// String returns the human-readable name of p.
func (p AuthProtocol) String() string {
	switch p {
	case AuthNone:
		return "none"
	case AuthMD5:
		return "MD5"
	case AuthSHA1:
		return "SHA1"
	case AuthSHA224:
		return "SHA224"
	case AuthSHA256:
		return "SHA256"
	case AuthSHA384:
		return "SHA384"
	case AuthSHA512:
		return "SHA512"
	default:
		return fmt.Sprintf("AuthProtocol(%d)", uint8(p))
	}
}

// PrivProtocol identifies an SNMPv3 USM privacy protocol (RFC 3414, RFC 3826,
// draft-blumenthal-aes-usm-04, and Cisco/Reeder draft-reeder-snmpv3-usm-3desede-00).
type PrivProtocol uint8

const (
	PrivNone PrivProtocol = iota
	PrivDES
	PrivAES128
	// PrivAES192 is CFB128-AES-192 using Blumenthal localized key extension.
	PrivAES192
	// PrivAES256 is CFB128-AES-256 using Blumenthal localized key extension.
	PrivAES256
	// PrivAES192C is CFB128-AES-192 using Reeder/Cisco localized key chaining.
	PrivAES192C
	// PrivAES256C is CFB128-AES-256 using Reeder/Cisco localized key chaining.
	PrivAES256C
)

// String returns the human-readable name of p.
func (p PrivProtocol) String() string {
	switch p {
	case PrivNone:
		return "none"
	case PrivDES:
		return "DES"
	case PrivAES128:
		return "AES128"
	case PrivAES192:
		return "AES192"
	case PrivAES256:
		return "AES256"
	case PrivAES192C:
		return "AES192C"
	case PrivAES256C:
		return "AES256C"
	default:
		return fmt.Sprintf("PrivProtocol(%d)", uint8(p))
	}
}

func privKeyLen(priv PrivProtocol) (int, error) {
	switch priv {
	case PrivDES, PrivAES128:
		return 16, nil
	case PrivAES192, PrivAES192C:
		return 24, nil
	case PrivAES256, PrivAES256C:
		return 32, nil
	default:
		return 0, ErrUnsupportedSecurityLevel
	}
}

var (
	// ErrInvalidUser indicates an invalid V3User configuration.
	ErrInvalidUser = errors.New("snmptest: invalid SNMPv3 user")
	// ErrUnknownUserName indicates an unrecognized SNMPv3 USM user name.
	ErrUnknownUserName = errors.New("snmptest: unknown SNMPv3 user name")
	// ErrUnsupportedSecurityLevel indicates an invalid or disallowed SNMPv3 security level.
	ErrUnsupportedSecurityLevel = errors.New("snmptest: unsupported SNMPv3 security level")
	// ErrAuthenticationFailure indicates an SNMPv3 USM HMAC verification failure.
	ErrAuthenticationFailure = errors.New("snmptest: SNMPv3 authentication failure")
	// ErrNotInTimeWindow indicates an authentic SNMPv3 message whose engine boots
	// or engine time are too old (RFC 3414 section 3.2 step 7).
	ErrNotInTimeWindow = errors.New("snmptest: SNMPv3 message not in time window")
	// ErrDecryptionFailure indicates an SNMPv3 USM decryption or ScopedPDU decode failure.
	ErrDecryptionFailure = errors.New("snmptest: SNMPv3 decryption failure")
)

// V3User configures an SNMPv3 USM user for authentication and privacy.
type V3User struct {
	Name         string
	AuthProtocol AuthProtocol
	AuthPass     string
	PrivProtocol PrivProtocol
	PrivPass     string
	EngineID     []byte
}

// SecurityLevel returns the RFC 3412 security level derived from u's protocols.
func (u V3User) SecurityLevel() SecurityLevel {
	if u.AuthProtocol == AuthNone {
		return SecNoAuthNoPriv
	}
	if u.PrivProtocol == PrivNone {
		return SecAuthNoPriv
	}
	return SecAuthPriv
}

// Validate verifies that u satisfies RFC 3414 USM constraints.
func (u V3User) Validate() error {
	if u.Name == "" {
		return fmt.Errorf("%w: empty user name", ErrInvalidUser)
	}
	if u.AuthProtocol > AuthSHA512 {
		return fmt.Errorf("%w: unsupported auth protocol %v", ErrInvalidUser, u.AuthProtocol)
	}
	if u.PrivProtocol > PrivAES256C {
		return fmt.Errorf("%w: unsupported priv protocol %v", ErrInvalidUser, u.PrivProtocol)
	}
	if u.PrivProtocol != PrivNone && u.AuthProtocol == AuthNone {
		return fmt.Errorf("%w: privacy requires authentication", ErrInvalidUser)
	}
	if u.AuthProtocol != AuthNone && u.AuthPass == "" {
		return fmt.Errorf("%w: auth passphrase is required for %s", ErrInvalidUser, u.AuthProtocol)
	}
	if u.PrivProtocol != PrivNone && u.PrivPass == "" {
		return fmt.Errorf("%w: priv passphrase is required for %s", ErrInvalidUser, u.PrivProtocol)
	}
	return nil
}

// Clone returns an independent copy of u.
func (u V3User) Clone() V3User {
	out := u
	out.EngineID = bytes.Clone(u.EngineID)
	return out
}

func authHashFunc(proto AuthProtocol) (func() hash.Hash, error) {
	switch proto {
	case AuthMD5:
		return md5.New, nil
	case AuthSHA1:
		return sha1.New, nil
	case AuthSHA224:
		return sha256.New224, nil
	case AuthSHA256:
		return sha256.New, nil
	case AuthSHA384:
		return sha512.New384, nil
	case AuthSHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("snmptest: unsupported auth protocol %v", proto)
	}
}

func authDigestLen(proto AuthProtocol) int {
	switch proto {
	case AuthMD5, AuthSHA1:
		return 12
	case AuthSHA224:
		return 16
	case AuthSHA256:
		return 24
	case AuthSHA384:
		return 32
	case AuthSHA512:
		return 48
	default:
		return 0
	}
}

const (
	usmPasswordExpandLen = 1 << 20
	usmPasswordBlockLen  = 1 << 14
)

func passwordToKey(proto AuthProtocol, password string) ([]byte, error) {
	if password == "" {
		return nil, errors.New("snmptest: empty USM passphrase")
	}
	newHash, err := authHashFunc(proto)
	if err != nil {
		return nil, err
	}
	h := newHash()
	// Whole repeats of the password, so writing the block again continues the
	// repetition. Large writes matter: hashing 1 MiB in small pieces takes most
	// of a second under -race -cover.
	block := bytes.Repeat([]byte(password), usmPasswordBlockLen/len(password)+1)
	for left := usmPasswordExpandLen; left > 0; left -= len(block) {
		h.Write(block[:min(left, len(block))])
	}
	return h.Sum(nil), nil
}

func localizeKey(proto AuthProtocol, ku []byte, engineID []byte) ([]byte, error) {
	newHash, err := authHashFunc(proto)
	if err != nil {
		return nil, err
	}
	h := newHash()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil), nil
}

type kuCacheKey struct {
	proto AuthProtocol
	pass  string
}

type kulCacheKey struct {
	proto    AuthProtocol
	pass     string
	engineID string
}

type privCacheKey struct {
	authProto AuthProtocol
	privProto PrivProtocol
	pass      string
	engineID  string
}

type usmProcessor struct {
	mu        lock.RWMutex
	kuCache   map[kuCacheKey][]byte
	kulCache  map[kulCacheKey][]byte
	privCache map[privCacheKey][]byte
	salt      atomic.Uint64
}

func newUSMProcessorWithSeed(seed uint64) *usmProcessor {
	p := &usmProcessor{
		kuCache:   make(map[kuCacheKey][]byte),
		kulCache:  make(map[kulCacheKey][]byte),
		privCache: make(map[privCacheKey][]byte),
	}
	p.salt.Store(seed)
	return p
}

func (p *usmProcessor) localizedKey(proto AuthProtocol, pass string, engineID []byte) ([]byte, error) {
	kulKey := kulCacheKey{proto: proto, pass: pass, engineID: string(engineID)}
	p.mu.RLock()
	if kul, ok := p.kulCache[kulKey]; ok {
		p.mu.RUnlock()
		return kul, nil
	}
	ku, hasKu := p.kuCache[kuCacheKey{proto: proto, pass: pass}]
	p.mu.RUnlock()

	if !hasKu {
		var err error
		ku, err = passwordToKey(proto, pass)
		if err != nil {
			return nil, err
		}
	}
	kul, err := localizeKey(proto, ku, engineID)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	if !hasKu {
		p.kuCache[kuCacheKey{proto: proto, pass: pass}] = ku
	}
	p.kulCache[kulKey] = kul
	p.mu.Unlock()
	return kul, nil
}

func extendPrivKeyBlumenthal(authProto AuthProtocol, baseKul []byte, minLen int) ([]byte, error) {
	if len(baseKul) >= minLen {
		return bytes.Clone(baseKul), nil
	}
	newHash, err := authHashFunc(authProto)
	if err != nil {
		return nil, err
	}
	ext := bytes.Clone(baseKul)
	for len(ext) < minLen {
		h := newHash()
		h.Write(ext)
		ext = append(ext, h.Sum(nil)...)
	}
	return ext, nil
}

func extendPrivKeyReeder(authProto AuthProtocol, baseKul, engineID []byte, minLen int) ([]byte, error) {
	if len(baseKul) >= minLen {
		return bytes.Clone(baseKul), nil
	}
	ext := bytes.Clone(baseKul)
	prev := baseKul
	for len(ext) < minLen {
		ku, err := passwordToKey(authProto, string(prev))
		if err != nil {
			return nil, err
		}
		next, err := localizeKey(authProto, ku, engineID)
		if err != nil {
			return nil, err
		}
		ext = append(ext, next...)
		prev = next
	}
	return ext, nil
}

func (p *usmProcessor) localizedPrivKey(authProto AuthProtocol, privProto PrivProtocol, pass string, engineID []byte) ([]byte, error) {
	keyLen, err := privKeyLen(privProto)
	if err != nil {
		return nil, err
	}
	baseKul, err := p.localizedKey(authProto, pass, engineID)
	if err != nil {
		return nil, err
	}
	if len(baseKul) >= keyLen {
		return baseKul[:keyLen], nil
	}

	pKey := privCacheKey{
		authProto: authProto,
		privProto: privProto,
		pass:      pass,
		engineID:  string(engineID),
	}
	p.mu.RLock()
	if cached, ok := p.privCache[pKey]; ok {
		p.mu.RUnlock()
		return cached, nil
	}
	p.mu.RUnlock()

	var ext []byte
	switch privProto {
	case PrivAES192, PrivAES256:
		ext, err = extendPrivKeyBlumenthal(authProto, baseKul, keyLen)
	case PrivAES192C, PrivAES256C:
		ext, err = extendPrivKeyReeder(authProto, baseKul, engineID, keyLen)
	default:
		return nil, ErrUnsupportedSecurityLevel
	}
	if err != nil {
		return nil, err
	}
	derived := bytes.Clone(ext[:keyLen])

	p.mu.Lock()
	p.privCache[pKey] = derived
	p.mu.Unlock()
	return derived, nil
}

func (p *usmProcessor) nextPrivParams(priv PrivProtocol, engineBoots int32) []byte {
	s := p.salt.Add(1)
	out := make([]byte, 8)
	switch priv {
	case PrivDES:
		binary.BigEndian.PutUint32(out[0:4], uint32(engineBoots))
		binary.BigEndian.PutUint32(out[4:8], uint32(s))
	default:
		binary.BigEndian.PutUint64(out, s)
	}
	return out
}

var zeroAuthBytes [48]byte

func computeUSMMAC(proto AuthProtocol, authKul []byte, msg []byte, authOffset, authLen int) ([]byte, error) {
	newHash, err := authHashFunc(proto)
	if err != nil {
		return nil, err
	}
	digestLen := authDigestLen(proto)
	if authLen != digestLen || authOffset < 0 || authOffset+authLen > len(msg) {
		return nil, ErrAuthenticationFailure
	}
	mac := hmac.New(newHash, authKul)
	mac.Write(msg[:authOffset])
	mac.Write(zeroAuthBytes[:authLen])
	mac.Write(msg[authOffset+authLen:])
	return mac.Sum(nil)[:digestLen], nil
}

func encryptDES(privKul []byte, salt []byte, plaintext []byte) ([]byte, error) {
	if len(privKul) < 16 {
		return nil, fmt.Errorf("%w: DES key too short", ErrDecryptionFailure)
	}
	if len(salt) != 8 {
		return nil, fmt.Errorf("%w: DES privParams must be 8 bytes", ErrDecryptionFailure)
	}
	block, err := des.NewCipher(privKul[:8])
	if err != nil {
		return nil, err
	}
	var iv [8]byte
	for i := range iv {
		iv[i] = privKul[8+i] ^ salt[i]
	}

	paddedLen := len(plaintext)
	if paddedLen == 0 {
		paddedLen = des.BlockSize
	} else if rem := paddedLen % des.BlockSize; rem != 0 {
		paddedLen += des.BlockSize - rem
	}
	padded := make([]byte, paddedLen)
	copy(padded, plaintext)

	ciphertext := make([]byte, paddedLen)
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(ciphertext, padded)
	return ciphertext, nil
}

func decryptDES(privKul []byte, salt []byte, ciphertext []byte) ([]byte, error) {
	if len(privKul) < 16 {
		return nil, fmt.Errorf("%w: DES key too short", ErrDecryptionFailure)
	}
	if len(salt) != 8 {
		return nil, fmt.Errorf("%w: DES privParams must be 8 bytes", ErrDecryptionFailure)
	}
	if len(ciphertext) == 0 || len(ciphertext)%des.BlockSize != 0 {
		return nil, fmt.Errorf("%w: DES ciphertext length %d is not a positive multiple of 8", ErrDecryptionFailure, len(ciphertext))
	}
	block, err := des.NewCipher(privKul[:8])
	if err != nil {
		return nil, err
	}
	var iv [8]byte
	for i := range iv {
		iv[i] = privKul[8+i] ^ salt[i]
	}
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(plaintext, ciphertext)
	return plaintext, nil
}

func aesCFB128IV(engineBoots, engineTime int32, salt []byte) [16]byte {
	var iv [16]byte
	binary.BigEndian.PutUint32(iv[0:4], uint32(engineBoots))
	binary.BigEndian.PutUint32(iv[4:8], uint32(engineTime))
	copy(iv[8:16], salt)
	return iv
}

func encryptAES(privKey []byte, keyLen int, engineBoots, engineTime int32, salt []byte, plaintext []byte) ([]byte, error) {
	if len(privKey) < keyLen {
		return nil, fmt.Errorf("%w: AES-%d key too short", ErrDecryptionFailure, keyLen*8)
	}
	if len(salt) != 8 {
		return nil, fmt.Errorf("%w: AES privParams must be 8 bytes", ErrDecryptionFailure)
	}
	block, err := aes.NewCipher(privKey[:keyLen])
	if err != nil {
		return nil, err
	}
	iv := aesCFB128IV(engineBoots, engineTime, salt)
	out := make([]byte, len(plaintext))
	cfb128Crypt(block, iv[:], out, plaintext, false)
	return out, nil
}

func decryptAES(privKey []byte, keyLen int, engineBoots, engineTime int32, salt []byte, ciphertext []byte) ([]byte, error) {
	if len(privKey) < keyLen {
		return nil, fmt.Errorf("%w: AES-%d key too short", ErrDecryptionFailure, keyLen*8)
	}
	if len(salt) != 8 {
		return nil, fmt.Errorf("%w: AES privParams must be 8 bytes", ErrDecryptionFailure)
	}
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("%w: empty AES ciphertext", ErrDecryptionFailure)
	}
	block, err := aes.NewCipher(privKey[:keyLen])
	if err != nil {
		return nil, err
	}
	iv := aesCFB128IV(engineBoots, engineTime, salt)
	out := make([]byte, len(ciphertext))
	cfb128Crypt(block, iv[:], out, ciphertext, true)
	return out, nil
}

func encryptAES128(privKul []byte, engineBoots, engineTime int32, salt []byte, plaintext []byte) ([]byte, error) {
	return encryptAES(privKul, 16, engineBoots, engineTime, salt, plaintext)
}

func (p *usmProcessor) encryptScopedPDU(user V3User, engineID []byte, engineBoots, engineTime int32, privParams, scopedPDU []byte) ([]byte, error) {
	keyLen, err := privKeyLen(user.PrivProtocol)
	if err != nil {
		return nil, err
	}
	privKey, err := p.localizedPrivKey(user.AuthProtocol, user.PrivProtocol, user.PrivPass, engineID)
	if err != nil {
		return nil, err
	}
	switch user.PrivProtocol {
	case PrivDES:
		return encryptDES(privKey, privParams, scopedPDU)
	case PrivAES128, PrivAES192, PrivAES256, PrivAES192C, PrivAES256C:
		return encryptAES(privKey, keyLen, engineBoots, engineTime, privParams, scopedPDU)
	default:
		return nil, ErrUnsupportedSecurityLevel
	}
}

func (p *usmProcessor) decryptScopedPDU(user V3User, engineID []byte, engineBoots, engineTime int32, privParams, ciphertext []byte) ([]byte, error) {
	keyLen, err := privKeyLen(user.PrivProtocol)
	if err != nil {
		return nil, err
	}
	privKey, err := p.localizedPrivKey(user.AuthProtocol, user.PrivProtocol, user.PrivPass, engineID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptionFailure, err)
	}
	switch user.PrivProtocol {
	case PrivDES:
		return decryptDES(privKey, privParams, ciphertext)
	case PrivAES128, PrivAES192, PrivAES256, PrivAES192C, PrivAES256C:
		return decryptAES(privKey, keyLen, engineBoots, engineTime, privParams, ciphertext)
	default:
		return nil, ErrUnsupportedSecurityLevel
	}
}

func cfb128Crypt(block cipher.Block, iv []byte, dst, src []byte, decrypt bool) {
	var feedback, keystream, next [16]byte
	copy(feedback[:], iv)
	for off := 0; off < len(src); off += 16 {
		block.Encrypt(keystream[:], feedback[:])
		n := min(16, len(src)-off)
		if decrypt {
			copy(next[:n], src[off:off+n])
		}
		for i := 0; i < n; i++ {
			dst[off+i] = src[off+i] ^ keystream[i]
		}
		if decrypt {
			copy(feedback[:n], next[:n])
		} else {
			copy(feedback[:n], dst[off:off+n])
		}
	}
}

type v3UserLookup func(userName string, engineID []byte) (V3User, bool)

func (p *usmProcessor) decodeV3Message(raw []byte, lookup v3UserLookup) (Packet, error) {
	pkt, _, err := p.decodeV3MessageWithUser(raw, lookup, false)
	return pkt, err
}

func (p *usmProcessor) decodeV3MessageWithUser(raw []byte, lookup v3UserLookup, requireUserPriv bool) (Packet, *V3User, error) {
	parsed, err := parseV3Raw(raw)
	if err != nil {
		return Packet{}, nil, err
	}
	h := parsed.header
	auth := h.Flags&v3FlagAuth != 0
	priv := h.Flags&v3FlagPriv != 0

	if priv && !auth {
		return Packet{}, nil, ErrUnsupportedSecurityLevel
	}

	if !auth && !priv {
		if parsed.encrypted {
			return Packet{}, nil, ErrDecryptionFailure
		}
		var matched *V3User
		if lookup != nil && h.UserName != "" {
			user, ok := lookup(h.UserName, h.EngineID)
			if !ok {
				return Packet{}, nil, ErrUnknownUserName
			}
			if user.AuthProtocol != AuthNone {
				return Packet{}, nil, ErrUnsupportedSecurityLevel
			}
			u := user
			matched = &u
		}
		ctxEngineID, ctxName, pkt, err := unmarshalScopedPDU(parsed.msgDataTLV, false)
		if err != nil {
			return Packet{}, nil, err
		}
		h.ContextEngineID = ctxEngineID
		h.ContextName = ctxName
		pkt.Version = Version3
		pkt.V3 = h
		return pkt, matched, nil
	}

	if lookup == nil {
		return Packet{}, nil, ErrUnknownUserName
	}
	user, ok := lookup(h.UserName, h.EngineID)
	if !ok {
		return Packet{}, nil, ErrUnknownUserName
	}
	if err := user.Validate(); err != nil {
		return Packet{}, nil, err
	}
	if user.AuthProtocol == AuthNone {
		return Packet{}, nil, ErrUnsupportedSecurityLevel
	}
	if priv && user.PrivProtocol == PrivNone {
		return Packet{}, nil, ErrUnsupportedSecurityLevel
	}
	if requireUserPriv && !priv && user.PrivProtocol != PrivNone {
		return Packet{}, nil, ErrUnsupportedSecurityLevel
	}
	if len(h.EngineID) == 0 {
		return Packet{}, nil, ErrAuthenticationFailure
	}

	authKul, err := p.localizedKey(user.AuthProtocol, user.AuthPass, h.EngineID)
	if err != nil {
		return Packet{}, nil, err
	}
	expectedMAC, err := computeUSMMAC(user.AuthProtocol, authKul, raw, parsed.authOffset, parsed.authLen)
	if err != nil {
		return Packet{}, nil, err
	}
	if subtle.ConstantTimeCompare(h.AuthParams, expectedMAC) != 1 {
		return Packet{}, nil, ErrAuthenticationFailure
	}

	var scopedBytes []byte
	if priv {
		if !parsed.encrypted {
			return Packet{}, nil, ErrDecryptionFailure
		}
		scopedBytes, err = p.decryptScopedPDU(user, h.EngineID, h.EngineBoots, h.EngineTime, h.PrivParams, parsed.msgDataContent)
		if err != nil {
			return Packet{}, nil, err
		}
	} else {
		if parsed.encrypted {
			return Packet{}, nil, ErrDecryptionFailure
		}
		scopedBytes = parsed.msgDataTLV
	}

	ctxEngineID, ctxName, pkt, err := unmarshalScopedPDU(scopedBytes, priv)
	if err != nil {
		if priv {
			return Packet{}, nil, fmt.Errorf("%w: %v", ErrDecryptionFailure, err)
		}
		return Packet{}, nil, err
	}
	h.ContextEngineID = ctxEngineID
	h.ContextName = ctxName
	pkt.Version = Version3
	pkt.V3 = h
	u := user
	return pkt, &u, nil
}

func (p *usmProcessor) encodeV3Message(pkt Packet, user *V3User) ([]byte, error) {
	if pkt.V3 == nil {
		return nil, errors.New("snmptest: SNMPv3 packet requires non-nil V3 header")
	}
	h := pkt.V3.Clone()

	auth := h.Flags&v3FlagAuth != 0
	priv := h.Flags&v3FlagPriv != 0
	if priv && !auth {
		return nil, ErrUnsupportedSecurityLevel
	}

	if user != nil {
		if err := user.Validate(); err != nil {
			return nil, err
		}
		if h.UserName == "" {
			h.UserName = user.Name
		}
		if len(h.EngineID) == 0 && len(user.EngineID) > 0 {
			h.EngineID = bytes.Clone(user.EngineID)
		}
		if !auth && !priv {
			if user.AuthProtocol != AuthNone {
				auth = true
				h.Flags |= v3FlagAuth
			}
			if user.PrivProtocol != PrivNone {
				priv = true
				h.Flags |= v3FlagPriv
			}
		}
		if auth && user.AuthProtocol == AuthNone {
			return nil, ErrUnsupportedSecurityLevel
		}
		if priv && user.PrivProtocol == PrivNone {
			return nil, ErrUnsupportedSecurityLevel
		}
	} else if auth || priv {
		return nil, ErrUnknownUserName
	}

	scopedPDU, err := marshalScopedPDU(h.ContextEngineID, h.ContextName, pkt)
	if err != nil {
		return nil, err
	}

	var msgDataTLV []byte
	if priv {
		if len(h.EngineID) == 0 {
			return nil, errors.New("snmptest: SNMPv3 encryption requires non-empty EngineID")
		}
		if len(h.PrivParams) == 0 {
			h.PrivParams = p.nextPrivParams(user.PrivProtocol, h.EngineBoots)
		} else if len(h.PrivParams) != 8 {
			return nil, fmt.Errorf("snmptest: PrivParams must be 8 bytes, got %d", len(h.PrivParams))
		}
		ciphertext, err := p.encryptScopedPDU(*user, h.EngineID, h.EngineBoots, h.EngineTime, h.PrivParams, scopedPDU)
		if err != nil {
			return nil, err
		}
		msgDataTLV = appendBEROctetString(nil, berTagOctetString, ciphertext)
	} else {
		h.PrivParams = nil
		msgDataTLV = scopedPDU
	}

	if auth {
		if len(h.EngineID) == 0 {
			return nil, errors.New("snmptest: SNMPv3 authentication requires non-empty EngineID")
		}
		h.AuthParams = make([]byte, authDigestLen(user.AuthProtocol))
	} else {
		h.AuthParams = nil
	}

	raw, authOffset, authLen, err := marshalV3Envelope(h, msgDataTLV)
	if err != nil {
		return nil, err
	}

	if auth {
		authKul, err := p.localizedKey(user.AuthProtocol, user.AuthPass, h.EngineID)
		if err != nil {
			return nil, err
		}
		digest, err := computeUSMMAC(user.AuthProtocol, authKul, raw, authOffset, authLen)
		if err != nil {
			return nil, err
		}
		copy(raw[authOffset:authOffset+authLen], digest)
	}
	return raw, nil
}
