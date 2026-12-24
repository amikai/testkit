package ntptest

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
)

// AuthAlgorithm identifies a symmetric key MAC algorithm for NTP packets
// (RFC 5905 §7.3, RFC 8573).
type AuthAlgorithm uint8

const (
	// AuthMD5 computes a 16-byte MD5(key || payload) digest (RFC 5905 §7.3).
	AuthMD5 AuthAlgorithm = iota + 1
	// AuthSHA1 computes a 20-byte SHA1(key || payload) digest.
	AuthSHA1
	// AuthSHA256 computes a SHA-256(key || payload) digest (truncated to 20
	// bytes in NTPv4 legacy MACs per RFC 5905 / RFC 7822, full 32 bytes in NTPv1-v3).
	AuthSHA256
	// AuthSHA512 computes a SHA-512(key || payload) digest (truncated to 20
	// bytes in NTPv4 legacy MACs per RFC 5905 / RFC 7822, full 64 bytes in NTPv1-v3).
	AuthSHA512
	// AuthAES128 computes a 16-byte AES-128-CMAC(key, payload) digest (RFC 8573).
	// Keys must be exactly 16 bytes.
	AuthAES128
	// AuthAES256 computes a 16-byte AES-256-CMAC(key, payload) digest.
	// Keys must be exactly 32 bytes.
	AuthAES256
)

// String returns the human-readable name of a.
func (a AuthAlgorithm) String() string {
	switch a {
	case AuthMD5:
		return "MD5"
	case AuthSHA1:
		return "SHA1"
	case AuthSHA256:
		return "SHA256"
	case AuthSHA512:
		return "SHA512"
	case AuthAES128:
		return "AES128-CMAC"
	case AuthAES256:
		return "AES256-CMAC"
	default:
		return fmt.Sprintf("AuthAlgorithm(%d)", uint8(a))
	}
}

// ErrInvalidAuthKey indicates an unsupported AuthAlgorithm, zero key ID, or
// invalid symmetric key length.
var ErrInvalidAuthKey = errors.New("ntptest: invalid NTP symmetric key")

type symKey struct {
	algo   AuthAlgorithm
	secret []byte
}

func validateSymKey(keyID uint32, algo AuthAlgorithm, secret []byte) error {
	if keyID == 0 {
		return fmt.Errorf("%w: keyID 0 is reserved for crypto-NAK", ErrInvalidAuthKey)
	}
	if len(secret) == 0 {
		return fmt.Errorf("%w: empty secret", ErrInvalidAuthKey)
	}
	switch algo {
	case AuthMD5, AuthSHA1, AuthSHA256, AuthSHA512:
		return nil
	case AuthAES128:
		if len(secret) != 16 {
			return fmt.Errorf("%w: AuthAES128 requires a 16-byte key, got %d", ErrInvalidAuthKey, len(secret))
		}
		return nil
	case AuthAES256:
		if len(secret) != 32 {
			return fmt.Errorf("%w: AuthAES256 requires a 32-byte key, got %d", ErrInvalidAuthKey, len(secret))
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported algorithm %v", ErrInvalidAuthKey, algo)
	}
}

func fullDigestLen(algo AuthAlgorithm) int {
	switch algo {
	case AuthMD5, AuthAES128, AuthAES256:
		return 16
	case AuthSHA1:
		return 20
	case AuthSHA256:
		return 32
	case AuthSHA512:
		return 64
	default:
		return 0
	}
}

func wireDigestLen(ntpVersion uint8, algo AuthAlgorithm) int {
	n := fullDigestLen(algo)
	if ntpVersion == 4 && n > 20 {
		return 20
	}
	return n
}

func cloneKeyTable(src map[uint32]symKey) map[uint32]symKey {
	if len(src) == 0 {
		return nil
	}
	out := maps.Clone(src)
	for id, k := range out {
		k.secret = bytes.Clone(k.secret)
		out[id] = k
	}
	return out
}

// ComputeMAC computes the full untruncated symmetric digest of payload under
// algo and key (16 bytes for MD5/AES-CMAC, 20 for SHA-1, 32 for SHA-256, 64 for
// SHA-512).
func ComputeMAC(algo AuthAlgorithm, key, payload []byte) ([]byte, error) {
	if len(key) == 0 {
		return nil, fmt.Errorf("%w: empty secret", ErrInvalidAuthKey)
	}
	switch algo {
	case AuthMD5:
		h := md5.New()
		h.Write(key)
		h.Write(payload)
		return h.Sum(nil), nil
	case AuthSHA1:
		h := sha1.New()
		h.Write(key)
		h.Write(payload)
		return h.Sum(nil), nil
	case AuthSHA256:
		h := sha256.New()
		h.Write(key)
		h.Write(payload)
		return h.Sum(nil), nil
	case AuthSHA512:
		h := sha512.New()
		h.Write(key)
		h.Write(payload)
		return h.Sum(nil), nil
	case AuthAES128:
		if len(key) != 16 {
			return nil, fmt.Errorf("%w: AuthAES128 requires a 16-byte key, got %d", ErrInvalidAuthKey, len(key))
		}
		return aesCMAC(key, payload)
	case AuthAES256:
		if len(key) != 32 {
			return nil, fmt.Errorf("%w: AuthAES256 requires a 32-byte key, got %d", ErrInvalidAuthKey, len(key))
		}
		return aesCMAC(key, payload)
	default:
		return nil, fmt.Errorf("%w: unsupported algorithm %v", ErrInvalidAuthKey, algo)
	}
}

func appendMACWithLen(pkt []byte, keyID uint32, algo AuthAlgorithm, key []byte, digestLen int) ([]byte, error) {
	if len(pkt) < HeaderSize {
		return nil, ErrPacketTooShort
	}
	if err := validateSymKey(keyID, algo, key); err != nil {
		return nil, err
	}
	full, err := ComputeMAC(algo, key, pkt)
	if err != nil {
		return nil, err
	}
	if digestLen <= 0 || digestLen > len(full) {
		ver := (pkt[0] >> 3) & 0x07
		digestLen = wireDigestLen(ver, algo)
	}
	out := make([]byte, len(pkt)+4+digestLen)
	copy(out, pkt)
	binary.BigEndian.PutUint32(out[len(pkt):len(pkt)+4], keyID)
	copy(out[len(pkt)+4:], full[:digestLen])
	return out, nil
}

// AppendMAC returns a copy of pkt with an RFC 5905 / RFC 8573 symmetric MAC
// ([4-byte big-endian keyID][digest]) appended. For NTPv4 packets, SHA-256 and
// SHA-512 digests are truncated to 20 bytes per RFC 5905 / RFC 7822.
func AppendMAC(pkt []byte, keyID uint32, algo AuthAlgorithm, key []byte) ([]byte, error) {
	return appendMACWithLen(pkt, keyID, algo, key, 0)
}

// VerifyMAC reports whether pkt ends with a valid symmetric MAC for keyID,
// algo, and key (stepping over any preceding RFC 7822 NTPv4 extension fields).
func VerifyMAC(pkt []byte, keyID uint32, algo AuthAlgorithm, key []byte) bool {
	if len(pkt) <= HeaderSize || validateSymKey(keyID, algo, key) != nil {
		return false
	}
	ver := (pkt[0] >> 3) & 0x07
	table := map[uint32]symKey{keyID: {algo: algo, secret: key}}
	mac, err := verifyIncomingMAC(pkt, ver, table, true)
	return err == nil && mac.authenticated && mac.keyID == keyID
}

func isValidMACLen(rem int) bool {
	return rem == 20 || rem == 24 || rem == 36 || rem == 68
}

// macInfo describes a verified symmetric MAC. The zero value means the packet
// carried no MAC that needed checking.
type macInfo struct {
	keyID         uint32
	authenticated bool
	digestLen     int
}

func verifyMACAt(raw []byte, off int, ver uint8, keys map[uint32]symKey) (macInfo, error) {
	rem := len(raw) - off
	candID := binary.BigEndian.Uint32(raw[off : off+4])
	k, ok := keys[candID]
	if !ok {
		return macInfo{}, fmt.Errorf("unknown symmetric key ID %d", candID)
	}
	dLen := rem - 4
	wantWire := wireDigestLen(ver, k.algo)
	wantFull := fullDigestLen(k.algo)
	if dLen != wantWire && dLen != wantFull {
		return macInfo{}, fmt.Errorf("symmetric MAC digest length %d does not match %s", dLen, k.algo)
	}
	full, err := ComputeMAC(k.algo, k.secret, raw[:off])
	if err != nil || subtle.ConstantTimeCompare(raw[off+4:], full[:dLen]) != 1 {
		return macInfo{}, fmt.Errorf("invalid symmetric MAC for key %d", candID)
	}
	return macInfo{keyID: candID, authenticated: true, digestLen: dLen}, nil
}

// verifyIncomingMAC inspects trailing bytes after the 48-byte NTP header when
// symmetric keys are configured or requireAuth is true.
func verifyIncomingMAC(raw []byte, ver uint8, keys map[uint32]symKey, requireAuth bool) (macInfo, error) {
	if len(keys) == 0 && !requireAuth {
		return macInfo{}, nil
	}
	if len(raw) == HeaderSize {
		if requireAuth {
			return macInfo{}, errors.New("missing required symmetric MAC")
		}
		return macInfo{}, nil
	}

	if ver != 4 {
		rem := len(raw) - HeaderSize
		if !isValidMACLen(rem) {
			return macInfo{}, fmt.Errorf("malformed symmetric MAC length %d", rem)
		}
		return verifyMACAt(raw, HeaderSize, ver, keys)
	}

	// For NTPv4, step over zero or more RFC 7822 extension fields (each >= 16
	// bytes and 4-byte aligned; a final unauthenticated EF without a trailing
	// MAC must be >= 28 bytes per RFC 7822 §5.2.2) while checking at each
	// boundary for a trailing 36/68-byte untruncated SHA-2 MAC (e.g. chrony).
	off := HeaderSize
	for len(raw)-off > 24 {
		rem := len(raw) - off
		var macErr error
		matchedKeyLen := false
		if rem == 36 || rem == 68 {
			candID := binary.BigEndian.Uint32(raw[off : off+4])
			if k, ok := keys[candID]; ok {
				dLen := rem - 4
				if dLen == wireDigestLen(ver, k.algo) || dLen == fullDigestLen(k.algo) {
					matchedKeyLen = true
				}
			}
			mac, err := verifyMACAt(raw, off, ver, keys)
			if err == nil {
				return mac, nil
			}
			macErr = err
		}

		efLen := int(binary.BigEndian.Uint16(raw[off+2 : off+4]))
		if efLen < 16 || efLen%4 != 0 || off+efLen > len(raw) ||
			(off+efLen == len(raw) && (efLen < 28 || matchedKeyLen)) {
			if macErr != nil {
				return macInfo{}, macErr
			}
			return macInfo{}, fmt.Errorf("malformed NTPv4 extension field or MAC (trailing=%d)", len(raw)-HeaderSize)
		}
		off += efLen
	}

	rem := len(raw) - off
	if rem == 0 {
		if requireAuth {
			return macInfo{}, errors.New("missing required symmetric MAC")
		}
		return macInfo{}, nil
	}
	if rem != 20 && rem != 24 {
		return macInfo{}, fmt.Errorf("malformed symmetric MAC length %d", rem)
	}
	return verifyMACAt(raw, off, ver, keys)
}

// aesCMAC implements RFC 4493 AES-CMAC (128-bit tag) for 16- or 32-byte keys.
func aesCMAC(key, msg []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	var zero, l, k1, k2 [16]byte
	block.Encrypt(l[:], zero[:])
	cmacDouble(&k1, &l)
	cmacDouble(&k2, &k1)

	var tag, buf [16]byte
	for len(msg) > 16 {
		for i := range 16 {
			tag[i] ^= msg[i]
		}
		block.Encrypt(tag[:], tag[:])
		msg = msg[16:]
	}

	if len(msg) == 16 {
		for i := range 16 {
			buf[i] = msg[i] ^ k1[i]
		}
	} else {
		copy(buf[:], msg)
		buf[len(msg)] = 0x80
		for i := range 16 {
			buf[i] ^= k2[i]
		}
	}
	for i := range 16 {
		tag[i] ^= buf[i]
	}
	block.Encrypt(tag[:], tag[:])
	return bytes.Clone(tag[:]), nil
}

func cmacDouble(dst, src *[16]byte) {
	const rb = 0x87
	s0 := binary.BigEndian.Uint64(src[0:8])
	s1 := binary.BigEndian.Uint64(src[8:16])
	carry := int(s0 >> 63)
	d0 := (s0 << 1) | (s1 >> 63)
	d1 := (s1 << 1) ^ uint64(subtle.ConstantTimeSelect(carry, rb, 0))
	binary.BigEndian.PutUint64(dst[0:8], d0)
	binary.BigEndian.PutUint64(dst[8:16], d1)
}
