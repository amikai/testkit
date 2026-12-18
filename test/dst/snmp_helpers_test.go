package dst_test

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"github.com/amikai/testkit/snmptest"
)

const (
	dstV3FlagAuth       byte = 0x01
	dstV3FlagPriv       byte = 0x02
	dstV3FlagReportable byte = 0x04
	dstSHA256MACLen          = 24
)

var (
	oidReportUnknownEngine = snmptest.MustParseOID("1.3.6.1.6.3.15.1.1.4.0")
	oidReportNotInTimeWin  = snmptest.MustParseOID("1.3.6.1.6.3.15.1.1.2.0")
)

var (
	usmKuMu    sync.Mutex
	usmKuCache = make(map[string][]byte)
)

func deriveSHA256Ku(pass string) []byte {
	usmKuMu.Lock()
	if ku, ok := usmKuCache[pass]; ok {
		usmKuMu.Unlock()
		return ku
	}
	usmKuMu.Unlock()

	h := sha256.New()
	pw := []byte(pass)
	var buf [64]byte
	idx := 0
	for total := 0; total < 1<<20; total += len(buf) {
		for i := range buf {
			buf[i] = pw[idx]
			idx++
			if idx == len(pw) {
				idx = 0
			}
		}
		h.Write(buf[:])
	}
	ku := h.Sum(nil)

	usmKuMu.Lock()
	usmKuCache[pass] = ku
	usmKuMu.Unlock()
	return ku
}

func localizeSHA256Key(pass string, engineID []byte) []byte {
	ku := deriveSHA256Ku(pass)
	h := sha256.New()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil)
}

func aes128CFB128(key16 []byte, boots, engTime int32, salt []byte, src []byte, decrypt bool) ([]byte, error) {
	if len(salt) != 8 {
		return nil, fmt.Errorf("invalid AES salt len %d", len(salt))
	}
	block, err := aes.NewCipher(key16[:16])
	if err != nil {
		return nil, err
	}
	var iv [16]byte
	binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
	binary.BigEndian.PutUint32(iv[4:8], uint32(engTime))
	copy(iv[8:16], salt)

	out := make([]byte, len(src))
	var feedback, keystream, next [16]byte
	copy(feedback[:], iv[:])
	for off := 0; off < len(src); off += 16 {
		block.Encrypt(keystream[:], feedback[:])
		n := min(16, len(src)-off)
		if decrypt {
			copy(next[:n], src[off:off+n])
		}
		for i := range n {
			out[off+i] = src[off+i] ^ keystream[i]
		}
		if decrypt {
			copy(feedback[:n], next[:n])
		} else {
			copy(feedback[:n], out[off:off+n])
		}
	}
	return out, nil
}

// encodeDeterministicV3 encodes an SNMPv3 packet (discovery, SecAuthNoPriv, or
// SecAuthPriv with AuthSHA256 + PrivAES128) using caller-supplied salt for full
// wire determinism.
func encodeDeterministicV3(pkt snmptest.Packet, user *snmptest.V3User, saltUint uint64) ([]byte, error) {
	pkt = pkt.Clone()
	pkt.Version = snmptest.Version3
	if pkt.V3 == nil {
		return nil, errors.New("nil V3 header")
	}
	auth := pkt.V3.Flags&dstV3FlagAuth != 0
	priv := pkt.V3.Flags&dstV3FlagPriv != 0

	if !auth && !priv {
		pkt.V3.AuthParams = nil
		pkt.V3.PrivParams = nil
		return snmptest.MarshalPacket(pkt)
	}
	if user == nil || len(pkt.V3.EngineID) == 0 {
		return nil, errors.New("authenticated v3 requires user and engineID")
	}

	// Build unique marker for AuthParams so we can locate its exact offset in BER.
	marker := make([]byte, dstSHA256MACLen)
	for i := range marker {
		marker[i] = byte(0xA0 + i)
	}
	pkt.V3.AuthParams = marker

	var raw []byte
	if !priv {
		pkt.V3.PrivParams = nil
		var err error
		raw, err = snmptest.MarshalPacket(pkt)
		if err != nil {
			return nil, err
		}
	} else {
		var salt [8]byte
		binary.BigEndian.PutUint64(salt[:], saltUint)
		pkt.V3.PrivParams = salt[:]

		// Marshal unencrypted first to extract ScopedPDU TLV cleanly.
		plainClone := pkt.Clone()
		plainClone.V3.Flags &^= dstV3FlagPriv
		plainWire, err := snmptest.MarshalPacket(plainClone)
		if err != nil {
			return nil, err
		}
		scopedTLV, msgPrefix, err := splitV3MsgData(plainWire)
		if err != nil {
			return nil, err
		}
		privKul := localizeSHA256Key(user.PrivPass, pkt.V3.EngineID)
		ciphertext, err := aes128CFB128(privKul, pkt.V3.EngineBoots, pkt.V3.EngineTime, salt[:], scopedTLV, false)
		if err != nil {
			return nil, err
		}
		encMsgData := appendBEROctetTLV(ciphertext)
		// Rebuild outer sequence with original Flags (including Priv) and encrypted msgData.
		raw, err = rebuildOuterSequenceWithFlagsAndData(msgPrefix, pkt.V3.Flags, encMsgData)
		if err != nil {
			return nil, err
		}
	}

	authOff := bytes.Index(raw, marker)
	if authOff < 0 {
		return nil, errors.New("failed to locate USM AuthParams marker")
	}
	clear(raw[authOff : authOff+dstSHA256MACLen])
	authKul := localizeSHA256Key(user.AuthPass, pkt.V3.EngineID)
	mac := hmac.New(sha256.New, authKul)
	mac.Write(raw)
	copy(raw[authOff:authOff+dstSHA256MACLen], mac.Sum(nil)[:dstSHA256MACLen])
	return raw, nil
}

// decodeAndVerifyV3 decodes and authenticates/decrypts an SNMPv3 response or
// Report PDU using AuthSHA256 and optional PrivAES128.
func decodeAndVerifyV3(raw []byte, user *snmptest.V3User) (snmptest.Packet, error) {
	pkt, err := snmptest.UnmarshalPacket(raw)
	if err == nil {
		if pkt.Version != snmptest.Version3 || pkt.V3 == nil {
			return snmptest.Packet{}, errors.New("not an SNMPv3 packet")
		}
		if pkt.V3.Flags&dstV3FlagAuth != 0 {
			if err := verifyV3HMAC(raw, pkt.V3, user); err != nil {
				return snmptest.Packet{}, err
			}
		}
		return pkt, nil
	}
	if !errors.Is(err, snmptest.ErrEncryptedPDU) {
		return snmptest.Packet{}, err
	}
	if user == nil {
		return snmptest.Packet{}, errors.New("encrypted v3 PDU without user")
	}

	// Encrypted v3 message: split outer envelope, verify HMAC, decrypt ScopedPDU,
	// then graft plaintext ScopedPDU back so snmptest.UnmarshalPacket parses it.
	encDataTLV, prefix, flags, boots, engTime, engineID, authParams, privParams, err := parseEncryptedV3Envelope(raw)
	if err != nil {
		return snmptest.Packet{}, err
	}
	if flags&dstV3FlagAuth == 0 || flags&dstV3FlagPriv == 0 {
		return snmptest.Packet{}, errors.New("invalid flags on encrypted v3 message")
	}
	if err := verifyRawHMACBytes(raw, authParams, engineID, user.AuthPass); err != nil {
		return snmptest.Packet{}, err
	}
	_, ciphertext, err := readSingleBERTLV(encDataTLV)
	if err != nil || len(ciphertext) == 0 {
		return snmptest.Packet{}, errors.New("invalid encrypted msgData TLV")
	}
	privKul := localizeSHA256Key(user.PrivPass, engineID)
	scopedPlain, err := aes128CFB128(privKul, boots, engTime, privParams, ciphertext, true)
	if err != nil {
		return snmptest.Packet{}, err
	}
	rebuilt := appendBERTLV(0x30, append(bytes.Clone(prefix), scopedPlain...))
	decoded, err := snmptest.UnmarshalPacket(rebuilt)
	if err != nil {
		return snmptest.Packet{}, err
	}
	decoded.V3.Flags = flags
	return decoded, nil
}

func verifyV3HMAC(raw []byte, h *snmptest.V3Header, user *snmptest.V3User) error {
	if user == nil {
		return errors.New("missing user for authenticated v3 packet")
	}
	return verifyRawHMACBytes(raw, h.AuthParams, h.EngineID, user.AuthPass)
}

func verifyRawHMACBytes(raw, authParams, engineID []byte, authPass string) error {
	if len(authParams) != dstSHA256MACLen || len(engineID) == 0 {
		return errors.New("invalid authParams or engineID length")
	}
	needle := append([]byte{0x04, byte(dstSHA256MACLen)}, authParams...)
	idx := bytes.Index(raw, needle)
	if idx < 0 {
		return errors.New("authParams TLV not found in wire packet")
	}
	valOff := idx + 2
	clone := bytes.Clone(raw)
	clear(clone[valOff : valOff+dstSHA256MACLen])
	authKul := localizeSHA256Key(authPass, engineID)
	mac := hmac.New(sha256.New, authKul)
	mac.Write(clone)
	want := mac.Sum(nil)[:dstSHA256MACLen]
	if subtle.ConstantTimeCompare(authParams, want) != 1 {
		return errors.New("SNMPv3 HMAC-SHA-256 mismatch")
	}
	return nil
}

func readBERTLVAt(b []byte, off int) (tag byte, content []byte, next int, err error) {
	if off+2 > len(b) {
		return 0, nil, 0, errors.New("truncated BER header")
	}
	tag = b[off]
	l0 := b[off+1]
	pos := off + 2
	var length int
	if l0 < 0x80 {
		length = int(l0)
	} else {
		nBytes := int(l0 & 0x7f)
		if nBytes == 0 || nBytes > 4 || pos+nBytes > len(b) {
			return 0, nil, 0, errors.New("invalid BER length")
		}
		for i := range nBytes {
			length = (length << 8) | int(b[pos+i])
		}
		pos += nBytes
	}
	if length < 0 || pos+length > len(b) {
		return 0, nil, 0, errors.New("BER content out of bounds")
	}
	return tag, b[pos : pos+length], pos + length, nil
}

func readSingleBERTLV(b []byte) (byte, []byte, error) {
	tag, content, next, err := readBERTLVAt(b, 0)
	if err != nil || next != len(b) {
		return 0, nil, errors.New("malformed single BER TLV")
	}
	return tag, content, nil
}

func appendBERLen(dst []byte, n int) []byte {
	if n < 0x80 {
		return append(dst, byte(n))
	}
	if n <= 0xff {
		return append(dst, 0x81, byte(n))
	}
	return append(dst, 0x82, byte(n>>8), byte(n))
}

func appendBERTLV(tag byte, content []byte) []byte {
	out := make([]byte, 0, 4+len(content))
	out = append(out, tag)
	out = appendBERLen(out, len(content))
	return append(out, content...)
}

func appendBEROctetTLV(content []byte) []byte {
	return appendBERTLV(0x04, content)
}

func splitV3MsgData(raw []byte) (scopedTLV []byte, prefixBody []byte, err error) {
	tag, seqBody, next, err := readBERTLVAt(raw, 0)
	if err != nil || tag != 0x30 || next != len(raw) {
		return nil, nil, errors.New("invalid v3 outer sequence")
	}
	off := 0
	// 1: msgVersion, 2: msgGlobalData, 3: msgSecurityParameters
	for range 3 {
		_, _, off, err = readBERTLVAt(seqBody, off)
		if err != nil {
			return nil, nil, err
		}
	}
	return bytes.Clone(seqBody[off:]), bytes.Clone(seqBody[:off]), nil
}

func rebuildOuterSequenceWithFlagsAndData(prefixBody []byte, flags byte, msgDataTLV []byte) ([]byte, error) {
	p := bytes.Clone(prefixBody)
	// Element 0: version, Element 1: globalData sequence (msgID, maxSize, msgFlags(1-byte octet string), secModel)
	_, _, offVer, err := readBERTLVAt(p, 0)
	if err != nil {
		return nil, err
	}
	gTag, gBody, offGlobalEnd, err := readBERTLVAt(p, offVer)
	if err != nil || gTag != 0x30 {
		return nil, errors.New("invalid msgGlobalData")
	}
	gOff := 0
	for range 2 { // skip msgID, maxSize
		_, _, gOff, err = readBERTLVAt(gBody, gOff)
		if err != nil {
			return nil, err
		}
	}
	fTag, fContent, _, err := readBERTLVAt(gBody, gOff)
	if err != nil || fTag != 0x04 || len(fContent) != 1 {
		return nil, errors.New("invalid msgFlags")
	}
	// Mutate the single flags byte in place inside p (length is unchanged: 1 byte).
	fContent[0] = flags
	_ = offGlobalEnd

	combined := make([]byte, 0, len(p)+len(msgDataTLV))
	combined = append(combined, p...)
	combined = append(combined, msgDataTLV...)
	return appendBERTLV(0x30, combined), nil
}

func parseBERInt32(content []byte) (int32, error) {
	if len(content) == 0 || len(content) > 4 {
		return 0, errors.New("invalid BER int32 length")
	}
	v := int32(int8(content[0]))
	for i := 1; i < len(content); i++ {
		v = (v << 8) | int32(content[i])
	}
	return v, nil
}

func parseEncryptedV3Envelope(raw []byte) (
	encDataTLV []byte,
	prefixBody []byte,
	flags byte,
	boots int32,
	engTime int32,
	engineID []byte,
	authParams []byte,
	privParams []byte,
	err error,
) {
	tag, seqBody, next, err := readBERTLVAt(raw, 0)
	if err != nil || tag != 0x30 || next != len(raw) {
		err = errors.New("invalid outer sequence")
		return
	}
	// 1. version
	_, _, off, err := readBERTLVAt(seqBody, 0)
	if err != nil {
		return
	}
	// 2. msgGlobalData
	gTag, gBody, off, err := readBERTLVAt(seqBody, off)
	if err != nil || gTag != 0x30 {
		err = errors.New("invalid globalData")
		return
	}
	gOff := 0
	for range 2 {
		_, _, gOff, err = readBERTLVAt(gBody, gOff)
		if err != nil {
			return
		}
	}
	fTag, fBytes, _, err := readBERTLVAt(gBody, gOff)
	if err != nil || fTag != 0x04 || len(fBytes) != 1 {
		err = errors.New("invalid msgFlags")
		return
	}
	flags = fBytes[0]

	// 3. msgSecurityParameters (OCTET STRING wrapping USM SEQUENCE)
	spTag, spBytes, offAfterSec, err := readBERTLVAt(seqBody, off)
	if err != nil || spTag != 0x04 {
		err = errors.New("invalid secParams")
		return
	}
	uTag, uBody, uNext, err := readBERTLVAt(spBytes, 0)
	if err != nil || uTag != 0x30 || uNext != len(spBytes) {
		err = errors.New("invalid usmSeq")
		return
	}
	var bBytes, tBytes []byte
	var uOff int
	_, engineID, uOff, err = readBERTLVAt(uBody, 0)
	if err != nil {
		return
	}
	_, bBytes, uOff, err = readBERTLVAt(uBody, uOff)
	if err != nil {
		return
	}
	boots, err = parseBERInt32(bBytes)
	if err != nil {
		return
	}
	_, tBytes, uOff, err = readBERTLVAt(uBody, uOff)
	if err != nil {
		return
	}
	engTime, err = parseBERInt32(tBytes)
	if err != nil {
		return
	}
	_, _, uOff, err = readBERTLVAt(uBody, uOff) // userName
	if err != nil {
		return
	}
	_, authParams, uOff, err = readBERTLVAt(uBody, uOff)
	if err != nil {
		return
	}
	_, privParams, _, err = readBERTLVAt(uBody, uOff)
	if err != nil {
		return
	}

	prefixBody = bytes.Clone(seqBody[:offAfterSec])
	// Clear priv flag inside prefixBody copy so UnmarshalPacket treats grafted ScopedPDU as plaintext.
	_, gBodyCopy, _, _ := readBERTLVAt(prefixBody, offAfterVersion(prefixBody))
	gOff2 := 0
	for range 2 {
		_, _, gOff2, _ = readBERTLVAt(gBodyCopy, gOff2)
	}
	_, fCopy, _, _ := readBERTLVAt(gBodyCopy, gOff2)
	fCopy[0] &^= dstV3FlagPriv

	encDataTLV = bytes.Clone(seqBody[offAfterSec:])
	engineID = bytes.Clone(engineID)
	authParams = bytes.Clone(authParams)
	privParams = bytes.Clone(privParams)
	return
}

func offAfterVersion(seqBody []byte) int {
	_, _, next, _ := readBERTLVAt(seqBody, 0)
	return next
}
