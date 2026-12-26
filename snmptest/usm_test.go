package snmptest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func TestUSMEnumStringsAndValidation(t *testing.T) {
	for _, p := range []AuthProtocol{AuthNone, AuthMD5, AuthSHA1, AuthSHA224, AuthSHA256, AuthSHA384, AuthSHA512} {
		if p.String() == "" {
			t.Errorf("empty AuthProtocol.String() for %d", p)
		}
	}
	if AuthProtocol(99).String() != "AuthProtocol(99)" {
		t.Fatalf("AuthProtocol(99).String() = %q", AuthProtocol(99).String())
	}
	for _, p := range []PrivProtocol{PrivNone, PrivDES, PrivAES128, PrivAES192, PrivAES256, PrivAES192C, PrivAES256C} {
		if p.String() == "" {
			t.Errorf("empty PrivProtocol.String() for %d", p)
		}
	}
	if PrivProtocol(99).String() != "PrivProtocol(99)" {
		t.Fatalf("PrivProtocol(99).String() = %q", PrivProtocol(99).String())
	}

	if got := (V3User{Name: "u"}).SecurityLevel(); got != SecNoAuthNoPriv {
		t.Errorf("SecurityLevel = %v, want noAuthNoPriv", got)
	}
	if got := (V3User{Name: "u", AuthProtocol: AuthSHA1, AuthPass: "p"}).SecurityLevel(); got != SecAuthNoPriv {
		t.Errorf("SecurityLevel = %v, want authNoPriv", got)
	}
	for _, priv := range []PrivProtocol{PrivDES, PrivAES128, PrivAES192, PrivAES256, PrivAES192C, PrivAES256C} {
		if got := (V3User{Name: "u", AuthProtocol: AuthSHA1, AuthPass: "p", PrivProtocol: priv, PrivPass: "q"}).SecurityLevel(); got != SecAuthPriv {
			t.Errorf("%v SecurityLevel = %v, want authPriv", priv, got)
		}
	}

	badUsers := []V3User{
		{},
		{Name: "u", PrivProtocol: PrivAES128, PrivPass: "secret"},
		{Name: "u", AuthProtocol: AuthSHA256},
		{Name: "u", AuthProtocol: AuthSHA256, AuthPass: "secret", PrivProtocol: PrivAES256},
		{Name: "u", AuthProtocol: AuthProtocol(99), AuthPass: "secret"},
		{Name: "u", AuthProtocol: AuthSHA256, AuthPass: "secret", PrivProtocol: PrivProtocol(99), PrivPass: "secret"},
	}
	for i, u := range badUsers {
		if err := u.Validate(); !errors.Is(err, ErrInvalidUser) {
			t.Errorf("badUsers[%d].Validate() = %v, want ErrInvalidUser", i, err)
		}
	}
}

// RFC 3414 Appendix A.3.1 (MD5) & A.3.2 (SHA-1) official key localization vectors,
// RFC 7860 §9.3 SHA-2 key derivation verification,
// draft-blumenthal-aes-usm Appendix A.4 Blumenthal key-extension vector, and
// draft-reeder-snmpv3-usm-3desede-00 Appendix B.1 & B.2 Reeder key-chaining vectors.
func TestUSMKeyLocalizationVectors(t *testing.T) {
	engineID := mustHex(t, "000000000000000000000002")

	// RFC 3414 Appendix A.3.1: MD5
	md5Ku, err := passwordToKey(AuthMD5, "maplesyrup")
	if err != nil {
		t.Fatal(err)
	}
	wantMD5Ku := mustHex(t, "9faf3283884e92834ebc9847d8edd963")
	if !bytes.Equal(md5Ku, wantMD5Ku) {
		t.Errorf("MD5 Ku  = %x, want %x", md5Ku, wantMD5Ku)
	}
	md5Kul, err := localizeKey(AuthMD5, md5Ku, engineID)
	if err != nil {
		t.Fatal(err)
	}
	wantMD5Kul := mustHex(t, "526f5eed9fcce26f8964c2930787d82b")
	if !bytes.Equal(md5Kul, wantMD5Kul) {
		t.Errorf("MD5 Kul = %x, want %x", md5Kul, wantMD5Kul)
	}

	// RFC 3414 Appendix A.3.2: SHA-1
	sha1Ku, err := passwordToKey(AuthSHA1, "maplesyrup")
	if err != nil {
		t.Fatal(err)
	}
	wantSHA1Ku := mustHex(t, "9fb5cc0381497b3793528939ff788d5d79145211")
	if !bytes.Equal(sha1Ku, wantSHA1Ku) {
		t.Errorf("SHA1 Ku  = %x, want %x", sha1Ku, wantSHA1Ku)
	}
	sha1Kul, err := localizeKey(AuthSHA1, sha1Ku, engineID)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA1Kul := mustHex(t, "6695febc9288e36282235fc7151f128497b38f3f")
	if !bytes.Equal(sha1Kul, wantSHA1Kul) {
		t.Errorf("SHA1 Kul = %x, want %x", sha1Kul, wantSHA1Kul)
	}

	// draft-blumenthal-aes-usm Appendix A.4: SHA-1 localized key extension to 32+ bytes.
	proc := newUSMProcessor()
	wantBlumenthalSHA1Full := mustHex(t, "6695febc9288e36282235fc7151f128497b38f3f505e07eb9af25568fa1f5dbe1bf2e6a0e36ea40a")
	blum192, err := proc.localizedPrivKey(AuthSHA1, PrivAES192, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blum192, wantBlumenthalSHA1Full[:24]) {
		t.Errorf("Blumenthal SHA1 AES-192 key = %x, want %x", blum192, wantBlumenthalSHA1Full[:24])
	}
	blum256, err := proc.localizedPrivKey(AuthSHA1, PrivAES256, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blum256, wantBlumenthalSHA1Full[:32]) {
		t.Errorf("Blumenthal SHA1 AES-256 key = %x, want %x", blum256, wantBlumenthalSHA1Full[:32])
	}

	// draft-reeder-snmpv3-usm-3desede-00 Appendix B.1: MD5 Reeder key chaining (32 octets).
	wantReederMD5 := mustHex(t, "526f5eed9fcce26f8964c2930787d82b79eff44a90650ee0a3a40abfac5acc12")
	reederMD5_192, err := proc.localizedPrivKey(AuthMD5, PrivAES192C, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reederMD5_192, wantReederMD5[:24]) {
		t.Errorf("Reeder MD5 AES-192C key = %x, want %x", reederMD5_192, wantReederMD5[:24])
	}
	reederMD5_256, err := proc.localizedPrivKey(AuthMD5, PrivAES256C, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reederMD5_256, wantReederMD5) {
		t.Errorf("Reeder MD5 AES-256C key = %x, want %x", reederMD5_256, wantReederMD5)
	}

	// draft-reeder-snmpv3-usm-3desede-00 Appendix B.2: SHA-1 Reeder key chaining (40 octets).
	wantReederSHA1 := mustHex(t, "6695febc9288e36282235fc7151f128497b38f3f9b8b6d78936ba6e7d19dfd9cd2d5065547743fb5")
	reederSHA1_192, err := proc.localizedPrivKey(AuthSHA1, PrivAES192C, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reederSHA1_192, wantReederSHA1[:24]) {
		t.Errorf("Reeder SHA1 AES-192C key = %x, want %x", reederSHA1_192, wantReederSHA1[:24])
	}
	reederSHA1_256, err := proc.localizedPrivKey(AuthSHA1, PrivAES256C, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reederSHA1_256, wantReederSHA1[:32]) {
		t.Errorf("Reeder SHA1 AES-256C key = %x, want %x", reederSHA1_256, wantReederSHA1[:32])
	}

	// RFC 7860 §9.3: SHA-256 reference cross-check against direct 1 MiB expansion.
	expanded := make([]byte, 1<<20)
	pw := []byte("maplesyrup")
	for i := range expanded {
		expanded[i] = pw[i%len(pw)]
	}
	refKu := sha256.Sum256(expanded)
	h := sha256.New()
	h.Write(refKu[:])
	h.Write(engineID)
	h.Write(refKu[:])
	refKul := h.Sum(nil)

	sha256Ku, err := passwordToKey(AuthSHA256, "maplesyrup")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sha256Ku, refKu[:]) {
		t.Errorf("SHA256 Ku = %x, want %x", sha256Ku, refKu[:])
	}
	sha256Kul, err := localizeKey(AuthSHA256, sha256Ku, engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sha256Kul, refKul) {
		t.Errorf("SHA256 Kul = %x, want %x", sha256Kul, refKul)
	}

	// Under SHA-256 (>= 32 bytes), no extension is required so Blumenthal and Reeder match.
	sha256Blum, err := proc.localizedPrivKey(AuthSHA256, PrivAES256, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	sha256Reeder, err := proc.localizedPrivKey(AuthSHA256, PrivAES256C, "maplesyrup", engineID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sha256Blum, refKul) || !bytes.Equal(sha256Reeder, refKul) {
		t.Errorf("SHA256 32-byte key mismatch: blum=%x reeder=%x ref=%x", sha256Blum, sha256Reeder, refKul)
	}

	// Verify key lengths for all SHA-2 variants.
	expectedLen := map[AuthProtocol]int{
		AuthSHA224: 28,
		AuthSHA256: 32,
		AuthSHA384: 48,
		AuthSHA512: 64,
	}
	for proto, wantLen := range expectedLen {
		ku, err := passwordToKey(proto, "maplesyrup")
		if err != nil || len(ku) != wantLen {
			t.Errorf("%v Ku: len=%d err=%v, want len %d", proto, len(ku), err, wantLen)
		}
		kul, err := localizeKey(proto, ku, engineID)
		if err != nil || len(kul) != wantLen {
			t.Errorf("%v Kul: len=%d err=%v, want len %d", proto, len(kul), err, wantLen)
		}
	}
}

func TestCFB128MatchesStdlib(t *testing.T) {
	keys := [][]byte{
		mustHex(t, "00112233445566778899aabbccddeeff"),
		mustHex(t, "00112233445566778899aabbccddeeff0011223344556677"),
		mustHex(t, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
	}
	iv := mustHex(t, "0102030405060708090a0b0c0d0e0f10")

	for _, key := range keys {
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}

		for _, n := range []int{1, 7, 15, 16, 17, 31, 32, 33, 100} {
			plain := make([]byte, n)
			for i := range plain {
				plain[i] = byte(i*7 + 3)
			}

			gotCT := make([]byte, n)
			cfb128Crypt(block, iv, gotCT, plain, false)

			wantCT := make([]byte, n)
			cipher.NewCFBEncrypter(block, iv).XORKeyStream(wantCT, plain)
			if !bytes.Equal(gotCT, wantCT) {
				t.Fatalf("keyLen=%d len=%d encrypt mismatch:\n got  %x\n want %x", len(key), n, gotCT, wantCT)
			}

			gotPT := make([]byte, n)
			cfb128Crypt(block, iv, gotPT, gotCT, true)
			if !bytes.Equal(gotPT, plain) {
				t.Fatalf("keyLen=%d len=%d decrypt mismatch", len(key), n)
			}
		}
	}
}

func TestUSMRoundTripAllAuthAndPrivCombinations(t *testing.T) {
	engineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x80, 0x01, 0x02, 0x03, 0x04}
	proc := newUSMProcessor()

	basePkt := func(payload string) Packet {
		return Packet{
			Version:   Version3,
			PDUType:   PDUGetResponse,
			RequestID: 4242,
			VarBinds: []VarBind{
				{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: OctetString(payload)},
				{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: TimeTicks(12345)},
			},
			V3: &V3Header{
				MsgID:           99,
				MaxSize:         65507,
				Flags:           v3FlagReportable,
				SecurityModel:   3,
				EngineID:        engineID,
				EngineBoots:     7,
				EngineTime:      3600,
				ContextEngineID: engineID,
				ContextName:     "default",
			},
		}
	}

	// 1. Discovery (empty engineID and userName, noAuthNoPriv)
	t.Run("discovery", func(t *testing.T) {
		disc := Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 1,
			V3: &V3Header{
				MsgID:         1,
				MaxSize:       65507,
				Flags:         v3FlagReportable,
				SecurityModel: 3,
			},
		}
		raw, err := proc.encodeV3Message(disc, nil)
		if err != nil {
			t.Fatalf("encode discovery: %v", err)
		}
		got, err := proc.decodeV3Message(raw, func(string, []byte) (V3User, bool) {
			return V3User{}, false
		})
		if err != nil {
			t.Fatalf("decode discovery: %v", err)
		}
		assertPacketsEqual(t, got, disc)
	})

	// 2. Named noAuthNoPriv user
	t.Run("noAuthNoPriv", func(t *testing.T) {
		user := V3User{Name: "guest"}
		pkt := basePkt("hello")
		raw, err := proc.encodeV3Message(pkt, &user)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got, err := proc.decodeV3Message(raw, func(name string, _ []byte) (V3User, bool) {
			if name == user.Name {
				return user, true
			}
			return V3User{}, false
		})
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if got.V3.UserName != "guest" || got.V3.Flags != v3FlagReportable {
			t.Fatalf("unexpected v3 header: %+v", got.V3)
		}
		if got.VarBinds[0].Value.String() != "hello" {
			t.Fatalf("varbind mismatch: %s", got.VarBinds[0].Value)
		}
	})

	// 3. All 6 auth protocols x all 7 priv protocols (None, DES, AES128, AES192, AES256, AES192C, AES256C),
	// with both short payload and >128-byte payload (exercises multi-byte BER length offsets).
	authProtos := []AuthProtocol{AuthMD5, AuthSHA1, AuthSHA224, AuthSHA256, AuthSHA384, AuthSHA512}
	privProtos := []PrivProtocol{PrivNone, PrivDES, PrivAES128, PrivAES192, PrivAES256, PrivAES192C, PrivAES256C}
	payloads := []string{"short", string(bytes.Repeat([]byte("X"), 180))}

	for _, auth := range authProtos {
		for _, priv := range privProtos {
			user := V3User{
				Name:         "user-" + auth.String() + "-" + priv.String(),
				AuthProtocol: auth,
				AuthPass:     "authpass1234",
				PrivProtocol: priv,
				PrivPass:     "privpass5678",
			}
			t.Run(auth.String()+"/"+priv.String(), func(t *testing.T) {
				for _, payload := range payloads {
					pkt := basePkt(payload)
					raw, err := proc.encodeV3Message(pkt, &user)
					if err != nil {
						t.Fatalf("encode error: %v", err)
					}

					// Verify ParsePacket recognizes encrypted messages as ErrEncryptedPDU.
					if priv != PrivNone {
						if _, err := ParsePacket(raw); !errors.Is(err, ErrEncryptedPDU) {
							t.Fatalf("ParsePacket on encrypted msg = %v, want ErrEncryptedPDU", err)
						}
					}

					got, err := proc.decodeV3Message(raw, func(name string, _ []byte) (V3User, bool) {
						if name == user.Name {
							return user, true
						}
						return V3User{}, false
					})
					if err != nil {
						t.Fatalf("decode error: %v", err)
					}
					if got.V3.Flags&v3FlagReportable == 0 || got.V3.Flags&v3FlagAuth == 0 {
						t.Errorf("V3.Flags = 0x%02x, expected reportable|auth preserved", got.V3.Flags)
					}
					if len(got.V3.AuthParams) != authDigestLen(auth) {
						t.Errorf("AuthParams len = %d, want %d", len(got.V3.AuthParams), authDigestLen(auth))
					}
					if priv != PrivNone && len(got.V3.PrivParams) != 8 {
						t.Errorf("PrivParams len = %d, want 8", len(got.V3.PrivParams))
					}
					if got.RequestID != pkt.RequestID || got.VarBinds[0].Value.String() != payload {
						t.Fatalf("decoded payload mismatch")
					}
				}
			})
		}
	}

	// 4. Short-hash Blumenthal vs Reeder cross-variant incompatibility check:
	// SHA-1 (20 bytes) + AES-256 vs AES-256C must fail decryption when mismatched,
	// whereas SHA-224 (28 bytes) + AES-192 (24 bytes) requires no extension so both match,
	// and SHA-224 (28 bytes) + AES-256 (32 bytes) requires extension so they diverge.
	t.Run("blumenthal_vs_reeder_divergence", func(t *testing.T) {
		pkt := basePkt("cross-variant-check")
		for _, tc := range []struct {
			name      string
			auth      AuthProtocol
			p1, p2    PrivProtocol
			wantMatch bool
		}{
			{"sha1_aes192_diverges", AuthSHA1, PrivAES192, PrivAES192C, false},
			{"sha1_aes256_diverges", AuthSHA1, PrivAES256, PrivAES256C, false},
			{"sha224_aes192_matches", AuthSHA224, PrivAES192, PrivAES192C, true},
			{"sha224_aes256_diverges", AuthSHA224, PrivAES256, PrivAES256C, false},
			{"sha256_aes256_matches", AuthSHA256, PrivAES256, PrivAES256C, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				u1 := V3User{Name: "u", AuthProtocol: tc.auth, AuthPass: "authpass1234", PrivProtocol: tc.p1, PrivPass: "privpass5678"}
				u2 := V3User{Name: "u", AuthProtocol: tc.auth, AuthPass: "authpass1234", PrivProtocol: tc.p2, PrivPass: "privpass5678"}
				raw, err := proc.encodeV3Message(pkt, &u1)
				if err != nil {
					t.Fatalf("encode: %v", err)
				}
				_, err = proc.decodeV3Message(raw, func(string, []byte) (V3User, bool) { return u2, true })
				if tc.wantMatch && err != nil {
					t.Fatalf("expected match, got err = %v", err)
				}
				if !tc.wantMatch && !errors.Is(err, ErrDecryptionFailure) {
					t.Fatalf("expected ErrDecryptionFailure across Blumenthal/Reeder, got %v", err)
				}
			})
		}
	})
}

func TestUSMSecurityRejections(t *testing.T) {
	engineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0xaa, 0xbb}
	user := V3User{
		Name:         "admin",
		AuthProtocol: AuthSHA256,
		AuthPass:     "authsecret",
		PrivProtocol: PrivAES128,
		PrivPass:     "privsecret",
	}
	authOnlyUser := V3User{
		Name:         "authonly",
		AuthProtocol: AuthSHA1,
		AuthPass:     "authsecret",
	}
	lookup := func(name string, _ []byte) (V3User, bool) {
		switch name {
		case user.Name:
			return user, true
		case authOnlyUser.Name:
			return authOnlyUser, true
		default:
			return V3User{}, false
		}
	}

	pkt := Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 10,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		V3: &V3Header{
			MsgID:           10,
			MaxSize:         65507,
			Flags:           v3FlagReportable,
			SecurityModel:   3,
			EngineID:        engineID,
			EngineBoots:     1,
			EngineTime:      50,
			ContextEngineID: engineID,
		},
	}

	raw, err := encodeV3Message(pkt, &user)
	if err != nil {
		t.Fatal(err)
	}

	// Tampered byte -> ErrAuthenticationFailure
	tampered := bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := decodeV3Message(tampered, lookup); !errors.Is(err, ErrAuthenticationFailure) {
		t.Errorf("tampered packet err = %v, want ErrAuthenticationFailure", err)
	}

	// Wrong auth password -> ErrAuthenticationFailure
	wrongAuth := user
	wrongAuth.AuthPass = "wrongpass"
	if _, err := decodeV3Message(raw, func(string, []byte) (V3User, bool) { return wrongAuth, true }); !errors.Is(err, ErrAuthenticationFailure) {
		t.Errorf("wrong auth pass err = %v, want ErrAuthenticationFailure", err)
	}

	// Wrong priv password (valid auth, bad decrypt) -> ErrDecryptionFailure
	wrongPriv := user
	wrongPriv.PrivPass = "wrongpriv"
	if _, err := decodeV3Message(raw, func(string, []byte) (V3User, bool) { return wrongPriv, true }); !errors.Is(err, ErrDecryptionFailure) {
		t.Errorf("wrong priv pass err = %v, want ErrDecryptionFailure", err)
	}

	// Unknown user -> ErrUnknownUserName
	if _, err := decodeV3Message(raw, func(string, []byte) (V3User, bool) { return V3User{}, false }); !errors.Is(err, ErrUnknownUserName) {
		t.Errorf("unknown user err = %v, want ErrUnknownUserName", err)
	}

	// Unauthenticated packet claiming auth user -> ErrUnsupportedSecurityLevel
	noAuthPkt := pkt.Clone()
	noAuthPkt.V3.UserName = user.Name
	noAuthRaw, err := encodeV3Message(noAuthPkt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeV3Message(noAuthRaw, lookup); !errors.Is(err, ErrUnsupportedSecurityLevel) {
		t.Errorf("unauthenticated packet for auth user err = %v, want ErrUnsupportedSecurityLevel", err)
	}

	// priv flag without auth flag -> ErrUnsupportedSecurityLevel
	badFlagsRaw, _, _, err := marshalV3Envelope(&V3Header{
		MsgID:         1,
		MaxSize:       65507,
		Flags:         v3FlagPriv,
		SecurityModel: 3,
		EngineID:      engineID,
		UserName:      user.Name,
	}, appendBEROctetString(nil, berTagOctetString, []byte{1, 2, 3, 4}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeV3Message(badFlagsRaw, lookup); !errors.Is(err, ErrUnsupportedSecurityLevel) {
		t.Errorf("priv-without-auth err = %v, want ErrUnsupportedSecurityLevel", err)
	}

	// authPriv packet against authNoPriv user -> ErrUnsupportedSecurityLevel
	authPrivToAuthOnly := pkt.Clone()
	authPrivToAuthOnly.V3.UserName = authOnlyUser.Name
	spoofUser := V3User{
		Name:         authOnlyUser.Name,
		AuthProtocol: AuthSHA1,
		AuthPass:     authOnlyUser.AuthPass,
		PrivProtocol: PrivAES128,
		PrivPass:     "anything",
	}
	spoofRaw, err := encodeV3Message(authPrivToAuthOnly, &spoofUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeV3Message(spoofRaw, lookup); !errors.Is(err, ErrUnsupportedSecurityLevel) {
		t.Errorf("authPriv against authNoPriv user err = %v, want ErrUnsupportedSecurityLevel", err)
	}

	// authNoPriv Report for authPriv user -> succeeds (RFC 3414 §3.2 notInTimeWindows report)
	reportPkt := pkt.Clone()
	reportPkt.PDUType = PDUReport
	reportPkt.V3.Flags = v3FlagAuth
	reportRaw, err := encodeV3Message(reportPkt, &user)
	if err != nil {
		t.Fatalf("encode authNoPriv report for authPriv user: %v", err)
	}
	gotReport, err := decodeV3Message(reportRaw, lookup)
	if err != nil {
		t.Fatalf("decode authNoPriv report for authPriv user: %v", err)
	}
	if gotReport.PDUType != PDUReport {
		t.Fatalf("got PDUType %v, want Report", gotReport.PDUType)
	}

	if _, err := encodeV3Message(Packet{Version: Version3, PDUType: PDUGetRequest, V3: &V3Header{Flags: v3FlagAuth, EngineID: engineID}}, nil); !errors.Is(err, ErrUnknownUserName) {
		t.Errorf("nil user with auth flag err = %v, want ErrUnknownUserName", err)
	}
	userWithEngine := V3User{
		Name:         "pinned",
		AuthProtocol: AuthSHA256,
		AuthPass:     "authsecret",
		PrivProtocol: PrivAES128,
		PrivPass:     "privsecret",
		EngineID:     engineID,
	}
	fallbackPkt := Packet{
		Version:  Version3,
		PDUType:  PDUGetRequest,
		VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		V3:       &V3Header{MsgID: 55, PrivParams: []byte{1, 2, 3, 4, 5, 6, 7, 8}},
	}
	fallbackRaw, err := encodeV3Message(fallbackPkt, &userWithEngine)
	if err != nil {
		t.Fatalf("encodeV3Message with user.EngineID fallback: %v", err)
	}
	fallbackGot, err := decodeV3Message(fallbackRaw, func(name string, _ []byte) (V3User, bool) {
		return userWithEngine, name == userWithEngine.Name
	})
	if err != nil || !bytes.Equal(fallbackGot.V3.EngineID, engineID) || !bytes.Equal(fallbackGot.V3.PrivParams, []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("fallbackGot = (%+v, %v)", fallbackGot.V3, err)
	}

	otherEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x11, 0x22}
	explicitPkt := fallbackPkt.Clone()
	explicitPkt.V3.EngineID = otherEngine
	explicitRaw, err := encodeV3Message(explicitPkt, &userWithEngine)
	if err != nil {
		t.Fatalf("encodeV3Message explicit EngineID: %v", err)
	}
	explicitGot, err := decodeV3Message(explicitRaw, func(name string, _ []byte) (V3User, bool) {
		return userWithEngine, name == userWithEngine.Name
	})
	if err != nil || !bytes.Equal(explicitGot.V3.EngineID, otherEngine) {
		t.Fatalf("explicit EngineID overwritten: got %x, want %x (err=%v)", explicitGot.V3.EngineID, otherEngine, err)
	}

	badSaltPkt := fallbackPkt.Clone()
	badSaltPkt.V3.PrivParams = []byte{1, 2, 3, 4}
	if _, err := encodeV3Message(badSaltPkt, &userWithEngine); err == nil {
		t.Error("expected error for 4-byte PrivParams")
	}

	key := make([]byte, 32)
	msg24 := make([]byte, 24)
	if _, err := computeUSMMAC(AuthSHA256, key, msg24, 0, 24); err != nil {
		t.Errorf("computeUSMMAC exact buffer match failed: %v", err)
	}
	if _, err := computeUSMMAC(AuthSHA256, key, msg24, -1, 24); !errors.Is(err, ErrAuthenticationFailure) {
		t.Errorf("computeUSMMAC negative offset = %v, want ErrAuthenticationFailure", err)
	}
	if _, err := computeUSMMAC(AuthSHA256, key, msg24, 1, 24); !errors.Is(err, ErrAuthenticationFailure) {
		t.Errorf("computeUSMMAC past-end offset = %v, want ErrAuthenticationFailure", err)
	}
	if _, err := computeUSMMAC(AuthSHA256, key, msg24, 0, 12); !errors.Is(err, ErrAuthenticationFailure) {
		t.Errorf("computeUSMMAC wrong digest len = %v, want ErrAuthenticationFailure", err)
	}
	if _, err := decryptDES(key[:16], make([]byte, 8), nil); !errors.Is(err, ErrDecryptionFailure) {
		t.Errorf("decryptDES empty ciphertext = %v, want ErrDecryptionFailure", err)
	}
	if _, err := decryptDES(key[:16], make([]byte, 8), make([]byte, 7)); !errors.Is(err, ErrDecryptionFailure) {
		t.Errorf("decryptDES 7-byte ciphertext = %v, want ErrDecryptionFailure", err)
	}
	if _, err := decryptAES(key[:16], 24, 1, 1, make([]byte, 8), []byte{1}); !errors.Is(err, ErrDecryptionFailure) {
		t.Errorf("decryptAES short key = %v, want ErrDecryptionFailure", err)
	}
}

func TestUSMConcurrentKeyCache(t *testing.T) {
	proc := newUSMProcessor()
	engineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0x02}
	users := []V3User{
		{
			Name:         "concurrent-sha256-aes128",
			AuthProtocol: AuthSHA256,
			AuthPass:     "authpass",
			PrivProtocol: PrivAES128,
			PrivPass:     "privpass",
		},
		{
			Name:         "concurrent-sha1-aes256",
			AuthProtocol: AuthSHA1,
			AuthPass:     "authpass",
			PrivProtocol: PrivAES256,
			PrivPass:     "privpass",
		},
		{
			Name:         "concurrent-sha1-aes256c",
			AuthProtocol: AuthSHA1,
			AuthPass:     "authpass",
			PrivProtocol: PrivAES256C,
			PrivPass:     "privpass",
		},
	}
	lookup := func(name string, _ []byte) (V3User, bool) {
		for _, u := range users {
			if name == u.Name {
				return u, true
			}
		}
		return V3User{}, false
	}

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(id int32, u V3User) {
			defer wg.Done()
			pkt := Packet{
				Version:   Version3,
				PDUType:   PDUGetRequest,
				RequestID: id,
				VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
				V3: &V3Header{
					MsgID:           id,
					MaxSize:         65507,
					Flags:           v3FlagReportable,
					SecurityModel:   3,
					EngineID:        engineID,
					EngineBoots:     1,
					EngineTime:      100,
					ContextEngineID: engineID,
				},
			}
			raw, err := proc.encodeV3Message(pkt, &u)
			if err != nil {
				t.Errorf("encode(%d): %v", id, err)
				return
			}
			got, err := proc.decodeV3Message(raw, lookup)
			if err != nil {
				t.Errorf("decode(%d): %v", id, err)
				return
			}
			if got.RequestID != id {
				t.Errorf("RequestID = %d, want %d", got.RequestID, id)
			}
		}(int32(i+1), users[i%len(users)])
	}
	wg.Wait()
}

func TestUSMAESTrailingPadding(t *testing.T) {
	proc := newUSMProcessor()
	engineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04}
	user := V3User{
		Name:         "aes-padded",
		AuthProtocol: AuthSHA1,
		AuthPass:     "authpass1234",
		PrivProtocol: PrivAES128,
		PrivPass:     "privpass1234",
	}
	pkt := Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 42,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
	}
	scoped, err := marshalScopedPDU(engineID, "", pkt)
	if err != nil {
		t.Fatalf("marshalScopedPDU: %v", err)
	}
	padLen := 16 - (len(scoped) % 16)
	paddedScoped := append(bytes.Clone(scoped), make([]byte, padLen)...)

	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	cipherBytes, err := proc.encryptScopedPDU(user, engineID, 1, 100, salt, paddedScoped)
	if err != nil {
		t.Fatalf("encryptScopedPDU: %v", err)
	}
	h := &V3Header{
		MsgID:         99,
		MaxSize:       65507,
		Flags:         v3FlagAuth | v3FlagPriv | v3FlagReportable,
		SecurityModel: 3,
		EngineID:      engineID,
		EngineBoots:   1,
		EngineTime:    100,
		UserName:      user.Name,
		AuthParams:    make([]byte, 12),
		PrivParams:    salt,
	}
	raw, authOffset, authLen, err := marshalV3Envelope(h, appendBEROctetString(nil, berTagOctetString, cipherBytes))
	if err != nil {
		t.Fatalf("marshalV3Envelope: %v", err)
	}
	authKul, err := proc.localizedKey(user.AuthProtocol, user.AuthPass, engineID)
	if err != nil {
		t.Fatalf("localizedKey: %v", err)
	}
	mac, err := computeUSMMAC(user.AuthProtocol, authKul, raw, authOffset, authLen)
	if err != nil {
		t.Fatalf("computeUSMMAC: %v", err)
	}
	copy(raw[authOffset:authOffset+authLen], mac)

	got, err := proc.decodeV3Message(raw, func(name string, _ []byte) (V3User, bool) {
		return user, name == user.Name
	})
	if err != nil {
		t.Fatalf("decodeV3Message with AES trailing padding: %v", err)
	}
	if got.RequestID != 42 {
		t.Fatalf("RequestID = %d, want 42", got.RequestID)
	}

	parsed, err := parseV3Raw(raw)
	if err != nil {
		t.Fatalf("parseV3Raw: %v", err)
	}
	var stats usmStats
	res := proc.verifyAuthoritativeV3(raw, parsed, usmEngine{id: engineID, boots: 1, time: 100}, &user, &stats)
	if !res.ok {
		t.Fatalf("verifyAuthoritativeV3 with AES trailing padding failed: malformed=%v err=%v", res.malformed, res.err)
	}
	if res.packet.RequestID != 42 {
		t.Fatalf("verifyAuthoritativeV3 RequestID = %d, want 42", res.packet.RequestID)
	}

	authOnlyUser := V3User{
		Name:         "auth-nopriv",
		AuthProtocol: AuthSHA1,
		AuthPass:     "authpass1234",
	}
	authHeader := &V3Header{
		MsgID:         100,
		MaxSize:       65507,
		Flags:         v3FlagAuth | v3FlagReportable,
		SecurityModel: 3,
		EngineID:      engineID,
		EngineBoots:   1,
		EngineTime:    100,
		UserName:      authOnlyUser.Name,
		AuthParams:    make([]byte, 12),
	}
	plainWithJunk := append(bytes.Clone(scoped), 0xde, 0xad, 0xbe, 0xef)
	rawPlain, _, _, err := marshalV3Envelope(authHeader, plainWithJunk)
	if err != nil {
		t.Fatalf("marshalV3Envelope(authNoPriv outer): %v", err)
	}
	if _, err := proc.decodeV3Message(rawPlain, func(name string, _ []byte) (V3User, bool) {
		return authOnlyUser, name == authOnlyUser.Name
	}); !errors.Is(err, errBERTrailingData) {
		t.Fatalf("decodeV3Message(authNoPriv outer trailing) err = %v, want %v", err, errBERTrailingData)
	}
	if _, err := parseV3Raw(rawPlain); !errors.Is(err, errBERTrailingData) {
		t.Fatalf("parseV3Raw(authNoPriv outer trailing) err = %v, want %v", err, errBERTrailingData)
	}
	if _, _, _, err := unmarshalScopedPDU(plainWithJunk, false); !errors.Is(err, errBERTrailingData) {
		t.Fatalf("unmarshalScopedPDU(allowTrailingPadding=false) err = %v, want %v", err, errBERTrailingData)
	}

	scopedReader := newBERReader(scoped)
	scopedSeq, _, err := scopedReader.readSequence()
	if err != nil {
		t.Fatalf("readSequence(scoped): %v", err)
	}
	scopedInnerJunk := appendBERTLV(nil, berTagSequence, append(bytes.Clone(scopedSeq.buf), 0xde, 0xad, 0xbe, 0xef))
	rawInner, innerAuthOff, innerAuthLen, err := marshalV3Envelope(authHeader, scopedInnerJunk)
	if err != nil {
		t.Fatalf("marshalV3Envelope(authNoPriv inner): %v", err)
	}
	plainKul, err := proc.localizedKey(authOnlyUser.AuthProtocol, authOnlyUser.AuthPass, engineID)
	if err != nil {
		t.Fatalf("localizedKey(authNoPriv): %v", err)
	}
	plainMAC, err := computeUSMMAC(authOnlyUser.AuthProtocol, plainKul, rawInner, innerAuthOff, innerAuthLen)
	if err != nil {
		t.Fatalf("computeUSMMAC(authNoPriv): %v", err)
	}
	copy(rawInner[innerAuthOff:innerAuthOff+innerAuthLen], plainMAC)

	if _, err := proc.decodeV3Message(rawInner, func(name string, _ []byte) (V3User, bool) {
		return authOnlyUser, name == authOnlyUser.Name
	}); !errors.Is(err, errBERTrailingData) {
		t.Fatalf("decodeV3Message(authNoPriv inner trailing) err = %v, want %v", err, errBERTrailingData)
	}
	parsedInner, err := parseV3Raw(rawInner)
	if err != nil {
		t.Fatalf("parseV3Raw(authNoPriv inner trailing): %v", err)
	}
	var plainStats usmStats
	plainRes := proc.verifyAuthoritativeV3(rawInner, parsedInner, usmEngine{id: engineID, boots: 1, time: 100}, &authOnlyUser, &plainStats)
	if plainRes.ok || !plainRes.malformed || plainRes.err == nil {
		t.Fatalf("verifyAuthoritativeV3(authNoPriv inner trailing) = {ok:%v malformed:%v err:%v}, want ok=false malformed=true non-nil err",
			plainRes.ok, plainRes.malformed, plainRes.err)
	}
}

var defaultUSM = newUSMProcessor()

func decodeV3Message(raw []byte, lookup v3UserLookup) (Packet, error) {
	return defaultUSM.decodeV3Message(raw, lookup)
}

func encodeV3Message(pkt Packet, user *V3User) ([]byte, error) {
	return defaultUSM.encodeV3Message(pkt, user)
}

// userIf returns &u if ok, or nil for an unknown user.
func userIf(u V3User, ok bool) *V3User {
	if !ok {
		return nil
	}
	return &u
}

// RFC 3414 Appendix A.2 hashes the first 2^20 octets of the repeated password.
func TestPasswordToKeyHashesRepeatedPassword(t *testing.T) {
	for _, n := range []int{1, 7, 8, 64, 65, usmPasswordBlockLen - 1, usmPasswordBlockLen, usmPasswordBlockLen + 1, usmPasswordExpandLen + 3} {
		password := make([]byte, n)
		for i := range password {
			password[i] = byte('!' + i%89)
		}
		repeated := bytes.Repeat(password, usmPasswordExpandLen/n+1)[:usmPasswordExpandLen]
		want := sha1.Sum(repeated)
		got, err := passwordToKey(AuthSHA1, string(password))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want[:]) {
			t.Errorf("password of %d bytes: key = %x, want %x", n, got, want)
		}
	}
}
