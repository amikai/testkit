package ntptest

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func mustHexNTP(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

// RFC 4493 §4 official AES-128-CMAC test vectors and NIST SP 800-38B AES-256-CMAC vectors.
func TestAESCMACVectors(t *testing.T) {
	t.Parallel()

	key128 := mustHexNTP(t, "2b7e151628aed2a6abf7158809cf4f3c")
	msg64 := mustHexNTP(t, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")

	cases128 := []struct {
		msgLen int
		want   string
	}{
		{0, "bb1d6929e95937287fa37d129b756746"},
		{16, "070a16b46b4d4144f79bdd9dd04a287c"},
		{40, "dfa66747de9ae63030ca32611497c827"},
		{64, "51f0bebf7e3b9d92fc49741779363cfe"},
	}
	for _, tc := range cases128 {
		got, err := ComputeMAC(AuthAES128, key128, msg64[:tc.msgLen])
		if err != nil {
			t.Fatalf("len=%d ComputeMAC(AuthAES128): %v", tc.msgLen, err)
		}
		if hex.EncodeToString(got) != tc.want {
			t.Fatalf("len=%d AES-128-CMAC = %x, want %s", tc.msgLen, got, tc.want)
		}
	}

	// NIST SP 800-38B Appendix D.3 AES-256-CMAC vectors.
	key256 := mustHexNTP(t, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	cases256 := []struct {
		msgLen int
		want   string
	}{
		{0, "028962f61b7bf89efc6b551f4667d983"},
		{16, "28a7023f452e8f82bd4bf28d8c37c35c"},
		{40, "aaf3d8f1de5640c232f5b169b9c911e6"},
		{64, "e1992190549f6ed5696a2c056c315410"},
	}
	for _, tc := range cases256 {
		got, err := ComputeMAC(AuthAES256, key256, msg64[:tc.msgLen])
		if err != nil {
			t.Fatalf("len=%d ComputeMAC(AuthAES256): %v", tc.msgLen, err)
		}
		if hex.EncodeToString(got) != tc.want {
			t.Fatalf("len=%d AES-256-CMAC = %x, want %s", tc.msgLen, got, tc.want)
		}
	}
}

func TestSymmetricAuthCodecAndServerVerification(t *testing.T) {
	t.Parallel()

	for _, algo := range []AuthAlgorithm{AuthMD5, AuthSHA1, AuthSHA256, AuthSHA512, AuthAES128, AuthAES256} {
		if algo.String() == "" {
			t.Fatalf("empty String() for %d", algo)
		}
	}
	if AuthAlgorithm(99).String() != "AuthAlgorithm(99)" {
		t.Fatalf("AuthAlgorithm(99).String() = %q", AuthAlgorithm(99).String())
	}

	if _, err := AppendMAC(make([]byte, 12), 1, AuthMD5, []byte("secret")); !errors.Is(err, ErrPacketTooShort) {
		t.Fatalf("AppendMAC short packet err = %v, want ErrPacketTooShort", err)
	}
	if _, err := AppendMAC(make([]byte, HeaderSize), 0, AuthMD5, []byte("secret")); !errors.Is(err, ErrInvalidAuthKey) {
		t.Fatalf("AppendMAC keyID=0 err = %v, want ErrInvalidAuthKey", err)
	}
	if _, err := ComputeMAC(AuthAES128, []byte("short"), make([]byte, 48)); !errors.Is(err, ErrInvalidAuthKey) {
		t.Fatalf("ComputeMAC short AES-128 key err = %v, want ErrInvalidAuthKey", err)
	}
	if _, err := ComputeMAC(AuthAES256, make([]byte, 16), make([]byte, 48)); !errors.Is(err, ErrInvalidAuthKey) {
		t.Fatalf("ComputeMAC 16B AES-256 key err = %v, want ErrInvalidAuthKey", err)
	}

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(12370, 12371)
		defer cliConn.Close()

		srv := NewUnstartedServer()
		srv.t = t
		srv.Conn = srvConn
		srv.SetOffset(4 * time.Second)

		kMD5 := []byte("md5-ntp-secret-key")
		kSHA1 := []byte("sha1-ntp-secret-key!")
		kSHA256 := []byte("sha256-ntp-secret-key-0123456789")
		kSHA512 := []byte("sha512-ntp-secret-key-0123456789")
		kAES128 := []byte("0123456789abcdef")
		kAES256 := []byte("0123456789abcdef0123456789abcdef")

		srv.SetKey(1, AuthMD5, kMD5)
		srv.SetKey(2, AuthSHA1, kSHA1)
		srv.SetKey(3, AuthSHA256, kSHA256)
		srv.SetKey(4, AuthSHA512, kSHA512)
		srv.SetKey(5, AuthAES128, kAES128)
		srv.SetKey(6, AuthAES256, kAES256)
		srv.Start()
		defer srv.Close()

		// 1. All 6 algorithms round-trip over NTPv4 (and NTPv3 full SHA-2 digests),
		// plus NTPv4 with a 28-byte RFC 7822 extension field preceding the MAC.
		ef28 := make([]byte, 28)
		binary.BigEndian.PutUint16(ef28[0:2], 0x0104)
		binary.BigEndian.PutUint16(ef28[2:4], 28)
		copy(ef28[4:], "rfc7822-unique-id")

		cases := []struct {
			ver   uint8
			withE bool
			keyID uint32
			algo  AuthAlgorithm
			key   []byte
		}{
			{4, false, 1, AuthMD5, kMD5},
			{4, true, 1, AuthMD5, kMD5},
			{4, false, 2, AuthSHA1, kSHA1},
			{4, true, 2, AuthSHA1, kSHA1},
			{4, false, 3, AuthSHA256, kSHA256},
			{4, true, 3, AuthSHA256, kSHA256},
			{3, false, 3, AuthSHA256, kSHA256},
			{4, false, 4, AuthSHA512, kSHA512},
			{3, false, 4, AuthSHA512, kSHA512},
			{4, false, 5, AuthAES128, kAES128},
			{4, true, 5, AuthAES128, kAES128},
			{4, false, 6, AuthAES256, kAES256},
		}

		buf := make([]byte, 512)
		for i, tc := range cases {
			req := Packet{
				Version:      tc.ver,
				Mode:         ModeClient,
				Poll:         4,
				TransmitTime: Timestamp(0x1000 + uint64(i)),
			}
			base, err := req.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if tc.withE {
				base = append(base, ef28...)
			}
			signedReq, err := AppendMAC(base, tc.keyID, tc.algo, tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifyMAC(signedReq, tc.keyID, tc.algo, tc.key) {
				t.Fatalf("case %d: VerifyMAC self-check failed", i)
			}
			if _, err := cliConn.Write(signedReq); err != nil {
				t.Fatal(err)
			}
			if err := cliConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			n, err := cliConn.Read(buf)
			if err != nil {
				t.Fatalf("case %d (%v v%d ef=%v) read failed: %v", i, tc.algo, tc.ver, tc.withE, err)
			}
			if !VerifyMAC(buf[:n], tc.keyID, tc.algo, tc.key) {
				t.Fatalf("case %d (%v v%d ef=%v): server reply MAC invalid (len=%d)", i, tc.algo, tc.ver, tc.withE, n)
			}
			// RFC 7822 §4: server reply never reflects extension fields.
			wantLen := HeaderSize + 4 + wireDigestLen(tc.ver, tc.algo)
			if n != wantLen {
				t.Fatalf("case %d reply len = %d, want %d", i, n, wantLen)
			}
		}

		// 2. Also accept full untruncated 32-byte SHA-256 MAC on NTPv4 (chrony mode) and echo full 32-byte MAC.
		v4Base, _ := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 0x2222}).MarshalBinary()
		fullSHA256, _ := ComputeMAC(AuthSHA256, kSHA256, v4Base)
		chronyReq := append(bytes.Clone(v4Base), 0, 0, 0, 3)
		chronyReq = append(chronyReq, fullSHA256...)
		if _, err := cliConn.Write(chronyReq); err != nil {
			t.Fatal(err)
		}
		n, err := cliConn.Read(buf)
		if err != nil || n != HeaderSize+4+32 || !VerifyMAC(buf[:n], 3, AuthSHA256, kSHA256) {
			t.Fatalf("chrony full SHA-256 reply = (n=%d, err=%v)", n, err)
		}

		// 3. RequireAuth discards unsigned requests while allowing signed ones;
		// tampered digest or unknown KeyID is discarded.
		srv.SetRequireAuth(true)
		expectDiscarded := func(label string, pkt []byte) {
			t.Helper()
			if _, err := cliConn.Write(pkt); err != nil {
				t.Fatal(err)
			}
			_ = cliConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			if gotN, rerr := cliConn.Read(buf); !errors.Is(rerr, os.ErrDeadlineExceeded) {
				t.Fatalf("%s: expected discard timeout, got %d bytes err=%v", label, gotN, rerr)
			}
			_ = cliConn.SetReadDeadline(time.Time{})
		}

		expectDiscarded("unsigned_when_require_auth", v4Base)

		badDigest, _ := AppendMAC(v4Base, 5, AuthAES128, kAES128)
		badDigest[len(badDigest)-1] ^= 0x01
		expectDiscarded("tampered_cmac", badDigest)

		unknownKey, _ := AppendMAC(v4Base, 99, AuthAES128, kAES128)
		expectDiscarded("unknown_key_id", unknownKey)

		// 4. CryptoNAK hook emits 52-byte packet ending in 4 zero bytes.
		srv.SetOnPacket(func(ex *Exchange) {
			if !ex.Authenticated || ex.KeyID != 5 {
				t.Errorf("unexpected Exchange auth state: KeyID=%d Auth=%v", ex.KeyID, ex.Authenticated)
			}
			ex.CryptoNAK()
		})
		validAES, _ := AppendMAC(v4Base, 5, AuthAES128, kAES128)
		if _, err := cliConn.Write(validAES); err != nil {
			t.Fatal(err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
		n, err = cliConn.Read(buf)
		if err != nil || n != HeaderSize+4 || binary.BigEndian.Uint32(buf[HeaderSize:HeaderSize+4]) != 0 {
			t.Fatalf("CryptoNAK reply = (n=%d, tail=%x, err=%v)", n, buf[HeaderSize:max(n, HeaderSize)], err)
		}

		// 5. DeleteKey and ClearKeys.
		srv.SetOnPacket(nil)
		srv.DeleteKey(5)
		expectDiscarded("deleted_key_5", validAES)

		srv.ClearKeys()
		srv.SetRequireAuth(false)
		if _, err := cliConn.Write(v4Base); err != nil {
			t.Fatal(err)
		}
		n, err = cliConn.Read(buf)
		if err != nil || n != HeaderSize {
			t.Fatalf("post-ClearKeys unsigned reply = (n=%d, err=%v)", n, err)
		}
	})

	// Constructor/SetKey panic checks.
	for _, fn := range []func(){
		func() { NewUnstartedServer().SetKey(0, AuthMD5, []byte("secret")) },
		func() { NewUnstartedServer().SetKey(1, AuthMD5, nil) },
		func() { NewUnstartedServer().SetKey(1, AuthAES128, []byte("too-short")) },
		func() { NewUnstartedServer().SetKey(1, AuthAES256, make([]byte, 16)) },
		func() { NewUnstartedServer().SetKey(1, AuthAlgorithm(99), []byte("secret")) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("expected SetKey panic")
				}
			}()
			fn()
		}()
	}
}

func TestNTPv4ExtensionFieldsWithUntruncatedSHA2AndActionPrecedence(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(12380, 12381)
		defer cliConn.Close()

		srv := NewUnstartedServer()
		srv.t = t
		srv.Conn = srvConn

		kSHA256 := []byte("chrony-sha256-secret-with-ef-012")
		kSHA512 := []byte("chrony-sha512-secret-with-ef-0123456789abcdef")
		kAES128 := []byte("0123456789abcdef")

		// Include keyID=36 (whose low 16 bits equal 36, the length of a 4B+32B SHA-256 MAC)
		// and keyID=0x01040010 (matching a 16-byte EF header [0x0104][0x0010]).
		srv.SetKey(3, AuthSHA256, kSHA256)
		srv.SetKey(36, AuthSHA256, kSHA256)
		srv.SetKey(4, AuthSHA512, kSHA512)
		srv.SetKey(5, AuthAES128, kAES128)
		srv.SetKey(0x01040010, AuthSHA256, kSHA256)
		srv.Start()
		defer srv.Close()

		ef16 := make([]byte, 16)
		binary.BigEndian.PutUint16(ef16[0:2], 0x0104)
		binary.BigEndian.PutUint16(ef16[2:4], 16)
		copy(ef16[4:], "ef16-payload")

		ef28 := make([]byte, 28)
		binary.BigEndian.PutUint16(ef28[0:2], 0x0104)
		binary.BigEndian.PutUint16(ef28[2:4], 28)
		copy(ef28[4:], "ef28-unique-id-payload")

		ef36 := make([]byte, 36)
		binary.BigEndian.PutUint16(ef36[0:2], 0x0104)
		binary.BigEndian.PutUint16(ef36[2:4], 36)
		copy(ef36[4:], "ef36-unauth-extension")

		base48, err := (Packet{Version: 4, Mode: ModeClient, Poll: 4, TransmitTime: 0x3333}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)

		// 1. NTPv4 [48B header][28B EF][36B untruncated SHA-256 MAC] (including keyID=3 and keyID=36).
		for _, kid := range []uint32{3, 36} {
			payload := append(bytes.Clone(base48), ef28...)
			reqPkt, err := appendMACWithLen(payload, kid, AuthSHA256, kSHA256, 32)
			if err != nil {
				t.Fatal(err)
			}
			if !VerifyMAC(reqPkt, kid, AuthSHA256, kSHA256) {
				t.Fatalf("VerifyMAC failed on EF + untruncated SHA-256 (keyID=%d)", kid)
			}
			if _, err := cliConn.Write(reqPkt); err != nil {
				t.Fatal(err)
			}
			_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
			n, err := cliConn.Read(buf)
			if err != nil || n != HeaderSize+4+32 || !VerifyMAC(buf[:n], kid, AuthSHA256, kSHA256) {
				t.Fatalf("EF + untruncated SHA-256 (keyID=%d) reply = (n=%d, err=%v)", kid, n, err)
			}
		}

		// 2. NTPv4 [48B header][16B EF][28B EF][68B untruncated SHA-512 MAC].
		payload512 := append(append(bytes.Clone(base48), ef16...), ef28...)
		req512, err := appendMACWithLen(payload512, 4, AuthSHA512, kSHA512, 64)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyMAC(req512, 4, AuthSHA512, kSHA512) {
			t.Fatal("VerifyMAC failed on 2xEF + untruncated SHA-512")
		}
		if _, err := cliConn.Write(req512); err != nil {
			t.Fatal(err)
		}
		n, err := cliConn.Read(buf)
		if err != nil || n != HeaderSize+4+64 || !VerifyMAC(buf[:n], 4, AuthSHA512, kSHA512) {
			t.Fatalf("2xEF + untruncated SHA-512 reply = (n=%d, err=%v)", n, err)
		}

		// 3. NTPv4 [48B header][16B EF][20B AES-128-CMAC] (total trailing = 36B,
		// with first 4 bytes of ef16 colliding with registered keyID 0x01040010).
		req16AndCMAC, err := AppendMAC(append(bytes.Clone(base48), ef16...), 5, AuthAES128, kAES128)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(req16AndCMAC); err != nil {
			t.Fatal(err)
		}
		n, err = cliConn.Read(buf)
		if err != nil || n != HeaderSize+4+16 || !VerifyMAC(buf[:n], 5, AuthAES128, kAES128) {
			t.Fatalf("16B EF + 20B CMAC reply = (n=%d, err=%v)", n, err)
		}

		// 4. Unauthenticated 36-byte EF when RequireAuth is false still succeeds.
		unauth36 := append(bytes.Clone(base48), ef36...)
		if _, err := cliConn.Write(unauth36); err != nil {
			t.Fatal(err)
		}
		n, err = cliConn.Read(buf)
		if err != nil || n != HeaderSize {
			t.Fatalf("unauthenticated 36B EF reply = (n=%d, err=%v)", n, err)
		}

		// 5. Tampered 36B SHA-256 MAC after EF (even with keyID=36 where low 16 bits == 36) is rejected.
		tampered36, _ := appendMACWithLen(append(bytes.Clone(base48), ef28...), 36, AuthSHA256, kSHA256, 32)
		tampered36[len(tampered36)-1] ^= 0xff
		if VerifyMAC(tampered36, 36, AuthSHA256, kSHA256) {
			t.Fatal("VerifyMAC accepted tampered EF + SHA-256 MAC")
		}
		if _, err := cliConn.Write(tampered36); err != nil {
			t.Fatal(err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		if gotN, rerr := cliConn.Read(buf); !errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("expected discard for tampered keyID=36 MAC, got n=%d err=%v", gotN, rerr)
		}
		_ = cliConn.SetReadDeadline(time.Time{})

		// 6. Exchange action precedence: last call among Drop, Kiss, CryptoNAK, SendRaw wins.
		signedReq, _ := AppendMAC(base48, 5, AuthAES128, kAES128)

		// 6a. CryptoNAK() -> Drop() -> Kiss("RATE") -> signed KoD (not Crypto-NAK or unsigned).
		srv.SetOnPacket(func(ex *Exchange) {
			ex.CryptoNAK()
			ex.Drop()
			ex.Kiss("RATE")
		})
		if _, err := cliConn.Write(signedReq); err != nil {
			t.Fatal(err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
		n, err = cliConn.Read(buf)
		if err != nil || n != HeaderSize+4+16 || !VerifyMAC(buf[:n], 5, AuthAES128, kAES128) {
			t.Fatalf("CryptoNAK -> Drop -> Kiss reply = (n=%d, err=%v), want 68B signed KoD", n, err)
		}
		parsedKoD, err := ParsePacket(buf[:HeaderSize])
		if err != nil || parsedKoD.Stratum != 0 || parsedKoD.Leap != LeapAlarm || string(parsedKoD.ReferenceID[:]) != "RATE" {
			t.Fatalf("CryptoNAK -> Drop -> Kiss header = (%+v, %v)", parsedKoD, err)
		}

		// 6b. Kiss("DENY") -> Drop() -> CryptoNAK() -> 52B Crypto-NAK with default Stratum 1 header.
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Kiss("DENY")
			ex.Drop()
			ex.CryptoNAK()
		})
		if _, err := cliConn.Write(signedReq); err != nil {
			t.Fatal(err)
		}
		n, err = cliConn.Read(buf)
		if err != nil || n != HeaderSize+4 || binary.BigEndian.Uint32(buf[HeaderSize:HeaderSize+4]) != 0 {
			t.Fatalf("Kiss -> Drop -> CryptoNAK reply = (n=%d, err=%v), want 52B Crypto-NAK", n, err)
		}
		parsedNAK, err := ParsePacket(buf[:HeaderSize])
		if err != nil || parsedNAK.Stratum != 1 || parsedNAK.Leap != LeapNoWarning {
			t.Fatalf("Kiss -> Drop -> CryptoNAK header kept KoD fields: (%+v, %v)", parsedNAK, err)
		}

		// 6c. CryptoNAK() followed by SendRaw -> verbatim raw payload.
		srv.SetOnPacket(func(ex *Exchange) {
			ex.CryptoNAK()
			ex.SendRaw([]byte{0xde, 0xad, 0xbe, 0xef})
		})
		if _, err := cliConn.Write(signedReq); err != nil {
			t.Fatal(err)
		}
		n, err = cliConn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], []byte{0xde, 0xad, 0xbe, 0xef}) {
			t.Fatalf("CryptoNAK -> SendRaw reply = (%x, %v)", buf[:n], err)
		}

		// 6d. CryptoNAK() followed by Drop() -> discarded.
		srv.SetOnPacket(func(ex *Exchange) {
			ex.CryptoNAK()
			ex.Drop()
		})
		if _, err := cliConn.Write(signedReq); err != nil {
			t.Fatal(err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		if gotN, rerr := cliConn.Read(buf); !errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("CryptoNAK -> Drop should discard, got n=%d err=%v", gotN, rerr)
		}
	})
}
