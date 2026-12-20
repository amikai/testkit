package tacacstest

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"testing"
)

func TestHeaderEncodeDecode(t *testing.T) {
	t.Parallel()
	want := Header{
		Version:   VersionByte(MajorVersion, MinorVersionOne),
		Type:      TypeAuthorization,
		SeqNo:     3,
		Flags:     FlagSingleConnect | FlagUnencrypted,
		SessionID: 0xdeadbeef,
		Length:    42,
	}
	raw := want.Encode()
	if len(raw) != HeaderLength {
		t.Fatalf("len(raw) = %d, want %d", len(raw), HeaderLength)
	}
	got, err := DecodeHeader(raw)
	if err != nil {
		t.Fatalf("DecodeHeader failed: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if got.Major() != MajorVersion || got.Minor() != MinorVersionOne {
		t.Fatalf("major/minor = %d/%d, want %d/%d", got.Major(), got.Minor(), MajorVersion, MinorVersionOne)
	}
	if got.Type.String() != "Authorization" {
		t.Fatalf("Type.String() = %q", got.Type.String())
	}
	if TypeAuthentication.String() != "Authentication" || TypeAccounting.String() != "Accounting" {
		t.Fatalf("unexpected PacketType strings")
	}
	if PacketType(0x99).String() != "PacketType(0x99)" {
		t.Fatalf("unexpected unknown PacketType string: %q", PacketType(0x99).String())
	}

	if _, err := DecodeHeader(raw[:HeaderLength-1]); !errors.Is(err, ErrTruncatedPacket) {
		t.Fatalf("short header err = %v, want ErrTruncatedPacket", err)
	}
	badVer := bytes.Clone(raw)
	badVer[0] = VersionByte(0x0b, 0)
	if _, err := DecodeHeader(badVer); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("bad version err = %v, want ErrBadVersion", err)
	}
	badType := bytes.Clone(raw)
	badType[1] = 0x09
	if _, err := DecodeHeader(badType); !errors.Is(err, ErrBadPacketType) {
		t.Fatalf("bad type err = %v, want ErrBadPacketType", err)
	}
}

func TestCryptBodyRFC8907VectorAndSymmetry(t *testing.T) {
	t.Parallel()
	hdr := Header{
		Version:   VersionByte(MajorVersion, MinorVersionDefault),
		Type:      TypeAuthentication,
		SeqNo:     1,
		Flags:     0,
		SessionID: 0x12345678,
	}
	secret := "shared-secret"
	// Longer than 2 MD5 blocks (32 bytes) to exercise MD5 chaining.
	plain := []byte("0123456789abcdefghijklmnopqrstuvwxyz-extra-bytes")
	orig := bytes.Clone(plain)

	// Compute expected pseudo-pad independently per RFC 8907 §4.5.
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], hdr.SessionID)
	m1 := md5.Sum(append(append(bytes.Clone(sid[:]), secret...), hdr.Version, hdr.SeqNo))
	m2 := md5.Sum(append(append(append(bytes.Clone(sid[:]), secret...), hdr.Version, hdr.SeqNo), m1[:]...))
	m3 := md5.Sum(append(append(append(bytes.Clone(sid[:]), secret...), hdr.Version, hdr.SeqNo), m2[:]...))
	pad := append(append(m1[:], m2[:]...), m3[:]...)

	want := make([]byte, len(plain))
	for i := range plain {
		want[i] = plain[i] ^ pad[i]
	}

	got := CryptBody(hdr, secret, plain)
	if !bytes.Equal(plain, orig) {
		t.Fatalf("CryptBody mutated input slice")
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("CryptBody mismatch:\ngot  %x\nwant %x", got, want)
	}
	dec := CryptBody(hdr, secret, got)
	if !bytes.Equal(dec, orig) {
		t.Fatalf("CryptBody decrypt roundtrip failed")
	}

	// FlagUnencrypted returns unmodified copy without mutating input.
	unencHdr := hdr
	unencHdr.Flags = FlagUnencrypted
	unenc := CryptBody(unencHdr, secret, plain)
	if !bytes.Equal(unenc, orig) {
		t.Fatalf("unencrypted CryptBody altered payload")
	}
	unenc[0] ^= 0xff
	if plain[0] != orig[0] {
		t.Fatalf("unencrypted CryptBody aliased input slice")
	}
}

func TestBodyRoundtrips(t *testing.T) {
	t.Parallel()

	t.Run("AuthenStart", func(t *testing.T) {
		in := AuthenStart{
			Action:    AuthenActionLogin,
			PrivLevel: 15,
			Type:      AuthenTypePAP,
			Service:   AuthenServiceLogin,
			User:      "alice",
			Port:      "tty0",
			RemAddr:   "192.0.2.10",
			Data:      []byte("s3cr3t"),
		}
		enc, err := in.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeAuthenStart(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Fatalf("got %+v, want %+v", out, in)
		}
		enc[0] = 0
		if _, err := DecodeAuthenStart(enc[:4]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated err = %v", err)
		}
		if _, err := DecodeAuthenStart(append(enc, 0)); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("extra byte err = %v", err)
		}
	})

	t.Run("AuthenReply", func(t *testing.T) {
		in := AuthenReply{
			Status:    AuthenStatusGetPass,
			Flags:     AuthenReplyFlagNoEcho,
			ServerMsg: "Password: ",
			Data:      []byte{1, 2, 3},
		}
		enc, err := in.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeAuthenReply(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Fatalf("got %+v, want %+v", out, in)
		}
		if _, err := DecodeAuthenReply(enc[:5]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated err = %v", err)
		}
		if _, err := DecodeAuthenReply(append(enc, 0)); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("extra byte err = %v", err)
		}
	})

	t.Run("AuthenContinue", func(t *testing.T) {
		in := AuthenContinue{
			UserMsg: "hunter2",
			Data:    []byte("ctx"),
			Flags:   AuthenContinueFlagAbort,
		}
		enc, err := in.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeAuthenContinue(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Fatalf("got %+v, want %+v", out, in)
		}
		if _, err := DecodeAuthenContinue(enc[:4]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated err = %v", err)
		}
		if _, err := DecodeAuthenContinue(append(enc, 0)); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("extra byte err = %v", err)
		}
	})

	t.Run("AuthorRequest", func(t *testing.T) {
		in := AuthorRequest{
			AuthenMethod:  0x06,
			PrivLevel:     15,
			AuthenType:    AuthenTypeASCII,
			AuthenService: AuthenServiceLogin,
			User:          "bob",
			Port:          "vty0",
			RemAddr:       "198.51.100.1",
			Args:          []string{"service=shell", "cmd=show"},
		}
		enc, err := in.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeAuthorRequest(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Fatalf("got %+v, want %+v", out, in)
		}
		if _, err := DecodeAuthorRequest(enc[:7]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated err = %v", err)
		}
		if _, err := DecodeAuthorRequest(enc[:9]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated arg lens err = %v", err)
		}
		if _, err := DecodeAuthorRequest(append(enc, 0)); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("extra byte err = %v", err)
		}
	})

	t.Run("AuthorResponse", func(t *testing.T) {
		in := AuthorResponse{
			Status:    AuthorStatusPassAdd,
			ServerMsg: "ok",
			Data:      []byte{0xaa},
			Args:      []string{"service=shell", "priv-lvl=15"},
		}
		enc, err := in.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeAuthorResponse(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Fatalf("got %+v, want %+v", out, in)
		}
		if _, err := DecodeAuthorResponse(enc[:5]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated err = %v", err)
		}
		if _, err := DecodeAuthorResponse(append(enc, 0)); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("extra byte err = %v", err)
		}
	})

	t.Run("AcctRequest", func(t *testing.T) {
		in := AcctRequest{
			Flags:         AcctFlagStart,
			AuthenMethod:  0x06,
			PrivLevel:     15,
			AuthenType:    AuthenTypePAP,
			AuthenService: AuthenServiceLogin,
			User:          "carol",
			Port:          "ssh0",
			RemAddr:       "203.0.113.5",
			Args:          []string{"task_id=42", "service=shell"},
		}
		enc, err := in.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeAcctRequest(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Fatalf("got %+v, want %+v", out, in)
		}
		if _, err := DecodeAcctRequest(enc[:8]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated err = %v", err)
		}
		if _, err := DecodeAcctRequest(append(enc, 0)); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("extra byte err = %v", err)
		}
	})

	t.Run("AcctReply", func(t *testing.T) {
		in := AcctReply{
			ServerMsg: "logged",
			Data:      []byte("d"),
			Status:    AcctStatusSuccess,
		}
		enc, err := in.Encode()
		if err != nil {
			t.Fatal(err)
		}
		out, err := DecodeAcctReply(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(out, in) {
			t.Fatalf("got %+v, want %+v", out, in)
		}
		if _, err := DecodeAcctReply(enc[:4]); !errors.Is(err, ErrTruncatedPacket) {
			t.Fatalf("truncated err = %v", err)
		}
		if _, err := DecodeAcctReply(append(enc, 0)); !errors.Is(err, ErrInvalidLength) {
			t.Fatalf("extra byte err = %v", err)
		}
	})
}

func TestVerifyCHAP(t *testing.T) {
	t.Parallel()
	pppID := byte(0x07)
	pw := "secretpass"
	challenge := []byte("random-challenge")
	sum := md5.Sum(append(append([]byte{pppID}, pw...), challenge...))

	if !VerifyCHAP(pppID, pw, challenge, sum[:]) {
		t.Fatalf("expected valid CHAP digest to verify")
	}
	if VerifyCHAP(pppID, "wrongpass", challenge, sum[:]) {
		t.Fatalf("expected wrong password to fail CHAP")
	}
	if VerifyCHAP(pppID+1, pw, challenge, sum[:]) {
		t.Fatalf("expected wrong pppID to fail CHAP")
	}
	if VerifyCHAP(pppID, pw, challenge, sum[:15]) {
		t.Fatalf("expected short response to fail CHAP")
	}
}

func TestReadPacketFrameLimitsAndErrors(t *testing.T) {
	t.Parallel()
	// Oversized length rejected without allocating body.
	hdr := Header{
		Version:   VersionByte(MajorVersion, MinorVersionDefault),
		Type:      TypeAuthentication,
		SeqNo:     1,
		SessionID: 1,
		Length:    100,
	}
	if _, _, _, err := ReadPacketFrame(bytes.NewReader(hdr.Encode()), 64); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("oversized err = %v, want ErrBodyTooLarge", err)
	}
	// Clean EOF between packets.
	if _, _, _, err := ReadPacketFrame(bytes.NewReader(nil), 64); !errors.Is(err, io.EOF) {
		t.Fatalf("empty EOF err = %v, want io.EOF", err)
	}
	// Truncated header.
	if _, _, _, err := ReadPacketFrame(bytes.NewReader(hdr.Encode()[:5]), 64); !errors.Is(err, ErrTruncatedPacket) {
		t.Fatalf("truncated header err = %v, want ErrTruncatedPacket", err)
	}
	// Truncated body.
	partial := append(hdr.Encode(), []byte("abc")...)
	if _, _, _, err := ReadPacketFrame(bytes.NewReader(partial), 128); !errors.Is(err, ErrTruncatedPacket) {
		t.Fatalf("truncated body err = %v, want ErrTruncatedPacket", err)
	}
	// EncodePacket / DecodePacket roundtrip.
	wire, err := EncodePacket(hdr, "k", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	gotHdr, gotBody, err := DecodePacket(wire, "k", 64)
	if err != nil {
		t.Fatal(err)
	}
	if gotHdr.Length != 5 || string(gotBody) != "hello" {
		t.Fatalf("got hdr=%+v body=%q", gotHdr, gotBody)
	}
	if _, _, err := DecodePacket(wire[:len(wire)-1], "k", 64); !errors.Is(err, ErrTruncatedPacket) {
		t.Fatalf("DecodePacket truncated err = %v", err)
	}
	if _, _, err := DecodePacket(wire, "k", 2); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("DecodePacket maxBody err = %v", err)
	}

	// Multi-window (> 4 KiB) body ReadPacketFrame roundtrip and mid-window truncation.
	largeBody := bytes.Repeat([]byte("tacacs-window-"), 700) // 9800 bytes (> 2 * 4096)
	largeWire, err := EncodePacket(hdr, "k", largeBody)
	if err != nil {
		t.Fatal(err)
	}
	lHdr, lRaw, lObf, err := ReadPacketFrame(bytes.NewReader(largeWire), MaxBodyLength)
	if err != nil {
		t.Fatalf("ReadPacketFrame large: %v", err)
	}
	if int(lHdr.Length) != len(largeBody) || !bytes.Equal(lRaw, largeWire) {
		t.Fatalf("large ReadPacketFrame wire mismatch: len=%d want=%d", lHdr.Length, len(largeBody))
	}
	if dec := CryptBody(lHdr, "k", lObf); !bytes.Equal(dec, largeBody) {
		t.Fatalf("large ReadPacketFrame decrypted body mismatch")
	}
	if _, _, _, err := ReadPacketFrame(bytes.NewReader(largeWire[:6000]), MaxBodyLength); !errors.Is(err, ErrTruncatedPacket) {
		t.Fatalf("mid-window truncated ReadPacketFrame err = %v, want ErrTruncatedPacket", err)
	}
}

func FuzzDecodePacket(f *testing.F) {
	hdr := Header{
		Version:   VersionByte(MajorVersion, MinorVersionDefault),
		Type:      TypeAuthentication,
		SeqNo:     1,
		SessionID: 42,
	}
	body, _ := (AuthenStart{
		Action:  AuthenActionLogin,
		Type:    AuthenTypePAP,
		Service: AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw"),
	}).Encode()
	wire, _ := EncodePacket(hdr, "secret", body)
	f.Add(wire)

	repHdr := Header{
		Version:   VersionByte(MajorVersion, MinorVersionDefault),
		Type:      TypeAuthentication,
		SeqNo:     2,
		SessionID: 42,
	}
	repBody, _ := (AuthenReply{Status: AuthenStatusGetPass, Flags: AuthenReplyFlagNoEcho, ServerMsg: "Password: "}).Encode()
	repWire, _ := EncodePacket(repHdr, "secret", repBody)
	f.Add(repWire)

	authHdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthorization, SeqNo: 1, SessionID: 7}
	authBody, _ := (AuthorRequest{User: "bob", Args: []string{"service=shell", "cmd=show"}}).Encode()
	authWire, _ := EncodePacket(authHdr, "secret", authBody)
	f.Add(authWire)

	acctHdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAccounting, SeqNo: 1, SessionID: 9}
	acctBody, _ := (AcctRequest{Flags: AcctFlagStart, User: "carol", Args: []string{"task_id=1"}}).Encode()
	acctWire, _ := EncodePacket(acctHdr, "secret", acctBody)
	f.Add(acctWire)

	f.Add(hdr.Encode())
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		h, b, err := DecodePacket(data, "secret", 16384)
		if err != nil {
			return
		}
		// CryptBody involution and exact frame re-encoding.
		if inv := CryptBody(h, "secret", CryptBody(h, "secret", b)); !bytes.Equal(inv, b) {
			t.Fatalf("CryptBody involution failed")
		}
		reWire, err := EncodePacket(h, "secret", b)
		if err != nil {
			t.Fatalf("EncodePacket failed after DecodePacket: %v", err)
		}
		if !bytes.Equal(reWire, data[:HeaderLength+int(h.Length)]) {
			t.Fatalf("EncodePacket wire mismatch")
		}

		checkBodyIdempotent := func(name string, reEnc []byte, encErr error) {
			if encErr != nil {
				t.Fatalf("%s re-encode failed: %v", name, encErr)
			}
			if !bytes.Equal(reEnc, b) {
				t.Fatalf("%s canonical byte mismatch:\ngot  %x\nwant %x", name, reEnc, b)
			}
		}

		switch h.Type {
		case TypeAuthentication:
			if h.SeqNo%2 == 1 {
				if h.SeqNo == 1 {
					if s, err := DecodeAuthenStart(b); err == nil {
						enc, eerr := s.Encode()
						checkBodyIdempotent("AuthenStart", enc, eerr)
					}
				} else {
					if c, err := DecodeAuthenContinue(b); err == nil {
						enc, eerr := c.Encode()
						checkBodyIdempotent("AuthenContinue", enc, eerr)
					}
				}
			} else {
				if r, err := DecodeAuthenReply(b); err == nil {
					enc, eerr := r.Encode()
					checkBodyIdempotent("AuthenReply", enc, eerr)
				}
			}
		case TypeAuthorization:
			if h.SeqNo%2 == 1 {
				if r, err := DecodeAuthorRequest(b); err == nil {
					enc, eerr := r.Encode()
					checkBodyIdempotent("AuthorRequest", enc, eerr)
				}
			} else {
				if r, err := DecodeAuthorResponse(b); err == nil {
					enc, eerr := r.Encode()
					checkBodyIdempotent("AuthorResponse", enc, eerr)
				}
			}
		case TypeAccounting:
			if h.SeqNo%2 == 1 {
				if r, err := DecodeAcctRequest(b); err == nil {
					enc, eerr := r.Encode()
					checkBodyIdempotent("AcctRequest", enc, eerr)
				}
			} else {
				if r, err := DecodeAcctReply(b); err == nil {
					enc, eerr := r.Encode()
					checkBodyIdempotent("AcctReply", enc, eerr)
				}
			}
		}
	})
}
