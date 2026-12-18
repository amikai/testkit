package syslogtest

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
)

func TestCloneMessageAndTLSStateIsolation(t *testing.T) {
	certA := &x509.Certificate{Raw: []byte{1}}
	certB := &x509.Certificate{Raw: []byte{2}}
	orig := Message{
		Raw: []byte("<14>1 - - - - - - hi"),
		StructuredData: []SDElement{
			{ID: "a@1", Params: []SDParam{{Name: "k", Value: "v"}}},
		},
		TLS: &tls.ConnectionState{
			PeerCertificates:            []*x509.Certificate{certA},
			VerifiedChains:              [][]*x509.Certificate{{certA}},
			SignedCertificateTimestamps: [][]byte{{0xaa, 0xbb}},
			OCSPResponse:                []byte{0xcc, 0xdd},
			TLSUnique:                   []byte{0xee, 0xff},
		},
	}

	cp := cloneMessage(orig)
	cp.Raw[0] = 'X'
	cp.StructuredData[0].Params[0].Value = "mutated"
	cp.TLS.PeerCertificates[0] = certB
	cp.TLS.VerifiedChains[0][0] = certB
	cp.TLS.SignedCertificateTimestamps[0][0] = 0x00
	cp.TLS.OCSPResponse[0] = 0x00
	cp.TLS.TLSUnique[0] = 0x00

	if orig.Raw[0] != '<' {
		t.Fatalf("orig.Raw mutated: %q", orig.Raw)
	}
	if orig.StructuredData[0].Params[0].Value != "v" {
		t.Fatalf("orig.StructuredData mutated: %+v", orig.StructuredData)
	}
	if orig.TLS.PeerCertificates[0] != certA || orig.TLS.VerifiedChains[0][0] != certA {
		t.Fatal("orig.TLS certificate slices mutated")
	}
	if orig.TLS.SignedCertificateTimestamps[0][0] != 0xaa || orig.TLS.OCSPResponse[0] != 0xcc || orig.TLS.TLSUnique[0] != 0xee {
		t.Fatal("orig.TLS byte slices mutated")
	}

	emptyClone := cloneMessage(Message{TLS: &tls.ConnectionState{}})
	if emptyClone.Raw != nil || emptyClone.StructuredData != nil || emptyClone.TLS == nil {
		t.Fatalf("unexpected emptyClone fields: %+v", emptyClone)
	}
}

func TestMessageParserExactBoundaries(t *testing.T) {
	t.Run("PRI_And_VersionBoundaries", func(t *testing.T) {
		for _, badPRI := range []string{"<12345", "<1a>x", "<1/>x", "<1:>x", "<00>x"} {
			if _, err := ParseMessage([]byte(badPRI)); !errors.Is(err, ErrInvalidPRI) {
				t.Fatalf("ParseMessage(%q) err = %v, want ErrInvalidPRI", badPRI, err)
			}
		}
		// 3-byte valid PRI with empty body fails RFC 3164, not PRI.
		if msg, err := ParseMessage([]byte("<0>")); !errors.Is(err, ErrInvalidRFC3164) || msg.Facility != FacKern {
			t.Fatalf("ParseMessage(\"<0>\") = (%+v, %v)", msg, err)
		}

		// Version parsing: 1..3 digits followed by SP are RFC 5424; 0-prefixed or 4+ digits fall back to RFC 3164.
		for _, tc := range []struct {
			raw     string
			wantVer string
		}{
			{"<14>9 - - - - - -", "unsupported version 9"},
			{"<14>10 - - - - - -", "unsupported version 10"},
			{"<14>19 - - - - - -", "unsupported version 19"},
			{"<14>123 - - - - - -", "unsupported version 123"},
		} {
			msg, err := ParseMessage([]byte(tc.raw))
			if msg.Format != FormatRFC5424 || !errors.Is(err, ErrInvalidRFC5424) || !strings.Contains(err.Error(), tc.wantVer) {
				t.Fatalf("%q: got format=%v err=%v, want %q", tc.raw, msg.Format, err, tc.wantVer)
			}
		}
		if msg, err := ParseMessage([]byte("<14>1 ")); msg.Format != FormatRFC5424 || !errors.Is(err, ErrInvalidRFC5424) {
			t.Fatalf("\"<14>1 \": got (%v, %v)", msg.Format, err)
		}
		for _, rfc3164Fallback := range []string{"<14>0 - - - - - -", "<14>1234 - - - - - -", "<14>12"} {
			if msg, _ := ParseMessage([]byte(rfc3164Fallback)); msg.Format != FormatRFC3164 {
				t.Fatalf("%q: Format = %v, want FormatRFC3164", rfc3164Fallback, msg.Format)
			}
		}
	})

	t.Run("RFC5424_FieldLengthCapsPrintableBoundsAndFirstErrorPrecedence", func(t *testing.T) {
		h255 := "!" + strings.Repeat("h", 253) + "~"
		a48 := "!" + strings.Repeat("a", 46) + "~"
		p128 := "!" + strings.Repeat("p", 126) + "~"
		m32 := "!" + strings.Repeat("m", 30) + "~"

		validMax := "<14>1 2026-12-02T19:40:00.9+23:59 " + h255 + " " + a48 + " " + p128 + " " + m32 + " - ok"
		msg, err := ParseMessage([]byte(validMax))
		if err != nil {
			t.Fatalf("valid max-cap RFC 5424 failed: %v", err)
		}
		if msg.Hostname != h255 || msg.AppName != a48 || msg.ProcID != p128 || msg.MsgID != m32 {
			t.Fatal("max-cap tokens were not preserved")
		}

		// Single-char non-dash and leading-dash tokens are preserved (not mistaken for NILVALUE "-").
		dashMsg, err := ParseMessage([]byte("<14>1 2026-12-02T19:40:00-09:19 x -a y -m - body"))
		if err != nil || dashMsg.Hostname != "x" || dashMsg.AppName != "-a" || dashMsg.ProcID != "y" || dashMsg.MsgID != "-m" {
			t.Fatalf("dash tokens = (%+v, %v)", dashMsg, err)
		}

		// Soft length-cap violations at max+1 for each field, plus first-error-wins precedence.
		softViolations := []struct {
			raw     string
			wantSub string
		}{
			{"<14>1 - " + strings.Repeat("h", 256) + " a p m - ok", "hostname length 256"},
			{"<14>1 - h " + strings.Repeat("a", 49) + " p m - ok", "app-name length 49"},
			{"<14>1 - h a " + strings.Repeat("p", 129) + " m - ok", "procid length 129"},
			{"<14>1 - h a p " + strings.Repeat("m", 33) + " - ok", "msgid length 33"},
			{"<14>1 2026-12-02T19:40:00.123456789Z h " + strings.Repeat("a", 49) + " p m - ok", "timestamp"},
			{"<14>1 2026-01-02T3:04:05Z h a p m - ok", "too short"},
			{"<14>1 2026-01-02T3:04:05.123Z h a p m - ok", "invalid date/time separators"},
			{"<14>1 2026-12-02T19:40:00+24:00 h a p m - ok", "timezone offset out of range"},
			{"<14>1 2026-12-02T19:40:00+12:60 h a p m - ok", "timezone offset out of range"},
		}
		for _, tc := range softViolations {
			_, err := ParseMessage([]byte(tc.raw))
			if !errors.Is(err, ErrInvalidRFC5424) || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("%q: err = %v, want substring %q", tc.wantSub, err, tc.wantSub)
			}
		}

		// Fatal header token truncation, double spaces, and non-printable ASCII boundaries (0x20, 0x1f, 0x7f).
		fatalHeaders := []string{
			"<14>1  - - - - -",
			"<14>1 -",
			"<14>1 - h",
			"<14>1 - h a",
			"<14>1 - h a p",
			"<14>1 - h a p m",
			"<14>1 -  a p m -",
			"<14>1 - h\x1f a p m -",
			"<14>1 - h\x7f a p m -",
			"<14>1 - h  p m -",
			"<14>1 - h a\x7f p m -",
			"<14>1 - h a  m -",
			"<14>1 - h a p\x7f m -",
			"<14>1 - h a p  -",
			"<14>1 - h a p m\x7f -",
		}
		for _, raw := range fatalHeaders {
			if _, err := ParseMessage([]byte(raw)); !errors.Is(err, ErrInvalidRFC5424) {
				t.Fatalf("fatal header %q: err = %v, want ErrInvalidRFC5424", raw, err)
			}
		}
	})

	t.Run("ValidateRFC5424TimestampSyntaxDirect", func(t *testing.T) {
		validTS := []string{
			"2026-12-02T19:40:00Z",
			"2026-12-02T19:40:00.0Z",
			"2026-12-02T19:40:00.9Z",
			"2026-12-02T19:40:00.123456Z",
			"2026-12-02T19:40:00+00:00",
			"2026-12-02T19:40:00+23:59",
			"2026-12-02T19:40:00-19:09",
		}
		for _, s := range validTS {
			if err := validateRFC5424TimestampSyntax(s); err != nil {
				t.Fatalf("validateRFC5424TimestampSyntax(%q) = %v, want nil", s, err)
			}
		}

		invalidTS := []string{
			"2026-12-02T19:40:0Z",
			"2026/12-02T19:40:00Z",
			"2026-12/02T19:40:00Z",
			"2026-12-02_19:40:00Z",
			"2026-12-02T19_40:00Z",
			"2026-12-02T19:40_00Z",
			"202a-12-02T19:40:00Z",
			"202/-12-02T19:40:00Z",
			"2026-12-02T19:40:00.Z",
			"2026-12-02T19:40:00.1234567Z",
			"2026-12-02T19:40:00,1Z",
			"2026-12-02T19:40:00",
			"2026-12-02T19:40:00+1:00",
			"2026-12-02T19:40:00*12:00",
			"2026-12-02T19:40:00+12_00",
			"2026-12-02T19:40:00+1/:00",
			"2026-12-02T19:40:00+1::00",
			"2026-12-02T19:40:00+24:00",
			"2026-12-02T19:40:00+23:60",
			"2026-12-02T19:40:00+23:69",
		}
		for _, s := range invalidTS {
			if err := validateRFC5424TimestampSyntax(s); err == nil {
				t.Fatalf("validateRFC5424TimestampSyntax(%q) = nil, want error", s)
			}
		}
	})

	t.Run("StructuredDataExactBoundaries", func(t *testing.T) {
		id32 := "!" + strings.Repeat("i", 24) + "~@0.909"
		if len(id32) != 32 {
			t.Fatalf("id32 len = %d", len(id32))
		}
		param32 := "!" + strings.Repeat("k", 30) + "~"
		validSD := `<14>1 - - - - - [` + id32 + ` ` + param32 + `="ok"] msg`
		msg, err := ParseMessage([]byte(validSD))
		if err != nil {
			t.Fatalf("valid 32-char SD failed: %v", err)
		}
		if v, ok := msg.SDParam(id32, param32); !ok || v != "ok" {
			t.Fatalf("SDParam = (%q, %v)", v, ok)
		}

		// Both SD-ID and SD-PARAM > 32: first soft error (SD-ID) wins.
		bothLong := `<14>1 - - - - - [` + strings.Repeat("i", 33) + ` ` + strings.Repeat("k", 33) + `="v"]`
		if _, err := ParseMessage([]byte(bothLong)); !errors.Is(err, ErrInvalidRFC5424) || !strings.Contains(err.Error(), "SD-ID") {
			t.Fatalf("bothLong err = %v, want SD-ID error first", err)
		}
		onlyParamLong := `<14>1 - - - - - [id@1 ` + strings.Repeat("k", 33) + `="v"]`
		if _, err := ParseMessage([]byte(onlyParamLong)); !errors.Is(err, ErrInvalidRFC5424) || !strings.Contains(err.Error(), "SD-PARAM") {
			t.Fatalf("onlyParamLong err = %v, want SD-PARAM error", err)
		}

		for _, badSDID := range []string{"a@", "a@1..2", "a@1@2", "a@1/", "a@1:"} {
			raw := `<14>1 - - - - - [` + badSDID + ` k="v"]`
			if _, err := ParseMessage([]byte(raw)); !errors.Is(err, ErrInvalidRFC5424) {
				t.Fatalf("badSDID %q: err = %v, want ErrInvalidRFC5424", badSDID, err)
			}
		}

		fatalSDs := []string{
			"<14>1 - - - - - ",
			"<14>1 - - - - - []",
			"<14>1 - - - - - [\x1f]",
			"<14>1 - - - - - [\x7f]",
			"<14>1 - - - - - [id@1",
			"<14>1 - - - - - [id@1 ]",
			"<14>1 - - - - - [id@1 k",
			"<14>1 - - - - - [id@1 k=",
			"<14>1 - - - - - [id@1 k]",
			"<14>1 - - - - - [id@1 k=v]",
			`<14>1 - - - - - [id@1 k!"v"]`,
		}
		for _, raw := range fatalSDs {
			if _, err := ParseMessage([]byte(raw)); !errors.Is(err, ErrInvalidRFC5424) {
				t.Fatalf("fatal SD %q: err = %v, want ErrInvalidRFC5424", raw, err)
			}
		}
	})

	t.Run("RFC3164_StampAndBSDTagBoundaries", func(t *testing.T) {
		validStamps := []string{
			"<14>Jan  1 00:00:00 host msg",
			"<14>Feb  9 09:59:59 host msg",
			"<14>Mar 10 19:09:00 host msg",
			"<14>Oct 19 23:59:59 host msg",
			"<14>Dec 30 12:34:56 host msg",
			"<14>Dec 31 23:59:59 host msg",
			"<14>Dec 31 23:59:59  app[1]: double-space-after-stamp",
		}
		for _, raw := range validStamps {
			if _, err := ParseMessage([]byte(raw)); err != nil {
				t.Fatalf("valid RFC 3164 %q failed: %v", raw, err)
			}
		}

		if stampOnly, err := ParseMessage([]byte("<14>Oct 11 22:14:15")); !errors.Is(err, ErrInvalidRFC3164) || stampOnly.Timestamp.IsZero() {
			t.Fatalf("15-byte stampOnly = (%v, %v), want parsed Timestamp + ErrInvalidRFC3164", stampOnly.Timestamp, err)
		}

		invalid3164 := []string{
			"<14>Oct 11 22:14:15X host msg",
			"<14>OctX11 22:14:15 host msg",
			"<14>Oct 11X22:14:15 host msg",
			"<14>Oct 11 22X14:15 host msg",
			"<14>Oct 11 22:14X15 host msg",
			"<14>Oct  0 22:14:15 host msg",
			"<14>Oct  / 22:14:15 host msg",
			"<14>Oct  : 22:14:15 host msg",
			"<14>Oct 1/ 22:14:15 host msg",
			"<14>Oct 1: 22:14:15 host msg",
			"<14>Oct 32 22:14:15 host msg",
			"<14>Oct 40 22:14:15 host msg",
			"<14>Oct 11 2/:14:15 host msg",
			"<14>Oct 11 2::14:15 host msg",
			"<14>Oct 11 22:14:15 ",
			"<14>Oct 11 22:14:15 host ",
		}
		for _, raw := range invalid3164 {
			if _, err := ParseMessage([]byte(raw)); !errors.Is(err, ErrInvalidRFC3164) {
				t.Fatalf("invalid RFC 3164 %q: err = %v, want ErrInvalidRFC3164", raw, err)
			}
		}

		// Exact 256-char BSD tag with boundary ASCII '!' (0x21) and '~' (0x7e) vs 257-char non-tag.
		tag256 := "!" + strings.Repeat("t", 254) + "~"
		m256, err := ParseMessage([]byte("<14>Oct 11 22:14:15 host " + tag256 + ": ok"))
		if err != nil || m256.AppName != tag256 || m256.Msg != "ok" {
			t.Fatalf("256-char tag = (%+v, %v)", m256, err)
		}
		tag257 := strings.Repeat("t", 257)
		m257, err := ParseMessage([]byte("<14>Oct 11 22:14:15 host " + tag257 + ": ok"))
		if err != nil || m257.AppName != "" {
			t.Fatalf("257-char token should not be parsed as tag: AppName=%q err=%v", m257.AppName, err)
		}

		// Tokens that must NOT split as BSD tags (leading colon, leading bracket, unclosed bracket, bad chars).
		nonTags := []string{
			":leading-colon",
			"[123]: leading-bracket",
			"app[123: unclosed-bracket",
			"app[]: empty-procid",
			"app[\x7f]: control-in-procid",
			"a]b: stray-close-bracket",
			"a\x1fb: control-in-tag",
			"a\x7fb: del-in-tag",
		}
		for _, body := range nonTags {
			m, err := ParseMessage([]byte("<14>Oct 11 22:14:15 host " + body))
			if err != nil || m.AppName != "" || m.Msg != body {
				t.Fatalf("non-tag %q parsed as AppName=%q Msg=%q err=%v", body, m.AppName, m.Msg, err)
			}
		}
	})
}
