package syslogtest

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseMessageRFC5424Examples(t *testing.T) {
	t.Run("RFC5424_6.5_Example1_NoSD", func(t *testing.T) {
		raw := "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed for lonvick on /dev/pts/8"
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if msg.Format != FormatRFC5424 {
			t.Fatalf("Format = %v, want rfc5424", msg.Format)
		}
		if msg.Facility != FacAuth || msg.Severity != SevCrit || msg.PRI() != 34 {
			t.Fatalf("PRI = %d (%v/%v), want 34 (auth/crit)", msg.PRI(), msg.Facility, msg.Severity)
		}
		wantTS := time.Date(2003, 10, 11, 22, 14, 15, 3_000_000, time.UTC)
		if !msg.Timestamp.Equal(wantTS) {
			t.Fatalf("Timestamp = %v, want %v", msg.Timestamp, wantTS)
		}
		if msg.Hostname != "mymachine.example.com" || msg.AppName != "su" || msg.ProcID != "" || msg.MsgID != "ID47" {
			t.Fatalf("header = (%q, %q, %q, %q)", msg.Hostname, msg.AppName, msg.ProcID, msg.MsgID)
		}
		if len(msg.StructuredData) != 0 {
			t.Fatalf("StructuredData = %+v, want empty", msg.StructuredData)
		}
		if msg.HasBOM {
			t.Fatal("HasBOM = true, want false")
		}
		if msg.Msg != "'su root' failed for lonvick on /dev/pts/8" {
			t.Fatalf("Msg = %q", msg.Msg)
		}
		if string(msg.Raw) != raw {
			t.Fatalf("Raw mismatch")
		}
	})

	t.Run("RFC5424_6.5_Example2_OffsetAndBOM", func(t *testing.T) {
		raw := "<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - \xef\xbb\xbf%% It's time to make the do-nuts."
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if msg.Facility != FacLocal4 || msg.Severity != SevNotice {
			t.Fatalf("Facility/Severity = %v/%v, want local4/notice", msg.Facility, msg.Severity)
		}
		if msg.Hostname != "192.0.2.1" || msg.AppName != "myproc" || msg.ProcID != "8710" || msg.MsgID != "" {
			t.Fatalf("header = (%q, %q, %q, %q)", msg.Hostname, msg.AppName, msg.ProcID, msg.MsgID)
		}
		if !msg.HasBOM {
			t.Fatal("HasBOM = false, want true")
		}
		if msg.Msg != "%% It's time to make the do-nuts." {
			t.Fatalf("Msg = %q", msg.Msg)
		}
	})

	t.Run("RFC5424_6.5_Example3_WithSD", func(t *testing.T) {
		raw := `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] ` + "\xef\xbb\xbfAn application event log entry..."
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if len(msg.StructuredData) != 1 {
			t.Fatalf("len(SD) = %d, want 1", len(msg.StructuredData))
		}
		if v, ok := msg.SDParam("exampleSDID@32473", "eventSource"); !ok || v != "Application" {
			t.Fatalf("SDParam = (%q, %v), want (Application, true)", v, ok)
		}
		if _, ok := msg.SDParam("exampleSDID@32473", "missing"); ok {
			t.Fatal("expected missing param to return ok=false")
		}
		if _, ok := msg.SDParam("other@1", "eventSource"); ok {
			t.Fatal("expected missing SD-ID to return ok=false")
		}
		if !msg.HasBOM || msg.Msg != "An application event log entry..." {
			t.Fatalf("HasBOM=%v Msg=%q", msg.HasBOM, msg.Msg)
		}
	})

	t.Run("RFC5424_6.5_Example4_MultipleSD_NoMsg", func(t *testing.T) {
		raw := `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"][examplePriority@32473 class="high"]`
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if len(msg.StructuredData) != 2 {
			t.Fatalf("len(SD) = %d, want 2", len(msg.StructuredData))
		}
		if v, ok := msg.SDParam("examplePriority@32473", "class"); !ok || v != "high" {
			t.Fatalf("SDParam = (%q, %v), want (high, true)", v, ok)
		}
		if msg.Msg != "" {
			t.Fatalf("Msg = %q, want empty", msg.Msg)
		}
	})

	t.Run("AllNilValuesAndEscapedSDAndDuplicateParam", func(t *testing.T) {
		raw := `<14>1 - - - - - [id@1 a="quote\"slash\\bracket\]other\x" a="second"] hello`
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if !msg.Timestamp.IsZero() {
			t.Fatalf("Timestamp = %v, want zero", msg.Timestamp)
		}
		if msg.Hostname != "" || msg.AppName != "" || msg.ProcID != "" || msg.MsgID != "" {
			t.Fatalf("expected empty nil values, got %+v", msg)
		}
		params := msg.StructuredData[0].Params
		if len(params) != 2 {
			t.Fatalf("len(params) = %d, want 2", len(params))
		}
		wantVal := `quote"slash\bracket]other\x`
		if params[0].Value != wantVal {
			t.Fatalf("params[0].Value = %q, want %q", params[0].Value, wantVal)
		}
		if params[1].Value != "second" {
			t.Fatalf("params[1].Value = %q, want second", params[1].Value)
		}
	})
}

func TestParseMessageRFC5424ViolationsContinueDecoding(t *testing.T) {
	t.Run("NanosecondTimestampContinuesDecoding", func(t *testing.T) {
		raw := `<14>1 2026-12-02T19:40:00.123456789Z host app 12 ID1 - payload`
		msg, err := ParseMessage([]byte(raw))
		if !errors.Is(err, ErrInvalidRFC5424) || !errors.Is(msg.ParseErr, ErrInvalidRFC5424) {
			t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
		}
		if msg.Format != FormatRFC5424 || msg.MsgID != "ID1" || msg.Msg != "payload" {
			t.Fatalf("failed to continue decoding: %+v", msg)
		}
		if msg.Timestamp.Nanosecond() != 123456789 {
			t.Fatalf("Timestamp = %v, want .123456789", msg.Timestamp)
		}
	})

	t.Run("CommaFractionRejectedButDecoded", func(t *testing.T) {
		raw := `<14>1 2026-12-02T19:40:00,123Z host app 12 ID2 - payload`
		msg, err := ParseMessage([]byte(raw))
		if !errors.Is(err, ErrInvalidRFC5424) {
			t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
		}
		if msg.MsgID != "ID2" || msg.Msg != "payload" {
			t.Fatalf("failed to continue decoding: %+v", msg)
		}
	})

	t.Run("FieldLengthCapsRecordedAndContinued", func(t *testing.T) {
		longApp := strings.Repeat("a", 49)
		raw := `<14>1 - host ` + longApp + ` 1 ID3 - ok`
		msg, err := ParseMessage([]byte(raw))
		if !errors.Is(err, ErrInvalidRFC5424) {
			t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
		}
		if msg.AppName != longApp || msg.MsgID != "ID3" || msg.Msg != "ok" {
			t.Fatalf("unexpected decoded fields: %+v", msg)
		}
	})

	t.Run("DuplicateSDIDRecordedAndContinued", func(t *testing.T) {
		raw := `<14>1 - host app 1 ID4 [dup@1 a="1"][dup@1 b="2"] hi`
		msg, err := ParseMessage([]byte(raw))
		if !errors.Is(err, ErrInvalidRFC5424) {
			t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
		}
		if len(msg.StructuredData) != 2 || msg.Msg != "hi" {
			t.Fatalf("expected both SD elements and Msg, got %+v", msg)
		}
	})

	t.Run("InvalidUTF8AfterBOMRecorded", func(t *testing.T) {
		raw := append([]byte("<14>1 - host app 1 ID5 - "), 0xef, 0xbb, 0xbf, 0xff, 0xfe)
		msg, err := ParseMessage(raw)
		if !errors.Is(err, ErrInvalidRFC5424) {
			t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
		}
		if !msg.HasBOM || msg.MsgID != "ID5" {
			t.Fatalf("unexpected msg: %+v", msg)
		}
	})

	t.Run("InvalidUTF8InSDParamRecorded", func(t *testing.T) {
		raw := append([]byte(`<14>1 - host app 1 ID6 [sd@1 k="`), 0xff, '"', ']', ' ', 'o', 'k')
		msg, err := ParseMessage(raw)
		if !errors.Is(err, ErrInvalidRFC5424) {
			t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
		}
		if msg.Msg != "ok" {
			t.Fatalf("Msg = %q, want ok", msg.Msg)
		}
	})

	t.Run("TrailingNewlineWithNoMsgRecorded", func(t *testing.T) {
		raw := "<14>1 - host app 1 ID7 -\n"
		msg, err := ParseMessage([]byte(raw))
		if !errors.Is(err, ErrInvalidRFC5424) {
			t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
		}
		if msg.MsgID != "ID7" || msg.Msg != "\n" {
			t.Fatalf("unexpected msg: %+v", msg)
		}
	})

	t.Run("InvalidPrivateSDIDRecordedAndContinued", func(t *testing.T) {
		for _, badSD := range []string{`[@32473 a="1"]`, `[vendor@bogus a="1"]`} {
			raw := `<14>1 - host app 1 ID8 ` + badSD + ` ok`
			msg, err := ParseMessage([]byte(raw))
			if !errors.Is(err, ErrInvalidRFC5424) {
				t.Fatalf("%s: err = %v, want ErrInvalidRFC5424", badSD, err)
			}
			if msg.MsgID != "ID8" || msg.Msg != "ok" {
				t.Fatalf("%s: failed to continue decoding: %+v", badSD, msg)
			}
		}
	})
}

func TestParseMessageRFC5424FatalErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"unsupported_version_2", "<14>2 - host app - - - hello"},
		{"missing_fields", "<14>1 - host"},
		{"unescaped_bracket_in_sd", `<14>1 - host app - - [id@1 k="a]b"] hi`},
		{"unterminated_sd_quote", `<14>1 - host app - - [id@1 k="unterminated]`},
		{"trailing_backslash_in_sd", `<14>1 - host app - - [id@1 k="abc\`},
		{"missing_sd_close", `<14>1 - host app - - [id@1 k="v"`},
		{"bad_sd_start", `<14>1 - host app - - bad hello`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := ParseMessage([]byte(tc.raw))
			if !errors.Is(err, ErrInvalidRFC5424) {
				t.Fatalf("err = %v, want ErrInvalidRFC5424", err)
			}
			if msg.Format != FormatRFC5424 {
				t.Fatalf("Format = %v, want rfc5424", msg.Format)
			}
			if string(msg.Raw) != tc.raw {
				t.Fatalf("Raw = %q, want %q", msg.Raw, tc.raw)
			}
		})
	}
}

func TestParseMessageRFC3164AndGoLogSyslog(t *testing.T) {
	t.Run("StandardRFC3164SingleDigitDay", func(t *testing.T) {
		raw := "<34>Oct  5 22:14:15 mymachine su[42]: 'su root' failed"
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if msg.Format != FormatRFC3164 {
			t.Fatalf("Format = %v, want rfc3164", msg.Format)
		}
		if msg.Timestamp.Year() != 0 || msg.Timestamp.Month() != time.October || msg.Timestamp.Day() != 5 || msg.Timestamp.Hour() != 22 {
			t.Fatalf("Timestamp = %v", msg.Timestamp)
		}
		if msg.Hostname != "mymachine" || msg.AppName != "su" || msg.ProcID != "42" || msg.Msg != "'su root' failed" {
			t.Fatalf("parsed = (%q, %q, %q, %q)", msg.Hostname, msg.AppName, msg.ProcID, msg.Msg)
		}
	})

	t.Run("IPv6AndAddrPortHostnamesNotMisreadAsTag", func(t *testing.T) {
		raw6 := "<14>Oct 11 22:14:15 fe80::1 myapp[99]: hello ipv6"
		msg, err := ParseMessage([]byte(raw6))
		if err != nil {
			t.Fatalf("ParseMessage ipv6 error: %v", err)
		}
		if msg.Hostname != "fe80::1" || msg.AppName != "myapp" || msg.ProcID != "99" || msg.Msg != "hello ipv6" {
			t.Fatalf("ipv6 parsed = (%q, %q, %q, %q)", msg.Hostname, msg.AppName, msg.ProcID, msg.Msg)
		}

		rawAP := "<30>2026-12-02T19:40:00+08:00 127.0.0.1:54321 myapp[99]: hello addrport"
		msg2, err := ParseMessage([]byte(rawAP))
		if err != nil {
			t.Fatalf("ParseMessage addrport error: %v", err)
		}
		if msg2.Hostname != "127.0.0.1:54321" || msg2.AppName != "myapp" || msg2.ProcID != "99" || msg2.Msg != "hello addrport" {
			t.Fatalf("addrport parsed = (%q, %q, %q, %q)", msg2.Hostname, msg2.AppName, msg2.ProcID, msg2.Msg)
		}
	})

	t.Run("LongExecutablePathTag", func(t *testing.T) {
		longTag := "/usr/local/libexec/very-long-service-binary-name"
		raw := "<30>Dec  2 19:40:00 " + longTag + "[777]: started"
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if msg.Hostname != "" || msg.AppName != longTag || msg.ProcID != "777" || msg.Msg != "started" {
			t.Fatalf("parsed = (%q, %q, %q, %q)", msg.Hostname, msg.AppName, msg.ProcID, msg.Msg)
		}
	})

	t.Run("HeaderlessTagFallbackExtractsTagAndMsgWithErr", func(t *testing.T) {
		raw := "<12>pyapp: hello without timestamp"
		msg, err := ParseMessage([]byte(raw))
		if !errors.Is(err, ErrInvalidRFC3164) {
			t.Fatalf("err = %v, want ErrInvalidRFC3164", err)
		}
		if msg.AppName != "pyapp" || msg.Msg != "hello without timestamp" {
			t.Fatalf("parsed = (%q, %q)", msg.AppName, msg.Msg)
		}
	})

	t.Run("GoLogSyslogNetworkRFC3339", func(t *testing.T) {
		raw := "<30>2026-12-02T19:40:00+08:00 devbox myservice[1234]: hello world\n"
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if msg.Format != FormatRFC3164 || msg.Facility != FacDaemon || msg.Severity != SevInfo {
			t.Fatalf("got format=%v fac=%v sev=%v", msg.Format, msg.Facility, msg.Severity)
		}
		if msg.Hostname != "devbox" || msg.AppName != "myservice" || msg.ProcID != "1234" {
			t.Fatalf("parsed = (%q, %q, %q)", msg.Hostname, msg.AppName, msg.ProcID)
		}
		// UDP raw newline preserved verbatim.
		if msg.Msg != "hello world\n" {
			t.Fatalf("Msg = %q, want %q", msg.Msg, "hello world\n")
		}
	})

	t.Run("GoLogSyslogUnixNoHostname", func(t *testing.T) {
		raw := "<30>Dec  2 19:40:00 myservice[1234]: unix msg\n"
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if msg.Hostname != "" || msg.AppName != "myservice" || msg.ProcID != "1234" || msg.Msg != "unix msg\n" {
			t.Fatalf("parsed = (%q, %q, %q, %q)", msg.Hostname, msg.AppName, msg.ProcID, msg.Msg)
		}
	})

	t.Run("TagWithoutSpaceBeforeMsg", func(t *testing.T) {
		raw := "<14>Oct 11 22:14:15 host app[7]:no-space msg"
		msg, err := ParseMessage([]byte(raw))
		if err != nil {
			t.Fatalf("ParseMessage error: %v", err)
		}
		if msg.AppName != "app" || msg.ProcID != "7" || msg.Msg != "no-space msg" {
			t.Fatalf("parsed = (%q, %q, %q)", msg.AppName, msg.ProcID, msg.Msg)
		}
	})

	t.Run("InvalidRFC3164TimestampsRejected", func(t *testing.T) {
		bad := []string{
			"<14>oct 11 22:14:15 host app: lowercase month",
			"<14>Oct 05 22:14:15 host app: zero-padded day",
			"<14>Oct 11 22:14:15",
			"<14>2026-12-02T19:40:00Z",
			"<14>Oct 11 22:14:15 host",
			"<14>no timestamp here",
		}
		for _, raw := range bad {
			msg, err := ParseMessage([]byte(raw))
			if !errors.Is(err, ErrInvalidRFC3164) {
				t.Fatalf("%q: err = %v, want ErrInvalidRFC3164", raw, err)
			}
			if msg.Format != FormatRFC3164 {
				t.Fatalf("%q: Format = %v, want rfc3164", raw, msg.Format)
			}
		}
	})
}

func TestParseMessagePRIAndMutationIsolation(t *testing.T) {
	for _, bad := range []string{"", "no pri", "<>", "<01>x", "<192>x", "<-1>x", "<abc>x", "<12"} {
		msg, err := ParseMessage([]byte(bad))
		if !errors.Is(err, ErrInvalidPRI) {
			t.Fatalf("%q: err = %v, want ErrInvalidPRI", bad, err)
		}
		if msg.Format != FormatUnknown {
			t.Fatalf("%q: Format = %v, want unknown", bad, msg.Format)
		}
	}

	// Valid boundary PRI values 0 and 191.
	m0, err := ParseMessage([]byte("<0>1 - - - - - - zero"))
	if err != nil || m0.Facility != FacKern || m0.Severity != SevEmerg || m0.PRI() != 0 {
		t.Fatalf("PRI 0 failed: %+v err=%v", m0, err)
	}
	m191, err := ParseMessage([]byte("<191>1 - - - - - - max"))
	if err != nil || m191.Facility != FacLocal7 || m191.Severity != SevDebug || m191.PRI() != 191 {
		t.Fatalf("PRI 191 failed: %+v err=%v", m191, err)
	}

	// Mutating input slice must not affect msg.Raw.
	in := []byte("<14>1 - - - - - - hi")
	msg, err := ParseMessage(in)
	if err != nil {
		t.Fatal(err)
	}
	in[0] = 'X'
	if !bytes.HasPrefix(msg.Raw, []byte("<14>")) {
		t.Fatalf("Raw aliased caller slice: %q", msg.Raw)
	}
}

func TestEnumStringers(t *testing.T) {
	if FacLocal7.String() != "local7" || Facility(99).String() != "facility(99)" {
		t.Fatalf("unexpected Facility strings: %q %q", FacLocal7, Facility(99))
	}
	if SevDebug.String() != "debug" || Severity(99).String() != "severity(99)" {
		t.Fatalf("unexpected Severity strings: %q %q", SevDebug, Severity(99))
	}
	if FormatRFC5424.String() != "rfc5424" || FormatRFC3164.String() != "rfc3164" || FormatUnknown.String() != "unknown" {
		t.Fatalf("unexpected Format strings")
	}
	if FramingNone.String() != "none" || FramingOctetCounting.String() != "octet-counting" || FramingNonTransparent.String() != "non-transparent" {
		t.Fatalf("unexpected Framing strings")
	}
}

func FuzzParseMessage(f *testing.F) {
	seeds := []string{
		`<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - 'su root' failed`,
		`<165>1 2003-10-11T22:14:15.003Z host evntslog - ID47 [sd@32473 a="\"\\\]" a="2"][sd2@1] ` + "\xef\xbb\xbfhello",
		`<14>1 - - - - - -`,
		`<34>Oct  5 22:14:15 fe80::1 su[42]: 'su root' failed`,
		`<30>2026-12-02T19:40:00+08:00 devbox app[123]: hello`,
		`<30>Dec  2 19:40:00 app[123]: unix msg`,
		`<14>2 - host app - - - bad version`,
		``,
		`<999>`,
		`<14>1 - host app - - [id@1 k="unterminated`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := ParseMessage(data)
		if (err != nil) != (msg.ParseErr != nil) {
			t.Fatalf("err=%v but msg.ParseErr=%v", err, msg.ParseErr)
		}
		if !bytes.Equal(msg.Raw, data) {
			t.Fatalf("Raw mismatch")
		}
	})
}
