package smtptest

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/amikai/testkit/internal/tlstest"
	"github.com/amikai/testkit/wiretest"
)

func FuzzReadLine(f *testing.F) {
	f.Add([]byte("EHLO client.test\r\n"), 512, uint8(64))
	f.Add([]byte("\r\n"), 2, uint8(16))
	f.Add([]byte("\r\n"), 1, uint8(16))
	f.Add([]byte("bare\nlf\r\n"), 512, uint8(16))
	f.Add([]byte("bare\rcr\r\n"), 512, uint8(16))
	f.Add([]byte("trailing-cr\r"), 512, uint8(16))
	f.Add([]byte("unterminated"), 512, uint8(16))
	f.Add([]byte(strings.Repeat("a", 600)+"\r\nOK\r\n"), 512, uint8(32))
	f.Add([]byte("first\r\n"+strings.Repeat("b", 40)+"\r\nthird\r\n"), 20, uint8(16))

	f.Fuzz(func(t *testing.T, data []byte, limit int, rawBufSize uint8) {
		if limit > 1<<16 {
			limit = 1 << 16
		}
		if limit < -16 {
			limit = -16
		}
		bufSize := 16 + int(rawBufSize)*2
		r := bytes.NewReader(data)
		br := bufio.NewReaderSize(r, bufSize)

		rem := data
		for {
			line, consumed, err := readLine(br, limit)
			unread := br.Buffered() + r.Len()
			wantConsumed := len(rem) - unread
			if consumed != wantConsumed {
				t.Fatalf("consumed = %d, want %d (rem=%d unread=%d err=%v)", consumed, wantConsumed, len(rem), unread, err)
			}

			kind, idx := classifyNextLine(rem)
			switch kind {
			case lineEmptyEOF, lineUnterminatedEOF:
				if !errors.Is(err, io.EOF) || line != nil || consumed != len(rem) {
					t.Fatalf("EOF case: got (line=%q, consumed=%d, err=%v), want (nil, %d, io.EOF)", line, consumed, err, len(rem))
				}
				return

			case lineBareLF:
				if !errors.Is(err, errBareNewline) || line != nil || consumed != idx+1 {
					t.Fatalf("bare LF at %d: got (line=%q, consumed=%d, err=%v)", idx, line, consumed, err)
				}
				return

			case lineBareCR:
				if !errors.Is(err, errBareNewline) || line != nil || consumed < idx+1 {
					t.Fatalf("bare CR at %d: got (line=%q, consumed=%d, err=%v)", idx, line, consumed, err)
				}
				return

			case lineValidCRLF:
				lineBytes := idx + 2
				if consumed != lineBytes {
					t.Fatalf("CRLF line consumed = %d, want %d", consumed, lineBytes)
				}
				if lineBytes > limit {
					if !errors.Is(err, errLineTooLong) || line != nil {
						t.Fatalf("overlong line (%d > %d): got (line=%q, err=%v), want (nil, errLineTooLong)", lineBytes, limit, line, err)
					}
				} else {
					if err != nil {
						t.Fatalf("valid line (%d <= %d) unexpected err = %v", lineBytes, limit, err)
					}
					if !bytes.Equal(line, rem[:idx]) {
						t.Fatalf("line = %q, want %q", line, rem[:idx])
					}
					if bytes.ContainsAny(line, "\r\n") {
						t.Fatalf("returned line contains CR or LF: %q", line)
					}
				}
				rem = rem[consumed:]
			}
		}
	})
}

type nextLineKind uint8

const (
	lineEmptyEOF nextLineKind = iota
	lineUnterminatedEOF
	lineBareLF
	lineBareCR
	lineValidCRLF
)

func classifyNextLine(b []byte) (nextLineKind, int) {
	if len(b) == 0 {
		return lineEmptyEOF, 0
	}
	for i, c := range b {
		switch c {
		case '\n':
			return lineBareLF, i
		case '\r':
			if i+1 < len(b) && b[i+1] == '\n' {
				return lineValidCRLF, i
			}
			return lineBareCR, i
		}
	}
	return lineUnterminatedEOF, len(b)
}

func FuzzParsePathAndCommandLimit(f *testing.F) {
	f.Add("MAIL", "FROM:<alice@example.com> SIZE=123 AUTH=alice+40example.com SMTPUTF8", "quoted")
	f.Add("MAIL", "FROM:<用戶@例子.測試> SMTPUTF8", "utf8")
	f.Add("MAIL", "FROM:<>", " SIZE=1 AUTH=x")
	f.Add("MAIL", `FROM:<"a AUTH=x SIZE=1 SMTPUTF8"@example.com>`, `a"b\c> SIZE=1 AUTH=y`)
	f.Add("MAIL", "FROM:<@relay.one,@relay.two:bob@example.com> BODY=8BITMIME", "")
	f.Add("MAIL", "FROM:<@relay.only:>", "SIZE=9")
	f.Add("RCPT", "TO:<Postmaster>", "AUTH=smuggled")
	f.Add("RCPT", `TO:<"weird>local"@example.com> SIZE=10`, "SIZE=10")
	f.Add("MAIL", `FROM:<"John \"J\" Doe"@example.com>`, "a b")
	f.Add("BDAT", "128 LAST", "")

	f.Fuzz(func(t *testing.T, verb, arg, localRaw string) {
		upperVerb := strings.ToUpper(verb)

		for _, kw := range []string{"FROM:", "TO:", verb} {
			path, params, ok := parsePath(arg, kw)
			if ok {
				if len(arg) < len(kw) || !strings.EqualFold(arg[:len(kw)], kw) {
					t.Fatalf("parsePath(%q, %q) matched without keyword prefix", arg, kw)
				}
				for _, p := range params {
					if p == "" || strings.Contains(p, " ") {
						t.Fatalf("parsePath(%q, %q) returned invalid param token %q", arg, kw, p)
					}
				}
				ascOK := looksLikeMailbox(path)
				utfOK, nonASCII := looksLikeUTF8Mailbox(path)
				if !nonASCII && ascOK != utfOK {
					t.Fatalf("ASCII mailbox mismatch on %q: looksLikeMailbox=%v looksLikeUTF8Mailbox=%v", path, ascOK, utfOK)
				}
			}
		}
		_, _, _ = parseBDATArg(arg)

		gotLimit := commandLimit(upperVerb, arg)
		if upperVerb != "MAIL" {
			if gotLimit != maxCommandLine {
				t.Fatalf("commandLimit(%q, %q) = %d, want %d", upperVerb, arg, gotLimit, maxCommandLine)
			}
		} else {
			_, params, ok := parsePath(arg, "FROM:")
			if !ok {
				if gotLimit != maxCommandLine {
					t.Fatalf("commandLimit(MAIL, invalid %q) = %d, want %d", arg, gotLimit, maxCommandLine)
				}
			} else {
				want := maxCommandLine
				hasSize, hasAuth, hasUTF8 := false, false, false
				for _, p := range params {
					if len(p) >= 5 && strings.EqualFold(p[:5], "SIZE=") {
						hasSize = true
					}
					if len(p) >= 5 && strings.EqualFold(p[:5], "AUTH=") {
						hasAuth = true
					}
					if strings.EqualFold(p, "SMTPUTF8") {
						hasUTF8 = true
					}
				}
				if hasSize {
					want += sizeParamAllowance
				}
				if hasAuth {
					want += authParamAllowance
				}
				if hasUTF8 {
					want += smtputf8ParamAllowance
				}
				if gotLimit != want {
					t.Fatalf("commandLimit(MAIL, %q) = %d, want %d (params=%q)", arg, gotLimit, want, params)
				}
			}
		}

		var quoted strings.Builder
		for i := 0; i < len(localRaw); i++ {
			c := localRaw[i]
			if c == '\r' || c == '\n' {
				continue
			}
			if c == '"' || c == '\\' {
				quoted.WriteByte('\\')
			}
			quoted.WriteByte(c)
		}
		smuggleArg := `FROM:<"` + quoted.String() + ` SIZE=100 AUTH=secret SMTPUTF8"@example.com>`
		if lim := commandLimit("MAIL", smuggleArg); lim != maxCommandLine {
			t.Fatalf("quoted local part smuggled allowance in %q: limit = %d, want %d", smuggleArg, lim, maxCommandLine)
		}
		if lim := commandLimit("RCPT", `TO:<"`+quoted.String()+` SIZE=100 AUTH=secret SMTPUTF8"@example.com>`); lim != maxCommandLine {
			t.Fatalf("RCPT smuggled allowance: limit = %d, want %d", lim, maxCommandLine)
		}

		_ = validXtext(localRaw)
		_ = allDigits(localRaw)
		_ = maskAuthValues("MAIL " + arg)
	})
}

type fuzzCaptureTB struct {
	testing.TB
	mu     sync.Mutex
	logs   []string
	errors []string
}

func (f *fuzzCaptureTB) Helper() {}

func (f *fuzzCaptureTB) Logf(format string, args ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func (f *fuzzCaptureTB) Errorf(format string, args ...any) {
	f.mu.Lock()
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func FuzzSessionRawStream(f *testing.F) {
	const (
		fuzzUser   = "alice"
		fuzzSecret = "FuzzSecretCanary_84c2e19b7a"
	)
	b64Secret := base64.StdEncoding.EncodeToString([]byte(fuzzSecret))
	b64Plain := base64.StdEncoding.EncodeToString([]byte("\x00" + fuzzUser + "\x00" + fuzzSecret))
	b64User := base64.StdEncoding.EncodeToString([]byte(fuzzUser))
	forbidden := []string{fuzzSecret, b64Secret, b64Plain}

	tlsCert, _, err := tlstest.GenerateLoopbackCert("smtptest")
	if err != nil {
		f.Fatalf("generateLoopbackCert: %v", err)
	}
	baseTLS := &tls.Config{
		Certificates:           []tls.Certificate{tlsCert},
		SessionTicketsDisabled: true,
	}

	f.Add([]byte("EHLO fuzz.test\r\n\xff\x01\xff\x03RCPT TO:<b@example.com>\r\n\xff\x04QUIT\r\n"), uint8(0), uint8(0))
	f.Add([]byte("EHLO fuzz.test\r\n\xff\x02\xff\x05\xff\x06"), uint8(1), uint8(7))
	f.Add([]byte("EHLO fuzz.test\r\n\xff\x07\xff\x08"), uint8(2), uint8(3))
	f.Add([]byte("STARTTLS\r\nNOOP\r\n"), uint8(1), uint8(0))
	f.Add([]byte("NO\rOP\r\n"), uint8(0), uint8(1))
	f.Add([]byte("AUTH\tPLAIN\t\r\n DATA\r\nNOOP\n"), uint8(5), uint8(2))

	f.Fuzz(func(t *testing.T, raw []byte, mode uint8, maxSeg uint8) {
		if len(raw) > 16<<10 {
			raw = raw[:16<<10]
		}
		stream := buildFuzzClientStream(raw, fuzzUser, fuzzSecret, b64User, b64Secret, b64Plain, forbidden)

		synctest.Test(t, func(t *testing.T) {
			ft := &fuzzCaptureTB{TB: t}
			pipeLn := wiretest.NewPipeListener()
			var dialer func() (io.ReadWriteCloser, error)
			srv := NewUnstartedServer(ft)
			srv.MaxMessageSize = 2048
			srv.SetUser(fuzzUser, fuzzSecret)
			srv.SetRequireTLS(mode&4 != 0)

			if seg := int(maxSeg % 32); seg > 0 {
				fln := wiretest.WrapListener(pipeLn, wiretest.StreamFault{MaxSegment: seg})
				srv.Listener = fln
				dialer = func() (io.ReadWriteCloser, error) {
					return fln.DialContext(t.Context(), "tcp", srv.Addr)
				}
			} else {
				srv.Listener = pipeLn
				dialer = func() (io.ReadWriteCloser, error) {
					return pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
				}
			}

			var exMu sync.Mutex
			var authExchanges []string
			srv.SetOnExchange(func(ex *Exchange) {
				if ex.Verb == "AUTH" || ex.Stage == StageAuth {
					exMu.Lock()
					authExchanges = append(authExchanges, ex.Stage.String()+"|"+ex.Verb+"|"+ex.Arg+"|"+ex.Line)
					exMu.Unlock()
				}
			})

			switch mode % 3 {
			case 0:
				srv.Start()
			case 1:
				srv.TLS = baseTLS.Clone()
				srv.Start()
			case 2:
				srv.TLS = baseTLS.Clone()
				srv.StartTLS()
			}

			conn, err := dialer()
			if err != nil {
				srv.Close()
				t.Fatalf("dial: %v", err)
			}

			var drainWG sync.WaitGroup
			drainWG.Go(func() {
				_, _ = io.Copy(io.Discard, conn)
			})

			_, _ = conn.Write(stream)
			_ = conn.Close()
			drainWG.Wait()

			srv.Close()
			srv.transcripts.logTo(ft)

			ft.mu.Lock()
			logs := append([]string(nil), ft.logs...)
			errs := append([]string(nil), ft.errors...)
			ft.mu.Unlock()

			if len(errs) > 0 {
				t.Fatalf("unexpected server errors: %v", errs)
			}
			for _, entry := range logs {
				for _, secret := range forbidden {
					if strings.Contains(entry, secret) {
						t.Fatalf("secret %q leaked in transcript:\n%s", secret, entry)
					}
				}
			}
			exMu.Lock()
			defer exMu.Unlock()
			for _, exLine := range authExchanges {
				for _, secret := range forbidden {
					if strings.Contains(exLine, secret) {
						t.Fatalf("secret %q leaked in AUTH Exchange: %q", secret, exLine)
					}
				}
			}
		})
	})
}

func buildFuzzClientStream(raw []byte, user, secret, b64User, b64Secret, b64Plain string, forbidden []string) []byte {
	cleaned := raw
	for _, s := range forbidden {
		cleaned = bytes.ReplaceAll(cleaned, []byte(s), []byte("REDACTED_INPUT"))
	}
	var out []byte
	for i := 0; i < len(cleaned); i++ {
		atLineStart := len(out) == 0 || bytes.HasSuffix(out, []byte("\r\n"))
		if atLineStart && cleaned[i] == 0xff && i+1 < len(cleaned) {
			i++
			switch cleaned[i] % 10 {
			case 0:
				out = append(out, ("AUTH PLAIN " + b64Plain + "\r\n")...)
			case 1:
				out = append(out, ("AUTH\tLOGIN\r\n" + b64User + "\r\n" + b64Secret + "\r\n")...)
			case 2:
				out = append(out, ("MAIL FROM:<a@example.com> AUTH=" + secret + "\r\n")...)
			case 3:
				out = append(out, ("DATA\r\nSubject: secret\r\n\r\n" + secret + "\r\n.\r\n")...)
			case 4:
				out = append(out, (" DATA\r\nNOOP " + secret + "\r\n")...)
			case 5:
				out = append(out, (" AUTH\t\r\nEHLO " + secret + "\r\n")...)
			case 6:
				out = append(out, ("AUTH UNKNOWN " + secret + "\r\nNOOP " + secret + "\r\n")...)
			case 7:
				out = append(out, (strings.Repeat("!", 600) + "\r\nNOOP " + secret + "\r\n")...)
			case 8:
				payload := "Subject: bdat\r\n\r\n" + secret + "\r\n"
				out = append(out, fmt.Sprintf("BDAT %d LAST\r\n%s", len(payload), payload)...)
			case 9:
				out = append(out, ("BDAT bogus\r\nNOOP " + secret + "\r\n")...)
			}
			continue
		}
		out = append(out, cleaned[i])
	}
	return out
}
