package smtptest

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestAbruptDisconnectNoGoroutineLeak(t *testing.T) {
	base := leaktest.Snapshot()

	ln := wiretest.NewPipeListener()
	srv := NewUnstartedServer(t)
	srv.Listener = ln
	srv.TLS = &tls.Config{}
	srv.SetUser("alice", "secret")
	srv.Start()

	readCode := func(br *bufio.Reader, want string) {
		t.Helper()
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read reply (want %s): %v", want, err)
			}
			if !strings.HasPrefix(line, want) {
				t.Fatalf("reply = %q, want prefix %s", line, want)
			}
			if len(line) >= 4 && line[3] == ' ' {
				return
			}
		}
	}

	upgradeTLS := func(raw net.Conn) (*tls.Conn, *bufio.Reader) {
		t.Helper()
		br := bufio.NewReader(raw)
		readCode(br, "220")
		if _, err := raw.Write([]byte("EHLO client.test\r\n")); err != nil {
			t.Fatalf("write EHLO: %v", err)
		}
		readCode(br, "250")
		if _, err := raw.Write([]byte("STARTTLS\r\n")); err != nil {
			t.Fatalf("write STARTTLS: %v", err)
		}
		readCode(br, "220")
		tc := tls.Client(raw, srv.ClientTLSConfig())
		if err := tc.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		tbr := bufio.NewReader(tc)
		if _, err := tc.Write([]byte("EHLO client.test\r\n")); err != nil {
			t.Fatalf("write post-TLS EHLO: %v", err)
		}
		readCode(tbr, "250")
		return tc, tbr
	}

	var heldOpen []net.Conn

	for i := range 3 {
		raw, err := ln.DialContext(t.Context(), "pipe", srv.Addr)
		if err != nil {
			t.Fatalf("dial pre-greeting %d: %v", i, err)
		}
		_ = raw.Close()
	}

	for i := range 3 {
		raw, err := ln.DialContext(t.Context(), "pipe", srv.Addr)
		if err != nil {
			t.Fatalf("dial mid-STARTTLS %d: %v", i, err)
		}
		br := bufio.NewReader(raw)
		readCode(br, "220")
		if _, err := raw.Write([]byte("STARTTLS\r\n")); err != nil {
			t.Fatalf("write STARTTLS %d: %v", i, err)
		}
		readCode(br, "220")
		if _, err := raw.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00}); err != nil {
			t.Fatalf("write partial ClientHello %d: %v", i, err)
		}
		if i == 2 {
			heldOpen = append(heldOpen, raw)
		} else {
			_ = raw.Close()
		}
	}

	for i := range 3 {
		raw, err := ln.DialContext(t.Context(), "pipe", srv.Addr)
		if err != nil {
			t.Fatalf("dial mid-AUTH %d: %v", i, err)
		}
		tc, tbr := upgradeTLS(raw)
		if _, err := tc.Write([]byte("AUTH LOGIN\r\n")); err != nil {
			t.Fatalf("write AUTH LOGIN %d: %v", i, err)
		}
		readCode(tbr, "334")
		if i == 1 {
			userB64 := base64.StdEncoding.EncodeToString([]byte("alice"))
			if _, err := tc.Write([]byte(userB64 + "\r\n")); err != nil {
				t.Fatalf("write AUTH username: %v", err)
			}
			readCode(tbr, "334")
		}
		if i == 2 {
			heldOpen = append(heldOpen, raw)
		} else {
			_ = raw.Close()
		}
	}

	plainToken := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00secret"))
	for i := range 3 {
		raw, err := ln.DialContext(t.Context(), "pipe", srv.Addr)
		if err != nil {
			t.Fatalf("dial mid-DATA %d: %v", i, err)
		}
		tc, tbr := upgradeTLS(raw)
		if _, err := tc.Write([]byte("AUTH PLAIN " + plainToken + "\r\n")); err != nil {
			t.Fatalf("write AUTH PLAIN %d: %v", i, err)
		}
		readCode(tbr, "235")
		if _, err := tc.Write([]byte("MAIL FROM:<alice@example.com>\r\n")); err != nil {
			t.Fatalf("write MAIL %d: %v", i, err)
		}
		readCode(tbr, "250")
		if _, err := tc.Write([]byte("RCPT TO:<bob@example.com>\r\n")); err != nil {
			t.Fatalf("write RCPT %d: %v", i, err)
		}
		readCode(tbr, "250")
		if _, err := tc.Write([]byte("DATA\r\n")); err != nil {
			t.Fatalf("write DATA %d: %v", i, err)
		}
		readCode(tbr, "354")
		if _, err := tc.Write([]byte("Subject: truncated\r\n\r\nunfinished line")); err != nil {
			t.Fatalf("write partial DATA %d: %v", i, err)
		}
		if i == 2 {
			heldOpen = append(heldOpen, raw)
		} else {
			_ = raw.Close()
		}
	}

	for range 16 {
		runtime.Gosched()
	}

	srv.Close()
	for _, c := range heldOpen {
		_ = c.Close()
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestReadLineAllocationBound(t *testing.T) {
	cases := []struct {
		name         string
		in           []byte
		bufSize      int
		wantErr      error
		wantConsumed int
	}{
		{
			name:         "short_bare_lf",
			in:           []byte("NOOP\n"),
			bufSize:      4096,
			wantErr:      errBareNewline,
			wantConsumed: 5,
		},
		{
			name:         "short_bare_cr",
			in:           []byte("NO\rOP\r\n"),
			bufSize:      4096,
			wantErr:      errBareNewline,
			wantConsumed: 7,
		},
		{
			name:         "overlong_maxReadLine_plus_100",
			in:           []byte(strings.Repeat("A", maxReadLine+100) + "\r\n"),
			bufSize:      4096,
			wantErr:      errLineTooLong,
			wantConsumed: maxReadLine + 102,
		},
		{
			name:         "overlong_maxReadLine_plus_100_small_chunks",
			in:           []byte(strings.Repeat("B", maxReadLine+100) + "\r\n"),
			bufSize:      64,
			wantErr:      errLineTooLong,
			wantConsumed: maxReadLine + 102,
		},
	}

	const (
		runs     = 50
		maxBytes = 16 << 10
	)

	for _, tc := range cases {
		br := bufio.NewReaderSize(bytes.NewReader(tc.in), tc.bufSize)
		line, consumed, err := readLine(br, maxReadLine)
		if !errors.Is(err, tc.wantErr) || line != nil || consumed != tc.wantConsumed {
			t.Fatalf("%s: got (line=%q, consumed=%d, err=%v), want (nil, %d, %v)", tc.name, line, consumed, err, tc.wantConsumed, tc.wantErr)
		}

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			reader := bufio.NewReaderSize(bytes.NewReader(tc.in), tc.bufSize)
			_, n, callErr := readLine(reader, maxReadLine)
			if callErr == nil || n != tc.wantConsumed {
				t.Fatalf("%s: got (n=%d, err=%v)", tc.name, n, callErr)
			}
		}
		runtime.ReadMemStats(&after)

		bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
		t.Logf("%s: bytesPerOp=%d", tc.name, bytesPerOp)
		if bytesPerOp > maxBytes {
			t.Fatalf("%s: bytesPerOp = %d, want <= %d", tc.name, bytesPerOp, maxBytes)
		}
	}
}
