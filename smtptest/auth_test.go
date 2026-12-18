package smtptest_test

import (
	"context"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/amikai/testkit/smtptest"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func unb64(t *testing.T, s string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("challenge %q is not base64: %v", s, err)
	}
	return string(b)
}

func newAuthServer(t *testing.T) (*smtptest.Server, *wire) {
	t.Helper()
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "s3cret")
	return srv, greet(t, srv)
}

// skipCRAMMD5UnderFIPS skips tests that need CRAM-MD5, which the server
// withholds when fips140=only forbids MD5.
func skipCRAMMD5UnderFIPS(t testing.TB) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("CRAM-MD5 is not offered under fips140=only")
	}
}

// authAdvert is the EHLO AUTH line the server sends in this FIPS mode.
func authAdvert() string {
	if fips140.Enforced() {
		return "AUTH PLAIN LOGIN"
	}
	return "AUTH PLAIN LOGIN CRAM-MD5"
}

func TestAuthPLAIN(t *testing.T) {
	t.Run("InitialResponse", func(t *testing.T) {
		srv, w := newAuthServer(t)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 235)
		w.sendMessage("a@example.com", "b@example.com", "x\r\n.\r\n", 250)
		m, err := srv.WaitFor(waitCtx(t), func(smtptest.Message) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		if m.AuthUser != "alice" {
			t.Fatalf("AuthUser = %q", m.AuthUser)
		}
	})
	t.Run("EmptyChallenge", func(t *testing.T) {
		_, w := newAuthServer(t)
		if msg := w.cmd("AUTH plain", 334); msg != "" {
			t.Fatalf("challenge = %q, want empty", msg)
		}
		w.cmd(b64("alice\x00alice\x00s3cret"), 235)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 503)
	})
	t.Run("FailureThenRetry", func(t *testing.T) {
		_, w := newAuthServer(t)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00wrong"), 535)
		w.cmd("AUTH PLAIN "+b64("\x00mallory\x00s3cret"), 535)
		w.cmd("AUTH PLAIN "+b64("bob\x00alice\x00s3cret"), 535)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 235)
	})
	t.Run("Malformed", func(t *testing.T) {
		_, w := newAuthServer(t)
		w.cmd("AUTH PLAIN =", 501)
		w.cmd("AUTH PLAIN "+b64("alice s3cret"), 501)
		w.cmd("AUTH PLAIN !!notbase64!!", 501)
		w.cmd("AUTH PLAIN a b", 501)
		w.cmd("AUTH", 501)
	})
	t.Run("EmptyOrInvalidUTF8Fields", func(t *testing.T) {
		srv, w := newAuthServer(t)
		srv.SetUser("ålice", "pässword")
		w.cmd("AUTH PLAIN "+b64("\x00\x00s3cret"), 501)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00"), 501)
		w.cmd("AUTH PLAIN "+b64("\x00al\xffice\x00s3cret"), 501)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3\xffcret"), 501)
		w.cmd("AUTH PLAIN "+b64("\xff\x00alice\x00s3cret"), 501)
		w.cmd("AUTH PLAIN "+b64("\x00ålice\x00pässword"), 235)
	})
}

func TestSetUserEmptyUsernamePanics(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	defer func() {
		if recover() == nil {
			t.Fatal("SetUser with an empty username did not panic")
		}
	}()
	srv.SetUser("", "pw")
}

func TestAuthLOGIN(t *testing.T) {
	t.Run("ChallengeFirst", func(t *testing.T) {
		_, w := newAuthServer(t)
		if got := unb64(t, w.cmd("AUTH LOGIN", 334)); got != "Username:" {
			t.Fatalf("challenge = %q", got)
		}
		if got := unb64(t, w.cmd(b64("alice"), 334)); got != "Password:" {
			t.Fatalf("challenge = %q", got)
		}
		w.cmd(b64("s3cret"), 235)
	})
	t.Run("UsernameInitialResponse", func(t *testing.T) {
		_, w := newAuthServer(t)
		if got := unb64(t, w.cmd("AUTH LOGIN "+b64("alice"), 334)); got != "Password:" {
			t.Fatalf("challenge = %q", got)
		}
		w.cmd(b64("wrong"), 535)
		w.cmd("NOOP", 250)
	})
}

func TestAuthCRAMMD5(t *testing.T) {
	skipCRAMMD5UnderFIPS(t)
	_, w := newAuthServer(t)
	w.cmd("AUTH CRAM-MD5 "+b64("alice x"), 501)

	for _, bad := range []string{
		"nospace",
		"alice abcd",
		"alice zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
	} {
		_ = unb64(t, w.cmd("AUTH CRAM-MD5", 334))
		w.cmd(b64(bad), 501)
	}

	_ = unb64(t, w.cmd("AUTH CRAM-MD5", 334))
	w.cmd(b64(" 0123456789abcdef0123456789abcdef"), 535)

	chal := unb64(t, w.cmd("AUTH CRAM-MD5", 334))
	if !regexp.MustCompile(`^<\d+\.\d+@localhost>$`).MatchString(chal) {
		t.Fatalf("challenge = %q", chal)
	}
	mac := hmac.New(md5.New, []byte("wrong"))
	mac.Write([]byte(chal))
	w.cmd(b64("alice "+hex.EncodeToString(mac.Sum(nil))), 535)

	chal = unb64(t, w.cmd("AUTH CRAM-MD5", 334))
	mac = hmac.New(md5.New, []byte("s3cret"))
	mac.Write([]byte(chal))
	w.cmd(b64("alice "+hex.EncodeToString(mac.Sum(nil))), 235)
}

func TestAuthCRAMMD5UnderFIPS140Only(t *testing.T) {
	if !fips140.Enforced() {
		if os.Getenv("SMTPTEST_FIPS_CHILD") != "" {
			t.Fatal("child process is not in fips140=only mode")
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestAuthCRAMMD5UnderFIPS140Only$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", "GORACE=atexit_sleep_ms=0", "SMTPTEST_FIPS_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestAuthCRAMMD5UnderFIPS140Only") {
			t.Fatalf("fips140=only child: %v\n%s", err, out)
		}
		return
	}
	_, w := newAuthServer(t)
	if msg := w.cmd("EHLO client.test", 250); !hasLine(msg, "AUTH PLAIN LOGIN") {
		t.Fatalf("EHLO under fips140=only = %q", msg)
	}
	w.cmd("AUTH CRAM-MD5", 504)
	w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 235)
}

func TestAuthCommandErrors(t *testing.T) {
	t.Run("NotOfferedWithoutUsers", func(t *testing.T) {
		srv := smtptest.NewTestServer(t)
		w := greet(t, srv)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 502)

		srv.SetUser("alice", "s3cret")
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 502)
		if msg := w.cmd("EHLO client.test", 250); !hasLine(msg, authAdvert()) {
			t.Fatalf("EHLO after SetUser = %q", msg)
		}
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 235)
	})
	t.Run("NotOfferedAfterHELO", func(t *testing.T) {
		srv := smtptest.NewTestServer(t)
		srv.SetUser("alice", "s3cret")
		w := dialWire(t, srv)
		w.expect(220)
		w.cmd("HELO client.test", 250)
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 502)
	})
	t.Run("UnknownMechanism", func(t *testing.T) {
		_, w := newAuthServer(t)
		w.cmd("AUTH GSSAPI", 504)
	})
	t.Run("DuringTransaction", func(t *testing.T) {
		srv := smtptest.NewTestServer(t)
		w := greet(t, srv)
		w.cmd("MAIL FROM:<a@example.com>", 250)
		srv.SetUser("alice", "s3cret")
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 503)
	})
	t.Run("CredentialsCheckedLive", func(t *testing.T) {
		srv, w := newAuthServer(t)
		srv.DeleteUser("alice")
		w.cmd("AUTH PLAIN "+b64("\x00alice\x00s3cret"), 535)
	})
	t.Run("CancelThenRetry", func(t *testing.T) {
		_, w := newAuthServer(t)
		w.cmd("AUTH LOGIN", 334)
		w.cmd("*", 501)
		w.cmd("AUTH LOGIN", 334)
		w.cmd("%%%", 501)
		w.cmd("AUTH LOGIN", 334)
		w.cmd(b64("alice"), 334)
		w.cmd(b64("s3cret"), 235)
	})
	t.Run("ContinuationTooLong", func(t *testing.T) {
		_, w := newAuthServer(t)
		w.cmd("AUTH LOGIN "+b64("alice"), 334)
		w.cmd(strings.Repeat("B", 12288), 535)
		w.cmd("AUTH PLAIN", 334)
		if msg := w.cmd(strings.Repeat("A", 12289), 500); !strings.HasPrefix(msg, "5.5.6") {
			t.Fatalf("reply = %q", msg)
		}
		w.cmd("NOOP", 250)
		w.cmd("AUTH PLAIN", 334)
		w.cmd(b64("\x00alice\x00s3cret"), 235)
	})
	t.Run("DisconnectDuringContinuation", func(t *testing.T) {
		srv, w := newAuthServer(t)
		w.cmd("AUTH LOGIN", 334)
		_ = w.conn.Close()

		w2 := greet(t, srv)
		w2.cmd("NOOP", 250)
	})
}

func TestAuthBeforeEHLOOnSTARTTLSServer(t *testing.T) {
	srv := smtptest.NewTestSTARTTLSServer(t)
	srv.SetUser("alice", "s3cret")
	w := dialWire(t, srv)
	w.expect(220)
	w.cmd("AUTH LOGIN", 504)
}
