//go:build !windows && !plan9

package smtptest_test

import (
	"context"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/amikai/testkit/smtptest"
)

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not available", name)
	}
	return p
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeCAFile(t *testing.T, srv *smtptest.Server) string {
	t.Helper()
	return writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", filepath.Base(name), err, out)
	}
}

func onlyMessage(t *testing.T, srv *smtptest.Server) smtptest.Message {
	t.Helper()
	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("captured %d messages, want 1", len(msgs))
	}
	return msgs[0]
}

const pythonSMTPLib = `
import smtplib, ssl, sys
host, port, mode, cafile = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
ctx = ssl.create_default_context(cafile=cafile) if cafile else None
msg = "Subject: from python\r\n\r\nhello from smtplib\r\n.leading dot\r\n"
if mode == "smtps":
    s = smtplib.SMTP_SSL(host, port, context=ctx)
else:
    s = smtplib.SMTP(host, port)
    if mode == "starttls":
        s.starttls(context=ctx)
s.login("alice", "s3cret")
s.sendmail("py@example.com", ["rcpt@example.com"], msg)
s.quit()
`

func TestPythonSMTPLibInterop(t *testing.T) {
	py := lookPath(t, "python3")
	cases := map[string]func(testing.TB) *smtptest.Server{
		"plain":    smtptest.NewTestServer,
		"starttls": smtptest.NewTestSTARTTLSServer,
		"smtps":    smtptest.NewTestTLSServer,
	}
	for mode, newServer := range cases {
		t.Run(mode, func(t *testing.T) {
			srv := newServer(t)
			srv.SetUser("alice", "s3cret")
			cafile := ""
			if mode != "plain" {
				cafile = writeCAFile(t, srv)
			}
			host, port, _ := net.SplitHostPort(srv.Addr)
			run(t, py, "-I", "-c", pythonSMTPLib, host, port, mode, cafile)

			m := onlyMessage(t, srv)
			want := "Subject: from python\r\n\r\nhello from smtplib\r\n.leading dot\r\n"
			if string(m.Data) != want {
				t.Fatalf("Data = %q, want %q", m.Data, want)
			}
			if m.AuthUser != "alice" || m.From != "py@example.com" || !slices.Equal(m.To, []string{"rcpt@example.com"}) {
				t.Fatalf("message = %+v", m)
			}
			if (m.TLS != nil) != (mode != "plain") {
				t.Fatalf("TLS = %v in mode %s", m.TLS != nil, mode)
			}
		})
	}
}

func TestCurlInterop(t *testing.T) {
	curl := lookPath(t, "curl")
	hostile := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostile, ".curlrc"), []byte("connect-to = \"::127.0.0.1:1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURL_HOME", hostile)
	t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:1")
	body := "Subject: from curl\r\n\r\nhello from curl\r\n.leading dot\r\n"
	cases := map[string]struct {
		newServer func(testing.TB) *smtptest.Server
		scheme    string
		args      []string
		cramMD5   bool
	}{
		"plain-login":    {newServer: smtptest.NewTestServer, scheme: "smtp", args: []string{"--login-options", "AUTH=LOGIN"}},
		"starttls-plain": {newServer: smtptest.NewTestSTARTTLSServer, scheme: "smtp", args: []string{"--ssl-reqd", "--login-options", "AUTH=PLAIN"}},
		"smtps-crammd5":  {newServer: smtptest.NewTestTLSServer, scheme: "smtps", args: []string{"--login-options", "AUTH=CRAM-MD5"}, cramMD5: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.cramMD5 {
				skipCRAMMD5UnderFIPS(t)
			}
			srv := tc.newServer(t)
			srv.SetUser("alice", "s3cret")
			args := append([]string{
				"-q", "--noproxy", "*",
				"--silent", "--show-error",
				"--url", tc.scheme + "://" + srv.Addr + "/client.test",
				"--mail-from", "curl@example.com",
				"--mail-rcpt", "rcpt@example.com",
				"--user", "alice:s3cret",
				"--upload-file", writeFile(t, "mail.eml", []byte(body)),
			}, tc.args...)
			if srv.Certificate() != nil {
				args = append(args, "--cacert", writeCAFile(t, srv))
			}
			run(t, curl, args...)

			m := onlyMessage(t, srv)
			if string(m.Data) != body {
				t.Fatalf("Data = %q, want %q", m.Data, body)
			}
			if m.AuthUser != "alice" || m.Helo != "client.test" || !strings.HasPrefix(m.From, "curl@") {
				t.Fatalf("message = %+v", m)
			}
			if (m.TLS != nil) != (srv.Certificate() != nil) {
				t.Fatalf("TLS = %v", m.TLS != nil)
			}
		})
	}
}
