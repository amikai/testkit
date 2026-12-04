//go:build !windows && !plan9

package smtptest_test

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/testkit/smtptest"
)

func lookPath(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		unavailable(t, "%s not available", name)
	}
	return p
}

// ciEnabled reports whether CI is set to anything but "", "false", or "0".
func ciEnabled() bool {
	v := strings.ToLower(os.Getenv("CI"))
	return v != "" && v != "false" && v != "0"
}

// unavailable skips locally but fails when CI is set, so a CI image that
// loses a client cannot turn its interop test into a silent skip.
func unavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if ciEnabled() {
		t.Fatalf(format+" (required when CI is set)", args...)
	}
	t.Skipf(format, args...)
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

// childEnv is the test environment minus the SWAKS_OPT_* variables, which
// swaks reads as option sources that --config does not disable.
func childEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "SWAKS_OPT_")
	})
}

func runCmdTimeout(t *testing.T, timeout time.Duration, name string, args ...string) ([]byte, error) {
	return runCmdWith(t, timeout, childEnv(), nil, name, args...)
}

func runCmdWith(t *testing.T, timeout time.Duration, env []string, stdin io.Reader, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	return cmd.CombinedOutput()
}

func runCmd(t *testing.T, name string, args ...string) ([]byte, error) {
	return runCmdTimeout(t, 20*time.Second, name, args...)
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := runCmd(t, name, args...); err != nil {
		t.Fatalf("%s failed: %v\n%s", filepath.Base(name), err, out)
	}
}

// veto makes the server reply code to the exchanges match accepts.
type veto struct {
	name  string
	code  int
	match func(*smtptest.Exchange) bool
}

var vetoes = []veto{
	{"rcpt-550", 550, func(ex *smtptest.Exchange) bool {
		return ex.Verb == "RCPT" && strings.Contains(ex.Arg, "<gone@example.com>")
	}},
	{"dataend-451", 451, func(ex *smtptest.Exchange) bool {
		return ex.Stage == smtptest.StageDataEnd && len(ex.Data) > 0
	}},
}

// arm installs the veto on srv and returns the count of replies it replaced.
func (v veto) arm(srv *smtptest.Server) *atomic.Int32 {
	var fired atomic.Int32
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if v.match(ex) {
			fired.Add(1)
			ex.Respond(v.code, "x.0.0 vetoed by test")
		}
	})
	return &fired
}

// runVetoed runs a client against a server armed with v. It checks that the
// client exited normally with a failure status, that the veto replaced
// exactly one reply, and that the server recorded nothing. It returns the
// client output for the caller to check the reported reply.
func runVetoed(t *testing.T, srv *smtptest.Server, fired *atomic.Int32, name string, args ...string) string {
	t.Helper()
	out, err := runCmd(t, name, args...)
	return checkVetoed(t, srv, fired, name, out, err)
}

// checkVetoed applies the runVetoed checks to a finished client run.
func checkVetoed(t *testing.T, srv *smtptest.Server, fired *atomic.Int32, name string, out []byte, err error) string {
	t.Helper()
	ee, ok := errors.AsType[*exec.ExitError](err)
	if !ok || !ee.Exited() || ee.ExitCode() <= 0 {
		t.Fatalf("%s: err = %v, want a nonzero exit status\n%s", filepath.Base(name), err, out)
	}
	if n := fired.Load(); n != 1 {
		t.Fatalf("veto fired %d times, want 1\n%s", n, out)
	}
	if n := srv.Count(); n != 0 {
		t.Fatalf("server recorded %d messages, want 0", n)
	}
	return string(out)
}

// onlyLine returns the single line of out that starts with prefix.
func onlyLine(t *testing.T, out, prefix string) string {
	t.Helper()
	var found []string
	for l := range strings.Lines(out) {
		if l = strings.TrimRight(l, "\r\n"); strings.HasPrefix(l, prefix) {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("lines starting %q = %q, want exactly one\n%s", prefix, found, out)
	}
	return found[0]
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

const rubyNetSMTP = `
require "net/smtp"
host, port, mode, cafile, auth, *rcpts = ARGV
smtp = Net::SMTP.new(host, Integer(port),
  tls: mode == "smtps",
  starttls: mode == "starttls" ? :always : false,
  ssl_context_params: cafile.empty? ? nil : {ca_file: cafile})
msg = "Subject: from ruby\r\n\r\nhello from net/smtp\r\n.leading dot\r\n"
begin
  smtp.start(helo: "client.test", user: "alice", secret: "s3cret", authtype: auth.to_sym) do |s|
    s.send_message(msg, "rb@example.com", *rcpts)
  end
rescue Net::SMTPError => e
  puts "SMTP-STATUS: #{e.response.status}"
  exit 1
end
`

func TestRubyNetSMTPInterop(t *testing.T) {
	ruby := lookPath(t, "ruby")
	// net/smtp is a bundled gem since Ruby 3.1, and the tls, starttls, and
	// ssl_context_params keywords need net-smtp 0.3.1 or later.
	probe := `require "net/smtp"; Net::SMTP.new("localhost", 25, tls: false, starttls: :always, ssl_context_params: {})`
	if out, err := runCmdTimeout(t, 10*time.Second, ruby, "--disable=rubyopt", "-e", probe); err != nil {
		unavailable(t, "ruby net/smtp (>= 0.3.1) unusable: %v\n%s", err, out)
	}
	cases := map[string]struct {
		newServer func(testing.TB) *smtptest.Server
		auth      string
	}{
		"plain":    {smtptest.NewTestServer, "login"},
		"starttls": {smtptest.NewTestSTARTTLSServer, "plain"},
		"smtps":    {smtptest.NewTestTLSServer, "login"},
	}
	for mode, tc := range cases {
		t.Run(mode, func(t *testing.T) {
			srv := tc.newServer(t)
			srv.SetUser("alice", "s3cret")
			cafile := ""
			if srv.Certificate() != nil {
				cafile = writeCAFile(t, srv)
			}
			host, port, _ := net.SplitHostPort(srv.Addr)
			run(t, ruby, "--disable=rubyopt", "-e", rubyNetSMTP, host, port, mode, cafile, tc.auth, "rcpt@example.com")

			m := onlyMessage(t, srv)
			want := "Subject: from ruby\r\n\r\nhello from net/smtp\r\n.leading dot\r\n"
			if string(m.Data) != want {
				t.Fatalf("Data = %q, want %q", m.Data, want)
			}
			if m.AuthUser != "alice" || m.Helo != "client.test" || m.From != "rb@example.com" || !slices.Equal(m.To, []string{"rcpt@example.com"}) {
				t.Fatalf("message = %+v", m)
			}
			if (m.TLS != nil) != (srv.Certificate() != nil) {
				t.Fatalf("TLS = %v", m.TLS != nil)
			}
		})
	}
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			srv.SetUser("alice", "s3cret")
			fired := v.arm(srv)
			host, port, _ := net.SplitHostPort(srv.Addr)
			out := runVetoed(t, srv, fired, ruby, "--disable=rubyopt", "-e", rubyNetSMTP, host, port, "plain", "", "plain", "rcpt@example.com", "gone@example.com")
			if got, want := onlyLine(t, out, "SMTP-STATUS: "), "SMTP-STATUS: "+strconv.Itoa(v.code); got != want {
				t.Fatalf("status line = %q, want %q", got, want)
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

func TestSwaksInterop(t *testing.T) {
	swaks := lookPath(t, "swaks")
	hostile := t.TempDir()
	if err := os.WriteFile(filepath.Join(hostile, ".swaksrc"), []byte("quit-after rcpt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SWAKS_HOME", hostile)
	body := "Subject: from swaks\r\n\r\nhello from swaks\r\n.leading dot\r\n"
	swaksArgs := func(t *testing.T, srv *smtptest.Server, to string, extra ...string) []string {
		host, port, _ := net.SplitHostPort(srv.Addr)
		// A bare --config skips $SWAKS_HOME/.swaksrc.
		args := append([]string{
			"--config",
			"--server", host, "--port", port,
			"--helo", "client.test",
			"--from", "swaks@example.com",
			"--to", to,
			"--auth-user", "alice", "--auth-password", "s3cret",
			// swaks appends CRLF to the data before the final dot.
			"--data", "@" + writeFile(t, "mail.eml", []byte(strings.TrimSuffix(body, "\r\n"))),
		}, extra...)
		if srv.Certificate() != nil {
			args = append(args, "--tls-verify", "--tls-ca-path", writeCAFile(t, srv))
		}
		return args
	}
	cases := map[string]struct {
		newServer func(testing.TB) *smtptest.Server
		args      []string
		cramMD5   bool
	}{
		"plain-login":    {newServer: smtptest.NewTestServer, args: []string{"--auth", "LOGIN"}},
		"starttls-plain": {newServer: smtptest.NewTestSTARTTLSServer, args: []string{"--tls", "--auth", "PLAIN"}},
		"smtps-crammd5":  {newServer: smtptest.NewTestTLSServer, args: []string{"--tls-on-connect", "--auth", "CRAM-MD5"}, cramMD5: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if tc.cramMD5 {
				skipCRAMMD5UnderFIPS(t)
			}
			srv := tc.newServer(t)
			srv.SetUser("alice", "s3cret")
			run(t, swaks, swaksArgs(t, srv, "rcpt@example.com", tc.args...)...)

			m := onlyMessage(t, srv)
			if string(m.Data) != body {
				t.Fatalf("Data = %q, want %q", m.Data, body)
			}
			if m.AuthUser != "alice" || m.Helo != "client.test" || m.From != "swaks@example.com" || !slices.Equal(m.To, []string{"rcpt@example.com"}) {
				t.Fatalf("message = %+v", m)
			}
			if (m.TLS != nil) != (srv.Certificate() != nil) {
				t.Fatalf("TLS = %v", m.TLS != nil)
			}
		})
	}
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			srv.SetUser("alice", "s3cret")
			fired := v.arm(srv)
			// swaks still delivers to the accepted recipients when only some
			// are rejected, so give it just the rejected one.
			out := runVetoed(t, srv, fired, swaks, swaksArgs(t, srv, "gone@example.com", "--auth", "PLAIN")...)
			// swaks prefixes unexpected server replies with "<** ".
			if got, want := onlyLine(t, out, "<** "), "<** "+strconv.Itoa(v.code)+" "; !strings.HasPrefix(got, want) {
				t.Fatalf("reply line = %q, want prefix %q", got, want)
			}
		})
	}
}

// msmtpEnv points every msmtp config and credential source at hostile
// scratch locations. --file replaces only the user config. msmtp still loads
// the system msmtprc, but an account in the user config replaces a system
// account of the same name, so msmtpConfig names its own account.
func msmtpEnv(t *testing.T) []string {
	home := t.TempDir()
	// A default account that points nowhere, in every user config location
	// msmtp knows, so a read of any of them fails the test.
	hostile := "defaults\nauth on\nuser nobody\npassword nope\nhost 127.0.0.1\nport 1\naccount default\naccount interop\n"
	for _, p := range []string{".msmtprc", ".config/msmtp/config", "xdg/msmtp/config"} {
		p = filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(hostile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "HOME", "XDG_CONFIG_HOME", "USER", "LOGNAME", "EMAIL", "SMTPSERVER", "LANG", "LANGUAGE":
			return true
		}
		return strings.HasPrefix(k, "LC_") || strings.HasPrefix(k, "GNUTLS_")
	})
	return append(env,
		"HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, "xdg"),
		"USER=tester", "LOGNAME=tester", "LC_ALL=C")
}

// msmtpConfig returns a mode 0600 config file for the account "interop".
// tlsMode is "off", "starttls", or "smtps".
func msmtpConfig(t *testing.T, srv *smtptest.Server, tlsMode, auth string) string {
	host, port, _ := net.SplitHostPort(srv.Addr)
	tlsOpts := "tls off\n"
	if tlsMode != "off" {
		starttls := "off"
		if tlsMode == "starttls" {
			starttls = "on"
		}
		tlsOpts = fmt.Sprintf("tls on\ntls_starttls %s\ntls_certcheck on\ntls_trust_file %q\n", starttls, writeCAFile(t, srv))
	}
	return writeFile(t, "msmtprc", fmt.Appendf(nil, `defaults
account interop
protocol smtp
host %s
port %s
domain client.test
from msmtp@example.com
auth %s
user alice
password s3cret
%s`, host, port, auth, tlsOpts))
}

func TestMSMTPInterop(t *testing.T) {
	msmtp := lookPath(t, "msmtp")
	// The message carries every header msmtp would otherwise add, so it
	// transmits the mail unaltered apart from CRLF line endings and dot
	// stuffing.
	body := "From: msmtp@example.com\nTo: rcpt@example.com\nDate: Thu, 01 Jan 2026 00:00:00 +0000\n" +
		"Message-ID: <interop@client.test>\nSubject: from msmtp\n\nhello from msmtp\n.leading dot\n"
	runMSMTP := func(t *testing.T, srv *smtptest.Server, tlsMode, auth string, rcpts ...string) ([]byte, error) {
		args := append([]string{"--file", msmtpConfig(t, srv, tlsMode, auth), "--account", "interop", "--"}, rcpts...)
		return runCmdWith(t, 20*time.Second, msmtpEnv(t), strings.NewReader(body), msmtp, args...)
	}
	cases := map[string]struct {
		newServer func(testing.TB) *smtptest.Server
		tlsMode   string
		auth      string
	}{
		"plain":    {smtptest.NewTestServer, "off", "login"},
		"starttls": {smtptest.NewTestSTARTTLSServer, "starttls", "plain"},
		"smtps":    {smtptest.NewTestTLSServer, "smtps", "plain"},
	}
	for mode, tc := range cases {
		t.Run(mode, func(t *testing.T) {
			srv := tc.newServer(t)
			srv.SetUser("alice", "s3cret")
			out, err := runMSMTP(t, srv, tc.tlsMode, tc.auth, "rcpt@example.com")
			if err != nil {
				t.Fatalf("msmtp failed: %v\n%s", err, out)
			}
			m := onlyMessage(t, srv)
			if want := strings.ReplaceAll(body, "\n", "\r\n"); string(m.Data) != want {
				t.Fatalf("Data = %q, want %q", m.Data, want)
			}
			if m.AuthUser != "alice" || m.Helo != "client.test" || m.From != "msmtp@example.com" || !slices.Equal(m.To, []string{"rcpt@example.com"}) {
				t.Fatalf("message = %+v", m)
			}
			if (m.TLS != nil) != (srv.Certificate() != nil) {
				t.Fatalf("TLS = %v", m.TLS != nil)
			}
		})
	}
	// msmtp exits with sysexits.h codes: EX_DATAERR for a rejected recipient
	// and EX_UNAVAILABLE for a refused message.
	exitCodes := map[string]int{"rcpt-550": 65, "dataend-451": 69}
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := smtptest.NewTestServer(t)
			srv.SetUser("alice", "s3cret")
			fired := v.arm(srv)
			// msmtp still delivers to the accepted recipients when only some
			// are rejected, so give it just the rejected one.
			out, err := runMSMTP(t, srv, "off", "plain", "gone@example.com")
			if ee, ok := errors.AsType[*exec.ExitError](err); !ok || ee.ExitCode() != exitCodes[v.name] {
				t.Fatalf("err = %v, want exit status %d\n%s", err, exitCodes[v.name], out)
			}
			got := checkVetoed(t, srv, fired, "msmtp", out, err)
			if line, want := onlyLine(t, got, "msmtp: server message: "), "msmtp: server message: "+strconv.Itoa(v.code)+" x.0.0 vetoed by test"; line != want {
				t.Fatalf("reply line = %q, want %q", line, want)
			}
		})
	}
}
