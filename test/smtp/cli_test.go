//go:build !windows && !plan9

package smtp_test

import (
	"crypto/fips140"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/test/internal/clitest"
)

// skipCRAMMD5UnderFIPS skips tests that need CRAM-MD5, which the server
// withholds when fips140=only forbids MD5.
func skipCRAMMD5UnderFIPS(t testing.TB) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("CRAM-MD5 is not offered under fips140=only")
	}
}

// childEnv is the test environment minus the SWAKS_OPT_* variables, which
// swaks reads as option sources that --config does not disable.
func childEnv() []string {
	return slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "SWAKS_OPT_")
	})
}

func runCLI(t *testing.T, name string, args ...string) {
	t.Helper()
	out, err := clitest.Output(t, 20*time.Second, childEnv(), nil, name, args...)
	require.NoError(t, err, "%s failed:\n%s", filepath.Base(name), out)
}

func runVetoed(t *testing.T, srv *smtptest.Server, fired *atomic.Int32, name string, args ...string) string {
	t.Helper()
	out, err := clitest.Output(t, 20*time.Second, childEnv(), nil, name, args...)
	return checkVetoed(t, srv, fired, name, out, err)
}

func checkVetoed(t *testing.T, srv *smtptest.Server, fired *atomic.Int32, name string, out []byte, err error) string {
	t.Helper()
	ee, ok := errors.AsType[*exec.ExitError](err)
	require.True(t, ok && ee.Exited() && ee.ExitCode() > 0, "%s: err = %v, want a nonzero exit status\n%s", filepath.Base(name), err, out)
	assertVetoed(t, srv, fired, err)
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
	require.Len(t, found, 1, "lines starting %q in:\n%s", prefix, out)
	return found[0]
}

const pythonSMTPLib = `
import smtplib, ssl, sys
host, port, mode, sender, rcpt, user, pw, cafile = sys.argv[1:9]
ctx = ssl.create_default_context(cafile=cafile) if cafile else None
msg = "Subject: from python\r\n\r\nhello from smtplib\r\n.leading dot\r\n"
if mode == "smtps":
    s = smtplib.SMTP_SSL(host, int(port), context=ctx)
else:
    s = smtplib.SMTP(host, int(port))
    if mode == "starttls":
        s.starttls(context=ctx)
s.login(user, pw)
s.sendmail(sender, [rcpt], msg)
s.quit()
`

func TestPythonSMTPLibInterop(t *testing.T) {
	py := clitest.LookPath(t, "python3")
	const want = "Subject: from python\r\n\r\nhello from smtplib\r\n.leading dot\r\n"
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			srv := newServer(t, md.newServer)
			cafile := ""
			if srv.Certificate() != nil {
				cafile = clitest.WriteCAFile(t, srv.Certificate())
			}
			host, port := splitAddr(t, srv)
			runCLI(t, py, "-I", "-c", pythonSMTPLib, host, port, md.name, sender, rcpt, user, pass, cafile)

			m := onlyMessage(t, srv)
			assert.Equal(t, want, string(m.Data))
		})
	}
}

const rubyNetSMTP = `
require "net/smtp"
host, port, mode, sender, user, pw, cafile, auth, *rcpts = ARGV
smtp = Net::SMTP.new(host, Integer(port),
  tls: mode == "smtps",
  starttls: mode == "starttls" ? :always : false,
  ssl_context_params: cafile.empty? ? nil : {ca_file: cafile})
msg = "Subject: from ruby\r\n\r\nhello from net/smtp\r\n.leading dot\r\n"
begin
  smtp.start(helo: "client.test", user: user, secret: pw, authtype: auth.to_sym) do |s|
    s.send_message(msg, sender, *rcpts)
  end
rescue Net::SMTPError => e
  puts "SMTP-STATUS: #{e.response.status}"
  exit 1
end
`

func TestRubyNetSMTPInterop(t *testing.T) {
	ruby := clitest.LookPath(t, "ruby")
	// net/smtp is a bundled gem since Ruby 3.1, and the tls, starttls, and
	// ssl_context_params keywords need net-smtp 0.3.1 or later.
	probe := `require "net/smtp"; Net::SMTP.new("localhost", 25, tls: false, starttls: :always, ssl_context_params: {})`
	if out, err := clitest.Output(t, 10*time.Second, childEnv(), nil, ruby, "--disable=rubyopt", "-e", probe); err != nil {
		clitest.Unavailable(t, "ruby net/smtp (>= 0.3.1) unusable: %v\n%s", err, out)
	}
	auths := map[string]string{
		"plain":    "login",
		"starttls": "plain",
		"smtps":    "login",
	}
	const want = "Subject: from ruby\r\n\r\nhello from net/smtp\r\n.leading dot\r\n"
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			srv := newServer(t, md.newServer)
			cafile := ""
			if srv.Certificate() != nil {
				cafile = clitest.WriteCAFile(t, srv.Certificate())
			}
			host, port := splitAddr(t, srv)
			runCLI(t, ruby, "--disable=rubyopt", "-e", rubyNetSMTP, host, port, md.name, sender, user, pass, cafile, auths[md.name], rcpt)

			m := onlyMessage(t, srv)
			assert.Equal(t, want, string(m.Data))
			assert.Equal(t, "client.test", m.Helo)
		})
	}
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			host, port := splitAddr(t, srv)
			args := append([]string{"--disable=rubyopt", "-e", rubyNetSMTP, host, port, "plain", sender, user, pass, "", "plain"}, v.to...)
			out := runVetoed(t, srv, fired, ruby, args...)
			assert.Equal(t, "SMTP-STATUS: "+strconv.Itoa(v.code), onlyLine(t, out, "SMTP-STATUS: "))
		})
	}
}

func TestCurlInterop(t *testing.T) {
	curl := clitest.LookPath(t, "curl")
	hostile := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(hostile, ".curlrc"), []byte("connect-to = \"::127.0.0.1:1\"\n"), 0o600))
	t.Setenv("CURL_HOME", hostile)
	t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:1")
	const want = "Subject: from curl\r\n\r\nhello from curl\r\n.leading dot\r\n"
	cases := map[string]struct {
		scheme  string
		args    []string
		cramMD5 bool
	}{
		"plain":    {scheme: "smtp", args: []string{"--login-options", "AUTH=LOGIN"}},
		"starttls": {scheme: "smtp", args: []string{"--ssl-reqd", "--login-options", "AUTH=PLAIN"}},
		"smtps":    {scheme: "smtps", args: []string{"--login-options", "AUTH=CRAM-MD5"}, cramMD5: true},
	}
	for _, md := range modes {
		tc := cases[md.name]
		t.Run(md.name, func(t *testing.T) {
			if tc.cramMD5 {
				skipCRAMMD5UnderFIPS(t)
			}
			srv := newServer(t, md.newServer)
			args := append([]string{
				"-q", "--noproxy", "*",
				"--silent", "--show-error",
				"--url", tc.scheme + "://" + srv.Addr + "/client.test",
				"--mail-from", sender,
				"--mail-rcpt", rcpt,
				"--user", user + ":" + pass,
				"--upload-file", clitest.WriteFile(t, "mail.eml", []byte(want)),
			}, tc.args...)
			if srv.Certificate() != nil {
				args = append(args, "--cacert", clitest.WriteCAFile(t, srv.Certificate()))
			}
			runCLI(t, curl, args...)

			m := onlyMessage(t, srv)
			assert.Equal(t, want, string(m.Data))
			assert.Equal(t, "client.test", m.Helo)
		})
	}
}

func TestSwaksInterop(t *testing.T) {
	swaks := clitest.LookPath(t, "swaks")
	hostile := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(hostile, ".swaksrc"), []byte("quit-after rcpt\n"), 0o600))
	t.Setenv("SWAKS_HOME", hostile)
	const want = "Subject: from swaks\r\n\r\nhello from swaks\r\n.leading dot\r\n"
	swaksArgs := func(t *testing.T, srv *smtptest.Server, to string, extra ...string) []string {
		host, port := splitAddr(t, srv)
		// A bare --config skips $SWAKS_HOME/.swaksrc.
		args := append([]string{
			"--config",
			"--server", host, "--port", port,
			"--helo", "client.test",
			"--from", sender,
			"--to", to,
			"--auth-user", user, "--auth-password", pass,
			// swaks appends CRLF to the data before the final dot.
			"--data", "@" + clitest.WriteFile(t, "mail.eml", []byte(strings.TrimSuffix(want, "\r\n"))),
		}, extra...)
		if srv.Certificate() != nil {
			args = append(args, "--tls-verify", "--tls-ca-path", clitest.WriteCAFile(t, srv.Certificate()))
		}
		return args
	}
	cases := map[string]struct {
		args    []string
		cramMD5 bool
	}{
		"plain":    {args: []string{"--auth", "LOGIN"}},
		"starttls": {args: []string{"--tls", "--auth", "PLAIN"}},
		"smtps":    {args: []string{"--tls-on-connect", "--auth", "CRAM-MD5"}, cramMD5: true},
	}
	for _, md := range modes {
		tc := cases[md.name]
		t.Run(md.name, func(t *testing.T) {
			if tc.cramMD5 {
				skipCRAMMD5UnderFIPS(t)
			}
			srv := newServer(t, md.newServer)
			runCLI(t, swaks, swaksArgs(t, srv, rcpt, tc.args...)...)

			m := onlyMessage(t, srv)
			assert.Equal(t, want, string(m.Data))
			assert.Equal(t, "client.test", m.Helo)
		})
	}
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			// swaks still delivers to the accepted recipients when only some
			// are rejected, so give it just the rejected one.
			to := rcpt
			if v.code == 550 {
				to = goneRcpt
			}
			out := runVetoed(t, srv, fired, swaks, swaksArgs(t, srv, to, "--auth", "PLAIN")...)
			// swaks prefixes unexpected server replies with "<** ".
			assert.True(t, strings.HasPrefix(onlyLine(t, out, "<** "), "<** "+strconv.Itoa(v.code)+" "), "reply line in:\n%s", out)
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
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, []byte(hostile), 0o600))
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
func msmtpConfig(t *testing.T, srv *smtptest.Server, mode, auth string) string {
	host, port := splitAddr(t, srv)
	tlsOpts := "tls off\n"
	if mode != "plain" {
		starttls := "off"
		if mode == "starttls" {
			starttls = "on"
		}
		tlsOpts = fmt.Sprintf("tls on\ntls_starttls %s\ntls_certcheck on\ntls_trust_file %q\n", starttls, clitest.WriteCAFile(t, srv.Certificate()))
	}
	return clitest.WriteFile(t, "msmtprc", fmt.Appendf(nil, `defaults
account interop
protocol smtp
host %s
port %s
domain client.test
from %s
auth %s
user %s
password %s
%s`, host, port, sender, auth, user, pass, tlsOpts))
}

func TestMSMTPInterop(t *testing.T) {
	msmtp := clitest.LookPath(t, "msmtp")
	// The message carries every header msmtp would otherwise add, so it
	// transmits the mail unaltered apart from CRLF line endings and dot
	// stuffing.
	rawMsg := "From: " + sender + "\nTo: " + rcpt + "\nDate: Thu, 01 Jan 2026 00:00:00 +0000\n" +
		"Message-ID: <interop@client.test>\nSubject: from msmtp\n\nhello from msmtp\n.leading dot\n"
	runMSMTP := func(t *testing.T, srv *smtptest.Server, mode, auth string, rcpts ...string) ([]byte, error) {
		args := append([]string{"--file", msmtpConfig(t, srv, mode, auth), "--account", "interop", "--"}, rcpts...)
		return clitest.Output(t, 20*time.Second, msmtpEnv(t), strings.NewReader(rawMsg), msmtp, args...)
	}
	auths := map[string]string{
		"plain":    "login",
		"starttls": "plain",
		"smtps":    "plain",
	}
	want := strings.ReplaceAll(rawMsg, "\n", "\r\n")
	for _, md := range modes {
		t.Run(md.name, func(t *testing.T) {
			srv := newServer(t, md.newServer)
			out, err := runMSMTP(t, srv, md.name, auths[md.name], rcpt)
			require.NoError(t, err, "msmtp failed:\n%s", out)

			m := onlyMessage(t, srv)
			assert.Equal(t, want, string(m.Data))
			assert.Equal(t, "client.test", m.Helo)
		})
	}
	// msmtp exits with sysexits.h codes: EX_DATAERR for a rejected recipient
	// and EX_UNAVAILABLE for a refused message.
	exitCodes := map[string]int{"rcpt-550": 65, "dataend-451": 69}
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			// msmtp still delivers to the accepted recipients when only some
			// are rejected, so give it just the rejected one.
			to := rcpt
			if v.code == 550 {
				to = goneRcpt
			}
			out, err := runMSMTP(t, srv, "plain", "plain", to)
			got := checkVetoed(t, srv, fired, "msmtp", out, err)
			var ee *exec.ExitError
			require.ErrorAs(t, err, &ee)
			assert.Equal(t, exitCodes[v.name], ee.ExitCode(), "output:\n%s", out)
			assert.Equal(t, "msmtp: server message: "+strconv.Itoa(v.code)+" "+vetoText, onlyLine(t, got, "msmtp: server message: "))
		})
	}
}
