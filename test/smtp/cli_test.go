//go:build !windows && !plan9

package smtp_test

import (
	"fmt"
	"os"
	"path/filepath"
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

func runVetoed(t *testing.T, cmd clitest.Cmd, srv *smtptest.Server, fired *atomic.Int32, name string, args ...string) (string, int) {
	t.Helper()
	res := cmd.Exec(t, name, args...)
	require.Greater(t, res.ExitCode, 0, "%s: exit code = %d, want nonzero\n%s", filepath.Base(name), res.ExitCode, res.Output)
	assertVetoed(t, srv, fired, fmt.Errorf("exit status %d", res.ExitCode))
	return res.Output, res.ExitCode
}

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
	modes := byMode[string]{plain: "plain", starttls: "starttls", smtps: "smtps"}
	forEachMode(t, modes, func(t *testing.T, srv *smtptest.Server, mode string) {
		cafile := ""
		if srv.Certificate() != nil {
			cafile = clitest.WriteCAFile(t, srv.Certificate())
		}
		host, port := splitAddr(t, srv)
		clitest.Cmd{}.Run(t, py, "-I", "-c", pythonSMTPLib, host, port, mode, sender, rcpt, user, pass, cafile)

		m := onlyMessage(t, srv)
		assert.Equal(t, want, string(m.Data))
	})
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
	if out, err := (clitest.Cmd{Timeout: 10 * time.Second}).Output(t, ruby, "--disable=rubyopt", "-e", probe); err != nil {
		clitest.SkipOrFailInCI(t, "ruby net/smtp (>= 0.3.1) unusable: %v\n%s", err, out)
	}
	type modeCase struct {
		mode string
		auth string
	}
	cases := byMode[modeCase]{
		plain:    modeCase{"plain", "login"},
		starttls: modeCase{"starttls", "plain"},
		smtps:    modeCase{"smtps", "login"},
	}
	const want = "Subject: from ruby\r\n\r\nhello from net/smtp\r\n.leading dot\r\n"
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, tc modeCase) {
		cafile := ""
		if srv.Certificate() != nil {
			cafile = clitest.WriteCAFile(t, srv.Certificate())
		}
		host, port := splitAddr(t, srv)
		clitest.Cmd{}.Run(t, ruby, "--disable=rubyopt", "-e", rubyNetSMTP, host, port, tc.mode, sender, user, pass, cafile, tc.auth, rcpt)

		m := onlyMessage(t, srv)
		assert.Equal(t, want, string(m.Data))
		assert.Equal(t, "client.test", m.Helo)
	})
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			host, port := splitAddr(t, srv)
			args := append([]string{"--disable=rubyopt", "-e", rubyNetSMTP, host, port, "plain", sender, user, pass, "", "plain"}, v.to...)
			out, _ := runVetoed(t, clitest.Cmd{}, srv, fired, ruby, args...)
			assert.Equal(t, "SMTP-STATUS: "+strconv.Itoa(v.code), onlyLine(t, out, "SMTP-STATUS: "))
		})
	}
}

func TestCurlInterop(t *testing.T) {
	curl := clitest.LookPath(t, "curl")
	hostile := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(hostile, ".curlrc"), []byte("connect-to = \"::127.0.0.1:1\"\n"), 0o600))
	curlCmd := clitest.Cmd{
		Env: clitest.Env(
			func(k string) bool { return k == "CURL_HOME" || k == "ALL_PROXY" },
			"CURL_HOME="+hostile,
			"ALL_PROXY=socks5h://127.0.0.1:1",
		),
	}
	const want = "Subject: from curl\r\n\r\nhello from curl\r\n.leading dot\r\n"
	type modeCase struct {
		scheme  string
		args    []string
		cramMD5 bool
	}
	cases := byMode[modeCase]{
		plain:    modeCase{scheme: "smtp", args: []string{"--login-options", "AUTH=LOGIN"}},
		starttls: modeCase{scheme: "smtp", args: []string{"--ssl-reqd", "--login-options", "AUTH=PLAIN"}},
		smtps:    modeCase{scheme: "smtps", args: []string{"--login-options", "AUTH=CRAM-MD5"}, cramMD5: true},
	}
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, tc modeCase) {
		if tc.cramMD5 {
			skipCRAMMD5UnderFIPS(t)
		}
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
		curlCmd.Run(t, curl, args...)

		m := onlyMessage(t, srv)
		assert.Equal(t, want, string(m.Data))
		assert.Equal(t, "client.test", m.Helo)
	})
}

func newSwaksCmd(t *testing.T) clitest.Cmd {
	t.Helper()
	hostile := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(hostile, ".swaksrc"), []byte("quit-after rcpt\n"), 0o600))
	// swaks evaluates SWAKS_OPT_* variables after config files, and --config
	// does not disable them.
	return clitest.Cmd{
		Env: clitest.Env(
			func(k string) bool { return strings.HasPrefix(k, "SWAKS_OPT_") || k == "SWAKS_HOME" },
			"SWAKS_HOME="+hostile,
		),
	}
}

func TestSwaksInterop(t *testing.T) {
	swaks := clitest.LookPath(t, "swaks")
	swaksCmd := newSwaksCmd(t)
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
	type modeCase struct {
		args    []string
		cramMD5 bool
	}
	cases := byMode[modeCase]{
		plain:    modeCase{args: []string{"--auth", "LOGIN"}},
		starttls: modeCase{args: []string{"--tls", "--auth", "PLAIN"}},
		smtps:    modeCase{args: []string{"--tls-on-connect", "--auth", "CRAM-MD5"}, cramMD5: true},
	}
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, tc modeCase) {
		if tc.cramMD5 {
			skipCRAMMD5UnderFIPS(t)
		}
		swaksCmd.Run(t, swaks, swaksArgs(t, srv, rcpt, tc.args...)...)

		m := onlyMessage(t, srv)
		assert.Equal(t, want, string(m.Data))
		assert.Equal(t, "client.test", m.Helo)
	})
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			// swaks still delivers to the accepted recipients when only some
			// are rejected, so give it just the rejected one.
			out, _ := runVetoed(t, swaksCmd, srv, fired, swaks, swaksArgs(t, srv, v.singleTo, "--auth", "PLAIN")...)
			assert.True(t, strings.HasPrefix(onlyLine(t, out, "<** "), "<** "+strconv.Itoa(v.code)+" "), "reply line in:\n%s", out)
		})
	}
}

// msmtp --file replaces only the user config and still reads SYSCONFDIR/msmtprc,
// where user accounts override system accounts of the same name.
func msmtpEnv(t *testing.T) []string {
	home := t.TempDir()
	hostile := "defaults\nauth on\nuser nobody\npassword nope\nhost 127.0.0.1\nport 1\naccount default\naccount interop\n"
	for _, p := range []string{".msmtprc", ".config/msmtp/config", "xdg/msmtp/config"} {
		p = filepath.Join(home, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, []byte(hostile), 0o600))
	}
	return clitest.Env(
		func(k string) bool {
			switch k {
			case "HOME", "XDG_CONFIG_HOME", "USER", "LOGNAME", "EMAIL", "SMTPSERVER", "LANG", "LANGUAGE":
				return true
			}
			return strings.HasPrefix(k, "LC_") || strings.HasPrefix(k, "GNUTLS_")
		},
		"HOME="+home,
		"XDG_CONFIG_HOME="+filepath.Join(home, "xdg"),
		"USER=tester",
		"LOGNAME=tester",
		"LC_ALL=C",
	)
}

func msmtpConfig(t *testing.T, srv *smtptest.Server, starttls bool, auth string) string {
	host, port := splitAddr(t, srv)
	tlsOpts := "tls off\n"
	if srv.Certificate() != nil {
		st := "off"
		if starttls {
			st = "on"
		}
		tlsOpts = fmt.Sprintf("tls on\ntls_starttls %s\ntls_certcheck on\ntls_trust_file %q\n", st, clitest.WriteCAFile(t, srv.Certificate()))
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
	// Supply every header msmtp defaults to adding so the body passes unaltered
	// apart from CRLF conversion and dot-stuffing.
	rawMsg := "From: " + sender + "\nTo: " + rcpt + "\nDate: Thu, 01 Jan 2026 00:00:00 +0000\n" +
		"Message-ID: <interop@client.test>\nSubject: from msmtp\n\nhello from msmtp\n.leading dot\n"
	msmtpCmd := func(t *testing.T) clitest.Cmd {
		return clitest.Cmd{Env: msmtpEnv(t), Stdin: strings.NewReader(rawMsg)}
	}
	msmtpArgs := func(t *testing.T, srv *smtptest.Server, starttls bool, auth string, rcpts ...string) []string {
		return append([]string{"--file", msmtpConfig(t, srv, starttls, auth), "--account", "interop", "--"}, rcpts...)
	}
	type modeCase struct {
		starttls bool
		auth     string
	}
	cases := byMode[modeCase]{
		plain:    modeCase{false, "login"},
		starttls: modeCase{true, "plain"},
		smtps:    modeCase{false, "plain"},
	}
	want := strings.ReplaceAll(rawMsg, "\n", "\r\n")
	forEachMode(t, cases, func(t *testing.T, srv *smtptest.Server, tc modeCase) {
		msmtpCmd(t).Run(t, msmtp, msmtpArgs(t, srv, tc.starttls, tc.auth, rcpt)...)

		m := onlyMessage(t, srv)
		assert.Equal(t, want, string(m.Data))
		assert.Equal(t, "client.test", m.Helo)
	})
	// msmtp exits with sysexits.h codes: EX_DATAERR (65) for a rejected
	// recipient and EX_UNAVAILABLE (69) for a refused message.
	exitCodes := map[string]int{"rcpt-550": 65, "dataend-451": 69}
	for _, v := range vetoes {
		t.Run(v.name, func(t *testing.T) {
			srv := newServer(t, smtptest.NewTestServer)
			fired := v.arm(srv)
			// msmtp still delivers to accepted recipients when only some are
			// rejected, so give it just the rejected one.
			out, code := runVetoed(t, msmtpCmd(t), srv, fired, msmtp, msmtpArgs(t, srv, false, "plain", v.singleTo)...)
			assert.Equal(t, exitCodes[v.name], code, "output:\n%s", out)
			assert.Equal(t, "msmtp: server message: "+strconv.Itoa(v.code)+" "+vetoText, onlyLine(t, out, "msmtp: server message: "))
		})
	}
}

func TestSMTPSpecialCLIEdges(t *testing.T) {
	t.Run("swaks_helo_plain_no_auth", func(t *testing.T) {
		swaks := clitest.LookPath(t, "swaks")
		srv := smtptest.NewTestServer(t)
		host, port := splitAddr(t, srv)
		const want = "Subject: from swaks helo\r\n\r\nplain helo body\r\n"

		newSwaksCmd(t).Run(t, swaks,
			"--config",
			"--protocol", "SMTP",
			"--server", host, "--port", port,
			"--helo", "client.test",
			"--from", sender,
			"--to", rcpt,
			"--data", "@"+clitest.WriteFile(t, "mail.eml", []byte(strings.TrimSuffix(want, "\r\n"))),
		)

		m := waitMessages(t, srv, 1)[0]
		assert.Equal(t, "client.test", m.Helo)
		assert.False(t, m.ESMTP)
		assert.Empty(t, m.AuthUser)
		assert.Equal(t, sender, m.From)
		assert.Equal(t, []string{rcpt}, m.To)
		assert.Equal(t, want, string(m.Data))
	})

	t.Run("swaks_null_reverse_path", func(t *testing.T) {
		swaks := clitest.LookPath(t, "swaks")
		srv := smtptest.NewTestServer(t)
		host, port := splitAddr(t, srv)
		const want = "Subject: bounce\r\n\r\nnull sender body\r\n"

		newSwaksCmd(t).Run(t, swaks,
			"--config",
			"--server", host, "--port", port,
			"--helo", "client.test",
			"--from", "<>",
			"--to", rcpt,
			"--data", "@"+clitest.WriteFile(t, "mail.eml", []byte(strings.TrimSuffix(want, "\r\n"))),
		)

		m := waitMessages(t, srv, 1)[0]
		assert.Empty(t, m.From)
		assert.Equal(t, []string{rcpt}, m.To)
		assert.Equal(t, want, string(m.Data))
	})

	t.Run("swaks_require_tls_without_tls", func(t *testing.T) {
		swaks := clitest.LookPath(t, "swaks")
		srv := smtptest.NewTestSTARTTLSServer(t)
		srv.SetRequireTLS(true)
		host, port := splitAddr(t, srv)

		res := newSwaksCmd(t).Exec(t, swaks,
			"--config",
			"--server", host, "--port", port,
			"--helo", "client.test",
			"--from", sender,
			"--to", rcpt,
			"--data", "Subject: blocked\r\n\r\nplaintext\r\n",
		)
		require.Greater(t, res.ExitCode, 0, "swaks exit code = %d, want nonzero\n%s", res.ExitCode, res.Output)
		assert.True(t, strings.HasPrefix(onlyLine(t, res.Output, "<** "), "<** 530 "), "reply line in:\n%s", res.Output)
		assert.Zero(t, srv.Count())
	})

	t.Run("msmtp_max_message_size", func(t *testing.T) {
		msmtp := clitest.LookPath(t, "msmtp")
		srv := newSizedServer(t, 512)
		host, port := splitAddr(t, srv)
		cfg := clitest.WriteFile(t, "msmtprc", fmt.Appendf(nil, `defaults
account interop
protocol smtp
host %s
port %s
domain client.test
from %s
auth off
tls off
`, host, port, sender))
		rawMsg := "From: " + sender + "\nTo: " + rcpt + "\nDate: Thu, 01 Jan 2026 00:00:00 +0000\n" +
			"Message-ID: <oversized@client.test>\nSubject: oversized\n\n" +
			strings.Repeat(strings.Repeat("b", 64)+"\n", 32)
		require.Greater(t, len(rawMsg), 2048)

		cmd := clitest.Cmd{Env: msmtpEnv(t), Stdin: strings.NewReader(rawMsg)}
		res := cmd.Exec(t, msmtp, "--file", cfg, "--account", "interop", "--", rcpt)
		require.Greater(t, res.ExitCode, 0, "msmtp exit code = %d, want nonzero\n%s", res.ExitCode, res.Output)
		assert.True(t, strings.HasPrefix(onlyLine(t, res.Output, "msmtp: server message: "), "msmtp: server message: 552 "), "reply line in:\n%s", res.Output)
		assert.Zero(t, srv.Count())
	})
}
