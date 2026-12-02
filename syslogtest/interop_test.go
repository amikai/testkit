//go:build !windows && !plan9

package syslogtest_test

import (
	"context"
	"encoding/pem"
	"fmt"
	"log/syslog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amikai/testkit/syslogtest"
)

func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if len(dir)+32 <= 100 {
		return dir
	}
	short, err := os.MkdirTemp("/tmp", "st-*")
	if err != nil {
		return dir
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return short
}

func TestGoStdlibLogSyslogInterop(t *testing.T) {
	t.Run("UDP", func(t *testing.T) {
		srv := syslogtest.NewTestUDPServer(t)

		w, err := syslog.Dial("udp", srv.Addr, syslog.LOG_DAEMON|syslog.LOG_WARNING, "go-udp-app")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		if err := w.Warning("disk almost full"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := msgs[0]
		if m.ParseErr != nil {
			t.Fatalf("ParseErr = %v (raw=%q)", m.ParseErr, m.Raw)
		}
		if m.Format != syslogtest.FormatRFC3164 || m.Facility != syslogtest.FacDaemon || m.Severity != syslogtest.SevWarning {
			t.Fatalf("unexpected header: %+v", m)
		}
		if m.AppName != "go-udp-app" || m.ProcID == "" || m.Msg != "disk almost full\n" {
			t.Fatalf("unexpected fields: app=%q proc=%q msg=%q", m.AppName, m.ProcID, m.Msg)
		}
	})

	t.Run("TCP", func(t *testing.T) {
		srv := syslogtest.NewTestTCPServer(t)

		w, err := syslog.Dial("tcp", srv.Addr, syslog.LOG_LOCAL0|syslog.LOG_ERR, "go-tcp-app")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		if err := w.Err("upstream failed"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := msgs[0]
		if m.ParseErr != nil {
			t.Fatalf("ParseErr = %v (raw=%q)", m.ParseErr, m.Raw)
		}
		if m.Framing != syslogtest.FramingNonTransparent || m.Facility != syslogtest.FacLocal0 || m.Severity != syslogtest.SevErr {
			t.Fatalf("unexpected header: %+v", m)
		}
		// Non-transparent TCP strips the LF delimiter.
		if m.AppName != "go-tcp-app" || m.Msg != "upstream failed" {
			t.Fatalf("unexpected fields: app=%q msg=%q", m.AppName, m.Msg)
		}
	})

	t.Run("Unixgram", func(t *testing.T) {
		sock := filepath.Join(shortSocketDir(t), "devlog.sock")
		pc, err := net.ListenPacket("unixgram", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := syslogtest.NewUnstartedServer()
		srv.PacketConn = pc
		srv.Start()
		defer srv.Close()

		w, err := syslog.Dial("unixgram", srv.Addr, syslog.LOG_USER|syslog.LOG_INFO, "go-unix-app")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		if err := w.Info("local socket log"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := msgs[0]
		if m.ParseErr != nil {
			t.Fatalf("ParseErr = %v (raw=%q)", m.ParseErr, m.Raw)
		}
		if m.Hostname != "" || m.AppName != "go-unix-app" || m.Msg != "local socket log\n" {
			t.Fatalf("unexpected fields: host=%q app=%q msg=%q", m.Hostname, m.AppName, m.Msg)
		}
	})
}

func TestPythonSysLogHandlerInterop(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}

	t.Run("TCP_NUL_Framed_RFC3164_And_Default", func(t *testing.T) {
		srv := syslogtest.NewTestTCPServer(t)
		host, port, err := net.SplitHostPort(srv.Addr)
		if err != nil {
			t.Fatal(err)
		}

		script := fmt.Sprintf(`
import logging, logging.handlers, socket

# 1. Default Python SysLogHandler over TCP (NUL-terminated, no timestamp)
l1 = logging.getLogger("py_default")
l1.setLevel(logging.INFO)
h1 = logging.handlers.SysLogHandler(address=(%q, %s), socktype=socket.SOCK_STREAM, facility=logging.handlers.SysLogHandler.LOG_LOCAL1)
h1.ident = "pyapp: "
l1.addHandler(h1)
l1.warning("hello from python default")
h1.close()

# 2. RFC 3164 formatted via Python SysLogHandler over TCP (NUL-terminated)
l2 = logging.getLogger("py_rfc3164")
l2.setLevel(logging.INFO)
h2 = logging.handlers.SysLogHandler(address=(%q, %s), socktype=socket.SOCK_STREAM, facility=logging.handlers.SysLogHandler.LOG_LOCAL2)
h2.setFormatter(logging.Formatter("Oct  5 12:34:56 pyhost pyapp[77]: %%(message)s"))
l2.addHandler(h2)
l2.error("hello rfc3164")
h2.close()
`, host, port, host, port)

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, py, "-c", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python3 failed: %v\n%s", err, out)
		}

		// Match by Facility rather than index because h1 and h2 use distinct TCP connections.
		mDefault, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
			return m.Facility == syslogtest.FacLocal1
		})
		if err != nil {
			t.Fatal(err)
		}
		if mDefault.Framing != syslogtest.FramingNonTransparent || mDefault.Severity != syslogtest.SevWarning {
			t.Fatalf("mDefault = %+v", mDefault)
		}
		if mDefault.ParseErr == nil || mDefault.AppName != "pyapp" || mDefault.Msg != "hello from python default" {
			t.Fatalf("expected ParseErr + extracted tag/msg for headerless Python log, got %+v", mDefault)
		}

		mRFC3164, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
			return m.Facility == syslogtest.FacLocal2
		})
		if err != nil {
			t.Fatal(err)
		}
		if mRFC3164.ParseErr != nil {
			t.Fatalf("mRFC3164 ParseErr = %v (raw=%q)", mRFC3164.ParseErr, mRFC3164.Raw)
		}
		if mRFC3164.Severity != syslogtest.SevErr || mRFC3164.Hostname != "pyhost" || mRFC3164.AppName != "pyapp" || mRFC3164.ProcID != "77" || mRFC3164.Msg != "hello rfc3164" {
			t.Fatalf("mRFC3164 = %+v", mRFC3164)
		}
	})

	t.Run("TLS_RFC5425_OctetCounting_ViaPythonSSL", func(t *testing.T) {
		srv := syslogtest.NewTestTLSServer(t)
		host, port, err := net.SplitHostPort(srv.Addr)
		if err != nil {
			t.Fatal(err)
		}

		caFile := filepath.Join(t.TempDir(), "ca.pem")
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		script := fmt.Sprintf(`
import socket, ssl
ctx = ssl.create_default_context(cafile=%q)
with socket.create_connection((%q, %s), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as s:
        payload = b'<165>1 2026-12-02T19:45:00.123Z pyhost pyclient 88 PY_TLS [meta@32473 lang="python"] hello over tls'
        frame = f"{len(payload)} ".encode("ascii") + payload
        s.sendall(frame)
`, caFile, host, port)

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, py, "-c", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python3 TLS client failed: %v\n%s", err, out)
		}

		msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool { return m.MsgID == "PY_TLS" })
		if err != nil {
			t.Fatal(err)
		}
		if msg.ParseErr != nil {
			t.Fatalf("ParseErr = %v (raw=%q)", msg.ParseErr, msg.Raw)
		}
		if msg.Framing != syslogtest.FramingOctetCounting || msg.TLS == nil {
			t.Fatalf("unexpected framing/tls: %+v", msg)
		}
		if v, ok := msg.SDParam("meta@32473", "lang"); !ok || v != "python" {
			t.Fatalf("SDParam = (%q, %v)", v, ok)
		}
	})
}

func TestPerlSysSyslogInterop(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("perl not available")
	}
	checkCtx, checkCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer checkCancel()
	if err := exec.CommandContext(checkCtx, perl, "-MSys::Syslog", "-e", "1").Run(); err != nil {
		t.Skipf("perl Sys::Syslog module not available: %v", err)
	}

	srv := syslogtest.NewTestUDPServer(t)
	host, port, err := net.SplitHostPort(srv.Addr)
	if err != nil {
		t.Fatal(err)
	}

	script := fmt.Sprintf(`
use strict;
use warnings;
use Sys::Syslog qw(:standard :extended :macros);
setlogsock({ type => "udp", host => %q, port => %s });
openlog("perlapp", "pid", LOG_LOCAL3);
syslog(LOG_NOTICE, "hello from perl");
closelog();
`, host, port)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, perl, "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("perl Sys::Syslog failed: %v\n%s", err, out)
	}

	// Server skips Perl's empty 0-byte UDP probe so Wait(ctx, 1) returns the real log.
	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	m := msgs[0]
	if m.ParseErr != nil {
		t.Fatalf("Perl Sys::Syslog ParseErr = %v (raw=%q)", m.ParseErr, m.Raw)
	}
	if m.Facility != syslogtest.FacLocal3 || m.Severity != syslogtest.SevNotice || m.AppName != "perlapp" || !strings.Contains(m.Msg, "hello from perl") {
		t.Fatalf("unexpected Perl message: %+v (raw=%q)", m, m.Raw)
	}
}

func TestOpenSSLSClientTLSInterop(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not available")
	}

	srv := syslogtest.NewTestTLSServer(t)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	payload := `<14>1 2026-12-02T19:45:00Z opensslhost sclient - OSSL1 - verified by openssl`
	frame := fmt.Sprintf("%d %s", len(payload), payload)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, openssl, "s_client",
		"-connect", srv.Addr,
		"-CAfile", caFile,
		"-verify_ip", "127.0.0.1",
		"-verify_return_error",
		"-quiet",
		"-no_ign_eof",
	)
	cmd.Stdin = strings.NewReader(frame)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl s_client failed: %v\n%s", err, out)
	}

	msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool { return m.MsgID == "OSSL1" })
	if err != nil {
		t.Fatal(err)
	}
	if msg.ParseErr != nil || msg.Framing != syslogtest.FramingOctetCounting || msg.Msg != "verified by openssl" {
		t.Fatalf("unexpected openssl msg: %+v", msg)
	}
}
