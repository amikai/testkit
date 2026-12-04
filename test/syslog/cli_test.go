//go:build !windows && !plan9

package syslog_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func TestPythonSysLogHandlerInterop(t *testing.T) {
	py := clitest.LookPath(t, "python3")

	t.Run("TCP_NUL_Framed_RFC3164_And_Default", func(t *testing.T) {
		srv := syslogtest.NewTestTCPServer(t)
		host, port, err := net.SplitHostPort(srv.Addr)
		require.NoError(t, err)

		script := fmt.Sprintf(`
import logging, logging.handlers, socket

l1 = logging.getLogger("py_default")
l1.setLevel(logging.INFO)
h1 = logging.handlers.SysLogHandler(address=(%q, %s), socktype=socket.SOCK_STREAM, facility=logging.handlers.SysLogHandler.LOG_LOCAL1)
h1.ident = "pyapp: "
l1.addHandler(h1)
l1.warning("hello from python default")
h1.close()

l2 = logging.getLogger("py_rfc3164")
l2.setLevel(logging.INFO)
h2 = logging.handlers.SysLogHandler(address=(%q, %s), socktype=socket.SOCK_STREAM, facility=logging.handlers.SysLogHandler.LOG_LOCAL2)
h2.setFormatter(logging.Formatter("Oct  5 12:34:56 pyhost pyapp[77]: %%(message)s"))
l2.addHandler(h2)
l2.error("hello rfc3164")
h2.close()
`, host, port, host, port)

		out, err := clitest.Output(t, 10*time.Second, nil, nil, py, "-c", script)
		require.NoError(t, err, "python3 failed:\n%s", out)

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		mDefault, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
			return m.Facility == syslogtest.FacLocal1
		})
		require.NoError(t, err)
		assert.Equal(t, syslogtest.FramingNonTransparent, mDefault.Framing)
		assert.Equal(t, syslogtest.SevWarning, mDefault.Severity)
		assert.Error(t, mDefault.ParseErr, "expected ParseErr for headerless Python log")
		assert.Equal(t, "pyapp", mDefault.AppName)
		assert.Equal(t, "hello from python default", mDefault.Msg)

		mRFC3164, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
			return m.Facility == syslogtest.FacLocal2
		})
		require.NoError(t, err)
		require.NoError(t, mRFC3164.ParseErr, "raw=%q", mRFC3164.Raw)
		assert.Equal(t, syslogtest.SevErr, mRFC3164.Severity)
		assert.Equal(t, "pyhost", mRFC3164.Hostname)
		assert.Equal(t, "pyapp", mRFC3164.AppName)
		assert.Equal(t, "77", mRFC3164.ProcID)
		assert.Equal(t, "hello rfc3164", mRFC3164.Msg)
	})

	t.Run("TLS_RFC5425_OctetCounting_ViaPythonSSL", func(t *testing.T) {
		srv := syslogtest.NewTestTLSServer(t)
		host, port, err := net.SplitHostPort(srv.Addr)
		require.NoError(t, err)

		caFile := clitest.WriteCAFile(t, srv.Certificate())
		script := fmt.Sprintf(`
import socket, ssl
ctx = ssl.create_default_context(cafile=%q)
with socket.create_connection((%q, %s), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as s:
        payload = b'<165>1 2026-12-02T19:45:00.123Z pyhost pyclient 88 PY_TLS [meta@32473 lang="python"] hello over tls'
        frame = f"{len(payload)} ".encode("ascii") + payload
        s.sendall(frame)
`, caFile, host, port)

		out, err := clitest.Output(t, 10*time.Second, nil, nil, py, "-c", script)
		require.NoError(t, err, "python3 TLS client failed:\n%s", out)

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool { return m.MsgID == "PY_TLS" })
		require.NoError(t, err)
		require.NoError(t, msg.ParseErr, "raw=%q", msg.Raw)
		assert.Equal(t, syslogtest.FramingOctetCounting, msg.Framing)
		assert.NotNil(t, msg.TLS)
		v, ok := msg.SDParam("meta@32473", "lang")
		assert.True(t, ok)
		assert.Equal(t, "python", v)
	})
}

func TestPerlSysSyslogInterop(t *testing.T) {
	perl := clitest.LookPath(t, "perl")
	if out, err := clitest.Output(t, 5*time.Second, nil, nil, perl, "-MSys::Syslog", "-e", "1"); err != nil {
		clitest.Unavailable(t, "perl Sys::Syslog module not available: %v\n%s", err, out)
	}

	srv := syslogtest.NewTestUDPServer(t)
	host, port, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)

	script := fmt.Sprintf(`
use strict;
use warnings;
use Sys::Syslog qw(:standard :extended :macros);
setlogsock({ type => "udp", host => %q, port => %s });
openlog("perlapp", "pid", LOG_LOCAL3);
syslog(LOG_NOTICE, "hello from perl");
closelog();
`, host, port)

	out, err := clitest.Output(t, 10*time.Second, nil, nil, perl, "-e", script)
	require.NoError(t, err, "perl Sys::Syslog failed:\n%s", out)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 1)
	require.NoError(t, err)
	m := msgs[0]
	require.NoError(t, m.ParseErr, "raw=%q", m.Raw)
	assert.Equal(t, syslogtest.FacLocal3, m.Facility)
	assert.Equal(t, syslogtest.SevNotice, m.Severity)
	assert.Equal(t, "perlapp", m.AppName)
	assert.Contains(t, m.Msg, "hello from perl")
}

func TestOpenSSLSClientTLSInterop(t *testing.T) {
	openssl := clitest.LookPath(t, "openssl")

	srv := syslogtest.NewTestTLSServer(t)
	caFile := clitest.WriteCAFile(t, srv.Certificate())

	payload := `<14>1 2026-12-02T19:45:00Z opensslhost sclient - OSSL1 - verified by openssl`
	frame := fmt.Sprintf("%d %s", len(payload), payload)

	out, err := clitest.Output(t, 10*time.Second, nil, strings.NewReader(frame), openssl, "s_client",
		"-connect", srv.Addr,
		"-CAfile", caFile,
		"-verify_ip", "127.0.0.1",
		"-verify_return_error",
		"-quiet",
		"-no_ign_eof",
	)
	require.NoError(t, err, "openssl s_client failed:\n%s", out)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool { return m.MsgID == "OSSL1" })
	require.NoError(t, err)
	require.NoError(t, msg.ParseErr, "raw=%q", msg.Raw)
	assert.Equal(t, syslogtest.FramingOctetCounting, msg.Framing)
	assert.Equal(t, "verified by openssl", msg.Msg)
}
