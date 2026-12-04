//go:build !windows && !plan9

package syslog_test

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func TestLoggenInterop(t *testing.T) {
	loggen := clitest.LookPath(t, "loggen")
	env := clitest.Env(dropLocale, "LC_ALL=C")

	inetArgs := func(host, port string, extra ...string) []string {
		args := append([]string{"-i"}, extra...)
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			args = append(args, "-6")
		}
		return append(args, host, port)
	}

	// loggen's ssl-plugin (-U) is mutually exclusive with socket-plugin (-i/-S).
	tlsArgs := func(host, port string, extra ...string) []string {
		args := append([]string{"-U"}, extra...)
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
			args = append(args, "-6")
		}
		return append(args, host, port)
	}

	// loggen 4.3.1 caps wire buffers at 8192 bytes; 8187 is the largest payload whose "8187 " prefix fits without truncating the frame.
	const loggenMaxOctetPayload = 8187
	loggenMaxOctetPayloadArg := strconv.Itoa(loggenMaxOctetPayload)

	cases := []struct {
		name          string
		setup         func(*testing.T) (*syslogtest.Server, []string)
		wantCount     int
		wantConns     int
		wantFormat    syslogtest.Format
		wantFraming   syslogtest.Framing
		wantTLS       bool
		wantParseErr  error
		wantSD        []syslogtest.SDElement
		wantMinRawLen int
	}{
		{
			name: "udp_rfc5424_sd",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestUDPServer(t)
				host, port := splitAddr(t, srv)
				// -F disables octet-counting framing, which loggen otherwise prepends even on UDP.
				return srv, inetArgs(host, port, "-D", "-P", "-F", "-p", `[meta@32473 env="prod" tool="loggen"]`, "-n", "3", "-Q")
			},
			wantCount:   3,
			wantConns:   1,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingNone,
			wantSD: []syslogtest.SDElement{{
				ID: "meta@32473",
				Params: []syslogtest.SDParam{
					{Name: "env", Value: "prod"},
					{Name: "tool", Value: "loggen"},
				},
			}},
		},
		{
			name: "tcp_rfc5424_octet_counting",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTCPServer(t)
				host, port := splitAddr(t, srv)
				return srv, inetArgs(host, port, "-S", "-P", "-p", `[meta@32473 proto="tcp"]`, "-n", "3", "-Q")
			},
			wantCount:   3,
			wantConns:   1,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingOctetCounting,
			wantSD: []syslogtest.SDElement{{
				ID:     "meta@32473",
				Params: []syslogtest.SDParam{{Name: "proto", Value: "tcp"}},
			}},
		},
		{
			name: "tcp_rfc5424_nontransparent",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTCPServer(t)
				host, port := splitAddr(t, srv)
				return srv, inetArgs(host, port, "-S", "-P", "-F", "-n", "3", "-Q")
			},
			wantCount:   3,
			wantConns:   1,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingNonTransparent,
		},
		{
			name: "tcp_rfc3164",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTCPServer(t)
				host, port := splitAddr(t, srv)
				return srv, inetArgs(host, port, "-S", "-n", "3", "-Q")
			},
			wantCount:   3,
			wantConns:   1,
			wantFormat:  syslogtest.FormatRFC3164,
			wantFraming: syslogtest.FramingNonTransparent,
			// Without -P, loggen emits a timezone-less ISO timestamp (YYYY-MM-DDTHH:MM:SS).
			wantParseErr: syslogtest.ErrInvalidRFC3164,
		},
		{
			name: "tls_rfc5425_octet_counting",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTLSServer(t)
				host, port := splitAddr(t, srv)
				return srv, tlsArgs(host, port, "-P", "-p", `[meta@32473 proto="tls"]`, "-n", "3", "-Q")
			},
			wantCount:   3,
			wantConns:   1,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingOctetCounting,
			wantTLS:     true,
			wantSD: []syslogtest.SDElement{{
				ID:     "meta@32473",
				Params: []syslogtest.SDParam{{Name: "proto", Value: "tls"}},
			}},
		},
		{
			name: "tls_concurrent_connections",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTLSServer(t)
				host, port := splitAddr(t, srv)
				// loggen applies -n per active connection (4 * 20 = 80 messages).
				return srv, tlsArgs(host, port, "-P", "--active-connections=4", "-n", "20", "-Q")
			},
			wantCount:   80,
			wantConns:   4,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingOctetCounting,
			wantTLS:     true,
		},
		{
			name: "unix_stream_rfc5424",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv, sock := newUnixStreamServer(t)
				return srv, []string{"-x", "-S", "-P", "-n", "2", "-Q", sock}
			},
			wantCount:   2,
			wantConns:   1,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingOctetCounting,
		},
		{
			name: "tcp_large_octet_counting",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTCPServer(t)
				host, port := splitAddr(t, srv)
				return srv, inetArgs(host, port, "-S", "-P", "-s", loggenMaxOctetPayloadArg, "-n", "5", "-Q")
			},
			wantCount:     5,
			wantConns:     1,
			wantFormat:    syslogtest.FormatRFC5424,
			wantFraming:   syslogtest.FramingOctetCounting,
			wantMinRawLen: loggenMaxOctetPayload,
		},
		{
			name: "tls_large_octet_counting",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTLSServer(t)
				host, port := splitAddr(t, srv)
				return srv, tlsArgs(host, port, "-P", "-s", loggenMaxOctetPayloadArg, "-n", "5", "-Q")
			},
			wantCount:     5,
			wantConns:     1,
			wantFormat:    syslogtest.FormatRFC5424,
			wantFraming:   syslogtest.FramingOctetCounting,
			wantTLS:       true,
			wantMinRawLen: loggenMaxOctetPayload,
		},
		{
			name: "tcp6_loopback_rfc5424",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				ln, err := net.Listen("tcp6", "[::1]:0")
				if err != nil {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				srv := syslogtest.NewUnstartedServer()
				srv.Listener = ln
				srv.Start()
				t.Cleanup(srv.Close)
				host, port := splitAddr(t, srv)
				return srv, inetArgs(host, port, "-S", "-P", "-n", "2", "-Q")
			},
			wantCount:   2,
			wantConns:   1,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingOctetCounting,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, args := tc.setup(t)
			(clitest.Cmd{Timeout: 20 * time.Second, Env: env}).Run(t, loggen, args...)

			msgs, err := srv.Wait(waitCtx(t), tc.wantCount)
			require.NoError(t, err)
			require.Len(t, msgs, tc.wantCount)
			assert.Len(t, srv.Messages(), tc.wantCount, "unexpected extra messages")

			conns := make(map[string]int, tc.wantConns)
			for i, m := range msgs {
				conns[m.RemoteAddr]++

				assert.Equal(t, tc.wantFormat, m.Format)
				assert.Equal(t, tc.wantFraming, m.Framing)
				assert.Equal(t, syslogtest.FacAuth, m.Facility)
				assert.Equal(t, syslogtest.SevInfo, m.Severity)
				assert.Equal(t, tc.wantTLS, m.TLS != nil)

				if tc.wantParseErr != nil {
					require.ErrorIs(t, m.ParseErr, tc.wantParseErr, "msg[%d] raw=%q", i, m.Raw)
					assert.False(t, m.HasBOM)
					assert.Contains(t, m.Msg, fmt.Sprintf("seq: %010d", i))
					continue
				}

				require.NoError(t, m.ParseErr, "msg[%d] raw=%q", i, m.Raw)
				assert.GreaterOrEqual(t, len(m.Raw), tc.wantMinRawLen, "msg[%d]", i)
				assert.False(t, m.Timestamp.IsZero())
				assert.Equal(t, "localhost", m.Hostname)
				assert.Equal(t, "prg00000", m.AppName)
				assert.Equal(t, "1234", m.ProcID)
				assert.Empty(t, m.MsgID)
				assert.True(t, m.HasBOM)
				assert.Equal(t, tc.wantSD, m.StructuredData)
				if tc.wantConns == 1 {
					assert.Contains(t, m.Msg, fmt.Sprintf("seq: %010d, thread: 0000", i))
				} else {
					assert.Contains(t, m.Msg, "seq: ")
				}
				if tc.wantFraming == syslogtest.FramingNonTransparent {
					assert.False(t, strings.HasSuffix(m.Msg, "\n"))
				} else {
					assert.True(t, strings.HasSuffix(m.Msg, "\n"))
				}
			}

			if tc.wantConns > 1 {
				assert.Len(t, conns, tc.wantConns)
				perConn := tc.wantCount / tc.wantConns
				for addr, count := range conns {
					assert.Equal(t, perConn, count, "remote=%s", addr)
				}
			}
		})
	}
}
