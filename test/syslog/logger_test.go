//go:build !windows && !plan9

package syslog_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func dropLocale(key string) bool {
	return key == "LANG" || key == "LANGUAGE" || strings.HasPrefix(key, "LC_")
}

func requireUtilLinuxLogger(t testing.TB) string {
	t.Helper()
	logger := clitest.LookPath(t, "logger")
	out, err := (clitest.Cmd{Timeout: 5 * time.Second}).Output(t, logger, "--version")
	if err != nil || !strings.Contains(string(out), "util-linux") {
		clitest.SkipOrFailInCI(t, "util-linux logger required: err=%v output=%q", err, out)
	}
	return logger
}

func TestUtilLinuxLoggerInterop(t *testing.T) {
	logger := requireUtilLinuxLogger(t)
	env := clitest.Env(dropLocale, "LC_ALL=C")
	large4K := strings.Repeat("L", 4096)

	cases := []struct {
		name         string
		setup        func(*testing.T) (*syslogtest.Server, []string)
		wantFormat   syslogtest.Format
		wantFraming  syslogtest.Framing
		wantFacility syslogtest.Facility
		wantSeverity syslogtest.Severity
		wantApp      string
		wantProcID   string
		wantMsgID    string
		wantSD       map[string]string
		wantMsg      string
		containsMsg  bool
	}{
		{
			name: "udp_rfc5424_sd",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestUDPServer(t)
				host, port := splitAddr(t, srv)
				return srv, []string{
					"-d", "-n", host, "-P", port,
					"--rfc5424", "--msgid", "ID47",
					"--sd-id", "meta@32473", "--sd-param", `env="prod"`, "--sd-param", `app="testkit"`,
					"-p", "local1.warning", "-t", "tag1", "--id=42",
					"hello from logger udp",
				}
			},
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingNone,
			wantFacility: syslogtest.FacLocal1,
			wantSeverity: syslogtest.SevWarning,
			wantApp:      "tag1",
			wantProcID:   "42",
			wantMsgID:    "ID47",
			wantSD:       map[string]string{"env": "prod", "app": "testkit"},
			wantMsg:      "hello from logger udp",
		},
		{
			name: "udp_rfc3164",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestUDPServer(t)
				host, port := splitAddr(t, srv)
				return srv, []string{
					"-d", "-n", host, "-P", port,
					"--rfc3164", "-p", "daemon.notice", "-t", "bsdtag", "--id=99",
					"hello bsd",
				}
			},
			wantFormat:   syslogtest.FormatRFC3164,
			wantFraming:  syslogtest.FramingNone,
			wantFacility: syslogtest.FacDaemon,
			wantSeverity: syslogtest.SevNotice,
			wantApp:      "bsdtag",
			wantProcID:   "99",
			wantMsg:      "hello bsd",
		},
		{
			name: "tcp_nontransparent_rfc5424",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTCPServer(t)
				host, port := splitAddr(t, srv)
				return srv, []string{
					"-T", "-n", host, "-P", port,
					"--rfc5424", "--msgid", "TCP1",
					"-p", "local2.info", "-t", "tcptag",
					"hello tcp",
				}
			},
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingNonTransparent,
			wantFacility: syslogtest.FacLocal2,
			wantSeverity: syslogtest.SevInfo,
			wantApp:      "tcptag",
			wantMsgID:    "TCP1",
			wantMsg:      "hello tcp",
		},
		{
			name: "tcp_octet_counting_rfc5424",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTCPServer(t)
				host, port := splitAddr(t, srv)
				return srv, []string{
					"-T", "--octet-count", "-n", host, "-P", port,
					"--rfc5424", "--msgid", "OCT1",
					"-p", "local2.err", "-t", "octtag",
					"hello octet",
				}
			},
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingOctetCounting,
			wantFacility: syslogtest.FacLocal2,
			wantSeverity: syslogtest.SevErr,
			wantApp:      "octtag",
			wantMsgID:    "OCT1",
			wantMsg:      "hello octet",
		},
		{
			name: "unixgram",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv, sock := newUnixDatagramServer(t)
				return srv, []string{
					"-u", sock, "-d",
					"--rfc3164", "-p", "user.info", "-t", "ugram",
					"hello unixgram",
				}
			},
			wantFormat:   syslogtest.FormatRFC3164,
			wantFraming:  syslogtest.FramingNone,
			wantFacility: syslogtest.FacUser,
			wantSeverity: syslogtest.SevInfo,
			wantApp:      "ugram",
			wantMsg:      "hello unixgram",
			containsMsg:  true,
		},
		{
			name: "unix_stream_octet_counting",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv, sock := newUnixStreamServer(t)
				return srv, []string{
					"-u", sock, "-T", "--octet-count",
					"--rfc5424", "--msgid", "UX1",
					"-p", "user.notice", "-t", "ustream",
					"hello unixstream",
				}
			},
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingOctetCounting,
			wantFacility: syslogtest.FacUser,
			wantSeverity: syslogtest.SevNotice,
			wantApp:      "ustream",
			wantMsgID:    "UX1",
			wantMsg:      "hello unixstream",
		},
		{
			name: "tcp_octet_counting_escaped_sd_and_large",
			setup: func(t *testing.T) (*syslogtest.Server, []string) {
				srv := syslogtest.NewTestTCPServer(t)
				host, port := splitAddr(t, srv)
				return srv, []string{
					"-T", "--octet-count", "-n", host, "-P", port,
					"--rfc5424", "--msgid", "ESC8K",
					"--sd-id", "meta@32473",
					"--sd-param", `esc="quote=\"a\" slash=\\ end=\]"`,
					"-S", "8192",
					"-p", "local4.warning", "-t", "bigtag", "--id=777",
					large4K,
				}
			},
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingOctetCounting,
			wantFacility: syslogtest.FacLocal4,
			wantSeverity: syslogtest.SevWarning,
			wantApp:      "bigtag",
			wantProcID:   "777",
			wantMsgID:    "ESC8K",
			wantSD:       map[string]string{"esc": `quote="a" slash=\ end=]`},
			wantMsg:      large4K,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, args := tc.setup(t)
			(clitest.Cmd{Timeout: 10 * time.Second, Env: env}).Run(t, logger, args...)

			msgs, err := srv.Wait(waitCtx(t), 1)
			require.NoError(t, err)
			require.Len(t, msgs, 1)
			m := msgs[0]
			require.NoError(t, m.ParseErr, "raw=%q", m.Raw)

			assert.Equal(t, tc.wantFormat, m.Format)
			assert.Equal(t, tc.wantFraming, m.Framing)
			assert.Equal(t, tc.wantFacility, m.Facility)
			assert.Equal(t, tc.wantSeverity, m.Severity)
			assert.Equal(t, tc.wantApp, m.AppName)
			if tc.wantProcID != "" {
				assert.Equal(t, tc.wantProcID, m.ProcID)
			}
			if tc.wantMsgID != "" {
				assert.Equal(t, tc.wantMsgID, m.MsgID)
			}
			for k, wantVal := range tc.wantSD {
				gotVal, ok := m.SDParam("meta@32473", k)
				assert.True(t, ok, "missing SD param %s", k)
				assert.Equal(t, wantVal, gotVal)
			}
			if tc.containsMsg {
				assert.Contains(t, m.Msg, tc.wantMsg)
			} else {
				assert.Equal(t, tc.wantMsg, m.Msg)
			}
		})
	}
}
