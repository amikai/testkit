package syslog_test

import (
	"strings"
	"testing"

	"github.com/RackSec/srslog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
)

func TestSrslogInterop(t *testing.T) {
	cases := []struct {
		name         string
		newServer    func(testing.TB) *syslogtest.Server
		network      string
		useTLS       bool
		priority     srslog.Priority
		formatter    srslog.Formatter
		framer       srslog.Framer
		send         func(*srslog.Writer) error
		wantFormat   syslogtest.Format
		wantFraming  syslogtest.Framing
		wantFacility syslogtest.Facility
		wantSeverity syslogtest.Severity
		wantApp      string
		wantMsgID    string
		wantMsg      string
	}{
		{
			name:         "udp_rfc3164",
			newServer:    syslogtest.NewTestUDPServer,
			network:      "udp",
			priority:     srslog.LOG_LOCAL1 | srslog.LOG_INFO,
			formatter:    srslog.RFC3164Formatter,
			send:         func(w *srslog.Writer) error { return w.Info("hello udp") },
			wantFormat:   syslogtest.FormatRFC3164,
			wantFraming:  syslogtest.FramingNone,
			wantFacility: syslogtest.FacLocal1,
			wantSeverity: syslogtest.SevInfo,
			wantApp:      "srsapp",
			wantMsg:      "hello udp",
		},
		{
			name:         "udp_rfc5424",
			newServer:    syslogtest.NewTestUDPServer,
			network:      "udp",
			priority:     srslog.LOG_LOCAL1 | srslog.LOG_WARNING,
			formatter:    srslog.RFC5424Formatter,
			send:         func(w *srslog.Writer) error { return w.Warning("hello udp 5424") },
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingNone,
			wantFacility: syslogtest.FacLocal1,
			wantSeverity: syslogtest.SevWarning,
			wantMsgID:    "srsapp",
			wantMsg:      "hello udp 5424",
		},
		{
			name:         "tcp_nontransparent",
			newServer:    syslogtest.NewTestTCPServer,
			network:      "tcp",
			priority:     srslog.LOG_LOCAL2 | srslog.LOG_NOTICE,
			formatter:    srslog.RFC3164Formatter,
			send:         func(w *srslog.Writer) error { return w.Notice("hello tcp") },
			wantFormat:   syslogtest.FormatRFC3164,
			wantFraming:  syslogtest.FramingNonTransparent,
			wantFacility: syslogtest.FacLocal2,
			wantSeverity: syslogtest.SevNotice,
			wantApp:      "srsapp",
			wantMsg:      "hello tcp",
		},
		{
			name:         "tcp_octet_counting",
			newServer:    syslogtest.NewTestTCPServer,
			network:      "tcp",
			priority:     srslog.LOG_LOCAL2 | srslog.LOG_ERR,
			formatter:    srslog.RFC5424Formatter,
			framer:       srslog.RFC5425MessageLengthFramer,
			send:         func(w *srslog.Writer) error { return w.Err("hello tcp octet") },
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingOctetCounting,
			wantFacility: syslogtest.FacLocal2,
			wantSeverity: syslogtest.SevErr,
			wantMsgID:    "srsapp",
			wantMsg:      "hello tcp octet",
		},
		{
			name:         "tls_rfc5425_octet_counting",
			newServer:    syslogtest.NewTestTLSServer,
			network:      "tcp+tls",
			useTLS:       true,
			priority:     srslog.LOG_LOCAL3 | srslog.LOG_INFO,
			formatter:    srslog.RFC5424Formatter,
			framer:       srslog.RFC5425MessageLengthFramer,
			send:         func(w *srslog.Writer) error { return w.Info("hello tls octet") },
			wantFormat:   syslogtest.FormatRFC5424,
			wantFraming:  syslogtest.FramingOctetCounting,
			wantFacility: syslogtest.FacLocal3,
			wantSeverity: syslogtest.SevInfo,
			wantMsgID:    "srsapp",
			wantMsg:      "hello tls octet",
		},
		{
			name:         "tls_nontransparent",
			newServer:    syslogtest.NewTestTLSServer,
			network:      "tcp+tls",
			useTLS:       true,
			priority:     srslog.LOG_LOCAL3 | srslog.LOG_WARNING,
			formatter:    srslog.RFC3164Formatter,
			send:         func(w *srslog.Writer) error { return w.Warning("hello tls nontransparent") },
			wantFormat:   syslogtest.FormatRFC3164,
			wantFraming:  syslogtest.FramingNonTransparent,
			wantFacility: syslogtest.FacLocal3,
			wantSeverity: syslogtest.SevWarning,
			wantApp:      "srsapp",
			wantMsg:      "hello tls nontransparent",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.newServer(t)

			var (
				w   *srslog.Writer
				err error
			)
			if tc.useTLS {
				w, err = srslog.DialWithTLSConfig(tc.network, srv.Addr, tc.priority, "srsapp", srv.ClientTLSConfig())
			} else {
				w, err = srslog.Dial(tc.network, srv.Addr, tc.priority, "srsapp")
			}
			require.NoError(t, err)
			t.Cleanup(func() { _ = w.Close() })

			// srslog.DefaultFormatter emits a space after <PRI>, which violates RFC 3164.
			w.SetFormatter(tc.formatter)
			if tc.framer != nil {
				w.SetFramer(tc.framer)
			}

			require.NoError(t, tc.send(w))

			msgs, err := srv.Wait(waitCtx(t), 1)
			require.NoError(t, err)
			require.Len(t, msgs, 1)
			m := msgs[0]
			require.NoError(t, m.ParseErr, "raw=%q", m.Raw)

			assert.Equal(t, tc.wantFormat, m.Format)
			assert.Equal(t, tc.wantFraming, m.Framing)
			assert.Equal(t, tc.wantFacility, m.Facility)
			assert.Equal(t, tc.wantSeverity, m.Severity)
			assert.Equal(t, tc.useTLS, m.TLS != nil)
			if tc.wantApp != "" {
				assert.Equal(t, tc.wantApp, m.AppName)
			}
			if tc.wantMsgID != "" {
				// srslog.RFC5424Formatter writes os.Args[0] to APP-NAME and the dial tag to MSGID.
				assert.Equal(t, tc.wantMsgID, m.MsgID)
			}
			assert.Equal(t, tc.wantMsg, strings.TrimSuffix(m.Msg, "\n"))
		})
	}
}
