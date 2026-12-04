//go:build !windows && !plan9

package syslog_test

import (
	"strings"
	"testing"

	"github.com/RackSec/srslog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
)

func TestSrslogUnixInterop(t *testing.T) {
	cases := []struct {
		name        string
		setup       func(*testing.T) (*syslogtest.Server, string)
		network     string
		formatter   srslog.Formatter
		framer      srslog.Framer
		wantFormat  syslogtest.Format
		wantFraming syslogtest.Framing
		wantApp     string
		wantMsgID   string
		wantNoHost  bool
		wantMsg     string
	}{
		{
			name:        "unixgram",
			setup:       newUnixDatagramServer,
			network:     "unixgram",
			formatter:   srslog.UnixFormatter,
			wantFormat:  syslogtest.FormatRFC3164,
			wantFraming: syslogtest.FramingNone,
			wantApp:     "srsunix",
			wantNoHost:  true,
			wantMsg:     "hello srslog unixgram",
		},
		{
			name:        "unix_stream_octet_counting",
			setup:       newUnixStreamServer,
			network:     "unix",
			formatter:   srslog.RFC5424Formatter,
			framer:      srslog.RFC5425MessageLengthFramer,
			wantFormat:  syslogtest.FormatRFC5424,
			wantFraming: syslogtest.FramingOctetCounting,
			wantMsgID:   "srsunix",
			wantMsg:     "hello srslog unix stream",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, sock := tc.setup(t)

			w, err := srslog.Dial(tc.network, sock, srslog.LOG_USER|srslog.LOG_INFO, "srsunix")
			require.NoError(t, err)
			t.Cleanup(func() { _ = w.Close() })

			w.SetFormatter(tc.formatter)
			if tc.framer != nil {
				w.SetFramer(tc.framer)
			}

			require.NoError(t, w.Info(tc.wantMsg))

			msgs, err := srv.Wait(waitCtx(t), 1)
			require.NoError(t, err)
			require.Len(t, msgs, 1)
			m := msgs[0]
			require.NoError(t, m.ParseErr, "raw=%q", m.Raw)

			assert.Equal(t, tc.wantFormat, m.Format)
			assert.Equal(t, tc.wantFraming, m.Framing)
			assert.Equal(t, syslogtest.FacUser, m.Facility)
			assert.Equal(t, syslogtest.SevInfo, m.Severity)
			if tc.wantNoHost {
				assert.Empty(t, m.Hostname)
			}
			if tc.wantApp != "" {
				assert.Equal(t, tc.wantApp, m.AppName)
			}
			if tc.wantMsgID != "" {
				assert.Equal(t, tc.wantMsgID, m.MsgID)
			}
			assert.Equal(t, tc.wantMsg, strings.TrimSuffix(m.Msg, "\n"))
		})
	}
}
