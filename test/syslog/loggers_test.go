//go:build !windows

package syslog_test

import (
	"encoding/json"
	"errors"
	"io"
	"log/syslog"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/sirupsen/logrus"
	logrussyslog "github.com/sirupsen/logrus/hooks/syslog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
)

var loggerNetworks = []struct {
	network     string
	newServer   func(testing.TB) *syslogtest.Server
	wantFraming syslogtest.Framing
}{
	{"udp", syslogtest.NewUDPServer, syslogtest.FramingNone},
	{"tcp", syslogtest.NewTCPServer, syslogtest.FramingNonTransparent},
}

// loggedLines waits for want messages and returns them by severity, since UDP
// does not promise their order.
func loggedLines(t *testing.T, srv *syslogtest.Server, framing syslogtest.Framing, app string, want int) map[syslogtest.Severity]string {
	t.Helper()
	msgs, err := srv.Wait(waitCtx(t), want)
	require.NoError(t, err)
	require.Len(t, msgs, want)
	lines := map[syslogtest.Severity]string{}
	for _, m := range msgs {
		require.NoError(t, m.ParseErr, "raw=%q", m.Raw)
		assert.Equal(t, syslogtest.FormatRFC3164, m.Format)
		assert.Equal(t, framing, m.Framing)
		assert.Equal(t, syslogtest.FacLocal4, m.Facility)
		assert.Equal(t, app, m.AppName)
		lines[m.Severity] = strings.TrimSuffix(m.Msg, "\n")
	}
	require.Len(t, lines, want, "two messages share a severity")
	return lines
}

func TestLogrusSyslogHook(t *testing.T) {
	for _, tc := range loggerNetworks {
		t.Run(tc.network, func(t *testing.T) {
			srv := tc.newServer(t)
			hook, err := logrussyslog.NewSyslogHook(tc.network, srv.Addr, syslog.LOG_LOCAL4|syslog.LOG_DEBUG, "logrusapp")
			require.NoError(t, err)
			t.Cleanup(func() { _ = hook.Writer.Close() })
			log := logrus.New()
			log.SetOutput(io.Discard)
			log.SetLevel(logrus.DebugLevel)
			log.SetFormatter(&logrus.TextFormatter{DisableColors: true, DisableTimestamp: true})
			log.AddHook(hook)

			log.Debug("cache miss")
			log.WithField("port", 830).Info("session opened")
			log.Warn("retrying")
			log.WithError(errors.New("link down")).Error("poll failed")

			assert.Equal(t, map[syslogtest.Severity]string{
				syslogtest.SevDebug:   `level=debug msg="cache miss"`,
				syslogtest.SevInfo:    `level=info msg="session opened" port=830`,
				syslogtest.SevWarning: `level=warning msg=retrying`,
				syslogtest.SevErr:     `level=error msg="poll failed" error="link down"`,
			}, loggedLines(t, srv, tc.wantFraming, "logrusapp", 4))
		})
	}
}

func TestZerologSyslogWriter(t *testing.T) {
	for _, tc := range loggerNetworks {
		t.Run(tc.network, func(t *testing.T) {
			srv := tc.newServer(t)
			w, err := syslog.Dial(tc.network, srv.Addr, syslog.LOG_LOCAL4|syslog.LOG_DEBUG, "zerologapp")
			require.NoError(t, err)
			t.Cleanup(func() { _ = w.Close() })
			log := zerolog.New(zerolog.SyslogLevelWriter(w))

			log.Debug().Msg("cache miss")
			log.Info().Int("port", 830).Msg("session opened")
			log.Warn().Msg("retrying")
			log.Error().Err(errors.New("link down")).Msg("poll failed")

			lines := loggedLines(t, srv, tc.wantFraming, "zerologapp", 4)
			for severity, want := range map[syslogtest.Severity]map[string]any{
				syslogtest.SevDebug:   {"level": "debug", "message": "cache miss"},
				syslogtest.SevInfo:    {"level": "info", "message": "session opened", "port": 830.0},
				syslogtest.SevWarning: {"level": "warn", "message": "retrying"},
				syslogtest.SevErr:     {"level": "error", "message": "poll failed", "error": "link down"},
			} {
				var got map[string]any
				require.NoError(t, json.Unmarshal([]byte(lines[severity]), &got), "line %q", lines[severity])
				assert.Equal(t, want, got)
			}
		})
	}
}

// @cee: marks a JSON payload for rsyslog and syslog-ng.
func TestZerologSyslogCEEWriter(t *testing.T) {
	srv := syslogtest.NewUDPServer(t)
	w, err := syslog.Dial("udp", srv.Addr, syslog.LOG_LOCAL4|syslog.LOG_DEBUG, "zerologapp")
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	log := zerolog.New(zerolog.SyslogCEEWriter(w))

	log.Info().Msg("hello")

	lines := loggedLines(t, srv, syslogtest.FramingNone, "zerologapp", 1)
	assert.Equal(t, `@cee:{"level":"info","message":"hello"}`, lines[syslogtest.SevInfo])
}
