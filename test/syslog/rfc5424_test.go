package syslog_test

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/crewjam/rfc5424"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
)

func TestCrewjamRFC5424Interop(t *testing.T) {
	ts := time.Date(2026, 4, 5, 12, 34, 56, 789123000, time.UTC)

	newMsg := func(pri rfc5424.Priority, app, procID, msgID, body string) rfc5424.Message {
		m := rfc5424.Message{
			Priority:  pri,
			Timestamp: ts,
			Hostname:  "app01.example.internal",
			AppName:   app,
			ProcessID: procID,
			MessageID: msgID,
			Message:   []byte(body),
		}
		m.AddDatum("meta@32473", "env", "prod")
		m.AddDatum("meta@32473", "esc", `quote="a" slash=\ end=]`)
		return m
	}

	cases := []struct {
		name         string
		newServer    func(testing.TB) *syslogtest.Server
		useTLS       bool
		msg          rfc5424.Message
		send         func(*testing.T, *syslogtest.Server, rfc5424.Message)
		wantFraming  syslogtest.Framing
		wantFacility syslogtest.Facility
		wantSeverity syslogtest.Severity
	}{
		{
			name:      "udp_rfc5424_sd",
			newServer: syslogtest.NewTestUDPServer,
			msg:       newMsg(rfc5424.User|rfc5424.Warning, "worker", "4201", "ID47", "hello crewjam udp"),
			send: func(t *testing.T, srv *syslogtest.Server, m rfc5424.Message) {
				t.Helper()
				wire, err := m.MarshalBinary()
				require.NoError(t, err)
				conn, err := net.Dial("udp", srv.Addr)
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				_, err = conn.Write(wire)
				require.NoError(t, err)
			},
			wantFraming:  syslogtest.FramingNone,
			wantFacility: syslogtest.FacUser,
			wantSeverity: syslogtest.SevWarning,
		},
		{
			name:      "tcp_octet_counting",
			newServer: syslogtest.NewTestTCPServer,
			msg:       newMsg(rfc5424.Cron|rfc5424.Error, "api", "8100", "OCT5424", "hello crewjam octet"),
			send: func(t *testing.T, srv *syslogtest.Server, m rfc5424.Message) {
				t.Helper()
				conn, err := net.Dial("tcp", srv.Addr)
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				_, err = m.WriteTo(conn)
				require.NoError(t, err)
			},
			wantFraming:  syslogtest.FramingOctetCounting,
			wantFacility: syslogtest.FacCron,
			wantSeverity: syslogtest.SevErr,
		},
		{
			name:      "tcp_nontransparent",
			newServer: syslogtest.NewTestTCPServer,
			msg:       newMsg(rfc5424.Daemon|rfc5424.Notice, "scheduler", "9012", "LF5424", "hello crewjam nontransparent"),
			send: func(t *testing.T, srv *syslogtest.Server, m rfc5424.Message) {
				t.Helper()
				wire, err := m.MarshalBinary()
				require.NoError(t, err)
				conn, err := net.Dial("tcp", srv.Addr)
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				_, err = conn.Write(append(wire, '\n'))
				require.NoError(t, err)
			},
			wantFraming:  syslogtest.FramingNonTransparent,
			wantFacility: syslogtest.FacDaemon,
			wantSeverity: syslogtest.SevNotice,
		},
		{
			name:      "tls_rfc5425_octet_counting",
			newServer: syslogtest.NewTestTLSServer,
			useTLS:    true,
			msg:       newMsg(rfc5424.Authpriv|rfc5424.Info, "gateway", "5501", "TLS5425", "hello crewjam tls"),
			send: func(t *testing.T, srv *syslogtest.Server, m rfc5424.Message) {
				t.Helper()
				conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
				require.NoError(t, err)
				t.Cleanup(func() { _ = conn.Close() })
				_, err = m.WriteTo(conn)
				require.NoError(t, err)
			},
			wantFraming:  syslogtest.FramingOctetCounting,
			wantFacility: syslogtest.FacAuthpriv,
			wantSeverity: syslogtest.SevInfo,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.newServer(t)
			tc.send(t, srv, tc.msg)

			msgs, err := srv.Wait(waitCtx(t), 1)
			require.NoError(t, err)
			require.Len(t, msgs, 1)
			assert.Empty(t, srv.Messages()[1:], "unexpected extra messages")

			m := msgs[0]
			require.NoError(t, m.ParseErr, "raw=%q", m.Raw)
			assert.Equal(t, syslogtest.FormatRFC5424, m.Format)
			assert.Equal(t, tc.wantFraming, m.Framing)
			assert.Equal(t, tc.wantFacility, m.Facility)
			assert.Equal(t, tc.wantSeverity, m.Severity)
			assert.Equal(t, tc.useTLS, m.TLS != nil)
			assert.True(t, ts.Equal(m.Timestamp), "got timestamp %v, want %v", m.Timestamp, ts)
			assert.Equal(t, tc.msg.Hostname, m.Hostname)
			assert.Equal(t, tc.msg.AppName, m.AppName)
			assert.Equal(t, tc.msg.ProcessID, m.ProcID)
			assert.Equal(t, tc.msg.MessageID, m.MsgID)
			assert.False(t, m.HasBOM)
			assert.Equal(t, []syslogtest.SDElement{{
				ID: "meta@32473",
				Params: []syslogtest.SDParam{
					{Name: "env", Value: "prod"},
					{Name: "esc", Value: `quote="a" slash=\ end=]`},
				},
			}}, m.StructuredData)
			assert.Equal(t, string(tc.msg.Message), m.Msg)
		})
	}
}
