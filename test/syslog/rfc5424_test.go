package syslog_test

import (
	"crypto/tls"
	"net"
	"strings"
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

func TestCrewjamRFC5424EdgeCases(t *testing.T) {
	ts := time.Date(2026, 4, 5, 12, 34, 56, 789123000, time.UTC)

	newMsg := func(msgID, body string) rfc5424.Message {
		return rfc5424.Message{
			Priority:  rfc5424.Local0 | rfc5424.Info,
			Timestamp: ts,
			Hostname:  "edge01.example.internal",
			AppName:   "edgeapp",
			ProcessID: "4201",
			MessageID: msgID,
			Message:   []byte(body),
		}
	}

	dialStream := func(t *testing.T, srv *syslogtest.Server, useTLS bool) net.Conn {
		t.Helper()
		var (
			conn net.Conn
			err  error
		)
		if useTLS {
			conn, err = tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
		} else {
			conn, err = net.Dial("tcp", srv.Addr)
		}
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	streamTransports := []struct {
		name      string
		newServer func(testing.TB) *syslogtest.Server
		useTLS    bool
	}{
		{name: "tcp", newServer: syslogtest.NewTestTCPServer, useTLS: false},
		{name: "tls", newServer: syslogtest.NewTestTLSServer, useTLS: true},
	}

	for _, tr := range streamTransports {
		t.Run("mixed_framing_pipelined/"+tr.name, func(t *testing.T) {
			srv := tr.newServer(t)
			conn := dialStream(t, srv, tr.useTLS)

			msg5 := newMsg("MIX5", "\xef\xbb\xbfbom payload")
			msg5.AddDatum("a@1", "k", "v")
			msg5.AddDatum("b@2", "x", "y")

			steps := []struct {
				msg         rfc5424.Message
				suffix      string
				wantFraming syslogtest.Framing
				wantHasBOM  bool
				wantSD      []syslogtest.SDElement
				wantBody    string
			}{
				{
					msg:         newMsg("MIX1", "first octet"),
					wantFraming: syslogtest.FramingOctetCounting,
					wantBody:    "first octet",
				},
				{
					msg:         newMsg("MIX2", "second lf"),
					suffix:      "\n",
					wantFraming: syslogtest.FramingNonTransparent,
					wantBody:    "second lf",
				},
				{
					msg:         newMsg("MIX3", "third crlf"),
					suffix:      "\r\n",
					wantFraming: syslogtest.FramingNonTransparent,
					wantBody:    "third crlf",
				},
				{
					msg:         newMsg("MIX4", "fourth octet"),
					wantFraming: syslogtest.FramingOctetCounting,
					wantBody:    "fourth octet",
				},
				{
					msg:         msg5,
					suffix:      "\n",
					wantFraming: syslogtest.FramingNonTransparent,
					wantHasBOM:  true,
					wantSD: []syslogtest.SDElement{
						{ID: "a@1", Params: []syslogtest.SDParam{{Name: "k", Value: "v"}}},
						{ID: "b@2", Params: []syslogtest.SDParam{{Name: "x", Value: "y"}}},
					},
					wantBody: "bom payload",
				},
			}

			for _, step := range steps {
				if step.wantFraming == syslogtest.FramingOctetCounting {
					_, err := step.msg.WriteTo(conn)
					require.NoError(t, err)
					continue
				}
				wire, err := step.msg.MarshalBinary()
				require.NoError(t, err)
				_, err = conn.Write(append(wire, step.suffix...))
				require.NoError(t, err)
			}

			msgs, err := srv.Wait(waitCtx(t), len(steps))
			require.NoError(t, err)
			require.Len(t, msgs, len(steps))
			assert.Len(t, srv.Messages(), len(steps), "unexpected extra messages")

			for i, step := range steps {
				m := msgs[i]
				require.NoError(t, m.ParseErr, "msg[%d] raw=%q", i, m.Raw)
				assert.Equal(t, syslogtest.FormatRFC5424, m.Format, "msg[%d]", i)
				assert.Equal(t, step.wantFraming, m.Framing, "msg[%d]", i)
				assert.Equal(t, tr.useTLS, m.TLS != nil, "msg[%d]", i)
				assert.Equal(t, step.msg.MessageID, m.MsgID, "msg[%d]", i)
				assert.Equal(t, step.wantHasBOM, m.HasBOM, "msg[%d]", i)
				assert.Equal(t, step.wantSD, m.StructuredData, "msg[%d]", i)
				assert.Equal(t, step.wantBody, m.Msg, "msg[%d]", i)
			}
		})

		t.Run("large_frame_128k/"+tr.name, func(t *testing.T) {
			srv := tr.newServer(t)
			conn := dialStream(t, srv, tr.useTLS)

			payload := strings.Repeat("0123456789abcdef", 8*1024)
			require.Len(t, payload, 128*1024)
			_, err := newMsg("BIG128K", payload).WriteTo(conn)
			require.NoError(t, err)

			msgs, err := srv.Wait(waitCtx(t), 1)
			require.NoError(t, err)
			require.Len(t, msgs, 1)
			assert.Len(t, srv.Messages(), 1)

			m := msgs[0]
			require.NoError(t, m.ParseErr)
			assert.Equal(t, syslogtest.FramingOctetCounting, m.Framing)
			assert.Equal(t, tr.useTLS, m.TLS != nil)
			assert.Equal(t, "BIG128K", m.MsgID)
			assert.Len(t, m.Msg, len(payload))
			assert.Equal(t, payload, m.Msg)
		})

		t.Run("multiline_octet_counting/"+tr.name, func(t *testing.T) {
			srv := tr.newServer(t)
			conn := dialStream(t, srv, tr.useTLS)

			multiline := "line1\nline2\r\nline3"
			_, err := newMsg("MULTI1", multiline).WriteTo(conn)
			require.NoError(t, err)
			_, err = newMsg("MULTI2", "after multiline").WriteTo(conn)
			require.NoError(t, err)

			msgs, err := srv.Wait(waitCtx(t), 2)
			require.NoError(t, err)
			require.Len(t, msgs, 2)
			assert.Len(t, srv.Messages(), 2)

			require.NoError(t, msgs[0].ParseErr)
			assert.Equal(t, syslogtest.FramingOctetCounting, msgs[0].Framing)
			assert.Equal(t, "MULTI1", msgs[0].MsgID)
			assert.Equal(t, multiline, msgs[0].Msg)

			require.NoError(t, msgs[1].ParseErr)
			assert.Equal(t, syslogtest.FramingOctetCounting, msgs[1].Framing)
			assert.Equal(t, "MULTI2", msgs[1].MsgID)
			assert.Equal(t, "after multiline", msgs[1].Msg)
		})
	}

	udpCases := []struct {
		name string
		size int
	}{
		{name: "8k", size: 8 * 1024},
		{name: "32k", size: 32 * 1024},
	}

	for _, uc := range udpCases {
		t.Run("large_udp_datagram/"+uc.name, func(t *testing.T) {
			srv := syslogtest.NewTestUDPServer(t)
			payload := strings.Repeat("0123456789abcdef", uc.size/16)
			require.Len(t, payload, uc.size)

			wire, err := newMsg("UDP"+uc.name, payload).MarshalBinary()
			require.NoError(t, err)

			conn, err := net.Dial("udp", srv.Addr)
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			_, err = conn.Write(wire)
			if err != nil && strings.Contains(err.Error(), "message too long") {
				t.Skipf("OS UDP datagram limit rejects %d-byte datagram: %v", len(wire), err)
			}
			require.NoError(t, err)

			msgs, err := srv.Wait(waitCtx(t), 1)
			require.NoError(t, err)
			require.Len(t, msgs, 1)
			assert.Len(t, srv.Messages(), 1)

			m := msgs[0]
			require.NoError(t, m.ParseErr)
			assert.Equal(t, syslogtest.FramingNone, m.Framing)
			assert.Equal(t, "UDP"+uc.name, m.MsgID)
			assert.Len(t, m.Msg, len(payload))
			assert.Equal(t, payload, m.Msg)
		})
	}
}
