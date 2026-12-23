package syslog_test

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	geosyslog "github.com/leodido/go-syslog/v4"
	"github.com/leodido/go-syslog/v4/nontransparent"
	"github.com/leodido/go-syslog/v4/octetcounting"
	"github.com/leodido/go-syslog/v4/rfc3164"
	leorfc5424 "github.com/leodido/go-syslog/v4/rfc5424"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
)

func TestLeodidoGoSyslogInterop(t *testing.T) {
	ts := time.Date(2026, 4, 5, 12, 34, 56, 789123000, time.UTC)

	buildRFC5424 := func(t *testing.T, msgID, body string) string {
		t.Helper()
		sm := &leorfc5424.SyslogMessage{}
		sm.SetPriority(34).
			SetVersion(1).
			SetTimestamp(ts.Format(leorfc5424.RFC3339MICRO)).
			SetHostname("edge01-internal").
			SetAppname("collector").
			SetProcID("7788").
			SetMsgID(msgID).
			SetElementID("meta@32473").
			SetParameter("meta@32473", "env", "prod").
			SetMessage(body)
		require.True(t, sm.Valid())
		raw, err := sm.String()
		require.NoError(t, err)
		return raw
	}

	t.Run("rfc5424_builder_to_udp_tcp_and_mtls", func(t *testing.T) {
		udpSrv := syslogtest.NewTestUDPServer(t)
		rawUDP := buildRFC5424(t, "LEOUDP", "hello leodido udp")
		uconn, err := net.Dial("udp", udpSrv.Addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = uconn.Close() })
		_, err = uconn.Write([]byte(rawUDP))
		require.NoError(t, err)

		udpMsgs, err := udpSrv.Wait(waitCtx(t), 1)
		require.NoError(t, err)
		require.NoError(t, udpMsgs[0].ParseErr)
		assert.Equal(t, syslogtest.FormatRFC5424, udpMsgs[0].Format)
		assert.Equal(t, syslogtest.FramingNone, udpMsgs[0].Framing)
		assert.Equal(t, syslogtest.FacAuth, udpMsgs[0].Facility)
		assert.Equal(t, syslogtest.SevCrit, udpMsgs[0].Severity)
		assert.Equal(t, "LEOUDP", udpMsgs[0].MsgID)
		assert.Equal(t, "hello leodido udp", udpMsgs[0].Msg)

		tcpSrv := syslogtest.NewTestTCPServer(t)
		rawTCP := buildRFC5424(t, "LEOTCP", "hello leodido tcp")
		tconn, err := net.Dial("tcp", tcpSrv.Addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tconn.Close() })
		_, err = tconn.Write([]byte(rawTCP + "\n"))
		require.NoError(t, err)

		tcpMsgs, err := tcpSrv.Wait(waitCtx(t), 1)
		require.NoError(t, err)
		require.NoError(t, tcpMsgs[0].ParseErr)
		assert.Equal(t, syslogtest.FramingNonTransparent, tcpMsgs[0].Framing)
		assert.Equal(t, "LEOTCP", tcpMsgs[0].MsgID)

		mtlsSrv := syslogtest.NewTestMTLSServer(t)
		tlsCfg := mtlsSrv.ClientTLSConfig()
		tlsCfg.Certificates = []tls.Certificate{mtlsSrv.IssueClientCert("leodido-mtls-sender")}
		rawTLS := buildRFC5424(t, "LEOMTLS", "hello leodido mtls")
		sconn, err := tls.Dial("tcp", mtlsSrv.Addr, tlsCfg)
		require.NoError(t, err)
		t.Cleanup(func() { _ = sconn.Close() })
		_, err = fmt.Fprintf(sconn, "%d %s", len(rawTLS), rawTLS)
		require.NoError(t, err)

		mtlsMsgs, err := mtlsSrv.Wait(waitCtx(t), 1)
		require.NoError(t, err)
		require.NoError(t, mtlsMsgs[0].ParseErr)
		assert.Equal(t, syslogtest.FramingOctetCounting, mtlsMsgs[0].Framing)
		require.NotNil(t, mtlsMsgs[0].TLS)
		require.NotEmpty(t, mtlsMsgs[0].TLS.PeerCertificates)
		assert.Equal(t, "leodido-mtls-sender", mtlsMsgs[0].TLS.PeerCertificates[0].Subject.CommonName)
	})

	t.Run("stream_and_rfc3164_parsers_roundtrip_over_one_byte_reader", func(t *testing.T) {
		m1 := buildRFC5424(t, "OCT1", "first segmented frame")
		m2 := buildRFC5424(t, "OCT2", "second segmented frame")

		var octStream bytes.Buffer
		fmt.Fprintf(&octStream, "%d %s%d %s", len(m1), m1, len(m2), m2)

		var octOut []*leorfc5424.SyslogMessage
		octParser := octetcounting.NewParser(geosyslog.WithListener(func(res *geosyslog.Result) {
			require.NoError(t, res.Error)
			octOut = append(octOut, res.Message.(*leorfc5424.SyslogMessage))
		}))
		octParser.Parse(iotest.OneByteReader(&octStream))
		require.Len(t, octOut, 2)
		require.NotNil(t, octOut[0].MsgID)
		require.NotNil(t, octOut[1].MsgID)
		assert.Equal(t, "OCT1", *octOut[0].MsgID)
		assert.Equal(t, "OCT2", *octOut[1].MsgID)

		var ntOut []*leorfc5424.SyslogMessage
		ntParser := nontransparent.NewParser(geosyslog.WithListener(func(res *geosyslog.Result) {
			require.NoError(t, res.Error)
			ntOut = append(ntOut, res.Message.(*leorfc5424.SyslogMessage))
		}))
		ntParser.Parse(iotest.OneByteReader(strings.NewReader(m1 + "\n" + m2 + "\n")))
		require.Len(t, ntOut, 2)
		assert.Equal(t, "first segmented frame", *ntOut[0].Message)
		assert.Equal(t, "second segmented frame", *ntOut[1].Message)

		const raw3164 = "<13>Apr  5 12:34:56 router01 sshd[1234]: Accepted publickey for admin"
		udpSrv := syslogtest.NewTestUDPServer(t)
		uconn, err := net.Dial("udp", udpSrv.Addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = uconn.Close() })
		_, err = uconn.Write([]byte(raw3164))
		require.NoError(t, err)

		gotSrv, err := udpSrv.Wait(waitCtx(t), 1)
		require.NoError(t, err)
		require.NoError(t, gotSrv[0].ParseErr)

		p3164 := rfc3164.NewParser(rfc3164.WithYear(rfc3164.Year{YYYY: 2026}))
		parsed3164, err := p3164.Parse([]byte(gotSrv[0].Raw))
		require.NoError(t, err)
		sm3164 := parsed3164.(*rfc3164.SyslogMessage)
		require.NotNil(t, sm3164.Hostname)
		require.NotNil(t, sm3164.Appname)
		assert.Equal(t, gotSrv[0].Hostname, *sm3164.Hostname)
		assert.Equal(t, gotSrv[0].AppName, *sm3164.Appname)
	})
}
