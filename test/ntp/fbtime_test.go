package ntp_test

import (
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/facebook/time/ntp/control"
	"github.com/facebook/time/ntp/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/ntptest"
)

func dialFacebookNTPUDP(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	raddr, err := net.ResolveUDPAddr("udp", addr)
	require.NoError(t, err)
	conn, err := net.DialUDP("udp", nil, raddr)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestFacebookTimeNTPInterop(t *testing.T) {
	t.Run("offset_delay_and_correct_time", func(t *testing.T) {
		srv := ntptest.NewTestServer(t)
		srv.SetOffset(4 * time.Second)
		srv.SetNetworkDelay(20*time.Millisecond, 20*time.Millisecond)

		conn := dialFacebookNTPUDP(t, srv.Addr)

		t1 := time.Now().UTC()
		txSec, txFrac := protocol.Time(t1)
		req := &protocol.Packet{
			Settings:   (4 << 3) | 3, // VN=4, Mode=3 (Client)
			Poll:       4,
			TxTimeSec:  txSec,
			TxTimeFrac: txFrac,
		}
		require.True(t, req.ValidSettingsFormat())

		wire, err := req.Bytes()
		require.NoError(t, err)
		_, err = conn.Write(wire)
		require.NoError(t, err)

		resp, _, err := protocol.ReadNTPPacket(conn)
		t4 := time.Now().UTC()
		require.NoError(t, err)
		assert.Equal(t, uint8(1), resp.Stratum)
		assert.Equal(t, txSec, resp.OrigTimeSec)
		assert.Equal(t, txFrac, resp.OrigTimeFrac)

		origTime := protocol.Unix(resp.OrigTimeSec, resp.OrigTimeFrac)
		rxTime := protocol.Unix(resp.RxTimeSec, resp.RxTimeFrac)
		txTime := protocol.Unix(resp.TxTimeSec, resp.TxTimeFrac)

		offsetNs := protocol.Offset(origTime, rxTime, txTime, t4)
		rtdNs := protocol.RoundTripDelay(origTime, rxTime, txTime, t4)
		corrected := protocol.CorrectTime(t4, offsetNs)

		assert.InDelta(t, (4 * time.Second).Seconds(), time.Duration(offsetNs).Seconds(), 0.25)
		assert.GreaterOrEqual(t, time.Duration(rtdNs), 35*time.Millisecond)
		assert.WithinDuration(t, t4.Add(4*time.Second), corrected, 250*time.Millisecond)
	})

	t.Run("rfc4330_era_2036_rollover_and_kod", func(t *testing.T) {
		srv := ntptest.NewTestServer(t)
		rolloverTarget := time.Date(2036, 2, 8, 12, 0, 0, 0, time.UTC)
		srv.SetTime(rolloverTarget)

		conn := dialFacebookNTPUDP(t, srv.Addr)
		txSec, txFrac := protocol.Time(time.Now().UTC())
		req := &protocol.Packet{
			Settings:   (4 << 3) | 3,
			Poll:       4,
			TxTimeSec:  txSec,
			TxTimeFrac: txFrac,
		}
		wire, err := req.Bytes()
		require.NoError(t, err)
		_, err = conn.Write(wire)
		require.NoError(t, err)

		resp, _, err := protocol.ReadNTPPacket(conn)
		require.NoError(t, err)
		// MSB=0 timestamps lie in NTP Era 1 (post-2036); verify facebook/time Unix() decodes Era 1 accurately.
		gotTime := protocol.Unix(resp.TxTimeSec, resp.TxTimeFrac)
		assert.WithinDuration(t, rolloverTarget, gotTime, 2*time.Second)

		// Kiss-o'-Death ("RATE") wire check.
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Kiss("RATE")
		})
		_, err = conn.Write(wire)
		require.NoError(t, err)

		kodResp, _, err := protocol.ReadNTPPacket(conn)
		require.NoError(t, err)
		assert.Equal(t, uint8(0), kodResp.Stratum)
		var refBytes [4]byte
		binary.BigEndian.PutUint32(refBytes[:], kodResp.ReferenceID)
		assert.Equal(t, "RATE", string(refBytes[:]))
	})

	t.Run("mode6_control_client_truncated_header_defense", func(t *testing.T) {
		srv := ntptest.NewTestServer(t)
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			// Inject a truncated 6-byte Mode 6 control reply (< 12-byte NTPControlMsgHead).
			ex.SendRaw([]byte{0x1e, 0x81, 0x00, 0x01, 0x00, 0x00})
		})

		conn := dialFacebookNTPUDP(t, srv.Addr)
		cli := &control.NTPClient{
			Sequence:   1,
			Connection: conn,
		}
		_, err := cli.Communicate(&control.NTPControlMsgHead{
			VnMode: control.MakeVnMode(3, control.Mode),
			REMOp:  control.MakeREMOp(false, false, false, control.OpReadStatus),
		})
		require.Error(t, err)
	})
}

func TestFacebookTimeMode6MultiPacketGetAssociations(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/meta/time/issues/619")
	}
	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pconn.Close() })

	buildFragment := func(more bool, offset uint16, assocID uint16, peerStatus uint16) []byte {
		pkt := make([]byte, 16)
		pkt[0] = control.MakeVnMode(3, control.Mode)
		pkt[1] = control.MakeREMOp(true, false, more, control.OpReadStatus)
		binary.BigEndian.PutUint16(pkt[2:4], 1)
		binary.BigEndian.PutUint16(pkt[8:10], offset)
		binary.BigEndian.PutUint16(pkt[10:12], 4)
		binary.BigEndian.PutUint16(pkt[12:14], assocID)
		binary.BigEndian.PutUint16(pkt[14:16], peerStatus)
		return pkt
	}

	go func() {
		buf := make([]byte, 256)
		_, addr, err := pconn.ReadFrom(buf)
		if err != nil {
			return
		}
		_, _ = pconn.WriteTo(buildFragment(true, 0, 101, 0x9614), addr)
		_, _ = pconn.WriteTo(buildFragment(false, 4, 202, 0x9424), addr)
	}()

	conn := dialFacebookNTPUDP(t, pconn.LocalAddr().String())
	cli := &control.NTPClient{
		Sequence:   1,
		Connection: conn,
	}
	msg, err := cli.Communicate(&control.NTPControlMsgHead{
		VnMode: control.MakeVnMode(3, control.Mode),
		REMOp:  control.MakeREMOp(false, false, false, control.OpReadStatus),
	})
	require.NoError(t, err)
	require.Len(t, msg.Data, 8)

	assocs, err := msg.GetAssociations()
	require.NoError(t, err)
	assert.Len(t, assocs, 2, "multi-packet Mode 6 OpReadStatus response dropped associations across fragments")
	assert.Contains(t, assocs, uint16(101))
	assert.Contains(t, assocs, uint16(202))
}
