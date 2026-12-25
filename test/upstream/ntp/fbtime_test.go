package ntp_test

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/facebook/time/ntp/control"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestFacebookTimeMode6MultiPacketGetAssociations(t *testing.T) {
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
