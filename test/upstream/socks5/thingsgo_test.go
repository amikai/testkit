package socks5_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/things-go/go-socks5"
)

// A SOCKS UDP reply names the host it came from (RFC 1928 section 7). A client
// that talks to two IPv6 hosts must be able to tell their replies apart.
func TestThingsGoUDPReplySource(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in things-go/go-socks5 v0.1.4, not reported yet: a UDP reply from one IPv6 host carries the address of another")
	}
	first := netip.MustParseAddrPort("[2001:db8::1]:53")
	second := netip.MustParseAddrPort("[2001:db8::2]:53")
	n := wiretest.NewNet(1)
	defer n.Close()
	firstHost := n.MustListenPacket("udp", first.String())
	secondHost := n.MustListenPacket("udp", second.String())
	client := associate(t, n)

	_, err := client.Write(datagram(0, first, "to first"))
	require.NoError(t, err)
	_, proxy := receive(t, firstHost)
	// Once the second host has its datagram, the proxy has moved on from the first one.
	_, err = client.Write(datagram(0, second, "to second"))
	require.NoError(t, err)
	receive(t, secondHost)

	_, err = firstHost.WriteTo([]byte("from first"), proxy)
	require.NoError(t, err)
	reply, _ := receive(t, client)
	assert.Equal(t, datagram(0, first, "from first"), reply)
}

// "An implementation that does not support fragmentation MUST drop any
// datagram whose FRAG field is other than X'00'" (RFC 1928 section 7).
func TestThingsGoUDPFragment(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in things-go/go-socks5 v0.1.4, not reported yet: a UDP fragment is forwarded as a complete datagram")
	}
	target := netip.MustParseAddrPort("192.0.2.1:53")
	n := wiretest.NewNet(1)
	defer n.Close()
	host := n.MustListenPacket("udp", target.String())
	client := associate(t, n)

	_, err := client.Write(datagram(1, target, "fragment"))
	require.NoError(t, err)
	_, err = client.Write(datagram(0, target, "complete"))
	require.NoError(t, err)
	got, _ := receive(t, host)
	assert.Equal(t, "complete", string(got))
}

// associate opens a UDP association with a proxy that reaches its targets
// through n. The proxy opens the client side itself, so that side is a real
// loopback socket.
func associate(t *testing.T, n *wiretest.Net) *net.UDPConn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	server := socks5.NewServer(socks5.WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return n.DialContext(ctx, network, addr)
	}))
	go server.Serve(ln)

	control, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { control.Close() })
	require.NoError(t, control.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = control.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	require.NoError(t, err)
	var reply [2 + 10]byte
	_, err = io.ReadFull(control, reply[:])
	require.NoError(t, err)
	require.Equal(t, []byte{5, 0, 5, 0, 0, 1}, reply[:6])

	client, err := net.DialUDP("udp", nil, &net.UDPAddr{
		IP:   reply[6:10],
		Port: int(binary.BigEndian.Uint16(reply[10:])),
	})
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	return client
}

func datagram(frag byte, addr netip.AddrPort, data string) []byte {
	atyp := byte(1)
	if addr.Addr().Is6() {
		atyp = 4
	}
	b := append([]byte{0, 0, frag, atyp}, addr.Addr().AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, addr.Port())
	return append(b, data...)
}

func receive(t *testing.T, conn net.PacketConn) ([]byte, net.Addr) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, 1500)
	n, from, err := conn.ReadFrom(buf)
	require.NoError(t, err)
	return buf[:n], from
}
