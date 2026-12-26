package socks5_test

import (
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/stretchr/testify/require"
	"github.com/txthinking/socks5"
)

// The client reads the datagram with its SOCKS header into the buffer of the
// caller. A buffer that is large enough for the data, but not for the header too,
// gives data without its end, and no error.
func TestTxthinkingUDPReadTruncates(t *testing.T) {
	skipTxthinking(t, "https://github.com/txthinking/socks5/issues/32: Read cuts off a UDP datagram that fits into the buffer without the SOCKS header")
	const answer = "a somewhat longer answer"
	got := receiveUDP(t, len(answer), "\x00\x00\x00\x01\xc0\x00\x02\x01\x00\x35"+answer)
	require.Equal(t, []string{answer}, got)
}

// RFC 1928, 7: "Implementation of fragmentation is optional; an implementation
// that does not support fragmentation MUST drop any datagram whose FRAG field is
// other than X'00'." The server of this package does that, the client does not.
func TestTxthinkingUDPFragment(t *testing.T) {
	skipTxthinking(t, "not reported yet: the client returns a fragment as a whole datagram instead of dropping it")
	got := receiveUDP(t, 1500,
		"\x00\x00\x01\x01\xc0\x00\x02\x01\x00\x35half an ans",
		"\x00\x00\x00\x01\xc0\x00\x02\x01\x00\x35answer")
	require.Equal(t, "answer", got[0])
}

// A proxy has to pass on the end of the connection. The server keeps the
// connection to the client open after the target has closed its side, so a client
// that reads until the end waits forever, or until TCPTimeout if it is set.
func TestTxthinkingServerPassesEOF(t *testing.T) {
	skipTxthinking(t, "https://github.com/txthinking/socks5/issues/33: the server does not close the client connection when the target has closed")
	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer target.Close()
	go func() {
		conn, err := target.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("all there is"))
		conn.Close()
	}()

	addr := freeAddr(t)
	server, err := socks5.NewClassicServer(addr, "127.0.0.1", "", "", 0, 0)
	require.NoError(t, err)
	go server.ListenAndServe(nil)
	defer server.Shutdown()
	client, err := socks5.NewClient(addr, "", "", 0, 0)
	require.NoError(t, err)
	var conn net.Conn
	require.Eventually(t, func() bool {
		conn, err = client.Dial("tcp", target.Addr().String())
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	got, err := io.ReadAll(conn)
	require.Equal(t, "all there is", string(got))
	require.NoError(t, err, "waiting for the end of the connection")
}

func skipTxthinking(t *testing.T, problem string) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in txthinking/socks5 339b044, " + problem)
	}
}

func newTxthinkingClient(t *testing.T, vnet *wiretest.Net) *socks5.Client {
	client, err := socks5.NewClient("10.0.0.1:1080", "", "", 0, 0)
	require.NoError(t, err)
	client.DialTCP = func(network, _, raddr string) (net.Conn, error) { return vnet.Dial(network, raddr) }
	client.DialUDP = client.DialTCP
	return client
}

// receiveUDP opens a UDP association, sends the datagrams from the proxy and
// returns what the client reads with a buffer of the given size.
func receiveUDP(t *testing.T, bufSize int, datagrams ...string) (got []string) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:1080")
		relay := vnet.MustListenPacket("udp", "10.0.0.1:1081")
		go func() {
			conn, _ := ln.Accept()
			_, _ = io.ReadFull(conn, make([]byte, 3))
			_, _ = conn.Write([]byte{5, 0})
			_, _ = io.ReadFull(conn, make([]byte, 10))
			_, _ = conn.Write([]byte{5, 0, 0, 1, 10, 0, 0, 1, 1081 >> 8, 1081 & 0xff})
			_, addr, err := relay.ReadFrom(make([]byte, 1500))
			if err != nil {
				return
			}
			for _, datagram := range datagrams {
				_, _ = relay.WriteTo([]byte(datagram), addr)
			}
		}()

		conn, err := newTxthinkingClient(t, vnet).Dial("udp", "192.0.2.1:53")
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.Write([]byte("question"))
		require.NoError(t, err)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Minute)))
		buf := make([]byte, bufSize)
		for range datagrams {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			got = append(got, string(buf[:n]))
		}
	})
	return got
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	return ln.Addr().String()
}
