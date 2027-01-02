// Package netconn_test shows how to find bugs in net.Conn implementations with
// two tools: wiretest supplies the network, and golang.org/x/net/nettest
// supplies the rules that every net.Conn has to follow.
//
// TestNettest is the search. The other tests are what the search led to, each
// reduced to one connection and one broken rule.
package netconn_test

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/wiretest"
	"github.com/bfenetworks/bfe/bfe_proxy"
	"github.com/metacubex/mihomo/common/net/deadline"
	"github.com/metacubex/mihomo/transport/shadowsocks/core"
	obfs "github.com/metacubex/mihomo/transport/simple-obfs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zmap/zgrab2"
	"golang.org/x/net/nettest"
)

const (
	clientHost = "10.0.0.1"
	serverHost = "10.0.1.1"
	serverAddr = serverHost + ":7000"
)

func skipUnlessUpstreamBugs(t *testing.T, bug string) {
	t.Helper()
	if os.Getenv("ANTLION_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug " + bug)
	}
}

// connect returns both ends of a TCP connection on a virtual network.
func connect(vnet *wiretest.Net) (client, server net.Conn, err error) {
	ln, err := vnet.Listen("tcp", serverAddr)
	if err != nil {
		return nil, nil, err
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := ln.Accept()
		accepted <- conn
	}()
	client, err = vnet.DialFromContext(context.Background(), "tcp", clientHost+":0", serverAddr)
	if err != nil {
		return nil, nil, err
	}
	return client, <-accepted, nil
}

// newConns is connect for a test that ends with its synctest bubble.
func newConns(t *testing.T, cfg wiretest.StreamConfig) (vnet *wiretest.Net, client, server net.Conn) {
	t.Helper()
	vnet = wiretest.NewNet(1)
	t.Cleanup(func() { vnet.Close() })
	vnet.SetStreamConfig(cfg)
	client, server, err := connect(vnet)
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return vnet, client, server
}

// wrapFunc puts the library under test on both ends of a connection.
type wrapFunc func(client, server net.Conn) (net.Conn, net.Conn, error)

func each(wrap func(net.Conn) net.Conn) wrapFunc {
	return func(client, server net.Conn) (net.Conn, net.Conn, error) {
		return wrap(client), wrap(server), nil
	}
}

func makePipe(cfg wiretest.StreamConfig, wrap wrapFunc) nettest.MakePipe {
	return func() (c1, c2 net.Conn, stop func(), err error) {
		vnet := wiretest.NewNet(1)
		vnet.SetStreamConfig(cfg)
		client, server, err := connect(vnet)
		if err != nil {
			vnet.Close()
			return nil, nil, nil, err
		}
		stop = func() {
			client.Close()
			server.Close()
			vnet.Close()
		}
		c1, c2, err = wrap(client, server)
		if err != nil {
			stop()
			return nil, nil, nil, err
		}
		return c1, c2, stop, nil
	}
}

// TestNettest runs the 11 checks of nettest.TestConn against each library, on a
// normal network and on one that delivers what the server sends in pieces of 100
// bytes, one millisecond apart.
//
// The "none" case has no library in the way. It has to pass, which shows that a
// failure in another case comes from the library and not from the network.
func TestNettest(t *testing.T) {
	networks := []struct {
		name string
		cfg  wiretest.StreamConfig
	}{
		{"whole", wiretest.StreamConfig{}},
		{"segmented", wiretest.StreamConfig{
			MinDelay:   time.Millisecond,
			Bandwidth:  100_000, // 100 bytes per 1ms so 100-byte segments arrive 1ms apart
			MinSegment: 100,
			MaxSegment: 100,
		}},
	}
	libraries := []struct {
		name string
		bug  string // empty when every check passes
		wrap wrapFunc
	}{
		{"none", "", each(func(c net.Conn) net.Conn { return c })},
		{"zgrab2", "in zmap/zgrab2 v1.0.0", each(newZgrab2)},
		{"bfe", "in bfenetworks/bfe v1.10.0", each(newBfe)},
		{"mihomo-obfs", "in MetaCubeX/mihomo v1.19.36", func(client, server net.Conn) (net.Conn, net.Conn, error) {
			return obfs.NewHTTPObfs(client, "example.com", "80"), obfs.NewHTTPObfsServer(server), nil
		}},
		{"mihomo-deadline", "in MetaCubeX/mihomo v1.19.36", each(func(c net.Conn) net.Conn { return deadline.NewConn(c) })},
	}
	for _, network := range networks {
		for _, lib := range libraries {
			t.Run(network.name+"/"+lib.name, func(t *testing.T) {
				if lib.bug != "" {
					skipUnlessUpstreamBugs(t, lib.bug)
				}
				nettest.TestConn(t, makePipe(network.cfg, lib.wrap))
			})
		}
	}
}

func newZgrab2(c net.Conn) net.Conn {
	return zgrab2.NewTimeoutConnection(context.Background(), c, 0, 0, 0, 1<<30)
}

func newBfe(c net.Conn) net.Conn { return bfe_proxy.NewConn(c, 0, 0) }

// readWithin reads once and reports how long that took. After limit it closes
// the connection, so that a Read that never returns still ends the test.
func readWithin(conn net.Conn, limit time.Duration) (data string, took time.Duration, err error) {
	guard := time.AfterFunc(limit, func() { conn.Close() })
	defer guard.Stop()
	start := time.Now()
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	return string(buf[:n]), time.Since(start), err
}

// TimeoutConnection.SetDeadline documents: "SetDeadline sets a read / write
// deadline that will override the deadline for a single read/write." The next
// Read replaces that deadline with one made from ReadTimeout, so SetDeadline has
// no effect. The SSH module of zgrab2 uses it for its connect timeout.
//
// Found by nettest: PastTimeout.
func TestZgrab2SetDeadline(t *testing.T) {
	skipUnlessUpstreamBugs(t, "in zmap/zgrab2 v1.0.0, https://github.com/zmap/zgrab2/issues/811: TimeoutConnection.SetDeadline has no effect")
	synctest.Test(t, func(t *testing.T) {
		_, client, _ := newConns(t, wiretest.StreamConfig{})
		conn := zgrab2.NewTimeoutConnection(t.Context(), client, 0, 30*time.Second, 0, 1<<20)

		require.NoError(t, conn.SetDeadline(time.Now().Add(time.Second)))
		_, took, err := readWithin(conn, time.Minute)

		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
		assert.Equal(t, time.Second, took, "the server is silent, so Read should end at the deadline")
	})
}

// net.Conn documents: "SetReadDeadline sets the deadline for future Read calls
// and any currently-blocked Read call." The first Read of a bfe_proxy.Conn looks
// for a PROXY header, sets a deadline of its own for that, and then removes the
// deadline altogether. The deadline of the caller is lost.
//
// Found by nettest: ReadTimeout and FutureTimeout.
func TestBfeProxyKeepsReadDeadline(t *testing.T) {
	skipUnlessUpstreamBugs(t, "in bfenetworks/bfe v1.10.0, not reported yet: the first Read of bfe_proxy.Conn removes the read deadline")
	synctest.Test(t, func(t *testing.T) {
		_, client, server := newConns(t, wiretest.StreamConfig{})
		conn := bfe_proxy.NewConn(server, 0, 0)

		_, err := io.WriteString(client, "PROXY TCP4 192.0.2.1 192.0.2.2 1111 80\r\n")
		require.NoError(t, err)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Second)))
		_, took, err := readWithin(conn, time.Hour)

		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
		assert.Equal(t, time.Second, took, "the client sends nothing more, so Read should end at the deadline")
	})
}

// TestSegmentedNetworkDeliversSeparateReads verifies that the segmented
// test-network config paces 100-byte chunks separately instead of coalescing
// them into a single Read.
func TestSegmentedNetworkDeliversSeparateReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, client, server := newConns(t, wiretest.StreamConfig{
			MinDelay:   time.Millisecond,
			Bandwidth:  100_000,
			MinSegment: 100,
			MaxSegment: 100,
		})
		payload := make([]byte, 250)
		for i := range payload {
			payload[i] = byte('a' + i%26)
		}
		_, err := server.Write(payload)
		require.NoError(t, err)

		var sizes []int
		var got []byte
		buf := make([]byte, 512)
		for len(got) < len(payload) {
			n, err := client.Read(buf)
			require.NoError(t, err)
			sizes = append(sizes, n)
			got = append(got, buf[:n]...)
		}
		assert.Equal(t, []int{100, 100, 50}, sizes)
		assert.Equal(t, payload, got)
	})
}

// io.EOF means that the peer ended the stream. The HTTP obfuscation of mihomo
// expects the whole response header in one Read. TCP may deliver it in pieces,
// and then the client reports io.EOF on a healthy connection.
//
// Found by nettest, only on the segmented network: PingPong, WriteTimeout, PastTimeout
// and FutureTimeout.
func TestMihomoHTTPObfsSegmentedHeader(t *testing.T) {
	skipUnlessUpstreamBugs(t, "in MetaCubeX/mihomo v1.19.36, fix proposed in https://github.com/MetaCubeX/mihomo/pull/3311")
	for _, tt := range []struct {
		name string
		cfg  wiretest.StreamConfig
	}{
		{"whole", wiretest.StreamConfig{MinDelay: time.Millisecond}},
		{"segmented", wiretest.StreamConfig{
			MinDelay:   time.Millisecond,
			Bandwidth:  100_000,
			MinSegment: 100,
			MaxSegment: 100,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, client, server := newConns(t, tt.cfg)
				go func() {
					conn := obfs.NewHTTPObfsServer(server)
					io.ReadFull(conn, make([]byte, 4))
					io.WriteString(conn, "pong")
				}()

				conn := obfs.NewHTTPObfs(client, "example.com", "80")
				_, err := io.WriteString(conn, "ping")
				require.NoError(t, err)
				reply := make([]byte, 4)
				_, err = io.ReadFull(conn, reply)

				require.NoError(t, err)
				assert.Equal(t, "pong", string(reply))
			})
		})
	}
}

// net.Conn documents: "A deadline is an absolute time after which I/O operations
// fail [...] After a deadline has been exceeded, the connection can be refreshed
// by setting a deadline in the future." The deadline.Conn of mihomo implements
// SetReadDeadline but not SetDeadline, which goes to the connection below it. An
// expired read deadline therefore stays in force after SetDeadline.
//
// Found by nettest: ConcurrentMethods, and only in some of the runs, because the
// result depends on which of its goroutines comes first.
func TestMihomoDeadlineRefresh(t *testing.T) {
	skipUnlessUpstreamBugs(t, "in MetaCubeX/mihomo v1.19.36, not reported yet: deadline.Conn.SetDeadline does not replace the read deadline")
	synctest.Test(t, func(t *testing.T) {
		_, client, server := newConns(t, wiretest.StreamConfig{})
		conn := deadline.NewConn(client)

		require.NoError(t, conn.SetReadDeadline(time.Now().Add(-time.Second)))
		_, _, err := readWithin(conn, time.Minute)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)

		require.NoError(t, conn.SetDeadline(time.Time{}))
		_, err = io.WriteString(server, "hello")
		require.NoError(t, err)
		data, _, err := readWithin(conn, time.Minute)

		require.NoError(t, err, "the deadline was removed")
		assert.Equal(t, "hello", data)
	})
}

// The same missing method does more harm on an encrypted connection. mihomo puts
// deadline.Conn around it because a timeout in the middle of a record loses the
// bytes read so far, and nothing after them can be decrypted. SetReadDeadline is
// safe. SetDeadline goes past the wrapper, and the connection is lost.
//
// nettest only points at SetDeadline (see TestMihomoDeadlineRefresh). This test
// follows that lead: the timeout has to come between two pieces of one record, so
// the segments and the delay are part of the test.
func TestMihomoDeadlineInsideRecord(t *testing.T) {
	skipUnlessUpstreamBugs(t, "in MetaCubeX/mihomo v1.19.36, not reported yet: a timeout from deadline.Conn.SetDeadline breaks an encrypted connection")
	for _, tt := range []struct {
		name string
		set  func(net.Conn, time.Time) error
	}{
		{"SetReadDeadline", net.Conn.SetReadDeadline},
		{"SetDeadline", net.Conn.SetDeadline},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				_, client, server := newConns(t, wiretest.StreamConfig{
					MinDelay: 10 * time.Millisecond, MinSegment: 8, MaxSegment: 8, Bandwidth: 800,
				})
				cipher, err := core.PickCipher("AEAD_CHACHA20_POLY1305", nil, "password")
				require.NoError(t, err)
				go io.WriteString(cipher.StreamConn(server), "hello")
				conn := deadline.NewConn(cipher.StreamConn(client))

				require.NoError(t, tt.set(conn, time.Now().Add(55*time.Millisecond)))
				_, _, err = readWithin(conn, time.Minute)
				require.ErrorIs(t, err, os.ErrDeadlineExceeded)

				require.NoError(t, tt.set(conn, time.Now().Add(time.Second)))
				data, _, err := readWithin(conn, time.Minute)

				require.NoError(t, err, "the rest of the record has arrived")
				assert.Equal(t, "hello", data)
			})
		})
	}
}
