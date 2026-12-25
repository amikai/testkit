package turn_test

import (
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/pion/logging"
	"github.com/pion/turn/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An allocation lives for 10 minutes and the client refreshes it after 5. If
// that refresh falls into a short outage, it gives up after 7.8 seconds, and
// only then does the next 5-minute wait start. So the next refresh always comes
// after the allocation has expired. The docs do not say what happens then. The
// harm is that a 12-second outage, long over, ends the relay for good, while
// the relay stays open and WriteTo keeps reporting success. RFC 8656, section
// 8, suggests that "the client refresh the allocation roughly 1 minute before
// it expires".
func TestPionRelaySurvivesShortOutage(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream problem in pion/turn v5.1.5, https://github.com/pion/turn/issues/641: a refresh that fails is not retried before the allocation expires, so a 12-second outage kills the relay minutes later")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		startServer(t, vnet)
		relay := allocate(t, vnet)
		peer := vnet.MustListenPacket("udp4", "10.0.0.3:6000")
		require.NoError(t, exchange(relay, peer))

		clientHost := &net.IPAddr{IP: net.IPv4(10, 0, 0, 2)}
		time.Sleep(5*time.Minute - time.Second)
		vnet.Isolate(clientHost)
		time.Sleep(12 * time.Second)
		vnet.Rejoin(clientHost)

		time.Sleep(5 * time.Second)
		require.NoError(t, exchange(relay, peer), "the relay works again after the outage")
		time.Sleep(10 * time.Minute)
		assert.NoError(t, exchange(relay, peer), "the relay is dead 10 minutes after the outage")
	})
}

// exchange sends one packet through the relay to the peer and one back.
func exchange(relay, peer net.PacketConn) error {
	if _, err := relay.WriteTo([]byte("ping"), peer.LocalAddr()); err != nil {
		return err
	}
	buf := make([]byte, 64)
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	_, from, err := peer.ReadFrom(buf)
	if err != nil {
		return err
	}
	if _, err := peer.WriteTo([]byte("pong"), from); err != nil {
		return err
	}
	_ = relay.SetReadDeadline(time.Now().Add(time.Second))
	_, _, err = relay.ReadFrom(buf)
	return err
}

func startServer(t *testing.T, vnet *wiretest.Net) {
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "test",
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			return ra.Username, turn.GenerateAuthKey(ra.Username, ra.Realm, "password"), true
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            vnet.MustListenPacket("udp4", "10.0.0.1:3478"),
			RelayAddressGenerator: relayGenerator{vnet},
		}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
}

func allocate(t *testing.T, vnet *wiretest.Net) net.PacketConn {
	logs := logging.NewDefaultLoggerFactory()
	logs.DefaultLogLevel = logging.LogLevelDisabled
	client, err := turn.NewClient(&turn.ClientConfig{
		TURNServerAddr: "10.0.0.1:3478",
		Username:       "user",
		Password:       "password",
		Conn:           vnet.MustListenPacket("udp4", "10.0.0.2:5000"),
		LoggerFactory:  logs,
	})
	require.NoError(t, err)
	t.Cleanup(client.Close)
	require.NoError(t, client.Listen())
	relay, err := client.Allocate()
	require.NoError(t, err)
	t.Cleanup(func() { _ = relay.Close() })
	return relay
}

// relayGenerator opens the relay sockets of the server on the virtual network.
type relayGenerator struct{ vnet *wiretest.Net }

func (relayGenerator) Validate() error { return nil }

func (g relayGenerator) AllocatePacketConn(turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	conn, err := g.vnet.ListenPacket("udp4", "10.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	return conn, conn.LocalAddr(), nil
}

func (relayGenerator) AllocateListener(turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	return nil, nil, errors.ErrUnsupported
}

func (relayGenerator) AllocateConn(turn.AllocateConnConfig) (net.Conn, error) {
	return nil, errors.ErrUnsupported
}
