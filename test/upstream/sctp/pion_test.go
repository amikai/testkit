package sctp_test

import (
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/pion/logging"
	"github.com/pion/sctp"
	"github.com/stretchr/testify/require"
)

// RFC 9260, section 9.2, tells the sender of a SHUTDOWN ACK to limit its
// retransmissions to Association.Max.Retrans, and then to destroy the
// association and report the peer as unreachable. So one lost packet, the final
// SHUTDOWN COMPLETE, must not keep the other side open.
//
// The README says that the package has only the subset of RFC 4960 that WebRTC
// needs, where ICE notices a dead link. RFC 4960 has the same rule, though, and
// here the link works: only one packet was lost.
func TestPionShutdownCompleteLost(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in pion/sctp v1.12.3, https://github.com/pion/sctp/issues/548: when SHUTDOWN COMPLETE is lost, the peer retransmits SHUTDOWN ACK forever and AcceptStream never returns")
	}
	synctest.Test(t, func(t *testing.T) {
		const delay = 10 * time.Millisecond
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		vnet.SetPacketConfig(wiretest.PacketConfig{MinDelay: delay, MaxDelay: delay})
		client, server := connect(t, vnet)
		defer client.Close()
		defer server.Close()

		// SHUTDOWN leaves the client now, SHUTDOWN ACK comes back after two
		// delays, and SHUTDOWN COMPLETE is sent at that moment.
		shutdown := make(chan error, 1)
		go func() { shutdown <- client.Shutdown(t.Context()) }()
		time.Sleep(delay + delay/2)
		vnet.SetPartition(clientAddr, serverAddr, true)
		require.NoError(t, <-shutdown)
		require.EqualValues(t, 1, vnet.PacketStats().Partitioned)
		vnet.HealAll()

		closed := make(chan struct{})
		go func() {
			_, _ = server.AcceptStream()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(24 * time.Hour):
			t.Error("the server's association is still open a day after the client shut it down")
		}
	})
}

var (
	clientAddr = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 5000}
	serverAddr = &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 5000}
)

// connect sets up an association between the two addresses.
func connect(t *testing.T, vnet *wiretest.Net) (client, server *sctp.Association) {
	logs := logging.NewDefaultLoggerFactory()
	logs.DefaultLogLevel = logging.LogLevelDisabled
	config := func(local, remote *net.UDPAddr) sctp.Config {
		conn, err := vnet.DialFromContext(t.Context(), "udp", local.String(), remote.String())
		require.NoError(t, err)
		return sctp.Config{NetConn: conn, LoggerFactory: logs}
	}
	clientConfig, serverConfig := config(clientAddr, serverAddr), config(serverAddr, clientAddr)

	accepted := make(chan error, 1)
	go func() {
		var err error
		server, err = sctp.Server(serverConfig)
		accepted <- err
	}()
	client, err := sctp.Client(clientConfig)
	require.NoError(t, err)
	require.NoError(t, <-accepted)
	time.Sleep(time.Second) // let the handshake settle
	return client, server
}
