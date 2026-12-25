package mqtt_test

import (
	"context"
	"net"
	"net/url"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/packets"
	"github.com/eclipse/paho.golang/paho"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// "ConnectTimeout: How long to wait for the connection process to complete." A
// server that is unreachable must not keep the client from the next one in
// ServerUrls, also when AttemptConnection makes the connection.
func TestAutopahoConnectTimeoutWithAttemptConnection(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in eclipse-paho/paho.golang v0.24.0, https://github.com/eclipse-paho/paho.golang/issues/383: ConnectTimeout does not reach AttemptConnection, so one unreachable server blocks the failover forever")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		go serveMQTT(vnet.MustListen("tcp", "10.0.0.1:1883"), nil)
		go serveMQTT(vnet.MustListen("tcp", "10.0.0.2:1883"), nil)
		vnet.Isolate(&net.IPAddr{IP: net.IPv4(10, 0, 0, 1)}) // the first server is down

		cfg := autopahoConfig(t, vnet, "mqtt://10.0.0.1:1883", "mqtt://10.0.0.2:1883")
		cfg.ConnectTimeout = 5 * time.Second
		conn, err := autopaho.NewConnection(t.Context(), cfg)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		assert.NoError(t, conn.AwaitConnection(ctx), "still not connected to the healthy server after an hour")
		assert.NoError(t, conn.Disconnect(t.Context()))
	})
}

// "Disconnect closes the connection (if one is up) and shuts down any active
// processes before returning." DisconnectPacketBuilder may return nil, "then no
// DISCONNECT packet will be passed", which is how a client asks the server to
// publish its will. The server can only do so once the connection is gone.
func TestAutopahoDisconnectWithoutPacket(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in eclipse-paho/paho.golang v0.24.0, https://github.com/eclipse-paho/paho.golang/issues/384: Disconnect leaves the connection open and keeps sending pings when DisconnectPacketBuilder returns nil")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		closed := make(chan struct{})
		go serveMQTT(vnet.MustListen("tcp", "10.0.0.1:1883"), closed)

		cfg := autopahoConfig(t, vnet, "mqtt://10.0.0.1:1883")
		cfg.KeepAlive = 20
		cfg.DisconnectPacketBuilder = func() *paho.Disconnect { return nil }
		conn, err := autopaho.NewConnection(t.Context(), cfg)
		require.NoError(t, err)
		require.NoError(t, conn.AwaitConnection(t.Context()))
		require.NoError(t, conn.Disconnect(t.Context()))

		select {
		case <-closed:
		case <-time.After(time.Hour):
			t.Error("the connection is still open an hour after Disconnect returned")
		}
	})
}

func autopahoConfig(t *testing.T, vnet *wiretest.Net, servers ...string) autopaho.ClientConfig {
	cfg := autopaho.ClientConfig{
		ReconnectBackoff: autopaho.NewConstantBackoff(time.Second),
		AttemptConnection: func(ctx context.Context, _ autopaho.ClientConfig, u *url.URL) (net.Conn, error) {
			return vnet.DialContext(ctx, "tcp", u.Host)
		},
	}
	for _, server := range servers {
		u, err := url.Parse(server)
		require.NoError(t, err)
		cfg.ServerUrls = append(cfg.ServerUrls, u)
	}
	return cfg
}

// serveMQTT accepts one connection, answers CONNECT and PINGREQ, and closes
// closed once the client has gone.
func serveMQTT(ln net.Listener, closed chan<- struct{}) {
	c, err := ln.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	for {
		packet, err := packets.ReadPacket(c)
		if err != nil {
			if closed != nil {
				close(closed)
			}
			return
		}
		switch packet.Type {
		case packets.CONNECT:
			_, _ = packets.NewControlPacket(packets.CONNACK).WriteTo(c)
		case packets.PINGREQ:
			_, _ = packets.NewControlPacket(packets.PINGRESP).WriteTo(c)
		}
	}
}
