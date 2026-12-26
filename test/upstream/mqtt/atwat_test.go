package mqtt_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/at-wat/mqtt-go"
	"github.com/eclipse/paho.mqtt.golang/packets"
	"github.com/stretchr/testify/require"
)

// MQTT 3.1.1, 4.3.3, for the receiver of a QoS 2 message: "MUST respond to a
// PUBREL packet by sending a PUBCOMP packet containing the same Packet Identifier
// as the PUBREL." When the PUBCOMP is lost with the connection, the broker sends
// the PUBREL again. The client no longer knows the ID and does not answer, so the
// broker never releases the message.
func TestMQTTGoRepeatedPubrel(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in at-wat/mqtt-go v0.19.6, https://github.com/at-wat/mqtt-go/issues/279: a PUBREL that the broker repeats after a reconnect gets no PUBCOMP")
	}
	received, err := reconnectDuringQoS2(t, func(conn net.Conn) {
		sendPubrel(conn)
		_, _ = packets.ReadPacket(conn) // the PUBCOMP, lost on its way to the broker
	})
	require.Equal(t, []string{"alarm"}, received)
	require.NoError(t, err, "waiting for the PUBCOMP")
}

// The client has confirmed the message with a PUBREC, so the broker will not send
// it again. "Exactly once" then depends on the client, which forgets the message
// when the connection breaks before the PUBREL.
func TestMQTTGoReconnectBeforePubrel(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in at-wat/mqtt-go v0.19.6, https://github.com/at-wat/mqtt-go/issues/278: a QoS 2 message is lost when the connection breaks between PUBREC and PUBREL")
	}
	received, _ := reconnectDuringQoS2(t, func(net.Conn) {})
	require.Equal(t, []string{"alarm"}, received)
}

// reconnectDuringQoS2 publishes a QoS 2 message to the client and breaks the
// connection after the PUBREC and after what beforeBreak does. The session is
// kept, so the broker repeats the PUBREL on the next connection. It returns the
// messages that the application got, and the error of waiting for the PUBCOMP.
func reconnectDuringQoS2(t *testing.T, beforeBreak func(net.Conn)) (received []string, pubcomp error) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:1883")
		answered := make(chan error, 1)
		go func() {
			conn := acceptMQTT(ln, false)
			publish := packets.NewControlPacket(packets.Publish).(*packets.PublishPacket)
			publish.Qos, publish.MessageID, publish.TopicName, publish.Payload = 2, 1, "home", []byte("alarm")
			_ = publish.Write(conn)
			_, _ = packets.ReadPacket(conn) // PUBREC
			beforeBreak(conn)
			conn.Close()

			conn = acceptMQTT(ln, true)
			sendPubrel(conn)
			_ = conn.SetReadDeadline(time.Now().Add(time.Hour))
			packet, err := packets.ReadPacket(conn)
			if _, ok := packet.(*packets.PubcompPacket); err == nil && !ok {
				err = fmt.Errorf("got %v", packet)
			}
			answered <- err
		}()

		client, err := mqtt.NewReconnectClient(mqtt.DialerFunc(func(ctx context.Context) (*mqtt.BaseClient, error) {
			conn, err := vnet.DialContext(ctx, "tcp", "10.0.0.1:1883")
			return &mqtt.BaseClient{Transport: conn}, err
		}))
		require.NoError(t, err)
		messages := make(chan string, 2)
		client.Handle(mqtt.HandlerFunc(func(msg *mqtt.Message) { messages <- string(msg.Payload) }))
		_, err = client.Connect(t.Context(), "client", mqtt.WithCleanSession(false))
		require.NoError(t, err)

		pubcomp = <-answered
		_ = client.Disconnect(t.Context())
		close(messages)
		for msg := range messages {
			received = append(received, msg)
		}
	})
	return received, pubcomp
}

func acceptMQTT(ln net.Listener, sessionPresent bool) net.Conn {
	conn, _ := ln.Accept()
	_, _ = packets.ReadPacket(conn) // CONNECT
	connack := packets.NewControlPacket(packets.Connack).(*packets.ConnackPacket)
	connack.SessionPresent = sessionPresent
	_ = connack.Write(conn)
	return conn
}

func sendPubrel(conn net.Conn) {
	pubrel := packets.NewControlPacket(packets.Pubrel).(*packets.PubrelPacket)
	pubrel.MessageID = 1
	_ = pubrel.Write(conn)
}
