package mqtt_test

import (
	"crypto/tls"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/stretchr/testify/require"
)

// MQTT 3.1.1 sections 4.7.2 and 4.7.3 allow any non-empty UTF-8 string without
// invalid wildcards as a Topic Filter (such as "$share_stats"). Paho accepts
// "$share_stats" in AddRoute/Subscribe, but routeSplit checks
// strings.HasPrefix(route, "$share") without a "/" and slices
// strings.Split(route, "/")[2:], panicking on the router goroutine as soon as
// any PUBLISH arrives.
//
// Because the panic occurs on an unrecovered internal goroutine, the test runs
// the trigger in a subprocess so a panic fails cleanly instead of crashing the
// test binary.
func TestPahoSharePrefixRoutePanic(t *testing.T) {
	if os.Getenv("TESTKIT_PAHO_SUBPROCESS") != "" {
		runPahoSharePrefixRoutePanic(t)
		return
	}
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in eclipse-paho/paho.mqtt.golang v1.5.2, not reported yet: a route starting with \"$share\" without \"/\" panics in routeSplit on incoming PUBLISH")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestPahoSharePrefixRoutePanic$")
	cmd.Env = append(os.Environ(), "TESTKIT_PAHO_SUBPROCESS=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("paho client crashed on valid \"$share_stats\" route: %v\n%s", err, string(out))
	}
}

func runPahoSharePrefixRoutePanic(t *testing.T) {
	serverConn, clientConn := wiretest.NewPipePair()
	defer serverConn.Close()

	go func() {
		defer serverConn.Close()
		// Read CONNECT packet (fixed header + remaining length + body).
		var hdr [2]byte
		if _, err := io.ReadFull(serverConn, hdr[:]); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, serverConn, int64(hdr[1])); err != nil {
			return
		}
		// Send CONNACK (accepted).
		_, _ = serverConn.Write([]byte{0x20, 0x02, 0x00, 0x00})
		// Send a QoS 0 PUBLISH on topic "a" with payload "x".
		_, _ = serverConn.Write([]byte{0x30, 0x04, 0x00, 0x01, 'a', 'x'})
		io.Copy(io.Discard, serverConn)
	}()

	got := make(chan struct{}, 1)
	opts := mqtt.NewClientOptions().
		AddBroker("tcp://192.0.2.1:1883").
		SetClientID("test").
		SetProtocolVersion(4).
		SetKeepAlive(0).
		SetAutoReconnect(false).
		SetDefaultPublishHandler(func(_ mqtt.Client, _ mqtt.Message) {
			select {
			case got <- struct{}{}:
			default:
			}
		}).
		SetCustomOpenConnectionFn(func(_ *url.URL, _ mqtt.ClientOptions) (net.Conn, error) {
			return clientConn, nil
		}).
		SetTLSConfig(&tls.Config{})

	client := mqtt.NewClient(opts)
	client.AddRoute("$share_stats", func(_ mqtt.Client, _ mqtt.Message) {})

	tok := client.Connect()
	require.True(t, tok.WaitTimeout(2*time.Second))
	require.NoError(t, tok.Error())
	defer client.Disconnect(100)

	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PUBLISH delivery")
	}
}
