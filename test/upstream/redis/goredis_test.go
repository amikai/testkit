package redis_test

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readCommand parses one RESP array of bulk strings.
func readCommand(br *bufio.Reader) ([]string, error) {
	readInt := func() (int, error) {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(line[1:]))
	}
	n, err := readInt()
	if err != nil {
		return nil, err
	}
	cmd := make([]string, n)
	for i := range cmd {
		size, err := readInt()
		if err != nil {
			return nil, err
		}
		b := make([]byte, size+len("\r\n"))
		if _, err := io.ReadFull(br, b); err != nil {
			return nil, err
		}
		cmd[i] = string(b[:size])
	}
	return cmd, nil
}

// servePubSub runs a RESP2 server for one subscriber. It confirms every
// subscription. The first connection then publishes nothing, and loses its
// link as lose says; later connections publish "hello" and answer PING.
func servePubSub(ln *wiretest.PipeListener, lose func(c *wiretest.PipeConn)) {
	for first := true; ; first = false {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			br := bufio.NewReader(conn)
			for {
				cmd, err := readCommand(br)
				if err != nil {
					return
				}
				switch strings.ToLower(cmd[0]) {
				case "subscribe":
					ch := cmd[1]
					fmt.Fprintf(conn, "*3\r\n$9\r\nsubscribe\r\n$%d\r\n%s\r\n:1\r\n", len(ch), ch)
					if first {
						lose(conn.(*wiretest.PipeConn))
						continue
					}
					fmt.Fprintf(conn, "*3\r\n$7\r\nmessage\r\n$%d\r\n%s\r\n$5\r\nhello\r\n", len(ch), ch)
				case "ping":
					if !first {
						io.WriteString(conn, "*2\r\n$4\r\npong\r\n$0\r\n\r\n")
					}
				default:
					io.WriteString(conn, "-ERR unknown command\r\n")
				}
			}
		}()
	}
}

// testPubSubReconnect checks that a subscriber whose first connection is lost
// gets the message published on the second one.
func testPubSubReconnect(t *testing.T, lose func(c *wiretest.PipeConn)) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		defer ln.Close()
		go servePubSub(ln, lose)

		client := redis.NewClient(&redis.Options{
			Addr:            "redis.test:6379",
			Protocol:        2,
			DisableIdentity: true,
			Dialer:          ln.DialContext,
			MaintNotificationsConfig: &maintnotifications.Config{
				Mode: maintnotifications.ModeDisabled,
			},
		})
		defer client.Close()
		sub := client.Subscribe(t.Context(), "news")
		defer sub.Close()

		select {
		case msg := <-sub.Channel():
			require.NotNil(t, msg)
			assert.Equal(t, "hello", msg.Payload)
		// Channel documents 1 minute; leave room for the check interval and
		// the reconnect.
		case <-time.After(2 * time.Minute):
			t.Error("subscriber did not reconnect within 2 minutes")
		}
	})
}

func TestGoRedisPubSubReconnectAfterReset(t *testing.T) {
	testPubSubReconnect(t, func(c *wiretest.PipeConn) { c.Reset() })
}

// PubSub.Channel documents that go-redis "periodically sends ping messages to
// test connection health and re-subscribes if ping can not received for 1
// minute". A link that takes the PINGs but never answers them must therefore be
// replaced.
func TestGoRedisPubSubReconnectWithoutPong(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in redis/go-redis v9.24.1, not reported yet: the PubSub health check ignores missing PONGs")
	}
	testPubSubReconnect(t, func(*wiretest.PipeConn) {})
}
