package nats_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/nats-io/nats.go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Flush documents: "Flush will perform a round trip to the server and return
// when it receives the internal reply." When a PING write hits FlusherTimeout
// with 0 bytes written, nats.go discards the PING without closing the
// connection but leaves a phantom entry in nc.pongs. Every later Flush/RTT on
// the healthy connection matches the wrong pong slot and times out forever.
func TestNatsGoFlusherTimeoutDesyncsPongs(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in nats-io/nats.go v1.56.0, not reported yet: a 0-byte FlusherTimeout on PING permanently desynchronizes pongs so every later Flush times out")
	}
	ln := wiretest.NewPipeListener()
	defer ln.Close()

	var failWrite atomic.Bool

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "INFO {\"server_id\":\"S1\",\"version\":\"2.10.0\",\"max_payload\":1048576}\r\n")
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "PING") {
				io.WriteString(c, "PONG\r\n")
			}
		}
	}()

	nc, err := nats.Connect("nats://192.0.2.1:4222",
		nats.SetCustomDialer(&pipeDialer{ln: ln, wrap: func(c net.Conn) net.Conn {
			return &timeoutWriteConn{Conn: c, failWrite: &failWrite}
		}}),
		nats.FlusherTimeout(30*time.Millisecond),
		nats.PingInterval(-1),
		nats.NoReconnect(),
	)
	require.NoError(t, err)
	defer nc.Close()

	// Make the next PING write hit FlusherTimeout with 0 bytes written.
	failWrite.Store(true)
	err = nc.FlushTimeout(100 * time.Millisecond)
	require.Error(t, err)
	require.True(t, nc.IsConnected(), "connection must still be open after 0-byte FlusherTimeout")

	// Restore normal writes; the connection is now completely healthy.
	failWrite.Store(false)

	// Subsequent Flush calls must succeed promptly now that the server answers PING with PONG.
	assert.NoError(t, nc.FlushTimeout(300*time.Millisecond), "Flush timed out on a healthy connection after an earlier FlusherTimeout")
}

// Options.PermissionErrOnSubscribe documents that the client returns
// ErrPermissionViolation when the server sends a subscription permission error.
// Subscription.NextMsg handles s.errCh, but Subscription.NextMsgWithContext
// omits s.errCh from its select and hangs until the context expires.
func TestNatsGoNextMsgWithContextPermissionErr(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in nats-io/nats.go v1.56.0, not reported yet: Subscription.NextMsgWithContext ignores PermissionErrOnSubscribe errors")
	}
	ln := wiretest.NewPipeListener()
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.WriteString(c, "INFO {\"server_id\":\"S1\",\"version\":\"2.10.0\",\"max_payload\":1048576}\r\n")
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "PING"):
				io.WriteString(c, "PONG\r\n")
			case strings.HasPrefix(line, "SUB "):
				// Delay slightly so NextMsgWithContext is already waiting in its select.
				time.Sleep(30 * time.Millisecond)
				io.WriteString(c, "-ERR 'Permissions Violation for Subscription to \"secret\"'\r\n")
			}
		}
	}()

	nc, err := nats.Connect("nats://192.0.2.1:4222",
		nats.SetCustomDialer(&pipeDialer{ln: ln}),
		nats.PermissionErrOnSubscribe(true),
		nats.PingInterval(-1),
		nats.NoReconnect(),
	)
	require.NoError(t, err)
	defer nc.Close()

	sub, err := nc.SubscribeSync("secret")
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	_, err = sub.NextMsgWithContext(ctx)
	assert.ErrorIs(t, err, nats.ErrPermissionViolation)
}

type pipeDialer struct {
	ln   *wiretest.PipeListener
	wrap func(net.Conn) net.Conn
}

func (d *pipeDialer) Dial(network, address string) (net.Conn, error) {
	c, err := d.ln.DialContext(context.Background(), network, address)
	if err == nil && d.wrap != nil {
		return d.wrap(c), nil
	}
	return c, err
}

type timeoutWriteConn struct {
	net.Conn
	failWrite *atomic.Bool
}

func (c *timeoutWriteConn) Write(p []byte) (int, error) {
	if c.failWrite.Load() {
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Write(p)
}

