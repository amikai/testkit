package nsq_test

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/nsqio/go-nsq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A connection that nsqd turns down, for example over TLS or authentication
// settings, is of no further use. go-nsq must close it instead of only
// shutting down its read side, or each retry leaves one more connection open.
//
// go-nsq needs a *net.TCPConn, so this test uses a real loopback connection.
func TestGoNSQFailedConnectCloses(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in nsqio/go-nsq v1.1.0, not reported yet: the connection stays open after a failed IDENTIFY, even after Stop")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Wait for the magic and the start of IDENTIFY, then reject it.
		if _, err := io.ReadFull(conn, make([]byte, len("  V2IDENTIFY\n"))); err != nil {
			return
		}
		const frameTypeError, reason = 1, "E_INVALID rejected"
		frame := binary.BigEndian.AppendUint32(nil, uint32(4+len(reason)))
		frame = binary.BigEndian.AppendUint32(frame, frameTypeError)
		conn.Write(append(frame, reason...))
		io.Copy(io.Discard, conn)
		close(closed)
	}()

	producer, err := nsq.NewProducer(ln.Addr().String(), nsq.NewConfig())
	require.NoError(t, err)
	producer.SetLoggerLevel(nsq.LogLevelMax)
	assert.ErrorContains(t, producer.Ping(), "E_INVALID")
	producer.Stop()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Error("the connection is still open 2s after the failed connect and Stop")
	}
}
