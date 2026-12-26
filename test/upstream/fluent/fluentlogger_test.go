package fluent_test

import (
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/fluent/fluent-logger-golang/fluent"
	"github.com/stretchr/testify/require"
)

// README on ForceStopAsyncSend: "When Async is enabled, immediately discard the
// event queue on close() and return". A comment in Close names this case: "to be
// sure we aren't waiting on ack message that might never come (eg. because fluentd
// server is down)". The reader of the acknowledgement holds the lock that Close
// needs to close the connection, so Close waits for it, by default without limit.
func TestFluentForceStopWhileWaitingForAck(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in fluent/fluent-logger-golang v1.10.2, https://github.com/fluent/fluent-logger-golang/issues/151: Close hangs with ForceStopAsyncSend while an acknowledgement is missing")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	received := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Read(make([]byte, 1024))
		received <- conn
		_, _ = io.Copy(io.Discard, conn) // fluentd hangs and sends no ack
	}()

	addr := ln.Addr().(*net.TCPAddr)
	logger, err := fluent.New(fluent.Config{
		FluentHost: addr.IP.String(), FluentPort: addr.Port,
		Async: true, ForceStopAsyncSend: true, RequestAck: true,
	})
	require.NoError(t, err)
	require.NoError(t, logger.Post("tag", map[string]string{"message": "hello"}))
	conn := <-received
	time.Sleep(100 * time.Millisecond) // the logger waits for the ack now

	closed := make(chan struct{})
	go func() {
		_ = logger.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Error("Close still blocks after 3s")
		conn.Close()
		<-closed
	}
}
