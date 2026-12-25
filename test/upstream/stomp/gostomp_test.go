package stomp_test

import (
	"bufio"
	"io"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/go-stomp/stomp/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Conn.sendFrame (used by Transaction.CommitWithReceipt / AbortWithReceipt)
// waits for receipts with c.writeTimeout (the outgoing heartbeat interval) and
// returns ErrClosedUnexpectedly on timeout instead of using a receipt timeout
// such as RcvReceiptTimeout. When heartbeats are disabled (0,0),
// CommitWithReceipt hangs forever even when RcvReceiptTimeout is set.
func TestGoStompCommitWithReceiptRespectsRcvReceiptTimeout(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-stomp/stomp v3.2.1, not reported yet: Conn.sendFrame uses heartbeat writeTimeout instead of RcvReceiptTimeout and hangs when heartbeats are 0,0")
	}
	synctest.Test(t, func(t *testing.T) {
		serverConn, clientConn := wiretest.NewPipePair()
		defer serverConn.Close()

		go func() {
			r := bufio.NewReader(serverConn)
			if _, err := r.ReadString('\x00'); err != nil {
				return
			}
			io.WriteString(serverConn, "CONNECTED\nversion:1.2\nheart-beat:0,0\n\n\x00")
			// Drain BEGIN and COMMIT without sending a RECEIPT.
			io.Copy(io.Discard, r)
		}()

		conn, err := stomp.Connect(clientConn,
			stomp.ConnOpt.HeartBeat(0, 0),
			stomp.ConnOpt.RcvReceiptTimeout(50*time.Millisecond),
		)
		require.NoError(t, err)
		defer conn.MustDisconnect()

		tx := conn.Begin()
		done := make(chan error, 1)
		go func() { done <- tx.CommitWithReceipt() }()

		select {
		case err := <-done:
			assert.ErrorIs(t, err, stomp.ErrMsgReceiptTimeout)
		case <-time.After(time.Minute):
			t.Error("CommitWithReceipt still blocked after 1m despite 50ms RcvReceiptTimeout")
		}
	})
}

// AcceptVersion documents: "allows the client to specify one or more versions
// of the STOMP protocol that the client program is prepared to accept."
// Connect checks only that the server's version is any supported version, not
// that it was in AcceptVersion.
func TestGoStompConnectEnforcesAcceptVersion(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-stomp/stomp v3.2.1, not reported yet: Connect ignores ConnOpt.AcceptVersion when validating the server's CONNECTED version")
	}
	serverConn, clientConn := wiretest.NewPipePair()
	defer serverConn.Close()

	go func() {
		r := bufio.NewReader(serverConn)
		if _, err := r.ReadString('\x00'); err != nil {
			return
		}
		io.WriteString(serverConn, "CONNECTED\nversion:1.0\n\n\x00")
		io.Copy(io.Discard, r)
	}()

	conn, err := stomp.Connect(clientConn, stomp.ConnOpt.AcceptVersion(stomp.V12))
	if conn != nil {
		defer conn.MustDisconnect()
	}
	assert.Error(t, err, "Connect accepted STOMP 1.0 even though only V12 was allowed by AcceptVersion")
}

// Disconnect sends DISCONNECT with a receipt header and waits for the matching
// RECEIPT frame. When the server instead answers with an ERROR frame (or
// closes without a RECEIPT), processLoop sets c.closed = true before
// Disconnect re-acquires closeMutex, and Disconnect returns nil instead of
// surfacing the error.
func TestGoStompDisconnectSurfacesServerError(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-stomp/stomp v3.2.1, not reported yet: Disconnect swallows server ERROR frames and returns nil")
	}
	synctest.Test(t, func(t *testing.T) {
		serverConn, clientConn := wiretest.NewPipePair()
		defer serverConn.Close()

		go func() {
			r := bufio.NewReader(serverConn)
			if _, err := r.ReadString('\x00'); err != nil {
				return
			}
			io.WriteString(serverConn, "CONNECTED\nversion:1.2\nheart-beat:0,0\n\n\x00")
			if _, err := r.ReadString('\x00'); err != nil {
				return
			}
			io.WriteString(serverConn, "ERROR\nmessage:disconnect rejected\n\n\x00")
		}()

		conn, err := stomp.Connect(clientConn, stomp.ConnOpt.HeartBeat(0, 0))
		require.NoError(t, err)

		err = conn.Disconnect()
		assert.Error(t, err, "Disconnect returned nil even though the server replied with ERROR instead of RECEIPT")
	})
}

// STOMP 1.2 "Value Encoding": "Undefined escape sequences such as \t (octet 92
// and 116) MUST be treated as a fatal protocol error." frame.Reader accepts
// undefined escape sequences without returning an error.
func TestGoStompUndefinedEscapeRejected(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-stomp/stomp v3.2.1, not reported yet: frame.Reader accepts undefined escape sequences such as \\t")
	}
	serverConn, clientConn := wiretest.NewPipePair()
	defer serverConn.Close()

	go func() {
		r := bufio.NewReader(serverConn)
		if _, err := r.ReadString('\x00'); err != nil {
			return
		}
		io.WriteString(serverConn, "CONNECTED\nversion:1.2\nheart-beat:0,0\n\n\x00")
		// Read SUBSCRIBE frame and send MESSAGE with undefined \t escape.
		subFrame, err := r.ReadString('\x00')
		if err != nil {
			return
		}
		subID := "1"
		for _, line := range strings.Split(subFrame, "\n") {
			if v, ok := strings.CutPrefix(line, "id:"); ok {
				subID = v
			}
		}
		io.WriteString(serverConn, "MESSAGE\nsubscription:"+subID+"\nmessage-id:1\ndestination:/q\ncustom:foo\\tbar\n\n\x00")
		io.Copy(io.Discard, r)
	}()

	conn, err := stomp.Connect(clientConn, stomp.ConnOpt.HeartBeat(0, 0))
	require.NoError(t, err)
	defer conn.MustDisconnect()

	sub, err := conn.Subscribe("/q", stomp.AckAuto)
	require.NoError(t, err)

	msg := <-sub.C
	require.NotNil(t, msg)
	assert.Error(t, msg.Err, "MESSAGE containing undefined \\t escape sequence should be rejected as a protocol error")
}
