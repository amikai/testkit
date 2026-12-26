package milter_test

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/emersion/go-milter"
	"github.com/stretchr/testify/require"
)

// Session returns no session when the negotiation fails, so the caller has
// nothing to close. An MTA that opens a session for each message collects one
// open connection for each attempt while the milter is stuck.
// A real socket is closed when the garbage collector finds it. A connection of
// wiretest is not, so the test can wait for as long as it likes.
func TestGoMilterFailedNegotiationClosesConn(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in emersion/go-milter v0.5.0, https://github.com/emersion/go-milter/issues/40: Session leaves the connection open when the negotiation fails")
	}
	run(t, func(t *testing.T, vnet *wiretest.Net, ln net.Listener) {
		closed := make(chan struct{})
		var conn net.Conn
		go func() {
			conn, _ = ln.Accept()
			_, _ = io.Copy(io.Discard, conn) // no answer to the negotiation
			close(closed)
		}()

		_, err := newClient(vnet, 0).Session()
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		select {
		case <-closed:
		case <-time.After(24 * time.Hour):
			t.Error("the connection is still open a day after Session failed")
			vnet.Close()
			<-closed
		}
	})
}

// "If OptSkip was specified during negotiation, caller should be ready to handle
// return ActSkip and stop sending body chunks if it is returned."
func TestGoMilterSkip(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in emersion/go-milter v0.5.0, https://github.com/emersion/go-milter/issues/41: the client fails when the milter answers a body chunk with SMFIR_SKIP, although it negotiated OptSkip")
	}
	run(t, func(t *testing.T, vnet *wiretest.Net, ln net.Listener) {
		go func() {
			conn, _ := ln.Accept()
			for {
				code, data := readPacket(conn)
				switch code {
				case 'O':
					writePacket(conn, 'O', data)
				case 'B':
					writePacket(conn, 's', nil)
				case 'E':
					writePacket(conn, 'a', nil)
				default:
					return
				}
			}
		}()

		session, err := newClient(vnet, milter.OptSkip).Session()
		require.NoError(t, err)
		defer session.Close()
		_, action, err := session.BodyReadFrom(strings.NewReader("a long body"))
		require.NoError(t, err)
		require.Equal(t, milter.ActAccept, action.Code)
	})
}

func run(t *testing.T, f func(*testing.T, *wiretest.Net, net.Listener)) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		f(t, vnet, vnet.MustListen("tcp", "10.0.0.1:8890"))
	})
}

type dialer struct{ *wiretest.Net }

func (d dialer) Dial(network, addr string) (net.Conn, error) { return d.Net.Dial(network, addr) }

func newClient(vnet *wiretest.Net, protocol milter.OptProtocol) *milter.Client {
	return milter.NewClientWithOptions("tcp", "10.0.0.1:8890", milter.ClientOptions{
		Dialer:       dialer{vnet},
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		ProtocolMask: protocol,
	})
}

func readPacket(conn net.Conn) (code byte, data []byte) {
	var size uint32
	if binary.Read(conn, binary.BigEndian, &size) != nil {
		return 0, nil
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, nil
	}
	return buf[0], buf[1:]
}

func writePacket(conn net.Conn, code byte, data []byte) {
	buf := binary.BigEndian.AppendUint32(nil, uint32(1+len(data)))
	_, _ = conn.Write(append(append(buf, code), data...))
}
