package tftp_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pin/tftp/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// SetAnticipate documents a faster way to send, not a different way to fail: a
// read error must end the transfer, not the server.
func TestPinAnticipateReadError(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in pin/tftp v3.2.0, not reported yet: with SetAnticipate, an error from the handler's reader panics")
	}
	failure := errors.New("disk failure")
	addr, sent := serve(t, func(s *tftp.Server) { s.SetAnticipate(4) }, func() io.Reader {
		return io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(failure))
	})

	_, err := download(t, addr, "octet")
	assert.Error(t, err)
	assert.ErrorIs(t, <-sent, failure)
}

// Both features are documented as experimental, but nothing says that they
// exclude each other.
func TestPinAnticipateSinglePort(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in pin/tftp v3.2.0, not reported yet: with SetAnticipate and EnableSinglePort, a finished download panics")
	}
	addr, sent := serve(t, func(s *tftp.Server) {
		s.SetAnticipate(4)
		s.EnableSinglePort()
	}, func() io.Reader { return strings.NewReader("hello") })

	got, err := download(t, addr, "octet")
	require.NoError(t, err)
	assert.Equal(t, "hello", got)
	assert.NoError(t, <-sent)
}

// The mode is "netascii", "octet" or "mail" in "any combination of upper and
// lower case" (RFC 1350 section 5).
func TestPinModeCase(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in pin/tftp v3.2.0, not reported yet: mode NETASCII is served without line ending conversion")
	}
	addr, _ := serve(t, func(*tftp.Server) {}, func() io.Reader { return strings.NewReader("a\nb\n") })

	for _, mode := range []string{"netascii", "NETASCII"} {
		t.Run(mode, func(t *testing.T) {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = conn.WriteTo([]byte("\x00\x01file\x00"+mode+"\x00"), addr)
			require.NoError(t, err)
			buf := make([]byte, 516)
			n, from, err := conn.ReadFrom(buf)
			require.NoError(t, err)
			_, err = conn.WriteTo([]byte{0, 4, 0, 1}, from)
			require.NoError(t, err)
			assert.Equal(t, "\x00\x03\x00\x01a\r\nb\r\n", string(buf[:n]))
		})
	}
}

// serve runs a server on loopback, because the client only speaks to real
// sockets. The channel gets the result of each ReadFrom. A panic there would
// end the process, so it is turned into an error and kept from the server.
func serve(t *testing.T, configure func(*tftp.Server), open func() io.Reader) (net.Addr, <-chan error) {
	t.Helper()
	sent := make(chan error, 2)
	server := tftp.NewServer(func(_ string, rf io.ReaderFrom) (err error) {
		defer func() {
			if p := recover(); p != nil {
				sent <- fmt.Errorf("panic: %v", p)
				return
			}
			sent <- err
		}()
		_, err = rf.ReadFrom(open())
		return err
	}, nil)
	configure(server)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Serve(conn)
	t.Cleanup(server.Shutdown)
	return conn.LocalAddr(), sent
}

func download(t *testing.T, addr net.Addr, mode string) (string, error) {
	t.Helper()
	client, err := tftp.NewClient(addr.String())
	require.NoError(t, err)
	client.SetTimeout(500 * time.Millisecond)
	client.SetRetries(1)
	client.SetBackoff(func(int) time.Duration { return 0 })
	transfer, err := client.Receive("file", mode)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	_, err = transfer.WriteTo(&buf)
	return buf.String(), err
}
