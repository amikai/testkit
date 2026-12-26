package rcon_test

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/amikai/testkit/wiretest"
	"github.com/gorcon/rcon"
	"github.com/stretchr/testify/require"
)

// The packet format says about the size field: "The packet size field is a 32-bit
// little endian integer, representing the length of the request in bytes." The
// login reads the end of the packet with one Read, which may return less. The
// rest is then taken for the start of the next packet, and the login fails.
func TestRCONLoginInSegments(t *testing.T) {
	skip(t, "the login fails when its response arrives in small pieces")
	run(t, wiretest.StreamFault{MaxSegment: 1}, func(conn net.Conn) {
		serve(conn, strings.ToUpper)
	}, func(t *testing.T, client *rcon.Conn, err error) {
		require.NoError(t, err)
		got, err := client.Execute("list")
		require.NoError(t, err)
		require.Equal(t, "LIST", got)
	})
}

func skip(t *testing.T, problem string) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in gorcon/rcon v1.4.0, https://github.com/gorcon/rcon/issues/13: " + problem)
	}
}

func run(t *testing.T, fault wiretest.StreamFault, server func(net.Conn), client func(*testing.T, *rcon.Conn, error)) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:27015")
		go func() {
			conn, _ := ln.Accept()
			server(conn)
		}()
		conn, err := vnet.Dial("tcp", "10.0.0.1:27015")
		require.NoError(t, err)
		defer conn.Close()
		rc, err := rcon.Open(wiretest.WrapConn(conn, fault), "secret")
		client(t, rc, err)
	})
}

func serve(conn net.Conn, execute func(command string) string) {
	for {
		id, kind, body, err := readPacket(conn)
		if err != nil {
			return
		}
		if kind == rcon.SERVERDATA_AUTH {
			writePacket(conn, id, rcon.SERVERDATA_RESPONSE_VALUE, "")
			writePacket(conn, id, rcon.SERVERDATA_AUTH_RESPONSE, "")
			continue
		}
		writePacket(conn, id, rcon.SERVERDATA_RESPONSE_VALUE, execute(body))
	}
}

func readPacket(r io.Reader) (id, kind int32, body string, err error) {
	var size int32
	if err = binary.Read(r, binary.LittleEndian, &size); err != nil {
		return
	}
	buf := make([]byte, size)
	if _, err = io.ReadFull(r, buf); err != nil {
		return
	}
	id = int32(binary.LittleEndian.Uint32(buf))
	kind = int32(binary.LittleEndian.Uint32(buf[4:]))
	return id, kind, strings.TrimRight(string(buf[8:]), "\x00"), nil
}

func writePacket(w io.Writer, id, kind int32, body string) {
	_, _ = rcon.NewPacket(kind, id, body).WriteTo(w)
}
