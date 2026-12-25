package ftp_test

import (
	"bufio"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/jlaffaye/ftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// "Time values are always represented in UTC (GMT)" (RFC 3659 section 2.3), so
// DialWithLocation, meant for the local times of LIST, must not shift the
// modify fact of MLSD. MDTM returns the same time and GetTime reads it as UTC.
func TestJlaffayeMLSDTimeIsUTC(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in jlaffaye/ftp v0.2.4, not reported yet: DialWithLocation shifts the UTC times of MLSD")
	}
	conn := dial(t, ftp.DialWithLocation(time.FixedZone("UTC+8", 8*60*60)))
	want := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	modified, err := conn.GetTime("file")
	require.NoError(t, err)
	assert.WithinDuration(t, want, modified, 0)

	entries, err := conn.List("/")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.WithinDuration(t, want, entries[0].Time, 0)
}

// A quote in the directory name is sent doubled, and the name ends at the
// first single one (RFC 959 appendix II).
func TestJlaffayeCurrentDirQuotes(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in jlaffaye/ftp v0.2.4, not reported yet: CurrentDir does not undo the quoting of PWD")
	}
	conn := dial(t)
	dir, err := conn.CurrentDir()
	require.NoError(t, err)
	assert.Equal(t, `/a"b`, dir)
}

// dial connects to a server whose only file was modified at 12:00 UTC and
// whose current directory is /a"b.
func dial(t *testing.T, options ...ftp.DialOption) *ftp.ServerConn {
	t.Helper()
	n := wiretest.NewNet(1)
	t.Cleanup(func() { n.Close() })
	ln := n.MustListen("tcp", "192.0.2.1:21")
	go func() {
		if c, err := ln.Accept(); err == nil {
			serve(n, c)
		}
	}()

	conn, err := ftp.Dial("192.0.2.1:21", append(options, ftp.DialWithDialFunc(n.Dial))...)
	require.NoError(t, err)
	require.NoError(t, conn.Login("user", "password"))
	return conn
}

func serve(n *wiretest.Net, c net.Conn) {
	defer c.Close()
	ln := n.MustListen("tcp", "192.0.2.1:2000")
	defer ln.Close()
	data := make(chan net.Conn, 1)
	go func() {
		if d, err := ln.Accept(); err == nil {
			data <- d
		}
	}()
	io.WriteString(c, "220 ready\r\n")
	for lines := bufio.NewScanner(c); lines.Scan(); {
		switch command, _, _ := strings.Cut(lines.Text(), " "); command {
		case "USER":
			io.WriteString(c, "230 logged in\r\n")
		case "FEAT":
			io.WriteString(c, "211-Features:\r\n MDTM\r\n MLST modify*;type*;\r\n211 End\r\n")
		case "TYPE":
			io.WriteString(c, "200 ok\r\n")
		case "PWD":
			io.WriteString(c, "257 \"/a\"\"b\" is the current directory\r\n")
		case "MDTM":
			io.WriteString(c, "213 20261225120000\r\n")
		case "EPSV":
			io.WriteString(c, "229 passive (|||2000|)\r\n")
		case "MLSD":
			d := <-data
			io.WriteString(c, "150 listing\r\n")
			io.WriteString(d, "modify=20261225120000;type=file; file\r\n")
			d.Close()
			io.WriteString(c, "226 done\r\n")
		default:
			io.WriteString(c, "502 not implemented\r\n")
		}
	}
}
