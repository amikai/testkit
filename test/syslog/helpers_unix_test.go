//go:build !windows && !plan9

package syslog_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/syslogtest"
)

// shortSocketDir avoids exceeding the ~104-byte Unix sun_path limit when t.TempDir is long.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if len(dir)+32 <= 100 {
		return dir
	}
	short, err := os.MkdirTemp("/tmp", "st-*")
	if err != nil {
		return dir
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return short
}

func newUnixDatagramServer(t *testing.T) (*syslogtest.Server, string) {
	t.Helper()
	sock := filepath.Join(shortSocketDir(t), "dgram.sock")
	pc, err := net.ListenPacket("unixgram", sock)
	require.NoError(t, err)
	srv := syslogtest.NewUnstartedServer()
	srv.PacketConn = pc
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, sock
}

func newUnixStreamServer(t *testing.T) (*syslogtest.Server, string) {
	t.Helper()
	sock := filepath.Join(shortSocketDir(t), "stream.sock")
	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	srv := syslogtest.NewUnstartedServer()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, sock
}
