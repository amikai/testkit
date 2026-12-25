package freeswitch_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/percipia/eslgo"
	"github.com/percipia/eslgo/command"
	"github.com/stretchr/testify/require"
)

// "onDisconnect is called when the connection is closed either by us, FreeSWITCH,
// or network error". SendCommand holds a lock while it waits for the response, and
// the disconnect needs that lock, so neither ever ends. The application does not
// reconnect.
func TestESLGoDisconnectDuringCommand(t *testing.T) {
	skip(t, "when the connection is lost during a command, SendCommand and Close hang and OnDisconnect is never called")
	disconnected := make(chan struct{})
	conn := dial(t, func() { close(disconnected) }, func(server net.Conn, _ string) { server.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	returned := make(chan error, 1)
	go func() {
		_, err := conn.SendCommand(ctx, command.API{Command: "status"})
		returned <- err
	}()
	select {
	case <-disconnected:
	case <-time.After(3 * time.Second):
		t.Error("OnDisconnect was not called 3s after the connection was lost")
	}
	select {
	case err := <-returned:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Error("SendCommand still waits for a response")
	}
	closed := make(chan struct{})
	go func() {
		conn.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Error("Close still hangs")
	}
	cancel() // releases the lock
}

func skip(t *testing.T, problem string) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in percipia/eslgo v1.5.4, https://github.com/percipia/eslgo/issues/58: " + problem)
	}
}

// dial connects to a server that accepts any password and passes on each command
// after that.
func dial(t *testing.T, onDisconnect func(), handle func(server net.Conn, command string)) *eslgo.Conn {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		server, err := ln.Accept()
		if err != nil {
			return
		}
		fmt.Fprint(server, "Content-Type: auth/request\r\n\r\n")
		r := textproto.NewReader(bufio.NewReader(server))
		for {
			line, err := r.ReadLine()
			switch {
			case err != nil:
				return
			case line == "":
			case strings.HasPrefix(line, "auth "):
				fmt.Fprint(server, "Content-Type: command/reply\r\nReply-Text: +OK accepted\r\n\r\n")
			case strings.HasPrefix(line, "api "):
				handle(server, strings.TrimSpace(line))
			}
		}
	}()
	opts := eslgo.DefaultInboundOptions
	opts.Logger = eslgo.NilLogger{}
	opts.OnDisconnect = onDisconnect
	conn, err := opts.Dial(ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	return conn
}
