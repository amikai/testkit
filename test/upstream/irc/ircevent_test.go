package irc_test

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	irc "github.com/thoj/go-ircevent"
)

// "A disconnect sends all buffered messages (if possible), stops all goroutines
// and then closes the socket." It stops the writer first, which then picks at
// random between its end and the next message, so messages are dropped although the
// server reads them. By chance all of them get through about once in 500 runs.
func TestIRCEventDisconnectSendsBuffered(t *testing.T) {
	skip(t, "https://github.com/thoj/go-ircevent/issues/149: Disconnect drops messages that are still buffered")
	client, accepted := newClient(t)
	require.NoError(t, client.Connect(client.Server))
	server := <-accepted

	const messages = 9
	text := strings.Repeat("x", 8<<20) // too much for the socket, so the writer blocks
	go func() {
		for range messages {
			client.SendRaw(text)
		}
		client.SendRaw("LAST")
		client.Disconnect()
	}()
	time.Sleep(300 * time.Millisecond) // all messages are buffered, now the server reads
	got := 0
	for r := bufio.NewReader(server); ; got++ {
		require.NoError(t, server.SetReadDeadline(time.Now().Add(2*time.Second)))
		line, err := r.ReadString('\n')
		if err != nil {
			break
		}
		if strings.HasPrefix(line, "NICK") || strings.HasPrefix(line, "USER") {
			got--
		}
	}
	server.Close()
	require.Equal(t, messages+1, got, "messages that reached the server")
}

// Loop replaces a connection on which the server has gone silent, but does not
// close the old one. For the server the old session is still there, with the nick,
// until the garbage collector of the client happens to close the connection.
func TestIRCEventReconnectClosesOldConn(t *testing.T) {
	skip(t, "https://github.com/thoj/go-ircevent/issues/150: a reconnect after a read timeout leaves the old connection open")
	client, accepted := newClient(t)
	client.Timeout, client.PingFreq = 100*time.Millisecond, 100*time.Millisecond
	require.NoError(t, client.Connect(client.Server))
	// Loop runs until the test process ends. Quit would stop it, but the client has a
	// data race between Quit and a reconnect.
	go client.Loop()

	first := <-accepted
	closed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, first) // silent, but it reads
		close(closed)
	}()
	second := <-accepted
	defer second.Close()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Error("the first connection is still open 2s after the reconnect")
		first.Close()
	}
}

// IRCv3 message tags: "\\" stands for a backslash and "\s" for a space. The client
// replaces them one after the other in the whole value, so the second half of an
// escaped backslash is taken for the start of another escape.
func TestIRCEventTagEscapes(t *testing.T) {
	skip(t, "https://github.com/thoj/go-ircevent/issues/151: a message tag with an escaped backslash is decoded to other text")
	client, accepted := newClient(t)
	tag := make(chan string, 1)
	client.AddCallback("PRIVMSG", func(e *irc.Event) { tag <- e.Tags["path"] })
	require.NoError(t, client.Connect(client.Server))
	server := <-accepted
	defer server.Close()
	fmt.Fprint(server, `@path=C:\\src\\new :bot!b@host PRIVMSG #ci :built`+"\r\n")
	require.Equal(t, `C:\src\new`, <-tag)
}

func skip(t *testing.T, problem string) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in thoj/go-ircevent 6fe0dcc, " + problem)
	}
}

// newClient returns a client for a new server, and the connections to the server.
func newClient(t *testing.T) (*irc.Connection, <-chan net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	client := irc.IRC("nick", "user")
	client.Server = ln.Addr().String()
	client.Log = log.New(io.Discard, "", 0)
	return client, accepted
}
