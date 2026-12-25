package ssh_test

import (
	"context"
	"crypto/ed25519"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const (
	user = "admin"
	pass = "admin"
)

// serveRawSSH serves one SSH connection that needs no authentication. sshtest
// always accepts sessions, answers exec requests and has no SFTP, so these tests
// need their own server.
func serveRawSSH(t *testing.T, serve func(ssh.Conn, <-chan ssh.NewChannel)) (addr string, key ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	done := make(chan struct{})
	t.Cleanup(func() {
		_ = l.Close()
		<-done
	})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// The test context ends before cleanups run, which unblocks serve.
		defer context.AfterFunc(t.Context(), func() { _ = c.Close() })()
		conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		serve(conn, chans)
	}()
	return l.Addr().String(), signer.PublicKey()
}

// newRawServer accepts every session and passes it to handle.
func newRawServer(t *testing.T, handle func(ssh.Channel, <-chan *ssh.Request)) (addr string, key ssh.PublicKey) {
	t.Helper()
	return serveRawSSH(t, func(_ ssh.Conn, chans <-chan ssh.NewChannel) {
		for nc := range chans {
			ch, chReqs, err := nc.Accept()
			if err != nil {
				return
			}
			handle(ch, chReqs)
		}
	})
}
