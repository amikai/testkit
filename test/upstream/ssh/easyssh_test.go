package ssh_test

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/appleboy/easyssh-proxy"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func rawEasySSH(t *testing.T, addr string, key ssh.PublicKey) *easyssh.MakeConfig {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	return &easyssh.MakeConfig{
		User:        user,
		Password:    pass,
		Server:      host,
		Port:        port,
		Timeout:     5 * time.Second,
		Fingerprint: ssh.FingerprintSHA256(key),
	}
}

// Connect returns no client on failure, so only easyssh can close the
// connection.
func TestEasySSHClosesConnectionWhenSessionFails(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in appleboy/easyssh-proxy v1.5.4, not reported yet: Connect leaves the connection open when the session cannot be set up")
	}
	for _, tc := range []struct {
		name string
		pty  bool
		open func(ssh.NewChannel)
	}{
		{"session rejected", false, func(nc ssh.NewChannel) {
			_ = nc.Reject(ssh.ResourceShortage, "too many sessions")
		}},
		{"pty rejected", true, func(nc ssh.NewChannel) {
			_, reqs, err := nc.Accept()
			if err == nil {
				go ssh.DiscardRequests(reqs)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closed := make(chan struct{})
			addr, key := serveRawSSH(t, func(_ ssh.Conn, chans <-chan ssh.NewChannel) {
				defer close(closed)
				for nc := range chans {
					tc.open(nc)
				}
			})
			cfg := rawEasySSH(t, addr, key)
			cfg.RequestPty = tc.pty

			_, client, err := cfg.Connect()

			require.Error(t, err)
			require.Nil(t, client)
			select {
			case <-closed:
			case <-time.After(3 * time.Second):
				t.Fatal("connection still open 3s after Connect failed")
			}
		})
	}
}

func TestEasySSHTimeoutWithoutExitStatus(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/appleboy/easyssh-proxy/issues/105")
	}
	for _, tc := range []struct {
		name string
		exec func(ssh.Channel, *ssh.Request)
	}{
		{"exec request not answered", func(ssh.Channel, *ssh.Request) {}},
		{"EOF without exit status", func(ch ssh.Channel, req *ssh.Request) {
			_ = req.Reply(true, nil)
			_, _ = io.WriteString(ch, "Version 17.9\n")
			_ = ch.CloseWrite()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, key := newRawServer(t, func(ch ssh.Channel, reqs <-chan *ssh.Request) {
				for req := range reqs {
					if req.Type == "exec" {
						tc.exec(ch, req)
					}
				}
			})
			cfg := rawEasySSH(t, addr, key)

			errc := make(chan error, 1)
			go func() {
				defer close(errc)
				_, _, _, err := cfg.Run("show version", 300*time.Millisecond)
				errc <- err
			}()
			// The server drops the connection when the test ends, which unblocks
			// a Run that ignored its timeout.
			t.Cleanup(func() {
				for range errc {
				}
			})

			select {
			case err := <-errc:
				require.ErrorIs(t, err, context.DeadlineExceeded)
			case <-time.After(3 * time.Second):
				t.Fatal("Run with a 300ms timeout still blocked after 3s")
			}
		})
	}
}
