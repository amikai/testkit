package ssh_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/appleboy/easyssh-proxy"
	"github.com/melbahja/goph/v2"
	"github.com/pkg/sftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/sshtest"
)

// newExecServer returns a server that knows "show version" and fails "reload"
// with exit status 3.
func newExecServer(t *testing.T) *sshtest.Server {
	t.Helper()
	srv := sshtest.NewServer(t)
	srv.SetUser(user, pass)
	srv.SetOutput("show version", "Cisco IOS XE Software\nVersion 17.9")
	srv.SetOutput("reload", "% Not permitted")
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		if e.Line == "reload" {
			e.ExitStatus = 3
		}
	})
	return srv
}

func assertExecCommand(t *testing.T, srv *sshtest.Server, line string) {
	t.Helper()
	cmds := srv.Commands()
	require.Len(t, cmds, 1)
	assert.Equal(t, line, cmds[0].Line)
	assert.Equal(t, user, cmds[0].User)
	assert.True(t, cmds[0].Exec)
}

func assertExitStatus(t *testing.T, err error, want int) {
	t.Helper()
	var exit *ssh.ExitError
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, want, exit.ExitStatus())
}

func dialGoph(t *testing.T, srv *sshtest.Server, opts ...goph.Option) (*goph.Client, error) {
	t.Helper()
	host, p, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)
	port, err := strconv.ParseUint(p, 10, 16)
	require.NoError(t, err)
	return goph.New(user, host, append([]goph.Option{
		goph.WithPort(uint(port)),
		goph.WithPassword(pass),
		goph.WithHostKeyCallback(ssh.FixedHostKey(srv.HostKey())),
		goph.WithTimeout(5 * time.Second),
	}, opts...)...)
}

func openGoph(t *testing.T, srv *sshtest.Server) *goph.Client {
	t.Helper()
	c, err := dialGoph(t, srv)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestGophRun(t *testing.T) {
	srv := newExecServer(t)

	out, err := openGoph(t, srv).Run("show version")

	require.NoError(t, err)
	assert.Equal(t, "Cisco IOS XE Software\r\nVersion 17.9", string(out))
	assertExecCommand(t, srv, "show version")
}

func TestGophExitStatus(t *testing.T) {
	srv := newExecServer(t)

	out, err := openGoph(t, srv).Run("reload")

	assertExitStatus(t, err, 3)
	assert.Equal(t, "% Not permitted", string(out))
	assertExecCommand(t, srv, "reload")
}

func TestGophWrongPassword(t *testing.T) {
	srv := newExecServer(t)

	_, err := dialGoph(t, srv, goph.WithConfig(func(c *ssh.ClientConfig) error {
		c.Auth = []ssh.AuthMethod{ssh.Password("wrong")}
		return nil
	}))

	require.ErrorContains(t, err, "unable to authenticate")
	assert.Empty(t, srv.Commands())
}

func TestGophHungCommandContext(t *testing.T) {
	srv := newExecServer(t)
	srv.SetOnCommand(func(e *sshtest.Exchange) { e.Drop() })
	c := openGoph(t, srv)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	_, err := c.RunContext(ctx, "show version")

	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func newEasySSH(t *testing.T, srv *sshtest.Server) *easyssh.MakeConfig {
	t.Helper()
	host, port, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)
	return &easyssh.MakeConfig{
		User:        user,
		Password:    pass,
		Server:      host,
		Port:        port,
		Timeout:     5 * time.Second,
		Fingerprint: ssh.FingerprintSHA256(srv.HostKey()),
	}
}

func TestEasySSHRun(t *testing.T) {
	srv := newExecServer(t)

	stdout, stderr, isTimeout, err := newEasySSH(t, srv).Run("show version", 5*time.Second)

	require.NoError(t, err)
	assert.True(t, isTimeout, "easyssh reports true when the command finished in time")
	// easyssh ends every line, the last one included, with "\n".
	assert.Equal(t, "Cisco IOS XE Software\r\nVersion 17.9\n", stdout)
	assert.Empty(t, stderr)
	assertExecCommand(t, srv, "show version")
}

func TestEasySSHExitStatus(t *testing.T) {
	srv := newExecServer(t)

	stdout, _, _, err := newEasySSH(t, srv).Run("reload", 5*time.Second)

	assertExitStatus(t, err, 3)
	assert.Equal(t, "% Not permitted\n", stdout)
	assertExecCommand(t, srv, "reload")
}

func TestEasySSHHungCommandTimesOut(t *testing.T) {
	srv := newExecServer(t)
	srv.SetOnCommand(func(e *sshtest.Exchange) { e.Drop() })

	_, _, finished, err := newEasySSH(t, srv).Run("show version", 300*time.Millisecond)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.False(t, finished)
}

func TestEasySSHFingerprintMismatch(t *testing.T) {
	srv := newExecServer(t)
	other := sshtest.NewServer(t)
	cfg := newEasySSH(t, srv)
	cfg.Fingerprint = ssh.FingerprintSHA256(other.HostKey())

	_, _, _, err := cfg.Run("show version", 5*time.Second)

	require.ErrorIs(t, err, easyssh.ErrFingerprintMismatch)
	assert.Empty(t, srv.Commands())
}

// newRawServer serves one SSH connection that needs no authentication and
// passes each session to handle. sshtest always answers exec requests and has
// no SFTP, so the tests below need their own server.
func newRawServer(t *testing.T, handle func(ssh.Channel, <-chan *ssh.Request)) (addr string, key ssh.PublicKey) {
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
		// The test context ends before cleanups run, which unblocks handle.
		defer context.AfterFunc(t.Context(), func() { _ = c.Close() })()
		_, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, chReqs, err := nc.Accept()
			if err != nil {
				return
			}
			handle(ch, chReqs)
		}
	}()
	return l.Addr().String(), signer.PublicKey()
}

func TestEasySSHTimeoutWithoutExitStatus(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug, not reported yet: easyssh-proxy v1.5.4 Run ignores its timeout while it waits for the exec reply or the exit status")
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
			host, port, err := net.SplitHostPort(addr)
			require.NoError(t, err)
			cfg := &easyssh.MakeConfig{
				User:        user,
				Password:    pass,
				Server:      host,
				Port:        port,
				Timeout:     5 * time.Second,
				Fingerprint: ssh.FingerprintSHA256(key),
			}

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

// failingCloseFiles accepts writes and fails the close, as a server does that
// finds out about a full disk or quota only when it flushes the file.
type failingCloseFiles struct {
	sftp.FileWriter
	closed atomic.Bool
}

type failingCloseFile struct {
	io.WriterAt
	closed *atomic.Bool
}

func (f *failingCloseFiles) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	w, err := f.FileWriter.Filewrite(r)
	if err != nil {
		return nil, err
	}
	return failingCloseFile{w, &f.closed}, nil
}

func (f failingCloseFile) Close() error {
	f.closed.Store(true)
	return errors.New("quota exceeded")
}

func TestGophUploadCloseError(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug, not reported yet: goph v2.0.3 Upload returns nil when closing the remote file fails")
	}
	handlers := sftp.InMemHandler()
	files := &failingCloseFiles{FileWriter: handlers.FilePut}
	handlers.FilePut = files
	addr, key := newRawServer(t, func(ch ssh.Channel, reqs <-chan *ssh.Request) {
		req, ok := <-reqs
		if !ok {
			return
		}
		_ = req.Reply(req.Type == "subsystem", nil)
		go ssh.DiscardRequests(reqs)
		srv := sftp.NewRequestServer(ch, handlers)
		_ = srv.Serve()
		_ = srv.Close()
	})
	host, p, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	port, err := strconv.ParseUint(p, 10, 16)
	require.NoError(t, err)
	c, err := goph.New(user, host,
		goph.WithPort(uint(port)),
		goph.WithPassword(pass),
		goph.WithHostKeyCallback(ssh.FixedHostKey(key)),
		goph.WithTimeout(5*time.Second),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	local := filepath.Join(t.TempDir(), "startup-config")
	require.NoError(t, os.WriteFile(local, []byte("hostname sw1\n"), 0o600))

	err = c.Upload(local, "/startup-config")

	require.True(t, files.closed.Load(), "client did not close the remote file")
	assert.ErrorContains(t, err, "quota exceeded")
}
