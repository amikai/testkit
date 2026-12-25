package ssh_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melbahja/goph/v2"
	"github.com/pkg/sftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func openRawGoph(t *testing.T, addr string, key ssh.PublicKey) *goph.Client {
	t.Helper()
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
	return c
}

// hangingExec accepts the command and never finishes it. closed is closed once
// the client closes the session.
func hangingExec(closed chan<- struct{}) func(ssh.Channel, <-chan *ssh.Request) {
	return func(_ ssh.Channel, reqs <-chan *ssh.Request) {
		defer close(closed)
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(req.Type == "exec", nil)
			}
		}
	}
}

// RunContext does not return its session, so only goph can close it.
func TestGophRunContextClosesSession(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in melbahja/goph v2.0.3, not reported yet: RunContext leaves the session open when its context ends")
	}
	closed := make(chan struct{})
	addr, key := newRawServer(t, hangingExec(closed))
	c := openRawGoph(t, addr, key)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	_, err := c.RunContext(ctx, "show version")

	require.ErrorIs(t, err, context.DeadlineExceeded)
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("session still open 3s after RunContext returned")
	}
}

// GoDoc of Cmd.Cancel: "Cancel is called when Context is done."
func TestGophStartContext(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in melbahja/goph v2.0.3, not reported yet: the context of a Cmd has no effect once Start returns")
	}
	closed := make(chan struct{})
	addr, key := newRawServer(t, hangingExec(closed))
	c := openRawGoph(t, addr, key)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd, err := c.CommandContext(ctx, "show version")
	require.NoError(t, err)
	canceled := make(chan struct{})
	cmd.Cancel = sync.OnceValue(func() error {
		close(canceled)
		return cmd.Close()
	})
	require.NoError(t, cmd.Start())

	cancel()

	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("Cancel not called 3s after the context ended")
	}
	require.Error(t, cmd.Wait())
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
		t.Skip("upstream bug: https://github.com/melbahja/goph/issues/82")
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
	c := openRawGoph(t, addr, key)
	local := filepath.Join(t.TempDir(), "startup-config")
	require.NoError(t, os.WriteFile(local, []byte("hostname sw1\n"), 0o600))

	err := c.Upload(local, "/startup-config")

	require.True(t, files.closed.Load(), "client did not close the remote file")
	assert.ErrorContains(t, err, "quota exceeded")
}
