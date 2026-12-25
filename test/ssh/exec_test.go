package ssh_test

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/appleboy/easyssh-proxy"
	"github.com/melbahja/goph/v2"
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
