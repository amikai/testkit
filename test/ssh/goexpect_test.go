package ssh_test

import (
	"context"
	"regexp"
	"sync"
	"testing"
	"time"

	expect "github.com/google/goexpect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/sshtest"
)

type expectSession struct {
	exp    *expect.GExpect
	client *ssh.Client
	errCh  <-chan error

	waitOnce sync.Once
	waitErr  error
}

func (s *expectSession) wait() error {
	s.waitOnce.Do(func() {
		s.waitErr = <-s.errCh
	})
	return s.waitErr
}

func (s *expectSession) close() {
	_ = s.exp.Close()
	_ = s.client.Close()
	_ = s.wait()
}

func openGoExpect(t *testing.T, srv *sshtest.Server, opts ...expect.Option) *expectSession {
	t.Helper()
	srv.SetUser(user, pass)

	client, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig(user, pass))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	baseOpts := []expect.Option{
		expect.PartialMatch(true),
		expect.CheckDuration(20 * time.Millisecond),
		expect.SendTimeout(5 * time.Second),
	}
	exp, errCh, err := expect.SpawnSSH(client, 5*time.Second, append(baseOpts, opts...)...)
	require.NoError(t, err)

	sess := &expectSession{
		exp:    exp,
		client: client,
		errCh:  errCh,
	}
	t.Cleanup(sess.close)
	return sess
}

func TestGoExpectMultiModeSession(t *testing.T) {
	srv := sshtest.NewServer(t)
	srv.SetModes([]sshtest.Mode{
		{Name: "exec", Prompt: "r1>", Next: map[string]string{"enable": "privileged"}},
		{Name: "privileged", Prompt: "r1#", Password: enable, Next: map[string]string{
			"configure terminal": "config",
			"disable":            "exec",
		}},
		{Name: "config", Prompt: "r1(config)#", Next: map[string]string{"end": "privileged"}},
	})
	srv.SetOutput("show version", "Cisco IOS XE Software\nVersion 17.9")
	srv.SetOutput("hostname r1", "")

	sess := openGoExpect(t, srv)
	const timeout = 2 * time.Second

	execPrompt := regexp.MustCompile(`r1>`)
	privPrompt := regexp.MustCompile(`r1#`)
	cfgPrompt := regexp.MustCompile(`r1\(config\)#`)
	passPrompt := regexp.MustCompile(`Password: `)

	out, _, err := sess.exp.Expect(execPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "r1>", out)

	require.NoError(t, sess.exp.Send("enable\n"))
	out, _, err = sess.exp.Expect(passPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "enable\r\nPassword: ", out)

	require.NoError(t, sess.exp.Send("wrongpass\n"))
	out, _, err = sess.exp.Expect(execPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "\r\n% Bad secrets\r\nr1>", out)
	assert.NotContains(t, out, "wrongpass")

	require.NoError(t, sess.exp.Send("enable\n"))
	out, _, err = sess.exp.Expect(passPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "enable\r\nPassword: ", out)

	require.NoError(t, sess.exp.Send(enable+"\n"))
	out, _, err = sess.exp.Expect(privPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "\r\nr1#", out)
	assert.NotContains(t, out, enable)

	require.NoError(t, sess.exp.Send("show version\n"))
	out, _, err = sess.exp.Expect(privPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "show version\r\nCisco IOS XE Software\r\nVersion 17.9\r\nr1#", out)

	require.NoError(t, sess.exp.Send("configure terminal\n"))
	out, _, err = sess.exp.Expect(cfgPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "configure terminal\r\nr1(config)#", out)

	type waitResult struct {
		cmd sshtest.Command
		err error
	}
	waitCh := make(chan waitResult, 1)
	waitCtx, cancelWait := context.WithTimeout(t.Context(), timeout)
	defer cancelWait()
	go func() {
		cmd, err := srv.WaitForCommand(waitCtx, func(c sshtest.Command) bool {
			return c.Mode == "config" && c.Line == "hostname r1"
		})
		waitCh <- waitResult{cmd: cmd, err: err}
	}()

	require.NoError(t, sess.exp.Send("hostname r1\n"))
	out, _, err = sess.exp.Expect(cfgPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "hostname r1\r\nr1(config)#", out)

	res := <-waitCh
	require.NoError(t, res.err)
	assert.Equal(t, user, res.cmd.User)
	assert.Equal(t, "config", res.cmd.Mode)
	assert.Equal(t, "hostname r1", res.cmd.Line)
	assert.False(t, res.cmd.Exec)

	require.NoError(t, sess.exp.Send("end\n"))
	out, _, err = sess.exp.Expect(privPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "end\r\nr1#", out)

	endCmd, err := srv.WaitForCommand(waitCtx, func(c sshtest.Command) bool {
		return c.Line == "end"
	})
	require.NoError(t, err)
	assert.Equal(t, user, endCmd.User)
	assert.Equal(t, "config", endCmd.Mode)
	assert.Equal(t, "end", endCmd.Line)
	assert.False(t, endCmd.Exec)

	type recorded struct {
		user string
		mode string
		line string
		exec bool
	}
	var got []recorded
	for _, c := range srv.Commands() {
		got = append(got, recorded{user: c.User, mode: c.Mode, line: c.Line, exec: c.Exec})
	}
	assert.Equal(t, []recorded{
		{user, "exec", "enable", false},
		{user, "exec", "enable", false},
		{user, "privileged", "show version", false},
		{user, "privileged", "configure terminal", false},
		{user, "config", "hostname r1", false},
		{user, "config", "end", false},
	}, got)
}

func TestGoExpectEchoControl(t *testing.T) {
	privPrompt := regexp.MustCompile(`r1#`)
	const timeout = 2 * time.Second

	t.Run("default echo on", func(t *testing.T) {
		srv := sshtest.NewServer(t)
		srv.SetModes([]sshtest.Mode{{Name: "privileged", Prompt: "r1#"}})
		srv.SetOutput("show version", "Version 17.9")

		sess := openGoExpect(t, srv)
		_, _, err := sess.exp.Expect(privPrompt, timeout)
		require.NoError(t, err)

		require.NoError(t, sess.exp.Send("show version\n"))
		out, _, err := sess.exp.Expect(privPrompt, timeout)
		require.NoError(t, err)
		assert.Equal(t, "show version\r\nVersion 17.9\r\nr1#", out)
	})

	t.Run("echo disabled", func(t *testing.T) {
		srv := sshtest.NewServer(t)
		srv.SetModes([]sshtest.Mode{{Name: "privileged", Prompt: "r1#"}})
		srv.SetOutput("show version", "Version 17.9")
		srv.SetEcho(false)

		sess := openGoExpect(t, srv)
		_, _, err := sess.exp.Expect(privPrompt, timeout)
		require.NoError(t, err)

		require.NoError(t, sess.exp.Send("show version\n"))
		out, _, err := sess.exp.Expect(privPrompt, timeout)
		require.NoError(t, err)
		assert.Equal(t, "\r\nVersion 17.9\r\nr1#", out)
		assert.NotContains(t, out, "show version")
	})
}

func TestGoExpectSendChunks(t *testing.T) {
	srv := sshtest.NewServer(t)
	srv.SetModes([]sshtest.Mode{{Name: "privileged", Prompt: "r1#"}})
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		e.SendChunks(
			sshtest.Chunk{Data: "Cisco IOS XE "},
			sshtest.Chunk{Delay: 10 * time.Millisecond, Data: "Software\r\n"},
			sshtest.Chunk{Delay: 10 * time.Millisecond, Data: "Version 17.9\r\n"},
			sshtest.Chunk{Delay: 10 * time.Millisecond, Data: "r1#"},
		)
	})

	sess := openGoExpect(t, srv)
	privPrompt := regexp.MustCompile(`r1#`)
	const timeout = 2 * time.Second

	_, _, err := sess.exp.Expect(privPrompt, timeout)
	require.NoError(t, err)

	require.NoError(t, sess.exp.Send("show version\n"))
	out, _, err := sess.exp.Expect(privPrompt, timeout)
	require.NoError(t, err)
	assert.Equal(t, "show version\r\nCisco IOS XE Software\r\nVersion 17.9\r\nr1#", out)
}

func TestGoExpectDropTimesOut(t *testing.T) {
	srv := sshtest.NewServer(t)
	srv.SetModes([]sshtest.Mode{{Name: "privileged", Prompt: "r1#"}})
	srv.SetOnCommand(func(e *sshtest.Exchange) { e.Drop() })

	sess := openGoExpect(t, srv)
	privPrompt := regexp.MustCompile(`r1#`)

	_, _, err := sess.exp.Expect(privPrompt, 2*time.Second)
	require.NoError(t, err)

	require.NoError(t, sess.exp.Send("show version\n"))
	out, _, err := sess.exp.Expect(privPrompt, 200*time.Millisecond)
	var timeoutErr expect.TimeoutError
	require.ErrorAs(t, err, &timeoutErr)
	assert.NotContains(t, out, "r1#")

	cmds := srv.Commands()
	require.Len(t, cmds, 1)
	assert.Equal(t, "show version", cmds[0].Line)
}

func TestGoExpectConnectionCutMidOutput(t *testing.T) {
	srv := sshtest.NewServer(t)
	srv.SetModes([]sshtest.Mode{{Name: "privileged", Prompt: "r1#"}})
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		e.SendRaw([]byte("Cisco IOS XE Soft"))
		e.CloseConn = true
	})

	sess := openGoExpect(t, srv)
	privPrompt := regexp.MustCompile(`r1#`)

	_, _, err := sess.exp.Expect(privPrompt, 2*time.Second)
	require.NoError(t, err)

	require.NoError(t, sess.exp.Send("show version\n"))
	out, _, err := sess.exp.Expect(privPrompt, 2*time.Second)
	require.Error(t, err)
	var timeoutErr expect.TimeoutError
	assert.NotErrorAs(t, err, &timeoutErr)
	assert.NotContains(t, out, "r1#")

	waitErr := sess.wait()
	require.Error(t, waitErr)

	cmds := srv.Commands()
	require.Len(t, cmds, 1)
	assert.Equal(t, "show version", cmds[0].Line)
}
