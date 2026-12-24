package sshtest_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/sshtest"
	"github.com/amikai/testkit/wiretest"
)

// routerModes is a device with a password-protected mode and a mode above it.
func routerModes() []sshtest.Mode {
	return []sshtest.Mode{
		{Name: "exec", Prompt: "r1>", Next: map[string]string{"enable": "privileged"}},
		{Name: "privileged", Prompt: "r1#", Password: "s3cret", Next: map[string]string{
			"configure terminal": "config",
			"disable":            "exec",
		}},
		{Name: "config", Prompt: "r1(config)#", Next: map[string]string{"end": "privileged"}},
	}
}

// bubble runs f in a synctest bubble with a started server on an in-memory
// listener. configure, if not nil, runs before Start.
func bubble(t *testing.T, configure func(*sshtest.Server), f func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := sshtest.NewUnstartedServer()
		srv.Listener = ln
		if configure != nil {
			configure(srv)
		}
		srv.Start()
		t.Cleanup(srv.Close)
		f(t, srv, func() *ssh.Client {
			t.Helper()
			raw, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatalf("pipe dial: %v", err)
			}
			return handshake(t, srv, raw)
		})
	})
}

func handshake(t *testing.T, srv *sshtest.Server, raw net.Conn) *ssh.Client {
	t.Helper()
	sc, chans, reqs, err := ssh.NewClientConn(raw, srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		t.Fatalf("ssh handshake: %v", err)
	}
	conn := ssh.NewClient(sc, chans, reqs)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func dialTCP(t *testing.T, srv *sshtest.Server) *ssh.Client {
	t.Helper()
	conn, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// screen collects what the server sent.
type screen struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *screen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *screen) take() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.buf.Reset()
	return s.buf.String()
}

type shell struct {
	t      *testing.T
	conn   *ssh.Client
	sess   *ssh.Session
	in     io.WriteCloser
	screen screen
}

func openShell(t *testing.T, conn *ssh.Client) *shell {
	t.Helper()
	sess, err := conn.NewSession()
	if err != nil {
		t.Fatalf("ssh session: %v", err)
	}
	sh := &shell{t: t, conn: conn, sess: sess}
	sess.Stdout = &sh.screen
	if sh.in, err = sess.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestPty("xterm", 40, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("pty-req: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	return sh
}

func (sh *shell) send(text string) {
	sh.t.Helper()
	if _, err := io.WriteString(sh.in, text); err != nil {
		sh.t.Fatalf("send %q: %v", text, err)
	}
}

// want asserts exactly what the server sent since the last call. It works only
// in a synctest bubble, where it lets the server finish first.
func (sh *shell) want(want string) {
	sh.t.Helper()
	synctest.Wait()
	if got := sh.screen.take(); got != want {
		sh.t.Errorf("server sent %q, want %q", got, want)
	}
}

// play types input into a new shell, ends the input, and returns everything the
// server sent together with how the session ended.
func play(t *testing.T, conn *ssh.Client, input string) (string, error) {
	t.Helper()
	sh := openShell(t, conn)
	sh.send(input)
	// Close fails if the server already ended the session or cut the connection.
	// Wait reports how the session ended.
	_ = sh.in.Close()
	err := sh.sess.Wait()
	return sh.screen.take(), err
}

func waitForLine(t *testing.T, srv *sshtest.Server, line string) sshtest.Command {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd, err := srv.WaitForCommand(ctx, func(c sshtest.Command) bool { return c.Line == line })
	if err != nil {
		t.Fatalf("wait for %q: %v", line, err)
	}
	return cmd
}

func lines(srv *sshtest.Server) []string {
	var out []string
	for _, c := range srv.Commands() {
		out = append(out, c.Line)
	}
	return out
}

type recordingTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func (r *recordingTB) reported() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.errors
}
