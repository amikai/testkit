package sshtest

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"golang.org/x/crypto/ssh"
)

// Server is an in-process fake CLI device reached over SSH. Server looks up
// each command line verbatim rather than parsing vendor syntax, so tests
// control the exact command table.
//
// # Shell sessions and exec requests
//
// An interactive shell starts in the first mode passed to [Server.SetModes]
// (defaulting to a single "exec" mode with prompt "device#") and prints
// [Server.Banner] followed by the active prompt. CR, LF, and CRLF each end a
// line; all other bytes (including backspace) belong to the line without
// terminal editing, and interactive shell lines have no length cap. Trailing
// bytes without CR or LF when the client closes at EOF are echoed (when echo
// is enabled) and not executed. Typed bytes except enable passwords are echoed
// unless disabled via [Server.SetEcho]. An empty line reprints the prompt. A
// non-empty line prints the output from [Server.SetOutput], transitions to the
// mode in [Mode.Next], or both, and otherwise prints [Server.UnknownOutput].
// Advancing to a mode positioned later in [Server.SetModes] prompts once for
// its [Mode.Password].
//
// One-shot SSH exec requests run a single command without echo, prompts, or
// mode transitions and report [Exchange.ExitStatus] (default 0, including for
// unknown commands). Unlike interactive shells, an empty exec command ("")
// still invokes [Server.SetOnCommand], is recorded in [Server.Commands] with
// Line "", and answers with [Server.UnknownOutput] (default "% Unknown command")
// unless "" was registered with [Server.SetOutput]. Command abbreviations, tab
// completion, "--More--" paging,
// public-key or keyboard-interactive login, SFTP, SCP, port forwarding, and
// Telnet are out of scope; use [Server.SetOnCommand] for custom output,
// streaming chunks, or session drops.
//
// # testing/synctest
//
// [NewServer] and [Server.Start] with a nil [Server.Listener] bind real OS
// sockets and must not be used inside a [testing/synctest] bubble. Inside a
// bubble, construct a Server with [NewUnstartedServer], assign an in-memory
// listener from [github.com/amikai/antlion/wiretest] to [Server.Listener]
// before calling [Server.Start], and dial through the virtual network or
// listener DialContext method.
type Server struct {
	// Addr is the dialable address populated by [Server.Start].
	Addr string

	// Listener is an optional stream endpoint configured before [Server.Start].
	// If nil, [Server.Start] binds tcp4 127.0.0.1:0, falling back to tcp6
	// [::1]:0.
	Listener net.Listener

	// Banner is printed when a shell starts, before the first prompt. Set it
	// before [Server.Start].
	Banner string

	// UnknownOutput answers a line that was not given to [Server.SetOutput] and
	// starts no mode. Empty means "% Unknown command". Set it before
	// [Server.Start].
	UnknownOutput string

	t testing.TB

	mu        lock.Mutex
	started   bool
	closed    bool
	serveErr  error
	closeDone chan struct{} // closed when the first Close finishes
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	conns     map[net.Conn]struct{}
	hostKey   ssh.Signer

	modes         modeSet // replaced as a whole, so sessions can keep theirs
	banner        string
	unknownOutput string

	users   map[string]string
	outputs map[string]string
	noEcho  bool
	handler func(*Exchange)

	sessionSeq uint32
	commandSeq int
	commands   []Command
	commandGen uint64
	notify     chan struct{}
}

// Mode is one CLI mode, such as privileged exec or configuration.
type Mode struct {
	// Name identifies the mode in [Mode.Next], [Command], and [Exchange].
	Name string

	// Prompt is sent as is, so include any trailing space.
	Prompt string

	// Password, if set, is asked for when a session moves here from a mode that
	// comes earlier in the slice passed to [Server.SetModes]. Going back from a
	// later mode does not ask, as on real devices. The client gets one attempt.
	// A wrong password prints "% Bad secrets" and leaves the session in its
	// mode. Passwords are not echoed, recorded, or passed to the hook.
	Password string

	// Next maps a command line to the name of the mode it starts.
	Next map[string]string
}

type mode struct {
	Mode
	rank int
}

type modeSet struct {
	byName  map[string]*mode
	initial *mode
}

// Command is one command line the server received.
type Command struct {
	Seq        int    // 1-based, server-wide, in arrival order
	SessionID  uint32 // 1-based, one per started shell or exec request
	User       string // SSH user name
	Mode       string // mode the line was typed in, empty for exec
	Line       string // the line without its line ending
	Exec       bool   // sent as an exec request
	ReceivedAt time.Time
}

// NewServer starts a loopback [Server] bound to t, registers [Server.Close]
// with t.Cleanup, reports hook panics via t.Errorf, and logs failed handshakes
// via t.Logf. Do not call inside a [testing/synctest] bubble.
func NewServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Start()
	return s
}

// NewUnstartedServer returns a [Server] that is not yet listening. Configure its
// fields, then call [Server.Start].
//
// Errors are reported on t, and [Server.Close] is registered with t.Cleanup.
// Pass nil outside a test: errors then go to the [log] package and the caller
// must call Close.
func NewUnstartedServer(t testing.TB) *Server {
	s := &Server{}
	s.t = t
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Start generates an ephemeral Ed25519 host key and begins accepting SSH
// connections. Start panics if the server is already started or closed.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		panic("sshtest: Server already started")
	}
	if s.closed {
		panic("sshtest: Server already closed")
	}
	if s.modes.initial == nil {
		s.modes = newModeSet(nil)
	}
	s.banner = s.Banner
	s.unknownOutput = cmp.Or(s.UnknownOutput, "% Unknown command")

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("sshtest: generate host key: %v", err))
	}
	s.hostKey, err = ssh.NewSignerFromSigner(priv)
	if err != nil {
		panic(fmt.Sprintf("sshtest: host key signer: %v", err))
	}

	if s.Listener == nil {
		s.Listener = nettest.ListenLoopbackTCP("sshtest")
	}
	s.Addr = nettest.DialableAddr(s.Listener.Addr())
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.conns = make(map[net.Conn]struct{})
	s.started = true
	ln := s.Listener
	s.wg.Go(func() { s.serve(ln) })
}

func newModeSet(modes []Mode) modeSet {
	if len(modes) == 0 {
		modes = []Mode{{Name: "exec", Prompt: "device#"}}
	}
	byName := make(map[string]*mode, len(modes))
	for i, m := range modes {
		if m.Name == "" {
			panic(fmt.Sprintf("sshtest: SetModes: modes[%d] has no Name", i))
		}
		if m.Prompt == "" {
			panic(fmt.Sprintf("sshtest: mode %q has no Prompt", m.Name))
		}
		if byName[m.Name] != nil {
			panic(fmt.Sprintf("sshtest: duplicate mode %q", m.Name))
		}
		m.Next = maps.Clone(m.Next)
		byName[m.Name] = &mode{Mode: m, rank: i}
	}
	for _, m := range byName {
		for line, name := range m.Next {
			if byName[name] == nil {
				panic(fmt.Sprintf("sshtest: mode %q: Next[%q] names unknown mode %q", m.Name, line, name))
			}
		}
	}
	return modeSet{byName: byName, initial: byName[modes[0].Name]}
}

// Close stops accepting connections, closes every connection, interrupts
// delays, wakes [Server.WaitForCommand] callers, and waits for all server
// goroutines to exit. Close is idempotent.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		done := s.closeDone
		s.mu.Unlock()
		<-done
		return
	}
	s.closed = true
	s.closeDone = make(chan struct{})
	defer close(s.closeDone)
	if s.cancel != nil {
		s.cancel()
	}
	s.broadcastLocked()
	conns := slices.Collect(maps.Keys(s.conns))
	started := s.started
	s.mu.Unlock()

	if !started {
		if s.Listener != nil {
			_ = s.Listener.Close()
		}
		return
	}
	_ = s.Listener.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
}

// HostKey returns the server's SSH host public key. It panics before
// [Server.Start].
func (s *Server) HostKey() ssh.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hostKey == nil {
		panic("sshtest: HostKey called before Start")
	}
	return s.hostKey.PublicKey()
}

// ClientConfig returns an [ssh.ClientConfig] that authenticates with user and
// password and accepts only this server's host key. It panics before
// [Server.Start].
func (s *Server) ClientConfig(user, password string) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.FixedHostKey(s.HostKey()),
	}
}

// SetUser registers or replaces an SSH password login. While no user is
// registered the server accepts any client without authentication. Panics if
// user is empty.
func (s *Server) SetUser(user, password string) {
	if user == "" {
		panic("sshtest: SetUser user must not be empty")
	}
	s.mu.Lock()
	if s.users == nil {
		s.users = make(map[string]string)
	}
	s.users[user] = password
	s.mu.Unlock()
}

// SetModes sets the CLI modes from least to most privileged for shells started
// later. The order decides when a [Mode.Password] is asked for; shells start in
// modes[0], so its Password is never asked for. Empty resets to one mode named
// "exec" with the prompt "device#". Open shells keep the modes they started
// with. SetModes copies modes and panics if any mode has an empty or duplicate
// name, an empty prompt, or a [Mode.Next] that names an unknown mode.
func (s *Server) SetModes(modes []Mode) {
	set := newModeSet(modes)
	s.mu.Lock()
	s.modes = set
	s.mu.Unlock()
}

// SetOutput sets what line prints, in every mode and for exec requests. The
// line must match exactly. Empty output makes line a known command that prints
// nothing. "\n" in output is sent as "\r\n", and a shell adds a missing final
// newline before the prompt.
func (s *Server) SetOutput(line, output string) {
	s.mu.Lock()
	if s.outputs == nil {
		s.outputs = make(map[string]string)
	}
	s.outputs[line] = output
	s.mu.Unlock()
}

// SetEcho turns the echo of typed bytes in shells on or off. It is on by
// default. Without echo a line ending still prints "\r\n", which keeps the next
// prompt on its own line.
func (s *Server) SetEcho(on bool) {
	s.mu.Lock()
	s.noEcho = !on
	s.mu.Unlock()
}

// SetOnCommand installs h, which sees every command before its reply is sent and
// can change that reply. Passwords and empty shell lines skip it. Pass nil to
// remove the hook. See [Exchange] for the contract.
func (s *Server) SetOnCommand(h func(*Exchange)) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

// Commands returns every command recorded since [Server.Start] or the last
// [Server.ResetCommands]. A command is recorded after its hook ran and before
// [Exchange.Delay] and the reply, so a test can wait for a command and act while
// its reply is still delayed. Lines the client sent before it disconnected are
// recorded too, unless [Exchange.CloseConn] or an interrupted delay ended the
// session first. Nothing is recorded after [Server.Close] begins.
func (s *Server) Commands() []Command {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.commands)
}

// ResetCommands clears recorded commands while keeping [Command.Seq]
// monotonically increasing. Active [Server.WaitForCommand] callers are woken,
// reset their cursor, and continue waiting for subsequent matching commands
// (ResetCommands does not cause WaitForCommand to return an error).
func (s *Server) ResetCommands() {
	s.mu.Lock()
	s.commands = nil
	s.commandGen++
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitForCommand blocks until a recorded command satisfies match and returns
// it, or returns an error wrapping ctx.Err() or [net.ErrClosed]. Commands
// already recorded are checked first. Calling [Server.ResetCommands]
// concurrently with WaitForCommand may still return a command snapshotted before
// the reset; call it before starting the next WaitForCommand to separate test
// phases. Panics if match is nil.
func (s *Server) WaitForCommand(ctx context.Context, match func(Command) bool) (Command, error) {
	if match == nil {
		panic("sshtest: WaitForCommand match is nil")
	}
	next := 0
	var ctxErr error
	var gen uint64
	for {
		s.mu.Lock()
		if s.commandGen != gen {
			gen = s.commandGen
			next = 0
		}
		// Recorded elements never change, so reading them without mu is safe.
		batch := s.commands[next:]
		next = len(s.commands)
		closed := s.closed
		serveErr := s.serveErr
		ch := s.waitChanLocked()
		s.mu.Unlock()

		for _, c := range batch {
			if match(c) {
				return c, nil
			}
		}
		if ctxErr != nil {
			return Command{}, fmt.Errorf("sshtest: WaitForCommand: %w", ctxErr)
		}
		if closed {
			return Command{}, fmt.Errorf("sshtest: WaitForCommand: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return Command{}, fmt.Errorf("sshtest: WaitForCommand: %w", serveErr)
		}
		select {
		case <-ch:
		case <-ctx.Done():
			ctxErr = ctx.Err()
		}
	}
}

func (s *Server) broadcastLocked() {
	if s.notify != nil {
		close(s.notify)
	}
	s.notify = make(chan struct{})
}

func (s *Server) waitChanLocked() <-chan struct{} {
	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	return s.notify
}

func (s *Server) serve(ln net.Listener) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			if s.ctx.Err() == nil {
				s.mu.Lock()
				closed := s.closed
				if !closed && s.serveErr == nil {
					s.serveErr = err
					s.broadcastLocked()
				}
				s.mu.Unlock()
				if !closed && !errors.Is(err, net.ErrClosed) {
					s.reportError("sshtest: accept loop exited: %v", err)
				}
			}
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = raw.Close()
			return
		}
		s.conns[raw] = struct{}{}
		s.mu.Unlock()
		s.wg.Go(func() {
			defer func() {
				_ = raw.Close()
				s.mu.Lock()
				delete(s.conns, raw)
				s.mu.Unlock()
			}()
			s.serveConn(raw)
		})
	}
}

// sshConfig returns callbacks that read the users when the client logs in, so a
// [Server.SetUser] during the handshake already counts.
func (s *Server) sshConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if len(s.users) == 0 {
				return nil, nil
			}
			return nil, fmt.Errorf("sshtest: password required for %q", meta.User())
		},
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			want, ok := s.users[meta.User()]
			// Clients such as paramiko skip "none" and send a password at once;
			// with no users registered, accept it like any other client.
			if len(s.users) == 0 || (ok && want == string(password)) {
				return nil, nil
			}
			return nil, fmt.Errorf("sshtest: password rejected for %q", meta.User())
		},
	}
	cfg.AddHostKey(s.hostKey)
	return cfg
}

func (s *Server) logf(format string, args ...any) {
	if s.t != nil {
		s.t.Logf(format, args...)
	}
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
