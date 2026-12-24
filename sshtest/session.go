package sshtest

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func (s *Server) serveConn(c net.Conn) {
	sconn, chans, reqs, err := ssh.NewServerConn(c, s.sshConfig())
	if err != nil {
		s.logf("sshtest: SSH handshake from %v failed: %v", c.RemoteAddr(), err)
		return
	}
	defer sconn.Close()
	s.wg.Go(func() { ssh.DiscardRequests(reqs) })
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		s.wg.Go(func() {
			defer ch.Close()
			s.serveChannel(sconn, ch, chReqs)
		})
	}
}

// serveChannel answers requests until a shell or exec request starts the
// channel's one program (RFC 4254 §6.5), then runs that program.
func (s *Server) serveChannel(conn ssh.Conn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	for req := range reqs {
		var exec struct{ Line string }
		switch req.Type {
		case "pty-req", "env":
			_ = req.Reply(true, nil)
			continue
		case "shell":
		case "exec":
			if ssh.Unmarshal(req.Payload, &exec) != nil {
				_ = req.Reply(false, nil)
				continue
			}
		default:
			_ = req.Reply(false, nil)
			continue
		}

		// The client may call SetModes as soon as it sees the reply, so the
		// session takes its modes first.
		ctx, cancel := context.WithCancel(s.ctx)
		s.mu.Lock()
		s.sessionSeq++
		se := &session{srv: s, id: s.sessionSeq, conn: conn, ch: ch, ctx: ctx, modes: s.modes}
		s.mu.Unlock()
		_ = req.Reply(true, nil)

		// reqs closes once the channel is fully closed or the connection
		// drops, which ends the session even mid-delay. A client that only
		// half-closes its side still gets its replies.
		s.wg.Go(func() {
			for r := range reqs {
				_ = r.Reply(r.Type == "window-change", nil)
			}
			cancel()
		})
		if req.Type == "exec" {
			se.runExec(exec.Line)
		} else {
			se.runShell()
		}
		return
	}
}

// session is one running shell or exec request. Its goroutine is the only
// writer on ch and the only user of the shell state, so neither needs a lock.
type session struct {
	srv  *Server
	id   uint32
	conn ssh.Conn
	ch   ssh.Channel
	ctx  context.Context // cancelled by Server.Close or the channel closing

	modes   modeSet
	mode    *mode // current mode, nil for exec
	pending *mode // mode whose password the next line answers, or nil
	line    []byte
	echoed  int  // how much of line is already echoed
	afterCR bool // the previous byte was CR, so an LF belongs to it
}

// runShell reads lines until the client ends its input. Write errors are
// ignored: a client that disconnects right after a command must still have that
// command recorded, so only the read side ends the session.
func (se *session) runShell() {
	se.mode = se.modes.initial
	se.write(shellText(se.srv.banner) + se.mode.Prompt)
	r := bufio.NewReader(se.ch)
	for {
		if r.Buffered() == 0 {
			se.echo("")
		}
		b, err := r.ReadByte()
		if errors.Is(err, io.EOF) {
			se.exit(0)
			return
		}
		if err != nil {
			// A failed SSH window update, reported along with data. The channel
			// may hold more of what the client sent, and ends with io.EOF.
			continue
		}
		// afterCR outlives the read, the line, and a password prompt, so the
		// LF of "enable\r\n" is never taken for an empty password.
		if se.afterCR && b == '\n' {
			se.afterCR = false
			continue
		}
		se.afterCR = b == '\r'
		if b != '\r' && b != '\n' {
			se.line = append(se.line, b)
			continue
		}
		se.echo("\r\n")
		line := string(se.line)
		se.line, se.echoed = se.line[:0], 0
		if !se.handleLine(line) {
			return
		}
	}
}

// echo sends the part of the line not echoed yet, if it may be shown, and end.
func (se *session) echo(end string) {
	se.srv.mu.Lock()
	hidden := se.srv.noEcho || se.pending != nil
	se.srv.mu.Unlock()
	typed := se.line[se.echoed:]
	se.echoed = len(se.line)
	if hidden {
		typed = nil
	}
	se.write(string(typed) + end)
}

// handleLine answers one shell line and reports whether the session goes on.
func (se *session) handleLine(line string) bool {
	if next := se.pending; next != nil {
		se.pending = nil
		if line == next.Password {
			se.mode = next
			se.write(se.mode.Prompt)
		} else {
			se.write("% Bad secrets\r\n" + se.mode.Prompt)
		}
		return true
	}
	if line == "" {
		se.write(se.mode.Prompt)
		return true
	}

	e := se.runCommand(line)
	if e == nil {
		return false
	}
	next := se.mode
	if e.NextMode != "" {
		if m := se.modes.byName[e.NextMode]; m != nil {
			next = m
		} else {
			se.srv.reportError("sshtest: command %q: unknown NextMode %q", line, e.NextMode)
		}
	}
	prompt := next.Prompt
	if next.rank > se.mode.rank && next.Password != "" {
		se.pending = next
		prompt = "Password: "
	} else {
		se.mode = next
	}
	return se.reply(e, shellText(e.Output)+prompt)
}

func (se *session) runExec(line string) {
	e := se.runCommand(line)
	if e == nil || !se.reply(e, crlf(e.Output)) {
		return
	}
	if e.action == actDrop {
		<-se.ctx.Done()
		return
	}
	se.exit(e.ExitStatus)
}

// runCommand looks up line, runs the hook, and records the command. It returns
// nil if the server is closed. A hook that panics or calls runtime.Goexit ends
// the session, but its command is still recorded.
func (se *session) runCommand(line string) (e *Exchange) {
	s := se.srv
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.commandSeq++
	cmd := Command{
		Seq:        s.commandSeq,
		SessionID:  se.id,
		User:       se.conn.User(),
		Line:       line,
		Exec:       se.mode == nil,
		ReceivedAt: time.Now(),
	}
	next := ""
	if se.mode != nil {
		cmd.Mode = se.mode.Name
		next = se.mode.Next[line]
	}
	output, known := s.outputs[line]
	if !known && next == "" {
		output = s.unknownOutput
	}
	h := s.handler
	s.mu.Unlock()

	// Deferred because after runtime.Goexit nothing else runs.
	defer s.record(cmd)
	x := &Exchange{Command: cmd, Output: output, NextMode: next}
	if h != nil {
		defer func() {
			if v := recover(); v != nil {
				s.reportError("sshtest: panic in command hook: %v", v)
			} else if e == nil {
				s.reportError("sshtest: command hook exited via runtime.Goexit")
			}
		}()
		h(x)
	}
	return x
}

func (s *Server) record(cmd Command) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.commands = append(s.commands, cmd)
	s.broadcastLocked()
}

// reply sends text, or what the hook chose instead, and reports whether the
// session goes on.
func (se *session) reply(e *Exchange, text string) bool {
	if !se.sleep(e.Delay) {
		return false
	}
	switch e.action {
	case actReply:
		se.write(text)
	case actChunks:
		for _, c := range e.chunks {
			if !se.sleep(c.Delay) {
				return false
			}
			se.write(c.Data)
		}
	case actDrop:
	}
	if e.CloseConn {
		_ = se.conn.Close()
		return false
	}
	return true
}

func (se *session) write(text string) {
	_, _ = io.WriteString(se.ch, text)
}

// exit reports the exit status (RFC 4254 §6.10). The caller closes the channel.
func (se *session) exit(status uint32) {
	_, _ = se.ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
}

// sleep waits for d and reports false if the session ended first. Without a
// delay it reports true even then, because lines received before the client left
// still have to be handled.
func (se *session) sleep(d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-se.ctx.Done():
		return false
	}
}

// crlf converts "\n" to "\r\n" and keeps an existing "\r\n".
func crlf(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
}

// shellText is text as a shell prints it: whatever follows starts a new line.
func shellText(text string) string {
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return crlf(text)
}
