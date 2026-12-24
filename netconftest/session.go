package netconftest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func (s *Server) serveConn(c net.Conn) {
	sconn, chans, reqs, err := ssh.NewServerConn(c, s.sshConfig())
	if err != nil {
		s.logf("netconftest: SSH handshake from %v failed: %v", c.RemoteAddr(), err)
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
			s.serveChannel(sconn, ch, chReqs, sconn.User(), c.RemoteAddr().String())
		})
	}
}

// serveChannel waits for the "netconf" subsystem request (RFC 6242 §3) and
// runs one NETCONF session on the channel. Every other request is refused.
func (s *Server) serveChannel(conn io.Closer, ch ssh.Channel, reqs <-chan *ssh.Request, user, remote string) {
	for req := range reqs {
		if req.Type == "subsystem" && subsystemName(req.Payload) == "netconf" {
			_ = req.Reply(true, nil)
			// reqs closes once the channel is fully closed or the connection
			// drops, which ends the session even mid-delay. A client that
			// only half-closes its side still gets its replies.
			ctx, cancel := context.WithCancel(s.ctx)
			s.wg.Go(func() {
				for r := range reqs {
					_ = r.Reply(false, nil)
				}
				cancel()
			})
			if s.runSession(ctx, cancel, conn, ch, user, remote) {
				// RFC 4254 §6.10: report a clean exit, which clients such as
				// OpenSSH turn into their own exit status.
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			}
			return
		}
		_ = req.Reply(false, nil)
	}
}

func subsystemName(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(payload)
	if uint64(n) != uint64(len(payload)-4) {
		return ""
	}
	return string(payload[4:])
}

type session struct {
	srv  *Server
	id   uint32
	conn io.Closer
	ch   ssh.Channel
	fr   *framer

	// ctx is cancelled by kill-session, Server.Close, or the channel
	// closing. It aborts delays and keeps a dead session from changing state.
	ctx    context.Context
	cancel context.CancelFunc

	// wmu serializes writes using a bubble-local 1-buffered channel so
	// contention while a peer write sleeps on a virtual timer remains durably
	// blocking under testing/synctest. Take it before srv.mu, never after.
	wmu chanMutex

	subscribed bool     // guarded by srv.mu
	notifQ     [][]byte // guarded by srv.mu; drained by deliverNotifications
	notifWake  chan struct{}
}

type chanMutex chan struct{}

func (m chanMutex) Lock() {
	m <- struct{}{}
}

func (m chanMutex) Unlock() {
	<-m
}

func (se *session) write(msg []byte) error {
	se.wmu.Lock()
	defer se.wmu.Unlock()
	return se.writeLocked(msg)
}

// writeLocked frames and writes msg; wmu must be held.
func (se *session) writeLocked(msg []byte) error {
	err := se.fr.writeMsg(msg)
	if errors.Is(err, errUnframable) {
		se.srv.reportError("netconftest: session %d: %v", se.id, err)
	} else if err != nil && se.conn != nil && !errors.Is(err, io.EOF) {
		_ = se.conn.Close()
	}
	return err
}

// runSession serves one NETCONF session and reports whether it ended cleanly,
// through close-session or the client closing its side.
func (s *Server) runSession(ctx context.Context, cancel context.CancelFunc, conn io.Closer, ch ssh.Channel, user, remote string) (clean bool) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	s.sessionSeq++
	se := &session{
		srv: s, id: s.sessionSeq,
		conn: conn, ch: ch, fr: newFramer(ch, ch), ctx: ctx, cancel: cancel,
		wmu:       make(chanMutex, 1),
		notifWake: make(chan struct{}, 1),
	}
	s.live[se.id] = se
	caps := s.caps
	s.mu.Unlock()
	defer s.endSession(se)

	if err := se.write(serverHello(caps, se.id)); err != nil {
		return false
	}
	raw, err := se.fr.readMsg()
	if se.ctx.Err() != nil {
		return false // ended by kill-session or Close, possibly mid-hello
	}
	if err != nil {
		s.logf("netconftest: session %d: read client hello: %v", se.id, err)
		return false
	}
	clientCaps, err := parseClientHello(raw)
	if err != nil {
		s.logf("netconftest: session %d: %v", se.id, err)
		return false
	}
	switch {
	case hasBase(caps, CapBase11) && hasBase(clientCaps, CapBase11):
		se.fr.chunked = true
	case hasBase(caps, CapBase10) && hasBase(clientCaps, CapBase10):
	default:
		s.logf("netconftest: session %d: no common base capability in client hello %q", se.id, clientCaps)
		return false
	}

	s.mu.Lock()
	// A session killed before its hello finished never becomes visible.
	if se.ctx.Err() != nil {
		s.mu.Unlock()
		return false
	}
	s.sessions = append(s.sessions, Session{
		ID: se.id, User: user, RemoteAddr: remote,
		Capabilities: clientCaps, Chunked: se.fr.chunked,
	})
	s.mu.Unlock()
	s.wg.Go(se.deliverNotifications)

	for {
		raw, err := se.fr.readMsg()
		// Whatever was read, a session that kill-session or Close ended stops
		// quietly: buffered messages are not served, and a frame cut short by
		// the shutdown is not a protocol error.
		if se.ctx.Err() != nil {
			return false
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return true
			}
			s.logf("netconftest: session %d: %v", se.id, err)
			return false
		}
		switch se.handleMessage(raw) {
		case sessionClosed:
			return true
		case sessionAborted:
			return false
		}
	}
}

// hasBase reports whether caps holds the base protocol URI, ignoring any
// parameters after '?' (RFC 6241 §8.1).
func hasBase(caps []string, base string) bool {
	for _, c := range caps {
		if uri, _, _ := strings.Cut(c, "?"); uri == base {
			return true
		}
	}
	return false
}

// endSession drops the session and releases its locks (RFC 6241 §7.5).
func (s *Server) endSession(se *session) {
	s.mu.Lock()
	se.teardownLocked()
	s.mu.Unlock()
}

// teardownLocked ends the session's participation in server state: it
// cancels the session, drops its subscription and queue, removes it from the
// live set, and releases its locks, discarding uncommitted candidate changes.
// It is idempotent, so every way a session ends can call it as soon as the
// end is decided.
func (se *session) teardownLocked() {
	se.cancel()
	se.subscribed = false
	se.notifQ = nil
	delete(se.srv.live, se.id)
	se.srv.releaseLocksLocked(se.id)
	if cc := se.srv.confirmed; cc != nil && cc.sessionID == se.id {
		if cc.hasPersist {
			cc.sessionID = 0
		} else {
			se.srv.rollbackConfirmedLocked()
		}
	}
}

func (s *Server) releaseLocksLocked(id uint32) {
	for ds, owner := range s.locks {
		if owner == id {
			s.unlockLocked(ds)
		}
	}
}

// unlockLocked releases the lock on ds. Releasing the candidate lock, by
// unlock or by the session ending, discards uncommitted changes (RFC 6241
// §8.3.5.2).
func (s *Server) unlockLocked(ds Datastore) {
	delete(s.locks, ds)
	if ds == Candidate {
		s.candidate = nil
	}
}

type sessionState uint8

const (
	sessionOpen    sessionState = iota
	sessionClosed               // close-session answered
	sessionAborted              // fault, write error, or server shutdown
)

// handleMessage answers one message and reports what happens to the session.
func (se *session) handleMessage(raw []byte) sessionState {
	s := se.srv
	p, err := parseRPC(raw)
	if err != nil {
		return se.handleParseError(err)
	}

	s.mu.Lock()
	if se.ctx.Err() != nil {
		s.mu.Unlock()
		return sessionAborted
	}
	s.rpcSeq++
	rec := RPC{
		Seq:        s.rpcSeq,
		SessionID:  se.id,
		MessageID:  p.messageID,
		Operation:  p.op.Local,
		Namespace:  p.op.Space,
		Body:       p.body,
		Message:    raw,
		ReceivedAt: time.Now(),
	}
	h := s.handler
	s.mu.Unlock()
	return se.respond(p, rec, h)
}

func (se *session) handleParseError(err error) sessionState {
	s := se.srv
	var pe *rpcParseError
	if !errors.As(err, &pe) {
		pe = malformed("%v", err)
	}
	se.wmu.Lock()
	defer se.wmu.Unlock()
	s.mu.Lock()
	if se.ctx.Err() != nil {
		s.mu.Unlock()
		return sessionAborted
	}
	s.mu.Unlock()
	s.logf("netconftest: session %d: %v", se.id, pe)
	if pe.rpcErr.Tag == ErrorTagMalformedMessage && !se.fr.chunked {
		// RFC 6241 Appendix A: malformed-message is new in base:1.1 and
		// must not be sent to base:1.0 clients, so end the session.
		return sessionAborted
	}
	if se.writeLocked(errorReply(pe.rpcErr).render(pe.env)) != nil {
		return sessionAborted
	}
	return sessionOpen
}

// respond runs the handler, the delay, and the reply for one request. The
// liveness check, the built-in state change, and recording rec happen in one
// srv.mu critical section, so an RPC is in Server.RPCs exactly when its
// effect was applied, and before its reply is written. Requests interrupted
// by kill-session, disconnect, or Close change nothing and are not recorded.
func (se *session) respond(p *parsedRPC, rec RPC, h func(*Request)) sessionState {
	s := se.srv
	// A protocol-level refusal skips the handler but is still recorded.
	refused := se.interleaveCheck(p)
	req := &Request{RPC: cloneRPC(rec)}
	if refused == nil {
		if h != nil && !se.runHandler(h, req) {
			se.abortWith(rec, nil)
			return sessionAborted
		}
		if !se.sleep(req.Delay) {
			return sessionAborted
		}
		switch req.action {
		case actDisconnect:
			se.abortWith(rec, nil)
			return sessionAborted
		case actRaw:
			se.abortWith(rec, req.raw)
			return sessionAborted
		}
	}

	// wmu is held from the state change to the end of the reply, so a
	// notification can neither precede the <ok/> of create-subscription nor
	// follow the <ok/> of close-session.
	se.wmu.Lock()
	defer se.wmu.Unlock()
	s.mu.Lock()
	if se.ctx.Err() != nil {
		s.mu.Unlock()
		return sessionAborted
	}
	rep, effect := req.reply, effectNone
	switch {
	case refused != nil:
		rep = errorReply(*refused)
	case req.action == actDefault:
		rep, effect = se.builtinLocked(p)
	}
	switch effect {
	case effectSubscribe:
		se.subscribed = true
	case effectClose:
		// RFC 6241 §7.8: the session is gone once close-session takes effect,
		// so its locks are released before the RPC becomes visible.
		se.teardownLocked()
	}
	s.recordLocked(rec)
	s.mu.Unlock()
	if err := se.writeLocked(rep.render(p.env)); err != nil {
		return sessionAborted
	}
	if effect == effectClose {
		return sessionClosed
	}
	return sessionOpen
}

// interleaveCheck refuses RPCs other than close-session on a subscribed
// session when :interleave is not advertised (RFC 5277 §2.1, §6).
func (se *session) interleaveCheck(p *parsedRPC) *RPCError {
	s := se.srv
	s.mu.Lock()
	defer s.mu.Unlock()
	if !se.subscribed || slices.Contains(s.caps, CapInterleave) ||
		(p.op.Space == baseNS && p.op.Local == "close-session") {
		return nil
	}
	return &RPCError{
		Type: ErrorTypeProtocol, Tag: ErrorTagResourceDenied,
		Message: "a subscription is active and :interleave is not supported",
	}
}

// runHandler invokes h on the session goroutine, reporting panics and
// runtime.Goexit and ending the session on failure.
func (se *session) runHandler(h func(*Request), req *Request) (ok bool) {
	normalReturn := false
	defer func() {
		if v := recover(); v != nil {
			se.srv.reportError("netconftest: panic in RPC handler: %v", v)
			ok = false
		} else if !normalReturn {
			se.srv.reportError("netconftest: RPC handler exited via runtime.Goexit")
			ok = false
		}
	}()
	h(req)
	normalReturn = true
	return true
}

// abortWith ends the session after a handler failure, Disconnect, or
// SendRaw. It records rec and tears the session down in one srv.mu step, so
// the RPC becomes visible only with its locks already released.
func (se *session) abortWith(rec RPC, raw []byte) {
	s := se.srv
	s.mu.Lock()
	alive := se.ctx.Err() == nil
	if alive {
		s.recordLocked(rec)
	}
	se.teardownLocked()
	s.mu.Unlock()
	if raw == nil {
		// Close without waiting for wmu: a notification writer stalled on a
		// full SSH window holds it, and closing the channel releases it.
		_ = se.ch.Close()
		return
	}
	if alive {
		// After teardown no notification can be written, so taking wmu here
		// only waits for one already in flight; raw is the last thing sent.
		se.wmu.Lock()
		_, _ = se.ch.Write(raw)
		se.wmu.Unlock()
	}
}

func (s *Server) recordLocked(rec RPC) {
	s.rpcs = append(s.rpcs, rec)
	s.broadcastLocked()
}

// queueNotificationLocked queues msg if the session is subscribed and alive.
func (se *session) queueNotificationLocked(msg []byte) bool {
	if !se.subscribed || se.ctx.Err() != nil {
		return false
	}
	se.notifQ = append(se.notifQ, msg)
	select {
	case se.notifWake <- struct{}{}:
	default:
	}
	return true
}

// deliverNotifications writes queued notifications until the session ends,
// so a client that stops reading stalls only its own session.
func (se *session) deliverNotifications() {
	s := se.srv
	for {
		select {
		case <-se.notifWake:
		case <-se.ctx.Done():
			return
		}
		for {
			se.wmu.Lock()
			s.mu.Lock()
			if len(se.notifQ) == 0 || !se.subscribed || se.ctx.Err() != nil {
				s.mu.Unlock()
				se.wmu.Unlock()
				break
			}
			msg := se.notifQ[0]
			se.notifQ[0] = nil
			se.notifQ = se.notifQ[1:]
			if len(se.notifQ) == 0 {
				se.notifQ = nil
			}
			s.mu.Unlock()
			err := se.writeLocked(msg)
			se.wmu.Unlock()
			if errors.Is(err, errUnframable) {
				continue // reported by writeLocked; drop only this notification
			}
			if err != nil {
				s.mu.Lock()
				se.teardownLocked()
				s.mu.Unlock()
				_ = se.ch.Close()
				return
			}
		}
	}
}

// sleep waits for d and reports false if the session ended first.
func (se *session) sleep(d time.Duration) bool {
	if d <= 0 {
		return se.ctx.Err() == nil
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

type requestAction uint8

const (
	actDefault requestAction = iota
	actReply
	actDisconnect
	actRaw
)

// Request is one received RPC offered to the handler set by
// [Server.SetOnRPC]. The handler may answer it with [Request.ReplyOK],
// [Request.ReplyData], [Request.ReplyError], or [Request.Reply], drop the
// session with [Request.Disconnect], write malformed bytes with
// [Request.SendRaw], or return without choosing to let the built-in operation
// answer. The last choice wins.
//
// Handlers run synchronously on the session's goroutine and concurrently
// across sessions. Do not block, do not call [Server.Close] or t.Fatal, and do
// not retain [*Request] after the handler returns. Use Delay to postpone
// replies. A panic in a handler is reported (through t.Errorf under
// [NewServer]) and ends its session.
type Request struct {
	RPC

	// Delay postpones the reply, whoever produces it. The end of the session
	// interrupts it.
	Delay time.Duration

	action requestAction
	reply  reply
	raw    []byte
}

// ReplyOK answers with <ok/>.
func (r *Request) ReplyOK() {
	r.action, r.reply = actReply, okReply()
}

// ReplyData answers with <data> holding content, raw XML. It panics if
// content is not well-formed XML content.
func (r *Request) ReplyData(content string) {
	if err := checkFragment(content); err != nil {
		panic("netconftest: ReplyData: malformed XML: " + err.Error())
	}
	r.action, r.reply = actReply, dataReply(content)
}

// Reply answers with body, raw XML placed directly inside <rpc-reply>, for
// operations whose reply is neither <ok/> nor <data>. Elements without a
// namespace declaration are not in the NETCONF base namespace when the
// client used a prefixed <rpc>. It panics if body is not well-formed XML
// content.
func (r *Request) Reply(body string) {
	if err := checkFragment(body); err != nil {
		panic("netconftest: Reply: malformed XML: " + err.Error())
	}
	r.action, r.reply = actReply, reply{kind: replyBody, content: body}
}

// ReplyError answers with one <rpc-error> per element of errs. It panics if
// errs is empty or an error lacks Type or Tag.
func (r *Request) ReplyError(errs ...RPCError) {
	if len(errs) == 0 {
		panic("netconftest: ReplyError needs at least one RPCError")
	}
	for _, e := range errs {
		if err := e.validate(); err != nil {
			panic(err.Error())
		}
	}
	r.action, r.reply = actReply, errorReply(slices.Clone(errs)...)
}

// Disconnect closes the session's SSH channel without replying.
func (r *Request) Disconnect() {
	r.action = actDisconnect
}

// SendRaw writes b to the channel verbatim, without framing, instead of a
// reply and then closes the channel.
func (r *Request) SendRaw(b []byte) {
	r.action, r.raw = actRaw, slices.Clone(b)
}
