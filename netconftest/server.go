package netconftest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"golang.org/x/crypto/ssh"
)

// Capability URIs the server understands. Advertise a subset through
// [Server.Capabilities] to change which datastores and operations exist.
const (
	CapBase10            = "urn:ietf:params:netconf:base:1.0"
	CapBase11            = "urn:ietf:params:netconf:base:1.1"
	CapWritableRunning   = "urn:ietf:params:netconf:capability:writable-running:1.0"
	CapCandidate         = "urn:ietf:params:netconf:capability:candidate:1.0"
	CapStartup           = "urn:ietf:params:netconf:capability:startup:1.0"
	CapURL               = "urn:ietf:params:netconf:capability:url:1.0"
	CapValidate          = "urn:ietf:params:netconf:capability:validate:1.1"
	CapNotification      = "urn:ietf:params:netconf:capability:notification:1.0"
	CapInterleave        = "urn:ietf:params:netconf:capability:interleave:1.0"
	CapConfirmedCommit   = "urn:ietf:params:netconf:capability:confirmed-commit:1.1"
	CapConfirmedCommit10 = "urn:ietf:params:netconf:capability:confirmed-commit:1.0"
	CapRollbackOnError   = "urn:ietf:params:netconf:capability:rollback-on-error:1.0"
)

// DefaultCapabilities returns the capabilities advertised when
// [Server.Capabilities] is nil: both base versions, writable-running,
// candidate, confirmed-commit:1.1, startup, validate, notification, and
// interleave.
func DefaultCapabilities() []string {
	return []string{
		CapBase10, CapBase11, CapWritableRunning, CapCandidate,
		CapConfirmedCommit, CapStartup, CapValidate, CapNotification, CapInterleave,
	}
}

// Datastore names a configuration datastore.
type Datastore string

// The configuration datastores of RFC 6241.
const (
	Running   Datastore = "running"
	Candidate Datastore = "candidate"
	Startup   Datastore = "startup"
)

// Server is an in-process NETCONF server (RFC 6241) reached over the SSH
// "netconf" subsystem (RFC 6242), for testing NETCONF clients.
//
// # Sessions and framing
//
// Each SSH channel that requests the "netconf" subsystem starts one NETCONF
// session with a server-wide session-id beginning at 1 (a failed hello still
// consumes a session-id). The server sends its hello immediately and negotiates
// framing from the client hello. When both sides advertise base:1.1, both
// directions use chunked framing; otherwise both use base:1.0 end-of-message
// delimiters. A client hello without a common base version or with a
// session-id ends the session.
//
// Replies echo every attribute of the matching <rpc>, including namespace
// declarations, and reuse the request prefix (<nc:rpc> gets <nc:rpc-reply>).
// Missing message-id, missing operation, or extra operation elements return an
// rpc-error and keep the session open. Malformed XML returns malformed-message
// on base:1.1 and closes the session on base:1.0. Broken framing and frames
// exceeding the 64 MiB cap always close the session. Under base:1.0, XML
// containing "]]>]]>" cannot be framed: an RPC reply with that sequence aborts
// the session (and reports an error via t.Errorf), while [Server.Notify] drops
// that single notification and reports an error via t.Errorf. Incoming messages
// must contain a single root element with declared prefixes, unique attributes,
// and no DTDs or directives (RFC 6241 section 3.2). Leading UTF-8 BOMs and XML
// white space before messages (including before <?xml) are ignored for
// interoperability with base:1.0 clients (such as scrapligo) that emit
// newlines after "]]>]]>", while non-lowercase XML declaration targets (such
// as <?XML) and declarations after non-whitespace content are rejected.
//
// # Built-in operations and YANG boundary
//
// Built-in operations cover get, get-config, edit-config, copy-config,
// delete-config, lock, unlock, commit (including RFC 6241 section 8.4 confirmed
// commits with confirm-timeout, persist, and persist-id), cancel-commit,
// discard-changes, validate, close-session, kill-session, and
// create-subscription (RFC 5277), gated by [Server.Capabilities]. Unknown
// operations return operation-not-supported. Undefined child elements return
// unknown-element, and child elements in an unexpected or empty namespace
// return unknown-namespace. Elements in a YANG module namespace listed in
// [Server.Capabilities] (and RFC 6243 with-defaults when advertised) are
// accepted and ignored unless named like an operation parameter. Locks follow
// RFC 6241 section 7.5 and release when the holding session ends or is killed.
// Locking running fails with lock-denied while another session has an ongoing
// confirmed commit. Candidate dirtiness is tracked by pointer: candidate
// mirrors running until edited (or set via [Server.SetConfig]); copy-config
// from running to candidate clears candidate's dirty state (like
// discard-changes) so candidate can be locked, whereas copy-config from
// candidate to running does not clear candidate's dirty state; and unlocking
// candidate discards uncommitted candidate changes per RFC 6241 section
// 8.3.5.2. Ephemeral confirmed commits roll back when confirm-timeout
// (default 600s) expires or when the owning session ends without a persist
// token, restoring running while preserving uncommitted candidate edits. A
// follow-up confirmed commit carrying <persist-id> that omits <persist> retains
// persistence.
//
// Server includes no YANG schema parser. Datastores hold opaque XML. Built-in
// edit-config replaces the target datastore when
// <default-operation>replace</default-operation> is used with inline <config>
// (unless <test-option>test-only</test-option> is set), and otherwise validates
// options, target, and locks without mutating datastore content. Built-in get,
// get-config, and create-subscription ignore <filter> payloads. To enforce real
// YANG validation, schema-aware edits, or custom YANG RPCs, register an
// external YANG library inside [Server.SetOnRPC], advertise its module URIs in
// [Server.Capabilities], update [Server.SetConfig] when built-in reads or
// rollbacks should reflect those edits, and return without replying for
// requests that should fall through to built-in handling.
//
// # testing/synctest
//
// [NewServer] and [Server.Start] with a nil [Server.Listener] bind real OS
// sockets and must not be used inside a [testing/synctest] bubble. Inside a
// bubble, construct a Server with [NewUnstartedServer], assign a listener from
// [github.com/amikai/antlion/wiretest] to [Server.Listener] before calling
// [Server.Start], and dial through the virtual network or listener DialContext
// method.
//
// Inside [testing/synctest], do not enable outbound
// [github.com/amikai/antlion/wiretest.FaultConn] write delays
// ([github.com/amikai/antlion/wiretest.DirOutbound] or
// [github.com/amikai/antlion/wiretest.DirBoth]) during the
// [golang.org/x/crypto/ssh] handshake, because [golang.org/x/crypto/ssh] holds
// a [sync.Mutex] across handshake writes that stalls the fake clock while
// sleeping on an outbound timer. Use
// [github.com/amikai/antlion/wiretest.DirInbound] delays instead, or enable
// outbound delays via [github.com/amikai/antlion/wiretest.FaultConn.SetFault]
// after [testing/synctest.Wait] confirms the handshake has settled. Do not
// close the peer connection concurrently while an outbound write delay is
// active.
type Server struct {
	// Addr is the dialable address populated by [Server.Start].
	Addr string

	// Listener is an optional stream endpoint configured before [Server.Start].
	// If nil, [Server.Start] binds tcp4 127.0.0.1:0, falling back to tcp6
	// [::1]:0.
	Listener net.Listener

	// Capabilities lists the capability URIs sent in the server hello. Nil
	// means [DefaultCapabilities]. It must contain [CapBase10] or [CapBase11],
	// or [Server.Start] panics. Every URI may carry parameters after '?', which
	// the server advertises and otherwise ignores. Candidate
	// exists only with [CapCandidate], startup only with [CapStartup],
	// edit-config and copy-config may target running only with
	// [CapWritableRunning], commit and discard-changes need [CapCandidate],
	// confirmed commit and cancel-commit need [CapCandidate] plus
	// [CapConfirmedCommit] (or [CapConfirmedCommit10] for basic confirmed
	// commit), validate and edit-config test-option need [CapValidate] (or
	// urn:ietf:params:netconf:capability:validate:1.0 for validate and
	// test-then-set/set), edit-config rollback-on-error needs
	// [CapRollbackOnError], <url> parameters need [CapURL],
	// create-subscription needs [CapNotification],
	// and subscribed sessions accept RPCs other than close-session only with
	// [CapInterleave].
	Capabilities []string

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
	caps      []string

	users   map[string]string
	handler func(*Request)

	running   string
	candidate *string // nil while candidate matches running
	startup   string
	state     string
	locks     map[Datastore]uint32
	confirmed *confirmedCommit

	sessionSeq uint32
	rpcSeq     int
	live       map[uint32]*session
	sessions   []Session
	rpcs       []RPC
	rpcGen     uint64
	notify     chan struct{}
}

// Session describes one NETCONF session that completed the hello exchange.
type Session struct {
	ID           uint32
	User         string   // SSH user name
	RemoteAddr   string   // client address
	Capabilities []string // capabilities from the client hello
	Chunked      bool     // base:1.1 chunked framing was negotiated
}

// RPC is one <rpc> request the server received and parsed.
type RPC struct {
	Seq        int    // 1-based, server-wide, in arrival order
	SessionID  uint32 // session the request arrived on
	MessageID  string // message-id attribute
	Operation  string // local name of the operation element, such as "get-config"
	Namespace  string // namespace of the operation element
	Body       []byte // the operation element as received
	Message    []byte // the whole <rpc> message as received
	ReceivedAt time.Time
}

// NewServer starts a loopback [Server] bound to t, registers [Server.Close]
// with t.Cleanup, reports handler panics via t.Errorf, and logs protocol
// violations via t.Logf. Do not call inside a [testing/synctest] bubble.
func NewServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Start()
	return s
}

// NewUnstartedServer returns a [Server] that is not yet listening. Configure
// [Server.Listener] and [Server.Capabilities], then call [Server.Start].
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
// connections. Start panics if the server is already started, closed, or
// misconfigured.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		panic("netconftest: Server already started")
	}
	if s.closed {
		panic("netconftest: Server already closed")
	}
	caps := s.Capabilities
	if caps == nil {
		caps = DefaultCapabilities()
	}
	if !hasCap(caps, CapBase10) && !hasCap(caps, CapBase11) {
		panic("netconftest: Server.Capabilities must contain CapBase10 or CapBase11")
	}
	s.caps = slices.Clone(caps)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("netconftest: generate host key: %v", err))
	}
	s.hostKey, err = ssh.NewSignerFromSigner(priv)
	if err != nil {
		panic(fmt.Sprintf("netconftest: host key signer: %v", err))
	}

	if s.Listener == nil {
		s.Listener = nettest.ListenLoopbackTCP("netconftest")
	}
	s.Addr = nettest.DialableAddr(s.Listener.Addr())
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.conns = make(map[net.Conn]struct{})
	s.live = make(map[uint32]*session)
	s.locks = make(map[Datastore]uint32)
	s.started = true
	ln := s.Listener
	s.wg.Go(func() { s.serve(ln) })
}

// Close stops accepting connections, closes every connection, interrupts
// handler delays, wakes [Server.WaitForRPC] callers, and waits for all server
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
	s.stopConfirmedLocked()
	s.broadcastLocked()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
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
		panic("netconftest: HostKey called before Start")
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
		panic("netconftest: SetUser user must not be empty")
	}
	s.mu.Lock()
	if s.users == nil {
		s.users = make(map[string]string)
	}
	s.users[user] = password
	s.mu.Unlock()
}

// SetConfig replaces the content of datastore ds with config, the XML that
// get-config returns inside <data>. Setting running leaves an unmodified
// candidate tracking it. Candidate and Startup may be configured even when
// [CapCandidate] or [CapStartup] is not advertised in [Server.Capabilities].
// SetConfig panics if ds is not running, candidate, or startup, or if config
// is not well-formed XML content.
func (s *Server) SetConfig(ds Datastore, config string) {
	if err := checkFragment(config); err != nil {
		panic(fmt.Sprintf("netconftest: SetConfig(%s): malformed XML: %v", ds, err))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setConfigLocked(ds, config)
}

// Config returns the content of datastore ds (including [Candidate] or
// [Startup] even when [CapCandidate] or [CapStartup] is not advertised in
// [Server.Capabilities]). It panics if ds is not running, candidate, or
// startup.
func (s *Server) Config(ds Datastore) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.configLocked(ds)
}

// SetState replaces the operational state that <get> returns after the
// running configuration. The server adds nothing of its own, so put any
// state a client looks for here, such as the RFC 5277 §3.2.5 stream list. It panics if state is not well-formed XML content.
func (s *Server) SetState(state string) {
	if err := checkFragment(state); err != nil {
		panic(fmt.Sprintf("netconftest: SetState: malformed XML: %v", err))
	}
	s.mu.Lock()
	s.state = state
	s.mu.Unlock()
}

func (s *Server) setConfigLocked(ds Datastore, config string) {
	switch ds {
	case Running:
		s.running = config
	case Candidate:
		s.candidate = &config
	case Startup:
		s.startup = config
	default:
		panic(fmt.Sprintf("netconftest: unknown datastore %q", ds))
	}
}

func (s *Server) clearCandidateLocked() {
	s.candidate = nil
}

func (s *Server) configLocked(ds Datastore) string {
	switch ds {
	case Running:
		return s.running
	case Candidate:
		if s.candidate == nil {
			return s.running
		}
		return *s.candidate
	case Startup:
		return s.startup
	}
	panic(fmt.Sprintf("netconftest: unknown datastore %q", ds))
}

const defaultConfirmTimeout = 600 * time.Second

type confirmedCommit struct {
	rollbackRunning string
	sessionID       uint32
	hasPersist      bool
	persist         string
	stop            chan struct{}
}

func (s *Server) stopConfirmedLocked() {
	if s.confirmed != nil {
		if s.confirmed.stop != nil {
			close(s.confirmed.stop)
		}
		s.confirmed = nil
	}
}

// rollbackConfirmedLocked restores running to its image from before the
// confirmed commit. Uncommitted candidate edits, of any session, stay: only
// commit, discard-changes, and releasing the candidate lock drop them.
func (s *Server) rollbackConfirmedLocked() {
	cc := s.confirmed
	if cc == nil {
		return
	}
	if cc.stop != nil {
		close(cc.stop)
	}
	s.confirmed = nil
	s.running = cc.rollbackRunning
}

func (s *Server) startConfirmTimerLocked(cc *confirmedCommit, timeout time.Duration) {
	if s.closed {
		return
	}
	stop := make(chan struct{})
	cc.stop = stop
	s.confirmed = cc
	s.wg.Go(func() {
		t := time.NewTimer(timeout)
		defer t.Stop()
		select {
		case <-t.C:
			s.mu.Lock()
			if s.confirmed == cc && !s.closed {
				s.rollbackConfirmedLocked()
			}
			s.mu.Unlock()
		case <-stop:
		case <-s.ctx.Done():
		}
	})
}

// SetOnRPC installs h, which sees every parsed <rpc> before the built-in
// operations. If h calls [Request.ReplyOK], [Request.ReplyData],
// [Request.ReplyError], [Request.Reply], [Request.Disconnect], or
// [Request.SendRaw], the built-in operation does not run, so locks and
// datastores are untouched unless h changes them. If h returns without
// choosing, the built-in operation answers. Requests refused at the protocol
// level before any operation runs (RPCs other than close-session on a
// subscribed session without :interleave) skip the handler but are recorded.
// Pass nil to remove the handler. See [Request] for the contract.
func (s *Server) SetOnRPC(h func(*Request)) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

// Notify queues a notification (RFC 5277) carrying event, raw XML placed
// after <eventTime>, for every session with an active subscription, and
// returns how many sessions it was queued for. It does not wait for
// delivery: each session writes its queue in order on its own goroutine, so
// a client that stops reading stalls only itself. Give the event's top-level
// elements their own xmlns; otherwise they fall into the notification
// namespace. On a base:1.0 session, a notification containing "]]>]]>" cannot
// be framed, so that single notification is dropped and reported via t.Errorf.
// Notify panics if event is not well-formed XML content.
func (s *Server) Notify(event string) int {
	if err := checkFragment(event); err != nil {
		panic(fmt.Sprintf("netconftest: Notify: malformed XML: %v", err))
	}
	msg := notification(time.Now(), event)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, se := range s.live {
		if se.queueNotificationLocked(msg) {
			n++
		}
	}
	return n
}

// Sessions returns every session that completed the hello exchange since
// [Server.Start], in order.
func (s *Server) Sessions() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.sessions)
	for i := range out {
		out[i].Capabilities = slices.Clone(out[i].Capabilities)
	}
	return out
}

// RPCs returns every parsed <rpc> the server has acted on since [Server.Start]
// or the last [Server.ResetRPCs].
// An RPC is recorded in the same step that applies its effect, after its
// handler ran and before its reply is written (or when the handler drops
// the session), so the server state already reflects it and a client that
// has the reply also finds it here. The slice is therefore in the order the
// RPCs took effect, not in [RPC.Seq] order: a request that [Request.Delay]
// holds back on one session comes after later arrivals on other sessions.
// Sort by Seq for arrival order. RPCs interrupted by kill-session,
// disconnect, or [Server.Close] change nothing and are not recorded, nor are
// messages rejected before parsing finished (malformed-message,
// missing-attribute, no operation element, or more than one). An operation
// refused for one of its parameters is recorded. The guarantee covers
// the built-in operations; changes a handler makes by calling [Server]
// methods directly take effect when made and are not undone if its
// session is interrupted.
func (s *Server) RPCs() []RPC {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RPC, len(s.rpcs))
	for i, r := range s.rpcs {
		out[i] = cloneRPC(r)
	}
	return out
}

// ResetRPCs clears recorded RPCs while keeping [RPC.Seq] monotonically
// increasing and leaving datastores, locks, and [Server.Sessions] intact.
// Active [Server.WaitForRPC] callers are woken, reset their cursor, and
// continue waiting for subsequent matching RPCs (ResetRPCs does not cause
// WaitForRPC to return an error).
func (s *Server) ResetRPCs() {
	s.mu.Lock()
	s.rpcs = nil
	s.rpcGen++
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitForRPC blocks until a recorded RPC satisfies match and returns it, or
// returns an error wrapping ctx.Err() or [net.ErrClosed]. RPCs already
// recorded are checked first. Calling [Server.ResetRPCs] concurrently with
// WaitForRPC may still return an RPC snapshotted before the reset; call
// [Server.ResetRPCs] before starting the next WaitForRPC to separate test phases.
// Because an RPC is recorded together with its effect (see [Server.RPCs]),
// state such as [Server.Config] and [Server.Notify] subscriptions is up to
// date when WaitForRPC returns. Panics if match is nil.
func (s *Server) WaitForRPC(ctx context.Context, match func(RPC) bool) (RPC, error) {
	if match == nil {
		panic("netconftest: WaitForRPC match is nil")
	}
	next := 0
	var ctxErr error
	var gen uint64
	haveGen := false
	for {
		s.mu.Lock()
		if !haveGen {
			gen = s.rpcGen
			haveGen = true
		} else if s.rpcGen != gen {
			gen = s.rpcGen
			next = 0
		}
		var batch []RPC
		if next < len(s.rpcs) {
			batch = make([]RPC, len(s.rpcs)-next)
			for i, r := range s.rpcs[next:] {
				batch[i] = cloneRPC(r)
			}
			next = len(s.rpcs)
		}
		closed := s.closed
		serveErr := s.serveErr
		ch := s.waitChanLocked()
		s.mu.Unlock()

		for _, r := range batch {
			if match(r) {
				return r, nil
			}
		}
		if ctxErr != nil {
			return RPC{}, fmt.Errorf("netconftest: WaitForRPC: %w", ctxErr)
		}
		if closed {
			return RPC{}, fmt.Errorf("netconftest: WaitForRPC: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return RPC{}, fmt.Errorf("netconftest: WaitForRPC: %w", serveErr)
		}
		select {
		case <-ch:
		case <-ctx.Done():
			// An RPC may have been recorded at the same moment. Scan once more
			// so that a stored match always wins.
			ctxErr = ctx.Err()
		}
	}
}

func cloneRPC(r RPC) RPC {
	r.Body = slices.Clone(r.Body)
	r.Message = slices.Clone(r.Message)
	return r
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
					s.reportError("netconftest: accept loop exited: %v", err)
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

func (s *Server) sshConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(meta ssh.ConnMetadata) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if len(s.users) == 0 {
				return nil, nil
			}
			return nil, fmt.Errorf("netconftest: password required for %q", meta.User())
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
			return nil, fmt.Errorf("netconftest: password rejected for %q", meta.User())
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
