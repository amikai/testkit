package radiustest

import (
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type exchangeAction uint8

const (
	actionReply exchangeAction = iota
	actionDrop
	actionRaw
)

type user struct {
	Password string
	Reply    []Attribute
}

// Exchange describes a received RADIUS request and its mutable reply plan
// passed to the hook set by [Server.SetOnPacket].
//
// Hooks run concurrently across per-packet goroutines. Do not block, do not
// call [Server.Close], and do not retain [*Exchange] after the hook returns.
type Exchange struct {
	Seq           int            // 1-based datagram sequence (counts discarded datagrams)
	RemoteAddr    netip.AddrPort // unmapped client address and port
	Request       Packet         // decoded RADIUS request
	RequestRaw    []byte         // fresh copy of the full received datagram
	AuthMethod    AuthMethod     // detected authentication method for Access-Request
	UserName      string         // User-Name attribute value, if present
	Password      string         // decrypted PAP password; empty for other methods or on decrypt error
	Authenticated bool           // true if credentials matched a registered user

	// Response is pre-filled with the default reply (Access-Accept, Access-Reject,
	// or Accounting-Response) including echoed Proxy-State attributes.
	Response Packet

	// ResponseSecret is used to sign Response. Defaults to Server.Secret;
	// change it to simulate a shared-secret mismatch.
	ResponseSecret string

	// SignMessageAuth controls whether Response includes Message-Authenticator.
	// Defaults to true when the request contained Message-Authenticator or when
	// the server requires it on Access-Request packets. Hooks may set it to true
	// to emit draft-ietf-radext-deprecating-radius replies for unsigned requests.
	SignMessageAuth bool

	// ProcessingDelay adds a close-aware wait before transmitting the reply.
	ProcessingDelay time.Duration

	proxyStates []Attribute
	action      exchangeAction
	rawResp     []byte
}

// Drop discards the request and skips ProcessingDelay and the delay set by
// [Server.SetDelay]. The last call among [Exchange.Accept], [Exchange.Reject],
// [Exchange.Challenge], Drop, and [Exchange.SendRaw] wins.
func (e *Exchange) Drop() {
	e.action = actionDrop
	e.rawResp = nil
}

// Accept replaces Response with an Access-Accept carrying attrs plus echoed
// Proxy-State attributes from the request. It clears any default attributes,
// including generated MS-CHAP2-Success; use [Packet.Add] on Response to extend
// an already-accepted reply instead.
// The last call among Accept, [Exchange.Reject], [Exchange.Challenge],
// [Exchange.Drop], and [Exchange.SendRaw] wins.
func (e *Exchange) Accept(attrs ...Attribute) {
	e.setResponse(CodeAccessAccept, attrs)
}

// Reject replaces Response with an Access-Reject carrying attrs plus echoed
// Proxy-State attributes from the request.
// The last call among [Exchange.Accept], Reject, [Exchange.Challenge],
// [Exchange.Drop], and [Exchange.SendRaw] wins.
func (e *Exchange) Reject(attrs ...Attribute) {
	e.setResponse(CodeAccessReject, attrs)
}

// Challenge replaces Response with an Access-Challenge carrying a State
// attribute (when state is non-empty), attrs, and echoed Proxy-State
// attributes from the request.
// The last call among [Exchange.Accept], [Exchange.Reject], Challenge,
// [Exchange.Drop], and [Exchange.SendRaw] wins.
func (e *Exchange) Challenge(state []byte, attrs ...Attribute) {
	combined := make([]Attribute, 0, len(attrs)+1)
	if len(state) > 0 {
		combined = append(combined, Attribute{Type: AttrState, Value: state})
	}
	combined = append(combined, attrs...)
	e.setResponse(CodeAccessChallenge, combined)
}

// SendRaw transmits a copy of b verbatim instead of signing Response.
// The last call among [Exchange.Accept], [Exchange.Reject],
// [Exchange.Challenge], [Exchange.Drop], and SendRaw wins.
func (e *Exchange) SendRaw(b []byte) {
	e.action = actionRaw
	e.rawResp = append([]byte(nil), b...)
}

func (e *Exchange) setResponse(code Code, attrs []Attribute) {
	e.Response.Code = code
	out := make([]Attribute, 0, len(attrs)+len(e.proxyStates))
	for _, a := range attrs {
		out = append(out, cloneAttr(a))
	}
	for _, ps := range e.proxyStates {
		out = append(out, cloneAttr(ps))
	}
	e.Response.Attributes = out
	e.action = actionReply
	e.rawResp = nil
}

// Server is an in-process RADIUS UDP server test double.
//
// [NewServer], [NewTestServer], and [Server.Start] with a nil [Server.Conn]
// bind real UDP sockets and must not be used inside a [testing/synctest]
// bubble. See the package documentation for use inside a bubble.
type Server struct {
	// Addr is the dialable UDP address populated by [Server.Start] (read-only
	// afterward). Unspecified addresses rewrite to 127.0.0.1:<port> or
	// [::1]:<port>.
	Addr string

	// Conn is an optional [net.PacketConn] configured before [Server.Start].
	// If nil, [Server.Start] binds udp4 127.0.0.1:0 (falling back to udp6
	// [::1]:0).
	Conn net.PacketConn

	// Secret is the RADIUS shared secret. Must be non-empty before
	// [Server.Start] and treated as read-only afterward.
	Secret string

	t testing.TB

	mu        sync.Mutex
	started   bool
	closed    bool
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	wg        sync.WaitGroup
	core      serverCore

	reqCount atomic.Int64
}

// NewServer starts and returns a [Server] bound to a loopback UDP port.
// Do not call inside a [testing/synctest] bubble.
func NewServer(secret string) *Server {
	s := NewUnstartedServer(secret)
	s.Start()
	return s
}

// NewTestServer starts a [Server] bound to t, registers [Server.Close] with
// t.Cleanup, reports panics in the hook set by [Server.SetOnPacket] and
// unexpected socket errors via t.Errorf, and logs discarded datagrams via
// t.Logf. Do not call inside a [testing/synctest] bubble.
func NewTestServer(t testing.TB, secret string) *Server {
	t.Helper()
	s := NewUnstartedServer(secret)
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewUnstartedServer returns an unstarted [Server] with the given shared
// secret. Configure [Server.Conn], users, or runtime controls before calling
// [Server.Start].
func NewUnstartedServer(secret string) *Server {
	return &Server{Secret: secret}
}

// Start binds a loopback UDP socket if Conn is nil and starts serving.
// Start panics if already started, closed, Secret is empty, or Conn.LocalAddr
// returns nil.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("radiustest: Server already started")
	}
	if s.closed {
		panic("radiustest: Server already closed")
	}
	if s.Secret == "" {
		panic("radiustest: Server.Secret must not be empty")
	}
	if s.Conn == nil {
		s.Conn = listenLoopbackUDP()
	}
	localAddr := s.Conn.LocalAddr()
	if localAddr == nil {
		panic("radiustest: Server.Conn.LocalAddr returned nil")
	}

	s.Addr = dialableAddr(localAddr)

	secret := s.Secret
	s.core.secret = secret
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.started = true
	s.wg.Add(1)
	go s.serve(s.ctx, s.Conn, secret)
}

// Close cancels active delays, closes Conn, and waits for all goroutines.
// Close is idempotent and safe on unstarted servers and across goroutines.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		done := s.closeDone
		s.mu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	wasStarted := s.started
	s.closed = true
	done := make(chan struct{})
	s.closeDone = done
	cancel, conn := s.cancel, s.Conn
	s.mu.Unlock()

	defer close(done)
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	if wasStarted {
		s.wg.Wait()
	}
}

// SetUser registers or replaces a user with password and optional Access-Accept
// reply attributes. Lookup matches the full User-Name attribute. MS-CHAPv2
// strips any leading DOMAIN\ prefix when hashing per RFC 2759 §8.2. Attribute
// slices are copied defensively.
func (s *Server) SetUser(username, password string, reply ...Attribute) {
	s.mu.Lock()
	s.core.setUser(username, password, reply)
	s.mu.Unlock()
}

// DeleteUser removes username from the server's user table.
func (s *Server) DeleteUser(username string) {
	s.mu.Lock()
	delete(s.core.users, username)
	s.mu.Unlock()
}

// ClearUsers removes all registered users from the server.
func (s *Server) ClearUsers() {
	s.mu.Lock()
	s.core.users = nil
	s.mu.Unlock()
}

// SetDelay configures a fixed response delay applied to non-dropped replies.
// Negative durations clamp to 0.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	s.core.delay = max(d, 0)
	s.mu.Unlock()
}

// SetRequireMessageAuthenticator configures whether Access-Request packets
// without a valid Message-Authenticator attribute are discarded.
func (s *Server) SetRequireMessageAuthenticator(require bool) {
	s.mu.Lock()
	s.core.requireMessageAuth = require
	s.mu.Unlock()
}

// SetOnPacket sets a per-packet hook called concurrently across goroutines for
// each verified request. Pass nil to restore default replies. Hooks must not
// block or call [Server.Close].
func (s *Server) SetOnPacket(fn func(*Exchange)) {
	s.mu.Lock()
	s.core.onPacket = fn
	s.mu.Unlock()
}

// RequestCount returns the total number of received datagrams, including
// discarded malformed or unverified datagrams.
func (s *Server) RequestCount() int { return int(s.reqCount.Load()) }

func (s *Server) serve(ctx context.Context, conn net.PacketConn, secret string) {
	defer s.wg.Done()
	buf := make([]byte, readBufferSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 || err == nil {
			s.dispatch(ctx, conn, secret, buf[:n], addr)
		}
		if err != nil {
			if !wasClosing {
				s.reportError("radiustest: receive loop exited on ReadFrom error: %v", err)
			}
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, conn net.PacketConn, secret string, data []byte, addr net.Addr) {
	seq := int(s.reqCount.Add(1))
	parsed, discard := parseRadiusDatagram(data, secret)
	if discard != "" {
		s.logDiscard("seq=%d from=%v: %s", seq, addr, discard)
		return
	}

	s.mu.Lock()
	snap := s.core.snapshotFor(parsed.userName)
	s.mu.Unlock()

	if snap.requireMessageAuth && parsed.req.Code == CodeAccessRequest && !parsed.hasMA {
		s.logDiscard("seq=%d from=%v: missing required Message-Authenticator", seq, addr)
		return
	}

	raw := make([]byte, len(data))
	copy(raw, data)

	remoteAP, _ := addrToAddrPort(addr)
	in := packetInput{
		conn:     conn,
		addr:     addr,
		remoteAP: remoteAP,
		seq:      seq,
		parsed:   parsed,
		raw:      raw,
		secret:   secret,
		snap:     snap,
	}
	s.wg.Add(1)
	go s.handlePacket(ctx, in)
}

type packetInput struct {
	conn     net.PacketConn
	addr     net.Addr
	remoteAP netip.AddrPort
	seq      int
	parsed   radiusParsedDatagram
	raw      []byte
	secret   string
	snap     radiusSnapshot
}

func (s *Server) handlePacket(ctx context.Context, in packetInput) {
	defer s.wg.Done()

	ex, discard := buildRadiusExchange(in.seq, in.remoteAP, in.parsed, in.raw, in.secret, in.snap)
	if discard != "" {
		s.logDiscard("seq=%d from=%v: %s", in.seq, in.addr, discard)
		return
	}

	if in.snap.onPacket != nil && !s.invokeOnPacket(in.snap.onPacket, ex) {
		return
	}
	if ex.action == actionDrop {
		return
	}
	if !sleepContext(ctx, radiusResponseDelay(ex, in.snap.delay)) {
		return
	}

	wire, send, err := encodeRadiusExchange(in.parsed.req.Authenticator, ex)
	if err != nil {
		if ctx.Err() == nil {
			s.reportError("radiustest: sign response failed: %v", err)
		}
		return
	}
	if !send {
		return
	}

	n, err := in.conn.WriteTo(wire, in.addr)
	if err == nil && n != len(wire) {
		err = io.ErrShortWrite
	}
	if err != nil && ctx.Err() == nil {
		s.reportError("radiustest: write response failed: %v", err)
	}
}

func (s *Server) invokeOnPacket(fn func(*Exchange), ex *Exchange) (ok bool) {
	if s.t == nil {
		fn(ex)
		return true
	}
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.t.Errorf("radiustest: panic in OnPacket: %v", rec)
			ok = false
		} else if !normalReturn {
			s.t.Errorf("radiustest: OnPacket exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
}

func (s *Server) logDiscard(format string, args ...any) {
	if s.t != nil {
		s.t.Logf("radiustest: discarding datagram ("+format+")", args...)
	}
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
