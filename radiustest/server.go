package radiustest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
)

const readBufferSize = 65536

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
	Seq           int                  // 1-based packet sequence (counts discarded packets)
	RemoteAddr    netip.AddrPort       // unmapped client address and port
	Network       string               // transport network ("udp", "tcp", or "tls")
	TLS           *tls.ConnectionState // non-nil when Network is "tls"
	Request       Packet               // decoded RADIUS request
	RequestRaw    []byte               // fresh copy of the full received packet
	AuthMethod    AuthMethod           // detected authentication method for Access-Request
	UserName      string               // User-Name attribute value, if present
	Password      string               // decrypted PAP password; empty for other methods or on decrypt error
	Authenticated bool                 // true if credentials matched a registered user

	// Response is pre-filled with the default reply (Access-Accept, Access-Reject,
	// Accounting-Response, Disconnect-ACK, or CoA-ACK) including echoed
	// Proxy-State attributes.
	Response Packet

	// ResponseSecret is used to sign Response. Defaults to Server.Secret;
	// change it to simulate a shared-secret mismatch.
	ResponseSecret string

	// SignMessageAuth controls whether Response includes Message-Authenticator.
	// Defaults to true when the request contained Message-Authenticator or when
	// the server requires it on Access-Request packets. Hooks may set it to true
	// to emit draft-ietf-radext-deprecating-radius replies for unsigned requests.
	SignMessageAuth bool

	// Delay is the close-aware wait before transmitting the reply. It is
	// pre-populated from [Server.SetDelay] before the [Server.SetOnPacket] hook
	// runs; hooks may add to it (ex.Delay += d), override it (ex.Delay = d), or
	// clear it (ex.Delay = 0). Negative values clamp to 0, and [Exchange.Drop]
	// skips the delay.
	Delay time.Duration

	proxyStates []Attribute
	action      exchangeAction
	rawResp     []byte
}

// Drop discards the request and skips [Exchange.Delay]. The last
// response-selecting call on [Exchange] wins.
func (e *Exchange) Drop() {
	e.action = actionDrop
	e.rawResp = nil
}

// Accept replaces Response with an Access-Accept carrying attrs plus echoed
// Proxy-State attributes from the request. It clears any default attributes,
// including generated MS-CHAP2-Success; use [Packet.Add] on Response to extend
// an already-accepted reply instead.
// The last response-selecting call on [Exchange] wins.
func (e *Exchange) Accept(attrs ...Attribute) {
	e.setResponse(CodeAccessAccept, attrs)
}

// Reject replaces Response with an Access-Reject carrying attrs plus echoed
// Proxy-State attributes from the request.
// The last response-selecting call on [Exchange] wins.
func (e *Exchange) Reject(attrs ...Attribute) {
	e.setResponse(CodeAccessReject, attrs)
}

// Challenge replaces Response with an Access-Challenge carrying a State
// attribute (when state is non-empty), attrs, and echoed Proxy-State
// attributes from the request.
// The last response-selecting call on [Exchange] wins.
func (e *Exchange) Challenge(state []byte, attrs ...Attribute) {
	combined := make([]Attribute, 0, len(attrs)+1)
	if len(state) > 0 {
		combined = append(combined, Attribute{Type: AttrState, Value: state})
	}
	combined = append(combined, attrs...)
	e.setResponse(CodeAccessChallenge, combined)
}

// DisconnectACK replaces Response with an RFC 5176 Disconnect-ACK carrying
// attrs plus echoed Proxy-State attributes from the request.
// The last response-selecting call on [Exchange] wins.
func (e *Exchange) DisconnectACK(attrs ...Attribute) {
	e.setResponse(CodeDisconnectACK, attrs)
}

// DisconnectNAK replaces Response with an RFC 5176 Disconnect-NAK carrying an
// Error-Cause (attribute 101) when errorCause is non-zero (unless already
// supplied in attrs), followed by attrs and echoed Proxy-State attributes.
// The last response-selecting call on [Exchange] wins.
func (e *Exchange) DisconnectNAK(errorCause uint32, attrs ...Attribute) {
	e.setResponse(CodeDisconnectNAK, prependErrorCause(errorCause, attrs))
}

// CoAACK replaces Response with an RFC 5176 CoA-ACK carrying attrs plus echoed
// Proxy-State attributes from the request.
// The last response-selecting call on [Exchange] wins.
func (e *Exchange) CoAACK(attrs ...Attribute) {
	e.setResponse(CodeCoAACK, attrs)
}

// CoANAK replaces Response with an RFC 5176 CoA-NAK carrying an Error-Cause
// (attribute 101) when errorCause is non-zero (unless already supplied in
// attrs), followed by attrs and echoed Proxy-State attributes.
// The last response-selecting call on [Exchange] wins.
func (e *Exchange) CoANAK(errorCause uint32, attrs ...Attribute) {
	e.setResponse(CodeCoANAK, prependErrorCause(errorCause, attrs))
}

func prependErrorCause(errorCause uint32, attrs []Attribute) []Attribute {
	if errorCause == 0 {
		return attrs
	}
	for _, a := range attrs {
		if a.Type == AttrErrorCause {
			return attrs
		}
	}
	out := make([]Attribute, 0, len(attrs)+1)
	out = append(out, Uint32Attr(AttrErrorCause, errorCause))
	out = append(out, attrs...)
	return out
}

// SendRaw transmits a copy of b verbatim instead of signing Response.
// Passing nil or an empty slice writes 0 bytes on TCP and RadSec (keeping the
// connection open) or sends a 0-byte UDP datagram on UDP, recording
// [RecordedRequest.Dropped] as false.
// The last response-selecting call on [Exchange] wins.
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

// Server is an in-process RADIUS server test double supporting UDP (RFC 2865,
// RFC 2866, and RFC 5176), TCP (RFC 6613), and RadSec TLS (RFC 6614).
//
// Server handles Access-Request (RFC 2865 PAP, CHAP, Proxy-State, and
// Vendor-Specific attributes), MS-CHAPv2 (RFC 2548 and RFC 2759 Microsoft VSA
// 311 sub-attributes 11, 25, and 26), Accounting-Request (RFC 2866),
// Status-Server keepalives (RFC 5997 and RFC 6614 section 2.4), Dynamic
// Authorization CoA-Request and Disconnect-Request (RFC 5176, including
// Error-Cause NAKs), and Message-Authenticator verification and response
// signing (RFC 3579 and draft-ietf-radext-deprecating-radius). EAP is out of
// scope.
//
// Access-Requests mixing multiple authentication mechanisms (for example PAP
// alongside CHAP or MS-CHAPv2, or MS-CHAPv1 alongside another mechanism) are
// rejected to avoid authentication-method confusion. An empty CHAP-Challenge
// attribute is rejected. PAP password decryption trims trailing NUL (\x00)
// padding per RFC 2865 §5.2, so passwords ending in \x00 cannot match.
// MS-CHAPv2 hashes the username suffix after the last '\' byte.
//
// Over TCP and RadSec streams, a packet with an invalid authenticator,
// unsupported code, or a Status-Server missing Message-Authenticator closes the
// connection (per RFC 6613 / RFC 6614 §2.4), whereas an Access-Request missing
// a required Message-Authenticator is discarded while keeping the stream open.
//
// # testing/synctest
//
// [NewServer], [NewTCPServer], [NewTLSServer], [NewMTLSServer], and
// [Server.Start] with nil [Server.PacketConn] and [Server.Listener] bind real OS
// sockets and must not be used inside a [testing/synctest] bubble. Inside a
// bubble, construct a Server with [NewUnstartedServer], set [Server.Secret]
// (required unless [Server.TLS] is non-nil, which defaults empty
// [Server.Secret] to [DefaultRadSecSecret]), and assign an in-memory endpoint
// from [github.com/amikai/antlion/wiretest] to [Server.PacketConn] or
// [Server.Listener] before calling [Server.Start]. [Server.Dial] and
// [Server.DialTLS] route through virtual endpoints that implement DialContext.
type Server struct {
	// Addr is the dialable server address populated by [Server.Start]
	// (read-only afterward). Unspecified addresses rewrite to 127.0.0.1:<port>
	// or [::1]:<port>. When both [Server.PacketConn] and [Server.Listener] are
	// configured, Addr reflects PacketConn while [Server.Dial] connects to
	// Listener.
	Addr string

	// PacketConn is an optional UDP [net.PacketConn] configured before [Server.Start].
	// If both PacketConn and Listener are nil and TLS is nil, [Server.Start] binds
	// loopback UDP (unless constructed via [NewTCPServer]).
	PacketConn net.PacketConn

	// Listener is an optional stream [net.Listener] for TCP (RFC 6613) or
	// RadSec TLS (RFC 6614) configured before [Server.Start].
	Listener net.Listener

	// TLS enables RadSec (RADIUS over TLS, RFC 6614, minimum TLS 1.2) on
	// [Server.Listener]. When non-nil and [Server.Secret] is empty,
	// [Server.Start] defaults Secret to [DefaultRadSecSecret] ("radsec"). If
	// Certificates, GetCertificate, and GetConfigForClient are all empty,
	// [Server.Start] generates an ephemeral self-signed loopback certificate
	// without mutating TLS. Independently, when ClientAuth verifies client
	// certificates ([tls.VerifyClientCertIfGiven] or
	// [tls.RequireAndVerifyClientCert]) and ClientCAs is nil, [Server.Start]
	// generates an ephemeral client CA for [Server.IssueClientCert] (and
	// populates a default client certificate on [Server.ClientTLSConfig] when
	// the server certificate was also generated).
	TLS *tls.Config

	// Secret is the RADIUS shared secret. Must be non-empty before
	// [Server.Start] unless [Server.TLS] is non-nil (which defaults to
	// [DefaultRadSecSecret]), and treated as read-only afterward.
	Secret string

	t      testing.TB
	useTCP bool

	mu          lock.Mutex
	started     bool
	closed      bool
	serveErr    error
	ctx         context.Context
	cancel      context.CancelFunc
	closeDone   chan struct{}
	notify      chan struct{}
	wg          sync.WaitGroup
	streamLn    net.Listener
	streamConns map[net.Conn]struct{}
	pki         *tlstest.PKI
	core        serverCore

	reqCount atomic.Int64
}

// NewServer starts a UDP [Server] bound to t, registers [Server.Close] with
// t.Cleanup, reports panics in the hook set by [Server.SetOnPacket] and
// unexpected socket errors via t.Errorf, and logs discarded packets via t.Logf.
// Do not call inside a [testing/synctest] bubble.
func NewServer(t testing.TB, secret string) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Secret = secret
	s.Start()
	return s
}

// NewTCPServer starts a plaintext TCP RADIUS [Server] (RFC 6613) bound to t
// and registers [Server.Close] with t.Cleanup.
// Do not call inside a [testing/synctest] bubble.
func NewTCPServer(t testing.TB, secret string) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Secret = secret
	s.useTCP = true
	s.Start()
	return s
}

// NewTLSServer starts a RadSec (RADIUS over TLS, RFC 6614) [Server] bound to t
// with shared secret [DefaultRadSecSecret] ("radsec") and an ephemeral
// self-signed loopback certificate, and registers [Server.Close] with
// t.Cleanup. Do not call inside a [testing/synctest] bubble.
func NewTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Secret = DefaultRadSecSecret
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	s.Start()
	return s
}

// NewMTLSServer starts a mutual-TLS RadSec (RFC 6614) [Server] bound to t with
// shared secret [DefaultRadSecSecret] ("radsec"), requiring and verifying
// client certificates against an ephemeral generated client CA, and registers
// [Server.Close] with t.Cleanup. Do not call inside a [testing/synctest]
// bubble.
func NewMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Secret = DefaultRadSecSecret
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	s.Start()
	return s
}

// NewUnstartedServer returns an unstarted [Server]. Configure [Server.Secret],
// [Server.PacketConn], [Server.Listener], [Server.TLS], users, or runtime controls
// before calling [Server.Start].
//
// Errors are reported on t, and [Server.Close] is registered with t.Cleanup.
// Pass nil outside a test: errors then go to the [log] package and the caller
// must call Close.
func NewUnstartedServer(t testing.TB) *Server {
	s := &Server{
		notify: make(chan struct{}),
	}
	s.t = t
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Start binds a loopback UDP socket or TCP listener when neither PacketConn nor
// Listener is set and begins serving RADIUS requests.
//
// Start panics if the server is already started or closed, if PacketConn and
// TLS are set without Listener, if Secret is empty while TLS is nil, if
// PacketConn.LocalAddr or Listener.Addr returns nil, if TLS specifies
// MinVersion or MaxVersion below TLS 1.2 (RFC 6614) or MinVersion > MaxVersion,
// or if ephemeral TLS certificate generation fails.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("radiustest: Server already started")
	}
	if s.closed {
		panic("radiustest: Server already closed")
	}
	if s.PacketConn != nil && s.TLS != nil && s.Listener == nil {
		panic("radiustest: Server.TLS requires Server.Listener when Server.PacketConn is set")
	}
	if s.Secret == "" && s.TLS != nil {
		s.Secret = DefaultRadSecSecret
	}
	if s.Secret == "" {
		panic("radiustest: Server.Secret must not be empty")
	}
	if s.notify == nil {
		s.notify = make(chan struct{})
	}

	if s.PacketConn == nil && s.Listener == nil {
		if s.TLS != nil || s.useTCP {
			s.Listener = nettest.ListenLoopbackTCP("radiustest")
		} else {
			s.PacketConn = nettest.ListenLoopbackUDP("radiustest")
		}
	} else if s.PacketConn != nil {
		s.PacketConn = nettest.AllowMaxDatagram(s.PacketConn)
	}

	var primaryAddr net.Addr
	if s.PacketConn != nil {
		localAddr := s.PacketConn.LocalAddr()
		if localAddr == nil {
			panic("radiustest: Server.PacketConn.LocalAddr returned nil")
		}
		primaryAddr = localAddr
	}

	var streamLn net.Listener
	streamNet := "tcp"
	if s.Listener != nil {
		lnAddr := s.Listener.Addr()
		if lnAddr == nil {
			panic("radiustest: Server.Listener.Addr returned nil")
		}
		if primaryAddr == nil {
			primaryAddr = lnAddr
		}
		streamLn = s.Listener
		if s.TLS != nil {
			streamNet = "tls"
			cfg := s.TLS.Clone()
			if cfg.MinVersion == 0 {
				cfg.MinVersion = tls.VersionTLS12
			} else if cfg.MinVersion < tls.VersionTLS12 {
				panic("radiustest: Server.TLS.MinVersion must be at least TLS 1.2 (RFC 6614)")
			}
			if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS12 {
				panic("radiustest: Server.TLS.MaxVersion must be at least TLS 1.2 (RFC 6614)")
			}
			sanAddrs := []net.Addr{lnAddr}
			if s.PacketConn != nil && s.PacketConn.LocalAddr() != nil {
				sanAddrs = append(sanAddrs, s.PacketConn.LocalAddr())
			}
			pki, err := tlstest.SetupServerWithAddrs("radiustest", cfg, sanAddrs...)
			if err != nil {
				panic(err)
			}
			s.pki = pki
			streamLn = tls.NewListener(s.Listener, cfg)
		}
		s.streamLn = streamLn
	}

	s.Addr = nettest.DialableAddr(primaryAddr)

	secret := s.Secret
	s.core.secret = secret
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.started = true
	if s.PacketConn != nil {
		s.wg.Add(1)
		go s.serve(s.ctx, s.PacketConn, secret)
	}
	if streamLn != nil {
		s.wg.Add(1)
		go s.serveStream(s.ctx, streamLn, secret, streamNet)
	}
}

// Close cancels active delays, closes PacketConn, Listener, and active stream
// connections, wakes blocked [Server.WaitForRequest] callers, and waits for all
// goroutines. Close is idempotent and safe on unstarted servers and across
// goroutines.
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
	cancel, conn, ln, streamLn := s.cancel, s.PacketConn, s.Listener, s.streamLn
	var activeConns []net.Conn
	if len(s.streamConns) > 0 {
		activeConns = make([]net.Conn, 0, len(s.streamConns))
		for c := range s.streamConns {
			activeConns = append(activeConns, c)
		}
	}
	s.broadcastLocked()
	s.mu.Unlock()

	defer close(done)
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	if streamLn != nil {
		_ = streamLn.Close()
	} else if ln != nil {
		_ = ln.Close()
	}
	for _, c := range activeConns {
		_ = c.Close()
	}
	if wasStarted {
		s.wg.Wait()
	}
}

// Certificate returns a fresh copy of the generated self-signed RadSec
// certificate, or nil if TLS is disabled or caller-supplied certificates are
// used.
func (s *Server) Certificate() *x509.Certificate {
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.Certificate()
}

// CertPool returns a fresh [*x509.CertPool] containing [Server.Certificate], or
// nil if [Server.Certificate] returns nil.
func (s *Server) CertPool() *x509.CertPool {
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.CertPool()
}

// ClientTLSConfig returns a fresh [*tls.Config] trusting the generated loopback
// RadSec certificate (and carrying a generated default client certificate when
// mTLS was configured with generated ClientCAs), or nil if [Server.Certificate]
// returns nil.
func (s *Server) ClientTLSConfig() *tls.Config {
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.ClientTLSConfig("localhost", tls.VersionTLS12)
}

// IssueClientCert mints a fresh client [tls.Certificate] with
// Subject.CommonName set to commonName (which may be empty to test empty-CN
// client certificates), signed by the server's generated client CA. Panics if
// the server was not started with client certificate verification
// ([tls.VerifyClientCertIfGiven] or [tls.RequireAndVerifyClientCert]) and
// generated ClientCAs.
func (s *Server) IssueClientCert(commonName string) tls.Certificate {
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.IssueClientCert("radiustest", commonName)
}

// SetUser registers or replaces a user with password and optional Access-Accept
// reply attributes. Lookup matches the full User-Name attribute. MS-CHAPv2
// strips any leading prefix up to and including the last '\' when hashing per
// RFC 2759 §8.2. Attribute slices are copied defensively.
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
// It pre-populates [Exchange.Delay] before the [Server.SetOnPacket] hook runs.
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
// block or call [Server.Close]. If fn panics or calls [runtime.Goexit], the
// failure is reported via t.Errorf (or logged when t is nil), no reply is sent,
// and the request is omitted from [Server.Requests] (though
// [Server.RequestCount] still counts it).
func (s *Server) SetOnPacket(fn func(*Exchange)) {
	s.mu.Lock()
	s.core.onPacket = fn
	s.mu.Unlock()
}

// RequestCount returns the total number of received RADIUS packets/frames,
// including discarded malformed or unverified packets.
func (s *Server) RequestCount() int { return int(s.reqCount.Load()) }

// Requests returns a deep-copied snapshot of all verified requests handled
// since [Server.Start] or the last [Server.ResetRequests], ordered by arrival
// sequence ([RecordedRequest.Seq]). A request is recorded when its
// [Server.SetOnPacket] hook returns normally; requests whose hook panics or
// calls [runtime.Goexit] are omitted.
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.requestsSnapshot()
}

// ResetRequests clears recorded requests while keeping [RecordedRequest.Seq]
// and [Server.RequestCount] monotonically increasing. Active
// [Server.WaitForRequest] callers are woken, reset their seen-set, and continue
// waiting for subsequent matching requests (ResetRequests does not cause
// WaitForRequest to return an error).
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.core.resetRequests()
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitForRequest blocks until a recorded request satisfies pred, or until ctx
// is canceled, the [Server] is closed, or a receive/accept loop fails.
// Already-recorded requests are checked first in arrival order
// ([RecordedRequest.Seq]); requests whose [Server.SetOnPacket] hook finishes
// later are checked as they are recorded. pred is evaluated outside the server
// mutex on detached copies. Calling [Server.ResetRequests] concurrently with
// WaitForRequest may still return a request snapshotted before the reset; call
// [Server.ResetRequests] before starting the next WaitForRequest to separate
// test phases. Panics if pred is nil.
func (s *Server) WaitForRequest(ctx context.Context, pred func(RecordedRequest) bool) (RecordedRequest, error) {
	if pred == nil {
		panic("radiustest: WaitForRequest predicate is nil")
	}

	// Records can be inserted before ones already examined, so track Seqs, not
	// an index.
	seen := make(map[int]struct{})
	var gen uint64
	haveGen := false
	var ctxErr error

	for {
		s.mu.Lock()
		if !haveGen {
			gen = s.core.reqGen
			haveGen = true
		} else if s.core.reqGen != gen {
			gen = s.core.reqGen
			clear(seen)
		}

		var batch []RecordedRequest
		for _, r := range s.core.requests {
			if _, ok := seen[r.Seq]; ok {
				continue
			}
			seen[r.Seq] = struct{}{}
			batch = append(batch, cloneRecordedRequest(r))
		}
		closed := s.closed
		serveErr := s.serveErr
		ch := s.waitChanLocked()
		s.mu.Unlock()

		for _, r := range batch {
			if pred(r) {
				return r, nil
			}
		}

		if ctxErr != nil {
			return RecordedRequest{}, fmt.Errorf("radiustest: WaitForRequest failed: %w", ctxErr)
		}
		if closed {
			return RecordedRequest{}, fmt.Errorf("radiustest: WaitForRequest aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return RecordedRequest{}, fmt.Errorf("radiustest: WaitForRequest aborted: %w", serveErr)
		}

		select {
		case <-ch:
		case <-ctx.Done():
			// Scan once more: ch may be ready too, and select picks at random.
			ctxErr = ctx.Err()
		}
	}
}

func (s *Server) waitChanLocked() <-chan struct{} {
	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	return s.notify
}

func (s *Server) broadcastLocked() {
	if s.notify != nil {
		close(s.notify)
		s.notify = make(chan struct{})
	}
}

func (s *Server) failServe(err error) {
	s.mu.Lock()
	if !s.closed && s.serveErr == nil {
		s.serveErr = err
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

func (s *Server) recordRequest(rec RecordedRequest) {
	s.mu.Lock()
	if !s.closed {
		s.core.recordRequest(rec)
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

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
				s.failServe(err)
				s.reportError("radiustest: receive loop exited on ReadFrom error: %v", err)
			}
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, conn net.PacketConn, secret string, data []byte, addr net.Addr) {
	parsed, err := parseRadiusDatagram(data, secret)
	if err != nil {
		seq := int(s.reqCount.Add(1))
		s.logDiscard("seq=%d from=%v: %v", seq, addr, err)
		return
	}

	s.mu.Lock()
	receivedAt := time.Now()
	seq := int(s.reqCount.Add(1))
	snap := s.core.snapshotFor(parsed.userName)
	s.mu.Unlock()

	if snap.requireMessageAuth && parsed.req.Code == CodeAccessRequest && !parsed.hasMA {
		s.logDiscard("seq=%d from=%v: missing required Message-Authenticator", seq, addr)
		return
	}

	remoteAP, _ := nettest.AddrToAddrPort(addr)
	in := packetInput{
		radiusInput: radiusInput{
			seq:      seq,
			remoteAP: remoteAP,
			network:  "udp",
			parsed:   parsed,
			raw:      bytes.Clone(data),
			secret:   secret,
			snap:     snap,
		},
		receivedAt: receivedAt,
		conn:       conn,
		addr:       addr,
	}
	s.wg.Add(1)
	go s.handlePacket(ctx, in)
}

type packetInput struct {
	radiusInput
	receivedAt time.Time
	conn       net.PacketConn
	addr       net.Addr
}

func (s *Server) handlePacket(ctx context.Context, in packetInput) {
	defer s.wg.Done()

	origReq := in.parsed.req
	origRaw := in.raw
	if in.snap.onPacket != nil {
		origReq = clonePacket(in.parsed.req)
		origRaw = bytes.Clone(in.raw)
	}
	ex, err := buildRadiusExchange(in.radiusInput)
	if err != nil {
		s.logDiscard("seq=%d from=%v: %v", in.seq, in.addr, err)
		return
	}
	orig := radiusOrigRequest{
		seq:           in.seq,
		receivedAt:    in.receivedAt,
		remoteAddr:    in.remoteAP,
		network:       ex.Network,
		packet:        origReq,
		raw:           origRaw,
		authMethod:    ex.AuthMethod,
		userName:      ex.UserName,
		authenticated: ex.Authenticated,
	}

	if in.snap.onPacket != nil && !s.invokeOnPacket(in.snap.onPacket, ex) {
		return
	}
	if ex.action == actionDrop {
		s.recordRequest(finishRecordedRadiusRequest(orig, ex, nil))
		return
	}
	wire, encErr := encodeRadiusExchange(in.parsed.req.Authenticator, ex)
	s.recordRequest(finishRecordedRadiusRequest(orig, ex, encErr))
	if !nettest.SleepContext(ctx, max(ex.Delay, 0)) {
		return
	}
	if encErr != nil {
		if ctx.Err() == nil {
			s.reportError("radiustest: sign response failed: %v", encErr)
		}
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
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("radiustest: panic in OnPacket: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("radiustest: OnPacket exited via runtime.Goexit")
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
