package tacacstest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
)

// Server is an in-process TACACS+ server supporting TCP (RFC 8907) and TLS 1.3
// (RFC 9887).
//
// # Supported TACACS+ surface
//
//   - Transport and framing: TCP (RFC 8907) and TLS 1.3 (RFC 9887), 12-byte
//     header encoding and decoding, MD5 pseudo-pad body obfuscation (RFC 8907
//     section 4.5), [FlagUnencrypted] handling, and single-connect negotiation
//     ([FlagSingleConnect], section 4.3). On an established single-connect
//     connection, mid-session protocol-error replies echo [FlagSingleConnect]
//     while closing the connection by default.
//   - Authentication: ASCII multi-round login (with empty or pre-filled user
//     and silent session termination on [AuthenContinueFlagAbort]) and enable
//     service, PAP single-round login, and constant-time CHAP MD5 verification.
//     When a non-terminal reply would be sent for client sequence number 253 or
//     higher, the session and connection are closed because client sequence 255
//     cannot receive a non-wrapping reply; calling [Exchange.SetCloseConn](false)
//     keeps the TCP/TLS connection open while still terminating the session.
//   - Authorization and accounting: user lookup returning
//     [AuthorStatusPassAdd] with configured AV pairs or [AuthorStatusFail],
//     and accounting requests returning [AcctStatusSuccess]. Header minor
//     versions and [AcctRequest.Flags] bitmasks are accepted without strict
//     cross-field validation.
//   - Out of scope: legacy RFC 1492 TACACS, vendor-specific AV pair semantics,
//     MS-CHAP, MS-CHAPv2, ARAP, a built-in RBAC policy engine, and
//     authentication actions other than [AuthenActionLogin] (START packets with
//     [AuthenActionChPass], [AuthenActionSendAuth], or undefined actions return
//     [AuthenStatusFail] per RFC 8907 section 5.4.2).
//
// # testing/synctest
//
// [NewServer], [NewTLSServer], [NewMTLSServer], and [Server.Start] with a nil
// [Server.Listener] bind real OS sockets and must not be used inside a
// [testing/synctest] bubble. Inside a bubble, construct a Server with
// [NewUnstartedServer], assign an in-memory listener from
// [github.com/amikai/antlion/wiretest] to [Server.Listener] before calling
// [Server.Start], and dial through the virtual network or listener DialContext
// method.
type Server struct {
	// Addr is the dialable host:port populated by [Server.Start].
	Addr string

	// Listener is an optional [net.Listener] configured before [Server.Start].
	Listener net.Listener

	// Secret is the TACACS+ shared secret used for RFC 8907 §4.5 obfuscation.
	// When AllowUnencrypted is true and TLS is nil, Secret may be empty;
	// plain-TCP packets without FlagUnencrypted are still accepted and
	// deobfuscated using the empty secret per RFC 8907 §4.5.
	Secret string

	// TLS enables RFC 9887 TACACS+ over TLS on [Server.Listener] when non-nil.
	// If Certificates, GetCertificate, and GetConfigForClient are all empty,
	// [Server.Start] generates an ephemeral self-signed loopback certificate
	// without mutating TLS. Independently, when ClientAuth verifies client
	// certificates ([tls.VerifyClientCertIfGiven] or
	// [tls.RequireAndVerifyClientCert]) and ClientCAs is nil, [Server.Start]
	// generates an ephemeral client CA for [Server.IssueClientCert] (and
	// populates a default client certificate on [Server.ClientTLSConfig] when
	// the server certificate was also generated).
	//
	// Over TLS, hooks may still clear [FlagUnencrypted] on
	// [Exchange.ResponseHeader] to inject non-compliant MD5-obfuscated replies
	// for negative testing.
	TLS *tls.Config

	// AllowUnencrypted permits FlagUnencrypted packets on plain TCP connections.
	// TLS connections always permit FlagUnencrypted per RFC 9887. When
	// AllowUnencrypted is true and Secret is empty on plain TCP, packets with
	// Flags == 0 are still accepted and deobfuscated with the empty secret.
	AllowUnencrypted bool

	// DisableSingleConnect prevents negotiating FlagSingleConnect.
	DisableSingleConnect bool

	// MaxBodyLength caps accepted TACACS+ packet body sizes. Zero defaults to
	// [MaxBodyLength] (65535).
	MaxBodyLength uint32

	t testing.TB

	mu             lock.Mutex
	started        bool
	closed         bool
	serveErr       error
	ctx            context.Context
	cancel         context.CancelFunc
	closeDone      chan struct{}
	notify         chan struct{}
	wg             sync.WaitGroup
	streamLn       net.Listener
	conns          map[net.Conn]struct{}
	pki            *tlstest.PKI
	users          map[string]userRecord
	enablePassword string
	hasEnablePass  bool
	delay          time.Duration
	onRequest      func(*Exchange)
	requests       []RecordedRequest
	reqGen         uint64

	reqCount atomic.Int64
}

// NewServer starts a plain-TCP TACACS+ [Server] bound to t and registers
// [Server.Close] with t.Cleanup.
func NewServer(t testing.TB, secret string) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Secret = secret
	s.Start()
	return s
}

// NewTLSServer starts a TACACS+ over TLS 1.3 [Server] (RFC 9887) with an
// ephemeral self-signed loopback certificate bound to t and registers
// [Server.Close] with t.Cleanup.
func NewTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	s.AllowUnencrypted = true
	s.Start()
	return s
}

// NewMTLSServer starts a mutual-TLS TACACS+ over TLS 1.3 [Server] (RFC 9887)
// bound to t, requiring and verifying client certificates against an ephemeral
// generated client CA, and registers [Server.Close] with t.Cleanup.
func NewMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	s.AllowUnencrypted = true
	s.Start()
	return s
}

// NewUnstartedServer returns an unstarted [Server].
//
// Errors are reported on t, and [Server.Close] is registered with t.Cleanup.
// Pass nil outside a test: errors then go to the [log] package and the caller
// must call Close.
func NewUnstartedServer(t testing.TB) *Server {
	s := &Server{
		notify: make(chan struct{}),
		conns:  make(map[net.Conn]struct{}),
	}
	s.t = t
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Start binds a loopback TCP listener if Listener is nil and begins serving.
//
// Start panics if the server is already started or closed, if TLS is nil while
// Secret is empty and AllowUnencrypted is false, if Listener.Addr returns nil,
// if TLS specifies MinVersion or MaxVersion below TLS 1.3 (RFC 9887) or
// MinVersion > MaxVersion, or if ephemeral TLS certificate generation fails.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("tacacstest: Server already started")
	}
	if s.closed {
		panic("tacacstest: Server already closed")
	}
	if s.TLS == nil && s.Secret == "" && !s.AllowUnencrypted {
		panic("tacacstest: Server.Secret must not be empty when TLS is nil and AllowUnencrypted is false")
	}
	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	if s.Listener == nil {
		s.Listener = nettest.ListenLoopbackTCP("tacacstest")
	}
	localAddr := s.Listener.Addr()
	if localAddr == nil {
		panic("tacacstest: Server.Listener.Addr returned nil")
	}
	s.Addr = nettest.DialableAddr(localAddr)

	ln := s.Listener
	isTLS := s.TLS != nil
	if isTLS {
		cfg := s.TLS.Clone()
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS13
		} else if cfg.MinVersion < tls.VersionTLS13 {
			panic("tacacstest: Server.TLS.MinVersion must be at least TLS 1.3 (RFC 9887)")
		}
		if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
			panic("tacacstest: Server.TLS.MaxVersion must be at least TLS 1.3 (RFC 9887)")
		}
		pki, err := tlstest.SetupServerWithAddrs("tacacstest", cfg, localAddr)
		if err != nil {
			panic(err)
		}
		s.pki = pki
		ln = tls.NewListener(s.Listener, cfg)
	}
	s.streamLn = ln

	maxBody := s.MaxBodyLength
	if maxBody == 0 {
		maxBody = MaxBodyLength
	}

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.started = true
	s.wg.Add(1)
	go s.serve(s.ctx, ln, isTLS, maxBody)
}

// Close cancels active delays, closes the listener and active connections,
// wakes blocked [Server.WaitForRequest] callers, and waits for all goroutines.
// Close is idempotent and safe before [Server.Start].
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
	cancel := s.cancel
	ln := s.streamLn
	if ln == nil {
		ln = s.Listener
	}
	activeConns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		activeConns = append(activeConns, c)
	}
	s.broadcastLocked()
	s.mu.Unlock()

	defer close(done)
	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range activeConns {
		if tc, ok := c.(*tls.Conn); ok {
			// tls.Conn.Close can block for 5 s sending close_notify to a peer
			// that does not read.
			c = tc.NetConn()
		}
		_ = c.Close()
	}
	if wasStarted {
		s.wg.Wait()
	}
}

// Certificate returns a fresh copy of the generated self-signed certificate, or
// nil if TLS is disabled or caller-supplied certificates are used.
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

// ClientTLSConfig returns a fresh [*tls.Config] configured for RFC 9887 TLS 1.3
// and trusting the generated loopback certificate (and carrying a generated
// default client certificate when mTLS was configured with generated
// ClientCAs), or nil if [Server.Certificate] returns nil.
func (s *Server) ClientTLSConfig() *tls.Config {
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.ClientTLSConfig("localhost", tls.VersionTLS13)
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
	return pki.IssueClientCert("tacacstest", commonName)
}

// SetUser registers or replaces a user with optional authorization AV pairs
// (such as "service=shell" or "priv-lvl=15") returned in [AuthorStatusPassAdd]
// responses. Panics if len(authorArgs) > 255 or any argument exceeds 255 bytes
// (RFC 8907 wire limits).
func (s *Server) SetUser(username, password string, authorArgs ...string) {
	if len(authorArgs) > 255 {
		panic(fmt.Sprintf("tacacstest: SetUser %q has %d authorArgs, maximum is 255 (RFC 8907)", username, len(authorArgs)))
	}
	for i, arg := range authorArgs {
		if len(arg) > 255 {
			panic(fmt.Sprintf("tacacstest: SetUser %q authorArgs[%d] length %d exceeds 255 bytes (RFC 8907)", username, i, len(arg)))
		}
	}
	u := userRecord{
		Password:   password,
		AuthorArgs: slices.Clone(authorArgs),
	}
	s.mu.Lock()
	if s.users == nil {
		s.users = make(map[string]userRecord)
	}
	s.users[username] = u
	s.mu.Unlock()
}

// DeleteUser removes username from the server's user table.
func (s *Server) DeleteUser(username string) {
	s.mu.Lock()
	delete(s.users, username)
	s.mu.Unlock()
}

// SetEnablePassword configures the password checked for [AuthenServiceEnable]
// ASCII requests. Calling SetEnablePassword("") configures an empty enable
// password that matches empty password replies, whereas never calling
// SetEnablePassword rejects all [AuthenServiceEnable] attempts.
func (s *Server) SetEnablePassword(password string) {
	s.mu.Lock()
	s.enablePassword = password
	s.hasEnablePass = true
	s.mu.Unlock()
}

// SetDelay configures the default close-aware response delay pre-populated into
// [Exchange.Delay] before calling the [Server.SetOnRequest] hook and applied to
// non-dropped, non-aborted replies. Negative durations clamp to 0.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	s.delay = max(d, 0)
	s.mu.Unlock()
}

// SetOnRequest registers a per-request hook that may safely call other [Server]
// methods except [Server.Close]. Pass nil to restore default AAA behavior.
//
// The hook runs for valid packets and for packets that produce a protocol-error
// reply ([ErrUnencryptedRequired], [ErrUnencryptedDisallowed], or a body parse
// error such as a mismatched secret; in those cases all typed body fields on
// [Exchange] are nil). It is not called for framing errors (truncated header or
// body, body exceeding [Server.MaxBodyLength]), unsupported major versions, or
// unknown packet types, which are rejected by [ReadPacketFrame] and close the
// connection directly without recording. It is also not called for valid-header
// protocol errors (invalid sequence numbers, duplicate session starts, unknown
// sessions, or mid-session packet-type mismatches), which record the header and
// close the connection directly.
func (s *Server) SetOnRequest(fn func(*Exchange)) {
	s.mu.Lock()
	s.onRequest = fn
	s.mu.Unlock()
}

// RequestCount returns the total number of received TACACS+ frames.
func (s *Server) RequestCount() int { return int(s.reqCount.Load()) }

// Requests returns a deep-copied snapshot of all requests recorded since
// [Server.Start] or the last [Server.ResetRequests].
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		return nil
	}
	out := make([]RecordedRequest, len(s.requests))
	for i, r := range s.requests {
		out[i] = cloneRecordedRequest(r)
	}
	return out
}

// ResetRequests clears recorded requests while keeping [RecordedRequest.Seq]
// and [Server.RequestCount] monotonically increasing. Active
// [Server.WaitForRequest] callers are woken to clear their seen-request
// tracking and continue blocking for subsequent matching requests (until a
// match arrives, ctx is canceled, the server is closed, or the listener fails).
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.requests = nil
	s.reqGen++
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitForRequest blocks until a recorded request satisfies pred, or until ctx
// is canceled, the server is closed, or the listener fails. Already-recorded
// requests are checked first in arrival order. pred is evaluated outside the
// server mutex on detached copies. Calling [Server.ResetRequests] concurrently
// with WaitForRequest may still return a request snapshotted before the reset;
// call [Server.ResetRequests] before starting the next WaitForRequest to
// separate test phases. Panics if pred is nil.
func (s *Server) WaitForRequest(ctx context.Context, pred func(RecordedRequest) bool) (RecordedRequest, error) {
	if pred == nil {
		panic("tacacstest: WaitForRequest predicate is nil")
	}
	var seen map[int]struct{}
	var gen uint64
	haveGen := false
	var ctxErr error

	for {
		s.mu.Lock()
		if !haveGen {
			gen = s.reqGen
			haveGen = true
		} else if s.reqGen != gen {
			gen = s.reqGen
			clear(seen)
		}
		var batch []RecordedRequest
		for _, r := range s.requests {
			if _, ok := seen[r.Seq]; ok {
				continue
			}
			if seen == nil {
				seen = make(map[int]struct{})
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
			return RecordedRequest{}, fmt.Errorf("tacacstest: WaitForRequest failed: %w", ctxErr)
		}
		if closed {
			return RecordedRequest{}, fmt.Errorf("tacacstest: WaitForRequest aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return RecordedRequest{}, fmt.Errorf("tacacstest: WaitForRequest aborted: %w", serveErr)
		}
		select {
		case <-ch:
		case <-ctx.Done():
			// Scan once more: a request recorded by now must win over ctx.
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

func (s *Server) snapshotConfig() coreConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	var users map[string]userRecord
	if len(s.users) > 0 {
		users = make(map[string]userRecord, len(s.users))
		for k, v := range s.users {
			users[k] = cloneUserRecord(v)
		}
	}
	return coreConfig{
		secret:             s.Secret,
		allowUnencrypted:   s.AllowUnencrypted,
		allowSingleConnect: !s.DisableSingleConnect,
		users:              users,
		enablePassword:     s.enablePassword,
		hasEnablePassword:  s.hasEnablePass,
		delay:              s.delay,
		onRequest:          s.onRequest,
	}
}

func (s *Server) recordRequest(rec RecordedRequest) {
	cloned := cloneRecordedRequest(rec)
	s.mu.Lock()
	if !s.closed {
		n := len(s.requests)
		if n == 0 || s.requests[n-1].Seq <= cloned.Seq {
			s.requests = append(s.requests, cloned)
		} else {
			idx, _ := slices.BinarySearchFunc(s.requests, cloned.Seq, func(elem RecordedRequest, target int) int {
				return cmp.Compare(elem.Seq, target)
			})
			s.requests = slices.Insert(s.requests, idx, cloned)
		}
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

func (s *Server) serve(ctx context.Context, ln net.Listener, isTLS bool, maxBody uint32) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		wasClosing := ctx.Err() != nil
		if err != nil {
			if !wasClosing {
				s.failServe(err)
				if !errors.Is(err, net.ErrClosed) {
					s.reportError("tacacstest: accept failed: %v", err)
				}
			}
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
			}()
			s.handleConn(ctx, conn, isTLS, maxBody)
		}()
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn, isTLS bool, maxBody uint32) {
	remoteAP, _ := nettest.AddrToAddrPort(conn.RemoteAddr())
	state := newConnState()

	var tlsState *tls.ConnectionState
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				if s.t != nil {
					s.t.Logf("tacacstest: TLS handshake from %v failed: %v", conn.RemoteAddr(), err)
				}
			}
			return
		}
		st := tc.ConnectionState()
		tlsState = &st
	}

	for {
		hdr, wireRaw, err := ReadPacketFrame(conn, maxBody)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				if s.t != nil {
					s.t.Logf("tacacstest: frame read from %v ended: %v", conn.RemoteAddr(), err)
				}
			}
			return
		}

		arrivalNow := time.Now().UTC()
		seq := int(s.reqCount.Add(1))
		cfg := s.snapshotConfig()
		// RFC 9887 §4 obsoletes MD5 obfuscation over TLS.
		bodyRaw := bytes.Clone(wireRaw[HeaderLength:])
		if !isTLS {
			bodyRaw = CryptBody(hdr, cfg.secret, bodyRaw)
		}

		plan := cfg.processPacket(seq, remoteAP, state, hdr, wireRaw, bodyRaw, isTLS)
		plan.request.ReceivedAt = arrivalNow
		plan.request.TLS = tlsState
		if plan.err != nil && s.t != nil {
			s.t.Logf("tacacstest: rejecting packet from %v: %v", conn.RemoteAddr(), plan.err)
		}
		if plan.exchange == nil {
			s.recordRequest(plan.request)
			return
		}
		if cfg.onRequest != nil {
			plan.exchange.TLS = tlstest.CloneConnectionState(tlsState)
		}

		if cfg.onRequest != nil && !s.invokeOnRequest(cfg.onRequest, plan.exchange, plan.request) {
			return
		}

		replyWire, rec, closeConn, err := cfg.commitPlan(state, plan)
		s.recordRequest(rec)
		if err != nil {
			if ctx.Err() == nil {
				s.reportError("tacacstest: encode reply failed: %v", err)
			}
			return
		}

		if plan.exchange.action != actionDrop && plan.exchange.action != actionAbort {
			delay := max(plan.exchange.Delay, 0)
			if !nettest.SleepContext(ctx, delay) {
				return
			}
			if len(replyWire) > 0 {
				if err := writeAll(conn, replyWire); err != nil {
					return
				}
			}
		}

		if closeConn {
			return
		}
	}
}

// invokeOnRequest records rec itself when fn does not return, because after
// runtime.Goexit only deferred calls run.
func (s *Server) invokeOnRequest(fn func(*Exchange), ex *Exchange, rec RecordedRequest) (ok bool) {
	normalReturn := false
	defer func() {
		if !normalReturn {
			s.recordRequest(rec)
		}
		if p := recover(); p != nil {
			s.reportError("tacacstest: panic in OnRequest: %v", p)
			ok = false
		} else if !normalReturn {
			s.reportError("tacacstest: OnRequest exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
