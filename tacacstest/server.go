package tacacstest

import (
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

	"github.com/amikai/testkit/internal/tlstest"
)

// UserOption configures a user added via [Server.SetUser].
type UserOption func(*userRecord)

// WithAuthorArgs sets the authorization AV pairs returned in
// [AuthorStatusPassAdd] responses for the user.
func WithAuthorArgs(args ...string) UserOption {
	cloned := slices.Clone(args)
	return func(u *userRecord) {
		u.AuthorArgs = slices.Clone(cloned)
	}
}

// WithPrivLevel sets the privilege level for the user. During authorization,
// priv-lvl=<level> is appended when the user's AuthorArgs do not already
// contain a priv-lvl entry.
func WithPrivLevel(level uint8) UserOption {
	return func(u *userRecord) {
		u.PrivLevel = level
		u.HasPrivLevel = true
	}
}

// Server is an in-process TACACS+ server supporting TCP (RFC 8907) and TLS
// (RFC 9887).
//
// [NewServer], [NewTestServer], [NewTLSServer], [NewTestTLSServer],
// [NewMTLSServer], [NewTestMTLSServer], and [Server.Start] with a nil
// [Server.Listener] bind real OS sockets and must not be used inside a
// [testing/synctest] bubble. See the package documentation for use inside a
// bubble.
type Server struct {
	// Addr is the dialable host:port populated by [Server.Start].
	Addr string

	// Listener is an optional [net.Listener] configured before [Server.Start].
	Listener net.Listener

	// Secret is the TACACS+ shared secret used for RFC 8907 §4.5 obfuscation.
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
	TLS *tls.Config

	// AllowUnencrypted permits FlagUnencrypted packets on plain TCP connections.
	// TLS connections always permit FlagUnencrypted per RFC 9887.
	AllowUnencrypted bool

	// DisableSingleConnect prevents negotiating FlagSingleConnect.
	DisableSingleConnect bool

	// MaxBodyLength caps accepted TACACS+ packet body sizes. Zero defaults to
	// [MaxBodyLength] (65535).
	MaxBodyLength uint32

	t testing.TB

	mu             sync.Mutex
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
	onPacket       func(*Exchange)
	records        []Record
	recGen         uint64

	reqCount atomic.Int64
}

// NewServer starts and returns a plain-TCP TACACS+ [Server] bound to loopback.
func NewServer(secret string) *Server {
	s := NewUnstartedServer()
	s.Secret = secret
	s.Start()
	return s
}

// NewTestServer starts a plain-TCP TACACS+ [Server] bound to t and registers
// [Server.Close] with t.Cleanup.
func NewTestServer(t testing.TB, secret string) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.Secret = secret
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewTLSServer starts and returns a TACACS+ over TLS 1.3 [Server] (RFC 9887)
// with an ephemeral self-signed loopback certificate.
func NewTLSServer() *Server {
	s := NewUnstartedServer()
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	s.AllowUnencrypted = true
	s.Start()
	return s
}

// NewTestTLSServer starts a TACACS+ over TLS 1.3 [Server] (RFC 9887) bound to t
// and registers [Server.Close] with t.Cleanup.
func NewTestTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	s.AllowUnencrypted = true
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewMTLSServer starts and returns a mutual-TLS TACACS+ over TLS 1.3 [Server]
// (RFC 9887) requiring and verifying client certificates against an ephemeral
// generated client CA.
func NewMTLSServer() *Server {
	s := NewUnstartedServer()
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	s.AllowUnencrypted = true
	s.Start()
	return s
}

// NewTestMTLSServer starts a mutual-TLS TACACS+ over TLS 1.3 [Server] (RFC 9887)
// bound to t requiring and verifying client certificates.
func NewTestMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	s.AllowUnencrypted = true
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewUnstartedServer returns an unstarted [Server].
func NewUnstartedServer() *Server {
	return &Server{
		notify: make(chan struct{}),
		conns:  make(map[net.Conn]struct{}),
	}
}

// Start binds a loopback TCP listener if Listener is nil and begins serving.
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
		s.Listener = listenLoopbackTCP()
	}
	localAddr := s.Listener.Addr()
	if localAddr == nil {
		panic("tacacstest: Server.Listener.Addr returned nil")
	}
	s.Addr = dialableAddr(localAddr)

	ln := s.Listener
	isTLS := s.TLS != nil
	if isTLS {
		cfg := s.TLS.Clone()
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS13
		} else if cfg.MinVersion < tls.VersionTLS13 {
			panic("tacacstest: Server.TLS.MinVersion must be at least TLS 1.3 (RFC 9887)")
		}
		pki, err := tlstest.SetupServer("tacacstest", cfg)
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
// wakes blocked [Server.WaitFor] callers, and waits for all goroutines.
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

// SetUser registers or replaces a user and optional authorization settings.
func (s *Server) SetUser(username, password string, opts ...UserOption) {
	u := userRecord{Password: password}
	for _, opt := range opts {
		if opt != nil {
			opt(&u)
		}
	}
	s.mu.Lock()
	if s.users == nil {
		s.users = make(map[string]userRecord)
	}
	s.users[username] = cloneUserRecord(u)
	s.mu.Unlock()
}

// DeleteUser removes username from the server's user table.
func (s *Server) DeleteUser(username string) {
	s.mu.Lock()
	delete(s.users, username)
	s.mu.Unlock()
}

// SetEnablePassword configures the password checked for [AuthenServiceEnable]
// ASCII requests.
func (s *Server) SetEnablePassword(password string) {
	s.mu.Lock()
	s.enablePassword = password
	s.hasEnablePass = true
	s.mu.Unlock()
}

// SetDelay configures a fixed close-aware response delay applied to non-dropped
// replies. Negative durations clamp to 0.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	s.delay = max(d, 0)
	s.mu.Unlock()
}

// SetOnPacket registers a per-packet hook invoked without holding the server
// lock. Pass nil to restore default AAA behavior.
func (s *Server) SetOnPacket(fn func(*Exchange)) {
	s.mu.Lock()
	s.onPacket = fn
	s.mu.Unlock()
}

// RequestCount returns the total number of received TACACS+ frames.
func (s *Server) RequestCount() int { return int(s.reqCount.Load()) }

// Records returns a deep-copied snapshot of all packets recorded since
// [Server.Start] or the last [Server.ResetRecords].
func (s *Server) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.records) == 0 {
		return nil
	}
	out := make([]Record, len(s.records))
	for i, r := range s.records {
		out[i] = cloneRecord(r)
	}
	return out
}

// ResetRecords clears recorded packets while keeping [Record.Seq] and
// [Server.RequestCount] monotonically increasing. Active [Server.WaitFor]
// callers are woken.
func (s *Server) ResetRecords() {
	s.mu.Lock()
	s.records = nil
	s.recGen++
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitFor blocks until a recorded packet satisfies match, or until ctx is
// canceled, the server is closed, or the listener fails. Already-recorded
// packets are checked first in arrival order. match is evaluated outside the
// server mutex on detached copies. Calling [Server.ResetRecords] concurrently
// with WaitFor may still return a packet snapshotted before the reset; call
// [Server.ResetRecords] before starting the next WaitFor to separate test
// phases. Panics if match is nil.
func (s *Server) WaitFor(ctx context.Context, match func(Record) bool) (Record, error) {
	if match == nil {
		panic("tacacstest: WaitFor predicate is nil")
	}
	scanned := 0
	var gen uint64
	haveGen := false

	for {
		s.mu.Lock()
		if !haveGen {
			gen = s.recGen
			haveGen = true
		} else if s.recGen != gen {
			gen = s.recGen
			scanned = 0
		}
		var batch []Record
		if scanned < len(s.records) {
			batch = make([]Record, len(s.records)-scanned)
			for i, r := range s.records[scanned:] {
				batch[i] = cloneRecord(r)
			}
			scanned = len(s.records)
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
		if closed {
			return Record{}, fmt.Errorf("tacacstest: WaitFor aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return Record{}, fmt.Errorf("tacacstest: WaitFor aborted: %w", serveErr)
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return Record{}, fmt.Errorf("tacacstest: WaitFor failed: %w", ctx.Err())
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
		onPacket:           s.onPacket,
	}
}

func (s *Server) recordPacket(rec Record) {
	s.mu.Lock()
	if !s.closed {
		s.records = append(s.records, cloneRecord(rec))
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
	remoteAP, _ := addrToAddrPort(conn.RemoteAddr())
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
		hdr, wireRaw, obfBody, err := ReadPacketFrame(conn, maxBody)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				if s.t != nil {
					s.t.Logf("tacacstest: frame read from %v ended: %v", conn.RemoteAddr(), err)
				}
			}
			return
		}

		seq := int(s.reqCount.Add(1))
		cfg := s.snapshotConfig()
		// RFC 9887 §4 obsoletes MD5 obfuscation over TLS.
		bodyRaw := obfBody
		if !isTLS {
			bodyRaw = CryptBody(hdr, cfg.secret, obfBody)
		}

		plan := cfg.processPacket(seq, remoteAP, state, hdr, wireRaw, bodyRaw, isTLS)
		plan.record.TLS = tlsState
		if plan.exchange == nil {
			s.recordPacket(plan.record)
			return
		}
		if cfg.onPacket != nil {
			plan.exchange.TLSState = tlstest.CloneConnectionState(tlsState)
		}

		defaultClose := plan.exchange.CloseConn
		if cfg.onPacket != nil && !s.invokeOnPacket(cfg.onPacket, plan.exchange) {
			return
		}

		replyWire, rec, closeConn, err := cfg.commitPlan(state, plan, defaultClose)
		if err != nil {
			if ctx.Err() == nil {
				s.reportError("tacacstest: encode reply failed: %v", err)
			}
			return
		}

		s.recordPacket(rec)

		if plan.exchange.action != actionDrop && plan.exchange.action != actionAbort {
			delay := responseDelay(cfg.delay, plan.exchange.ProcessingDelay)
			if !sleepContext(ctx, delay) {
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

func (s *Server) invokeOnPacket(fn func(*Exchange), ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("tacacstest: panic in OnPacket: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("tacacstest: OnPacket exited via runtime.Goexit")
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
