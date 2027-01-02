package smtptest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
)

// Server is an in-process SMTP server test double for testing SMTP clients.
// It accepts mail over plaintext TCP, STARTTLS (RFC 3207), implicit TLS
// (RFC 8314), or an injected [net.Listener], records every accepted message,
// and offers protocol replies to the hook set by [Server.SetOnExchange] for
// fault injection. Replies to framing errors and over-long command and AUTH
// continuation lines bypass the hook; an over-long message line is reported at
// [StageDataEnd].
//
// # Commands and framing
//
// Server implements RFC 5321 commands (greeting, EHLO, HELO, MAIL including
// the null reverse-path, RCPT, DATA, RSET, NOOP, QUIT, VRFY returning 252, and
// HELP) plus CHUNKING (BDAT, RFC 3030), and advertises PIPELINING (RFC 2920),
// SIZE (RFC 1870), 8BITMIME (RFC 6152), SMTPUTF8 (RFC 6531), CHUNKING
// (RFC 3030), STARTTLS (RFC 3207), and AUTH (RFC 4954). EXPN, TURN, ETRN,
// SEND, SOML, and SAML return 502.
//
// A bare CR or LF in command lines or DATA bodies closes the connection to
// reject SMTP smuggling and surface client line-ending bugs; a lone CR with no
// following byte yet waits for the next byte or EOF so TCP segmentation of CR
// and LF across packets works, and closes immediately once any non-LF byte or
// EOF arrives. Command lines are limited to 512 octets (plus 26 for MAIL SIZE=,
// 500 for MAIL AUTH=, and 10 for MAIL SMTPUTF8), and AUTH continuation lines
// are limited to 12288 octets plus CRLF; longer lines return 500 and keep the
// session open. A DATA line over 1000 octets including CRLF (998 content bytes)
// or a message larger than [Server.MaxMessageSize] (default 10 MiB across DATA
// and BDAT) is drained and rejected with 554 or 552. BDAT transfers exact octet
// counts without dot-stuffing, drains the declared chunk octets before issuing
// 530, 503, or 552 so the stream stays synchronized, and cannot be mixed with
// DATA in one transaction. Each transaction accepts up to 1000
// recipients before returning "452 4.5.3 Too many recipients". BINARYMIME,
// ENHANCEDSTATUSCODES, DSN (RFC 3461), LMTP, relaying, XOAUTH2, and SCRAM are
// out of scope. Server does not parse headers or MIME; use [net/mail] on
// [Message.Data].
//
// # TLS, authentication, and failure transcripts
//
// Because [net/smtp.SendMail] upgrades to STARTTLS automatically and checks
// system roots, pair [net/smtp.SendMail] with a plaintext server or drive
// [net/smtp.Client] directly with [Server.ClientTLSConfig]. After STARTTLS,
// Server discards plaintext EHLO and AUTH state, waits for a new EHLO without
// sending a second greeting, and rejects pre-buffered plaintext bytes after
// STARTTLS with "554 5.5.1" (CVE-2011-0411). When users are registered,
// STARTTLS servers require TLS before AUTH ("504 5.5.4" in cleartext), while
// plaintext servers allow cleartext AUTH. Under GODEBUG=fips140=only, CRAM-MD5
// is omitted and returns 504.
//
// Servers bound to a non-nil [testing.TB] record redacted transcripts for up
// to the 32 most recent connections (64 KiB each) and log them via t.Logf on
// cleanup when the test failed. Transcripts redact AUTH payloads, MAIL AUTH=
// values, DATA and BDAT bodies, [Exchange.SendRaw] bytes, and unknown
// commands, and switch to byte-count and status-code summaries on a connection
// after an AUTH failure, rejected AUTH or DATA command, invalid BDAT syntax,
// or over-long line.
//
// # testing/synctest
//
// [NewServer], [NewSTARTTLSServer], [NewTLSServer], [NewMTLSServer], and
// [Server.Start] or [Server.StartTLS] with a nil [Server.Listener] bind real
// OS sockets and must not be used inside a [testing/synctest] bubble. Inside a
// bubble, construct a Server with [NewUnstartedServer], assign an in-memory
// listener from [github.com/amikai/antlion/wiretest] to [Server.Listener]
// before calling [Server.Start] or [Server.StartTLS], and wrap implicit-TLS
// client connections with [crypto/tls.Client] and [Server.ClientTLSConfig].
type Server struct {
	// Addr is the dialable address populated by [Server.Start] or
	// [Server.StartTLS] (read-only afterward). Unspecified IP addresses rewrite
	// to 127.0.0.1:<port> or [::1]:<port>.
	Addr string

	// Listener is an optional stream endpoint configured before [Server.Start]
	// or [Server.StartTLS]. If nil, [Server.Start] binds tcp4 127.0.0.1:0
	// (falling back to tcp6 [::1]:0).
	Listener net.Listener

	// TLS enables STARTTLS under [Server.Start], or implicit TLS under
	// [Server.StartTLS]. If Certificates, GetCertificate, and
	// GetConfigForClient are all empty, the server generates an ephemeral
	// self-signed loopback certificate and disables TLS session tickets on a
	// cloned config without mutating TLS. Independently, when ClientAuth
	// verifies client certificates ([tls.VerifyClientCertIfGiven] or
	// [tls.RequireAndVerifyClientCert]) and ClientCAs is nil, the server
	// generates an ephemeral client CA for [Server.IssueClientCert] (and
	// populates a default client certificate on [Server.ClientTLSConfig] when
	// the server certificate was also generated).
	TLS *tls.Config

	// Hostname is the domain announced in the greeting and EHLO reply.
	// Defaults to "localhost". It must be printable ASCII without spaces;
	// otherwise [Server.Start] panics.
	Hostname string

	// MaxMessageSize caps the accepted message size in bytes (dot-unstuffed for
	// DATA, raw chunk octets for BDAT) and is advertised through the SIZE
	// extension. Zero means 10 MiB; negative values panic at [Server.Start].
	MaxMessageSize int64

	t           testing.TB
	transcripts *transcriptStore

	mu        lock.Mutex
	started   bool
	closed    bool
	serveErr  error
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	wg        sync.WaitGroup

	conns       map[int]net.Conn
	tlsConfig   *tls.Config
	implicitTLS bool
	pki         *tlstest.PKI
	hostname    string
	maxSize     int64

	users       map[string]string
	requireTLS  bool
	onExchange  func(*Exchange)
	connSeq     int
	exchangeSeq int
	cramSeq     atomic.Uint64

	msgs   []Message
	seq    int
	gen    uint64
	notify chan struct{}
}

// Message is one accepted mail transaction.
type Message struct {
	Seq        int       // 1-based capture sequence, monotonic across [Server.Reset]
	ConnID     int       // 1-based connection sequence
	ReceivedAt time.Time // capture time in UTC
	RemoteAddr string    // client address

	Helo     string               // EHLO or HELO argument
	ESMTP    bool                 // session opened with EHLO
	AuthUser string               // authenticated user, or "" without AUTH
	TLS      *tls.ConnectionState // non-nil when the session was TLS-protected

	From       string   // reverse-path without angle brackets; "" for the null sender
	MailParams []string // MAIL FROM parameters as sent, such as "SIZE=123"
	To         []string // accepted recipients in order
	Data       []byte   // message content: dot-unstuffed CRLF lines without terminator for DATA, or raw chunk octets for BDAT
}

// NewServer starts a plaintext loopback [Server] bound to t, registers
// [Server.Close] with t.Cleanup, reports panics in the hook set by
// [Server.SetOnExchange] and unexpected errors via t.Errorf, and logs
// per-connection failure transcripts via t.Logf if the test fails. Do not call
// inside a [testing/synctest] bubble.
func NewServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Start()
	return s
}

// NewSTARTTLSServer starts a loopback [Server] bound to t like [NewServer]
// that advertises STARTTLS with an ephemeral self-signed loopback certificate
// and registers [Server.Close] with t.Cleanup. Do not call inside a
// [testing/synctest] bubble.
func NewSTARTTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.TLS = &tls.Config{}
	s.Start()
	return s
}

// NewTLSServer starts an implicit-TLS ("smtps") loopback [Server] bound to t
// like [NewServer] with an ephemeral self-signed loopback certificate and
// registers [Server.Close] with t.Cleanup. Do not call inside a
// [testing/synctest] bubble.
func NewTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.StartTLS()
	return s
}

// NewMTLSServer starts a mutual-TLS implicit-TLS ("smtps") loopback [Server]
// bound to t like [NewServer], requiring and verifying client certificates
// against an ephemeral generated client CA, and registers [Server.Close] with
// t.Cleanup. Do not call inside a [testing/synctest] bubble.
func NewMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	s.StartTLS()
	return s
}

func (s *Server) closeTest() {
	s.Close()
	if s.t.Failed() {
		s.transcripts.logTo(s.t)
	}
}

// NewUnstartedServer returns an unstarted [Server]. Configure [Server.Listener],
// [Server.TLS], [Server.Hostname], and [Server.MaxMessageSize] before calling
// [Server.Start] or [Server.StartTLS].
//
// Errors are reported on t, [Server.Close] is registered with t.Cleanup, and
// session transcripts are logged if t fails. Pass nil outside a test: errors
// then go to the [log] package and the caller must call Close.
func NewUnstartedServer(t testing.TB) *Server {
	s := &Server{
		notify: make(chan struct{}),
	}
	if t != nil {
		s.t = t
		s.transcripts = &transcriptStore{}
		t.Cleanup(s.closeTest)
	}
	return s
}

// Start begins serving plaintext SMTP, advertising STARTTLS when TLS is
// non-nil. Start panics if already started, closed, or misconfigured.
func (s *Server) Start() { s.start(false) }

// StartTLS begins serving implicit-TLS SMTP (RFC 8314), using an empty
// tls.Config when TLS is nil. StartTLS panics if already started, closed, or
// misconfigured.
func (s *Server) StartTLS() { s.start(true) }

func (s *Server) start(implicit bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("smtptest: Server already started")
	}
	if s.closed {
		panic("smtptest: Server already closed")
	}
	if s.MaxMessageSize < 0 {
		panic("smtptest: Server.MaxMessageSize must not be negative")
	}
	host := s.Hostname
	if host == "" {
		host = "localhost"
	}
	if !printableToken(host) {
		panic(fmt.Sprintf("smtptest: Server.Hostname %q must be printable ASCII without spaces", host))
	}
	s.hostname = host
	s.maxSize = s.MaxMessageSize
	if s.maxSize == 0 {
		s.maxSize = defaultMaxSize
	}

	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	if s.Listener == nil {
		s.Listener = nettest.ListenLoopbackTCP("smtptest")
	}
	localAddr := s.Listener.Addr()
	if localAddr == nil {
		panic("smtptest: Server.Listener.Addr returned nil")
	}

	if implicit && s.TLS == nil {
		s.TLS = &tls.Config{}
	}
	if s.TLS != nil {
		cfg := s.TLS.Clone()
		pki, err := tlstest.SetupServerWithAddrs("smtptest", cfg, localAddr)
		if err != nil {
			panic(err)
		}
		s.pki = pki
		s.tlsConfig = cfg
		s.implicitTLS = implicit
	}
	s.Addr = nettest.DialableAddr(localAddr)

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.conns = make(map[int]net.Conn)
	s.started = true

	s.wg.Add(1)
	go s.serve(s.ctx, s.Listener)
}

// Certificate returns a fresh copy of the self-signed certificate generated
// for a TLS Server, or nil if the Server does not use TLS or uses
// caller-supplied certificates.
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

// ClientTLSConfig returns a fresh [*tls.Config] that trusts the generated
// loopback certificate (valid for 127.0.0.1, ::1, and localhost, and carrying
// a generated default client certificate when mTLS was configured with
// generated ClientCAs), or nil if [Server.Certificate] returns nil.
func (s *Server) ClientTLSConfig() *tls.Config {
	s.mu.Lock()
	pki := s.pki
	addr := s.Addr
	s.mu.Unlock()

	serverName := "localhost"
	if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
		if cert := pki.Certificate(); cert != nil && cert.VerifyHostname(host) == nil {
			serverName = host
		}
	}
	return pki.ClientTLSConfig(serverName, 0)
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
	return pki.IssueClientCert("smtptest", commonName)
}

// Close stops accepting connections, closes the listener and active client
// connections, interrupts hook delays and TLS handshakes, wakes blocked
// [Server.Wait] and [Server.WaitFor] callers, and waits for all server
// goroutines to exit. Close is idempotent and safe to call on unstarted servers
// or concurrently from multiple goroutines.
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
	closeDone := make(chan struct{})
	s.closeDone = closeDone

	cancel := s.cancel
	ln := s.Listener
	activeConns := make([]net.Conn, 0, len(s.conns))
	for _, c := range s.conns {
		activeConns = append(activeConns, c)
	}
	s.broadcastLocked()
	s.mu.Unlock()

	defer close(closeDone)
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

// SetUser registers or replaces a user for AUTH PLAIN (RFC 4616), LOGIN, and
// CRAM-MD5 (RFC 2195, omitted under GODEBUG=fips140=only). While at least one
// user is registered, AUTH is advertised and MAIL from an unauthenticated
// session is rejected with 530 (a MAIL AUTH= parameter does not satisfy this).
// On a STARTTLS server AUTH is advertised and accepted only after STARTTLS.
// Per RFC 4616, AUTH PLAIN rejects empty passwords even if registered with an
// empty password, whereas AUTH LOGIN (and CRAM-MD5) accept them.
// SetUser panics if username is empty, because an empty authenticated user
// means "not authenticated".
func (s *Server) SetUser(username, password string) {
	if username == "" {
		panic("smtptest: SetUser username must not be empty")
	}
	s.mu.Lock()
	if s.users == nil {
		s.users = make(map[string]string)
	}
	s.users[username] = password
	s.mu.Unlock()
}

// DeleteUser removes username from the user table. Deleting the last user
// lifts the authentication requirement at the next MAIL. A session that
// already authenticated stays authenticated.
func (s *Server) DeleteUser(username string) {
	s.mu.Lock()
	delete(s.users, username)
	s.mu.Unlock()
}

// SetRequireTLS configures whether commands other than EHLO, HELO, NOOP,
// RSET, STARTTLS, and QUIT are rejected with 530 on a plaintext session.
// Unimplemented commands (EXPN, TURN, ETRN, SEND, SOML, SAML) still return 502
// and unknown commands still return 500 before the 530 check runs.
// While TLS is required, EHLO advertises AUTH only after TLS is active. For
// AUTH, 503 replies for an open mail transaction or an already-authenticated
// session take precedence. Setting require to true when [Server.TLS] is nil
// leaves STARTTLS unadvertised so plaintext clients cannot upgrade and continue
// to receive 530.
func (s *Server) SetRequireTLS(require bool) {
	s.mu.Lock()
	s.requireTLS = require
	s.mu.Unlock()
}

// SetOnExchange configures a hook offered every greeting, command reply, AUTH
// continuation reply, and end-of-data reply. Framing errors (a bare CR or
// LF), over-long command and AUTH continuation lines, and the STARTTLS
// pipelining rejection are answered without consulting the hook. Pass nil to
// restore default replies. See [Exchange] for the hook contract. Replies the
// hook sets appear in the failure transcript as sent, so do not echo
// credentials or [Exchange.Data] in them.
func (s *Server) SetOnExchange(fn func(*Exchange)) {
	s.mu.Lock()
	s.onExchange = fn
	s.mu.Unlock()
}

// Messages returns a snapshot copy of all messages accepted since
// [Server.Start] or the last [Server.Reset].
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}

// Count returns the number of messages accepted since [Server.Start] or the
// last [Server.Reset].
func (s *Server) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.msgs)
}

// Reset clears recorded messages and resets [Server.Count] to 0. [Message.Seq]
// continues increasing monotonically from [Server.Start]. Reset wakes active
// [Server.Wait] and [Server.WaitFor] callers.
func (s *Server) Reset() {
	s.mu.Lock()
	s.msgs = nil
	s.gen++
	s.broadcastLocked()
	s.mu.Unlock()
}

// Wait blocks until at least n messages have been accepted since [Server.Start]
// or the last [Server.Reset], or until ctx is canceled, the [Server] is closed,
// or the accept loop terminates unexpectedly. When satisfied, Wait returns a
// snapshot of all currently captured messages (len >= n). When unmet on
// cancellation or close, Wait returns the partial snapshot and an error
// wrapping ctx.Err(), [net.ErrClosed], or the terminal accept error.
func (s *Server) Wait(ctx context.Context, n int) ([]Message, error) {
	if n <= 0 {
		return s.Messages(), nil
	}
	for {
		s.mu.Lock()
		if len(s.msgs) >= n {
			snap := s.snapshotLocked()
			s.mu.Unlock()
			return snap, nil
		}
		if s.closed {
			snap := s.snapshotLocked()
			s.mu.Unlock()
			return snap, fmt.Errorf("smtptest: wait for %d messages (got %d): %w", n, len(snap), net.ErrClosed)
		}
		if s.serveErr != nil {
			snap := s.snapshotLocked()
			err := s.serveErr
			s.mu.Unlock()
			return snap, fmt.Errorf("smtptest: wait for %d messages (got %d): %w", n, len(snap), err)
		}
		ch := s.waitChanLocked()
		s.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			s.mu.Lock()
			snap := s.snapshotLocked()
			satisfied := len(snap) >= n
			s.mu.Unlock()
			if satisfied {
				return snap, nil
			}
			return snap, fmt.Errorf("smtptest: wait for %d messages (got %d): %w", n, len(snap), ctx.Err())
		}
	}
}

// WaitFor blocks until an accepted message satisfies match, or until ctx is
// canceled, the [Server] is closed, or the accept loop terminates unexpectedly.
// Already-captured messages are checked first in arrival order on detached
// [Message] copies, and match may safely call other [Server] methods. Calling
// [Server.Reset] concurrently with WaitFor may still return a message
// snapshotted before the reset; call [Server.Reset] before starting the next
// WaitFor to separate test phases.
func (s *Server) WaitFor(ctx context.Context, match func(Message) bool) (Message, error) {
	if match == nil {
		panic("smtptest: WaitFor match function is nil")
	}

	scannedIdx := 0
	var gen uint64
	haveGen := false
	var ctxErr error

	for {
		s.mu.Lock()
		if !haveGen {
			gen = s.gen
			haveGen = true
		} else if s.gen != gen {
			gen = s.gen
			scannedIdx = 0
		}

		var batch []Message
		if scannedIdx < len(s.msgs) {
			batch = make([]Message, len(s.msgs)-scannedIdx)
			for i, m := range s.msgs[scannedIdx:] {
				batch[i] = cloneMessage(m)
			}
			scannedIdx = len(s.msgs)
		}
		closed := s.closed
		serveErr := s.serveErr
		ch := s.waitChanLocked()
		s.mu.Unlock()

		for _, m := range batch {
			if match(m) {
				return m, nil
			}
		}

		if ctxErr != nil {
			return Message{}, fmt.Errorf("smtptest: WaitFor failed: %w", ctxErr)
		}
		if closed {
			return Message{}, fmt.Errorf("smtptest: WaitFor aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return Message{}, fmt.Errorf("smtptest: WaitFor aborted: %w", serveErr)
		}

		select {
		case <-ch:
		case <-ctx.Done():
			// Scan once more: a message captured by now must win over ctx.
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

func (s *Server) snapshotLocked() []Message {
	if len(s.msgs) == 0 {
		return nil
	}
	out := make([]Message, len(s.msgs))
	for i, m := range s.msgs {
		out[i] = cloneMessage(m)
	}
	return out
}

func (s *Server) record(m Message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.seq++
	m.Seq = s.seq
	s.msgs = append(s.msgs, m)
	s.broadcastLocked()
}

func (s *Server) serve(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				s.failServe(err)
				s.reportError("smtptest: accept loop exited on Accept error: %v", err)
			}
			return
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = raw.Close()
			return
		}
		s.connSeq++
		id := s.connSeq
		s.conns[id] = raw
		s.wg.Add(1)
		s.mu.Unlock()

		s.transcripts.admit(id, formatRemoteAddr(raw.RemoteAddr()))
		go s.handleConn(ctx, raw, id)
	}
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn, id int) {
	defer func() {
		_ = raw.Close()
		s.mu.Lock()
		delete(s.conns, id)
		s.mu.Unlock()
		s.wg.Done()
	}()
	newSession(ctx, s, raw, id).serve()
}

func (s *Server) authEligible(tlsActive bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	tlsNeeded := s.tlsConfig != nil || s.requireTLS
	return len(s.users) > 0 && (!tlsNeeded || tlsActive)
}

func (s *Server) authRequired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users) > 0
}

func (s *Server) password(username string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.users[username]
	return p, ok
}

func (s *Server) tlsRequired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requireTLS
}

func (s *Server) nextExchange() (seq int, hook func(*Exchange)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exchangeSeq++
	return s.exchangeSeq, s.onExchange
}

func (s *Server) nextCRAMSeq() uint64 {
	return s.cramSeq.Add(1)
}

func (s *Server) invokeHook(fn func(*Exchange), ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("smtptest: panic in OnExchange: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("smtptest: OnExchange exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
}

func (s *Server) logInfo(format string, args ...any) {
	if s.t != nil {
		s.t.Logf("smtptest: "+format, args...)
	}
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

func cloneMessage(m Message) Message {
	m.MailParams = cloneStrings(m.MailParams)
	m.To = cloneStrings(m.To)
	if m.Data != nil {
		m.Data = append([]byte(nil), m.Data...)
	}
	if m.TLS != nil {
		m.TLS = tlstest.CloneConnectionState(m.TLS)
	}
	return m
}

func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s...)
}

func formatRemoteAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if ap, ok := nettest.AddrToAddrPort(addr); ok {
		return ap.String()
	}
	return addr.String()
}
