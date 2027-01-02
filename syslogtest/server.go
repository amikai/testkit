package syslogtest

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
)

// Server is an in-process syslog collector test double supporting UDP
// (RFC 5426), TCP (RFC 6587), TLS over TCP (RFC 5425), and injected
// [net.PacketConn] or [net.Listener] endpoints.
//
// # Framing and wire preservation
//
// Datagram transports read into a 64 KiB buffer and ignore empty zero-length
// datagrams. Stream transports auto-detect RFC 6587 octet-counting and
// non-transparent LF, CRLF, or NUL framing per message up to 1 MiB. Any stream
// message starting with an ASCII digit ('0'-'9') is parsed as octet-counting,
// and a leading-zero octet count closes the stream as invalid framing. In
// non-transparent mode, empty lines are skipped, and an unterminated trailing
// message at stream EOF is still recorded with [Message.ParseErr] set to nil
// if it parses cleanly. Complete frames that fail parsing are still recorded
// with [Message.Raw] and [Message.ParseErr] populated. RFC 3164 timestamps
// carry no year or timezone and decode into year 0000 UTC.
//
// Server strips only transport framing bytes (RFC 6587 octet-count prefixes
// and non-transparent delimiters) and preserves the deframed wire bytes in
// [Message.Raw]. Because Go's [log/syslog] appends a trailing newline on every
// transport, the same log call yields "hello\n" over UDP and "hello" over
// non-transparent TCP. Syslog is one-way, so Server does not send protocol
// replies; RELP, DTLS (RFC 6012), RFC 5848, and RFC 3195 are out of scope.
//
// # testing/synctest
//
// [NewUDPServer], [NewTCPServer], [NewTLSServer], [NewMTLSServer], and
// [Server.Start] with no injected endpoint bind real OS sockets and must not
// be used inside a [testing/synctest] bubble. Inside a bubble, construct a
// Server with [NewUnstartedServer] and assign an in-memory endpoint from
// [github.com/amikai/antlion/wiretest] to [Server.PacketConn] or
// [Server.Listener] before calling [Server.Start].
type Server struct {
	// Addr is the dialable address populated by [Server.Start] (read-only
	// afterward). Unspecified IP addresses rewrite to 127.0.0.1:<port> or
	// [::1]:<port>.
	Addr string

	// PacketConn is an optional datagram endpoint configured before
	// [Server.Start] (e.g. UDP, unixgram, or an in-memory [net.PacketConn]).
	// Mutually exclusive with Listener and TLS.
	PacketConn net.PacketConn

	// Listener is an optional stream endpoint configured before [Server.Start]
	// (e.g. TCP, unix, or an in-memory [net.Listener]). Mutually exclusive with
	// PacketConn.
	Listener net.Listener

	// TLS enables RFC 5425 TLS over Listener when non-nil. If Certificates,
	// GetCertificate, and GetConfigForClient are all empty, [Server.Start]
	// generates an ephemeral self-signed loopback certificate and disables TLS
	// session tickets on a cloned config without mutating TLS. Independently,
	// when ClientAuth verifies client certificates
	// ([tls.VerifyClientCertIfGiven] or [tls.RequireAndVerifyClientCert]) and
	// ClientCAs is nil, [Server.Start] generates an ephemeral client CA for
	// [Server.IssueClientCert] (and populates a default client certificate on
	// [Server.ClientTLSConfig] when the server certificate was also generated).
	TLS *tls.Config

	t testing.TB

	mu        lock.Mutex
	started   bool
	closed    bool
	serveErr  error
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	wg        sync.WaitGroup

	conns     map[net.Conn]struct{}
	tlsConfig *tls.Config
	pki       *tlstest.PKI

	core   serverCore
	notify chan struct{}
}

// NewUDPServer starts a loopback UDP [Server] bound to t, registers
// [Server.Close] with t.Cleanup, reports unexpected errors and panics in the
// hook set by [Server.SetOnMessage] via t.Errorf, and logs connection and
// framing diagnostics via t.Logf. Do not call inside a [testing/synctest]
// bubble.
func NewUDPServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Start()
	return s
}

// NewTCPServer starts a loopback TCP [Server] bound to t, registers
// [Server.Close] with t.Cleanup, reports unexpected errors and panics in the
// hook set by [Server.SetOnMessage] via t.Errorf, and logs connection and
// framing diagnostics via t.Logf. Do not call inside a [testing/synctest]
// bubble.
func NewTCPServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Listener = nettest.ListenLoopbackTCP("syslogtest")
	s.Start()
	return s
}

// NewTLSServer starts a loopback TLS [Server] with an ephemeral self-signed
// loopback certificate bound to t, registers [Server.Close] with t.Cleanup,
// reports unexpected errors and panics in the hook set by [Server.SetOnMessage]
// via t.Errorf, and logs connection and framing diagnostics via t.Logf. Do not
// call inside a [testing/synctest] bubble.
func NewTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Listener = nettest.ListenLoopbackTCP("syslogtest")
	s.TLS = &tls.Config{}
	s.Start()
	return s
}

// NewMTLSServer starts a loopback mutual-TLS (RFC 5425) [Server] bound to t,
// requiring and verifying client certificates against an ephemeral generated
// client CA, registers [Server.Close] with t.Cleanup, reports unexpected errors
// and panics in the hook set by [Server.SetOnMessage] via t.Errorf, and logs
// connection and framing diagnostics via t.Logf. Do not call inside a
// [testing/synctest] bubble.
func NewMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Listener = nettest.ListenLoopbackTCP("syslogtest")
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	s.Start()
	return s
}

// NewUnstartedServer returns an unstarted [Server]. Configure
// [Server.PacketConn], [Server.Listener], [Server.TLS], or
// [Server.SetOnMessage] before calling [Server.Start].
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

// Start binds a loopback socket when neither PacketConn nor Listener is set
// (TCP when TLS is non-nil, UDP otherwise) and begins receiving syslog
// messages. Start panics if already started, closed, or misconfigured.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("syslogtest: Server already started")
	}
	if s.closed {
		panic("syslogtest: Server already closed")
	}
	if s.PacketConn != nil && s.Listener != nil {
		panic("syslogtest: cannot set both PacketConn and Listener")
	}
	if s.PacketConn != nil && s.TLS != nil {
		panic("syslogtest: TLS is only supported with Listener (DTLS is out of scope)")
	}

	if s.notify == nil {
		s.notify = make(chan struct{})
	}

	if s.PacketConn == nil && s.Listener == nil {
		if s.TLS != nil {
			s.Listener = nettest.ListenLoopbackTCP("syslogtest")
		} else {
			s.PacketConn = nettest.ListenLoopbackUDP("syslogtest")
		}
	} else if s.PacketConn != nil {
		s.PacketConn = nettest.AllowMaxDatagram(s.PacketConn)
	}

	var localAddr net.Addr
	if s.PacketConn != nil {
		localAddr = s.PacketConn.LocalAddr()
		if localAddr == nil {
			panic("syslogtest: Server.PacketConn.LocalAddr returned nil")
		}
	} else {
		localAddr = s.Listener.Addr()
		if localAddr == nil {
			panic("syslogtest: Server.Listener.Addr returned nil")
		}
	}

	if s.TLS != nil {
		cfg := s.TLS.Clone()
		pki, err := tlstest.SetupServerWithAddrs("syslogtest", cfg, s.Listener.Addr())
		if err != nil {
			panic(err)
		}
		s.pki = pki
		s.tlsConfig = cfg
	}
	s.Addr = nettest.DialableAddr(localAddr)

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.conns = make(map[net.Conn]struct{})
	s.started = true

	if s.PacketConn != nil {
		s.wg.Add(1)
		go s.servePacket(s.ctx, s.PacketConn)
	} else {
		s.wg.Add(1)
		go s.serveStream(s.ctx, s.Listener, s.tlsConfig)
	}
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
	return pki.IssueClientCert("syslogtest", commonName)
}

// Close stops accepting new messages, closes the underlying endpoint and any
// active client connections, wakes blocked [Server.Wait] and [Server.WaitFor]
// callers, and waits for all server goroutines to exit. Close is idempotent and
// safe to call on unstarted servers or concurrently from multiple goroutines.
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
	pconn := s.PacketConn
	ln := s.Listener
	activeConns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		activeConns = append(activeConns, c)
	}
	s.broadcastLocked()
	s.mu.Unlock()

	defer close(closeDone)
	if cancel != nil {
		cancel()
	}
	if pconn != nil {
		_ = pconn.Close()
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

// Messages returns a snapshot copy of all messages received since
// [Server.Start] or the last [Server.Reset].
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.snapshot()
}

// Count returns the number of messages received since [Server.Start] or the
// last [Server.Reset].
func (s *Server) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.core.msgs)
}

// Reset clears recorded messages and resets [Server.Count] to 0. [Message.Seq]
// continues increasing monotonically from [Server.Start]. Reset wakes active
// [Server.Wait] and [Server.WaitFor] callers; WaitFor resets its cursor and
// keeps waiting for subsequent matching messages (Reset does not cause WaitFor
// to return an error). Packets already in flight may arrive after Reset.
func (s *Server) Reset() {
	s.mu.Lock()
	s.core.reset()
	s.broadcastLocked()
	s.mu.Unlock()
}

// SetOnMessage configures a callback invoked for future captures after each
// message is recorded on a detached [Message] copy; callbacks may safely call
// other [Server] methods except [Server.Close]. Pass nil to clear the callback.
// Callbacks run sequentially on datagram transports and concurrently across
// stream connections (callers sharing state across connections must synchronize
// it themselves), and must return promptly
// without calling [Server.Close] or t.Fatal.
func (s *Server) SetOnMessage(fn func(Message)) {
	s.mu.Lock()
	s.core.onMessage = fn
	s.mu.Unlock()
}

// Wait blocks until at least n messages have been captured since [Server.Start]
// or the last [Server.Reset], or until ctx is canceled, the [Server] is closed,
// or the receive loop terminates unexpectedly. When satisfied, Wait returns a
// snapshot of all currently captured messages (len >= n). When unmet on
// cancellation or close, Wait returns the partial snapshot and an error
// wrapping ctx.Err(), [net.ErrClosed], or the terminal receive error.
func (s *Server) Wait(ctx context.Context, n int) ([]Message, error) {
	if n <= 0 {
		return s.Messages(), nil
	}
	for {
		s.mu.Lock()
		if len(s.core.msgs) >= n {
			snap := s.core.snapshot()
			s.mu.Unlock()
			return snap, nil
		}
		if s.closed {
			snap := s.core.snapshot()
			s.mu.Unlock()
			return snap, fmt.Errorf("syslogtest: wait for %d messages (got %d): %w", n, len(snap), net.ErrClosed)
		}
		if s.serveErr != nil {
			snap := s.core.snapshot()
			err := s.serveErr
			s.mu.Unlock()
			return snap, fmt.Errorf("syslogtest: wait for %d messages (got %d): %w", n, len(snap), err)
		}
		ch := s.waitChanLocked()
		s.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			s.mu.Lock()
			snap := s.core.snapshot()
			satisfied := len(snap) >= n
			s.mu.Unlock()
			if satisfied {
				return snap, nil
			}
			return snap, fmt.Errorf("syslogtest: wait for %d messages (got %d): %w", n, len(snap), ctx.Err())
		}
	}
}

// WaitFor blocks until a captured message satisfies match, or until ctx is
// canceled, the [Server] is closed, or the receive loop terminates unexpectedly.
// Already-captured messages are checked first in arrival order on detached
// [Message] copies, and match may safely call other [Server] methods. Calling
// [Server.Reset] concurrently with WaitFor may still return a message
// snapshotted before the reset; call [Server.Reset] before starting the next
// WaitFor to separate test phases. Panics if match is nil.
func (s *Server) WaitFor(ctx context.Context, match func(Message) bool) (Message, error) {
	if match == nil {
		panic("syslogtest: WaitFor match function is nil")
	}

	scannedIdx := 0
	var gen uint64
	haveGen := false
	var ctxErr error

	for {
		s.mu.Lock()
		if !haveGen {
			gen = s.core.gen
			haveGen = true
		} else if s.core.gen != gen {
			gen = s.core.gen
			scannedIdx = 0
		}

		var batch []Message
		if scannedIdx < len(s.core.msgs) {
			batch = make([]Message, len(s.core.msgs)-scannedIdx)
			for i, m := range s.core.msgs[scannedIdx:] {
				batch[i] = cloneMessage(m)
			}
			scannedIdx = len(s.core.msgs)
		}
		closed := s.closed
		serveErr := s.serveErr
		ch := s.waitChanLocked()
		s.mu.Unlock()

		for _, m := range batch {
			if match(cloneMessage(m)) {
				return m, nil
			}
		}

		if ctxErr != nil {
			return Message{}, fmt.Errorf("syslogtest: WaitFor failed: %w", ctxErr)
		}
		if closed {
			return Message{}, fmt.Errorf("syslogtest: WaitFor aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return Message{}, fmt.Errorf("syslogtest: WaitFor aborted: %w", serveErr)
		}

		select {
		case <-ch:
		case <-ctx.Done():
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

func (s *Server) servePacket(ctx context.Context, conn net.PacketConn) {
	normalExit := false
	defer func() {
		if !normalExit && ctx.Err() == nil {
			s.mu.Lock()
			respawn := !s.closed && ctx.Err() == nil
			if respawn {
				s.wg.Add(1)
			}
			s.mu.Unlock()
			if respawn {
				go s.servePacket(ctx, conn)
			}
		}
		s.wg.Done()
	}()
	buf := make([]byte, readBufferSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 {
			s.record(buf[:n], formatRemoteAddr(addr), FramingNone, nil)
		} else if err == nil {
			s.logInfo("ignoring empty datagram from %s", formatRemoteAddr(addr))
		}
		if err != nil {
			if !wasClosing {
				s.failServe(err)
				s.reportError("syslogtest: packet receive loop exited on ReadFrom error: %v", err)
			}
			normalExit = true
			return
		}
	}
}

func (s *Server) serveStream(ctx context.Context, ln net.Listener, tlsCfg *tls.Config) {
	defer s.wg.Done()
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				s.failServe(err)
				s.reportError("syslogtest: stream accept loop exited on Accept error: %v", err)
			}
			return
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = rawConn.Close()
			return
		}
		s.conns[rawConn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go s.handleStreamConn(ctx, rawConn, tlsCfg)
	}
}

func (s *Server) handleStreamConn(ctx context.Context, rawConn net.Conn, tlsCfg *tls.Config) {
	defer func() {
		_ = rawConn.Close()
		s.mu.Lock()
		delete(s.conns, rawConn)
		s.mu.Unlock()
		s.wg.Done()
	}()

	remote := formatRemoteAddr(rawConn.RemoteAddr())
	var reader io.Reader = rawConn
	var tlsState *tls.ConnectionState

	if tlsCfg != nil {
		tlsConn := tls.Server(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			if ctx.Err() == nil {
				s.logInfo("TLS handshake failed from %s: %v", remote, err)
			}
			return
		}
		st := tlsConn.ConnectionState()
		tlsState = &st
		reader = tlsConn
	}

	br := bufio.NewReader(reader)
	firstFrame := true
	for {
		if firstFrame && tlsCfg == nil {
			if b, err := br.Peek(1); err == nil && b[0] == 0x16 {
				s.logInfo("received TLS ClientHello on plaintext TCP server from %s; closing connection", remote)
				return
			}
		}
		firstFrame = false

		frame, framing, err := readFrame(br, defaultMaxFrameSize)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			if ctx.Err() != nil {
				if len(frame) > 0 {
					s.logInfo("discarding %d bytes of unterminated frame from %s on close", len(frame), remote)
				}
				return
			}
			s.logInfo("closing stream from %s on framing error (%d partial bytes): %v", remote, len(frame), err)
			return
		}
		s.record(frame, remote, framing, tlsState)
	}
}

func (s *Server) record(raw []byte, remote string, framing Framing, tlsState *tls.ConnectionState) {
	msg := buildSyslogMessage(time.Now(), raw, remote, framing, tlsState)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	msg, fn := s.core.record(msg)
	s.broadcastLocked()
	s.mu.Unlock()

	if fn != nil {
		s.invokeOnMessage(fn, cloneMessage(msg))
	}
}

func (s *Server) invokeOnMessage(fn func(Message), msg Message) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("syslogtest: panic in OnMessage: %v", rec)
		} else if !normalReturn {
			s.reportError("syslogtest: OnMessage exited via runtime.Goexit")
		}
	}()
	fn(msg)
	normalReturn = true
}

func (s *Server) logInfo(format string, args ...any) {
	if s.t != nil {
		s.t.Logf("syslogtest: "+format, args...)
	}
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
