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
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

const readBufferSize = 65536

// Server is an in-process syslog collector test double supporting UDP
// (RFC 5426), TCP (RFC 6587), TLS over TCP (RFC 5425), and injected
// [net.PacketConn] or [net.Listener] endpoints.
//
// [NewUDPServer], [NewTCPServer], [NewTLSServer], [NewTestUDPServer],
// [NewTestTCPServer], [NewTestTLSServer], and [Server.Start] with no injected
// endpoint bind real OS sockets and must not be used inside a
// [testing/synctest] bubble. See the package documentation for use inside a
// bubble.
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
	// session tickets on a cloned config without mutating TLS.
	TLS *tls.Config

	t testing.TB

	mu        sync.Mutex
	started   bool
	closed    bool
	serveErr  error
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	wg        sync.WaitGroup

	conns     map[net.Conn]struct{}
	tlsConfig *tls.Config
	certDER   []byte

	msgs      []Message
	seq       int
	gen       uint64
	notify    chan struct{}
	onMessage func(Message)

	hookMu sync.Mutex
}

// NewUDPServer starts and returns a [Server] bound to a loopback UDP port.
// Do not call inside a [testing/synctest] bubble.
func NewUDPServer() *Server {
	s := NewUnstartedServer()
	s.Start()
	return s
}

// NewTestUDPServer starts a loopback UDP [Server] bound to t, registers
// [Server.Close] with t.Cleanup, reports unexpected errors and panics in the
// hook set by [Server.SetOnMessage] via t.Errorf, and logs connection and
// framing diagnostics via t.Logf. Do not call inside a [testing/synctest]
// bubble.
func NewTestUDPServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewTCPServer starts and returns a [Server] bound to a loopback TCP port.
// Do not call inside a [testing/synctest] bubble.
func NewTCPServer() *Server {
	s := NewUnstartedServer()
	s.Listener = listenLoopbackTCP()
	s.Start()
	return s
}

// NewTestTCPServer starts a loopback TCP [Server] bound to t, registers
// [Server.Close] with t.Cleanup, reports unexpected errors and panics in the
// hook set by [Server.SetOnMessage] via t.Errorf, and logs connection and
// framing diagnostics via t.Logf. Do not call inside a [testing/synctest]
// bubble.
func NewTestTCPServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.t = t
	s.Listener = listenLoopbackTCP()
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewTLSServer starts and returns a TLS [Server] bound to a loopback TCP port
// with a generated self-signed loopback certificate. Do not call inside a
// [testing/synctest] bubble.
func NewTLSServer() *Server {
	s := NewUnstartedServer()
	s.Listener = listenLoopbackTCP()
	s.TLS = &tls.Config{}
	s.Start()
	return s
}

// NewTestTLSServer starts a loopback TLS [Server] bound to t, registers
// [Server.Close] with t.Cleanup, reports unexpected errors and panics in the
// hook set by [Server.SetOnMessage] via t.Errorf, and logs connection and
// framing diagnostics via t.Logf. Do not call inside a [testing/synctest]
// bubble.
func NewTestTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.t = t
	s.Listener = listenLoopbackTCP()
	s.TLS = &tls.Config{}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewUnstartedServer returns an unstarted [Server]. Configure
// [Server.PacketConn], [Server.Listener], [Server.TLS], or
// [Server.SetOnMessage] before calling [Server.Start].
func NewUnstartedServer() *Server {
	return &Server{
		notify: make(chan struct{}),
	}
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
			s.Listener = listenLoopbackTCP()
		} else {
			s.PacketConn = listenLoopbackUDP()
		}
	}

	if s.TLS != nil {
		cfg := s.TLS.Clone()
		if len(cfg.Certificates) == 0 && cfg.GetCertificate == nil && cfg.GetConfigForClient == nil {
			tlsCert, leaf, err := generateLoopbackCert()
			if err != nil {
				panic(err)
			}
			cfg.Certificates = []tls.Certificate{tlsCert}
			// A one-way syslog collector does not need TLS 1.3 session tickets,
			// and disabling them avoids post-handshake RST races with
			// short-lived write-only clients.
			cfg.SessionTicketsDisabled = true
			s.certDER = append([]byte(nil), leaf.Raw...)
		}
		s.tlsConfig = cfg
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
	s.Addr = dialableAddr(localAddr)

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
	der := append([]byte(nil), s.certDER...)
	s.mu.Unlock()
	if len(der) == 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	return cert
}

// ClientTLSConfig returns a fresh [tls.Config] that trusts the generated
// loopback certificate (valid for 127.0.0.1, ::1, and localhost), or nil if
// [Server.Certificate] returns nil.
func (s *Server) ClientTLSConfig() *tls.Config {
	cert := s.Certificate()
	if cert == nil {
		return nil
	}
	s.mu.Lock()
	addr := s.Addr
	s.mu.Unlock()

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	serverName := "localhost"
	if host, _, err := net.SplitHostPort(addr); err == nil {
		switch host {
		case "127.0.0.1", "::1", "localhost":
			serverName = host
		}
	}
	return &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
	}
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
	return s.snapshotLocked()
}

// Count returns the number of messages received since [Server.Start] or the
// last [Server.Reset].
func (s *Server) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.msgs)
}

// Reset clears recorded messages and resets [Server.Count] to 0. [Message.Seq]
// continues increasing monotonically from [Server.Start]. Reset wakes active
// [Server.Wait] and [Server.WaitFor] callers. Packets already in flight may
// arrive after Reset.
func (s *Server) Reset() {
	s.mu.Lock()
	s.msgs = nil
	s.gen++
	s.broadcastLocked()
	s.mu.Unlock()
}

// SetOnMessage configures a callback invoked for future captures after each
// message is recorded. Pass nil to clear the callback. Callbacks run
// serialized one at a time (not strictly ordered by Seq across concurrent
// TCP/TLS connections) and must return promptly without calling [Server.Close]
// or t.Fatal.
func (s *Server) SetOnMessage(fn func(Message)) {
	s.mu.Lock()
	s.onMessage = fn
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
		if len(s.msgs) >= n {
			snap := s.snapshotLocked()
			s.mu.Unlock()
			return snap, nil
		}
		if s.closed {
			snap := s.snapshotLocked()
			s.mu.Unlock()
			return snap, fmt.Errorf("syslogtest: wait for %d messages (got %d): %w", n, len(snap), net.ErrClosed)
		}
		if s.serveErr != nil {
			snap := s.snapshotLocked()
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
			snap := s.snapshotLocked()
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
// Already-captured messages are checked first in arrival order. match is
// evaluated outside Server's lock on detached [Message] copies. Calling
// [Server.Reset] concurrently with WaitFor may still return a message
// snapshotted before the reset; call [Server.Reset] before starting the next
// WaitFor to separate test phases.
func (s *Server) WaitFor(ctx context.Context, match func(Message) bool) (Message, error) {
	if match == nil {
		panic("syslogtest: WaitFor match function is nil")
	}

	scannedIdx := 0
	var gen uint64
	haveGen := false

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

		if closed {
			return Message{}, fmt.Errorf("syslogtest: WaitFor aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return Message{}, fmt.Errorf("syslogtest: WaitFor aborted: %w", serveErr)
		}

		select {
		case <-ch:
		case <-ctx.Done():
			return Message{}, fmt.Errorf("syslogtest: WaitFor failed: %w", ctx.Err())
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

func (s *Server) servePacket(ctx context.Context, conn net.PacketConn) {
	defer s.wg.Done()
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
	msg, _ := ParseMessage(raw)
	msg.ReceivedAt = time.Now().UTC()
	msg.RemoteAddr = remote
	msg.Framing = framing
	msg.TLS = tlsState

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.seq++
	msg.Seq = s.seq
	s.msgs = append(s.msgs, msg)
	fn := s.onMessage
	s.broadcastLocked()
	s.mu.Unlock()

	if fn != nil {
		s.invokeOnMessage(fn, cloneMessage(msg))
	}
}

func (s *Server) invokeOnMessage(fn func(Message), msg Message) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()

	if s.t == nil {
		fn(msg)
		return
	}
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.t.Errorf("syslogtest: panic in OnMessage: %v", rec)
		} else if !normalReturn {
			s.t.Errorf("syslogtest: OnMessage exited via runtime.Goexit")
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

func listenLoopbackUDP() net.PacketConn {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err == nil {
		return conn
	}
	conn6, err6 := net.ListenPacket("udp6", "[::1]:0")
	if err6 == nil {
		return conn6
	}
	panic(fmt.Sprintf("syslogtest: failed to listen on loopback UDP: %v; %v", err, err6))
}

func listenLoopbackTCP() net.Listener {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		return ln
	}
	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	if err6 == nil {
		return ln6
	}
	panic(fmt.Sprintf("syslogtest: failed to listen on loopback TCP: %v; %v", err, err6))
}

func dialableAddr(addr net.Addr) string {
	if ap, ok := addrToAddrPort(addr); ok && ap.Addr().IsUnspecified() {
		host := "::1"
		if ap.Addr().Is4() {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, strconv.Itoa(int(ap.Port())))
	}
	return addr.String()
}

func formatRemoteAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	if ap, ok := addrToAddrPort(addr); ok {
		return ap.String()
	}
	return addr.String()
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a != nil {
			if ap := a.AddrPort(); ap.IsValid() {
				return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
			}
		}
		return netip.AddrPort{}, false
	case *net.TCPAddr:
		if a != nil {
			if ap := a.AddrPort(); ap.IsValid() {
				return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
			}
		}
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}
