package dnstest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
)

type transportMode uint8

const (
	modeDual transportMode = iota
	modeUDP
	modeTCP
	modeTLS
	modeDoH
)

// Server is an in-process DNS server supporting UDP, TCP, DNS-over-TLS (DoT,
// RFC 7858), and DNS-over-HTTPS (DoH, RFC 8484).
//
// # Supported DNS surface
//
//   - Record types: A, AAAA, CNAME, PTR, NS, TXT, MX, SRV, SOA, CAA, SVCB,
//     HTTPS, and EDNS0 OPT. A query with an EDNS version other than 0 gets
//     BADVERS.
//   - Zone semantics: case-insensitive FQDN matching, CNAME chaining (up to 8
//     hops including the final target lookup), multi-question queries answering
//     Questions[0], NODATA (NOERROR with empty answer) when a name exists for
//     other types or only has names below it (RFC 8020 section 3.1), and
//     NXDOMAIN when a name does not exist.
//   - Transports and framing: UDP 512-byte (or EDNS0 and
//     [Server.SetUDPSizeLimit]) truncation setting TC=1, RFC 1035 section 4.2.2
//     2-byte length-prefixed TCP and DoT framing (processed sequentially per
//     connection), RFC 8484 DNS-over-HTTPS GET and POST over HTTP/2 and
//     HTTP/1.1, and DNS name-compression decoding with pointer-loop guards.
//   - Malformed and non-query packets: packets shorter than 12 bytes or with
//     QR=1 are ignored on UDP, close the connection on TCP and DoT, and return
//     HTTP 400 on DoH (none are recorded in [Server.Queries]). Malformed
//     queries of at least 12 bytes with QR=0 receive [RCodeFormErr], skip
//     [Server.SetOnQuery], and are recorded in [Server.Queries] with an empty
//     [RecordedQuery.Message].
//   - Fault injection: [Server.SetDelay], [Server.SetUDPSizeLimit], and
//     [Server.SetOnQuery] ([Exchange.Drop], [Exchange.SendRaw],
//     [Exchange.SetRCode], [Exchange.Delay]).
//
// # testing/synctest
//
// [NewServer], [NewUDPServer], [NewTCPServer], [NewTLSServer],
// [NewMTLSServer], [NewDoHServer], and [Server.Start] with nil
// [Server.PacketConn] and [Server.Listener] bind real OS sockets and must not
// be used inside a [testing/synctest] bubble. Inside a bubble, construct a
// Server with [NewUnstartedServer], bind endpoints from
// [github.com/amikai/antlion/wiretest] to [Server.PacketConn] and
// [Server.Listener], and call [Server.Start]. [Server.Resolver] and
// [Server.HTTPClient] route queries over virtual transports that implement
// DialContext, and [Server.Resolver] can be passed to
// [github.com/amikai/antlion/wiretest.Net.SetResolver] for virtual name
// resolution.
type Server struct {
	// Addr is the dialable host:port populated by [Server.Start].
	Addr string

	// URL is the DNS-over-HTTPS endpoint URL (scheme + "://" + Addr + DoHPath)
	// populated by [Server.Start] when [Server.DoH] is enabled.
	URL string

	// PacketConn is an optional UDP endpoint configured before [Server.Start].
	PacketConn net.PacketConn

	// Listener is an optional TCP/DoT/DoH stream endpoint configured before
	// [Server.Start].
	Listener net.Listener

	// TLS enables DNS-over-TLS (or HTTPS when [Server.DoH] is true) on
	// [Server.Listener] when non-nil. If Certificates, GetCertificate, and
	// GetConfigForClient are all empty, [Server.Start] generates an ephemeral
	// self-signed loopback certificate and disables TLS session tickets on a
	// cloned config without mutating TLS. Independently, when ClientAuth
	// verifies client certificates ([tls.VerifyClientCertIfGiven] or
	// [tls.RequireAndVerifyClientCert]) and ClientCAs is nil, [Server.Start]
	// generates an ephemeral client CA for [Server.IssueClientCert] (and
	// populates a default client certificate on [Server.ClientTLSConfig] when
	// the server certificate was also generated).
	TLS *tls.Config

	// DoH serves RFC 8484 DNS-over-HTTPS on [Server.Listener] instead of
	// 2-byte length-prefixed DNS-over-TCP/DoT when true.
	DoH bool

	// DoHPath is the HTTP path served when [Server.DoH] is true (defaults to
	// "/dns-query"). [Server.Start] normalizes DoHPath by trimming whitespace
	// and prepending "/" if missing, and writes the normalized value back to
	// DoHPath.
	DoHPath string

	mode    transportMode
	dohPath string
	t       testing.TB

	mu        lock.Mutex
	started   bool
	closed    bool
	serveErr  error
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	notify    chan struct{}
	wg        sync.WaitGroup

	streamLn   net.Listener
	httpSrv    *http.Server
	conns      map[net.Conn]struct{}
	transports []*http.Transport
	pki        *tlstest.PKI

	core serverCore
}

// NewServer starts a dual UDP+TCP DNS [Server] on the same loopback port bound
// to t and registers [Server.Close] with t.Cleanup.
func NewServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Start()
	return s
}

// NewUDPServer starts a UDP-only DNS [Server] bound to t and registers
// [Server.Close] with t.Cleanup.
func NewUDPServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.mode = modeUDP
	s.Start()
	return s
}

// NewTCPServer starts a TCP-only DNS [Server] bound to t and registers
// [Server.Close] with t.Cleanup.
func NewTCPServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.mode = modeTCP
	s.Start()
	return s
}

// NewTLSServer starts a DNS-over-TLS (DoT) [Server] with an ephemeral
// self-signed loopback certificate bound to t and registers [Server.Close] with
// t.Cleanup.
func NewTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.mode = modeTLS
	s.TLS = &tls.Config{}
	s.Start()
	return s
}

// NewMTLSServer starts a mutual-TLS DNS-over-TLS (DoT) [Server] bound to t,
// requiring and verifying client certificates against an ephemeral generated
// client CA, and registers [Server.Close] with t.Cleanup.
func NewMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.mode = modeTLS
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	s.Start()
	return s
}

// NewDoHServer starts a DNS-over-HTTPS (DoH, RFC 8484) [Server] over HTTPS
// (HTTP/2 and HTTP/1.1) with an ephemeral self-signed loopback certificate at
// "/dns-query" bound to t and registers [Server.Close] with t.Cleanup.
func NewDoHServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.mode = modeDoH
	s.DoH = true
	s.TLS = &tls.Config{}
	s.Start()
	return s
}

// NewUnstartedServer returns an unstarted [Server]. Configure
// [Server.PacketConn], [Server.Listener], [Server.TLS], [Server.DoH],
// [Server.DoHPath], records, delays, or hooks before calling [Server.Start].
//
// Errors are reported on t, and [Server.Close] is registered with t.Cleanup.
// Pass nil outside a test: errors then go to the [log] package and the caller
// must call Close.
func NewUnstartedServer(t testing.TB) *Server {
	s := &Server{
		mode:   modeDual,
		notify: make(chan struct{}),
		conns:  make(map[net.Conn]struct{}),
		core:   newServerCore(),
	}
	s.t = t
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Start binds any unconfigured loopback listener(s) and begins serving DNS
// queries. Start panics if already started or closed, if [Server.PacketConn]
// is set without [Server.Listener] while [Server.TLS] or [Server.DoH] is
// enabled, if a configured transport returns a nil address, if [Server.TLS]
// specifies MaxVersion != 0 and MinVersion > MaxVersion, or if ephemeral TLS
// certificate generation fails.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("dnstest: Server already started")
	}
	if s.closed {
		panic("dnstest: Server already closed")
	}
	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	if s.mode == modeDoH {
		s.DoH = true
	}
	if s.PacketConn != nil && s.Listener == nil && (s.TLS != nil || s.DoH) {
		panic("dnstest: Server.TLS and Server.DoH require Server.Listener when Server.PacketConn is set")
	}

	if s.PacketConn == nil && s.Listener == nil {
		switch s.mode {
		case modeUDP:
			s.PacketConn = nettest.ListenLoopbackUDP("dnstest")
		case modeTCP, modeTLS, modeDoH:
			s.Listener = nettest.ListenLoopbackTCP("dnstest")
		default:
			if s.TLS != nil || s.DoH {
				s.Listener = nettest.ListenLoopbackTCP("dnstest")
			} else {
				s.PacketConn, s.Listener = nettest.ListenLoopbackDual("dnstest")
			}
		}
	} else if s.PacketConn != nil {
		s.PacketConn = nettest.AllowMaxDatagram(s.PacketConn)
	}

	var addr net.Addr
	if s.Listener != nil {
		addr = s.Listener.Addr()
	} else if s.PacketConn != nil {
		addr = s.PacketConn.LocalAddr()
	}
	if addr == nil {
		panic("dnstest: configured transport returned nil address")
	}
	s.Addr = nettest.DialableAddr(addr)

	streamNet := "tcp"
	if s.Listener != nil {
		ln := s.Listener
		if s.TLS != nil {
			streamNet = "tls"
			cfg := s.TLS.Clone()
			if s.DoH && len(cfg.NextProtos) == 0 {
				cfg.NextProtos = []string{"h2", "http/1.1"}
			}
			sanAddrs := []net.Addr{s.Listener.Addr()}
			if s.PacketConn != nil {
				sanAddrs = append(sanAddrs, s.PacketConn.LocalAddr())
			}
			pki, err := tlstest.SetupServerWithAddrs("dnstest", cfg, sanAddrs...)
			if err != nil {
				panic(err)
			}
			s.pki = pki
			ln = tls.NewListener(s.Listener, cfg)
		}
		s.streamLn = ln
	}

	s.ctx, s.cancel = context.WithCancel(context.Background())
	if s.DoH && s.streamLn != nil {
		s.dohPath = normalizeDoHPath(s.DoHPath)
		s.DoHPath = s.dohPath
		scheme := "http"
		if s.TLS != nil {
			scheme = "https"
		}
		s.URL = scheme + "://" + s.Addr + s.dohPath
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		if s.TLS != nil {
			protocols.SetHTTP2(true)
		} else {
			protocols.SetUnencryptedHTTP2(true)
		}
		s.httpSrv = &http.Server{
			Handler:     http.HandlerFunc(s.serveDoH),
			BaseContext: func(net.Listener) context.Context { return s.ctx },
			ConnState:   s.onDoHConnState,
			Protocols:   protocols,
			ErrorLog:    log.New(io.Discard, "", 0),
		}
	}
	s.started = true

	if s.PacketConn != nil {
		s.wg.Add(1)
		go s.serveUDP(s.ctx, s.PacketConn)
	}
	if s.httpSrv != nil {
		ln := s.streamLn
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			err := s.httpSrv.Serve(ln)
			wasClosing := s.ctx.Err() != nil
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !wasClosing {
				s.failServe(err)
				if !errors.Is(err, net.ErrClosed) {
					s.reportError("dnstest: DoH server exited with error: %v", err)
				}
			}
		}()
	} else if s.streamLn != nil {
		s.wg.Add(1)
		go s.serveStream(s.ctx, s.streamLn, streamNet)
	}
}

// Close cancels active delays, closes listeners and active connections, wakes
// blocked [Server.WaitForQuery] callers, and waits for all goroutines.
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
	pc := s.PacketConn
	httpSrv := s.httpSrv
	ln := s.streamLn
	if ln == nil {
		ln = s.Listener
	}
	transports := s.transports
	s.transports = nil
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
	if pc != nil {
		_ = pc.Close()
	}
	if httpSrv != nil {
		_ = httpSrv.Close()
	} else if ln != nil {
		_ = ln.Close()
	}
	for _, c := range activeConns {
		_ = c.Close()
	}
	for _, tr := range transports {
		tr.CloseIdleConnections()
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

// ClientTLSConfig returns a fresh [*tls.Config] trusting the generated loopback
// certificate (and carrying a generated default client certificate when mTLS
// was configured with generated ClientCAs), or nil if [Server.Certificate]
// returns nil.
func (s *Server) ClientTLSConfig() *tls.Config {
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.ClientTLSConfig("localhost", 0)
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
	return pki.IssueClientCert("dnstest", commonName)
}

type contextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// HTTPClient returns an [*http.Client] configured for DNS-over-HTTPS requests
// against [Server.URL], trusting [Server.ClientTLSConfig] (with HTTP/2 enabled
// when TLS is active) and dialing through [Server.Listener] when it implements
// DialContext (such as a [github.com/amikai/antlion/wiretest] virtual listener).
func (s *Server) HTTPClient() *http.Client {
	tlsCfg := s.ClientTLSConfig()
	s.mu.Lock()
	ln := s.Listener
	hasTLS := s.TLS != nil
	s.mu.Unlock()

	tr := nettest.NewHTTPTransport(ln, tlsCfg, hasTLS)
	s.registerTransport(tr)
	return &http.Client{Transport: tr}
}

// Resolver returns a [*net.Resolver] configured to send all DNS queries to this
// server. When [Server.PacketConn] or [Server.Listener] implements DialContext
// (such as in-memory wiretest endpoints), queries dial over that transport
// instead of OS sockets. TCP-only and DNS-over-TLS servers automatically use
// stream framing. For DNS-over-TLS, Resolver trusts the certificate generated
// by [Server.Start] ([Server.Certificate]); when caller-supplied TLS
// certificates are configured on [Server.TLS], configure a custom
// [net.Resolver] Dial function with the matching root CA instead. DoH-only
// servers are not supported by [net.Resolver]; use [Server.HTTPClient] with
// [Server.URL].
func (s *Server) Resolver() *net.Resolver {
	s.mu.Lock()
	addr := s.Addr
	pc := s.PacketConn
	ln := s.Listener
	hasTLS := s.TLS != nil
	isDoH := s.DoH
	s.mu.Unlock()

	udpAddr := addr
	if pc != nil && pc.LocalAddr() != nil {
		udpAddr = nettest.DialableAddr(pc.LocalAddr())
	}
	tcpAddr := addr
	if ln != nil && ln.Addr() != nil {
		tcpAddr = nettest.DialableAddr(ln.Addr())
	}

	tlsCfg := s.ClientTLSConfig()
	udpDialer, hasUDPDial := pc.(contextDialer)
	tcpDialer, hasTCPDial := ln.(contextDialer)

	wrapTLS := func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		if !hasTLS {
			return conn, nil
		}
		tlsConn := tls.Client(conn, tlsCfg.Clone())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}

	dialStream := func(ctx context.Context, network string) (net.Conn, error) {
		streamNet := "tcp"
		if strings.HasPrefix(network, "tcp") {
			streamNet = network
		}
		if isDoH {
			return nil, &net.OpError{
				Op:  "dial",
				Net: streamNet,
				Err: errors.New("dnstest: Server.Resolver does not support DoH stream transport; use Server.HTTPClient with Server.URL"),
			}
		}
		if hasTLS && tlsCfg == nil {
			return nil, &net.OpError{
				Op:  "dial",
				Net: streamNet,
				Err: errors.New("dnstest: Server.Resolver requires generated certificate; configure custom tls.Client Dial for caller-supplied Server.TLS"),
			}
		}
		if hasTCPDial {
			conn, err := tcpDialer.DialContext(ctx, streamNet, tcpAddr)
			if !errors.Is(err, errors.ErrUnsupported) {
				if err != nil {
					return nil, err
				}
				return wrapTLS(ctx, conn)
			}
		}
		if hasUDPDial && ln == nil {
			return nil, &net.OpError{Op: "dial", Net: streamNet, Err: syscall.ECONNREFUSED}
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, streamNet, tcpAddr)
		if err != nil {
			return nil, err
		}
		return wrapTLS(ctx, conn)
	}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if pc == nil && ln != nil {
				return dialStream(ctx, network)
			}
			if strings.HasPrefix(network, "tcp") {
				return dialStream(ctx, network)
			}
			if hasUDPDial {
				conn, err := udpDialer.DialContext(ctx, network, udpAddr)
				if !errors.Is(err, errors.ErrUnsupported) {
					return conn, err
				}
			}
			var d net.Dialer
			return d.DialContext(ctx, network, udpAddr)
		},
	}
}

// AddRecord appends a resource record to the server's zone table. A zero Class
// becomes [ClassIN] and a zero TTL becomes 60. To send a TTL of 0, set it on
// [Exchange.Response] in a [Server.SetOnQuery] hook.
func (s *Server) AddRecord(r Record) {
	s.mu.Lock()
	s.core.addRecord(r)
	s.mu.Unlock()
}

// SetRecords replaces all resource records for name (empty slice deletes name).
// Zero Class and TTL values change as in [Server.AddRecord].
func (s *Server) SetRecords(name string, recs ...Record) {
	s.mu.Lock()
	s.core.setRecords(name, recs)
	s.mu.Unlock()
}

// DeleteRecords removes all records for name.
func (s *Server) DeleteRecords(name string) {
	s.mu.Lock()
	s.core.deleteRecords(name)
	s.mu.Unlock()
}

// SetDelay configures a fixed close-aware response delay. It pre-populates
// [Exchange.Delay] before the [Server.SetOnQuery] hook runs; negative durations
// clamp to 0.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	s.core.delay = max(d, 0)
	s.mu.Unlock()
}

// SetUDPSizeLimit overrides the UDP response truncation threshold in bytes
// (<= 0 restores automatic 512 / EDNS0 sizing). Setting a small limit makes it
// easy to test TC=1 UDP-to-TCP fallback.
func (s *Server) SetUDPSizeLimit(n int) {
	s.mu.Lock()
	s.core.udpLimit = max(n, 0)
	s.mu.Unlock()
}

// SetOnQuery sets a per-query hook invoked before encoding and sending the DNS
// response. The hook may safely call other [Server] methods except
// [Server.Close]; concurrent queries are not serialized across the hook.
// Malformed queries (>= 12 bytes with QR=0) skip the hook and receive
// [RCodeFormErr]. If fn panics or calls [runtime.Goexit], the failure is
// reported via t.Errorf (or logged when t is nil), the reply is dropped (and
// stream connections/requests are aborted), and the query is omitted from
// [Server.Queries].
func (s *Server) SetOnQuery(fn func(*Exchange)) {
	s.mu.Lock()
	s.core.onQuery = fn
	s.mu.Unlock()
}

// Queries returns a deep-copied snapshot of all recorded DNS queries in arrival
// order ([RecordedQuery.Seq]). A query is recorded when its [Server.SetOnQuery]
// hook returns normally, so a later query can appear before an earlier one
// does; queries whose hook panics or calls [runtime.Goexit] are omitted.
// Malformed queries (>= 12 bytes with QR=0) skip [Server.SetOnQuery] and are
// recorded with an empty [RecordedQuery.Message] and [RCodeFormErr].
func (s *Server) Queries() []RecordedQuery {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.queriesSnapshot()
}

// ResetQueries clears recorded queries while keeping [RecordedQuery.Seq]
// monotonic. Active [Server.WaitForQuery] callers are woken, reset their
// seen-set, and continue waiting for subsequent matching queries (ResetQueries
// does not cause WaitForQuery to return an error).
func (s *Server) ResetQueries() {
	s.mu.Lock()
	s.core.resetQueries()
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitForQuery blocks until a recorded query satisfies pred, or until ctx is
// canceled, the server is closed, or the server fails. Already-recorded queries
// are checked first in arrival order; queries whose [Server.SetOnQuery] hook
// finishes while WaitForQuery is waiting are checked as they are recorded.
// Calling [Server.ResetQueries] concurrently with WaitForQuery may still return a
// query snapshotted before the reset; call [Server.ResetQueries] before starting
// the next WaitForQuery to separate test phases. Panics if pred is nil.
func (s *Server) WaitForQuery(ctx context.Context, pred func(RecordedQuery) bool) (RecordedQuery, error) {
	if pred == nil {
		panic("dnstest: WaitForQuery predicate is nil")
	}
	// Queries are inserted by Seq, so one can appear below those already
	// examined; an index into the slice would skip it.
	var seen map[int]struct{}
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
		var batch []RecordedQuery
		for _, q := range s.core.queries {
			if _, ok := seen[q.Seq]; ok {
				continue
			}
			if seen == nil {
				seen = make(map[int]struct{})
			}
			seen[q.Seq] = struct{}{}
			batch = append(batch, cloneRecordedQuery(q))
		}
		closed := s.closed
		serveErr := s.serveErr
		ch := s.waitChanLocked()
		s.mu.Unlock()

		for _, q := range batch {
			if pred(q) {
				return q, nil
			}
		}
		if ctxErr != nil {
			return RecordedQuery{}, fmt.Errorf("dnstest: WaitForQuery failed: %w", ctxErr)
		}
		if closed {
			return RecordedQuery{}, fmt.Errorf("dnstest: WaitForQuery aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return RecordedQuery{}, fmt.Errorf("dnstest: WaitForQuery aborted: %w", serveErr)
		}
		select {
		case <-ch:
		case <-ctx.Done():
			// select picks at random when ch is ready too, so scan once more.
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

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, udpReadBufferSize)
	for {
		n, peer, err := pc.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 && !shouldIgnoreWire(buf[:n]) {
			remote := ""
			if peer != nil {
				remote = peer.String()
			}
			prep := s.admitQueryInOrder(coreQuery{
				Wire:       buf[:n],
				RemoteAddr: remote,
				Network:    "udp",
			})
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.finishUDPQuery(ctx, pc, peer, prep)
			}()
		}
		if err != nil {
			if !wasClosing {
				s.failServe(err)
				if !errors.Is(err, net.ErrClosed) {
					s.reportError("dnstest: UDP read failed: %v", err)
				}
			}
			return
		}
	}
}

func (s *Server) finishUDPQuery(ctx context.Context, pc net.PacketConn, peer net.Addr, prep preparedDNS) {
	reply, ok := s.finishQuery(ctx, prep)
	if !ok || reply.Drop {
		return
	}
	if !nettest.SleepContext(ctx, reply.Delay) {
		return
	}
	n, err := pc.WriteTo(reply.Wire, peer)
	if err == nil && n != len(reply.Wire) {
		err = io.ErrShortWrite
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		s.reportError("dnstest: UDP write to %v failed: %v", peer, err)
	}
}

func (s *Server) serveStream(ctx context.Context, ln net.Listener, network string) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		wasClosing := ctx.Err() != nil
		if err != nil {
			if !wasClosing {
				s.failServe(err)
				if !errors.Is(err, net.ErrClosed) {
					s.reportError("dnstest: %s accept failed: %v", network, err)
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
			s.handleStreamConn(ctx, conn, network)
		}()
	}
}

func (s *Server) handleStreamConn(ctx context.Context, conn net.Conn, network string) {
	remote := ""
	if conn.RemoteAddr() != nil {
		remote = conn.RemoteAddr().String()
	}
	var tlsState *tls.ConnectionState
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			return
		}
		st := tc.ConnectionState()
		tlsState = &st
	}
	for {
		wire, err := readTCPFrame(conn)
		if err != nil {
			return
		}
		reply, ok := s.processQuery(ctx, coreQuery{
			Wire:       wire,
			RemoteAddr: remote,
			Network:    network,
			TLS:        tlsState,
		})
		if !ok || reply.Drop {
			return
		}
		if !nettest.SleepContext(ctx, reply.Delay) {
			return
		}
		if err := writeTCPFrame(conn, reply.Wire); err != nil {
			return
		}
	}
}

func (s *Server) processQuery(ctx context.Context, req coreQuery) (coreReply, bool) {
	if shouldIgnoreWire(req.Wire) {
		return coreReply{Drop: true}, ctx.Err() == nil
	}
	return s.finishQuery(ctx, s.admitQueryInOrder(req))
}

func (s *Server) admitQueryInOrder(req coreQuery) preparedDNS {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.prepare(now, req)
}

func (s *Server) finishQuery(ctx context.Context, prep preparedDNS) (coreReply, bool) {
	if prep.onQuery != nil && !prep.malformed {
		if !s.invokeOnQuery(prep.onQuery, prep.ex) {
			return coreReply{Drop: true}, false
		}
	}

	reply, err := encodeDNSReply(prep)
	if err != nil {
		s.reportError("dnstest: encode response failed: %v", err)
	}

	s.mu.Lock()
	if !s.closed {
		s.core.recordQuery(prep, reply)
		s.broadcastLocked()
	}
	s.mu.Unlock()

	return reply, ctx.Err() == nil
}

func (s *Server) invokeOnQuery(fn func(*Exchange), ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("dnstest: panic in OnQuery: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("dnstest: OnQuery exited via runtime.Goexit")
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
