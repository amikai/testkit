package restconftest

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
)

// Server is an in-process HTTP and HTTPS test server shell for testing RESTCONF
// clients against a caller-supplied [http.Handler]. Passing a nil handler
// answers authenticated requests with an RFC 8040 501 operation-not-supported
// error until [Server.SetHandler] installs one.
//
// # YANG schema boundary
//
// Server has no built-in YANG parser, schema compiler, or RESTCONF datastore.
// Supply an [http.Handler] backed by a YANG or RESTCONF library in your test
// module or a stub handler for the endpoints under test:
//
//   - Server owns transport (TCP, TLS, mTLS, and in-memory endpoints),
//     ephemeral loopback and client certificates ([Server.CertPool],
//     [Server.ClientTLSConfig], [Server.IssueClientCert], [Server.Client]), the
//     10 MiB request body cap (checked before authentication, returning 413
//     too-big rather than 401 even for unauthenticated requests, recording an
//     entry with empty Body and Authenticated reflecting credential status, and
//     skipping [Server.SetOnRequest]), optional HTTP Basic ([Server.SetUser]),
//     Bearer ([Server.SetToken]), and RFC 8040 section 2.5 TLS client
//     certificate ([Server.SetClientCertUser]) authentication (skipping GET and
//     HEAD on /.well-known/host-meta per RFC 8040 section 3.1; 401 responses
//     omit WWW-Authenticate when only client certificate identities are
//     configured), fault injection ([Server.SetOnRequest], [Server.SetDelay]),
//     streaming [http.Flusher] support (the internal responseCapture wrapper
//     does not implement Unwrap() http.ResponseWriter), panic recovery
//     (aborting the client connection with EOF and reporting the panic), and
//     request recording ([Server.Requests], [Server.ResetRequests],
//     [Server.WaitForRequest]).
//   - The caller-supplied [http.Handler] owns discovery, datastore routing,
//     YANG schema validation, list keys, query parameters, payload encoding,
//     YANG Patch, actions, and SSE streams.
//
// # testing/synctest
//
// [NewServer], [NewTLSServer], [NewMTLSServer], and [Server.Start] with a nil
// [Server.Listener] bind real OS sockets and must not be used inside a
// [testing/synctest] bubble. Inside a bubble, construct a Server with
// [NewUnstartedServer] and assign an in-memory listener from
// [github.com/amikai/antlion/wiretest] to [Server.Listener] before calling
// [Server.Start]. [Server.Client] dials through virtual listeners that
// implement DialContext and closes idle keep-alive connections on
// [Server.Close].
type Server struct {
	// URL is the base HTTP/HTTPS URL populated by [Server.Start] (e.g.
	// "http://127.0.0.1:12345" or "https://127.0.0.1:12345").
	URL string

	// Addr is the dialable host:port populated by [Server.Start].
	Addr string

	// Listener is an optional stream endpoint configured before [Server.Start].
	// If nil, [Server.Start] binds tcp4 127.0.0.1:0 (falling back to tcp6).
	Listener net.Listener

	// TLS enables HTTPS when non-nil. If Certificates, GetCertificate, and
	// GetConfigForClient are all empty, [Server.Start] generates an ephemeral
	// self-signed loopback certificate without mutating TLS. Independently,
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
	notify    chan struct{}
	wg        sync.WaitGroup

	httpSrv    *http.Server
	conns      map[net.Conn]struct{}
	transports []*http.Transport
	pki        *tlstest.PKI

	handler   http.Handler
	users     map[string]string
	tokens    map[string]struct{}
	certUsers map[string]struct{}
	delay     time.Duration
	onRequest func(*Exchange)

	seq      int
	reqGen   uint64
	requests []RecordedRequest
}

// NewServer starts a plaintext HTTP RESTCONF [Server] serving h, bound to t,
// and registers [Server.Close] with t.Cleanup. If h is nil, authenticated
// requests receive an RFC 8040 501 operation-not-supported error until
// [Server.SetHandler] installs a handler.
func NewServer(t testing.TB, h http.Handler) *Server {
	t.Helper()
	s := NewUnstartedServer(t, h)
	s.Start()
	return s
}

// NewTLSServer starts an HTTPS RESTCONF [Server] serving h with an ephemeral
// self-signed loopback certificate bound to t and registers [Server.Close]
// with t.Cleanup.
func NewTLSServer(t testing.TB, h http.Handler) *Server {
	t.Helper()
	s := NewUnstartedServer(t, h)
	s.TLS = &tls.Config{}
	s.Start()
	return s
}

// NewMTLSServer starts a mutual-TLS HTTPS RESTCONF [Server] serving h bound to
// t, requiring and verifying client certificates against an ephemeral
// generated client CA, and registers [Server.Close] with t.Cleanup.
func NewMTLSServer(t testing.TB, h http.Handler) *Server {
	t.Helper()
	s := NewUnstartedServer(t, h)
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	s.Start()
	return s
}

// NewUnstartedServer returns an unstarted [Server] configured to serve h.
//
// Errors are reported on t, and [Server.Close] is registered with t.Cleanup.
// Pass nil for t outside a test: errors then go to the [log] package and the
// caller must call Close.
func NewUnstartedServer(t testing.TB, h http.Handler) *Server {
	s := &Server{
		notify:  make(chan struct{}),
		conns:   make(map[net.Conn]struct{}),
		handler: h,
		t:       t,
	}
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Start binds a loopback TCP listener if Listener is nil and begins serving
// requests.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("restconftest: Server already started")
	}
	if s.closed {
		panic("restconftest: Server already closed")
	}
	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}

	if s.Listener == nil {
		s.Listener = nettest.ListenLoopbackTCP("restconftest")
	}
	localAddr := s.Listener.Addr()
	if localAddr == nil {
		panic("restconftest: Server.Listener.Addr returned nil")
	}

	scheme := "http"
	ln := s.Listener
	if s.TLS != nil {
		scheme = "https"
		cfg := s.TLS.Clone()
		pki, err := tlstest.SetupServerWithAddrs("restconftest", cfg, s.Listener.Addr())
		if err != nil {
			panic(err)
		}
		s.pki = pki
		ln = tls.NewListener(s.Listener, cfg)
	}

	s.Addr = nettest.DialableAddr(localAddr)
	s.URL = scheme + "://" + s.Addr
	s.ctx, s.cancel = context.WithCancel(context.Background())

	s.httpSrv = &http.Server{
		Handler:     http.HandlerFunc(s.serveHTTP),
		BaseContext: func(net.Listener) context.Context { return s.ctx },
		ConnState:   s.onConnState,
		ErrorLog:    log.New(io.Discard, "", 0),
	}
	s.started = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := s.httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && s.ctx.Err() == nil {
			s.failServe(err)
			s.reportError("restconftest: HTTP server exited with error: %v", err)
		}
	}()
}

// Close cancels active delays, closes the HTTP server and active connections,
// wakes blocked [Server.WaitForRequest] callers, and waits for all goroutines.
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
	s.closed = true
	done := make(chan struct{})
	s.closeDone = done
	cancel, httpSrv, ln := s.cancel, s.httpSrv, s.Listener
	transports := s.transports
	s.transports = nil
	var conns []net.Conn
	if len(s.conns) > 0 {
		conns = make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
	}
	s.broadcastLocked()
	s.mu.Unlock()

	defer close(done)
	if cancel != nil {
		cancel()
	}
	if httpSrv != nil {
		_ = httpSrv.Close()
	} else if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
	s.wg.Wait()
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
	return pki.IssueClientCert("restconftest", commonName)
}

// Client returns an [*http.Client] configured to trust this server's TLS
// certificate when TLS is enabled, and to dial through [Server.Listener] when
// it implements DialContext (such as a [github.com/amikai/antlion/wiretest]
// virtual listener).
func (s *Server) Client() *http.Client {
	tlsCfg := s.ClientTLSConfig()
	s.mu.Lock()
	ln := s.Listener
	hasTLS := s.TLS != nil
	s.mu.Unlock()

	tr := nettest.NewHTTPTransport(ln, tlsCfg, hasTLS)
	s.registerTransport(tr)
	return &http.Client{Transport: tr}
}

func (s *Server) registerTransport(tr *http.Transport) {
	s.mu.Lock()
	closed := s.closed
	if !closed {
		s.transports = append(s.transports, tr)
	}
	s.mu.Unlock()
	if closed {
		tr.CloseIdleConnections()
	}
}

func (s *Server) onConnState(c net.Conn, state http.ConnState) {
	if c == nil {
		return
	}
	switch state {
	case http.StateNew:
		s.mu.Lock()
		if s.conns == nil {
			s.conns = make(map[net.Conn]struct{})
		}
		if _, ok := s.conns[c]; !ok {
			s.conns[c] = struct{}{}
			s.wg.Add(1)
		}
		closed := s.closed
		s.mu.Unlock()
		if closed {
			_ = c.Close()
		}
	case http.StateHijacked, http.StateClosed:
		s.mu.Lock()
		if _, ok := s.conns[c]; ok {
			delete(s.conns, c)
			s.wg.Done()
		}
		s.mu.Unlock()
	}
}

// SetHandler replaces the [http.Handler] that serves authenticated requests.
// Pass nil to return RFC 8040 501 operation-not-supported errors until another
// handler is installed. Safe to call before or after [Server.Start].
//
// Each invocation receives a cloned [*http.Request] whose Body contains the
// raw request bytes, so mutating r.URL or draining r.Body inside h does not
// affect recorded requests. The supplied [http.ResponseWriter] buffers
// responses (or streams on [http.Flusher.Flush]) and does not implement
// Unwrap() http.ResponseWriter. Handlers may safely call other [Server] methods
// except [Server.Close].
func (s *Server) SetHandler(h http.Handler) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

// SetUser registers or replaces an HTTP Basic authentication user. Panics if
// username is empty.
func (s *Server) SetUser(username, password string) {
	if username == "" {
		panic("restconftest: SetUser username must not be empty")
	}
	s.mu.Lock()
	if s.users == nil {
		s.users = make(map[string]string)
	}
	s.users[username] = password
	s.mu.Unlock()
}

// DeleteUser removes username from HTTP Basic authentication. Once no user,
// token, or client certificate identity is left, the server stops requiring
// authentication.
func (s *Server) DeleteUser(username string) {
	s.mu.Lock()
	delete(s.users, username)
	s.mu.Unlock()
}

// SetToken registers a valid HTTP Bearer token. Panics if token is empty.
func (s *Server) SetToken(token string) {
	if token == "" {
		panic("restconftest: SetToken token must not be empty")
	}
	s.mu.Lock()
	if s.tokens == nil {
		s.tokens = make(map[string]struct{})
	}
	s.tokens[token] = struct{}{}
	s.mu.Unlock()
}

// DeleteToken removes token from HTTP Bearer authentication. Once no user,
// token, or client certificate identity is left, the server stops requiring
// authentication.
func (s *Server) DeleteToken(token string) {
	s.mu.Lock()
	delete(s.tokens, token)
	s.mu.Unlock()
}

// SetClientCertUser registers an RFC 8040 §2.5 TLS client certificate identity
// matched against Subject.CommonName of a verified client leaf certificate
// (requiring non-empty VerifiedChains on the TLS connection). When only client
// certificate identities are configured (no HTTP Basic users or Bearer tokens),
// 401 responses omit WWW-Authenticate. Panics if commonName is empty.
func (s *Server) SetClientCertUser(commonName string) {
	if commonName == "" {
		panic("restconftest: SetClientCertUser commonName must not be empty")
	}
	s.mu.Lock()
	if s.certUsers == nil {
		s.certUsers = make(map[string]struct{})
	}
	s.certUsers[commonName] = struct{}{}
	s.mu.Unlock()
}

// DeleteClientCertUser removes commonName from TLS client certificate
// authentication. Removing the last credential turns authentication off.
func (s *Server) DeleteClientCertUser(commonName string) {
	s.mu.Lock()
	delete(s.certUsers, commonName)
	s.mu.Unlock()
}

// SetDelay configures a fixed close-aware response delay. It pre-populates
// [Exchange.Delay] before the [Server.SetOnRequest] hook runs; negative
// durations clamp to 0.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	s.delay = max(d, 0)
	s.mu.Unlock()
}

// SetOnRequest sets a per-request hook invoked before writing the HTTP
// response (or on the first [http.Flusher.Flush] of a streaming handler).
// Requests exceeding the 10 MiB body limit return 413 without invoking the hook.
// A panic in the hook or handler aborts the client connection (EOF) and is
// reported via t.Errorf. The hook may safely call other [Server] methods except
// [Server.Close]. Concurrent requests are not serialized across the hook.
func (s *Server) SetOnRequest(fn func(*Exchange)) {
	s.mu.Lock()
	s.onRequest = fn
	s.mu.Unlock()
}

// Requests returns a deep-copied snapshot of all recorded HTTP requests.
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
// monotonic. Active [Server.WaitForRequest] callers are woken, reset their
// cursor, and continue waiting for subsequent matching requests (ResetRequests
// does not cause WaitForRequest to return an error).
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.requests = nil
	s.reqGen++
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitForRequest blocks until a recorded request satisfies pred, or until ctx
// is canceled, the server is closed, or the server fails.
func (s *Server) WaitForRequest(ctx context.Context, pred func(RecordedRequest) bool) (RecordedRequest, error) {
	if pred == nil {
		panic("restconftest: WaitForRequest predicate is nil")
	}
	scannedIdx := 0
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
			scannedIdx = 0
		}
		var batch []RecordedRequest
		if scannedIdx < len(s.requests) {
			batch = make([]RecordedRequest, len(s.requests)-scannedIdx)
			for i, r := range s.requests[scannedIdx:] {
				batch[i] = cloneRecordedRequest(r)
			}
			scannedIdx = len(s.requests)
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
		if closed {
			return RecordedRequest{}, fmt.Errorf("restconftest: WaitForRequest aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return RecordedRequest{}, fmt.Errorf("restconftest: WaitForRequest aborted: %w", serveErr)
		}
		if ctxErr != nil {
			return RecordedRequest{}, fmt.Errorf("restconftest: WaitForRequest failed: %w", ctxErr)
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

func (s *Server) authRequiredLocked() bool {
	return len(s.users) > 0 || len(s.tokens) > 0 || len(s.certUsers) > 0
}

func (s *Server) wwwAuthenticateHeadersLocked() []string {
	var hdrs []string
	if len(s.users) > 0 {
		hdrs = append(hdrs, `Basic realm="restconf"`)
	}
	if len(s.tokens) > 0 {
		hdrs = append(hdrs, `Bearer realm="restconf"`)
	}
	return hdrs
}

func (s *Server) checkAuthLocked(headers map[string][]string, tlsState *tls.ConnectionState) bool {
	if !s.authRequiredLocked() {
		return true
	}
	if len(s.certUsers) > 0 && tlsState != nil && len(tlsState.VerifiedChains) > 0 && len(tlsState.PeerCertificates) > 0 {
		if _, ok := s.certUsers[tlsState.PeerCertificates[0].Subject.CommonName]; ok {
			return true
		}
	}
	authVals := headerValuesCaseInsensitive(headers, "Authorization")
	if len(authVals) != 1 {
		return false
	}
	authVal := strings.Trim(authVals[0], " ")
	scheme, rest, ok := strings.Cut(authVal, " ")
	if !ok {
		return false
	}
	param := strings.TrimLeft(rest, " ")
	if param == "" {
		return false
	}
	if strings.EqualFold(scheme, "Basic") {
		decoded, err := base64.StdEncoding.DecodeString(param)
		if err != nil {
			return false
		}
		user, pass, ok := strings.Cut(string(decoded), ":")
		if !ok {
			return false
		}
		wantPass, exists := s.users[user]
		return exists && subtle.ConstantTimeCompare([]byte(pass), []byte(wantPass)) == 1
	}
	if strings.EqualFold(scheme, "Bearer") {
		for want := range s.tokens {
			if subtle.ConstantTimeCompare([]byte(param), []byte(want)) == 1 {
				return true
			}
		}
	}
	return false
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		abortHTTPConn(w)
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		abortHTTPConn(w)
		return
	}
	if len(body) > maxRequestBodyBytes {
		s.recordOversized(r)
		writeTooLarge(w, r)
		return
	}

	now := time.Now()
	errFmt := negotiateErrorAccept(joinHeader(r.Header, "Accept"))

	s.mu.Lock()
	s.seq++
	seq := s.seq
	h := s.handler
	authed := s.checkAuthLocked(r.Header, r.TLS)
	wwwAuth := s.wwwAuthenticateHeadersLocked()
	onReq := s.onRequest
	srvDelay := s.delay
	s.mu.Unlock()

	var exTLS *tls.ConnectionState
	origHeaders := cloneHeaders(r.Header)
	origBody := bytes.Clone(body)
	exHeaders := origHeaders
	exBody := origBody
	if onReq != nil {
		exTLS = tlstest.CloneConnectionState(r.TLS)
		exHeaders = cloneHeaders(r.Header)
		exBody = bytes.Clone(body)
	}
	ex := &Exchange{
		Seq:            seq,
		RemoteAddr:     r.RemoteAddr,
		TLS:            exTLS,
		Method:         r.Method,
		Path:           r.URL.Path,
		RawQuery:       r.URL.RawQuery,
		Headers:        exHeaders,
		Body:           exBody,
		Authenticated:  authed,
		Delay:          max(srvDelay, 0),
		origSeq:        seq,
		origRemoteAddr: r.RemoteAddr,
		origTLS:        tlstest.CloneConnectionState(r.TLS),
		origMethod:     r.Method,
		origPath:       r.URL.Path,
		origRawQuery:   r.URL.RawQuery,
		origHeaders:    origHeaders,
		origBody:       origBody,
		origAuthed:     authed,
		format:         errFmt,
	}

	// RFC 8040 §3.1 host-meta discovery is accessible without credentials for GET/HEAD.
	isHostMeta := r.URL.Path == "/.well-known/host-meta" && (r.Method == http.MethodGet || r.Method == http.MethodHead)
	if !isHostMeta && !authed {
		ex.ResponseHeaders = map[string][]string{"Cache-Control": {"no-cache"}}
		setErrorResp(ex, http.StatusUnauthorized, errFmt, protocolError("access-denied", "authentication required"))
		if len(wwwAuth) > 0 {
			ex.ResponseHeaders["WWW-Authenticate"] = wwwAuth
		}
		s.finishExchange(w, r, now, ex, onReq)
		return
	}

	if h == nil {
		ex.ResponseHeaders = map[string][]string{"Cache-Control": {"no-cache"}}
		setErrorResp(ex, http.StatusNotImplemented, errFmt, protocolError("operation-not-supported", "no RESTCONF handler configured"))
		s.finishExchange(w, r, now, ex, onReq)
		return
	}

	handlerCtx, cancelHandler := context.WithCancel(r.Context())
	defer cancelHandler()

	capW := &responseCapture{
		srv:    s,
		raw:    w,
		req:    r,
		cancel: cancelHandler,
		ex:     ex,
		now:    now,
		onReq:  onReq,
		hdr:    make(http.Header),
	}
	reqCopy := r.Clone(handlerCtx)
	reqCopy.Body = io.NopCloser(bytes.NewReader(body))
	reqCopy.ContentLength = int64(len(body))

	if !s.invokeHandler(h, capW, reqCopy) {
		abortHTTPConn(w)
		return
	}
	if capW.streaming || capW.aborted {
		return
	}

	capW.populateExchange()
	s.finishExchange(w, r, now, ex, onReq)
}

func (s *Server) finishExchange(w http.ResponseWriter, r *http.Request, now time.Time, ex *Exchange, onReq func(*Exchange)) {
	if onReq != nil && !s.invokeOnRequest(onReq, ex) {
		abortHTTPConn(w)
		return
	}
	s.recordExchange(now, ex)
	if ex.dropConn {
		abortHTTPConn(w)
		return
	}
	if !nettest.SleepContext(r.Context(), max(ex.Delay, 0)) {
		abortHTTPConn(w)
		return
	}
	writeExchangeResponse(w, r.Method, ex)
}

func (s *Server) recordOversized(r *http.Request) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.seq++
	s.requests = append(s.requests, RecordedRequest{
		Seq:           s.seq,
		ReceivedAt:    now.UTC(),
		RemoteAddr:    r.RemoteAddr,
		TLS:           tlstest.CloneConnectionState(r.TLS),
		Method:        r.Method,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		Headers:       cloneHeaders(r.Header),
		Authenticated: s.checkAuthLocked(r.Header, r.TLS),
		StatusCode:    http.StatusRequestEntityTooLarge,
	})
	s.broadcastLocked()
}

func writeTooLarge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "close")
	WriteError(w, r, http.StatusRequestEntityTooLarge, protocolError("too-big", "request body too large"))
}

func (s *Server) recordExchange(now time.Time, ex *Exchange) {
	ex.Seq = ex.origSeq
	s.mu.Lock()
	if !s.closed {
		s.requests = append(s.requests, RecordedRequest{
			Seq:           ex.Seq,
			ReceivedAt:    now.UTC(),
			RemoteAddr:    ex.origRemoteAddr,
			TLS:           ex.origTLS,
			Method:        ex.origMethod,
			Path:          ex.origPath,
			RawQuery:      ex.origRawQuery,
			Headers:       ex.origHeaders,
			Body:          ex.origBody,
			Authenticated: ex.origAuthed,
			StatusCode:    ex.StatusCode,
		})
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

func abortHTTPConn(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
	}
	panic(http.ErrAbortHandler)
}

func (s *Server) invokeHandler(h http.Handler, w *responseCapture, r *http.Request) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			if rec != http.ErrAbortHandler {
				s.reportError("restconftest: panic in Handler: %v", rec)
			}
			ok = false
		} else if !normalReturn {
			if !w.inOnReq {
				s.reportError("restconftest: Handler exited via runtime.Goexit")
			}
			ok = false
		}
	}()
	h.ServeHTTP(w, r)
	normalReturn = true
	return true
}

func (s *Server) invokeOnRequest(fn func(*Exchange), ex *Exchange) (ok bool) {
	origBodyLen := len(ex.ResponseBody)
	origCL := headerValuesCaseInsensitive(ex.ResponseHeaders, "Content-Length")
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("restconftest: panic in OnRequest: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("restconftest: OnRequest exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	if len(ex.ResponseBody) != origBodyLen && len(origCL) > 0 &&
		slices.Equal(origCL, headerValuesCaseInsensitive(ex.ResponseHeaders, "Content-Length")) {
		deleteHeaderCaseInsensitive(ex.ResponseHeaders, "Content-Length")
	}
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
