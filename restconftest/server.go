package restconftest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

// Server is an in-process RESTCONF (RFC 8040 / RFC 8527) HTTP/HTTPS test double.
//
// [NewServer], [NewTLSServer], [NewMTLSServer], and [Server.Start] with a nil
// [Server.Listener] bind real OS sockets and must not be used inside a
// [testing/synctest] bubble.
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

	// RootPath is the RESTCONF root path (defaults to "/restconf").
	RootPath string

	t testing.TB

	mu        sync.Mutex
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
	sseSubs    map[string]map[*sseSubscriber]struct{}

	core serverCore
}

// NewServer starts a plaintext HTTP RESTCONF [Server] bound to t and
// registers [Server.Close] with t.Cleanup.
func NewServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Start()
	return s
}

// NewTLSServer starts an HTTPS RESTCONF [Server] with an ephemeral self-signed
// loopback certificate bound to t and registers [Server.Close] with t.Cleanup.
func NewTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.TLS = &tls.Config{}
	s.Start()
	return s
}

// NewMTLSServer starts a mutual-TLS HTTPS RESTCONF [Server] bound to t,
// requiring and verifying client certificates against an ephemeral generated
// client CA, and registers [Server.Close] with t.Cleanup.
func NewMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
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
		RootPath: "/restconf",
		notify:   make(chan struct{}),
		conns:    make(map[net.Conn]struct{}),
		core:     newServerCore("/restconf"),
	}
	s.t = t
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Start binds a loopback TCP listener if Listener is nil and begins serving
// RESTCONF requests.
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
	s.core.rootPath = normalizeRootPath(s.RootPath)
	s.RootPath = s.core.rootPath

	if s.Listener == nil {
		s.Listener = listenLoopbackTCP()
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
		pki, err := tlstest.SetupServer("restconftest", cfg)
		if err != nil {
			panic(err)
		}
		s.pki = pki
		ln = tls.NewListener(s.Listener, cfg)
	}

	s.Addr = dialableAddr(localAddr)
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
	wasStarted := s.started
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
	return pki.IssueClientCert("restconftest", commonName)
}

type contextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Client returns an [*http.Client] configured to trust this server's TLS
// certificate when TLS is enabled, and to dial through [Server.Listener] when
// it implements DialContext (such as a [github.com/amikai/testkit/wiretest]
// virtual listener).
func (s *Server) Client() *http.Client {
	tlsCfg := s.ClientTLSConfig()
	s.mu.Lock()
	ln := s.Listener
	s.mu.Unlock()
	dialer, hasDial := ln.(contextDialer)

	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg
	}
	if hasDial {
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if errors.Is(err, errors.ErrUnsupported) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}
			return conn, err
		}
	}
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

// SetResource stores JSON data at path in the default running datastore and
// returns its assigned ETag. List key values containing '/', ',', or '%' must
// be percent-encoded (e.g. %2F, %2C, %25) as in RFC 8040 resource paths.
func (s *Server) SetResource(path string, data []byte) string {
	return s.SetDatastoreResource(DatastoreRunning, path, data)
}

// SetConfigResource stores a config-only (config true) resource at path in the
// running datastore and returns its assigned ETag. Queries with
// content=nonconfig omit this resource (returning 404). List key values
// containing '/', ',', or '%' must be percent-encoded.
func (s *Server) SetConfigResource(path string, data []byte) string {
	return s.setResourceWithClass(DatastoreRunning, path, data, resourceConfigOnly)
}

// SetStateResource stores a state-only (config false) resource at path in the
// running datastore and returns its assigned ETag. Queries with content=config
// omit this resource (returning 404). List key values containing '/', ',',
// or '%' must be percent-encoded.
func (s *Server) SetStateResource(path string, data []byte) string {
	return s.setResourceWithClass(DatastoreRunning, path, data, resourceNonConfigOnly)
}

// SetDatastoreResource stores JSON (or XML if data starts with '<') at path in
// ds and returns its assigned ETag. Panics if ds is invalid. List key values
// containing '/', ',', or '%' must be percent-encoded.
func (s *Server) SetDatastoreResource(ds Datastore, path string, data []byte) string {
	return s.setResourceWithClass(ds, path, data, resourceUnclassified)
}

// SetListKeys specifies ordered key leaf names for a list, e.g.
// SetListKeys("example:route", "prefix", "metric"). The name may be
// module-qualified or local. Datastore URIs and YANG Patch targets and
// points use the same key order. Call before populating the datastore.
// Passing no keys disables key inference for that list name.
func (s *Server) SetListKeys(name string, keys ...string) {
	if !isValidYANGFieldToken(name) {
		panic("restconftest: invalid list name")
	}
	for _, k := range keys {
		if !isValidYANGFieldToken(k) {
			panic("restconftest: invalid key name")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.setListKeys(name, keys...)
}

func (s *Server) setResourceWithClass(ds Datastore, path string, data []byte, class resourceClass) string {
	if !ds.valid() {
		panic(fmt.Sprintf("restconftest: invalid datastore %q", ds))
	}
	format := formatJSON
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '<' {
		format = formatXML
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.setResourceWithClass(ds, path, data, format, class, now)
}

// Resource returns a copy of the stored resource in the running datastore.
// List key values containing '/', ',', or '%' must be percent-encoded.
func (s *Server) Resource(path string) ([]byte, bool) {
	return s.DatastoreResource(DatastoreRunning, path)
}

// DatastoreResource returns a copy of the stored resource in ds.
// List key values containing '/', ',', or '%' must be percent-encoded.
func (s *Server) DatastoreResource(ds Datastore, path string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.core.getResource(ds, path)
	if !ok {
		return nil, false
	}
	return r.data, true
}

// DeleteResource removes path from the running datastore.
// List key values containing '/', ',', or '%' must be percent-encoded.
func (s *Server) DeleteResource(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.core.deleteResource(DatastoreRunning, path) {
		return true
	}
	m, ok := s.core.editNested(&pendingMutation{ds: DatastoreRunning, path: normalizeResourcePath(path), kind: "delete"}, nestedExisting)
	if ok {
		s.core.setResourceWithClass(m.ds, m.path, m.data, m.format, m.class, time.Now())
	}
	return ok
}

// SetOperation registers an RPC handler for POST {root}/operations/{name}.
func (s *Server) SetOperation(name string, fn OperationFunc) {
	if fn == nil {
		panic("restconftest: SetOperation handler is nil")
	}
	s.mu.Lock()
	s.core.setOperation(name, fn)
	s.mu.Unlock()
}

// SetUser registers or replaces an HTTP Basic authentication user.
func (s *Server) SetUser(username, password string) {
	s.mu.Lock()
	s.core.setUser(username, password)
	s.mu.Unlock()
}

// DeleteUser removes username from HTTP Basic authentication. Once no user,
// token, or client certificate identity is left, the server stops requiring
// authentication; keep another credential registered to test revocation.
func (s *Server) DeleteUser(username string) {
	s.mu.Lock()
	delete(s.core.users, username)
	s.mu.Unlock()
}

// SetToken registers a valid HTTP Bearer token.
func (s *Server) SetToken(token string) {
	s.mu.Lock()
	s.core.setToken(token)
	s.mu.Unlock()
}

// SetClientCertUser registers an RFC 8040 §2.5 TLS client certificate identity
// matched against Subject.CommonName of a verified client leaf certificate
// (requiring non-empty VerifiedChains on the TLS connection). Panics if
// commonName is empty.
func (s *Server) SetClientCertUser(commonName string) {
	if commonName == "" {
		panic("restconftest: SetClientCertUser commonName must not be empty")
	}
	s.mu.Lock()
	s.core.setClientCertUser(commonName)
	s.mu.Unlock()
}

// DeleteClientCertUser removes commonName from TLS client certificate
// authentication. Like [Server.DeleteUser], removing the last credential turns
// authentication off.
func (s *Server) DeleteClientCertUser(commonName string) {
	s.mu.Lock()
	s.core.deleteClientCertUser(commonName)
	s.mu.Unlock()
}

// SetDelay configures a fixed close-aware response delay.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	s.core.delay = max(d, 0)
	s.mu.Unlock()
}

// SetOnRequest sets a per-request hook invoked before committing mutations or
// writing the HTTP response. The hook runs without holding the server lock so
// it may safely call other [Server] methods, except [Server.Close]: Close waits
// for the hook, so calling it from the hook deadlocks. To simulate a crash, use
// [Exchange.Drop] or call Close from another goroutine. Concurrent requests are
// not serialized across the hook.
//
// Changing only [Exchange.StatusCode] or the response fields does not cancel a
// write: it still commits and the response carries its ETag. Use
// [Exchange.RespondError], [Exchange.SendRaw], or [Exchange.Drop] to fail it.
func (s *Server) SetOnRequest(fn func(*Exchange)) {
	s.mu.Lock()
	s.core.onRequest = fn
	s.mu.Unlock()
}

// Requests returns a deep-copied snapshot of all recorded HTTP requests.
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.requestsSnapshot()
}

// ResetRequests clears recorded requests while keeping [RecordedRequest.Seq]
// monotonic. Active [Server.WaitForRequest] callers are woken.
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.core.resetRequests()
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
			gen = s.core.reqGen
			haveGen = true
		} else if s.core.reqGen != gen {
			gen = s.core.reqGen
			scannedIdx = 0
		}
		var batch []RecordedRequest
		if scannedIdx < len(s.core.requests) {
			batch = make([]RecordedRequest, len(s.core.requests)-scannedIdx)
			for i, r := range s.core.requests[scannedIdx:] {
				batch[i] = cloneRecordedRequest(r)
			}
			scannedIdx = len(s.core.requests)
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
			// Scan once more: a request may have been recorded meanwhile.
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

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		abortHTTPConn(w) // Returning would send an empty 200.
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
		errFmt, ok := negotiateAccept(firstHeader(r.Header, "Accept"))
		if !ok {
			errFmt = formatJSON
		}
		w.Header().Set("Content-Type", errFmt.mediaType())
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		if r.Method != "HEAD" {
			_, _ = w.Write(marshalErrors(errFmt, protocolError("too-big", "request body too large")))
		}
		return
	}

	escapedPath := r.URL.EscapedPath()
	if escapedPath == "" {
		escapedPath = r.URL.Path
	}
	if streamSub, ok := s.isStreamRequest(escapedPath); ok {
		s.serveSSE(w, r, streamSub, body)
		return
	}

	req := coreRequest{
		Method:      r.Method,
		Path:        r.URL.Path,
		EscapedPath: escapedPath,
		RawQuery:    r.URL.RawQuery,
		RemoteAddr:  r.RemoteAddr,
		TLS:         r.TLS,
		BaseURL:     s.URL,
		Headers:     r.Header,
		Body:        body,
	}

	now := time.Now()
	prep, committed := s.prepareRequest(now, req)
	if !committed {
		if prep.opFn != nil {
			if !s.invokeOperation(prep.opFn, prep.opBody, prep.ex) {
				abortHTTPConn(w)
				return
			}
		}
		var hookSnap hookExchangeSnapshot
		if prep.onRequest != nil {
			hookSnap = snapshotExchangeForHook(prep.ex)
			if !s.invokeOnRequest(prep.onRequest, prep.ex) {
				abortHTTPConn(w)
				return
			}
		}
		s.commitRequest(now, req, &prep, hookSnap)
	}

	if prep.ex.dropConn {
		abortHTTPConn(w)
		return
	}

	if !sleepContext(r.Context(), responseDelay(prep.serverDelay, prep.ex.Delay)) {
		abortHTTPConn(w)
		return
	}

	for k, vals := range prep.ex.ResponseHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(prep.ex.StatusCode)
	if len(prep.ex.ResponseBody) > 0 && r.Method != "HEAD" {
		_, _ = w.Write(prep.ex.ResponseBody)
	}
}

// recordOversized records a request that gets 413 before it is evaluated.
func (s *Server) recordOversized(r *http.Request) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.core.seq++
	s.core.recordRequest(now, &Exchange{
		Seq:           s.core.seq,
		RemoteAddr:    r.RemoteAddr,
		Method:        r.Method,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		Headers:       r.Header,
		Authenticated: s.core.checkAuth(r.Header, r.TLS),
		StatusCode:    http.StatusRequestEntityTooLarge,
		origTLS:       tlstest.CloneConnectionState(r.TLS),
	})
	s.broadcastLocked()
}

// prepareRequest evaluates req and, when no user callback has to run first,
// commits and records it in the same critical section.
func (s *Server) prepareRequest(now time.Time, req coreRequest) (prep preparedRestconf, committed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prep = s.core.prepare(now, req)
	if prep.opFn != nil || prep.onRequest != nil {
		return prep, false
	}
	s.commitLocked(now, prep)
	return prep, true
}

// commitRequest commits and records a request after its callbacks returned.
func (s *Server) commitRequest(now time.Time, req coreRequest, prep *preparedRestconf, hookSnap hookExchangeSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prep.onRequest != nil && !prep.ex.dropConn && !prep.ex.skipMutate && prep.isWrite {
		if s.core.writeGen != prep.writeGen {
			s.core.reprepareDatastoreWrite(now, req, prep, hookSnap)
		} else {
			noteHookHeaderOverrides(prep.mutation, prep.ex, hookSnap)
		}
	}
	s.commitLocked(now, *prep)
}

func (s *Server) commitLocked(now time.Time, prep preparedRestconf) {
	if !prep.ex.dropConn {
		s.core.commitMutation(now, prep.mutation, prep.ex)
	}
	if !s.closed {
		s.core.recordRequest(now, prep.ex)
		s.broadcastLocked()
	}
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

// invokeOperation runs fn and stores its result in ex. Reading the result can
// call user code too, such as the Error method of the returned error.
func (s *Server) invokeOperation(fn OperationFunc, body []byte, ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("restconftest: panic in Operation: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("restconftest: Operation exited via runtime.Goexit")
			ok = false
		}
	}()
	output, err := fn(body)
	applyOperationResult(ex, output, err)
	normalReturn = true
	return true
}

func (s *Server) invokeOnRequest(fn func(*Exchange), ex *Exchange) (ok bool) {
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
