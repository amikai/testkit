package restconftest

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

// SetHandler installs h to handle HTTP requests instead of the built-in
// schemaless RESTCONF router and datastore. Pass nil to restore the built-in
// behavior. Safe to call before or after [Server.Start].
//
// Use SetHandler to plug in an external YANG-backed handler (such as a
// freeconf/restconf server or an [http.Handler] written around freeconf/yang,
// goyang, or another YANG parser). The server keeps responsibility for
// transport (TCP, TLS, mTLS, wiretest, and testing/synctest), the 10 MiB
// request body cap, configured authentication ([Server.SetUser],
// [Server.SetToken], and [Server.SetClientCertUser], skipping
// /.well-known/host-meta per RFC 8040 §3.1), [Server.SetOnRequest] fault
// injection, [Server.SetDelay], and request recording ([Server.Requests],
// [Server.WaitForRequest]). The handler owns YANG schema validation, path and
// query semantics, payload encoding, RPCs, and datastore state.
//
// Each invocation receives a cloned [*http.Request] whose Body contains the
// raw request bytes, so mutating r.URL or draining r.Body inside h does not
// affect requests recorded when h answers directly. When h delegates to
// [Server.DefaultHandler], the built-in server handles and records r as passed
// to DefaultHandler. The server does not hold its lock while h runs, so h may
// call other [Server] methods except [Server.Close]. To handle only a subset
// of paths and leave discovery, SSE streams, or fixture resources to the
// built-in server, delegate unmatched requests to [Server.DefaultHandler].
func (s *Server) SetHandler(h http.Handler) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

// DefaultHandler returns an [http.Handler] that runs the server's built-in
// RESTCONF router, SSE streams, operations, and schemaless datastore.
//
// When called from inside a handler installed with [Server.SetHandler] using
// the handler's unchanged [http.ResponseWriter], it delegates directly to the
// built-in pipeline without repeating [Server.SetOnRequest], [Server.SetDelay],
// or request recording. Passing a different [http.ResponseWriter] (such as an
// [net/http/httptest.ResponseRecorder]) writes the built-in response to that
// writer instead.
func (s *Server) DefaultHandler() http.Handler {
	return http.HandlerFunc(s.serveDefaultHandler)
}

type handlerDispatchKey struct{}

type handlerDispatch struct {
	srv       *Server
	rawWriter http.ResponseWriter
	capture   *responseCapture
	seq       int
}

func (s *Server) serveDefaultHandler(w http.ResponseWriter, r *http.Request) {
	if disp, ok := r.Context().Value(handlerDispatchKey{}).(*handlerDispatch); ok &&
		disp.srv == s &&
		w == disp.capture {
		if disp.capture.delegated || disp.capture.wroteHeader || disp.capture.streaming || disp.capture.aborted {
			return
		}
		disp.capture.delegated = true
		for k, vals := range disp.capture.hdr {
			for _, v := range vals {
				disp.rawWriter.Header().Add(k, v)
			}
		}
		body, ok := readHandlerBody(disp.rawWriter, r)
		if !ok {
			return
		}
		s.serveBuiltin(disp.rawWriter, r, body, disp.seq)
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if !s.started {
		s.core.rootPath = normalizeRootPath(s.RootPath)
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	body, ok := readHandlerBody(w, r)
	if !ok {
		return
	}
	s.serveBuiltin(w, r, body, 0)
}

func readHandlerBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		return nil, true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		abortHTTPConn(w)
		return nil, false
	}
	if len(body) > maxRequestBodyBytes {
		writeTooLarge(w, r)
		return nil, false
	}
	return body, true
}

func writeTooLarge(w http.ResponseWriter, r *http.Request) {
	errFmt, ok := negotiateAccept(firstHeader(r.Header, "Accept"))
	if !ok {
		errFmt = formatJSON
	}
	w.Header().Set("Content-Type", errFmt.mediaType())
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	if r.Method != http.MethodHead {
		_, _ = w.Write(marshalErrors(errFmt, protocolError("malformed-message", "request body too large")))
	}
}

func (s *Server) serveCustomHandler(w http.ResponseWriter, r *http.Request, body []byte, h http.Handler) {
	now := time.Now()
	errFmt, ok := negotiateAccept(firstHeader(r.Header, "Accept"))
	if !ok {
		errFmt = formatJSON
	}

	s.mu.Lock()
	s.core.ensureRoot()
	s.core.seq++
	seq := s.core.seq
	authed := s.core.checkAuth(r.Header, r.TLS)
	wwwAuth := s.core.wwwAuthenticateHeader()
	onReq := s.core.onRequest
	srvDelay := s.core.delay
	s.mu.Unlock()

	var exTLS *tls.ConnectionState
	if onReq != nil {
		exTLS = tlstest.CloneConnectionState(r.TLS)
	}
	ex := &Exchange{
		Seq:           seq,
		RemoteAddr:    r.RemoteAddr,
		TLS:           exTLS,
		Method:        r.Method,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		Headers:       cloneHeaders(r.Header),
		Body:          bytes.Clone(body),
		Authenticated: authed,
		origTLS:       tlstest.CloneConnectionState(r.TLS),
		format:        errFmt,
	}

	// RFC 8040 §3.1 host-meta discovery is always accessible.
	if r.URL.Path != "/.well-known/host-meta" && !authed {
		ex.ResponseHeaders = map[string][]string{"Cache-Control": {"no-cache"}}
		setErrorResp(ex, http.StatusUnauthorized, errFmt, protocolError("access-denied", "authentication required"))
		if wwwAuth != "" {
			ex.ResponseHeaders["WWW-Authenticate"] = []string{wwwAuth}
		}
		if onReq != nil && !s.invokeOnRequest(onReq, ex) {
			abortHTTPConn(w)
			return
		}
		s.recordExchange(now, ex)
		if ex.dropConn {
			abortHTTPConn(w)
			return
		}
		if !sleepContext(r.Context(), responseDelay(srvDelay, ex.Delay)) {
			abortHTTPConn(w)
			return
		}
		writeExchangeResponse(w, r.Method, ex)
		return
	}

	capW := &responseCapture{
		srv:   s,
		raw:   w,
		req:   r,
		ex:    ex,
		now:   now,
		onReq: onReq,
		delay: srvDelay,
		hdr:   make(http.Header),
	}
	disp := &handlerDispatch{
		srv:       s,
		rawWriter: w,
		capture:   capW,
		seq:       seq,
	}
	reqCopy := r.Clone(context.WithValue(r.Context(), handlerDispatchKey{}, disp))
	reqCopy.Body = io.NopCloser(bytes.NewReader(body))
	reqCopy.ContentLength = int64(len(body))

	if !s.invokeHandler(h, capW, reqCopy) {
		abortHTTPConn(w)
		return
	}
	if capW.delegated || capW.streaming || capW.aborted {
		return
	}

	capW.populateExchange()
	if onReq != nil && !s.invokeOnRequest(onReq, ex) {
		abortHTTPConn(w)
		return
	}
	s.recordExchange(now, ex)
	if ex.dropConn {
		abortHTTPConn(w)
		return
	}
	if !sleepContext(r.Context(), responseDelay(srvDelay, ex.Delay)) {
		abortHTTPConn(w)
		return
	}
	writeExchangeResponse(w, r.Method, ex)
}

func (s *Server) invokeHandler(h http.Handler, w http.ResponseWriter, r *http.Request) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			if rec != http.ErrAbortHandler {
				s.reportError("restconftest: panic in Handler: %v", rec)
			}
			ok = false
		} else if !normalReturn {
			s.reportError("restconftest: Handler exited via runtime.Goexit")
			ok = false
		}
	}()
	h.ServeHTTP(w, r)
	normalReturn = true
	return true
}

func (s *Server) recordExchange(now time.Time, ex *Exchange) {
	s.mu.Lock()
	if !s.closed {
		s.core.recordRequest(now, ex)
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

func writeExchangeResponse(w http.ResponseWriter, method string, ex *Exchange) {
	for k, vals := range ex.ResponseHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(ex.StatusCode)
	if len(ex.ResponseBody) > 0 && method != http.MethodHead {
		_, _ = w.Write(ex.ResponseBody)
	}
}

type responseCapture struct {
	srv   *Server
	raw   http.ResponseWriter
	req   *http.Request
	ex    *Exchange
	now   time.Time
	onReq func(*Exchange)
	delay time.Duration

	hdr         http.Header
	snapHdr     http.Header
	buf         bytes.Buffer
	statusCode  int
	wroteHeader bool
	streaming   bool
	aborted     bool
	delegated   bool
}

func (c *responseCapture) Header() http.Header {
	if c.streaming {
		return c.raw.Header()
	}
	if c.hdr == nil {
		c.hdr = make(http.Header)
	}
	return c.hdr
}

func (c *responseCapture) WriteHeader(code int) {
	if c.aborted || c.delegated || c.streaming || c.wroteHeader {
		return
	}
	if code < 100 || code > 999 {
		panic(fmt.Sprintf("invalid WriteHeader code %v", code))
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		return
	}
	c.statusCode = code
	c.wroteHeader = true
	c.snapHdr = c.hdr.Clone()
}

func (c *responseCapture) Write(p []byte) (int, error) {
	if c.aborted || c.delegated {
		return 0, net.ErrClosed
	}
	if c.streaming {
		if c.req.Method == http.MethodHead {
			return len(p), nil
		}
		return c.raw.Write(p)
	}
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}
	return c.buf.Write(p)
}

func (c *responseCapture) populateExchange() {
	status := c.statusCode
	hdr := c.snapHdr
	if !c.wroteHeader {
		status = http.StatusOK
		hdr = c.hdr
	}
	c.ex.StatusCode = status
	c.ex.ResponseHeaders = cloneHeaders(hdr)
	if c.ex.ResponseHeaders == nil {
		c.ex.ResponseHeaders = make(map[string][]string)
	}
	if c.buf.Len() > 0 {
		c.ex.ResponseBody = bytes.Clone(c.buf.Bytes())
	} else {
		c.ex.ResponseBody = nil
	}
}

// Flush commits buffered headers and body through the hook, recording, and
// delay pipeline on first call, then passes subsequent writes and flushes
// directly to the underlying ResponseWriter for streaming handlers such as SSE.
func (c *responseCapture) Flush() {
	if c.aborted || c.delegated {
		return
	}
	if !c.streaming {
		c.populateExchange()
		origStatus := c.ex.StatusCode
		origBody := bytes.Clone(c.ex.ResponseBody)
		if c.onReq != nil && !c.srv.invokeOnRequest(c.onReq, c.ex) {
			c.aborted = true
			abortHTTPConn(c.raw)
			return
		}
		c.srv.recordExchange(c.now, c.ex)
		if c.ex.dropConn {
			c.aborted = true
			abortHTTPConn(c.raw)
			return
		}
		if !sleepContext(c.req.Context(), responseDelay(c.delay, c.ex.Delay)) {
			c.aborted = true
			abortHTTPConn(c.raw)
			return
		}
		writeExchangeResponse(c.raw, c.req.Method, c.ex)
		c.buf.Reset()
		if c.ex.skipMutate || c.ex.StatusCode != origStatus || !bytes.Equal(c.ex.ResponseBody, origBody) {
			c.aborted = true
			if fl, ok := c.raw.(http.Flusher); ok {
				fl.Flush()
			}
			return
		}
		c.streaming = true
	}
	if fl, ok := c.raw.(http.Flusher); ok {
		fl.Flush()
	}
}
