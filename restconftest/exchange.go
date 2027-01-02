package restconftest

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/amikai/antlion/internal/nettest"
	"github.com/amikai/antlion/internal/tlstest"
)

// RecordedRequest captures one HTTP request received by a [Server].
type RecordedRequest struct {
	Seq           int
	ReceivedAt    time.Time
	RemoteAddr    string
	TLS           *tls.ConnectionState // non-nil on HTTPS requests
	Method        string
	Path          string
	RawQuery      string
	Headers       map[string][]string
	Body          []byte
	Authenticated bool
	StatusCode    int
}

// Exchange describes a received HTTP request and its mutable response plan
// passed to the hook set by [Server.SetOnRequest].
type Exchange struct {
	Seq           int
	RemoteAddr    string
	TLS           *tls.ConnectionState // non-nil on HTTPS requests
	Method        string
	Path          string
	RawQuery      string
	Headers       map[string][]string
	Body          []byte
	Authenticated bool

	StatusCode      int
	ResponseHeaders map[string][]string
	// ResponseBody is the HTTP response body. On HEAD requests, modifying
	// ResponseBody (or calling [Exchange.SendRaw] / [Exchange.RespondError])
	// still omits the body bytes on the wire and drops any stale Content-Length
	// header when the body length changed.
	ResponseBody []byte
	// Delay is the close-aware wait before writing the response. It is
	// pre-populated from [Server.SetDelay] before the [Server.SetOnRequest] hook
	// runs; hooks may add to it (ex.Delay += d), override it (ex.Delay = d), or
	// clear it (ex.Delay = 0). Negative values clamp to 0, and [Exchange.Drop]
	// skips the delay.
	Delay time.Duration

	origSeq        int
	origRemoteAddr string
	origTLS        *tls.ConnectionState
	origMethod     string
	origPath       string
	origRawQuery   string
	origHeaders    map[string][]string
	origBody       []byte
	origAuthed     bool
	format         wireFormat
	dropConn       bool
	overridden     bool
}

// Drop aborts the client connection without writing an HTTP response and skips
// any response delay. The request is still recorded in [Server.Requests] with
// the staged [Exchange.StatusCode] (such as the handler's status code, 401,
// 501, or a prior [Exchange.SendRaw] or [Exchange.RespondError] status). The
// last call among Drop, [Exchange.SendRaw], and [Exchange.RespondError] wins.
func (e *Exchange) Drop() {
	e.dropConn = true
	e.overridden = true
}

// SendRaw replaces the HTTP response with status, contentType, and a defensive
// copy of body. The last call among [Exchange.Drop], SendRaw, and
// [Exchange.RespondError] wins.
func (e *Exchange) SendRaw(status int, contentType string, body []byte) {
	e.dropConn = false
	e.overridden = true
	e.StatusCode = status
	if e.ResponseHeaders == nil {
		e.ResponseHeaders = make(map[string][]string)
	}
	deleteHeaderCaseInsensitive(e.ResponseHeaders, "Content-Length")
	deleteHeaderCaseInsensitive(e.ResponseHeaders, "Content-Encoding")
	deleteHeaderCaseInsensitive(e.ResponseHeaders, "Transfer-Encoding")
	if contentType != "" {
		deleteHeaderCaseInsensitive(e.ResponseHeaders, "Content-Type")
		e.ResponseHeaders["Content-Type"] = []string{contentType}
	}
	e.ResponseBody = bytes.Clone(body)
}

// RespondError replaces the HTTP response with an RFC 8040 error envelope.
// The last call among [Exchange.Drop], [Exchange.SendRaw], and RespondError
// wins.
func (e *Exchange) RespondError(status int, err Error) {
	e.dropConn = false
	e.overridden = true
	e.StatusCode = status
	if e.ResponseHeaders == nil {
		e.ResponseHeaders = make(map[string][]string)
	}
	deleteHeaderCaseInsensitive(e.ResponseHeaders, "Content-Length")
	deleteHeaderCaseInsensitive(e.ResponseHeaders, "Content-Encoding")
	deleteHeaderCaseInsensitive(e.ResponseHeaders, "Transfer-Encoding")
	deleteHeaderCaseInsensitive(e.ResponseHeaders, "Content-Type")
	e.ResponseHeaders["Content-Type"] = []string{e.format.mediaType()}
	e.ResponseBody = marshalErrors(e.format, err)
}

func cloneHeaders(h map[string][]string) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		out[k] = slices.Clone(vals)
	}
	return out
}

func cloneRecordedRequest(r RecordedRequest) RecordedRequest {
	out := r
	out.TLS = tlstest.CloneConnectionState(r.TLS)
	out.Headers = cloneHeaders(r.Headers)
	out.Body = bytes.Clone(r.Body)
	return out
}

func firstHeader(headers map[string][]string, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func joinHeader(h http.Header, name string) string {
	if len(h) == 0 {
		return ""
	}
	canon := http.CanonicalHeaderKey(name)
	all := slices.Clone(h[canon])
	var extraKeys []string
	for k := range h {
		if k != canon && strings.EqualFold(k, canon) {
			extraKeys = append(extraKeys, k)
		}
	}
	slices.Sort(extraKeys)
	for _, k := range extraKeys {
		all = append(all, h[k]...)
	}
	return strings.Join(all, ", ")
}

func headerValuesCaseInsensitive(h map[string][]string, name string) []string {
	var out []string
	for k, vals := range h {
		if strings.EqualFold(k, name) {
			out = append(out, vals...)
		}
	}
	slices.Sort(out)
	return out
}

func deleteHeaderCaseInsensitive(h map[string][]string, name string) {
	for k := range h {
		if strings.EqualFold(k, name) {
			delete(h, k)
		}
	}
}

func setErrorResp(ex *Exchange, status int, format wireFormat, err Error) {
	ex.StatusCode = status
	if ex.ResponseHeaders == nil {
		ex.ResponseHeaders = make(map[string][]string)
	}
	ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
	if ex.Method == http.MethodHead {
		ex.ResponseBody = nil
		return
	}
	ex.ResponseBody = marshalErrors(format, err)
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
	srv    *Server
	raw    http.ResponseWriter
	req    *http.Request
	cancel context.CancelFunc
	ex     *Exchange
	now    time.Time
	onReq  func(*Exchange)

	hdr         http.Header
	snapHdr     http.Header
	buf         bytes.Buffer
	statusCode  int
	wroteHeader bool
	streaming   bool
	aborted     bool
	inOnReq     bool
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
	if c.aborted || c.streaming || c.wroteHeader {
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
	if c.aborted {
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
	if c.aborted {
		return
	}
	if !c.streaming {
		c.populateExchange()
		origStatus := c.ex.StatusCode
		origBody := bytes.Clone(c.ex.ResponseBody)
		if c.onReq != nil {
			c.inOnReq = true
			onReqReturned := false
			defer func() {
				if !onReqReturned {
					c.abortStream()
				}
			}()
			ok := c.srv.invokeOnRequest(c.onReq, c.ex)
			onReqReturned = true
			c.inOnReq = false
			if !ok {
				c.abortStream()
				abortHTTPConn(c.raw)
				return
			}
		}
		c.srv.recordExchange(c.now, c.ex)
		if c.ex.dropConn {
			c.abortStream()
			abortHTTPConn(c.raw)
			return
		}
		if !nettest.SleepContext(c.req.Context(), max(c.ex.Delay, 0)) {
			c.abortStream()
			abortHTTPConn(c.raw)
			return
		}
		writeExchangeResponse(c.raw, c.req.Method, c.ex)
		c.buf.Reset()
		if c.ex.overridden || c.ex.StatusCode != origStatus || !bytes.Equal(c.ex.ResponseBody, origBody) {
			c.abortStream()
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

func (c *responseCapture) abortStream() {
	c.aborted = true
	if c.cancel != nil {
		c.cancel()
	}
}
