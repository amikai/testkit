package restconftest

import (
	"bytes"
	"crypto/tls"
	"net/http"
	"strings"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

type sseSubscriber struct {
	format wireFormat
	filter string
	ch     chan sseEvent
}

// AddStream registers or updates an RFC 8040 §6.2 notification stream that
// clients can discover under restconf-state/streams and subscribe to at
// GET {root}/streams/{name}. The default "NETCONF" stream is always present.
// Panics if name is empty.
func (s *Server) AddStream(name, description string) {
	if strings.TrimSpace(name) == "" {
		panic("restconftest: AddStream stream name must not be empty")
	}
	s.mu.Lock()
	s.core.addStream(name, description)
	s.mu.Unlock()
}

// StreamSubscribers returns the number of active SSE client subscriptions on
// stream.
func (s *Server) StreamSubscribers(stream string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sseSubs[stream])
}

// Notify publishes an event notification to the default "NETCONF" SSE stream
// (recording it in the stream's replay buffer) and returns the number of active
// subscribers to which the notification was queued. The limits of
// [Server.NotifyStream] apply.
func (s *Server) Notify(payload []byte) int {
	return s.NotifyStream(defaultStreamName, payload)
}

// NotifyStream publishes an event notification to the named SSE stream
// (recording it in the stream's replay buffer if the stream is registered) and
// returns the number of active subscribers to which the notification was queued.
// Panics if stream is empty.
//
// Each subscriber has a queue of 64 notifications. A notification that finds
// the queue of a slow client full is dropped for that client, whose
// subscription stays open. Each stream's replay buffer keeps its
// last 256 notifications.
func (s *Server) NotifyStream(stream string, payload []byte) int {
	if strings.TrimSpace(stream) == "" {
		panic("restconftest: NotifyStream stream name must not be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.core.ensureDefaultStreams()
	st, ok := s.core.streams[stream]
	if !ok {
		return 0
	}

	// Capture EventTime inside s.mu.Lock() and enforce non-decreasing order so
	// replay history timestamps match insertion order monotonically.
	evTime := time.Now().UTC()
	if n := len(st.History); n > 0 && evTime.Before(st.History[n-1].EventTime) {
		evTime = st.History[n-1].EventTime
	}
	ev := newSSEEvent(evTime, payload)

	if len(st.History) >= maxStreamReplayEvents {
		copy(st.History, st.History[1:])
		st.History[len(st.History)-1] = ev
	} else {
		st.History = append(st.History, ev)
	}

	subs := s.sseSubs[stream]
	delivered := 0
	for sub := range subs {
		if !sseMatchesFilter(sub.format, ev, sub.filter) {
			continue
		}
		select {
		case sub.ch <- ev:
			delivered++
		default:
		}
	}
	return delivered
}

func (s *Server) isStreamRequest(escapedPath string) (sub string, matched bool) {
	s.mu.Lock()
	root := s.core.rootPath
	if root == "" {
		root = "/restconf"
	}
	s.mu.Unlock()

	return matchStreamEscapedPath(root, escapedPath)
}

func (s *Server) serveSSE(w http.ResponseWriter, r *http.Request, sub string, body []byte) {
	now := time.Now()
	accept := firstHeader(r.Header, "Accept")
	errFmt, acceptOK := negotiateAccept(accept)

	s.mu.Lock()
	s.core.ensureRoot()
	s.core.ensureDefaultStreams()
	s.core.seq++
	seq := s.core.seq
	authed := s.core.checkAuth(r.Header, r.TLS)
	onReq := s.core.onRequest
	srvDelay := s.core.delay
	wwwAuth := s.core.wwwAuthenticateHeader()
	s.mu.Unlock()

	var exTLS *tls.ConnectionState
	if onReq != nil {
		exTLS = tlstest.CloneConnectionState(r.TLS)
	}
	ex := &Exchange{
		Seq:             seq,
		RemoteAddr:      r.RemoteAddr,
		TLS:             exTLS,
		Method:          r.Method,
		Path:            r.URL.Path,
		RawQuery:        r.URL.RawQuery,
		Headers:         cloneHeaders(r.Header),
		Body:            bytes.Clone(body),
		Authenticated:   authed,
		ResponseHeaders: map[string][]string{"Cache-Control": {"no-cache"}},
		origTLS:         tlstest.CloneConnectionState(r.TLS),
		format:          errFmt,
	}

	finishEarly := func(runHook bool) {
		if runHook && onReq != nil && !s.invokeOnRequest(onReq, ex) {
			abortHTTPConn(w)
			return
		}
		s.mu.Lock()
		if !s.closed {
			s.core.recordRequest(now, ex)
			s.broadcastLocked()
		}
		s.mu.Unlock()

		if ex.dropConn {
			abortHTTPConn(w)
			return
		}
		if !sleepContext(r.Context(), responseDelay(srvDelay, ex.Delay)) {
			abortHTTPConn(w)
			return
		}
		for k, vals := range ex.ResponseHeaders {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(ex.StatusCode)
		if len(ex.ResponseBody) > 0 && r.Method != "HEAD" {
			_, _ = w.Write(ex.ResponseBody)
		}
	}

	if !authed {
		setErrorResp(ex, http.StatusUnauthorized, errFmt, protocolError("access-denied", "authentication required"))
		if wwwAuth != "" {
			ex.ResponseHeaders["WWW-Authenticate"] = []string{wwwAuth}
		}
		finishEarly(true)
		return
	}

	if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
		setErrorResp(ex, http.StatusMethodNotAllowed, errFmt, protocolError("operation-not-supported", "streams only support GET, HEAD, and OPTIONS"))
		ex.ResponseHeaders["Allow"] = []string{"GET, HEAD, OPTIONS"}
		finishEarly(true)
		return
	}

	if r.Method == "OPTIONS" {
		if !acceptOK && !negotiateSSEAccept(accept) {
			setErrorResp(ex, http.StatusNotAcceptable, formatJSON, protocolError("operation-not-supported", "unsupported Accept media type"))
			finishEarly(true)
			return
		}
	} else if !negotiateSSEAccept(accept) {
		setErrorResp(ex, http.StatusNotAcceptable, formatJSON, protocolError("operation-not-supported", "unsupported Accept media type for event stream"))
		finishEarly(true)
		return
	}

	streamName, eventFmt, _, pathOK := resolveStreamSubPath(sub)
	if !pathOK {
		setErrorResp(ex, http.StatusNotFound, errFmt, protocolError("data-missing", "unknown event stream"))
		finishEarly(true)
		return
	}

	qp, qErr := parseSSEQuery(r.URL.RawQuery, now)
	if qErr != nil {
		setErrorResp(ex, http.StatusBadRequest, errFmt, *qErr)
		finishEarly(true)
		return
	}
	if r.Method == "OPTIONS" && (qp.hasEnc || qp.hasStart || qp.hasStop || qp.filter != "") {
		setErrorResp(ex, http.StatusBadRequest, errFmt, protocolError("invalid-value", "query parameters are only supported on GET and HEAD"))
		finishEarly(true)
		return
	}
	if qp.hasEnc {
		eventFmt = qp.encoding
	}

	s.mu.Lock()
	_, streamExists := s.core.streams[streamName]
	s.mu.Unlock()
	if !streamExists {
		setErrorResp(ex, http.StatusNotFound, errFmt, protocolError("data-missing", "unknown event stream "+streamName))
		finishEarly(true)
		return
	}

	if r.Method == "OPTIONS" {
		ex.StatusCode = http.StatusOK
		ex.ResponseHeaders["Allow"] = []string{"GET, HEAD, OPTIONS"}
		finishEarly(true)
		return
	}

	ex.StatusCode = http.StatusOK
	ex.ResponseHeaders["Content-Type"] = []string{MediaTypeEventStream}

	if onReq != nil && !s.invokeOnRequest(onReq, ex) {
		abortHTTPConn(w)
		return
	}
	if ex.dropConn || ex.skipMutate || ex.StatusCode != http.StatusOK {
		finishEarly(false)
		return
	}

	if !sleepContext(r.Context(), responseDelay(srvDelay, ex.Delay)) {
		abortHTTPConn(w)
		return
	}

	flusher, canFlush := w.(http.Flusher)

	var subscriber *sseSubscriber
	var replay []sseEvent
	stopReached := qp.hasStop && !qp.stopTime.After(time.Now())

	s.mu.Lock()
	st := s.core.streams[streamName]
	if qp.hasStart && r.Method == "GET" {
		for _, ev := range st.History {
			if ev.EventTime.Before(qp.startTime) {
				continue
			}
			if qp.hasStop && ev.EventTime.After(qp.stopTime) {
				continue
			}
			if sseMatchesFilter(eventFmt, ev, qp.filter) {
				replay = append(replay, ev)
			}
		}
	}

	if r.Method == "GET" && !stopReached && !s.closed {
		subscriber = &sseSubscriber{
			format: eventFmt,
			filter: qp.filter,
			ch:     make(chan sseEvent, 64),
		}
		if s.sseSubs == nil {
			s.sseSubs = make(map[string]map[*sseSubscriber]struct{})
		}
		if s.sseSubs[streamName] == nil {
			s.sseSubs[streamName] = make(map[*sseSubscriber]struct{})
		}
		s.sseSubs[streamName][subscriber] = struct{}{}
	}

	if !s.closed {
		s.core.recordRequest(now, ex)
		s.broadcastLocked()
	}
	serverCtx := s.ctx
	s.mu.Unlock()

	if subscriber != nil {
		defer func() {
			s.mu.Lock()
			if subs := s.sseSubs[streamName]; subs != nil {
				delete(subs, subscriber)
				if len(subs) == 0 {
					delete(s.sseSubs, streamName)
				}
			}
			s.mu.Unlock()
		}()
	}

	for k, vals := range ex.ResponseHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(http.StatusOK)
	if canFlush {
		flusher.Flush()
	}

	if r.Method == "HEAD" {
		return
	}

	writeEvent := func(ev sseEvent) bool {
		frame := formatSSEFrame(eventFmt, ev)
		if _, err := w.Write(frame); err != nil {
			return false
		}
		if canFlush {
			flusher.Flush()
		}
		return true
	}

	for _, ev := range replay {
		if !writeEvent(ev) {
			return
		}
	}

	if subscriber == nil {
		return
	}

	drainBeforeStop := func() {
		for {
			select {
			case ev := <-subscriber.ch:
				if qp.hasStop && ev.EventTime.After(qp.stopTime) {
					return
				}
				if !writeEvent(ev) {
					return
				}
			default:
				return
			}
		}
	}

	var stopCh <-chan time.Time
	if qp.hasStop {
		rem := time.Until(qp.stopTime)
		if rem <= 0 {
			drainBeforeStop()
			return
		}
		timer := time.NewTimer(rem)
		defer timer.Stop()
		stopCh = timer.C
	}

	reqDone := r.Context().Done()
	var srvDone <-chan struct{}
	if serverCtx != nil {
		srvDone = serverCtx.Done()
	}

	for {
		select {
		case ev := <-subscriber.ch:
			if qp.hasStop && ev.EventTime.After(qp.stopTime) {
				return
			}
			if !writeEvent(ev) {
				return
			}
		case <-stopCh:
			drainBeforeStop()
			return
		case <-reqDone:
			return
		case <-srvDone:
			return
		}
	}
}
