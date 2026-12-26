package dnstest

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// MediaTypeDNSMessage is the RFC 8484 DNS-over-HTTPS media type.
const MediaTypeDNSMessage = "application/dns-message"

const maxDoHMessageBytes = maxStreamMessageSize

func normalizeDoHPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/dns-query"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func parseDoHMediaType(ct string) string {
	media, _, _ := strings.Cut(ct, ";")
	return strings.ToLower(strings.TrimSpace(media))
}

func acceptsDNSMessage(accept string) bool {
	accept = strings.TrimSpace(accept)
	if accept == "" {
		return true
	}
	bestSpec := 0
	bestQ := -1.0
	sawClause := false
	for part := range strings.SplitSeq(accept, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		sawClause = true
		media, params, _ := strings.Cut(part, ";")
		media = strings.ToLower(strings.TrimSpace(media))
		spec := 0
		switch media {
		case MediaTypeDNSMessage:
			spec = 3
		case "application/*":
			spec = 2
		case "*/*":
			spec = 1
		default:
			continue
		}
		q := 1.0
		validQ := true
		for param := range strings.SplitSeq(params, ";") {
			param = strings.TrimSpace(param)
			if param == "" {
				continue
			}
			k, v, ok := strings.Cut(param, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if err != nil || parsed < 0 || parsed > 1 {
					validQ = false
					break
				}
				q = parsed
			}
		}
		if !validQ {
			continue
		}
		if spec > bestSpec || (spec == bestSpec && q > bestQ) {
			bestSpec = spec
			bestQ = q
		}
	}
	if !sawClause {
		return true
	}
	return bestSpec > 0 && bestQ > 0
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

func (s *Server) onDoHConnState(c net.Conn, state http.ConnState) {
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

func (s *Server) serveDoH(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	if r.URL.Path != s.dohPath {
		http.NotFound(w, r)
		return
	}

	if !acceptsDNSMessage(strings.Join(r.Header.Values("Accept"), ",")) {
		http.Error(w, "unsupported Accept media type", http.StatusNotAcceptable)
		return
	}

	var wire []byte
	switch r.Method {
	case http.MethodPost:
		if parseDoHMediaType(r.Header.Get("Content-Type")) != MediaTypeDNSMessage {
			http.Error(w, "Content-Type must be application/dns-message", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxDoHMessageBytes+1))
		if err != nil {
			abortHTTPConn(w)
			return
		}
		if len(body) > maxDoHMessageBytes {
			http.Error(w, "DNS message exceeds 65535 bytes", http.StatusRequestEntityTooLarge)
			return
		}
		wire = body

	case http.MethodGet, http.MethodHead:
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			http.Error(w, "malformed query string", http.StatusBadRequest)
			return
		}
		vals := q["dns"]
		if len(vals) != 1 || vals[0] == "" {
			http.Error(w, "missing or duplicate dns query parameter", http.StatusBadRequest)
			return
		}
		// RFC 8484 §4.1.1 & §6: base64url without padding or CR/LF (which
		// encoding/base64 silently strips), and reject '+' -> ' '.
		if strings.ContainsAny(vals[0], "= +/\r\n") {
			http.Error(w, "dns parameter must be unpadded base64url", http.StatusBadRequest)
			return
		}
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(vals[0])
		if err != nil || len(decoded) > maxDoHMessageBytes {
			http.Error(w, "invalid base64url dns parameter", http.StatusBadRequest)
			return
		}
		wire = decoded

	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if shouldIgnoreWire(wire) {
		http.Error(w, "invalid DNS query header", http.StatusBadRequest)
		return
	}

	reply, ok := s.processQuery(r.Context(), coreQuery{
		Wire:       wire,
		RemoteAddr: r.RemoteAddr,
		Network:    "doh",
		TLS:        r.TLS,
	})
	if !ok || reply.Drop {
		abortHTTPConn(w)
		return
	}
	if !sleepContext(r.Context(), reply.Delay) {
		abortHTTPConn(w)
		return
	}

	w.Header().Set("Content-Type", MediaTypeDNSMessage)
	w.Header().Set("Content-Length", strconv.Itoa(len(reply.Wire)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead && len(reply.Wire) > 0 {
		_, _ = w.Write(reply.Wire)
	}
}
