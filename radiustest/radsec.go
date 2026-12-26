package radiustest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

// ReadPacketStream reads exactly one length-prefixed RADIUS packet frame
// ([20, 4096] bytes) from a TCP or RadSec TLS stream per RFC 6613 / RFC 6614.
func ReadPacketStream(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(hdr[2:4]))
	if length < HeaderSize || length > MaxPacketLength {
		return nil, ErrInvalidLength
	}
	raw := make([]byte, length)
	copy(raw[:4], hdr[:])
	if _, err := io.ReadFull(r, raw[4:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return raw, nil
}

type contextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Dial connects to the server's active transport: RadSec TLS when [Server.TLS]
// is configured, TCP when [Server.Listener] is configured without TLS, or UDP
// otherwise. When [Server.Listener] or [Server.Conn] implements DialContext
// (such as a wiretest virtual endpoint), Dial routes through that virtual
// endpoint automatically.
func (s *Server) Dial(ctx context.Context) (net.Conn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !s.started {
		s.mu.Unlock()
		return nil, errors.New("radiustest: Server is not started")
	}
	hasTLS := s.TLS != nil
	ln := s.Listener
	conn := s.Conn
	addr := s.Addr
	s.mu.Unlock()

	if hasTLS {
		return s.DialTLS(ctx)
	}
	if ln != nil {
		return dialStreamEndpoint(ctx, ln, addr)
	}
	udpAddr := addr
	if conn != nil && conn.LocalAddr() != nil {
		udpAddr = dialableAddr(conn.LocalAddr())
	}
	if dialer, ok := conn.(contextDialer); ok {
		c, err := dialer.DialContext(ctx, "udp", udpAddr)
		if !errors.Is(err, errors.ErrUnsupported) {
			return c, err
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, "udp", udpAddr)
}

// DialTLS establishes a RadSec TLS connection to [Server.Listener], trusting
// the server's generated loopback certificate when available and dialing
// through [Server.Listener] when it implements DialContext.
func (s *Server) DialTLS(ctx context.Context) (net.Conn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !s.started {
		s.mu.Unlock()
		return nil, errors.New("radiustest: Server is not started")
	}
	ln := s.Listener
	addr := s.Addr
	hasTLS := s.TLS != nil
	s.mu.Unlock()

	if !hasTLS || ln == nil {
		return nil, errors.New("radiustest: Server is not configured for RadSec TLS")
	}
	rawConn, err := dialStreamEndpoint(ctx, ln, addr)
	if err != nil {
		return nil, err
	}
	tlsCfg := s.ClientTLSConfig()
	if tlsCfg == nil {
		tlsCfg = &tls.Config{
			ServerName: "localhost",
			MinVersion: tls.VersionTLS12,
		}
	}
	tc := tls.Client(rawConn, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return tc, nil
}

func dialStreamEndpoint(ctx context.Context, ln net.Listener, fallbackAddr string) (net.Conn, error) {
	streamAddr := fallbackAddr
	if lnAddr := ln.Addr(); lnAddr != nil {
		streamAddr = dialableAddr(lnAddr)
	}
	if dialer, ok := ln.(contextDialer); ok {
		conn, err := dialer.DialContext(ctx, "tcp", streamAddr)
		if !errors.Is(err, errors.ErrUnsupported) {
			return conn, err
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", streamAddr)
}

// chanWriter serializes concurrent RADIUS replies on a single TCP/TLS stream
// connection using a 1-buffered channel rather than sync.Mutex so goroutines
// remain durably blocked inside testing/synctest bubbles when virtual stream
// delays are injected.
type chanWriter struct {
	sem    chan struct{}
	conn   net.Conn
	cancel context.CancelFunc
}

func newChanWriter(conn net.Conn, cancel context.CancelFunc) *chanWriter {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	return &chanWriter{sem: sem, conn: conn, cancel: cancel}
}

func (w *chanWriter) writePacket(ctx context.Context, wire []byte) error {
	select {
	case <-w.sem:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { w.sem <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return err
	}

	for len(wire) > 0 {
		n, err := w.conn.Write(wire)
		if err != nil {
			if w.cancel != nil {
				w.cancel()
			}
			_ = w.conn.Close()
			return err
		}
		if n <= 0 {
			if w.cancel != nil {
				w.cancel()
			}
			_ = w.conn.Close()
			return io.ErrShortWrite
		}
		wire = wire[n:]
	}
	return nil
}

func (s *Server) serveStream(ctx context.Context, ln net.Listener, secret, network string) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		wasClosing := ctx.Err() != nil
		if err != nil {
			if !wasClosing {
				s.failServe(err)
				if !errors.Is(err, net.ErrClosed) {
					s.reportError("radiustest: stream accept loop exited with error: %v", err)
				}
			}
			return
		}
		if !s.trackStreamConn(conn) {
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go s.serveStreamConn(ctx, conn, secret, network)
	}
}

func (s *Server) trackStreamConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.streamConns == nil {
		s.streamConns = make(map[net.Conn]struct{})
	}
	s.streamConns[c] = struct{}{}
	return true
}

func (s *Server) untrackStreamConn(c net.Conn) {
	s.mu.Lock()
	if s.streamConns != nil {
		delete(s.streamConns, c)
	}
	s.mu.Unlock()
}

func (s *Server) serveStreamConn(ctx context.Context, conn net.Conn, secret, network string) {
	connCtx, connCancel := context.WithCancel(ctx)
	var connWG sync.WaitGroup
	cleanEOF := false
	defer func() {
		if cleanEOF && ctx.Err() == nil {
			connWG.Wait()
			connCancel()
			_ = conn.Close()
		} else {
			connCancel()
			_ = conn.Close()
			connWG.Wait()
		}
		s.untrackStreamConn(conn)
		s.wg.Done()
	}()

	var tlsState *tls.ConnectionState
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(connCtx); err != nil {
			if s.t != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.t.Logf("radiustest: TLS handshake from %v failed: %v", conn.RemoteAddr(), err)
			}
			return
		}
		st := tc.ConnectionState()
		tlsState = &st
	}

	writer := newChanWriter(conn, connCancel)
	remoteAddr := conn.RemoteAddr()
	remoteAP, _ := addrToAddrPort(remoteAddr)

	for {
		raw, err := ReadPacketStream(conn)
		if err != nil {
			if errors.Is(err, io.EOF) && ctx.Err() == nil {
				cleanEOF = true
				return
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if errors.Is(err, ErrInvalidLength) || errors.Is(err, io.ErrUnexpectedEOF) {
				seq := int(s.reqCount.Add(1))
				s.logDiscard("seq=%d stream from=%v: %v", seq, remoteAddr, err)
			}
			return
		}

		parsed, err := parseRadiusDatagram(raw, secret)
		if err != nil {
			// Per RFC 6614 §2.4 / RFC 6613, framing or authenticator errors on a
			// stream connection close the transport connection.
			seq := int(s.reqCount.Add(1))
			s.logDiscard("seq=%d stream from=%v: %v", seq, remoteAddr, err)
			return
		}

		s.mu.Lock()
		receivedAt := time.Now()
		seq := int(s.reqCount.Add(1))
		snap := s.core.snapshotFor(parsed.userName)
		s.mu.Unlock()

		if snap.requireMessageAuth && parsed.req.Code == CodeAccessRequest && !parsed.hasMA {
			s.logDiscard("seq=%d stream from=%v: missing required Message-Authenticator", seq, remoteAddr)
			continue
		}

		in := streamPacketInput{
			radiusInput: radiusInput{
				seq:      seq,
				remoteAP: remoteAP,
				network:  network,
				parsed:   parsed,
				raw:      raw,
				secret:   secret,
				snap:     snap,
			},
			receivedAt: receivedAt,
			writer:     writer,
			remoteAddr: remoteAddr,
			tlsState:   tlsState,
		}
		connWG.Add(1)
		s.wg.Add(1)
		go func() {
			defer connWG.Done()
			s.handleStreamPacket(connCtx, in)
		}()
	}
}

type streamPacketInput struct {
	radiusInput
	receivedAt time.Time
	writer     *chanWriter
	remoteAddr net.Addr
	tlsState   *tls.ConnectionState
}

func (s *Server) handleStreamPacket(ctx context.Context, in streamPacketInput) {
	defer s.wg.Done()

	origReq := in.parsed.req
	origRaw := in.raw
	if in.snap.onPacket != nil {
		origReq = clonePacket(in.parsed.req)
		origRaw = bytes.Clone(in.raw)
	}
	ex, err := buildRadiusExchange(in.radiusInput)
	if err != nil {
		s.logDiscard("seq=%d stream from=%v: %v", in.seq, in.remoteAddr, err)
		return
	}
	if in.snap.onPacket != nil {
		ex.TLS = tlstest.CloneConnectionState(in.tlsState)
	}
	orig := radiusOrigRequest{
		seq:           in.seq,
		receivedAt:    in.receivedAt,
		remoteAddr:    in.remoteAP,
		network:       ex.Network,
		tls:           tlstest.CloneConnectionState(in.tlsState),
		packet:        origReq,
		raw:           origRaw,
		authMethod:    ex.AuthMethod,
		userName:      ex.UserName,
		authenticated: ex.Authenticated,
	}

	if in.snap.onPacket != nil && !s.invokeOnPacket(in.snap.onPacket, ex) {
		return
	}
	s.recordRequest(finishRecordedRadiusRequest(orig, ex))
	if ex.action == actionDrop {
		return
	}
	if !sleepContext(ctx, radiusResponseDelay(ex, in.snap.delay)) {
		return
	}

	wire, err := encodeRadiusExchange(in.parsed.req.Authenticator, ex)
	if err != nil {
		if ctx.Err() == nil {
			s.reportError("radiustest: sign stream response failed: %v", err)
		}
		return
	}

	_ = in.writer.writePacket(ctx, wire)
}
