package ntptest

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	readBufferSize   = 65536
	defaultPrecision = int8(-20)
)

type exchangeAction uint8

const (
	actionReply exchangeAction = iota
	actionKiss
	actionDrop
	actionRaw
)

type serverConfig struct {
	offset        time.Duration
	toServerDelay time.Duration
	toClientDelay time.Duration
	onPacket      func(*Exchange)
}

// Exchange describes a received NTP client request and its mutable reply plan
// passed to the hook set by [Server.SetOnPacket].
//
// Hooks run concurrently across per-packet goroutines. Do not block, do not
// call [Server.Close], and do not retain [*Exchange] after the hook returns.
type Exchange struct {
	Seq        int            // 1-based datagram sequence (counts discarded datagrams)
	RemoteAddr netip.AddrPort // unmapped client address and port
	Request    Packet         // decoded 48-byte NTP client header
	RequestRaw []byte         // fresh copy of the full received datagram

	// Response is pre-filled with an RFC 5905 Mode 4 reply. Mutate fields freely.
	// Changing Response.TransmitTime without ProcessingDelay skips the wait and
	// only tests client subtraction formulas (RTT may shrink or go negative).
	Response Packet

	// ProcessingDelay adds a close-aware wait before replying. When Response.TransmitTime
	// is untouched on a normal reply, it advances by ProcessingDelay after the wait.
	ProcessingDelay time.Duration

	origReq Packet
	action  exchangeAction
	rawResp []byte
}

// Drop discards the request and skips ProcessingDelay and the toClient delay
// set by [Server.SetNetworkDelay]. The last call among Drop, [Exchange.Kiss],
// and [Exchange.SendRaw] wins.
func (e *Exchange) Drop() {
	e.action = actionDrop
	e.rawResp = nil
}

// Kiss replaces Response with an RFC 5905 §7.4 Kiss-o'-Death packet built from
// the original request (Stratum 0, [LeapAlarm], echoing original TransmitTime
// into OriginTime, ReceiveTime, and TransmitTime). Panics unless code is 1 to 4
// printable ASCII bytes (0x21..0x7e). The last call among [Exchange.Drop],
// Kiss, and [Exchange.SendRaw] wins.
func (e *Exchange) Kiss(code string) {
	if len(code) < 1 || len(code) > 4 {
		panic(fmt.Sprintf("ntptest: invalid kiss code %q: must be 1 to 4 printable ASCII bytes", code))
	}
	for i := range len(code) {
		if code[i] < 0x21 || code[i] > 0x7e {
			panic(fmt.Sprintf("ntptest: invalid kiss code %q: must be 1 to 4 printable ASCII bytes", code))
		}
	}
	e.Response = Packet{
		Leap:         LeapAlarm,
		Version:      e.origReq.Version,
		Mode:         ModeServer,
		Stratum:      0,
		Poll:         e.origReq.Poll,
		Precision:    defaultPrecision,
		ReferenceID:  kissCode(code),
		OriginTime:   e.origReq.TransmitTime,
		ReceiveTime:  e.origReq.TransmitTime,
		TransmitTime: e.origReq.TransmitTime,
	}
	e.action = actionKiss
	e.rawResp = nil
}

// SendRaw transmits a copy of b verbatim instead of marshaling Response.
// The last call among [Exchange.Drop], [Exchange.Kiss], and SendRaw wins.
func (e *Exchange) SendRaw(b []byte) {
	e.action = actionRaw
	e.rawResp = append([]byte(nil), b...)
}

// Server is an in-process NTPv4 server-mode UDP test double.
//
// [NewServer], [NewTestServer], and [Server.Start] with a nil [Server.Conn]
// bind real UDP sockets and must not be used inside a [testing/synctest]
// bubble. See the package documentation for use inside a bubble.
type Server struct {
	// Addr is the dialable UDP address populated by [Server.Start] (read-only
	// afterward). Unspecified addresses rewrite to 127.0.0.1:<port> or
	// [::1]:<port>.
	Addr string

	// Conn is an optional [net.PacketConn] configured before [Server.Start].
	// If nil, [Server.Start] binds udp4 127.0.0.1:0 (falling back to udp6
	// [::1]:0).
	Conn net.PacketConn

	t testing.TB

	mu        sync.Mutex
	started   bool
	closed    bool
	ctx       context.Context
	cancel    context.CancelFunc
	closeDone chan struct{}
	wg        sync.WaitGroup
	cfg       serverConfig

	reqCount atomic.Int64
}

// NewServer starts and returns a [Server] bound to a loopback UDP port.
// Do not call inside a [testing/synctest] bubble.
func NewServer() *Server {
	s := NewUnstartedServer()
	s.Start()
	return s
}

// NewTestServer starts a [Server] bound to t, registers [Server.Close] with
// t.Cleanup, reports panics in the hook set by [Server.SetOnPacket] and
// unexpected socket errors via t.Errorf, and logs discarded datagrams via
// t.Logf. Do not call inside a [testing/synctest] bubble.
func NewTestServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewUnstartedServer returns an unstarted [Server]. Configure [Server.Conn] or
// runtime controls before calling [Server.Start].
func NewUnstartedServer() *Server { return &Server{} }

// Start binds a loopback UDP socket if Conn is nil and starts serving.
// Start panics if already started, closed, or if Conn.LocalAddr returns nil.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("ntptest: Server already started")
	}
	if s.closed {
		panic("ntptest: Server already closed")
	}
	if s.Conn == nil {
		s.Conn = listenLoopbackUDP()
	}
	localAddr := s.Conn.LocalAddr()
	if localAddr == nil {
		panic("ntptest: Server.Conn.LocalAddr returned nil")
	}

	if ap, ok := addrToAddrPort(localAddr); ok && ap.Addr().IsUnspecified() {
		host := "::1"
		if ap.Addr().Is4() {
			host = "127.0.0.1"
		}
		s.Addr = net.JoinHostPort(host, strconv.Itoa(int(ap.Port())))
	} else {
		s.Addr = localAddr.String()
	}

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.started = true
	s.wg.Add(1)
	go s.serve(s.ctx, s.Conn)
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
	panic(fmt.Sprintf("ntptest: failed to listen on loopback: %v; %v", err, err6))
}

// Close cancels active delays, closes Conn, and waits for all goroutines.
// Close is idempotent and safe on unstarted servers and across goroutines.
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
	cancel, conn := s.cancel, s.Conn
	s.mu.Unlock()

	defer close(done)
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	if wasStarted {
		s.wg.Wait()
	}
}

// SetOffset sets the server clock offset relative to [time.Now], overwriting
// any previous SetOffset or [Server.SetTime] value.
func (s *Server) SetOffset(d time.Duration) {
	s.mu.Lock()
	s.cfg.offset = d
	s.mu.Unlock()
}

// SetTime sets the server clock to read t now and continue ticking with
// [time.Now], overwriting any previous [Server.SetOffset] or SetTime value.
func (s *Server) SetTime(t time.Time) {
	d := t.Sub(time.Now())
	s.mu.Lock()
	s.cfg.offset = d
	s.mu.Unlock()
}

// SetNetworkDelay configures simulated one-way propagation delays. Negative
// durations clamp to 0. With asymmetric delays (toServer, toClient), a client
// measures offset +(toServer-toClient)/2 and RTT toServer+toClient.
func (s *Server) SetNetworkDelay(toServer, toClient time.Duration) {
	s.mu.Lock()
	s.cfg.toServerDelay = max(toServer, 0)
	s.cfg.toClientDelay = max(toClient, 0)
	s.mu.Unlock()
}

// SetOnPacket sets a per-packet hook called concurrently across goroutines for
// each valid client request. Pass nil to restore default replies. Hooks must
// not block or call [Server.Close].
func (s *Server) SetOnPacket(fn func(*Exchange)) {
	s.mu.Lock()
	s.cfg.onPacket = fn
	s.mu.Unlock()
}

// RequestCount returns the total number of received datagrams, including
// discarded malformed datagrams.
func (s *Server) RequestCount() int { return int(s.reqCount.Load()) }

func (s *Server) serve(ctx context.Context, conn net.PacketConn) {
	defer s.wg.Done()
	buf := make([]byte, readBufferSize)
	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 || err == nil {
			s.dispatch(ctx, conn, buf[:n], addr)
		}
		if err != nil {
			if !wasClosing {
				s.reportError("ntptest: receive loop exited on ReadFrom error: %v", err)
			}
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, conn net.PacketConn, data []byte, addr net.Addr) {
	seq := int(s.reqCount.Add(1))
	req, err := ParsePacket(data)
	if err != nil {
		s.logDiscard("seq=%d from=%v: %v (len=%d)", seq, addr, err, len(data))
		return
	}
	if req.Version < 1 || req.Version > 4 {
		s.logDiscard("seq=%d from=%v: unsupported NTP version %d", seq, addr, req.Version)
		return
	}
	if req.Mode != ModeClient {
		s.logDiscard("seq=%d from=%v: unsupported NTP mode %d", seq, addr, req.Mode)
		return
	}

	raw := make([]byte, len(data))
	copy(raw, data)

	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()

	remoteAP, _ := addrToAddrPort(addr)
	s.wg.Add(1)
	go s.handlePacket(ctx, conn, addr, remoteAP, seq, req, raw, cfg)
}

func (s *Server) handlePacket(ctx context.Context, conn net.PacketConn, addr net.Addr, remoteAP netip.AddrPort, seq int, req Packet, raw []byte, cfg serverConfig) {
	defer s.wg.Done()

	if !sleepContext(ctx, cfg.toServerDelay) {
		return
	}

	t2 := time.Now().UTC().Add(cfg.offset)
	defaultT3 := nonZeroWireTimestamp(t2)
	ex := &Exchange{
		Seq:        seq,
		RemoteAddr: remoteAP,
		Request:    req,
		RequestRaw: raw,
		origReq:    req,
		Response: Packet{
			Leap:           LeapNoWarning,
			Version:        req.Version,
			Mode:           ModeServer,
			Stratum:        1,
			Poll:           req.Poll,
			Precision:      defaultPrecision,
			RootDispersion: ShortFormatFromDuration(time.Millisecond),
			ReferenceID:    defaultRefID,
			ReferenceTime:  nonZeroWireTimestamp(t2.Add(-64 * time.Second)),
			OriginTime:     req.TransmitTime,
			ReceiveTime:    defaultT3,
			TransmitTime:   defaultT3,
		},
	}

	if cfg.onPacket != nil && !s.invokeOnPacket(cfg.onPacket, ex) {
		return
	}
	if ex.action == actionDrop {
		return
	}
	if ex.ProcessingDelay > 0 {
		if !sleepContext(ctx, ex.ProcessingDelay) {
			return
		}
		if ex.action == actionReply && ex.Response.TransmitTime == defaultT3 {
			ex.Response.TransmitTime = nonZeroWireTimestamp(t2.Add(ex.ProcessingDelay))
		}
	}
	if !sleepContext(ctx, cfg.toClientDelay) {
		return
	}

	var wire []byte
	if ex.action == actionRaw {
		wire = ex.rawResp
	} else {
		var err error
		if wire, err = ex.Response.MarshalBinary(); err != nil {
			if ctx.Err() == nil {
				s.reportError("ntptest: marshal response failed: %v", err)
			}
			return
		}
	}

	n, err := conn.WriteTo(wire, addr)
	if err == nil && n != len(wire) {
		err = io.ErrShortWrite
	}
	if err != nil && ctx.Err() == nil {
		s.reportError("ntptest: write response failed: %v", err)
	}
}

func (s *Server) invokeOnPacket(fn func(*Exchange), ex *Exchange) (ok bool) {
	if s.t == nil {
		fn(ex)
		return true
	}
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.t.Errorf("ntptest: panic in OnPacket: %v", rec)
			ok = false
		} else if !normalReturn {
			s.t.Errorf("ntptest: OnPacket exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
}

func (s *Server) logDiscard(format string, args ...any) {
	if s.t != nil {
		s.t.Logf("ntptest: discarding datagram ("+format+")", args...)
	}
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func nonZeroWireTimestamp(t time.Time) Timestamp {
	if ts := TimestampFromTime(t); ts != 0 || t.IsZero() {
		return ts
	}
	return 1
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		if ap := udp.AddrPort(); ap.IsValid() {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
		}
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}
