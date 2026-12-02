package ntptest

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	readBufferSize        = 65536 + 1
	defaultRecordCapacity = 1024
	closeWarnTimeout      = 5 * time.Second
)

// Verdict describes the final disposition of a received datagram.
type Verdict uint8

const (
	VerdictPending Verdict = iota
	VerdictReplied
	VerdictKissed
	VerdictDropped
	VerdictMalformed
	VerdictRaw
	VerdictPanicked
	VerdictSendFailed
)

// String returns a human-readable name for v.
func (v Verdict) String() string {
	switch v {
	case VerdictPending:
		return "pending"
	case VerdictReplied:
		return "replied"
	case VerdictKissed:
		return "kissed"
	case VerdictDropped:
		return "dropped"
	case VerdictMalformed:
		return "malformed"
	case VerdictRaw:
		return "raw"
	case VerdictPanicked:
		return "panicked"
	case VerdictSendFailed:
		return "send_failed"
	default:
		return fmt.Sprintf("Verdict(%d)", uint8(v))
	}
}

// RecordedRequest records an observed NTP datagram and its final server verdict.
type RecordedRequest struct {
	Seq        uint64
	RemoteAddr netip.AddrPort
	// ReceivedAt is the simulated server clock time in UTC (including any
	// configured offset). For malformed or immediately dropped datagrams this
	// is the arrival time; for handled requests it is updated to T2 after any
	// configured toServerDelay elapses.
	ReceivedAt time.Time
	Packet     Packet
	Trailing   []byte
	Verdict    Verdict
	Reason     string
}

type exchangeAction uint8

const (
	actionReply exchangeAction = iota
	actionKiss
	actionDrop
	actionRaw
)

// Exchange describes a received NTP client request and the mutable response
// plan passed to a Server's OnPacket hook.
//
// OnPacket hooks execute concurrently across per-packet goroutines. Do not
// retain *Exchange (or its byte slices without copying) after the hook returns,
// and do not call Server.Close from inside an OnPacket hook.
type Exchange struct {
	Seq        uint64
	RemoteAddr netip.AddrPort
	Request    Packet
	RequestRaw []byte
	Trailing   []byte
	// ReceivedAt is the simulated server clock time T2 in UTC (including any
	// configured offset), sampled after toServerDelay elapses.
	ReceivedAt time.Time

	Response Packet
	Copies   int

	ctx        context.Context
	action     exchangeAction
	raw        []byte
	origReq    Packet
	normalResp Packet
	respIsKoD  bool
	precision  int8
}

// Context returns a context canceled when the Server is closed.
func (e *Exchange) Context() context.Context {
	return e.ctx
}

// Reply configures the exchange to transmit e.Response as a normal NTP reply.
//
// Call Reply or Kiss before mutating e.Response: if the exchange is currently
// in Kiss-o'-Death state (from Server.SetKissOfDeath or a prior Kiss call),
// Reply restores the default normal response and discards any edits made to
// e.Response while in Kiss-o'-Death state.
func (e *Exchange) Reply() {
	if e.respIsKoD {
		e.Response = e.normalResp
		e.respIsKoD = false
	}
	e.action = actionReply
	e.raw = nil
}

// Drop configures the exchange to silently discard the request without sleeping
// for processing or return network delays.
func (e *Exchange) Drop() {
	e.action = actionDrop
	e.raw = nil
}

// Kiss configures the exchange to transmit an RFC 5905 §7.4 Kiss-o'-Death
// packet with the given kiss code. code must be 1 to 4 printable ASCII bytes
// (0x21..0x7e), left-justified and zero-padded to 4 bytes; Kiss panics
// otherwise. To transmit intentionally malformed ReferenceID bytes, mutate
// e.Response.ReferenceID or use SendRaw instead.
//
// RFC 5905 §7.4 leaves KoD ReceiveTime and TransmitTime undefined; Kiss echoes
// Request.TransmitTime into OriginTime, ReceiveTime, and TransmitTime to
// satisfy RFC 5905 Appendix A.5.1.1 clients that reject zero TransmitTime.
//
// Call Kiss before mutating e.Response. Calling Reply afterward discards any
// edits made while in Kiss-o'-Death state.
func (e *Exchange) Kiss(code string) {
	validateKissCode(code)
	e.Response = buildKoDResponse(e.origReq, e.precision, KissCode(code))
	e.respIsKoD = true
	e.action = actionKiss
	e.raw = nil
}

func validateKissCode(code string) {
	if len(code) < 1 || len(code) > 4 {
		panic(fmt.Sprintf("ntptest: invalid kiss code %q: must be 1 to 4 printable ASCII bytes", code))
	}
	for i := range len(code) {
		if code[i] < 0x21 || code[i] > 0x7e {
			panic(fmt.Sprintf("ntptest: invalid kiss code %q: must be 1 to 4 printable ASCII bytes", code))
		}
	}
}

// SendRaw configures the exchange to transmit b verbatim instead of e.Response.
func (e *Exchange) SendRaw(b []byte) {
	e.action = actionRaw
	e.raw = append([]byte(nil), b...)
}

// FixedClock returns a clock function that always returns t.
//
// Caveats for RFC 5905 clients:
//   - At exact 32-bit NTP era rollover seconds (such as 2036-02-07T06:28:16Z),
//     Server bumps zero wire timestamps (ReferenceTime, ReceiveTime, and
//     TransmitTime) to Timestamp(1) (~0.23 ns) so RFC 5905 Appendix A.5.1.1
//     clients do not reject them as invalid zero timestamps.
//   - Repeated polls against a frozen clock emit identical TransmitTime values,
//     which strict RFC 5905 Appendix A.5.1.1 clients discard as duplicate
//     packets; call Server.SetTime or Server.Advance between polls when testing
//     multi-sample clients.
func FixedClock(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

type serverState uint8

const (
	stateUnstarted serverState = iota
	stateRunning
	stateClosed
)

type serverConfig struct {
	initialized     bool
	clock           func() time.Time
	adj             time.Duration
	leap            LeapIndicator
	stratum         uint8
	precision       int8
	rootDelay       ShortFormat
	rootDispersion  ShortFormat
	refID           ReferenceID
	kodCode         ReferenceID
	hasKoD          bool
	processingDelay time.Duration
	toServerDelay   time.Duration
	toClientDelay   time.Duration
	drop            bool
	onPacket        func(*Exchange)
}

func defaultServerConfig() serverConfig {
	return serverConfig{
		initialized:    true,
		clock:          time.Now,
		leap:           LeapNoWarning,
		stratum:        1,
		precision:      -20,
		rootDelay:      0,
		rootDispersion: ShortFormatFromDuration(time.Millisecond),
		refID:          RefIDLocal,
	}
}

func (s *Server) ensureConfigLocked() {
	if !s.cfg.initialized {
		s.cfg = defaultServerConfig()
	}
}

func (c serverConfig) now() time.Time {
	return c.clock().Add(c.adj).UTC()
}

type requestRing struct {
	mu       sync.Mutex
	buf      []RecordedRequest
	total    uint64
	inFlight map[uint64]struct{}
}

func newRequestRing(capacity int) requestRing {
	return requestRing{
		buf:      make([]RecordedRequest, capacity),
		inFlight: make(map[uint64]struct{}),
	}
}

func (r *requestRing) insert(rec RecordedRequest, inFlight bool) {
	if len(rec.Trailing) > 0 {
		rec.Trailing = append([]byte(nil), rec.Trailing...)
	}
	r.mu.Lock()
	idx := int((rec.Seq - 1) % uint64(len(r.buf)))
	r.buf[idx] = rec
	if rec.Seq > r.total {
		r.total = rec.Seq
	}
	if inFlight {
		r.inFlight[rec.Seq] = struct{}{}
	}
	r.mu.Unlock()
}

func (r *requestRing) updateTime(seq uint64, t time.Time) {
	r.mu.Lock()
	idx := int((seq - 1) % uint64(len(r.buf)))
	if r.buf[idx].Seq == seq {
		r.buf[idx].ReceivedAt = t
	}
	r.mu.Unlock()
}

func (r *requestRing) finish(seq uint64, verdict Verdict, reason string) {
	r.mu.Lock()
	idx := int((seq - 1) % uint64(len(r.buf)))
	if r.buf[idx].Seq == seq {
		r.buf[idx].Verdict = verdict
		r.buf[idx].Reason = reason
	}
	delete(r.inFlight, seq)
	r.mu.Unlock()
}

func (r *requestRing) clearInFlight(seq uint64) {
	r.mu.Lock()
	delete(r.inFlight, seq)
	r.mu.Unlock()
}

func (r *requestRing) pendingSeqs() []uint64 {
	r.mu.Lock()
	seqs := make([]uint64, 0, len(r.inFlight))
	for seq := range r.inFlight {
		seqs = append(seqs, seq)
	}
	r.mu.Unlock()
	slices.Sort(seqs)
	return seqs
}

func (r *requestRing) snapshot() []RecordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()

	capLen := len(r.buf)
	n := int(min(r.total, uint64(capLen)))
	if n == 0 {
		return nil
	}
	start := 0
	if r.total > uint64(capLen) {
		start = int(r.total % uint64(capLen))
	}
	out := make([]RecordedRequest, n)
	for i := range n {
		rec := r.buf[(start+i)%capLen]
		if len(rec.Trailing) > 0 {
			rec.Trailing = append([]byte(nil), rec.Trailing...)
		}
		out[i] = rec
	}
	return out
}

// Server is an in-process NTPv4 UDP test server with stateful controls for
// clock offset, leap seconds, stratum, Kiss-o'-Death responses, delays, drops,
// and per-packet hooks.
//
// Configuration setters take effect for subsequent datagrams: the server
// snapshots its configuration when each datagram is read, so mutations made
// while an in-flight request is sleeping in toServerDelay do not affect that
// request.
//
// By default, normal responses populate ReferenceTime synthetically as T2 - 64s,
// which slides forward with each reply. Override Exchange.Response.ReferenceTime
// via SetOnPacket to test client reference-aging checks.
type Server struct {
	// Addr is populated by Start with the dialable UDP address of the server.
	// When Conn is bound to an unspecified wildcard address, Addr reports the
	// corresponding loopback address (127.0.0.1:<port> or [::1]:<port>). Note
	// that binding "::" reports "[::1]:<port>", which will not be dialable in
	// environments without an IPv6 loopback interface.
	Addr string

	// Conn is the optional custom packet connection assigned before Start.
	// If nil, Start binds a loopback UDP socket.
	Conn net.PacketConn

	// AllowNonLoopback controls whether a wildcard-bound Conn accepts packets
	// from non-loopback sources. Configure before Start.
	//
	// Because ntptest has zero external dependencies and does not configure
	// OS-specific IP_PKTINFO/IPV6_PKTINFO control messages, replies on wildcard
	// sockets rely on OS route selection for the reply source IP. Bind Conn to
	// a specific local IP when multi-homed source-IP pinning is required.
	AllowNonLoopback bool

	// Logf formats server diagnostics. NewTestServer and NewMemoryTestServer
	// set it to t.Logf; otherwise it defaults to log.Printf. Configure before
	// Start. Logf may be invoked concurrently from server goroutines and from
	// Close on shutdown timeout; it must not call Server.Close (which would
	// deadlock).
	Logf func(format string, args ...any)

	t testing.TB

	mu                 sync.Mutex
	state              serverState
	ctx                context.Context
	cancel             context.CancelFunc
	closeDone          chan struct{}
	serveErr           error
	wg                 sync.WaitGroup
	logFn              func(format string, args ...any)
	logNonLoopbackOnce sync.Once

	stateMu  sync.RWMutex
	cfg      serverConfig
	clockGen uint64

	reqCount           atomic.Int64
	ignoredNonLoopback atomic.Int64
	ring               requestRing
}

// NewServer starts and returns a new NTP test server listening on a loopback
// UDP port. The caller must call Close when finished.
//
// Do not use NewServer inside a testing/synctest bubble: real UDP sockets block
// in Go's netpoller, which prevents the bubble from becoming durably idle and
// hangs virtual time. Use NewMemoryTestServer or NewMemoryPacketConnPair
// instead.
func NewServer() *Server {
	s := NewUnstartedServer()
	s.Start()
	return s
}

// NewTestServer starts and returns a new NTP test server bound to t. It
// automatically registers s.Close with t.Cleanup, routes Logf to t.Logf, and
// reports OnPacket panics/Goexits and unexpected receive errors via t.Errorf.
//
// Do not use NewTestServer inside a testing/synctest bubble: real UDP sockets
// block in Go's netpoller and will hang virtual time. Use NewMemoryTestServer
// or NewMemoryPacketConnPair instead.
func NewTestServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.t = t
	s.Logf = t.Logf
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewMemoryTestServer starts and returns an in-memory NTP test server and its
// paired client MemoryConn bound to t. Because MemoryConn uses only
// goroutine-local channels and timers, it is safe to use inside a
// testing/synctest bubble. It registers t.Cleanup to close both the server and
// client connection inside the caller's bubble, routes Logf to t.Logf, and
// reports OnPacket panics/Goexits and unexpected receive errors via t.Errorf.
//
// Inside synctest.Test, callers must pass the inner *testing.T received by the
// synctest.Test callback (not the outer test's *testing.T), and all MemoryConn
// I/O, deadline setters, and Close calls must stay within that same bubble.
func NewMemoryTestServer(t testing.TB) (*Server, *MemoryConn) {
	t.Helper()
	srvConn, cliConn := NewMemoryPacketConnPair()
	s := NewUnstartedServer()
	s.t = t
	s.Logf = t.Logf
	s.Conn = srvConn
	s.Start()
	t.Cleanup(func() {
		s.Close()
		_ = cliConn.Close()
	})
	return s, cliConn
}

// NewUnstartedServer returns a new Server without binding a socket or starting
// its receive loop. Configure Conn, AllowNonLoopback, Logf, or NTP state before
// calling Start.
func NewUnstartedServer() *Server {
	return &Server{
		cfg:  defaultServerConfig(),
		ring: newRequestRing(defaultRecordCapacity),
	}
}

// Start binds a loopback UDP socket if Conn is nil and starts serving NTP
// requests. Start panics if the server is already running or has been closed.
//
// When using testing/synctest, assign a MemoryConn created via
// NewMemoryPacketConnPair to Conn before calling Start (or use
// NewMemoryTestServer). Calling Start with Conn == nil inside a synctest bubble
// binds a real UDP socket whose netpoller wait hangs virtual time.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch s.state {
	case stateRunning:
		panic("ntptest: Server already started")
	case stateClosed:
		panic("ntptest: Server already closed")
	}

	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.stateMu.Unlock()

	s.ring.mu.Lock()
	if len(s.ring.buf) == 0 {
		s.ring.buf = make([]RecordedRequest, defaultRecordCapacity)
	}
	if s.ring.inFlight == nil {
		s.ring.inFlight = make(map[uint64]struct{})
	}
	s.ring.mu.Unlock()

	if s.Conn == nil {
		s.Conn = listenLoopbackUDP()
	}

	localAddr := s.Conn.LocalAddr()
	if localAddr == nil {
		panic("ntptest: Server.Conn.LocalAddr returned nil")
	}

	localAP, hasLocalIP := addrToAddrPort(localAddr)
	isWildcard := hasLocalIP && localAP.Addr().IsUnspecified()
	if isWildcard {
		if localAP.Addr().Is4() {
			s.Addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(int(localAP.Port())))
		} else {
			s.Addr = net.JoinHostPort("::1", strconv.Itoa(int(localAP.Port())))
		}
	} else {
		s.Addr = localAddr.String()
	}

	s.logFn = s.Logf
	if s.logFn == nil {
		s.logFn = log.Printf
	}
	allowNonLoopback := s.AllowNonLoopback

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.state = stateRunning

	s.wg.Add(1)
	go s.serve(s.ctx, s.Conn, isWildcard, allowNonLoopback)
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

// Close shuts down the server, cancels its context and any in-flight delays,
// closes Conn, and waits for all goroutines to exit. Close is idempotent,
// safe to call on an unstarted server, and safe to call concurrently (all
// callers wait until shutdown completes).
func (s *Server) Close() {
	s.mu.Lock()
	if s.state == stateClosed {
		done := s.closeDone
		s.mu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	wasRunning := s.state == stateRunning
	s.state = stateClosed
	if s.closeDone == nil {
		s.closeDone = make(chan struct{})
	}
	closeDone := s.closeDone
	cancel := s.cancel
	conn := s.Conn
	logFn := s.logFn
	if logFn == nil {
		logFn = s.Logf
	}
	if logFn == nil {
		logFn = log.Printf
	}
	s.mu.Unlock()

	defer close(closeDone)

	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.Close()
	}
	if !wasRunning {
		return
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	timer := time.NewTimer(closeWarnTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		logFn("ntptest: Server.Close waiting for in-flight handlers (seq=%v)", s.ring.pendingSeqs())
		<-done
	}
}

// Err returns the first unexpected ReadFrom error that caused the server's
// receive loop to exit, or nil if the server is still running or was closed
// cleanly via Close. The terminal read error is published before invoking
// t.Errorf or Logf and is retained even after a subsequent Close.
func (s *Server) Err() error {
	s.mu.Lock()
	err := s.serveErr
	s.mu.Unlock()
	return err
}

// Host returns the host portion of the server's dialable address.
func (s *Server) Host() string {
	host, _, err := net.SplitHostPort(s.addrString())
	if err != nil {
		return ""
	}
	return host
}

// Port returns the UDP port number of the server's dialable address.
func (s *Server) Port() int {
	_, portStr, err := net.SplitHostPort(s.addrString())
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return port
}

func (s *Server) addrString() string {
	s.mu.Lock()
	addr := s.Addr
	conn := s.Conn
	s.mu.Unlock()
	if addr == "" && conn != nil {
		if la := conn.LocalAddr(); la != nil {
			return la.String()
		}
	}
	return addr
}

// SetClock sets the base clock function and resets the clock adjustment to 0.
// Passing nil restores time.Now. fn may be called concurrently from server
// goroutines and must not call Server.Close (which would deadlock).
func (s *Server) SetClock(fn func() time.Time) {
	if fn == nil {
		fn = time.Now
	}
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.clock = fn
	s.cfg.adj = 0
	s.clockGen++
	s.stateMu.Unlock()
}

// SetOffset configures the server clock adjustment relative to the base clock.
func (s *Server) SetOffset(d time.Duration) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.adj = d
	s.stateMu.Unlock()
}

// SetTime sets the server clock so it reads t immediately and continues ticking
// at the rate of the base clock. Because the adjustment is stored as a
// time.Duration relative to the base clock, differences exceeding roughly ±292
// years saturate to math.MinInt64 or math.MaxInt64 nanoseconds.
func (s *Server) SetTime(t time.Time) {
	for {
		s.stateMu.RLock()
		base := s.cfg.clock
		gen := s.clockGen
		s.stateMu.RUnlock()
		if base == nil {
			base = time.Now
		}

		now := base()

		s.stateMu.Lock()
		if s.clockGen == gen {
			s.ensureConfigLocked()
			s.cfg.adj = t.Sub(now)
			s.stateMu.Unlock()
			return
		}
		s.stateMu.Unlock()
	}
}

// Advance shifts the server clock forward (or backward if negative) by d.
// Additions that would overflow time.Duration saturate to math.MinInt64 or
// math.MaxInt64 nanoseconds.
func (s *Server) Advance(d time.Duration) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.adj = saturatingAddDuration(s.cfg.adj, d)
	s.stateMu.Unlock()
}

func saturatingAddDuration(a, b time.Duration) time.Duration {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

// SetLeap sets the leap indicator advertised in normal responses.
func (s *Server) SetLeap(li LeapIndicator) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.leap = li
	s.stateMu.Unlock()
}

// SetStratum sets the raw wire stratum value written into normal responses.
// Note that RFC 5905 §7.3 maps unsynchronized stratum 16 (MAXSTRAT) to 0 on
// the wire; passing 16 sends 16 verbatim for testing client handling of
// non-standard stratum values.
func (s *Server) SetStratum(stratum uint8) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.stratum = stratum
	s.stateMu.Unlock()
}

// SetPrecision sets the signed log2 precision advertised in responses.
func (s *Server) SetPrecision(precision int8) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.precision = precision
	s.stateMu.Unlock()
}

// SetRootDelay sets the root delay advertised in normal responses.
func (s *Server) SetRootDelay(d time.Duration) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.rootDelay = ShortFormatFromDuration(d)
	s.stateMu.Unlock()
}

// SetRootDispersion sets the root dispersion advertised in normal responses.
func (s *Server) SetRootDispersion(d time.Duration) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.rootDispersion = ShortFormatFromDuration(d)
	s.stateMu.Unlock()
}

// SetReferenceID sets the reference identifier advertised in normal responses.
func (s *Server) SetReferenceID(id ReferenceID) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.refID = id
	s.stateMu.Unlock()
}

// SetKissOfDeath enables RFC 5905 §7.4 Kiss-o'-Death responses with the given
// kiss code. code must be 1 to 4 printable ASCII bytes (0x21..0x7e),
// left-justified and zero-padded to 4 bytes; SetKissOfDeath panics otherwise.
// To send intentionally malformed ReferenceID bytes, mutate
// Exchange.Response.ReferenceID or use Exchange.SendRaw inside SetOnPacket.
func (s *Server) SetKissOfDeath(code string) {
	validateKissCode(code)
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.kodCode = KissCode(code)
	s.cfg.hasKoD = true
	s.stateMu.Unlock()
}

// ClearKissOfDeath disables Kiss-o'-Death mode and resumes normal responses.
func (s *Server) ClearKissOfDeath() {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.kodCode = ReferenceID{}
	s.cfg.hasKoD = false
	s.stateMu.Unlock()
}

// SetDrop controls whether incoming valid requests are silently dropped.
func (s *Server) SetDrop(drop bool) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.drop = drop
	s.stateMu.Unlock()
}

// SetProcessingDelay sets the simulated server processing time. The server
// sleeps d before replying and stamps TransmitTime = ReceiveTime + d. Negative
// durations clamp to 0.
func (s *Server) SetProcessingDelay(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.processingDelay = d
	s.stateMu.Unlock()
}

// SetNetworkDelay configures simulated one-way network propagation delays.
// toServer elapses before stamping ReceiveTime; toClient elapses after
// TransmitTime and processingDelay. Negative durations clamp to 0.
func (s *Server) SetNetworkDelay(toServer, toClient time.Duration) {
	if toServer < 0 {
		toServer = 0
	}
	if toClient < 0 {
		toClient = 0
	}
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.toServerDelay = toServer
	s.cfg.toClientDelay = toClient
	s.stateMu.Unlock()
}

// SetOnPacket installs a per-packet hook that inspects or mutates the prepared
// Exchange plan. Pass nil to restore default behavior.
//
// Hooks should mutate the response plan without sleeping; use
// SetProcessingDelay and SetNetworkDelay to simulate latency so T2/T3
// timestamps remain accurate.
//
// The hook runs concurrently across per-packet goroutines; synchronize any
// shared state accessed inside fn. Do not call Server.Close from inside fn
// (Close waits for all in-flight handlers and will deadlock), and do not retain
// *Exchange after fn returns.
func (s *Server) SetOnPacket(fn func(*Exchange)) {
	s.stateMu.Lock()
	s.ensureConfigLocked()
	s.cfg.onPacket = fn
	s.stateMu.Unlock()
}

// Reset restores all NTP configuration setters and clears OnPacket while
// preserving request history and counters.
func (s *Server) Reset() {
	s.stateMu.Lock()
	s.cfg = defaultServerConfig()
	s.clockGen++
	s.stateMu.Unlock()
}

// RequestCount returns the total number of datagrams accepted past loopback
// filtering, including malformed requests. It equals the last assigned Seq.
func (s *Server) RequestCount() int64 {
	return s.reqCount.Load()
}

// IgnoredNonLoopback returns the number of datagrams discarded by wildcard
// loopback filtering before sequence assignment.
func (s *Server) IgnoredNonLoopback() int64 {
	return s.ignoredNonLoopback.Load()
}

// Requests returns a snapshot of the most recent recorded requests (up to 1024)
// in ascending Seq order. Safe to call after Close.
//
// The 1024-entry cap bounds only retained historical records, not concurrent
// in-flight handler goroutines.
func (s *Server) Requests() []RecordedRequest {
	return s.ring.snapshot()
}

func (s *Server) snapshot() serverConfig {
	s.stateMu.RLock()
	cfg := s.cfg
	s.stateMu.RUnlock()
	if !cfg.initialized {
		s.stateMu.Lock()
		s.ensureConfigLocked()
		cfg = s.cfg
		s.stateMu.Unlock()
	}
	return cfg
}

func (s *Server) serve(ctx context.Context, conn net.PacketConn, isWildcard, allowNonLoopback bool) {
	defer s.wg.Done()
	buf := make([]byte, readBufferSize)

	for {
		n, addr, err := conn.ReadFrom(buf)
		wasClosing := ctx.Err() != nil
		if n > 0 || err == nil {
			s.processDatagram(ctx, conn, buf[:n], n == len(buf), addr, isWildcard, allowNonLoopback)
		}
		if err != nil {
			if wasClosing {
				return
			}
			s.mu.Lock()
			if s.serveErr == nil {
				s.serveErr = err
			}
			s.mu.Unlock()
			if s.t != nil {
				s.t.Errorf("ntptest: receive loop exited on ReadFrom error: %v", err)
			} else {
				s.logFn("ntptest: receive loop exited on ReadFrom error: %v", err)
			}
			return
		}
	}
}

func (s *Server) processDatagram(
	ctx context.Context,
	conn net.PacketConn,
	data []byte,
	truncated bool,
	addr net.Addr,
	isWildcard, allowNonLoopback bool,
) {
	remoteAP, hasIP := addrToAddrPort(addr)
	if isWildcard && !allowNonLoopback {
		if !hasIP || !remoteAP.Addr().IsLoopback() {
			s.ignoredNonLoopback.Add(1)
			s.logNonLoopbackOnce.Do(func() {
				s.logFn("ntptest: ignoring non-loopback packet from %s on wildcard listener (set AllowNonLoopback to permit)", addr)
			})
			return
		}
	}

	seq := uint64(s.reqCount.Add(1))
	cfg := s.snapshot()
	now := cfg.now()

	if truncated {
		s.ring.insert(RecordedRequest{
			Seq:        seq,
			RemoteAddr: remoteAP,
			ReceivedAt: now,
			Verdict:    VerdictMalformed,
			Reason:     "udp datagram truncated at read buffer limit",
		}, false)
		return
	}

	if len(data) < HeaderSize {
		s.ring.insert(RecordedRequest{
			Seq:        seq,
			RemoteAddr: remoteAP,
			ReceivedAt: now,
			Verdict:    VerdictMalformed,
			Reason:     "packet shorter than 48 bytes",
		}, false)
		return
	}

	raw := make([]byte, len(data))
	copy(raw, data)

	var req Packet
	_ = req.UnmarshalBinary(raw)

	// RFC 5905 Appendix A.5.1 rejects version > 4; reject version 0 as well
	// and restrict this server-mode test double to ModeClient (Mode 3) requests.
	if req.Version < 1 || req.Version > 4 {
		s.ring.insert(RecordedRequest{
			Seq:        seq,
			RemoteAddr: remoteAP,
			ReceivedAt: now,
			Packet:     req,
			Verdict:    VerdictMalformed,
			Reason:     "unsupported NTP version",
		}, false)
		return
	}
	if req.Mode != ModeClient {
		s.ring.insert(RecordedRequest{
			Seq:        seq,
			RemoteAddr: remoteAP,
			ReceivedAt: now,
			Packet:     req,
			Verdict:    VerdictMalformed,
			Reason:     "unsupported NTP mode",
		}, false)
		return
	}

	var trailing []byte
	if len(raw) > HeaderSize {
		trailing = append([]byte(nil), raw[HeaderSize:]...)
		if reason := validateTrailing(req.Version, trailing); reason != "" {
			s.ring.insert(RecordedRequest{
				Seq:        seq,
				RemoteAddr: remoteAP,
				ReceivedAt: now,
				Packet:     req,
				Trailing:   trailing,
				Verdict:    VerdictMalformed,
				Reason:     reason,
			}, false)
			return
		}
	}

	if cfg.drop && cfg.onPacket == nil {
		s.ring.insert(RecordedRequest{
			Seq:        seq,
			RemoteAddr: remoteAP,
			ReceivedAt: now,
			Packet:     req,
			Trailing:   trailing,
			Verdict:    VerdictDropped,
		}, false)
		return
	}

	s.ring.insert(RecordedRequest{
		Seq:        seq,
		RemoteAddr: remoteAP,
		ReceivedAt: now,
		Packet:     req,
		Trailing:   trailing,
		Verdict:    VerdictPending,
	}, true)

	s.wg.Add(1)
	go s.handlePacket(ctx, conn, addr, remoteAP, seq, req, raw, trailing, now, cfg)
}

func (s *Server) handlePacket(
	ctx context.Context,
	conn net.PacketConn,
	addr net.Addr,
	remoteAP netip.AddrPort,
	seq uint64,
	req Packet,
	raw []byte,
	trailing []byte,
	receivedAt time.Time,
	cfg serverConfig,
) {
	defer s.wg.Done()
	defer s.ring.clearInFlight(seq)

	if !sleepContext(ctx, cfg.toServerDelay) {
		s.ring.finish(seq, VerdictDropped, "server closed")
		return
	}

	t2 := receivedAt
	if cfg.toServerDelay > 0 {
		t2 = cfg.now()
		s.ring.updateTime(seq, t2)
	}

	normalResp := buildNormalResponse(req, t2, cfg)

	resp := normalResp
	action := actionReply
	respIsKoD := false
	if cfg.hasKoD {
		resp = buildKoDResponse(req, cfg.precision, cfg.kodCode)
		action = actionKiss
		respIsKoD = true
	}
	if cfg.drop {
		action = actionDrop
	}

	ex := &Exchange{
		Seq:        seq,
		RemoteAddr: remoteAP,
		Request:    req,
		RequestRaw: raw,
		Trailing:   trailing,
		ReceivedAt: t2,
		Response:   resp,
		Copies:     1,
		ctx:        ctx,
		action:     action,
		origReq:    req,
		normalResp: normalResp,
		respIsKoD:  respIsKoD,
		precision:  cfg.precision,
	}

	if cfg.onPacket != nil {
		if !s.invokeOnPacket(seq, cfg.onPacket, ex) {
			return
		}
	}

	if ex.action == actionDrop || ex.Copies <= 0 {
		s.ring.finish(seq, VerdictDropped, "")
		return
	}

	if !sleepContext(ctx, cfg.processingDelay) {
		s.ring.finish(seq, VerdictDropped, "server closed")
		return
	}

	if !sleepContext(ctx, cfg.toClientDelay) {
		s.ring.finish(seq, VerdictDropped, "server closed")
		return
	}

	var wire []byte
	var verdict Verdict
	switch ex.action {
	case actionRaw:
		wire = ex.raw
		verdict = VerdictRaw
	case actionKiss:
		var err error
		wire, err = ex.Response.MarshalBinary()
		if err != nil {
			reason := fmt.Sprintf("marshal response: %v", err)
			s.logFn("ntptest: %s", reason)
			s.ring.finish(seq, VerdictSendFailed, reason)
			return
		}
		verdict = VerdictKissed
	default:
		var err error
		wire, err = ex.Response.MarshalBinary()
		if err != nil {
			reason := fmt.Sprintf("marshal response: %v", err)
			s.logFn("ntptest: %s", reason)
			s.ring.finish(seq, VerdictSendFailed, reason)
			return
		}
		verdict = VerdictReplied
	}

	copies := ex.Copies
	sent := 0
	var firstErr error
	for range copies {
		n, err := conn.WriteTo(wire, addr)
		if err == nil && n != len(wire) {
			err = io.ErrShortWrite
		}
		if err != nil {
			if ctx.Err() != nil {
				reason := "server closed"
				if sent > 0 {
					reason = fmt.Sprintf("server closed (%d/%d sent)", sent, copies)
				}
				s.ring.finish(seq, VerdictDropped, reason)
				return
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		sent++
	}
	if firstErr != nil {
		if ctx.Err() != nil {
			reason := "server closed"
			if sent > 0 {
				reason = fmt.Sprintf("server closed (%d/%d sent)", sent, copies)
			}
			s.ring.finish(seq, VerdictDropped, reason)
			return
		}
		reason := fmt.Sprintf("write failed (%d/%d sent): %v", sent, copies, firstErr)
		s.logFn("ntptest: %s", reason)
		s.ring.finish(seq, VerdictSendFailed, reason)
		return
	}
	s.ring.finish(seq, verdict, "")
}

func (s *Server) invokeOnPacket(seq uint64, fn func(*Exchange), ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.ring.finish(seq, VerdictPanicked, fmt.Sprint(rec))
			if s.t != nil {
				s.t.Errorf("ntptest: panic in OnPacket handler: %v", rec)
			} else {
				s.logFn("ntptest: panic in OnPacket handler: %v", rec)
			}
			ok = false
			return
		}
		if !normalReturn {
			const reason = "OnPacket exited via runtime.Goexit (e.g. t.Fatal)"
			s.ring.finish(seq, VerdictPanicked, reason)
			if s.t != nil {
				s.t.Errorf("ntptest: %s", reason)
			} else {
				s.logFn("ntptest: %s", reason)
			}
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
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
	ts := TimestampFromTime(t)
	if ts == 0 && !t.IsZero() {
		return 1
	}
	return ts
}

func buildNormalResponse(req Packet, t2 time.Time, cfg serverConfig) Packet {
	// RFC 5905 §7.3: ReferenceTime precedes ReceiveTime; wrap across era
	// boundaries modulo 2^32 without clamping. Non-zero instants that encode
	// to Timestamp(0) (exact 2^32-second era rollovers such as
	// 2036-02-07T06:28:16Z) bump to Timestamp(1) so RFC 5905 A.5.1.1 clients
	// do not reject them as invalid zero timestamps.
	refTime := t2.Add(-64 * time.Second)
	t3 := t2.Add(cfg.processingDelay)
	return Packet{
		Leap:           cfg.leap,
		Version:        req.Version,
		Mode:           ModeServer,
		Stratum:        cfg.stratum,
		Poll:           req.Poll,
		Precision:      cfg.precision,
		RootDelay:      cfg.rootDelay,
		RootDispersion: cfg.rootDispersion,
		ReferenceID:    cfg.refID,
		ReferenceTime:  nonZeroWireTimestamp(refTime),
		OriginTime:     req.TransmitTime,
		ReceiveTime:    nonZeroWireTimestamp(t2),
		TransmitTime:   nonZeroWireTimestamp(t3),
	}
}

func buildKoDResponse(req Packet, precision int8, code ReferenceID) Packet {
	// RFC 5905 §7.4 leaves KoD ReceiveTime and TransmitTime undefined; echoing
	// req.TransmitTime (including when zero) satisfies RFC 5905 Appendix A.5.1.1
	// clients that reject zero TransmitTime.
	return Packet{
		Leap:         LeapAlarm,
		Version:      req.Version,
		Mode:         ModeServer,
		Stratum:      0,
		Poll:         req.Poll,
		Precision:    precision,
		ReferenceID:  code,
		OriginTime:   req.TransmitTime,
		ReceiveTime:  req.TransmitTime,
		TransmitTime: req.TransmitTime,
	}
}

// validateTrailing validates trailing bytes after the 48-byte NTP header.
//
// For NTPv4, it enforces RFC 7822 (§7.5, §7.5.1.3, §7.5.1.4) extension field
// framing and optional trailing legacy MACs of 4, 20, or 24 bytes (all-zero
// RFC 5905 §9.2 crypto-NAK, MD5, SHA-1). Restricting NTPv4 legacy MACs to
// {4, 20, 24} bytes is intentionally stricter than RFC 7822 §7.5.1.3, which
// allows any 4-byte-aligned MAC up to 24 bytes when no extension fields are
// present.
//
// For NTP versions < 4 (which predate RFC 7822 extension fields), trailing
// bytes are treated strictly as a legacy MAC and accepted iff 4-byte aligned
// with length in [4, 24] (including 12-byte RFC 1305 DES MACs).
func validateTrailing(version uint8, rem []byte) string {
	if len(rem) == 0 {
		return ""
	}
	if version < 4 {
		if len(rem)%4 != 0 {
			return "legacy MAC not 4-byte aligned"
		}
		if len(rem) < 4 || len(rem) > 24 {
			return "legacy MAC length out of range (4..24 bytes)"
		}
		return ""
	}
	if len(rem)%4 != 0 {
		return "RFC 7822: trailing bytes not 4-byte aligned"
	}
	for len(rem) > 0 {
		if len(rem) == 4 {
			if rem[0]|rem[1]|rem[2]|rem[3] != 0 {
				return "RFC 5905: 4-byte crypto-NAK must be all zeros"
			}
			return ""
		}
		if len(rem) == 20 || len(rem) == 24 {
			return ""
		}
		if len(rem) < 16 {
			return "RFC 7822: extension field shorter than 16 bytes"
		}
		fieldLen := int(binary.BigEndian.Uint16(rem[2:4]))
		if fieldLen < 16 {
			return "RFC 7822: extension field length below 16 bytes"
		}
		if fieldLen%4 != 0 {
			return "RFC 7822: extension field length not 4-byte aligned"
		}
		if fieldLen > len(rem) {
			return "RFC 7822: extension field length exceeds packet"
		}
		if fieldLen == len(rem) && fieldLen < 28 {
			return "RFC 7822: final extension field without MAC shorter than 28 bytes"
		}
		rem = rem[fieldLen:]
	}
	return ""
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		ap := udp.AddrPort()
		if ap.IsValid() {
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
