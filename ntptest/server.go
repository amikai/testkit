package ntptest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/internal/nettest"
)

const defaultPrecision = int8(-20)

type exchangeAction uint8

const (
	actionReply exchangeAction = iota
	actionKiss
	actionCryptoNAK
	actionDrop
	actionRaw
)

// Exchange describes a received NTP client request and its mutable reply plan
// passed to the hook set by [Server.SetOnPacket].
//
// Hooks run concurrently across per-packet goroutines. Do not block, do not
// call [Server.Close], and do not retain [*Exchange] after the hook returns.
type Exchange struct {
	Seq           int            // 1-based datagram sequence (counts discarded datagrams)
	RemoteAddr    netip.AddrPort // unmapped client address and port
	Request       Packet         // decoded 48-byte NTP client header
	RequestRaw    []byte         // fresh copy of the full received datagram
	KeyID         uint32         // verified symmetric key ID (0 if unauthenticated)
	Authenticated bool           // true if request carried a valid symmetric MAC

	// Response is pre-filled with an RFC 5905 Mode 4 reply. Mutate fields freely.
	// Changing Response.TransmitTime without Delay skips the wait and
	// only tests client subtraction formulas (RTT may shrink or go negative).
	Response Packet

	// ResponseKeyID selects the registered symmetric key ID used to sign
	// Response. Defaults to KeyID when Authenticated is true, or 0 for an
	// unsigned 48-byte reply.
	ResponseKeyID uint32

	// Delay adds a close-aware wait before replying (in addition to
	// [Server.SetNetworkDelay]'s toClient delay). When Response.TransmitTime
	// is untouched on a normal reply, it advances by Delay after the wait.
	// If response encoding fails (for example due to an invalid header field or
	// unknown ResponseKeyID), the server still waits max(Delay, 0) + toClient
	// before reporting the error and skipping the write, and records
	// [RecordedRequest.Dropped] == true with a zero Response.
	Delay time.Duration

	origReq       Packet
	defaultResp   Packet
	origKeyID     uint32
	respDigestLen int
	serverRecvAt  time.Time // server clock at receipt, before Delay
	kissed        bool
	action        exchangeAction
	rawResp       []byte
}

// Drop discards the request and skips Delay and the toClient delay
// set by [Server.SetNetworkDelay]. The last call among Drop, [Exchange.Kiss],
// [Exchange.CryptoNAK], and [Exchange.SendRaw] wins.
func (e *Exchange) Drop() {
	e.action = actionDrop
	e.rawResp = nil
}

// Kiss replaces Response with an RFC 5905 §7.4 Kiss-o'-Death packet built from
// the original request (Stratum 0, [LeapAlarm], echoing original TransmitTime
// into OriginTime, ReceiveTime, and TransmitTime). Kiss preserves ResponseKeyID
// so authenticated requests still receive a signed Kiss-o'-Death reply unless
// the hook sets ResponseKeyID = 0. Panics unless code is 1 to 4 printable
// ASCII bytes (0x21..0x7e). The last call among [Exchange.Drop], Kiss,
// [Exchange.CryptoNAK], and [Exchange.SendRaw] wins.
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
	e.kissed = true
	e.action = actionKiss
	e.rawResp = nil
}

// CryptoNAK appends an RFC 5905 §7.3 4-byte zero KeyID (crypto-NAK) to Response
// instead of signing with ResponseKeyID. If [Exchange.Kiss] was previously
// called on this Exchange, Response is restored to its default Mode 4 header.
// The last call among [Exchange.Drop], [Exchange.Kiss], CryptoNAK, and
// [Exchange.SendRaw] wins.
func (e *Exchange) CryptoNAK() {
	if e.kissed {
		e.Response = e.defaultResp
		e.kissed = false
	}
	e.action = actionCryptoNAK
	e.rawResp = nil
}

// SendRaw transmits a copy of b verbatim instead of marshaling Response.
// Calling SendRaw(nil) or SendRaw([]byte{}) sends a 0-byte UDP datagram and
// records [RecordedRequest.Dropped] == false with a zero Response.
// The last call among [Exchange.Drop], [Exchange.Kiss], [Exchange.CryptoNAK],
// and SendRaw wins.
func (e *Exchange) SendRaw(b []byte) {
	e.action = actionRaw
	e.rawResp = append([]byte(nil), b...)
}

// Server is an in-process NTPv4 server-mode UDP test double.
//
// Server handles RFC 5905 Mode 3 client requests for NTP versions 1 through 4
// and replies with Mode 4 server packets. It supports symmetric key
// authentication ([Server.SetKey], [Server.SetRequireAuth]) using MD5, SHA-1,
// SHA-256, SHA-512 (RFC 5905 section 7.3), and AES-128 and AES-256 CMAC
// (RFC 8573), plus crypto-NAK fault injection ([Exchange.CryptoNAK]). Other
// modes and versions are discarded without a reply. Extension fields after the
// 48-byte header remain in [Exchange.RequestRaw] and are never reflected in
// replies (RFC 7822 section 4). Symmetric active and passive modes, broadcast,
// control (Mode 6), private (Mode 7), Autokey (RFC 5906), and NTS (RFC 8915)
// are out of scope.
//
// # testing/synctest
//
// [NewServer] and [Server.Start] with a nil [Server.PacketConn] bind real UDP
// sockets and must not be used inside a [testing/synctest] bubble. Inside a
// bubble, construct a Server with [NewUnstartedServer] and assign an in-memory
// UDP endpoint from [github.com/amikai/antlion/wiretest] to [Server.PacketConn]
// before calling [Server.Start].
type Server struct {
	// Addr is the dialable UDP address populated by [Server.Start] (read-only
	// afterward). Unspecified addresses rewrite to 127.0.0.1:<port> or
	// [::1]:<port>.
	Addr string

	// PacketConn is an optional [net.PacketConn] configured before [Server.Start].
	// If nil, [Server.Start] binds udp4 127.0.0.1:0 (falling back to udp6
	// [::1]:0).
	PacketConn net.PacketConn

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
	core      serverCore

	reqCount atomic.Int64
}

// NewServer starts a [Server] bound to t, registers [Server.Close] with
// t.Cleanup, reports panics in the hook set by [Server.SetOnPacket] and
// unexpected socket errors via t.Errorf, and logs discarded datagrams via
// t.Logf. Do not call inside a [testing/synctest] bubble.
func NewServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer(t)
	s.Start()
	return s
}

// NewUnstartedServer returns an unstarted [Server]. Configure [Server.PacketConn]
// or runtime controls before calling [Server.Start].
//
// Errors are reported on t, and [Server.Close] is registered with t.Cleanup.
// Pass nil outside a test: errors then go to the [log] package and the caller
// must call Close.
func NewUnstartedServer(t testing.TB) *Server {
	s := &Server{
		notify: make(chan struct{}),
	}
	s.t = t
	if t != nil {
		t.Cleanup(s.Close)
	}
	return s
}

// Start binds a loopback UDP socket if PacketConn is nil and starts serving.
// Start panics if already started, closed, or if PacketConn.LocalAddr returns nil.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("ntptest: Server already started")
	}
	if s.closed {
		panic("ntptest: Server already closed")
	}
	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	if s.PacketConn == nil {
		s.PacketConn = nettest.ListenLoopbackUDP("ntptest")
	} else {
		s.PacketConn = nettest.AllowMaxDatagram(s.PacketConn)
	}
	localAddr := s.PacketConn.LocalAddr()
	if localAddr == nil {
		panic("ntptest: Server.PacketConn.LocalAddr returned nil")
	}

	s.Addr = nettest.DialableAddr(localAddr)

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.started = true
	s.wg.Add(1)
	go s.serve(s.ctx, s.PacketConn)
}

// Close cancels active delays, closes PacketConn, wakes blocked
// [Server.WaitForRequest] callers, and waits for all goroutines. Close is
// idempotent and safe on unstarted servers and across goroutines.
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
	cancel, conn := s.cancel, s.PacketConn
	s.broadcastLocked()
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
	s.core.offset = d
	s.mu.Unlock()
}

// SetTime sets the server clock to read t now and continue ticking with
// [time.Now], overwriting any previous [Server.SetOffset] or SetTime value.
// Times more than about 292 years from [time.Now] clamp to the maximum
// [time.Duration] range.
func (s *Server) SetTime(t time.Time) {
	d := time.Until(t)
	s.mu.Lock()
	s.core.offset = d
	s.mu.Unlock()
}

// SetNetworkDelay configures simulated one-way propagation delays. Negative
// durations clamp to 0. With asymmetric delays (toServer, toClient), a client
// measures offset +(toServer-toClient)/2 and RTT toServer+toClient.
func (s *Server) SetNetworkDelay(toServer, toClient time.Duration) {
	s.mu.Lock()
	s.core.toServerDelay = max(toServer, 0)
	s.core.toClientDelay = max(toClient, 0)
	s.mu.Unlock()
}

// SetKey registers or replaces a symmetric authentication key (RFC 5905 §7.3,
// RFC 8573). Panics if keyID is 0, algo is invalid, secret is empty, or secret
// does not match the required AES key size (16 bytes for [AuthAES128], 32 bytes
// for [AuthAES256]).
func (s *Server) SetKey(keyID uint32, algo AuthAlgorithm, secret []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.setKey(keyID, algo, secret)
}

// DeleteKey removes keyID from the server's symmetric key table.
func (s *Server) DeleteKey(keyID uint32) {
	s.mu.Lock()
	delete(s.core.keys, keyID)
	s.mu.Unlock()
}

// ClearKeys removes all symmetric keys from the server.
func (s *Server) ClearKeys() {
	s.mu.Lock()
	s.core.keys = nil
	s.mu.Unlock()
}

// SetRequireAuth configures whether unauthenticated client requests (without a
// symmetric MAC) are discarded. When require is false and at least one key is
// registered via [Server.SetKey], bare 48-byte packets and valid
// unauthenticated NTPv4 RFC 7822 extension-field packets (whose final extension
// field is at least 28 bytes) are accepted, while requests carrying an unknown
// key ID, an invalid MAC, malformed trailing bytes, or a crypto-NAK are still
// discarded. When require is false and no keys are registered, trailing-byte
// authentication checks are skipped.
func (s *Server) SetRequireAuth(require bool) {
	s.mu.Lock()
	s.core.requireAuth = require
	s.mu.Unlock()
}

// SetOnPacket sets a per-packet hook called concurrently across goroutines for
// each valid client request. Pass nil to restore default replies. Hooks must
// not block or call [Server.Close].
func (s *Server) SetOnPacket(fn func(*Exchange)) {
	s.mu.Lock()
	s.core.onPacket = fn
	s.mu.Unlock()
}

// RequestCount returns the total number of received datagrams, including
// discarded malformed or unverified datagrams.
func (s *Server) RequestCount() int { return int(s.reqCount.Load()) }

// Requests returns a deep-copied snapshot of all valid client requests handled
// since [Server.Start] or the last [Server.ResetRequests], ordered by arrival
// sequence ([RecordedRequest.Seq]). A request is recorded when its
// [Server.SetOnPacket] hook returns.
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.requestsSnapshot()
}

// ResetRequests clears recorded requests while keeping [RecordedRequest.Seq]
// and [Server.RequestCount] monotonically increasing. Active
// [Server.WaitForRequest] callers are woken to clear their seen-request
// tracking and continue blocking for subsequent matching requests (until a
// match arrives, ctx is canceled, the server is closed, or the receive loop
// fails).
func (s *Server) ResetRequests() {
	s.mu.Lock()
	s.core.resetRequests()
	s.broadcastLocked()
	s.mu.Unlock()
}

// WaitForRequest blocks until a recorded request satisfies pred, or until ctx
// is canceled, the [Server] is closed, or the receive loop fails.
// Already-recorded requests are checked first in arrival order
// ([RecordedRequest.Seq]); requests whose [Server.SetOnPacket] hook finishes
// later are checked as they are recorded. pred is evaluated outside the server
// mutex on detached copies. Calling [Server.ResetRequests] concurrently with
// WaitForRequest may still return a request snapshotted before the reset; call
// [Server.ResetRequests] before starting the next WaitForRequest to separate
// test phases. Panics if pred is nil.
func (s *Server) WaitForRequest(ctx context.Context, pred func(RecordedRequest) bool) (RecordedRequest, error) {
	if pred == nil {
		panic("ntptest: WaitForRequest predicate is nil")
	}

	// Records can be inserted before ones already examined, so track Seqs, not
	// an index.
	seen := make(map[int]struct{})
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

		var batch []RecordedRequest
		for _, r := range s.core.requests {
			if _, ok := seen[r.Seq]; ok {
				continue
			}
			seen[r.Seq] = struct{}{}
			batch = append(batch, cloneRecordedRequest(r))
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

		if ctxErr != nil {
			return RecordedRequest{}, fmt.Errorf("ntptest: WaitForRequest failed: %w", ctxErr)
		}
		if closed {
			return RecordedRequest{}, fmt.Errorf("ntptest: WaitForRequest aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return RecordedRequest{}, fmt.Errorf("ntptest: WaitForRequest aborted: %w", serveErr)
		}

		select {
		case <-ch:
		case <-ctx.Done():
			// Scan once more: ch may be ready too, and select picks at random.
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

func (s *Server) recordRequest(rec RecordedRequest) {
	s.mu.Lock()
	if !s.closed {
		s.core.recordRequest(rec)
		s.broadcastLocked()
	}
	s.mu.Unlock()
}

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
				s.failServe(err)
				s.reportError("ntptest: receive loop exited on ReadFrom error: %v", err)
			}
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, conn net.PacketConn, data []byte, addr net.Addr) {
	seq := int(s.reqCount.Add(1))
	req, err := parseNTPDatagram(data)
	if err != nil {
		s.logDiscard("seq=%d from=%v: %v", seq, addr, err)
		return
	}

	s.mu.Lock()
	snap := s.core.snapshot()
	s.mu.Unlock()

	mac, err := verifyIncomingMAC(data, req.Version, snap.keys, snap.requireAuth)
	if err != nil {
		s.logDiscard("seq=%d from=%v: %v", seq, addr, err)
		return
	}

	in := packetInput{
		conn: conn,
		addr: addr,
		seq:  seq,
		req:  req,
		raw:  bytes.Clone(data),
		mac:  mac,
		snap: snap,
	}
	s.wg.Add(1)
	go s.handlePacket(ctx, in)
}

type packetInput struct {
	conn net.PacketConn
	addr net.Addr
	seq  int
	req  Packet
	raw  []byte
	mac  macInfo
	snap ntpSnapshot
}

func (s *Server) handlePacket(ctx context.Context, in packetInput) {
	defer s.wg.Done()

	snap := in.snap
	if !nettest.SleepContext(ctx, snap.toServerDelay) {
		return
	}

	exRaw := in.raw
	if snap.onPacket != nil {
		exRaw = bytes.Clone(in.raw)
	}

	remoteAP, _ := nettest.AddrToAddrPort(in.addr)
	orig := ntpOrigRequest{
		seq:        in.seq,
		receivedAt: time.Now(),
		remoteAddr: remoteAP,
		packet:     in.req,
		raw:        in.raw,
		mac:        in.mac,
	}
	ex := buildNTPExchange(orig, exRaw, snap.offset)
	if snap.onPacket != nil && !s.invokeOnPacket(snap.onPacket, ex) {
		return
	}
	applyNTPProcessingDelay(ex)
	if ex.action == actionDrop {
		s.recordRequest(finishRecordedNTPRequest(orig, ex, nil))
		return
	}
	wire, send, encErr := encodeNTPExchange(ex, snap.keys)
	s.recordRequest(finishRecordedNTPRequest(orig, ex, encErr))
	if !nettest.SleepContext(ctx, saturatingDelay(ex.Delay, snap.toClientDelay)) {
		return
	}
	if encErr != nil {
		if ctx.Err() == nil {
			s.reportError("ntptest: marshal response failed: %v", encErr)
		}
		return
	}
	if !send {
		return
	}

	n, err := in.conn.WriteTo(wire, in.addr)
	if err == nil && n != len(wire) {
		err = io.ErrShortWrite
	}
	if err != nil && ctx.Err() == nil {
		s.reportError("ntptest: write response failed: %v", err)
	}
}

func (s *Server) invokeOnPacket(fn func(*Exchange), ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("ntptest: panic in OnPacket: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("ntptest: OnPacket exited via runtime.Goexit")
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

func saturatingDelay(a, b time.Duration) time.Duration {
	a = max(a, 0)
	b = max(b, 0)
	if a > time.Duration(math.MaxInt64)-b {
		return time.Duration(math.MaxInt64)
	}
	return a + b
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
