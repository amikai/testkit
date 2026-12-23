package modbustest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
)

// Unit provides an isolated data-table view for a specific MBAP UnitID on a
// [Server], enabling multi-device Modbus TCP-to-serial gateway simulations.
type Unit struct {
	srv *Server
	id  uint8
}

// ID returns the MBAP UnitID bound to u.
func (u Unit) ID() uint8 { return u.id }

// SetCoils writes one or more coil values starting at addr on unit u.ID().
func (u Unit) SetCoils(addr uint16, vals ...bool) {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	u.srv.core.setUnitCoils(u.id, addr, vals)
}

// Coils returns a copy of quantity coils starting at addr on unit u.ID().
func (u Unit) Coils(addr, quantity uint16) []bool {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	return u.srv.core.activeTable(u.id).getCoils(addr, quantity)
}

// SetDiscreteInputs writes one or more discrete input values starting at addr
// on unit u.ID().
func (u Unit) SetDiscreteInputs(addr uint16, vals ...bool) {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	u.srv.core.setUnitDiscreteInputs(u.id, addr, vals)
}

// DiscreteInputs returns a copy of quantity discrete inputs starting at addr on
// unit u.ID().
func (u Unit) DiscreteInputs(addr, quantity uint16) []bool {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	return u.srv.core.activeTable(u.id).getDiscreteInputs(addr, quantity)
}

// SetHoldingRegisters writes one or more 16-bit holding registers starting at
// addr on unit u.ID().
func (u Unit) SetHoldingRegisters(addr uint16, vals ...uint16) {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	u.srv.core.setUnitHoldingRegisters(u.id, addr, vals)
}

// HoldingRegisters returns a copy of quantity 16-bit holding registers starting
// at addr on unit u.ID().
func (u Unit) HoldingRegisters(addr, quantity uint16) []uint16 {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	return u.srv.core.activeTable(u.id).getHoldingRegisters(addr, quantity)
}

// SetInputRegisters writes one or more 16-bit input registers starting at addr
// on unit u.ID().
func (u Unit) SetInputRegisters(addr uint16, vals ...uint16) {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	u.srv.core.setUnitInputRegisters(u.id, addr, vals)
}

// InputRegisters returns a copy of quantity 16-bit input registers starting at
// addr on unit u.ID().
func (u Unit) InputRegisters(addr, quantity uint16) []uint16 {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	return u.srv.core.activeTable(u.id).getInputRegisters(addr, quantity)
}

// Clear resets unit u.ID()'s isolated data table to empty.
func (u Unit) Clear() {
	u.srv.mu.Lock()
	defer u.srv.mu.Unlock()
	u.srv.core.unitTableForWrite(u.id).clear()
}

// Server is an in-process Modbus TCP and Modbus/TCP Security (MBAPS) server.
//
// [NewServer], [NewTestServer], [NewTLSServer], [NewTestTLSServer],
// [NewMTLSServer], [NewTestMTLSServer], and [Server.Start] with a nil
// [Server.Listener] bind real OS sockets and must not be used inside a
// [testing/synctest] bubble. See the package documentation for use inside a
// bubble.
type Server struct {
	// Addr is the dialable host:port populated by [Server.Start].
	Addr string

	// Listener is an optional [net.Listener] configured before [Server.Start].
	Listener net.Listener

	// TLS enables Modbus/TCP Security (MBAPS) over TLS on [Server.Listener]
	// when non-nil. If Certificates, GetCertificate, and GetConfigForClient are
	// all empty, [Server.Start] generates an ephemeral self-signed loopback
	// certificate without mutating TLS. Independently, when ClientAuth verifies
	// client certificates ([tls.VerifyClientCertIfGiven] or
	// [tls.RequireAndVerifyClientCert]) and ClientCAs is nil, [Server.Start]
	// generates an ephemeral client CA for [Server.IssueClientCert] and
	// [Server.IssueClientCertWithRole].
	TLS *tls.Config

	// StrictAddressing controls unmapped-address handling when [Server.Start]
	// is called (and may be toggled dynamically with
	// [Server.SetStrictAddressing]). When false (the default), all 65,536
	// addresses in each table read as zero and accept writes unless
	// addr+quantity overflows 65,536. When true, reads or writes touching any
	// address not previously defined via Set* return
	// [ExceptionIllegalDataAddress] (0x02) atomically without partial writes.
	StrictAddressing bool

	// MaxPDULength caps accepted Modbus PDU sizes in bytes. Zero defaults to
	// [MaxPDULength] (253). Values above 65534 clamp to 65534.
	MaxPDULength int

	// ErrorLog specifies an optional logger for unexpected server errors when
	// the server was constructed without a [testing.TB]. Configure before
	// calling [Server.Start].
	ErrorLog *log.Logger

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
	streamLn  net.Listener
	conns     map[net.Conn]struct{}
	pki       *tlstest.PKI
	errorLog  *log.Logger
	core      serverCore

	reqCount atomic.Int64
}

// NewServer starts and returns a plain-TCP Modbus [Server] bound to loopback.
func NewServer() *Server {
	s := NewUnstartedServer()
	s.Start()
	return s
}

// NewTestServer starts a plain-TCP Modbus [Server] bound to t and registers
// [Server.Close] with t.Cleanup.
func NewTestServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewTLSServer starts and returns a Modbus/TCP Security (MBAPS) TLS [Server]
// with an ephemeral self-signed loopback certificate.
func NewTLSServer() *Server {
	s := NewUnstartedServer()
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	s.Start()
	return s
}

// NewTestTLSServer starts a Modbus/TCP Security (MBAPS) TLS [Server] bound to t
// and registers [Server.Close] with t.Cleanup.
func NewTestTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewMTLSServer starts and returns a mutual-TLS Modbus/TCP Security (MBAPS)
// [Server] requiring and verifying client certificates against an ephemeral
// generated client CA.
func NewMTLSServer() *Server {
	s := NewUnstartedServer()
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	s.Start()
	return s
}

// NewTestMTLSServer starts a mutual-TLS Modbus/TCP Security (MBAPS) [Server]
// bound to t requiring and verifying client certificates.
func NewTestMTLSServer(t testing.TB) *Server {
	t.Helper()
	s := NewUnstartedServer()
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	s.t = t
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// NewUnstartedServer returns an unstarted [Server]. Configure [Server.Listener],
// [Server.TLS], [Server.StrictAddressing], [Server.MaxPDULength],
// [Server.ErrorLog], data tables, delays, or hooks before calling
// [Server.Start].
func NewUnstartedServer() *Server {
	return &Server{
		notify: make(chan struct{}),
		conns:  make(map[net.Conn]struct{}),
	}
}

// Start binds a loopback TCP listener if Listener is nil and begins serving.
func (s *Server) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started {
		panic("modbustest: Server already started")
	}
	if s.closed {
		panic("modbustest: Server already closed")
	}
	if s.notify == nil {
		s.notify = make(chan struct{})
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	if s.StrictAddressing {
		s.core.strictAddressing = true
	}
	if s.MaxPDULength > 0 {
		s.core.maxPDU = min(s.MaxPDULength, 65534)
	}
	s.errorLog = s.ErrorLog
	maxPDU := s.core.effectiveMaxPDU()

	if s.Listener == nil {
		s.Listener = listenLoopbackTCP()
	}
	localAddr := s.Listener.Addr()
	if localAddr == nil {
		panic("modbustest: Server.Listener.Addr returned nil")
	}
	s.Addr = dialableAddr(localAddr)

	ln := s.Listener
	if s.TLS != nil {
		cfg := s.TLS.Clone()
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		pki, err := tlstest.SetupServer("modbustest", cfg)
		if err != nil {
			panic(err)
		}
		s.pki = pki
		ln = tls.NewListener(s.Listener, cfg)
	}
	s.streamLn = ln

	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.started = true
	s.wg.Add(1)
	go s.serve(s.ctx, ln, maxPDU)
}

// Close cancels active delays, closes the listener and active connections,
// wakes blocked [Server.WaitForRequest] callers, and waits for all goroutines.
// Close is idempotent and safe before [Server.Start].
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
	cancel := s.cancel
	ln := s.streamLn
	if ln == nil {
		ln = s.Listener
	}
	activeConns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		activeConns = append(activeConns, c)
	}
	s.broadcastLocked()
	s.mu.Unlock()

	defer close(done)
	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range activeConns {
		_ = c.Close()
	}
	if wasStarted {
		s.wg.Wait()
	}
}

// Certificate returns a fresh copy of the generated self-signed server
// certificate, or nil if TLS is disabled or caller-supplied certificates are
// used.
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
	return pki.ClientTLSConfig("localhost", tls.VersionTLS12)
}

// IssueClientCert mints a fresh client [tls.Certificate] with
// Subject.CommonName set to commonName, signed by the server's generated client
// CA. Panics if the server was not started with client certificate verification
// ([tls.VerifyClientCertIfGiven] or [tls.RequireAndVerifyClientCert]) and
// generated ClientCAs.
func (s *Server) IssueClientCert(commonName string) tls.Certificate {
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.IssueClientCert("modbustest", commonName)
}

// IssueClientCertWithRole mints a fresh client [tls.Certificate] carrying the
// Modbus/TCP Security [RoleOID] (`1.3.6.1.4.1.50316.802.1`) UTF8String X.509v3
// extension set to role, signed by the server's generated client CA. Panics if
// the server was not started with client certificate verification and generated
// ClientCAs.
func (s *Server) IssueClientCertWithRole(commonName, role string) tls.Certificate {
	der, err := asn1.MarshalWithParams(role, "utf8")
	if err != nil {
		panic(fmt.Sprintf("modbustest: marshal RoleOID UTF8String: %v", err))
	}
	ext := pkix.Extension{
		Id:    RoleOID,
		Value: der,
	}
	s.mu.Lock()
	pki := s.pki
	s.mu.Unlock()
	return pki.IssueClientCertWithExtensions("modbustest", commonName, ext)
}

// SetStrictAddressing dynamically enables or disables strict mapped-address
// checking across all data tables.
func (s *Server) SetStrictAddressing(strict bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.StrictAddressing = strict
	s.core.strictAddressing = strict
}

// SetAllowedUnits restricts accepted MBAP UnitIDs to unitIDs; requests to any
// unlisted UnitID receive [ExceptionGatewayTargetDeviceFailedToRespond] (0x0B).
// Calling SetAllowedUnits with no arguments rejects all UnitIDs; use
// [Server.AllowAllUnits] to remove the restriction.
func (s *Server) SetAllowedUnits(unitIDs ...uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.setAllowedUnits(unitIDs)
}

// AllowAllUnits removes any UnitID allowlist configured by
// [Server.SetAllowedUnits] so all UnitIDs (0..255) are served.
func (s *Server) AllowAllUnits() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.allowAllUnits()
}

// Unit returns an isolated per-unit data-table view for unitID. Writes or
// clears on the returned [Unit] bind unitID to its own independent tables while
// leaving other UnitIDs backed by the server's default tables.
func (s *Server) Unit(unitID uint8) Unit {
	return Unit{srv: s, id: unitID}
}

// SetCoils writes one or more coil values starting at addr in the default
// table. Panics if addr+len(vals) > 65536.
func (s *Server) SetCoils(addr uint16, vals ...bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.defaultData.setCoils(addr, vals)
}

// Coils returns a copy of quantity coils starting at addr from the default
// table. Panics if addr+quantity > 65536.
func (s *Server) Coils(addr, quantity uint16) []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.defaultData.getCoils(addr, quantity)
}

// SetDiscreteInputs writes one or more discrete input values starting at addr
// in the default table. Panics if addr+len(vals) > 65536.
func (s *Server) SetDiscreteInputs(addr uint16, vals ...bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.defaultData.setDiscreteInputs(addr, vals)
}

// DiscreteInputs returns a copy of quantity discrete inputs starting at addr
// from the default table. Panics if addr+quantity > 65536.
func (s *Server) DiscreteInputs(addr, quantity uint16) []bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.defaultData.getDiscreteInputs(addr, quantity)
}

// SetHoldingRegisters writes one or more 16-bit holding registers starting at
// addr in the default table. Panics if addr+len(vals) > 65536.
func (s *Server) SetHoldingRegisters(addr uint16, vals ...uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.defaultData.setHoldingRegisters(addr, vals)
}

// HoldingRegisters returns a copy of quantity 16-bit holding registers starting
// at addr from the default table. Panics if addr+quantity > 65536.
func (s *Server) HoldingRegisters(addr, quantity uint16) []uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.defaultData.getHoldingRegisters(addr, quantity)
}

// SetInputRegisters writes one or more 16-bit input registers starting at addr
// in the default table. Panics if addr+len(vals) > 65536.
func (s *Server) SetInputRegisters(addr uint16, vals ...uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.defaultData.setInputRegisters(addr, vals)
}

// InputRegisters returns a copy of quantity 16-bit input registers starting at
// addr from the default table. Panics if addr+quantity > 65536.
func (s *Server) InputRegisters(addr, quantity uint16) []uint16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.defaultData.getInputRegisters(addr, quantity)
}

// Clear resets the default data tables and removes all isolated per-unit
// tables created via [Server.Unit].
func (s *Server) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.defaultData.clear()
	s.core.units = nil
}

// SetDeviceIdentification replaces the Read Device Identification (FC 0x2B /
// MEI 0x0E) object map. Pass nil to restore the default Basic identification
// (`0x00`: `"testkit"`, `0x01`: `"modbustest"`, `0x02`: `"v1.0"`). Panics if
// any object value exceeds [MaxDeviceIDObjectLen] (244 bytes).
func (s *Server) SetDeviceIdentification(objects map[uint8]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if objects == nil {
		s.core.deviceID = nil
		return
	}
	s.core.setDeviceIdentification(objects)
}

// SetDelay configures a fixed close-aware response delay applied to non-dropped
// replies. Negative durations clamp to 0.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.delay = max(d, 0)
}

// SetOnRequest registers a per-request hook invoked without holding the server
// mutex. Pass nil to restore default Modbus execution.
func (s *Server) SetOnRequest(fn func(*Exchange)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.onRequest = fn
}

// RequestCount returns the total number of Modbus TCP frames received,
// including malformed frames that closed a connection before producing a
// [RecordedRequest]. Clean idle connection closes (EOF at a frame boundary) do
// not increment RequestCount.
func (s *Server) RequestCount() int {
	return int(s.reqCount.Load())
}

// Requests returns a deep-copied snapshot of all valid MBAP requests recorded
// since [Server.Start] or the last [Server.ResetRequests], ordered by arrival
// sequence ([RecordedRequest.Seq]).
func (s *Server) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.core.requestsSnapshot()
}

// ResetRequests clears recorded requests while keeping [RecordedRequest.Seq]
// and [Server.RequestCount] monotonically increasing. Active
// [Server.WaitForRequest] callers are woken to rescan from index 0.
func (s *Server) ResetRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.core.resetRequests()
	s.broadcastLocked()
}

// WaitForRequest blocks until a recorded request satisfies pred, or until ctx
// is canceled, the server is closed, or the listener fails. Already-recorded
// requests are checked first in arrival order ([RecordedRequest.Seq]), even
// after [Server.Close]; requests whose [Server.SetOnRequest] hook finishes
// while WaitForRequest is actively waiting are checked as they are recorded.
// pred is evaluated outside the server mutex on detached deep copies. Panics if
// pred is nil.
func (s *Server) WaitForRequest(ctx context.Context, pred func(RecordedRequest) bool) (RecordedRequest, error) {
	if pred == nil {
		panic("modbustest: WaitForRequest predicate is nil")
	}
	var seen map[int]struct{}
	var gen uint64
	haveGen := false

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
			if seen == nil {
				seen = make(map[int]struct{})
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
		if closed {
			return RecordedRequest{}, fmt.Errorf("modbustest: WaitForRequest aborted: %w", net.ErrClosed)
		}
		if serveErr != nil {
			return RecordedRequest{}, fmt.Errorf("modbustest: WaitForRequest aborted: %w", serveErr)
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return RecordedRequest{}, fmt.Errorf("modbustest: WaitForRequest failed: %w", ctx.Err())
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

func (s *Server) serve(ctx context.Context, ln net.Listener, maxPDU int) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		wasClosing := ctx.Err() != nil
		if err != nil {
			if !wasClosing {
				s.failServe(err)
				if !errors.Is(err, net.ErrClosed) {
					s.reportError("modbustest: accept failed: %v", err)
				}
			}
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()

		go func() {
			defer s.wg.Done()
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
			}()
			s.handleConn(ctx, conn, maxPDU)
		}()
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn, maxPDU int) {
	remoteAP, _ := addrToAddrPort(conn.RemoteAddr())

	var tlsState *tls.ConnectionState
	if tc, ok := conn.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logDebug("modbustest: TLS handshake from %v failed: %v", conn.RemoteAddr(), err)
			}
			return
		}
		st := tc.ConnectionState()
		tlsState = tlstest.CloneConnectionState(&st)
	}

	for {
		req, wireRaw, err := ReadFrame(conn, maxPDU)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.reqCount.Add(1)
				if ctx.Err() == nil {
					s.logDebug("modbustest: frame read from %v ended: %v", conn.RemoteAddr(), err)
				}
			}
			return
		}

		s.mu.Lock()
		arrivalNow := time.Now()
		seq := int(s.reqCount.Add(1))
		if s.closed {
			s.mu.Unlock()
			return
		}
		prep := s.core.prepare(seq, arrivalNow, remoteAP, tlsState, req, bytes.Clone(wireRaw))
		s.mu.Unlock()

		if prep.onRequest != nil && !s.invokeOnRequest(prep.onRequest, prep.ex) {
			return
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		res := s.core.commit(prep, true)
		s.broadcastLocked()
		s.mu.Unlock()

		if res.encodeErr != nil {
			if ctx.Err() == nil {
				s.reportError("modbustest: encode reply failed: %v", res.encodeErr)
			}
			return
		}

		if res.send {
			if !sleepContext(ctx, res.totalDelay) {
				return
			}
			if len(res.wire) > 0 {
				if err := writeAll(conn, res.wire); err != nil {
					return
				}
			}
		}

		if res.closeConn {
			return
		}
	}
}

func (s *Server) invokeOnRequest(fn func(*Exchange), ex *Exchange) (ok bool) {
	normalReturn := false
	defer func() {
		if rec := recover(); rec != nil {
			s.reportError("modbustest: panic in OnRequest: %v", rec)
			ok = false
		} else if !normalReturn {
			s.reportError("modbustest: OnRequest exited via runtime.Goexit")
			ok = false
		}
	}()
	fn(ex)
	normalReturn = true
	return true
}

func (s *Server) logDebug(format string, args ...any) {
	if s.t != nil {
		s.t.Logf(format, args...)
	}
}

func (s *Server) reportError(format string, args ...any) {
	if s.t != nil {
		s.t.Errorf(format, args...)
		return
	}
	s.mu.Lock()
	l := s.errorLog
	s.mu.Unlock()
	if l != nil {
		l.Printf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}
