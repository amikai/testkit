package explore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/wiretest"
)

// TransferInfo describes one non-empty Read or Write call on a wrapped [*Conn].
type TransferInfo struct {
	// Site is the default stream fault site identifier for this direction.
	Site string
	// Dir is DirInbound for Read calls or DirOutbound for Write calls.
	Dir wiretest.Direction
	// At is the 1-based non-empty transfer count in Dir on this Conn (distinct
	// from the iteration-wide Plan occurrence count when multiple Conns share a
	// site or when WithTransferFilter skips calls).
	At uint64
	// Data is a copy of the write payload for DirOutbound, or nil for DirInbound.
	Data []byte
	// BufLen is the length in bytes of the caller's Read or Write slice.
	BufLen int
	// LocalAddr is the wrapped connection's local network address.
	LocalAddr net.Addr
	// RemoteAddr is the wrapped connection's remote network address.
	RemoteAddr net.Addr
}

type transferFaultKind uint8

const (
	transferReset transferFaultKind = iota + 1
	transferClose
	transferDropSilent
	transferPartialReset
	transferStall
	transferFail
	transferCustom
)

// TransferFault defines a named per-Read or per-Write stream fault candidate
// for [T.WrapConn] and [WithDialStreamOptions].
type TransferFault struct {
	name   string
	kind   transferFaultKind
	n      int
	err    error
	custom func(c net.Conn, buf []byte, dir wiretest.Direction) (int, error)
}

// TransferReset aborts the connection with TCP RST and fails the transfer with
// [syscall.ECONNRESET] (token: "reset").
func TransferReset() TransferFault {
	return TransferFault{
		name: "reset",
		kind: transferReset,
	}
}

// TransferClose closes the connection cleanly and fails the transfer with
// [net.ErrClosed] (token: "close").
func TransferClose() TransferFault {
	return TransferFault{
		name: "close",
		kind: transferClose,
	}
}

// TransferDropSilent discards the transfer payload while leaving the connection
// open (token: "drop-silent").
func TransferDropSilent() TransferFault {
	return TransferFault{
		name: "drop-silent",
		kind: transferDropSilent,
	}
}

// TransferPartialReset transfers at most maxBytes of the buffer, then aborts
// the connection with TCP RST (token: "partial-reset:<n>"). For inbound Read
// faults with maxBytes > 0, if the underlying Read returns 0 bytes (for
// example, on a clean peer [io.EOF] or idle deadline), the fault is not
// committed and the underlying result is returned without resetting the
// connection; if bytes are read alongside [io.EOF], the connection is reset and
// [syscall.ECONNRESET] is returned. It panics if maxBytes < 0.
func TransferPartialReset(maxBytes int) TransferFault {
	if maxBytes < 0 {
		panic("explore: negative TransferPartialReset maxBytes")
	}
	return TransferFault{
		name: fmt.Sprintf("partial-reset:%d", maxBytes),
		kind: transferPartialReset,
		n:    maxBytes,
	}
}

// TransferStall blocks the selected transfer until the connection closes, a
// deadline set on the wrapped [*Conn] expires, or the iteration context
// cancels (token: "stall"). Set read or write deadlines through the [*Conn]
// returned by [T.WrapConn] or [T.WrapDialContext]; deadlines set directly on
// the underlying [net.Conn] before wrapping are not observed.
func TransferStall() TransferFault {
	return TransferFault{
		name: "stall",
		kind: transferStall,
	}
}

// TransferFail returns err directly from the transfer without writing or
// reading the underlying connection (token: "err:<name>"). It panics if name is
// empty or err is nil.
func TransferFail(name string, err error) TransferFault {
	if name == "" {
		panic("explore: empty TransferFail name")
	}
	if err == nil {
		panic("explore: nil TransferFail error")
	}
	tok := "err:" + name
	_ = validateCandidateActions([]string{tok})
	return TransferFault{
		name: tok,
		kind: transferFail,
		err:  err,
	}
}

// TransferCustom defines a custom named per-transfer stream fault candidate.
// It panics if name is empty or "pass", or if fn is nil.
func TransferCustom(
	name string,
	fn func(c net.Conn, buf []byte, dir wiretest.Direction) (int, error),
) TransferFault {
	if fn == nil {
		panic("explore: nil TransferCustom callback")
	}
	_ = validateCandidateActions([]string{name})
	return TransferFault{
		name:   name,
		kind:   transferCustom,
		custom: fn,
	}
}

type streamConfig struct {
	writeFaults []TransferFault
	writeNames  []string
	writeByName map[string]TransferFault
	readFaults  []TransferFault
	readNames   []string
	readByName  map[string]TransferFault
	filter      func(TransferInfo) bool
	classify    func(TransferInfo) (string, bool)
}

func newStreamConfig(opts []StreamOption) *streamConfig {
	cfg := &streamConfig{
		writeFaults: []TransferFault{TransferReset()},
	}
	for _, opt := range opts {
		if opt.apply != nil {
			opt.apply(cfg)
		}
	}
	if len(cfg.writeFaults) > 0 {
		names := make([]string, len(cfg.writeFaults))
		byName := make(map[string]TransferFault, len(cfg.writeFaults))
		for i, f := range cfg.writeFaults {
			if f.kind == 0 {
				panic("explore: zero-value TransferFault in WithWriteFaults")
			}
			names[i] = f.name
			byName[f.name] = f
		}
		cfg.writeNames = validateCandidateActions(names)
		cfg.writeByName = byName
	}
	if len(cfg.readFaults) > 0 {
		names := make([]string, len(cfg.readFaults))
		byName := make(map[string]TransferFault, len(cfg.readFaults))
		for i, f := range cfg.readFaults {
			if f.kind == 0 {
				panic("explore: zero-value TransferFault in WithReadFaults")
			}
			names[i] = f.name
			byName[f.name] = f
		}
		cfg.readNames = validateCandidateActions(names)
		cfg.readByName = byName
	}
	return cfg
}

// StreamOption configures [T.WrapConn] and [WithDialStreamOptions].
type StreamOption struct {
	apply func(*streamConfig)
}

// WithWriteFaults sets outbound Write fault candidates (default:
// [TransferReset]). Passing zero arguments disables Write fault interception.
func WithWriteFaults(faults ...TransferFault) StreamOption {
	cloned := slices.Clone(faults)
	return StreamOption{apply: func(c *streamConfig) { c.writeFaults = cloned }}
}

// WithReadFaults enables inbound Read fault interception (default: disabled).
// Passing zero arguments disables Read fault interception. Read fault sites
// default to "<site>:read" without renaming the Write site ("<site>").
func WithReadFaults(faults ...TransferFault) StreamOption {
	cloned := slices.Clone(faults)
	return StreamOption{apply: func(c *streamConfig) { c.readFaults = cloned }}
}

// WithTransferFilter restricts stream fault exploration to transfers matching pred.
func WithTransferFilter(pred func(TransferInfo) bool) StreamOption {
	return StreamOption{apply: func(c *streamConfig) { c.filter = pred }}
}

// WithTransferSite overrides the fault site key for a stream transfer.
// Returning ok=false or an empty site skips fault exploration for that call.
// It panics if classify is nil.
func WithTransferSite(classify func(TransferInfo) (site string, ok bool)) StreamOption {
	if classify == nil {
		panic("explore: nil WithTransferSite classifier")
	}
	return StreamOption{apply: func(c *streamConfig) { c.classify = classify }}
}

// Conn wraps a [net.Conn] to evaluate systematic fault points on Read and Write
// calls. Unlike [*wiretest.FaultConn], Conn does not expose manual fault
// controls; it forwards standard [net.Conn] and TCP socket-option methods and
// implements NetConn for unwrapping.
type Conn struct {
	x         *T
	raw       net.Conn
	cfg       *streamConfig
	writeSite string
	readSite  string
	writeAt   atomic.Uint64
	readAt    atomic.Uint64

	mu            lock.Mutex
	closed        bool
	readClosed    bool
	writeClosed   bool
	closedCh      chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
	deadlineWake  chan struct{}
}

var _ net.Conn = (*Conn)(nil)

func streamReadSite(site string) string {
	return site + ":read"
}

func dialConnSite(site string) string {
	return site + ":conn"
}

// WriteStep builds a [Step] targeting the at-th outbound Write on a connection
// wrapped directly with [T.WrapConn] under site. For connections wrapped via
// [T.WrapDialContext] with [WithDialStreamOptions], use [DialWriteStep]. It
// panics if site is empty, at is 0, or fault is a zero-value [TransferFault].
func WriteStep(site string, at uint64, fault TransferFault) Step {
	if site == "" {
		panic("explore: empty site in WriteStep")
	}
	if at == 0 {
		panic("explore: zero occurrence count in WriteStep")
	}
	if fault.kind == 0 {
		panic("explore: zero-value TransferFault in WriteStep")
	}
	return Step{
		Site:   site,
		At:     at,
		Action: fault.name,
	}
}

// ReadStep builds a [Step] targeting the at-th inbound Read on a connection
// wrapped directly with [T.WrapConn] under site ("<site>:read"). For
// connections wrapped via [T.WrapDialContext] with [WithDialStreamOptions],
// use [DialReadStep]. It panics if site is empty, at is 0, or fault is a
// zero-value [TransferFault].
func ReadStep(site string, at uint64, fault TransferFault) Step {
	if site == "" {
		panic("explore: empty site in ReadStep")
	}
	if at == 0 {
		panic("explore: zero occurrence count in ReadStep")
	}
	if fault.kind == 0 {
		panic("explore: zero-value TransferFault in ReadStep")
	}
	return Step{
		Site:   streamReadSite(site),
		At:     at,
		Action: fault.name,
	}
}

// DialStep builds a [Step] targeting the at-th dial attempt on a dialer
// wrapped with [T.WrapDialContext] under site. It panics if site is empty,
// at is 0, or fault is a zero-value [DialFault].
func DialStep(site string, at uint64, fault DialFault) Step {
	if site == "" {
		panic("explore: empty site in DialStep")
	}
	if at == 0 {
		panic("explore: zero occurrence count in DialStep")
	}
	if fault.errFn == nil {
		panic("explore: zero-value DialFault in DialStep")
	}
	return Step{
		Site:   site,
		At:     at,
		Action: fault.name,
	}
}

// DialWriteStep builds a [Step] targeting the at-th outbound Write on a stream
// connection wrapped via [T.WrapDialContext] with [WithDialStreamOptions] under
// site ("<site>:conn"). It panics if site is empty, at is 0, or fault is a
// zero-value [TransferFault].
func DialWriteStep(site string, at uint64, fault TransferFault) Step {
	if site == "" {
		panic("explore: empty site in DialWriteStep")
	}
	if at == 0 {
		panic("explore: zero occurrence count in DialWriteStep")
	}
	if fault.kind == 0 {
		panic("explore: zero-value TransferFault in DialWriteStep")
	}
	return Step{
		Site:   dialConnSite(site),
		At:     at,
		Action: fault.name,
	}
}

// DialReadStep builds a [Step] targeting the at-th inbound Read on a stream
// connection wrapped via [T.WrapDialContext] with [WithDialStreamOptions] under
// site ("<site>:conn:read"). It panics if site is empty, at is 0, or fault is a
// zero-value [TransferFault].
func DialReadStep(site string, at uint64, fault TransferFault) Step {
	if site == "" {
		panic("explore: empty site in DialReadStep")
	}
	if at == 0 {
		panic("explore: zero occurrence count in DialReadStep")
	}
	if fault.kind == 0 {
		panic("explore: zero-value TransferFault in DialReadStep")
	}
	return Step{
		Site:   streamReadSite(dialConnSite(site)),
		At:     at,
		Action: fault.name,
	}
}

// WrapConn wraps c so non-empty Write (and optional Read) calls act as
// systematic fault points under site (with Read faults under "<site>:read"
// unless overridden by [WithTransferSite]). Unlike [wiretest.WrapConn], which
// attaches manual or seeded fault controls to a connection, WrapConn only
// evaluates exploration fault points and forwards standard [net.Conn] and TCP
// socket-option methods. Set read or write deadlines on the returned [*Conn]
// so [TransferStall] can observe them.
func (x *T) WrapConn(c net.Conn, site string, opts ...StreamOption) *Conn {
	if c == nil {
		panic("explore: nil net.Conn in WrapConn")
	}
	if site == "" {
		panic("explore: empty site in WrapConn")
	}
	cfg := newStreamConfig(opts)
	return &Conn{
		x:            x,
		raw:          c,
		cfg:          cfg,
		writeSite:    site,
		readSite:     streamReadSite(site),
		closedCh:     make(chan struct{}),
		deadlineWake: make(chan struct{}),
	}
}

// NetConn returns the underlying [net.Conn] wrapped by c.
func (c *Conn) NetConn() net.Conn {
	return c.raw
}

func (c *Conn) isDirClosed(isRead bool) bool {
	c.mu.Lock()
	closed := c.closed || (isRead && c.readClosed) || (!isRead && c.writeClosed)
	c.mu.Unlock()
	return closed
}

// Read reads from the underlying connection, evaluating configured inbound
// stream fault points on non-empty buffers.
func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 || len(c.cfg.readNames) == 0 || c.isDirClosed(true) {
		return c.raw.Read(b)
	}
	return c.transfer(true, b)
}

// Write writes to the underlying connection, evaluating configured outbound
// stream fault points on non-empty buffers.
func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 || len(c.cfg.writeNames) == 0 || c.isDirClosed(false) {
		return c.raw.Write(p)
	}
	return c.transfer(false, p)
}

func (c *Conn) transfer(isRead bool, buf []byte) (int, error) {
	var (
		dir    wiretest.Direction
		site   string
		at     uint64
		names  []string
		byName map[string]TransferFault
		data   []byte
	)
	if isRead {
		dir = wiretest.DirInbound
		site = c.readSite
		at = c.readAt.Add(1)
		names = c.cfg.readNames
		byName = c.cfg.readByName
	} else {
		dir = wiretest.DirOutbound
		site = c.writeSite
		at = c.writeAt.Add(1)
		names = c.cfg.writeNames
		byName = c.cfg.writeByName
		data = bytes.Clone(buf)
	}

	info := TransferInfo{
		Site:       site,
		Dir:        dir,
		At:         at,
		Data:       data,
		BufLen:     len(buf),
		LocalAddr:  c.raw.LocalAddr(),
		RemoteAddr: c.raw.RemoteAddr(),
	}
	if c.cfg.filter != nil && !c.cfg.filter(info) {
		return c.rawIO(isRead, buf)
	}
	if c.cfg.classify != nil {
		var ok bool
		site, ok = c.cfg.classify(info)
		if !ok || site == "" {
			return c.rawIO(isRead, buf)
		}
	}

	var deferPred func(string) bool
	if isRead {
		deferPred = func(act string) bool {
			f := byName[act]
			return f.kind == transferDropSilent || (f.kind == transferPartialReset && f.n > 0)
		}
	}
	act, commit := c.x.evalPoint(site, wiretestPkgPath, names, deferPred)
	if act == "" {
		return c.rawIO(isRead, buf)
	}
	return c.applyFault(byName[act], isRead, dir, buf, commit)
}

func (c *Conn) rawIO(isRead bool, buf []byte) (int, error) {
	if isRead {
		return c.raw.Read(buf)
	}
	return c.raw.Write(buf)
}

func (c *Conn) applyFault(f TransferFault, isRead bool, dir wiretest.Direction, buf []byte, commit func(bool)) (int, error) {
	switch f.kind {
	case transferReset:
		c.resetRaw()
		return 0, c.opErr(isRead, syscall.ECONNRESET)

	case transferClose:
		_ = c.Close()
		return 0, c.opErr(isRead, net.ErrClosed)

	case transferDropSilent:
		if !isRead {
			return len(buf), nil
		}
		committed := false
		if commit != nil {
			defer func() {
				if !committed {
					commit(false)
				}
			}()
		}
		n, err := c.raw.Read(buf)
		if n == 0 {
			if commit != nil {
				committed = true
				commit(false)
			}
			return 0, err
		}
		if commit != nil {
			committed = true
			commit(true)
		}
		if err != nil {
			return 0, err
		}
		return c.raw.Read(buf)

	case transferPartialReset:
		if !isRead || f.n == 0 {
			var n int
			var ioErr error
			if f.n > 0 {
				n, ioErr = c.raw.Write(buf[:min(f.n, len(buf))])
			}
			c.resetRaw()
			if ioErr != nil {
				return n, ioErr
			}
			return n, c.opErr(isRead, syscall.ECONNRESET)
		}
		committed := false
		if commit != nil {
			defer func() {
				if !committed {
					commit(false)
				}
			}()
		}
		n, ioErr := c.raw.Read(buf[:min(f.n, len(buf))])
		if n == 0 {
			if commit != nil {
				committed = true
				commit(false)
			}
			return 0, ioErr
		}
		if commit != nil {
			committed = true
			commit(true)
		}
		c.resetRaw()
		if ioErr != nil && !errors.Is(ioErr, io.EOF) {
			return n, ioErr
		}
		return n, c.opErr(isRead, syscall.ECONNRESET)

	case transferStall:
		return 0, c.waitStall(isRead)

	case transferFail:
		return 0, f.err

	case transferCustom:
		return f.custom(c.raw, buf, dir)

	default:
		panic(fmt.Sprintf("explore: invalid TransferFault kind %d", uint8(f.kind)))
	}
}

func (c *Conn) resetRaw() {
	c.markClosed()
	if r, ok := c.raw.(interface{ Reset() error }); ok {
		if err := r.Reset(); err == nil || !errors.Is(err, errors.ErrUnsupported) {
			return
		}
	}
	if l, ok := c.raw.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
	_ = c.raw.Close()
}

func (c *Conn) markClosed() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.mu.Unlock()
}

func (c *Conn) waitStall(isRead bool) error {
	for {
		c.mu.Lock()
		if c.closed || (isRead && c.readClosed) || (!isRead && c.writeClosed) {
			c.mu.Unlock()
			return c.opErr(isRead, net.ErrClosed)
		}
		dl := c.writeDeadline
		if isRead {
			dl = c.readDeadline
		}
		wake := c.deadlineWake
		c.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return c.opErr(isRead, os.ErrDeadlineExceeded)
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		select {
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return c.opErr(isRead, net.ErrClosed)
		case <-c.x.Context().Done():
			if timer != nil {
				timer.Stop()
			}
			return c.x.Context().Err()
		case <-timerC:
			return c.opErr(isRead, os.ErrDeadlineExceeded)
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *Conn) opErr(isRead bool, err error) error {
	op := "write"
	if isRead {
		op = "read"
	}
	netName := "tcp"
	if a := c.raw.RemoteAddr(); a != nil && a.Network() != "" {
		netName = a.Network()
	}
	return &net.OpError{
		Op:     op,
		Net:    netName,
		Source: c.raw.LocalAddr(),
		Addr:   c.raw.RemoteAddr(),
		Err:    err,
	}
}

// Close closes the underlying connection and unblocks any stalled transfers.
func (c *Conn) Close() error {
	c.markClosed()
	return c.raw.Close()
}

// CloseRead forwards CloseRead to the underlying connection when supported,
// unblocks any stalled reads, or returns [errors.ErrUnsupported].
func (c *Conn) CloseRead() error {
	if cr, ok := c.raw.(interface{ CloseRead() error }); ok {
		err := cr.CloseRead()
		if err == nil {
			c.mu.Lock()
			c.readClosed = true
			c.notifyWaitersLocked()
			c.mu.Unlock()
		}
		return err
	}
	return errors.ErrUnsupported
}

// CloseWrite forwards CloseWrite to the underlying connection when supported,
// unblocks any stalled writes, or returns [errors.ErrUnsupported].
func (c *Conn) CloseWrite() error {
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		err := cw.CloseWrite()
		if err == nil {
			c.mu.Lock()
			c.writeClosed = true
			c.notifyWaitersLocked()
			c.mu.Unlock()
		}
		return err
	}
	return errors.ErrUnsupported
}

// SetLinger forwards SetLinger to the underlying connection when supported, or
// returns [errors.ErrUnsupported].
func (c *Conn) SetLinger(sec int) error {
	if l, ok := c.raw.(interface{ SetLinger(int) error }); ok {
		return l.SetLinger(sec)
	}
	return errors.ErrUnsupported
}

// SetKeepAlive forwards SetKeepAlive to the underlying connection when
// supported, or returns [errors.ErrUnsupported].
func (c *Conn) SetKeepAlive(keepalive bool) error {
	if ka, ok := c.raw.(interface{ SetKeepAlive(bool) error }); ok {
		return ka.SetKeepAlive(keepalive)
	}
	return errors.ErrUnsupported
}

// SetKeepAlivePeriod forwards SetKeepAlivePeriod to the underlying connection
// when supported, or returns [errors.ErrUnsupported].
func (c *Conn) SetKeepAlivePeriod(d time.Duration) error {
	if ka, ok := c.raw.(interface{ SetKeepAlivePeriod(time.Duration) error }); ok {
		return ka.SetKeepAlivePeriod(d)
	}
	return errors.ErrUnsupported
}

// SetKeepAliveConfig forwards SetKeepAliveConfig to the underlying connection
// when supported, or returns [errors.ErrUnsupported].
func (c *Conn) SetKeepAliveConfig(cfg net.KeepAliveConfig) error {
	if ka, ok := c.raw.(interface {
		SetKeepAliveConfig(net.KeepAliveConfig) error
	}); ok {
		return ka.SetKeepAliveConfig(cfg)
	}
	return errors.ErrUnsupported
}

// LocalAddr returns the underlying connection's local address.
func (c *Conn) LocalAddr() net.Addr {
	return c.raw.LocalAddr()
}

// RemoteAddr returns the underlying connection's remote address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.raw.RemoteAddr()
}

// SetDeadline sets both read and write deadlines on the underlying connection.
func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.raw.SetDeadline(t); err != nil {
		return err
	}
	c.updateDeadline(true, true, t)
	return nil
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *Conn) SetReadDeadline(t time.Time) error {
	if err := c.raw.SetReadDeadline(t); err != nil {
		return err
	}
	c.updateDeadline(true, false, t)
	return nil
}

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if err := c.raw.SetWriteDeadline(t); err != nil {
		return err
	}
	c.updateDeadline(false, true, t)
	return nil
}

func (c *Conn) updateDeadline(read, write bool, t time.Time) {
	c.mu.Lock()
	if read {
		c.readDeadline = t
	}
	if write {
		c.writeDeadline = t
	}
	c.notifyWaitersLocked()
	c.mu.Unlock()
}

func (c *Conn) notifyWaitersLocked() {
	old := c.deadlineWake
	c.deadlineWake = make(chan struct{})
	close(old)
}

// DialFunc matches [net.Dialer.DialContext], [wiretest.Net.DialContext], and
// [wiretest.Host.DialContext].
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DialInfo describes one intercepted client dial attempt in [T.WrapDialContext].
type DialInfo struct {
	// Site is the default dial fault site identifier passed to T.WrapDialContext,
	// or the classified site returned by WithDialSite when evaluated in
	// WithDialFilter and DialFault callbacks.
	Site string
	// At is the 1-based dial attempt count on this wrapped DialFunc.
	At uint64
	// Network is the network string passed to DialFunc (for example, "tcp").
	Network string
	// Address is the destination address passed to DialFunc.
	Address string
}

// DialFault defines a named client dial failure candidate for [T.WrapDialContext].
type DialFault struct {
	name  string
	errFn func(ctx context.Context, info DialInfo) error
}

type dialStringAddr struct {
	network string
	address string
}

func (a dialStringAddr) Network() string { return a.network }
func (a dialStringAddr) String() string  { return a.address }

type dialTimeoutError struct{}

func (dialTimeoutError) Error() string   { return "i/o timeout" }
func (dialTimeoutError) Timeout() bool   { return true }
func (dialTimeoutError) Temporary() bool { return true }
func (dialTimeoutError) Is(target error) bool {
	return target == context.DeadlineExceeded || target == os.ErrDeadlineExceeded
}

// DialRefused fails the dial attempt with [syscall.ECONNREFUSED] wrapped in
// [*net.OpError] (token: "refused").
func DialRefused() DialFault {
	return DialFault{
		name: "refused",
		errFn: func(_ context.Context, info DialInfo) error {
			return &net.OpError{
				Op:   "dial",
				Net:  info.Network,
				Addr: dialStringAddr{network: info.Network, address: info.Address},
				Err:  syscall.ECONNREFUSED,
			}
		},
	}
}

// DialTimeout fails the dial attempt immediately with a timeout [*net.OpError]
// matching [net.Error.Timeout], [context.DeadlineExceeded], and
// [os.ErrDeadlineExceeded] without advancing the clock (token: "timeout").
func DialTimeout() DialFault {
	return DialFault{
		name: "timeout",
		errFn: func(_ context.Context, info DialInfo) error {
			return &net.OpError{
				Op:   "dial",
				Net:  info.Network,
				Addr: dialStringAddr{network: info.Network, address: info.Address},
				Err:  dialTimeoutError{},
			}
		},
	}
}

// DialCustom defines a custom named client dial failure candidate. It panics if
// name is empty or "pass", or if errFn is nil.
func DialCustom(name string, errFn func(ctx context.Context, info DialInfo) error) DialFault {
	if errFn == nil {
		panic("explore: nil DialCustom callback")
	}
	_ = validateCandidateActions([]string{name})
	return DialFault{name: name, errFn: errFn}
}

type dialConfig struct {
	faults        []DialFault
	names         []string
	byName        map[string]func(context.Context, DialInfo) error
	filter        func(DialInfo) bool
	classify      func(DialInfo) (string, bool)
	hasStreamOpts bool
	streamOpts    []StreamOption
}

func newDialConfig(opts []DialOption) *dialConfig {
	cfg := &dialConfig{
		faults: []DialFault{DialRefused()},
	}
	for _, opt := range opts {
		if opt.apply != nil {
			opt.apply(cfg)
		}
	}
	if len(cfg.faults) > 0 {
		names := make([]string, len(cfg.faults))
		byName := make(map[string]func(context.Context, DialInfo) error, len(cfg.faults))
		for i, f := range cfg.faults {
			if f.errFn == nil {
				panic("explore: DialFault has nil callback")
			}
			names[i] = f.name
			byName[f.name] = f.errFn
		}
		cfg.names = validateCandidateActions(names)
		cfg.byName = byName
	}
	if cfg.hasStreamOpts {
		_ = newStreamConfig(cfg.streamOpts)
	}
	return cfg
}

// DialOption configures [T.WrapDialContext].
type DialOption struct {
	apply func(*dialConfig)
}

// WithDialFaults sets candidate client dial faults (default: [DialRefused]).
// Passing zero arguments disables dial fault injection while leaving
// [WithDialStreamOptions] active.
func WithDialFaults(faults ...DialFault) DialOption {
	cloned := slices.Clone(faults)
	return DialOption{apply: func(c *dialConfig) { c.faults = cloned }}
}

// WithDialFilter restricts client dial fault exploration to attempts matching
// pred. When [WithDialSite] is also configured, pred sees the classified
// DialInfo.Site. Dials rejected by pred skip dial fault injection but still
// wrap the resulting stream connection when [WithDialStreamOptions] is active.
func WithDialFilter(pred func(DialInfo) bool) DialOption {
	return DialOption{apply: func(c *dialConfig) { c.filter = pred }}
}

// WithDialSite classifies a dial attempt for the full connection lifecycle.
// It runs once per dial before [WithDialFilter] and dial-fault checks, even
// when dial faults are disabled via zero-argument [WithDialFaults](), unless
// ctx is already canceled on entry (in which case [T.WrapDialContext] returns
// (nil, ctx.Err()) immediately without calling classify). Returning ok=false
// or an empty site skips both dial fault injection and [WithDialStreamOptions]
// wrapping, returning the dialed connection unwrapped. Otherwise the returned
// site updates DialInfo.Site for [WithDialFilter] and dial faults, and
// propagates "<dialSite>:conn" as the default stream site to
// [WithDialStreamOptions] (still overridable via [WithTransferSite]). It panics
// if classify is nil.
func WithDialSite(classify func(DialInfo) (site string, ok bool)) DialOption {
	if classify == nil {
		panic("explore: nil WithDialSite classifier")
	}
	return DialOption{apply: func(c *dialConfig) { c.classify = classify }}
}

// WithDialStreamOptions wraps successfully dialed stream [net.Conn] connections
// using [T.WrapConn] under "<dialSite>:conn" (where dialSite is the site
// returned by [WithDialSite], or the site passed to [T.WrapDialContext]) with
// opts. Calling WithDialStreamOptions multiple times appends opts in order.
// Connections implementing [net.PacketConn] (such as UDP sockets) are returned
// unwrapped.
func WithDialStreamOptions(opts ...StreamOption) DialOption {
	cloned := slices.Clone(opts)
	return DialOption{apply: func(c *dialConfig) {
		c.hasStreamOpts = true
		c.streamOpts = append(c.streamOpts, cloned...)
	}}
}

// WrapDialContext wraps dial to explore client dial failures under site and
// optionally wrap dialed stream connections when [WithDialStreamOptions] is
// passed (using "<dialSite>:conn" for Write faults and "<dialSite>:conn:read"
// for Read faults unless overridden by [WithTransferSite]). If ctx is already
// canceled on entry, the returned [DialFunc] returns (nil, ctx.Err())
// immediately without invoking [WithDialSite], [WithDialFilter], dial fault
// points, or dial. If dial returns a non-nil error alongside a non-nil
// connection, WrapDialContext returns (nil, err). It panics if dial is nil or
// site is empty.
func (x *T) WrapDialContext(dial DialFunc, site string, opts ...DialOption) DialFunc {
	if dial == nil {
		panic("explore: nil DialFunc in WrapDialContext")
	}
	if site == "" {
		panic("explore: empty site in WrapDialContext")
	}
	cfg := newDialConfig(opts)
	var dialAt atomic.Uint64

	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		at := dialAt.Add(1)
		info := DialInfo{
			Site:    site,
			At:      at,
			Network: network,
			Address: address,
		}
		dialSite := site
		if cfg.classify != nil {
			var ok bool
			dialSite, ok = cfg.classify(info)
			if !ok || dialSite == "" {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return conn, nil
			}
			info.Site = dialSite
		}
		if len(cfg.names) > 0 && (cfg.filter == nil || cfg.filter(info)) {
			if act := x.point(dialSite, wiretestPkgPath, cfg.names...); act != "" {
				err := cfg.byName[act](ctx, info)
				if err == nil {
					panic(fmt.Sprintf("explore: DialFault %q returned nil error", act))
				}
				return nil, err
			}
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if cfg.hasStreamOpts {
			if _, isPacket := conn.(net.PacketConn); !isPacket {
				return x.WrapConn(conn, dialConnSite(dialSite), cfg.streamOpts...), nil
			}
		}
		return conn, nil
	}
}
