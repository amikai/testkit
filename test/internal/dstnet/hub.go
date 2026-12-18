// Package dstnet provides deterministic in-memory packet and stream virtual
// networks backed by bubble-local channels and timers for testing/synctest.
package dstnet

import (
	"container/heap"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultQueueCap is the per-endpoint receive queue capacity when
// LinkConfig.QueueCap is zero.
const DefaultQueueCap = 128

const firstEphemeralPort = 40000

var (
	_ net.PacketConn = (*PacketEndpoint)(nil)
	_ net.Conn       = (*PacketEndpoint)(nil)
)

// LinkConfig configures deterministic latency, reordering, loss, duplication,
// truncation, and bit-level corruption on a PacketHub.
type LinkConfig struct {
	MinDelay     time.Duration
	MaxDelay     time.Duration
	DropRate     float64
	DupRate      float64
	TruncateRate float64
	CorruptRate  float64
	MaxTruncate  int
	QueueCap     int
}

func validateLinkConfig(cfg LinkConfig) {
	if cfg.MinDelay < 0 {
		panic("dstnet: negative MinDelay")
	}
	if cfg.MaxDelay < 0 {
		panic("dstnet: negative MaxDelay")
	}
	if cfg.MaxDelay > 0 && cfg.MaxDelay < cfg.MinDelay {
		panic("dstnet: MaxDelay < MinDelay")
	}
	checkRate("DropRate", cfg.DropRate)
	checkRate("DupRate", cfg.DupRate)
	checkRate("TruncateRate", cfg.TruncateRate)
	checkRate("CorruptRate", cfg.CorruptRate)
	if cfg.MaxTruncate < 0 {
		panic("dstnet: negative MaxTruncate")
	}
	if cfg.QueueCap < 0 {
		panic("dstnet: negative QueueCap")
	}
}

func checkRate(name string, r float64) {
	if math.IsNaN(r) || r < 0 || r > 1 {
		panic(fmt.Sprintf("dstnet: %s must be in [0, 1]", name))
	}
}

// PacketStats summarizes packet routing and fault events observed on a PacketHub.
type PacketStats struct {
	Sent         uint64
	Delivered    uint64
	Partitioned  uint64
	Dropped      uint64
	QueueDropped uint64
	Duplicated   uint64
	Reordered    uint64
	Truncated    uint64
	Corrupted    uint64
}

type linkKey struct {
	from netip.AddrPort
	to   netip.AddrPort
}

type datagram struct {
	data []byte
	from *net.UDPAddr
}

type inFlightPacket struct {
	deliverAt time.Time
	seq       uint64
	link      linkKey
	linkSeq   uint64
	isDup     bool
	fromAP    netip.AddrPort
	from      *net.UDPAddr
	to        netip.AddrPort
	data      []byte
}

type packetHeap []inFlightPacket

func (h packetHeap) Len() int { return len(h) }

func (h packetHeap) Less(i, j int) bool {
	if !h[i].deliverAt.Equal(h[j].deliverAt) {
		return h[i].deliverAt.Before(h[j].deliverAt)
	}
	return h[i].seq < h[j].seq
}

func (h packetHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *packetHeap) Push(x any) {
	*h = append(*h, x.(inFlightPacket))
}

func (h *packetHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = inFlightPacket{}
	*h = old[:n-1]
	return item
}

// PacketHub is a deterministic multi-endpoint virtual UDP switch backed by
// bubble-local timers and channels. Construct PacketHub inside the
// testing/synctest bubble that drives it, and call Close when finished.
type PacketHub struct {
	mu            sync.Mutex
	seed          uint64
	cfg           LinkConfig
	closed        bool
	closedCh      chan struct{}
	schedWake     chan struct{}
	wg            sync.WaitGroup
	nextEphemPort int

	endpoints  map[netip.AddrPort]*PacketEndpoint
	partitions map[linkKey]bool
	linkRNGs   map[linkKey]*rand.Rand
	linkSeq    map[linkKey]uint64
	maxDeliv   map[linkKey]uint64
	enqueueSeq uint64
	inflight   packetHeap
	stats      PacketStats
}

// NewPacketHub creates a deterministic virtual UDP switch seeded by seed with
// initial link configuration cfg. Call NewPacketHub inside a testing/synctest
// bubble.
func NewPacketHub(seed uint64, cfg LinkConfig) *PacketHub {
	validateLinkConfig(cfg)
	h := &PacketHub{
		seed:          seed,
		cfg:           cfg,
		closedCh:      make(chan struct{}),
		schedWake:     make(chan struct{}),
		nextEphemPort: firstEphemeralPort,
		endpoints:     make(map[netip.AddrPort]*PacketEndpoint),
		partitions:    make(map[linkKey]bool),
		linkRNGs:      make(map[linkKey]*rand.Rand),
		linkSeq:       make(map[linkKey]uint64),
		maxDeliv:      make(map[linkKey]uint64),
	}
	h.wg.Add(1)
	go h.runScheduler()
	return h
}

// SetConfig dynamically updates the active link fault parameters for future
// WriteTo calls.
func (h *PacketHub) SetConfig(cfg LinkConfig) {
	validateLinkConfig(cfg)
	h.mu.Lock()
	h.cfg = cfg
	h.mu.Unlock()
}

// Config returns the current LinkConfig.
func (h *PacketHub) Config() LinkConfig {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cfg
}

// SetPartition blocks or unblocks directed traffic from -> to without affecting
// the reverse path to -> from.
func (h *PacketHub) SetPartition(from, to net.Addr, blocked bool) {
	fromAP, ok1 := resolveLoopbackAddrPort(from)
	toAP, ok2 := resolveLoopbackAddrPort(to)
	if !ok1 || !ok2 {
		panic(fmt.Sprintf("dstnet: SetPartition requires valid UDP addresses, got (%v, %v)", from, to))
	}
	lk := linkKey{from: fromAP, to: toAP}
	h.mu.Lock()
	if blocked {
		h.partitions[lk] = true
	} else {
		delete(h.partitions, lk)
	}
	h.mu.Unlock()
}

// HealAll clears all active directional partitions.
func (h *PacketHub) HealAll() {
	h.mu.Lock()
	clear(h.partitions)
	h.mu.Unlock()
}

// Stats returns a snapshot of packet routing and fault counters.
func (h *PacketHub) Stats() PacketStats {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stats
}

// InFlight returns the number of datagrams currently in flight on the wire.
func (h *PacketHub) InFlight() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.inflight)
}

// Bind binds an unconnected UDP endpoint at 127.0.0.1:<port>. Passing port 0
// allocates a deterministic ephemeral port.
func (h *PacketHub) Bind(port int) *PacketEndpoint {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bindLocked(port, netip.AddrPort{}, false)
}

// Connect binds a UDP endpoint at 127.0.0.1:<localPort> with default peer
// 127.0.0.1:<remotePort>, supporting both net.Conn (Read/Write) and
// net.PacketConn (ReadFrom/WriteTo). Passing localPort 0 allocates a
// deterministic ephemeral port.
func (h *PacketHub) Connect(localPort, remotePort int) *PacketEndpoint {
	if remotePort <= 0 || remotePort > 65535 {
		panic(fmt.Sprintf("dstnet: invalid remotePort %d", remotePort))
	}
	remoteAP := loopbackAddrPort(remotePort)
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bindLocked(localPort, remoteAP, true)
}

func (h *PacketHub) bindLocked(port int, remoteAP netip.AddrPort, connected bool) *PacketEndpoint {
	if h.closed {
		panic("dstnet: Bind on closed PacketHub")
	}
	if port < 0 || port > 65535 {
		panic(fmt.Sprintf("dstnet: invalid port %d", port))
	}
	if port == 0 {
		port = h.allocEphemeralPortLocked()
	}
	ap := loopbackAddrPort(port)
	if existing, ok := h.endpoints[ap]; ok && !existing.closed {
		panic(fmt.Sprintf("dstnet: port %d already bound", port))
	}
	var remoteAddr *net.UDPAddr
	if connected {
		remoteAddr = udpAddrFromAddrPort(remoteAP)
	}
	ep := &PacketEndpoint{
		hub:        h,
		ap:         ap,
		localAddr:  udpAddrFromAddrPort(ap),
		remoteAP:   remoteAP,
		remoteAddr: remoteAddr,
		connected:  connected,
		closedCh:   make(chan struct{}),
		readable:   make(chan struct{}),
		readWake:   make(chan struct{}),
	}
	h.endpoints[ap] = ep
	return ep
}

func (h *PacketHub) allocEphemeralPortLocked() int {
	start := h.nextEphemPort
	for range 65535 - firstEphemeralPort + 1 {
		p := h.nextEphemPort
		h.nextEphemPort++
		if h.nextEphemPort > 65535 {
			h.nextEphemPort = firstEphemeralPort
		}
		ap := loopbackAddrPort(p)
		if existing, ok := h.endpoints[ap]; !ok || existing.closed {
			return p
		}
		if h.nextEphemPort == start {
			break
		}
	}
	panic("dstnet: ephemeral ports exhausted")
}

// Close shuts down the hub, cancels all pending in-flight datagrams, closes all
// bound endpoints (waking blocked readers with net.ErrClosed), and waits for
// the bubble-local scheduler goroutine to exit.
func (h *PacketHub) Close() error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		h.inflight = nil
		close(h.closedCh)
		for _, ep := range h.endpoints {
			ep.closeLocked()
		}
	}
	h.mu.Unlock()
	h.wg.Wait()
	return nil
}

func (h *PacketHub) runScheduler() {
	defer h.wg.Done()
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return
		}
		now := time.Now()
		h.flushDueLocked(now)
		if len(h.inflight) == 0 {
			wake := h.schedWake
			closedCh := h.closedCh
			h.mu.Unlock()
			select {
			case <-wake:
				continue
			case <-closedCh:
				return
			}
		}
		wait := h.inflight[0].deliverAt.Sub(now)
		wake := h.schedWake
		closedCh := h.closedCh
		h.mu.Unlock()

		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-wake:
			timer.Stop()
		case <-closedCh:
			timer.Stop()
			return
		}
	}
}

func (h *PacketHub) flushDueLocked(now time.Time) {
	for len(h.inflight) > 0 && !h.inflight[0].deliverAt.After(now) {
		pkt := heap.Pop(&h.inflight).(inFlightPacket)
		h.deliverLocked(pkt)
	}
}

func (h *PacketHub) deliverLocked(pkt inFlightPacket) {
	dst, ok := h.endpoints[pkt.to]
	if !ok || dst.closed {
		return
	}
	if dst.connected && dst.remoteAP != pkt.fromAP {
		return
	}
	qCap := h.cfg.QueueCap
	if qCap <= 0 {
		qCap = DefaultQueueCap
	}
	if len(dst.queue) >= qCap {
		h.stats.QueueDropped++
		h.stats.Dropped++
		return
	}
	if !pkt.isDup {
		if prevMax := h.maxDeliv[pkt.link]; pkt.linkSeq < prevMax {
			h.stats.Reordered++
		} else if pkt.linkSeq > prevMax {
			h.maxDeliv[pkt.link] = pkt.linkSeq
		}
	}
	dst.queue = append(dst.queue, datagram{
		data: pkt.data,
		from: pkt.from,
	})
	h.stats.Delivered++
	notifyChan(&dst.readable)
}

func (h *PacketHub) rngForLinkLocked(lk linkKey) *rand.Rand {
	if rng, ok := h.linkRNGs[lk]; ok {
		return rng
	}
	a4From := lk.from.Addr().As4()
	a4To := lk.to.Addr().As4()
	rawFrom := uint64(a4From[0])<<40 | uint64(a4From[1])<<32 | uint64(a4From[2])<<24 | uint64(a4From[3])<<16 | uint64(lk.from.Port())
	rawTo := uint64(a4To[0])<<40 | uint64(a4To[1])<<32 | uint64(a4To[2])<<24 | uint64(a4To[3])<<16 | uint64(lk.to.Port())
	s1 := splitMix64(h.seed ^ (rawFrom * 0x9e3779b97f4a7c15) ^ (rawTo << 1))
	s2 := splitMix64((h.seed + 0x9e3779b97f4a7c15) ^ (rawTo * 0xbf58476d1ce4e5b9) ^ (rawFrom << 1))
	rng := rand.New(rand.NewPCG(s1, s2))
	h.linkRNGs[lk] = rng
	return rng
}

func splitMix64(z uint64) uint64 {
	z += 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// PacketEndpoint is an in-memory UDP socket attached to a PacketHub,
// implementing both net.PacketConn and net.Conn.
type PacketEndpoint struct {
	hub           *PacketHub
	ap            netip.AddrPort
	localAddr     *net.UDPAddr
	remoteAP      netip.AddrPort
	remoteAddr    *net.UDPAddr
	connected     bool
	closed        bool
	closedCh      chan struct{}
	queue         []datagram
	readable      chan struct{}
	readWake      chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
}

func (e *PacketEndpoint) LocalAddr() net.Addr {
	return cloneUDPAddr(e.localAddr)
}

func (e *PacketEndpoint) RemoteAddr() net.Addr {
	if !e.connected {
		return nil
	}
	return cloneUDPAddr(e.remoteAddr)
}

func (e *PacketEndpoint) Read(b []byte) (int, error) {
	n, _, err := e.ReadFrom(b)
	return n, err
}

func (e *PacketEndpoint) Write(b []byte) (int, error) {
	if !e.connected {
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(e.localAddr),
			Err:    syscall.EDESTADDRREQ,
		}
	}
	return e.WriteTo(b, e.remoteAddr)
}

// TryReadFrom pops one already-delivered datagram from the endpoint's receive
// queue without blocking or consulting deadlines. It returns ok=false when the
// queue is empty or the endpoint is closed.
func (e *PacketEndpoint) TryReadFrom(p []byte) (n int, addr net.Addr, ok bool) {
	h := e.hub
	h.mu.Lock()
	if e.closed || h.closed || len(e.queue) == 0 {
		h.mu.Unlock()
		return 0, nil, false
	}
	msg := e.queue[0]
	e.queue[0] = datagram{}
	e.queue = e.queue[1:]
	if len(e.queue) == 0 {
		e.queue = nil
	}
	h.mu.Unlock()
	return copy(p, msg.data), cloneUDPAddr(msg.from), true
}

// ReadFrom receives the next delivered datagram into p.
func (e *PacketEndpoint) ReadFrom(p []byte) (int, net.Addr, error) {
	h := e.hub
	for {
		h.mu.Lock()
		if e.closed || h.closed {
			h.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		if !e.readDeadline.IsZero() && !time.Now().Before(e.readDeadline) {
			h.mu.Unlock()
			return 0, nil, os.ErrDeadlineExceeded
		}
		if len(e.queue) > 0 {
			msg := e.queue[0]
			e.queue[0] = datagram{}
			e.queue = e.queue[1:]
			if len(e.queue) == 0 {
				e.queue = nil
			}
			h.mu.Unlock()
			return copy(p, msg.data), cloneUDPAddr(msg.from), nil
		}
		dl := e.readDeadline
		readable := e.readable
		wake := e.readWake
		closedCh := e.closedCh
		h.mu.Unlock()

		if waitPacketDeadline(dl, closedCh, h.closedCh, readable, wake) {
			return 0, nil, net.ErrClosed
		}
	}
}

// WriteTo routes p toward addr across the PacketHub without blocking for flight
// delivery.
func (e *PacketEndpoint) WriteTo(p []byte, addr net.Addr) (int, error) {
	h := e.hub
	h.mu.Lock()
	if e.closed || h.closed {
		h.mu.Unlock()
		return 0, net.ErrClosed
	}
	now := time.Now()
	if !e.writeDeadline.IsZero() && !now.Before(e.writeDeadline) {
		h.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	dstAP, ok := resolveLoopbackAddrPort(addr)
	if !ok {
		h.mu.Unlock()
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(e.localAddr),
			Err:    errors.New("dstnet: invalid destination address"),
		}
	}

	h.stats.Sent++
	lk := linkKey{from: e.ap, to: dstAP}
	if h.partitions[lk] {
		h.stats.Partitioned++
		h.mu.Unlock()
		return len(p), nil
	}

	cfg := h.cfg
	rng := h.rngForLinkLocked(lk)

	if cfg.DropRate > 0 && rng.Float64() < cfg.DropRate {
		h.stats.Dropped++
		h.mu.Unlock()
		return len(p), nil
	}

	payload := make([]byte, len(p))
	copy(payload, p)

	if cfg.TruncateRate > 0 && len(payload) > 0 && rng.Float64() < cfg.TruncateRate {
		if len(payload) == 1 {
			payload = payload[:0]
		} else {
			maxKeep := len(payload) - 1
			if cfg.MaxTruncate > 0 && cfg.MaxTruncate < maxKeep {
				maxKeep = cfg.MaxTruncate
			}
			keep := 1 + rng.IntN(maxKeep)
			payload = payload[:keep]
		}
		h.stats.Truncated++
	}

	if cfg.CorruptRate > 0 && len(payload) > 0 && rng.Float64() < cfg.CorruptRate {
		byteIdx := rng.IntN(len(payload))
		bitIdx := uint(rng.IntN(8))
		payload[byteIdx] ^= byte(1 << bitIdx)
		h.stats.Corrupted++
	}

	minD := cfg.MinDelay
	maxD := max(cfg.MaxDelay, minD)
	delay := minD
	if span := maxD - minD; span > 0 {
		delay += time.Duration(rng.Int64N(int64(span) + 1))
	}

	h.linkSeq[lk]++
	lseq := h.linkSeq[lk]

	prevHead := time.Time{}
	hadHead := len(h.inflight) > 0
	if hadHead {
		prevHead = h.inflight[0].deliverAt
	}

	h.enqueueSeq++
	heap.Push(&h.inflight, inFlightPacket{
		deliverAt: now.Add(delay),
		seq:       h.enqueueSeq,
		link:      lk,
		linkSeq:   lseq,
		isDup:     false,
		fromAP:    e.ap,
		from:      cloneUDPAddr(e.localAddr),
		to:        dstAP,
		data:      payload,
	})

	if cfg.DupRate > 0 && rng.Float64() < cfg.DupRate {
		var extra time.Duration
		if maxD > 0 {
			extra = time.Duration(rng.Int64N(int64(maxD)) + 1)
		}
		dupCopy := make([]byte, len(payload))
		copy(dupCopy, payload)
		h.stats.Duplicated++
		h.enqueueSeq++
		heap.Push(&h.inflight, inFlightPacket{
			deliverAt: now.Add(delay + extra),
			seq:       h.enqueueSeq,
			link:      lk,
			linkSeq:   lseq,
			isDup:     true,
			fromAP:    e.ap,
			from:      cloneUDPAddr(e.localAddr),
			to:        dstAP,
			data:      dupCopy,
		})
	}

	h.flushDueLocked(now)
	if len(h.inflight) > 0 && (!hadHead || h.inflight[0].deliverAt.Before(prevHead)) {
		notifyChan(&h.schedWake)
	}
	h.mu.Unlock()
	return len(p), nil
}

// Close closes the endpoint, discards unread queued datagrams, and wakes any
// blocked ReadFrom/Read callers with net.ErrClosed.
func (e *PacketEndpoint) Close() error {
	h := e.hub
	h.mu.Lock()
	e.closeLocked()
	h.mu.Unlock()
	return nil
}

func (e *PacketEndpoint) closeLocked() {
	if !e.closed {
		e.closed = true
		e.queue = nil
		close(e.closedCh)
	}
}

func (e *PacketEndpoint) SetDeadline(t time.Time) error {
	h := e.hub
	h.mu.Lock()
	e.readDeadline = t
	e.writeDeadline = t
	notifyChan(&e.readWake)
	h.mu.Unlock()
	return nil
}

func (e *PacketEndpoint) SetReadDeadline(t time.Time) error {
	h := e.hub
	h.mu.Lock()
	e.readDeadline = t
	notifyChan(&e.readWake)
	h.mu.Unlock()
	return nil
}

func (e *PacketEndpoint) SetWriteDeadline(t time.Time) error {
	h := e.hub
	h.mu.Lock()
	e.writeDeadline = t
	h.mu.Unlock()
	return nil
}

func notifyChan(ch *chan struct{}) {
	close(*ch)
	*ch = make(chan struct{})
}

func waitPacketDeadline(dl time.Time, epClosed, hubClosed, readable, wake <-chan struct{}) bool {
	var timerC <-chan time.Time
	if !dl.IsZero() {
		wait := time.Until(dl)
		if wait <= 0 {
			return false
		}
		timer := time.NewTimer(wait)
		defer timer.Stop()
		timerC = timer.C
	}
	select {
	case <-epClosed:
		return true
	case <-hubClosed:
		return true
	case <-readable:
	case <-wake:
	case <-timerC:
	}
	return false
}

func loopbackAddrPort(port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port))
}

func udpAddrFromAddrPort(ap netip.AddrPort) *net.UDPAddr {
	a4 := ap.Addr().As4()
	return &net.UDPAddr{
		IP:   net.IPv4(a4[0], a4[1], a4[2], a4[3]).To4(),
		Port: int(ap.Port()),
	}
}

func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{
		IP:   append(net.IP(nil), addr.IP...),
		Port: addr.Port,
		Zone: addr.Zone,
	}
}

func resolveLoopbackAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if u, ok := addr.(*net.UDPAddr); ok {
		if u.Port <= 0 || u.Port > 65535 {
			return netip.AddrPort{}, false
		}
		if len(u.IP) == 0 || u.IP.IsUnspecified() || u.IP.IsLoopback() {
			return loopbackAddrPort(u.Port), true
		}
		ip, ok := netip.AddrFromSlice(u.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip, uint16(u.Port)), true
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}, false
	}
	if host == "" || strings.EqualFold(host, "localhost") || host == "::1" || host == "0.0.0.0" || host == "::" {
		return loopbackAddrPort(port), true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}
