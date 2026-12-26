package wiretest

import (
	"container/heap"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/amikai/testkit/internal/lock"
)

// DefaultPacketQueueCap is the per-endpoint UDP receive queue capacity in
// datagrams when [PacketConfig.QueueCap] is zero.
const DefaultPacketQueueCap = 128

const (
	firstEphemeralPort = 40000
	lastEphemeralPort  = 65535
)

var (
	ipv4Loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	ipv6Loopback = netip.AddrFrom16([16]byte{15: 1})

	_ net.PacketConn = (*PacketEndpoint)(nil)
	_ net.Conn       = (*PacketEndpoint)(nil)
	_ net.Listener   = (*StreamListener)(nil)
)

// PacketConfig configures deterministic packet delay, reordering, loss,
// duplication, truncation, corruption, and receive-queue capacity on a [Net].
type PacketConfig struct {
	// MinDelay and MaxDelay bound the uniform random flight delay of each
	// datagram, both inclusive. When MaxDelay is zero, every datagram takes
	// exactly MinDelay. Datagrams with different delays can arrive out of order.
	MinDelay time.Duration
	MaxDelay time.Duration

	// DropRate is the probability in [0, 1] of losing a datagram.
	DropRate float64

	// DupRate is the probability in [0, 1] of delivering a second copy. The copy
	// takes up to MaxDelay (or MinDelay, if larger) longer than the original.
	DupRate float64

	// TruncateRate is the probability in [0, 1] of cutting a datagram short.
	TruncateRate float64

	// CorruptRate is the probability in [0, 1] of flipping one random bit.
	CorruptRate float64

	// MaxTruncate caps the bytes that a truncated datagram keeps. Zero allows
	// any length from one byte to one less than the full payload. A one-byte
	// payload always truncates to zero bytes.
	MaxTruncate int

	// QueueCap is the receive queue capacity of each endpoint in datagrams. A
	// datagram that arrives at a full queue is dropped. Zero selects
	// [DefaultPacketQueueCap], or the switch-wide capacity in a config for
	// [Net.SetLinkPacketConfig].
	QueueCap int
}

func validatePacketConfig(cfg PacketConfig) {
	if cfg.MinDelay < 0 {
		panic("wiretest: negative MinDelay")
	}
	if cfg.MaxDelay < 0 {
		panic("wiretest: negative MaxDelay")
	}
	if cfg.MaxDelay > 0 && cfg.MaxDelay < cfg.MinDelay {
		panic("wiretest: MaxDelay < MinDelay")
	}
	checkFaultRate("DropRate", cfg.DropRate)
	checkFaultRate("DupRate", cfg.DupRate)
	checkFaultRate("TruncateRate", cfg.TruncateRate)
	checkFaultRate("CorruptRate", cfg.CorruptRate)
	if cfg.MaxTruncate < 0 {
		panic("wiretest: negative MaxTruncate")
	}
	if cfg.QueueCap < 0 {
		panic("wiretest: negative QueueCap")
	}
}

func checkFaultRate(name string, r float64) {
	if math.IsNaN(r) || r < 0 || r > 1 {
		panic(fmt.Sprintf("wiretest: %s must be in [0, 1]", name))
	}
}

// PacketStats records UDP routing and fault counters observed on a [Net].
type PacketStats struct {
	Sent         uint64
	Delivered    uint64
	Partitioned  uint64
	Held         uint64
	Released     uint64
	Dropped      uint64
	QueueDropped uint64
	Duplicated   uint64
	Reordered    uint64
	Truncated    uint64
	Corrupted    uint64
}

// StreamConfig configures ranges and probabilities used by [StreamListener] to
// draw deterministic per-connection [StreamFault] values.
type StreamConfig struct {
	// MinDelay and MaxDelay bound the uniform random draw of
	// [StreamFault.Delay], both inclusive. When MaxDelay is zero, the delay is
	// exactly MinDelay.
	MinDelay time.Duration
	MaxDelay time.Duration

	// MaxJitter is the inclusive upper bound of the uniform random draw of
	// [StreamFault.Jitter]. Zero disables jitter.
	MaxJitter time.Duration

	// MinSegment and MaxSegment bound the uniform random draw of
	// [StreamFault.MaxSegment], both inclusive. When MaxSegment is zero, the
	// segment limit is exactly MinSegment. When both are zero, there is no limit.
	// When only MinSegment is zero, the draw starts at one byte.
	MinSegment int
	MaxSegment int

	// DisconnectRate is the probability in [0, 1] that a connection gets a
	// [StreamFault.DisconnectAfterBytes] cutoff. DisconnectRate alone, with both
	// byte bounds zero, disconnects after one byte.
	DisconnectRate float64

	// MinDisconnectByte and MaxDisconnectByte bound the uniform random draw of
	// the cutoff, both inclusive. A zero MinDisconnectByte means one byte. When
	// MaxDisconnectByte is zero, the cutoff is exactly MinDisconnectByte.
	MinDisconnectByte int64
	MaxDisconnectByte int64

	// ResetRate is the probability in [0, 1] that a connection with a cutoff
	// ends with a reset instead of a close. It has no effect on other
	// connections.
	ResetRate float64

	// Direction selects which direction of the server connection gets the
	// faults. The zero value is [DirBoth].
	Direction Direction

	// ReadBufferSize is the initial read buffer size of both ends in bytes. Zero
	// selects [DefaultPipeBufferSize], and a negative size removes the limit.
	// This differs from [PipeListener.SetReadBufferSize], where zero blocks
	// writes.
	ReadBufferSize int
}

func validateStreamConfig(cfg StreamConfig) {
	if cfg.MinDelay < 0 || cfg.MaxDelay < 0 {
		panic("wiretest: negative stream Delay")
	}
	if cfg.MaxDelay > 0 && cfg.MaxDelay < cfg.MinDelay {
		panic("wiretest: stream MaxDelay < MinDelay")
	}
	if cfg.MaxJitter < 0 {
		panic("wiretest: negative stream MaxJitter")
	}
	if cfg.MinSegment < 0 || cfg.MaxSegment < 0 {
		panic("wiretest: negative stream Segment")
	}
	if cfg.MaxSegment > 0 && cfg.MinSegment > cfg.MaxSegment {
		panic("wiretest: stream MinSegment > MaxSegment")
	}
	checkFaultRate("DisconnectRate", cfg.DisconnectRate)
	checkFaultRate("ResetRate", cfg.ResetRate)
	if cfg.MinDisconnectByte < 0 || cfg.MaxDisconnectByte < 0 {
		panic("wiretest: negative stream DisconnectByte")
	}
	if cfg.MaxDisconnectByte > 0 && cfg.MinDisconnectByte > cfg.MaxDisconnectByte {
		panic("wiretest: stream MinDisconnectByte > MaxDisconnectByte")
	}
	if !cfg.Direction.valid() {
		panic("wiretest: invalid stream Direction")
	}
}

// StreamStats records TCP connection and fault counters on a [Net] or
// [StreamListener]. Partitioned counts TCP dials that timed out while blocked
// by [Net.SetPartition] or [Net.Isolate]; Held counts TCP dials that timed out
// while stalled solely by [Net.Hold]. A dial to a host name counts once for each
// resolved address that timed out.
//
// SegmentedConns, DelayedConns, Disconnects, and Resets count the faults that
// [StreamListener.Accept] drew, at the time of Accept. Disconnects and Resets
// therefore include a connection that never transfers enough bytes to reach its
// cutoff.
type StreamStats struct {
	Accepted       uint64
	Dialed         uint64
	Partitioned    uint64
	Held           uint64
	SegmentedConns uint64
	DelayedConns   uint64
	Disconnects    uint64
	Resets         uint64
}

type linkKey struct {
	from netip.AddrPort
	to   netip.AddrPort
}

// routedPacket carries the same routing and fault decisions whether a
// datagram enters the delivery heap directly or waits for Release first.
type routedPacket struct {
	link     linkKey
	linkSeq  uint64
	isDup    bool
	from     *net.UDPAddr
	data     []byte
	queueCap int
}

type inFlightPacket struct {
	routedPacket
	deliverAt time.Time
	seq       uint64
}

type heldPacket struct {
	routedPacket
	delay time.Duration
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

type activeStream struct {
	cfg        StreamConfig
	dialedAP   netip.AddrPort
	cliAP      netip.AddrPort
	srvAP      netip.AddrPort
	cliToSrv   *pipeHalf
	srvToCli   *pipeHalf
	srvConn    *PipeConn
	cliConn    *PipeConn
	srvWrapped net.Conn
}

type pendingTCPDial struct {
	cliAP         netip.AddrPort
	srvAP         netip.AddrPort
	ctxDone       <-chan struct{}
	blockedDone   <-chan struct{} // Ends the dial only while blocked is set.
	ln            *StreamListener
	blocked       bool
	blockedByPart bool
	blockWake     chan struct{} // Closed when blocked becomes true.
	closeErr      error

	// Set when the dial joins a listener's accept queue.
	srvConn  *PipeConn
	accepted chan struct{}
	claimed  bool
}

// ended reports whether the dial already failed. An ended dial keeps its state,
// which decides whether its timeout counts as blocked. Under Net.mu only the
// Done channels are safe to use, because a Context can call back into Net.
func (d *pendingTCPDial) ended() bool {
	return d.closeErr != nil || chanClosed(d.ctxDone) || d.blocked && chanClosed(d.blockedDone)
}

type tcpDialQueue []*pendingTCPDial

func (q *tcpDialQueue) removeLocked(d *pendingTCPDial) {
	if i := slices.Index(*q, d); i >= 0 {
		*q = slices.Delete(*q, i, i+1)
	}
}

// Record the winner before waking dialers. A context that already ended
// keeps its error and timeout attribution. Later cancellation cannot
// override a listener or network close.
func (q *tcpDialQueue) closeLocked(err error) {
	for _, d := range *q {
		if !d.ended() {
			d.closeErr = err
		}
	}
	*q = nil
}

// refuseLocked refuses every dial whose path is open and returns the dials on a
// blocked path, which cannot see the refusal yet.
func (q tcpDialQueue) refuseLocked() tcpDialQueue {
	var blocked tcpDialQueue
	for _, d := range q {
		if d.ended() {
			continue
		}
		if d.blocked {
			blocked = append(blocked, d)
		} else {
			d.closeErr = syscall.ECONNREFUSED
		}
	}
	return blocked
}

func chanClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// Net is a deterministic in-memory virtual IPv4 and IPv6 switch for TCP and UDP
// endpoints, backed by bubble-local channels and timers for [testing/synctest].
// When used inside a [testing/synctest] bubble, create Net inside that bubble
// and call [Net.Close] before the bubble exits.
//
// For a given seed, each client draws the same UDP link faults and TCP
// [StreamFault] values even when clients dial concurrently, provided that they
// use distinct host IPs or fixed local ports. Concurrent dials with local port 0
// from one host IP, which include all [Net.Dial] and [Net.DialContext] calls,
// draw their faults in goroutine order. For TCP, the guarantee also needs a
// single goroutine that calls [StreamListener.Accept] on each listener. The
// order in which traffic from different clients arrives is not part of it.
type Net struct {
	mu           lock.Mutex
	seed         uint64
	pktCfg       PacketConfig
	streamCfg    StreamConfig
	resolver     *net.Resolver
	closeCtx     context.Context
	closeCancel  context.CancelFunc
	closed       bool
	closedCh     chan struct{}
	schedWake    chan struct{}
	partWake     chan struct{}
	schedStarted bool
	wg           sync.WaitGroup

	tcpPortOffsets map[netip.Addr]int
	udpPortOffsets map[netip.Addr]int

	tcpListeners   map[netip.AddrPort]*StreamListener
	tcpClientPorts map[netip.AddrPort]bool
	blockedDials   tcpDialQueue
	refusedDials   tcpDialQueue // Blocked dials from the queue of a closed listener.
	udpEndpoints   map[netip.AddrPort]*PacketEndpoint

	streams map[*PipeConn]*activeStream

	partitions     map[linkKey]bool
	isolated       map[netip.AddrPort]bool
	holds          map[linkKey]bool
	held           []heldPacket
	linkPktCfgs    map[linkKey]PacketConfig
	linkStreamCfgs map[linkKey]StreamConfig

	linkRNGs   map[linkKey]*rand.Rand
	linkSeq    map[linkKey]uint64
	maxDeliv   map[linkKey]uint64
	enqueueSeq uint64
	inflight   packetHeap

	pktStats    PacketStats
	streamStats StreamStats
}

// NewNet returns an open [Net] seeded with seed and zero-fault default packet
// and stream configurations.
func NewNet(seed uint64) *Net {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	return &Net{
		seed:           seed,
		closeCtx:       closeCtx,
		closeCancel:    closeCancel,
		closedCh:       make(chan struct{}),
		schedWake:      make(chan struct{}),
		partWake:       make(chan struct{}),
		tcpPortOffsets: make(map[netip.Addr]int),
		udpPortOffsets: make(map[netip.Addr]int),
		tcpListeners:   make(map[netip.AddrPort]*StreamListener),
		tcpClientPorts: make(map[netip.AddrPort]bool),
		udpEndpoints:   make(map[netip.AddrPort]*PacketEndpoint),
		streams:        make(map[*PipeConn]*activeStream),
		partitions:     make(map[linkKey]bool),
		isolated:       make(map[netip.AddrPort]bool),
		holds:          make(map[linkKey]bool),
		linkPktCfgs:    make(map[linkKey]PacketConfig),
		linkStreamCfgs: make(map[linkKey]StreamConfig),
		linkRNGs:       make(map[linkKey]*rand.Rand),
		linkSeq:        make(map[linkKey]uint64),
		maxDeliv:       make(map[linkKey]uint64),
	}
}

// SetPacketConfig updates the UDP packet fault configuration applied to future
// packet sends. The global QueueCap applies at delivery time, including to
// packets already in flight, unless a link supplied an explicit capacity.
// It panics if cfg is invalid.
func (n *Net) SetPacketConfig(cfg PacketConfig) {
	validatePacketConfig(cfg)
	n.mu.Lock()
	n.pktCfg = cfg
	n.mu.Unlock()
}

// PacketConfig returns the active [PacketConfig].
func (n *Net) PacketConfig() PacketConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.pktCfg
}

// SetStreamConfig updates the default [StreamConfig] for future listeners and
// propagates cfg to all currently bound [StreamListener] endpoints on n. It
// panics if cfg is invalid.
func (n *Net) SetStreamConfig(cfg StreamConfig) {
	validateStreamConfig(cfg)
	n.mu.Lock()
	n.streamCfg = cfg
	for _, ln := range n.tcpListeners {
		ln.setConfigValidated(cfg)
	}
	n.mu.Unlock()
}

// StreamConfig returns the active default [StreamConfig].
func (n *Net) StreamConfig() StreamConfig {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.streamCfg
}

// SetLinkPacketConfig configures the UDP [PacketConfig] applied to future
// datagrams on the directed link (from, to), overriding [Net.SetPacketConfig] without
// changing the reverse direction. Pass a [*net.UDPAddr], [*net.TCPAddr], or
// host:port [net.Addr] to match one ip:port, or port 0 or [*net.IPAddr] to
// match all ports on that virtual IP. More specific selectors take precedence
// (ip:port to ip:port, then ip:port to ip:0, then ip:0 to ip:port, then ip:0 to
// ip:0). When cfg.QueueCap is zero, delivery falls back to the switch's global
// [PacketConfig.QueueCap]. SetLinkPacketConfig panics if from, to, or cfg is
// invalid.
func (n *Net) SetLinkPacketConfig(from, to net.Addr, cfg PacketConfig) {
	validatePacketConfig(cfg)
	lk := mustLinkKey("SetLinkPacketConfig", from, to)
	n.mu.Lock()
	if !n.closed {
		n.linkPktCfgs[lk] = cfg
	}
	n.mu.Unlock()
}

// ClearLinkPacketConfig removes a directional UDP [PacketConfig] override
// previously set for (from, to) by [Net.SetLinkPacketConfig]. It panics if from
// or to is nil or invalid.
func (n *Net) ClearLinkPacketConfig(from, to net.Addr) {
	lk := mustLinkKey("ClearLinkPacketConfig", from, to)
	n.mu.Lock()
	delete(n.linkPktCfgs, lk)
	n.mu.Unlock()
}

// SetLinkStreamConfig configures the TCP [StreamConfig] drawn for future
// connections dialed from client and accepted by a listener at server,
// overriding the listener's [StreamListener.Config] and [Net.SetStreamConfig].
// Dial snapshots the effective configuration when it creates the pipe.
// [StreamListener.Accept] draws the [StreamFault] from that same snapshot.
// Use [Net.Hold], [Net.SetPartition], or [Net.Isolate] to stall or blackhole
// active connections mid-stream.
// Pass a [*net.TCPAddr], [*net.UDPAddr], or host:port [net.Addr] to match one
// ip:port, or port 0 or [*net.IPAddr] to match all ports on that virtual IP.
// More specific selectors take precedence (ip:port to ip:port, then ip:port to
// ip:0, then ip:0 to ip:port, then ip:0 to ip:0). SetLinkStreamConfig panics if
// client, server, or cfg is invalid.
func (n *Net) SetLinkStreamConfig(client, server net.Addr, cfg StreamConfig) {
	validateStreamConfig(cfg)
	lk := mustLinkKey("SetLinkStreamConfig", client, server)
	n.mu.Lock()
	if !n.closed {
		n.linkStreamCfgs[lk] = cfg
	}
	n.mu.Unlock()
}

// ClearLinkStreamConfig removes a TCP [StreamConfig] override previously set
// for (client, server) by [Net.SetLinkStreamConfig] for future connections.
// Pipes already created retain their configuration even while waiting for
// [StreamListener.Accept]. It panics if client or server is nil or invalid.
func (n *Net) ClearLinkStreamConfig(client, server net.Addr) {
	lk := mustLinkKey("ClearLinkStreamConfig", client, server)
	n.mu.Lock()
	delete(n.linkStreamCfgs, lk)
	n.mu.Unlock()
}

func lookupLinkValue[T any](m map[linkKey]T, from, to netip.AddrPort) (T, bool) {
	var zero T
	if len(m) == 0 {
		return zero, false
	}
	if v, ok := m[linkKey{from: from, to: to}]; ok {
		return v, true
	}
	fromHost := netip.AddrPortFrom(from.Addr(), 0)
	toHost := netip.AddrPortFrom(to.Addr(), 0)
	if v, ok := m[linkKey{from: from, to: toHost}]; ok {
		return v, true
	}
	if v, ok := m[linkKey{from: fromHost, to: to}]; ok {
		return v, true
	}
	if v, ok := m[linkKey{from: fromHost, to: toHost}]; ok {
		return v, true
	}
	return zero, false
}

func (n *Net) packetConfigLocked(from, to netip.AddrPort) PacketConfig {
	if cfg, ok := lookupLinkValue(n.linkPktCfgs, from, to); ok {
		return cfg
	}
	// Only an explicit link capacity travels with a packet. A zero capacity
	// tells deliverLocked to read the current switch-wide limit.
	cfg := n.pktCfg
	cfg.QueueCap = 0
	return cfg
}

func (n *Net) dialInfoForConn(raw net.Conn) (StreamConfig, netip.AddrPort, bool) {
	pc, ok := raw.(*PipeConn)
	if !ok {
		return StreamConfig{}, netip.AddrPort{}, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.streams[pc]
	if st == nil {
		return StreamConfig{}, netip.AddrPort{}, false
	}
	return st.cfg, st.dialedAP, true
}

// SetResolver configures an optional [*net.Resolver] used by [Net.Dial],
// [Net.DialContext], and [Net.DialFromContext] to resolve non-literal host
// names (other than "localhost") before dialing across n. Pass nil to disable
// name resolution. Lookups run without holding n's mutex so a DNS server hosted
// on n can serve queries over n's virtual UDP and TCP links.
func (n *Net) SetResolver(r *net.Resolver) {
	n.mu.Lock()
	n.resolver = r
	n.mu.Unlock()
}

// Resolver returns the [*net.Resolver] configured by [Net.SetResolver], or nil
// if none is set.
func (n *Net) Resolver() *net.Resolver {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.resolver
}

// Listen binds a TCP [StreamListener] at address on n. Supported network values
// are "tcp", "tcp4", and "tcp6". Passing port 0 or an empty port allocates the
// next free TCP port of that host IP, counting up from 40000. An empty host or
// "localhost" normalizes to 127.0.0.1, or ::1 for "tcp6"; unspecified IP
// literals preserve their address family (0.0.0.0 to 127.0.0.1, :: to ::1). If
// address is already in use by an open TCP listener or active TCP client,
// Listen returns a [*net.OpError] that wraps [syscall.EADDRINUSE].
func (n *Net) Listen(network, address string) (*StreamListener, error) {
	fam, ok := parseNetFamily(network, "tcp")
	if !ok {
		return nil, &net.OpError{Op: "listen", Net: network, Err: net.UnknownNetworkError(network)}
	}
	ip, port, err := parseVirtualHostPort(address, fam, true, false)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: "tcp", Err: err}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, &net.OpError{Op: "listen", Net: "tcp", Err: net.ErrClosed}
	}
	if port == 0 {
		p, ok := n.allocTCPPortLocked(ip)
		if !ok {
			return nil, &net.OpError{Op: "listen", Net: "tcp", Err: syscall.EADDRINUSE}
		}
		port = p
	}
	ap := netip.AddrPortFrom(ip, uint16(port))
	tcpAddr := tcpAddrFromAddrPort(ap)
	if n.tcpPortInUseLocked(ap) {
		return nil, &net.OpError{Op: "listen", Net: "tcp", Addr: cloneTCPAddr(tcpAddr), Err: syscall.EADDRINUSE}
	}

	subSeed := hashAddrPort(n.seed^0x5443505f4c495354, ap)
	ln := newStreamListener(subSeed, n.streamCfg, n, ap, tcpAddr)
	n.tcpListeners[ap] = ln
	for _, bd := range n.blockedDials {
		if bd.srvAP == ap && (bd.ln == nil || bd.ln.isClosed()) && !bd.ended() {
			bd.ln = ln
		}
	}
	return ln, nil
}

// MustListen calls [Net.Listen] and panics if binding fails.
func (n *Net) MustListen(network, address string) *StreamListener {
	ln, err := n.Listen(network, address)
	if err != nil {
		panic("wiretest: " + err.Error())
	}
	return ln
}

// ListenPacket binds an unconnected UDP [PacketEndpoint] at address on n.
// Supported network values are "udp", "udp4", and "udp6". Passing port 0 or an
// empty port allocates the next free UDP port of that host IP, counting up from
// 40000. An empty host or "localhost" normalizes to 127.0.0.1, or ::1 for
// "udp6"; unspecified IP literals preserve their address family (0.0.0.0 to
// 127.0.0.1, :: to ::1). If address is already in use by an open UDP endpoint,
// ListenPacket returns a [*net.OpError] that wraps [syscall.EADDRINUSE].
func (n *Net) ListenPacket(network, address string) (*PacketEndpoint, error) {
	fam, ok := parseNetFamily(network, "udp")
	if !ok {
		return nil, &net.OpError{Op: "listen", Net: network, Err: net.UnknownNetworkError(network)}
	}
	ip, port, err := parseVirtualHostPort(address, fam, true, false)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: err}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, &net.OpError{Op: "listen", Net: "udp", Err: net.ErrClosed}
	}
	return n.bindUDPLocked("listen", ip, port, netip.AddrPort{}, false)
}

// MustListenPacket calls [Net.ListenPacket] and panics if binding fails.
func (n *Net) MustListenPacket(network, address string) *PacketEndpoint {
	ep, err := n.ListenPacket(network, address)
	if err != nil {
		panic("wiretest: " + err.Error())
	}
	return ep
}

// Dial connects to address on network with [context.Background]. See
// [Net.DialFromContext] for how long a TCP dial waits.
func (n *Net) Dial(network, address string) (net.Conn, error) {
	return n.DialFromContext(context.Background(), network, "", address)
}

// DialContext connects to address on network with ctx and a loopback local
// address that matches the remote address family. See [Net.DialFromContext] for
// how long a TCP dial waits.
func (n *Net) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return n.DialFromContext(ctx, network, "", address)
}

// DialFromContext connects from localAddr to remoteAddr on network. Supported
// network values are "tcp", "tcp4", "tcp6", "udp", "udp4", and "udp6". When
// localAddr is empty or uses an empty or "localhost" host, the local loopback
// address matches the remote address family; an explicit IPv4 or IPv6 localAddr
// restricts name resolution and dialing to that family. When [Net.SetResolver]
// is configured and remoteAddr contains a non-literal host name other than
// "localhost", DialFromContext resolves the host name first. A TCP dial tries
// the resolved addresses in order. Like [net.Dialer], it gives a partitioned or
// held address only a share of the time left before the ctx deadline, then tries
// the next one. Without a ctx deadline it waits on such an address until the
// path opens. An empty or zero local port allocates the next free port of the
// local host IP. Give concurrent clients distinct host IPs or fixed ports to
// keep their seeded faults reproducible.
//
// A TCP dial has no listen backlog: it waits for [StreamListener.Accept] to
// take the connection, and fails if ctx ends or the listener closes first. While
// [Net.SetPartition], [Net.Isolate], or [Net.Hold] blocks either direction of
// the path, Accept does not see the dial, and the dial does not see a closed
// listener.
func (n *Net) DialFromContext(ctx context.Context, network, localAddr, remoteAddr string) (net.Conn, error) {
	if ctx == nil {
		panic("wiretest: nil Context")
	}
	if fam, ok := parseNetFamily(network, "tcp"); ok {
		targets, resolved, err := n.resolveDialTargets(ctx, "tcp", fam, localAddr, remoteAddr)
		if err != nil {
			return nil, err
		}
		if !resolved {
			return n.dialTCP(ctx, ctx, fam, localAddr, remoteAddr)
		}
		var firstErr error
		for i, target := range targets {
			blockedCtx, cancel := withPartialDeadline(ctx, len(targets)-i)
			conn, dialErr := n.dialTCP(ctx, blockedCtx, fam, localAddr, target)
			cancel()
			if dialErr == nil {
				return conn, nil
			}
			if firstErr == nil {
				firstErr = dialErr
			}
			if ctx.Err() != nil || errors.Is(dialErr, net.ErrClosed) {
				return nil, dialErr
			}
		}
		return nil, firstErr
	}
	if fam, ok := parseNetFamily(network, "udp"); ok {
		targets, resolved, err := n.resolveDialTargets(ctx, "udp", fam, localAddr, remoteAddr)
		if err != nil {
			return nil, err
		}
		if !resolved {
			return n.dialUDP(ctx, fam, localAddr, remoteAddr)
		}
		return n.dialUDP(ctx, fam, localAddr, targets[0])
	}
	return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
}

// withPartialDeadline gives one of the remaining addresses its share of the time
// left on ctx, with the same split as [net.Dialer].
func withPartialDeadline(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remaining <= 1 {
		return ctx, func() {}
	}
	const saneMinimum = 2 * time.Second
	left := time.Until(deadline)
	share := max(left/time.Duration(remaining), saneMinimum)
	if share >= left {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, share)
}

func (n *Net) resolveDialTargets(ctx context.Context, proto string, fam addrFamily, localAddr, remoteAddr string) ([]string, bool, error) {
	if _, _, err := parseVirtualHostPort(remoteAddr, fam, false, false); err == nil {
		return nil, false, nil
	}
	host, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil || host == "" || strings.EqualFold(host, "localhost") {
		return nil, false, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, false, nil
	}
	if _, ipErr := netip.ParseAddr(host); ipErr == nil {
		return nil, false, nil
	}

	n.mu.Lock()
	closed := n.closed
	res := n.resolver
	n.mu.Unlock()
	if closed {
		return nil, false, &net.OpError{Op: "dial", Net: proto, Err: net.ErrClosed}
	}
	if res == nil {
		return nil, false, nil
	}

	effFam := fam
	if localAddr != "" {
		_, _, locFam, locErr := parseLocalDialAddr(localAddr, fam, false)
		if locErr != nil {
			return nil, false, &net.OpError{Op: "dial", Net: proto, Err: locErr}
		}
		effFam = locFam
	}
	lookupNet := "ip"
	switch effFam {
	case fam4:
		lookupNet = "ip4"
	case fam6:
		lookupNet = "ip6"
	}

	lookupCtx, cancelLookup := context.WithCancel(ctx)
	defer cancelLookup()
	done := make(chan struct{})
	stop := context.AfterFunc(n.closeCtx, func() {
		defer close(done)
		cancelLookup()
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()

	ips, err := res.LookupNetIP(lookupCtx, lookupNet, host)
	if err != nil {
		if ctx.Err() == nil && n.closeCtx.Err() != nil {
			return nil, false, &net.OpError{Op: "dial", Net: proto, Err: net.ErrClosed}
		}
		return nil, false, &net.OpError{Op: "dial", Net: proto, Err: err}
	}
	if n.closeCtx.Err() != nil {
		return nil, false, &net.OpError{Op: "dial", Net: proto, Err: net.ErrClosed}
	}
	portText := strconv.Itoa(port)
	targets := make([]string, 0, len(ips))
	for _, ip := range ips {
		ip = ip.WithZone("").Unmap()
		if !ip.IsValid() {
			continue
		}
		if lookupNet == "ip4" && !ip.Is4() {
			continue
		}
		if lookupNet == "ip6" && !ip.Is6() {
			continue
		}
		targets = append(targets, net.JoinHostPort(ip.String(), portText))
	}
	if len(targets) == 0 {
		return nil, false, &net.OpError{
			Op:  "dial",
			Net: proto,
			Err: &net.DNSError{Err: "no suitable address found", Name: host, IsNotFound: true},
		}
	}
	return targets, true, nil
}

func (n *Net) dialUDP(ctx context.Context, fam addrFamily, localAddr, remoteAddr string) (net.Conn, error) {
	remIP, remPort, err := parseVirtualHostPort(remoteAddr, fam, false, false)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "udp", Err: err}
	}
	remoteAP := netip.AddrPortFrom(remIP, uint16(remPort))
	remoteUDP := udpAddrFromAddrPort(remoteAP)

	var locIP netip.Addr
	var locPort int
	if localAddr == "" {
		locIP = defaultLoopbackFor(remIP)
	} else {
		locIP, locPort, _, err = parseLocalDialAddr(localAddr, fam, remIP.Is6())
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "udp", Addr: cloneUDPAddr(remoteUDP), Err: err}
		}
		if locIP.Is6() != remIP.Is6() {
			return nil, &net.OpError{
				Op:   "dial",
				Net:  "udp",
				Addr: cloneUDPAddr(remoteUDP),
				Err:  net.InvalidAddrError("mismatched local and remote address families"),
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, &net.OpError{Op: "dial", Net: "udp", Addr: cloneUDPAddr(remoteUDP), Err: err}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, &net.OpError{Op: "dial", Net: "udp", Addr: cloneUDPAddr(remoteUDP), Err: net.ErrClosed}
	}
	ep, err := n.bindUDPLocked("dial", locIP, locPort, remoteAP, true)
	if err != nil {
		return nil, err
	}
	return ep, nil
}

// dialTCP bounds waits on a partitioned or held path by blockedCtx, which is ctx
// or a child of it. A dial that only waits for Accept keeps the whole of ctx:
// real TCP would already have connected through the listen backlog.
func (n *Net) dialTCP(ctx, blockedCtx context.Context, fam addrFamily, localAddr, remoteAddr string) (net.Conn, error) {
	remIP, remPort, err := parseVirtualHostPort(remoteAddr, fam, false, false)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: err}
	}
	remoteAP := netip.AddrPortFrom(remIP, uint16(remPort))
	remoteTCP := tcpAddrFromAddrPort(remoteAP)

	var locIP netip.Addr
	var locPort int
	if localAddr == "" {
		locIP = defaultLoopbackFor(remIP)
	} else {
		locIP, locPort, _, err = parseLocalDialAddr(localAddr, fam, remIP.Is6())
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: cloneTCPAddr(remoteTCP), Err: err}
		}
		if locIP.Is6() != remIP.Is6() {
			return nil, &net.OpError{
				Op:   "dial",
				Net:  "tcp",
				Addr: cloneTCPAddr(remoteTCP),
				Err:  net.InvalidAddrError("mismatched local and remote address families"),
			}
		}
	}

	ctxDone, blockedDone := ctx.Done(), blockedCtx.Done()

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: cloneTCPAddr(remoteTCP), Err: net.ErrClosed}
	}
	if chanClosed(ctxDone) {
		n.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: cloneTCPAddr(remoteTCP), Err: ctx.Err()}
	}

	dialedAP := netip.AddrPortFrom(locIP, uint16(locPort))
	if locPort == 0 {
		p, ok := n.allocTCPPortLocked(locIP)
		if !ok {
			n.mu.Unlock()
			return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: cloneTCPAddr(remoteTCP), Err: syscall.EADDRINUSE}
		}
		locPort = p
	}
	localAP := netip.AddrPortFrom(locIP, uint16(locPort))
	localTCP := tcpAddrFromAddrPort(localAP)
	if n.tcpPortInUseLocked(localAP) {
		n.mu.Unlock()
		return nil, &net.OpError{
			Op:     "dial",
			Net:    "tcp",
			Source: cloneTCPAddr(localTCP),
			Addr:   cloneTCPAddr(remoteTCP),
			Err:    syscall.EADDRINUSE,
		}
	}
	n.tcpClientPorts[localAP] = true

	pd := &pendingTCPDial{
		cliAP:       localAP,
		srvAP:       remoteAP,
		ctxDone:     ctxDone,
		blockedDone: blockedDone,
		blockWake:   make(chan struct{}),
	}
	waiting := false
	for n.isBlockedLocked(localAP, remoteAP) || n.isBlockedLocked(remoteAP, localAP) {
		if !waiting {
			pd.ln = n.openTCPListenerLocked(remoteAP)
			pd.blocked = true
			pd.blockedByPart = n.isPartitionedLocked(localAP, remoteAP) || n.isPartitionedLocked(remoteAP, localAP)
			n.blockedDials = append(n.blockedDials, pd)
			waiting = true
		}
		if pd.ended() {
			break
		}
		wake := n.partWake
		n.mu.Unlock()
		select {
		case <-wake:
		case <-n.closedCh:
		case <-ctxDone:
		case <-blockedDone:
		}
		n.mu.Lock()
	}
	if waiting {
		n.blockedDials.removeLocked(pd)
	}
	if pd.ended() {
		delete(n.tcpClientPorts, localAP)
		n.mu.Unlock()
		return nil, &net.OpError{
			Op:     "dial",
			Net:    "tcp",
			Source: cloneTCPAddr(localTCP),
			Addr:   cloneTCPAddr(remoteTCP),
			Err:    n.dialFailure(ctx, blockedCtx, pd),
		}
	}

	ln := n.tcpListeners[remoteAP]
	if ln == nil || ln.isClosed() {
		delete(n.tcpClientPorts, localAP)
		n.mu.Unlock()
		return nil, &net.OpError{
			Op:     "dial",
			Net:    "tcp",
			Source: cloneTCPAddr(localTCP),
			Addr:   cloneTCPAddr(remoteTCP),
			Err:    syscall.ECONNREFUSED,
		}
	}

	// Accept may run after the listener or link settings change. Keep the
	// buffer size and the fault drawn at accept on the same configuration.
	cfg, overridden := lookupLinkValue(n.linkStreamCfgs, localAP, remoteAP)
	if !overridden {
		cfg = ln.Config()
	}
	bufSize := cfg.ReadBufferSize
	if bufSize == 0 {
		bufSize = DefaultPipeBufferSize
	}
	var srvConn, cliConn *PipeConn
	srvConn, cliConn = newAddressedPipePair(bufSize, remoteTCP, localTCP, func() {
		n.removeStream(srvConn, localAP)
	})
	st := &activeStream{
		cfg:      cfg,
		dialedAP: dialedAP,
		cliAP:    localAP,
		srvAP:    remoteAP,
		cliToSrv: cliConn.w,
		srvToCli: srvConn.w,
		srvConn:  srvConn,
		cliConn:  cliConn,
	}
	n.streams[srvConn] = st
	toSrv := n.isBlockedLocked(localAP, remoteAP)
	toCli := n.isBlockedLocked(remoteAP, localAP)
	st.cliToSrv.setBlocked(toSrv, toCli)
	st.srvToCli.setBlocked(toCli, toSrv)

	pd.ln = ln
	pd.srvConn = srvConn
	pd.accepted = make(chan struct{})
	ln.pending = append(ln.pending, pd)
	notifyChan(&ln.acceptWake)

	// The state under the lock decides, because a rule, Accept, or Close can land
	// between a wake and the next turn of the loop.
	for !pd.claimed && !pd.ended() {
		lnClosed, shareDone := ln.pipe.closed, blockedDone
		if pd.blocked {
			// The client cannot see a refusal across a blocked path.
			lnClosed = nil
		} else {
			shareDone = nil
		}
		blockWake, partWake := pd.blockWake, n.partWake
		n.mu.Unlock()
		select {
		case <-pd.accepted:
			return cliConn, nil
		case <-blockWake:
		case <-partWake:
		case <-lnClosed:
		case <-n.closedCh:
		case <-ctxDone:
		case <-shareDone:
		}
		n.mu.Lock()
	}
	if pd.claimed {
		n.mu.Unlock()
		return cliConn, nil
	}
	ln.pending.removeLocked(pd)
	n.refusedDials.removeLocked(pd)
	n.mu.Unlock()

	_ = srvConn.Close()
	_ = cliConn.Close()
	return nil, &net.OpError{
		Op:     "dial",
		Net:    "tcp",
		Source: cloneTCPAddr(localTCP),
		Addr:   cloneTCPAddr(remoteTCP),
		Err:    n.dialFailure(ctx, blockedCtx, pd),
	}
}

// Once removed from its queue, pd belongs to the dialer. Read Err outside
// Net.mu because a caller-supplied context can call back into n.
func (n *Net) dialFailure(ctx, blockedCtx context.Context, pd *pendingTCPDial) error {
	if pd.closeErr != nil {
		return pd.closeErr
	}
	var err error
	if pd.blocked {
		err = blockedCtx.Err()
	}
	if err == nil {
		// The end of ctx can reach blockedCtx late.
		err = ctx.Err()
	}
	if err == context.DeadlineExceeded && pd.blocked {
		n.mu.Lock()
		n.recordTCPBlockedTimeoutLocked(pd.ln, pd.blockedByPart)
		n.mu.Unlock()
	}
	return err
}

func (n *Net) openTCPListenerLocked(ap netip.AddrPort) *StreamListener {
	if ln := n.tcpListeners[ap]; ln != nil && !ln.isClosed() {
		return ln
	}
	return nil
}

func (n *Net) tcpPortInUseLocked(ap netip.AddrPort) bool {
	if n.openTCPListenerLocked(ap) != nil {
		return true
	}
	return n.tcpClientPorts[ap]
}

func (n *Net) allocTCPPortLocked(ip netip.Addr) (int, bool) {
	return allocEphemeralPort(n.tcpPortOffsets, ip, n.tcpPortInUseLocked)
}

func (n *Net) allocUDPPortLocked(ip netip.Addr) (int, bool) {
	return allocEphemeralPort(n.udpPortOffsets, ip, func(ap netip.AddrPort) bool {
		ep, ok := n.udpEndpoints[ap]
		return ok && !ep.closed
	})
}

func allocEphemeralPort(offsets map[netip.Addr]int, ip netip.Addr, inUse func(netip.AddrPort) bool) (int, bool) {
	const count = lastEphemeralPort - firstEphemeralPort + 1
	for range count {
		p := firstEphemeralPort + offsets[ip]
		offsets[ip] = (offsets[ip] + 1) % count
		if !inUse(netip.AddrPortFrom(ip, uint16(p))) {
			return p, true
		}
	}
	return 0, false
}

func (n *Net) bindUDPLocked(op string, ip netip.Addr, port int, remoteAP netip.AddrPort, connected bool) (*PacketEndpoint, error) {
	var remoteAddr *net.UDPAddr
	if connected {
		remoteAddr = udpAddrFromAddrPort(remoteAP)
	}
	if port == 0 {
		p, ok := n.allocUDPPortLocked(ip)
		if !ok {
			return nil, &net.OpError{Op: op, Net: "udp", Addr: cloneUDPAddrIfNonNil(remoteAddr), Err: syscall.EADDRINUSE}
		}
		port = p
	}
	ap := netip.AddrPortFrom(ip, uint16(port))
	localAddr := udpAddrFromAddrPort(ap)
	if existing, ok := n.udpEndpoints[ap]; ok && !existing.closed {
		if connected {
			return nil, &net.OpError{Op: op, Net: "udp", Source: cloneUDPAddr(localAddr), Addr: cloneUDPAddr(remoteAddr), Err: syscall.EADDRINUSE}
		}
		return nil, &net.OpError{Op: op, Net: "udp", Addr: cloneUDPAddr(localAddr), Err: syscall.EADDRINUSE}
	}
	ep := &PacketEndpoint{
		net:        n,
		ap:         ap,
		localAddr:  localAddr,
		remoteAP:   remoteAP,
		remoteAddr: remoteAddr,
		connected:  connected,
		closedCh:   make(chan struct{}),
		readable:   make(chan struct{}),
		readWake:   make(chan struct{}),
	}
	n.udpEndpoints[ap] = ep
	return ep, nil
}

func (n *Net) removeStream(srvConn *PipeConn, localAP netip.AddrPort) {
	n.mu.Lock()
	delete(n.streams, srvConn)
	delete(n.tcpClientPorts, localAP)
	n.mu.Unlock()
}

func (n *Net) recordTCPBlockedTimeoutLocked(ln *StreamListener, partitioned bool) {
	if partitioned {
		n.streamStats.Partitioned++
	} else {
		n.streamStats.Held++
	}
	if ln != nil {
		ln.mu.Lock()
		if partitioned {
			ln.stats.Partitioned++
		} else {
			ln.stats.Held++
		}
		ln.mu.Unlock()
	}
}

func (n *Net) registerAcceptedStream(raw net.Conn, wrapped *FaultConn, fault StreamFault) bool {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return false
	}
	n.streamStats.Accepted++
	if fault.MaxSegment > 0 {
		n.streamStats.SegmentedConns++
	}
	if fault.Delay > 0 || fault.Jitter > 0 {
		n.streamStats.DelayedConns++
	}
	if fault.DisconnectAfterBytes > 0 {
		n.streamStats.Disconnects++
		if fault.ResetOnDisconnect {
			n.streamStats.Resets++
		}
	}
	if wrapped != nil {
		if pc, ok := raw.(*PipeConn); ok {
			if st := n.streams[pc]; st != nil {
				st.srvWrapped = wrapped
			}
		}
	}
	n.mu.Unlock()
	return true
}

func (n *Net) unregisterListenerLocked(ln *StreamListener) {
	if n.tcpListeners[ln.ap] == ln {
		delete(n.tcpListeners, ln.ap)
	}
	n.refusedDials = append(n.refusedDials, ln.pending.refuseLocked()...)
	ln.pending = nil
	for _, bd := range n.blockedDials {
		if bd.ln == ln && !bd.ended() {
			bd.ln = n.openTCPListenerLocked(bd.srvAP)
		}
	}
}

// SetPartition blocks or unblocks directed UDP and TCP traffic from one
// endpoint or host to another without changing the reverse direction. Pass a
// [*net.UDPAddr], [*net.TCPAddr], or host:port [net.Addr] to match one ip:port.
// Pass port 0 or a [*net.IPAddr] to match all ports on that virtual IP.
//
// Unblocking removes only the rule set for exactly the same from and to.
// Unlike [Net.Release], a whole-host pair does not clear rules for single ports
// on those hosts; use [Net.Heal] or [Net.HealAll] for that.
//
// For UDP, a rule applies when [PacketEndpoint.WriteTo] or
// [PacketEndpoint.Write] sends a datagram, or when [Net.Release] or
// [Net.ReleaseAll] releases it. A datagram already in flight or queued at the
// destination still arrives.
//
// For TCP, a rule applies to a dial until [StreamListener.Accept] claims it, and
// to both halves of an established stream. There it hides delivered bytes that
// the application has not read yet, and any EOF, reset, or closed-peer error
// that no Read or Write has returned yet. A one-way rule hides bytes, EOF, and
// reset only in the blocked direction, while Write reports a peer's Close or
// CloseRead only while both directions are open. Once Read or Write returned
// such an error, it stays in force. Bytes that a [FaultConn] already read into
// its inbound delay buffer still drain first.
//
// SetPartition panics if from or to is nil or invalid.
func (n *Net) SetPartition(from, to net.Addr, blocked bool) {
	lk := mustLinkKey("SetPartition", from, to)
	n.mu.Lock()
	if blocked {
		n.partitions[lk] = true
	} else {
		delete(n.partitions, lk)
	}
	n.syncActiveStreamsLocked()
	if !blocked {
		notifyChan(&n.partWake)
	}
	n.mu.Unlock()
}

// Isolate blocks all inbound and outbound UDP and TCP traffic involving addr.
// Passing port 0 or [*net.IPAddr] isolates the entire virtual host IP. Call
// [Net.Rejoin] with the same address to undo it. See [Net.SetPartition] for what
// a rule does to traffic already on its way. Isolate panics if addr is nil or
// invalid.
func (n *Net) Isolate(addr net.Addr) {
	sel := mustAddrSelector("Isolate", addr)
	n.mu.Lock()
	n.isolated[sel] = true
	n.syncActiveStreamsLocked()
	n.mu.Unlock()
}

// Rejoin removes the [Net.Isolate] rule set for exactly addr, unblocks newly
// reachable TCP streams, and wakes blocked TCP dials. [Net.SetPartition] rules
// stay in force; use [Net.Heal] to clear those too. Rejoin panics if addr is nil
// or invalid.
func (n *Net) Rejoin(addr net.Addr) {
	sel := mustAddrSelector("Rejoin", addr)
	n.mu.Lock()
	delete(n.isolated, sel)
	n.syncActiveStreamsLocked()
	notifyChan(&n.partWake)
	n.mu.Unlock()
}

func mustAddrSelector(method string, addr net.Addr) netip.AddrPort {
	sel, ok := parseAddrSelector(addr)
	if !ok {
		panic(fmt.Sprintf("wiretest: %s requires valid address, got %v", method, addr))
	}
	return sel
}

// Hold stalls UDP and TCP traffic on the directed link (from, to). Each
// address selects one endpoint, or all ports on a host for port 0 or
// [*net.IPAddr]. The reverse direction is unaffected. While a link is held and not
// partitioned, outbound UDP datagrams accumulate in FIFO order in the switch's
// hold buffer (counted in [PacketStats.Held] and [Net.HeldPackets]), pending
// TCP dials wait (recording [StreamStats.Held] if ctx expires while stalled
// solely by Hold), and active TCP streams buffer writes locally without
// delivering bytes, EOF, or reset signals to the peer. A Reset travels from the
// endpoint that calls it, so only a hold on that direction hides it, and once
// it arrives both Read and Write fail. Write reports a peer that called Close
// or CloseRead only while both directions are open. Call [Net.Release] or
// [Net.ReleaseAll] to flush held traffic in a burst; [Net.Heal] and
// [Net.HealAll] do not clear Hold rules. An active [Net.SetPartition] or
// [Net.Isolate] rule takes precedence over Hold and drops UDP datagrams. Hold
// panics if from or to is nil or invalid. Like a partition, Hold does not stop
// a UDP datagram that is already in flight.
func (n *Net) Hold(from, to net.Addr) {
	lk := mustLinkKey("Hold", from, to)
	n.mu.Lock()
	if !n.closed {
		n.holds[lk] = true
		n.syncActiveStreamsLocked()
	}
	n.mu.Unlock()
}

// Release clears any [Net.Hold] rules covered by (from, to), schedules all
// buffered UDP datagrams matching (from, to) that are no longer held for burst
// delivery, unblocks newly unstalled TCP streams, and wakes stalled TCP dials.
// Port 0 or [*net.IPAddr] covers every port on that host. A specific port
// cannot remove a host-wide hold. Each released datagram starts its full
// flight delay at release time. A datagram on a partitioned path is dropped and
// counted in [PacketStats.Partitioned]. Release returns the number of UDP
// datagrams scheduled for delivery. It panics if from or to is nil or invalid.
func (n *Net) Release(from, to net.Addr) int {
	lk := mustLinkKey("Release", from, to)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return 0
	}
	for k := range n.holds {
		if lk.covers(k) {
			delete(n.holds, k)
		}
	}
	var releasing []heldPacket
	if len(n.held) > 0 {
		kept := n.held[:0]
		for _, hp := range n.held {
			if lk.covers(hp.link) && !n.isHeldLocked(hp.link.from, hp.link.to) {
				releasing = append(releasing, hp)
			} else {
				kept = append(kept, hp)
			}
		}
		clear(n.held[len(kept):])
		if len(kept) == 0 {
			n.held = nil
		} else {
			n.held = kept
		}
	}
	released := n.scheduleReleasedLocked(time.Now(), releasing)
	n.syncActiveStreamsLocked()
	notifyChan(&n.partWake)
	n.mu.Unlock()
	return released
}

// ReleaseAll clears all [Net.Hold] rules on n, schedules all buffered UDP
// datagrams for burst delivery (dropping any datagrams on currently partitioned
// paths), unblocks newly unstalled TCP streams, and wakes stalled TCP dials. It
// returns the number of UDP datagrams scheduled for delivery.
func (n *Net) ReleaseAll() int {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return 0
	}
	clear(n.holds)
	releasing := n.held
	n.held = nil
	released := n.scheduleReleasedLocked(time.Now(), releasing)
	n.syncActiveStreamsLocked()
	notifyChan(&n.partWake)
	n.mu.Unlock()
	return released
}

// Heal clears all [Net.Isolate] and directional [Net.SetPartition] rules
// touching any address in addrs, unblocks newly reachable TCP streams, and
// wakes blocked TCP dials while leaving [Net.Hold] rules and partitions on
// other endpoints intact. Passing port 0 or [*net.IPAddr] matches all rules for
// that virtual IP and its ports; passing an ip:port address matches
// endpoint-level rules targeting that ip:port (host-wide rules on that IP
// remain active until healed at the host level or with [Net.HealAll]). Calling
// Heal with no addresses heals zero addresses (a no-op); use [Net.HealAll] to
// clear all partitions and isolations across n. Heal panics if any address is
// nil or invalid.
func (n *Net) Heal(addrs ...net.Addr) {
	if len(addrs) == 0 {
		return
	}
	sels := make([]netip.AddrPort, len(addrs))
	for i, addr := range addrs {
		sels[i] = mustAddrSelector("Heal", addr)
	}
	matchesAny := func(ap netip.AddrPort) bool {
		for _, sel := range sels {
			if selectorCovers(sel, ap) {
				return true
			}
		}
		return false
	}

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	for ap := range n.isolated {
		if matchesAny(ap) {
			delete(n.isolated, ap)
		}
	}
	for k := range n.partitions {
		if matchesAny(k.from) || matchesAny(k.to) {
			delete(n.partitions, k)
		}
	}
	n.syncActiveStreamsLocked()
	notifyChan(&n.partWake)
	n.mu.Unlock()
}

// HealAll clears all directional [Net.SetPartition] and bidirectional
// [Net.Isolate] rules, unblocks newly reachable TCP streams, and wakes blocked
// TCP dials. Active [Net.Hold] rules and held packets remain in place until
// [Net.Release] or [Net.ReleaseAll].
func (n *Net) HealAll() {
	n.mu.Lock()
	clear(n.partitions)
	clear(n.isolated)
	n.syncActiveStreamsLocked()
	notifyChan(&n.partWake)
	n.mu.Unlock()
}

func (sel linkKey) covers(target linkKey) bool {
	return selectorCovers(sel.from, target.from) && selectorCovers(sel.to, target.to)
}

func selectorCovers(sel, target netip.AddrPort) bool {
	if sel.Addr() != target.Addr() {
		return false
	}
	return sel.Port() == 0 || sel.Port() == target.Port()
}

func (n *Net) holdPacketLocked(hp heldPacket) {
	n.held = append(n.held, hp)
	n.pktStats.Held++
}

func (n *Net) scheduleReleasedLocked(now time.Time, pkts []heldPacket) int {
	if len(pkts) == 0 || n.closed {
		return 0
	}
	prevHead := time.Time{}
	hadHead := len(n.inflight) > 0
	if hadHead {
		prevHead = n.inflight[0].deliverAt
	}
	released := 0
	for _, hp := range pkts {
		if n.isPartitionedLocked(hp.link.from, hp.link.to) {
			n.pktStats.Partitioned++
			continue
		}
		n.pktStats.Released++
		released++
		n.enqueueSeq++
		heap.Push(&n.inflight, inFlightPacket{
			deliverAt:    now.Add(hp.delay),
			seq:          n.enqueueSeq,
			routedPacket: hp.routedPacket,
		})
	}
	if released == 0 {
		return 0
	}
	n.flushDueLocked(now)
	if len(n.inflight) > 0 {
		if !n.schedStarted {
			n.schedStarted = true
			n.wg.Add(1)
			go n.runScheduler()
		} else if !hadHead || n.inflight[0].deliverAt.Before(prevHead) {
			notifyChan(&n.schedWake)
		}
	}
	return released
}

func (n *Net) syncActiveStreamsLocked() {
	for _, st := range n.streams {
		toSrv := n.isBlockedLocked(st.cliAP, st.srvAP)
		toCli := n.isBlockedLocked(st.srvAP, st.cliAP)
		st.cliToSrv.setBlocked(toSrv, toCli)
		st.srvToCli.setBlocked(toCli, toSrv)
	}
	n.syncPendingDialsLocked(n.blockedDials)
	for _, ln := range n.tcpListeners {
		n.syncPendingDialsLocked(ln.pending)
	}
	n.syncPendingDialsLocked(n.refusedDials)
	n.refusedDials = n.refusedDials.refuseLocked()
}

func (n *Net) syncPendingDialsLocked(dials tcpDialQueue) {
	for _, pd := range dials {
		if pd.ended() {
			continue
		}
		part := n.isPartitionedLocked(pd.cliAP, pd.srvAP) || n.isPartitionedLocked(pd.srvAP, pd.cliAP)
		held := n.isHeldLocked(pd.cliAP, pd.srvAP) || n.isHeldLocked(pd.srvAP, pd.cliAP)
		if (part || held) && !pd.blocked {
			notifyChan(&pd.blockWake)
		}
		pd.blocked = part || held
		pd.blockedByPart = part
	}
}

func (n *Net) isPartitionedLocked(from, to netip.AddrPort) bool {
	if len(n.isolated) > 0 {
		fromHost := netip.AddrPortFrom(from.Addr(), 0)
		toHost := netip.AddrPortFrom(to.Addr(), 0)
		if n.isolated[from] || n.isolated[fromHost] || n.isolated[to] || n.isolated[toHost] {
			return true
		}
	}
	_, blocked := lookupLinkValue(n.partitions, from, to)
	return blocked
}

func (n *Net) isHeldLocked(from, to netip.AddrPort) bool {
	_, held := lookupLinkValue(n.holds, from, to)
	return held
}

func (n *Net) isBlockedLocked(from, to netip.AddrPort) bool {
	return n.isPartitionedLocked(from, to) || n.isHeldLocked(from, to)
}

// PacketStats returns a snapshot of UDP routing and fault counters on n.
func (n *Net) PacketStats() PacketStats {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.closed {
		n.flushDueLocked(time.Now())
	}
	return n.pktStats
}

// StreamStats returns a snapshot of TCP connection and fault counters on n.
func (n *Net) StreamStats() StreamStats {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.streamStats
}

// InFlightPackets returns the number of scheduled UDP datagrams currently in
// flight on n.
func (n *Net) InFlightPackets() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.closed {
		n.flushDueLocked(time.Now())
	}
	return len(n.inflight)
}

// HeldPackets returns the number of UDP datagrams currently buffered by active
// [Net.Hold] rules on n.
func (n *Net) HeldPackets() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.held)
}

// Close shuts down n, discards held and in-flight UDP packets, and clears
// hold rules and per-link packet and stream configurations. It closes all
// bound UDP endpoints, TCP listeners, and active TCP connections, wakes blocked
// dials and reads, and waits for the scheduler to exit. Close is idempotent.
func (n *Net) Close() error {
	var lns []*StreamListener
	var streams []*activeStream

	n.mu.Lock()
	if !n.closed {
		n.closed = true
		n.inflight = nil
		n.held = nil
		clear(n.holds)
		clear(n.linkPktCfgs)
		clear(n.linkStreamCfgs)
		eps := make([]*PacketEndpoint, 0, len(n.udpEndpoints))
		for _, ep := range n.udpEndpoints {
			eps = append(eps, ep)
		}
		for _, ep := range eps {
			ep.closeLocked()
		}
		lns = make([]*StreamListener, 0, len(n.tcpListeners))
		for _, ln := range n.tcpListeners {
			ln.pending.closeLocked(net.ErrClosed)
			lns = append(lns, ln)
		}
		n.blockedDials.closeLocked(net.ErrClosed)
		n.refusedDials.closeLocked(net.ErrClosed)
		close(n.closedCh)
		clear(n.tcpListeners)
		streams = make([]*activeStream, 0, len(n.streams))
		for _, st := range n.streams {
			streams = append(streams, st)
		}
		clear(n.streams)
		clear(n.tcpClientPorts)
	}
	n.mu.Unlock()
	n.closeCancel()

	for _, ln := range lns {
		_ = ln.pipe.Close()
	}
	for _, st := range streams {
		if st.srvWrapped != nil {
			_ = st.srvWrapped.Close()
		}
		_ = st.srvConn.Close()
		_ = st.cliConn.Close()
	}
	n.wg.Wait()
	return nil
}

func (n *Net) runScheduler() {
	defer n.wg.Done()
	for {
		n.mu.Lock()
		if n.closed {
			n.mu.Unlock()
			return
		}
		now := time.Now()
		n.flushDueLocked(now)
		if len(n.inflight) == 0 {
			wake := n.schedWake
			closedCh := n.closedCh
			n.mu.Unlock()
			select {
			case <-wake:
				continue
			case <-closedCh:
				return
			}
		}
		wait := n.inflight[0].deliverAt.Sub(now)
		wake := n.schedWake
		closedCh := n.closedCh
		n.mu.Unlock()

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

func (n *Net) flushDueLocked(now time.Time) {
	for len(n.inflight) > 0 && !n.inflight[0].deliverAt.After(now) {
		pkt := heap.Pop(&n.inflight).(inFlightPacket)
		n.deliverLocked(pkt)
	}
}

func (n *Net) deliverLocked(pkt inFlightPacket) {
	dst, ok := n.udpEndpoints[pkt.link.to]
	if !ok || dst.closed {
		return
	}
	if dst.connected && dst.remoteAP != pkt.link.from {
		return
	}
	qCap := pkt.queueCap
	if qCap <= 0 {
		qCap = n.pktCfg.QueueCap
	}
	if qCap <= 0 {
		qCap = DefaultPacketQueueCap
	}
	if len(dst.queue) >= qCap {
		n.pktStats.QueueDropped++
		n.pktStats.Dropped++
		return
	}
	if !pkt.isDup {
		if prevMax := n.maxDeliv[pkt.link]; pkt.linkSeq < prevMax {
			n.pktStats.Reordered++
		} else if pkt.linkSeq > prevMax {
			n.maxDeliv[pkt.link] = pkt.linkSeq
		}
	}
	dst.queue = append(dst.queue, datagram{
		data: pkt.data,
		from: pkt.from,
	})
	n.pktStats.Delivered++
	notifyChan(&dst.readable)
}

func (n *Net) rngForLinkLocked(lk linkKey) *rand.Rand {
	if rng, ok := n.linkRNGs[lk]; ok {
		return rng
	}
	hFrom := hashAddrPort(n.seed^0x5544505f46524f4d, lk.from)
	hTo := hashAddrPort(n.seed^0x5544505f44455354, lk.to)
	s1 := splitMix64(hFrom ^ (hTo << 1))
	s2 := splitMix64(hTo ^ (hFrom << 1) ^ 0x9e3779b97f4a7c15)
	rng := rand.New(rand.NewPCG(s1, s2))
	n.linkRNGs[lk] = rng
	return rng
}

func hashAddrPort(seed uint64, ap netip.AddrPort) uint64 {
	a16 := ap.Addr().As16()
	lo := binary.LittleEndian.Uint64(a16[:8])
	hi := binary.LittleEndian.Uint64(a16[8:])
	h := splitMix64(seed ^ lo)
	h = splitMix64(h ^ hi)
	h = splitMix64(h ^ uint64(ap.Port()))
	return h
}

func splitMix64(z uint64) uint64 {
	z += 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// PacketEndpoint is an in-memory UDP endpoint bound on a [Net] that implements
// [net.PacketConn] and [net.Conn].
type PacketEndpoint struct {
	net           *Net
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

// LocalAddr returns a cloned [*net.UDPAddr] for the bound endpoint.
func (e *PacketEndpoint) LocalAddr() net.Addr {
	return cloneUDPAddr(e.localAddr)
}

// RemoteAddr returns a cloned [*net.UDPAddr] when connected via [Net.Dial], or
// nil when bound via [Net.ListenPacket].
func (e *PacketEndpoint) RemoteAddr() net.Addr {
	if !e.connected {
		return nil
	}
	return cloneUDPAddr(e.remoteAddr)
}

// DialContext allocates an ephemeral local UDP port on the parent [Net] and
// returns a connected [PacketEndpoint] targeting address (or e's bound address
// when address is empty). It returns [net.ErrClosed] once e or its parent [Net]
// is closed.
func (e *PacketEndpoint) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		panic("wiretest: nil Context")
	}
	dialNet := "udp"
	switch network {
	case "":
	case "udp", "udp4", "udp6":
		dialNet = network
	default:
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}
	e.net.mu.Lock()
	closed := e.closed || e.net.closed
	e.net.mu.Unlock()
	if closed {
		return nil, &net.OpError{Op: "dial", Net: dialNet, Err: net.ErrClosed}
	}
	target := e.localAddr.String()
	if address != "" {
		target = address
	}
	return e.net.DialContext(ctx, dialNet, target)
}

// Read receives the next delivered datagram into b.
func (e *PacketEndpoint) Read(b []byte) (int, error) {
	n, _, err := e.ReadFrom(b)
	return n, err
}

// Write sends b to the connected remote UDP address. If e is unconnected, Write
// returns a [*net.OpError] that wraps [syscall.EDESTADDRREQ].
func (e *PacketEndpoint) Write(b []byte) (int, error) {
	if !e.connected {
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(e.localAddr),
			Err:    syscall.EDESTADDRREQ,
		}
	}
	return e.writeTo(b, e.remoteAddr)
}

// TryReadFrom pops one delivered datagram from e's receive queue without
// blocking or consulting deadlines. It returns ok=false when the queue is empty
// or e is closed.
func (e *PacketEndpoint) TryReadFrom(p []byte) (n int, addr net.Addr, ok bool) {
	vn := e.net
	vn.mu.Lock()
	if !e.closed && !vn.closed {
		vn.flushDueLocked(time.Now())
	}
	if e.closed || vn.closed || len(e.queue) == 0 {
		vn.mu.Unlock()
		return 0, nil, false
	}
	msg := e.queue[0]
	e.queue[0] = datagram{}
	e.queue = e.queue[1:]
	if len(e.queue) == 0 {
		e.queue = nil
	}
	vn.mu.Unlock()
	return copy(p, msg.data), cloneUDPAddr(msg.from), true
}

// ReadFrom waits for and copies the next delivered datagram into p.
func (e *PacketEndpoint) ReadFrom(p []byte) (int, net.Addr, error) {
	vn := e.net
	for {
		vn.mu.Lock()
		if e.closed || vn.closed {
			vn.mu.Unlock()
			return 0, nil, &net.OpError{
				Op:     "read",
				Net:    "udp",
				Source: cloneUDPAddr(e.localAddr),
				Addr:   cloneUDPAddrIfNonNil(e.remoteAddr),
				Err:    net.ErrClosed,
			}
		}
		now := time.Now()
		if !e.readDeadline.IsZero() && !now.Before(e.readDeadline) {
			vn.mu.Unlock()
			return 0, nil, &net.OpError{
				Op:     "read",
				Net:    "udp",
				Source: cloneUDPAddr(e.localAddr),
				Addr:   cloneUDPAddrIfNonNil(e.remoteAddr),
				Err:    os.ErrDeadlineExceeded,
			}
		}
		vn.flushDueLocked(now)
		if len(e.queue) > 0 {
			msg := e.queue[0]
			e.queue[0] = datagram{}
			e.queue = e.queue[1:]
			if len(e.queue) == 0 {
				e.queue = nil
			}
			vn.mu.Unlock()
			return copy(p, msg.data), cloneUDPAddr(msg.from), nil
		}
		dl := e.readDeadline
		readable := e.readable
		wake := e.readWake
		closedCh := e.closedCh
		netClosed := vn.closedCh
		vn.mu.Unlock()

		waitDeadline(dl, closedCh, netClosed, readable, wake)
	}
}

// WriteTo schedules p for delivery to addr across the [Net] without blocking
// for link flight delay. Like [*net.UDPConn], a connected e accepts only
// [PacketEndpoint.Write]: WriteTo returns a [*net.OpError] that wraps
// [net.ErrWriteToConnected], even when addr is the connected remote address.
func (e *PacketEndpoint) WriteTo(p []byte, addr net.Addr) (int, error) {
	if e.connected {
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(e.localAddr),
			Addr:   addr,
			Err:    net.ErrWriteToConnected,
		}
	}
	return e.writeTo(p, addr)
}

func (e *PacketEndpoint) writeTo(p []byte, addr net.Addr) (int, error) {
	dstAP, ok := resolvePacketDestAddrPort(addr, e.ap.Addr().Is6())
	vn := e.net
	vn.mu.Lock()
	if e.closed || vn.closed {
		vn.mu.Unlock()
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(e.localAddr),
			Err:    net.ErrClosed,
		}
	}
	now := time.Now()
	if !e.writeDeadline.IsZero() && !now.Before(e.writeDeadline) {
		vn.mu.Unlock()
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(e.localAddr),
			Err:    os.ErrDeadlineExceeded,
		}
	}
	if !ok {
		vn.mu.Unlock()
		return 0, &net.OpError{
			Op:     "write",
			Net:    "udp",
			Source: cloneUDPAddr(e.localAddr),
			Err:    net.InvalidAddrError("invalid UDP destination address"),
		}
	}

	vn.pktStats.Sent++
	if vn.isPartitionedLocked(e.ap, dstAP) {
		vn.pktStats.Partitioned++
		vn.mu.Unlock()
		return len(p), nil
	}

	lk := linkKey{from: e.ap, to: dstAP}
	cfg := vn.packetConfigLocked(e.ap, dstAP)
	rng := vn.rngForLinkLocked(lk)

	if cfg.DropRate > 0 && rng.Float64() < cfg.DropRate {
		vn.pktStats.Dropped++
		vn.mu.Unlock()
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
		vn.pktStats.Truncated++
	}

	if cfg.CorruptRate > 0 && len(payload) > 0 && rng.Float64() < cfg.CorruptRate {
		byteIdx := rng.IntN(len(payload))
		bitIdx := uint(rng.IntN(8))
		payload[byteIdx] ^= byte(1 << bitIdx)
		vn.pktStats.Corrupted++
	}

	minD := cfg.MinDelay
	maxD := max(cfg.MaxDelay, minD)
	delay := minD
	if span := maxD - minD; span > 0 {
		delay += drawDurationInclusive(rng, span)
	}

	vn.linkSeq[lk]++
	pkt := routedPacket{
		link: lk, linkSeq: vn.linkSeq[lk], from: cloneUDPAddr(e.localAddr),
		data: payload, queueCap: cfg.QueueCap,
	}

	hasDup := cfg.DupRate > 0 && rng.Float64() < cfg.DupRate
	var dup routedPacket
	var dupDelay time.Duration
	if hasDup {
		var extra time.Duration
		if maxD > 0 {
			extra = time.Duration(rng.Int64N(int64(maxD)) + 1)
		}
		dupDelay = delay
		if extra > 0 && dupDelay <= math.MaxInt64-extra {
			dupDelay += extra
		}
		dup = pkt
		dup.isDup = true
		dup.from = cloneUDPAddr(e.localAddr)
		dup.data = append([]byte(nil), payload...)
		vn.pktStats.Duplicated++
	}

	if vn.isHeldLocked(e.ap, dstAP) {
		vn.holdPacketLocked(heldPacket{routedPacket: pkt, delay: delay})
		if hasDup {
			vn.holdPacketLocked(heldPacket{routedPacket: dup, delay: dupDelay})
		}
		vn.mu.Unlock()
		return len(p), nil
	}

	prevHead := time.Time{}
	hadHead := len(vn.inflight) > 0
	if hadHead {
		prevHead = vn.inflight[0].deliverAt
	}

	vn.enqueueSeq++
	heap.Push(&vn.inflight, inFlightPacket{routedPacket: pkt, deliverAt: now.Add(delay), seq: vn.enqueueSeq})
	if hasDup {
		vn.enqueueSeq++
		heap.Push(&vn.inflight, inFlightPacket{routedPacket: dup, deliverAt: now.Add(dupDelay), seq: vn.enqueueSeq})
	}

	vn.flushDueLocked(now)
	if len(vn.inflight) > 0 {
		if !vn.schedStarted {
			vn.schedStarted = true
			vn.wg.Add(1)
			go vn.runScheduler()
		} else if !hadHead || vn.inflight[0].deliverAt.Before(prevHead) {
			notifyChan(&vn.schedWake)
		}
	}
	vn.mu.Unlock()
	return len(p), nil
}

// Close closes e, unregisters its UDP port on [Net], discards unread queued
// datagrams, and wakes pending reads with [net.ErrClosed]. Close is idempotent.
func (e *PacketEndpoint) Close() error {
	vn := e.net
	vn.mu.Lock()
	e.closeLocked()
	vn.mu.Unlock()
	return nil
}

func (e *PacketEndpoint) closeLocked() {
	if !e.closed {
		e.closed = true
		e.queue = nil
		close(e.closedCh)
		if e.net.udpEndpoints[e.ap] == e {
			delete(e.net.udpEndpoints, e.ap)
		}
	}
}

// SetDeadline sets both the read and write deadlines on e.
func (e *PacketEndpoint) SetDeadline(t time.Time) error {
	vn := e.net
	vn.mu.Lock()
	e.readDeadline = t
	e.writeDeadline = t
	notifyChan(&e.readWake)
	vn.mu.Unlock()
	return nil
}

// SetReadDeadline sets the deadline for pending and future reads on e.
func (e *PacketEndpoint) SetReadDeadline(t time.Time) error {
	vn := e.net
	vn.mu.Lock()
	e.readDeadline = t
	notifyChan(&e.readWake)
	vn.mu.Unlock()
	return nil
}

// SetWriteDeadline sets the deadline for future writes on e.
func (e *PacketEndpoint) SetWriteDeadline(t time.Time) error {
	vn := e.net
	vn.mu.Lock()
	e.writeDeadline = t
	vn.mu.Unlock()
	return nil
}

// StreamListener is an in-memory [net.Listener] that draws a deterministic
// [StreamFault] per accepted connection. It wraps the server connection in a
// [FaultConn] when any fault is active.
type StreamListener struct {
	pipe    *PipeListener
	net     *Net
	ap      netip.AddrPort
	tcpAddr *net.TCPAddr
	seed    uint64

	pending    tcpDialQueue
	acceptWake chan struct{}

	mu               lock.Mutex
	cfg              StreamConfig
	acceptedByClient map[netip.AddrPort]uint64
	faults           []StreamFault
	stats            StreamStats
}

// NewStreamListener returns a standalone [StreamListener] not attached to a
// [Net]. Pair connections using [StreamListener.DialContext] and
// [StreamListener.Accept].
func NewStreamListener(seed uint64, cfg StreamConfig) *StreamListener {
	validateStreamConfig(cfg)
	return newStreamListener(seed, cfg, nil, netip.AddrPort{}, nil)
}

func newStreamListener(seed uint64, cfg StreamConfig, vn *Net, ap netip.AddrPort, tcpAddr *net.TCPAddr) *StreamListener {
	pipe := NewPipeListener()
	applyStreamBufferSize(pipe, cfg.ReadBufferSize)
	var acceptWake chan struct{}
	if vn != nil {
		acceptWake = make(chan struct{})
	}
	return &StreamListener{
		pipe:             pipe,
		net:              vn,
		ap:               ap,
		tcpAddr:          cloneTCPAddr(tcpAddr),
		seed:             seed,
		acceptWake:       acceptWake,
		cfg:              cfg,
		acceptedByClient: make(map[netip.AddrPort]uint64),
	}
}

func (l *StreamListener) acceptFromNet() (net.Conn, error) {
	n := l.net
	for {
		n.mu.Lock()
		if n.closed || l.isClosed() {
			n.mu.Unlock()
			return nil, net.ErrClosed
		}
		for i, pd := range l.pending {
			if pd.ended() {
				continue
			}
			if !n.isBlockedLocked(pd.cliAP, pd.srvAP) && !n.isBlockedLocked(pd.srvAP, pd.cliAP) {
				l.pending = slices.Delete(l.pending, i, i+1)
				pd.claimed = true
				n.streamStats.Dialed++
				l.mu.Lock()
				l.stats.Dialed++
				l.mu.Unlock()
				close(pd.accepted)
				n.mu.Unlock()
				return pd.srvConn, nil
			}
		}
		acceptWake := l.acceptWake
		partWake := n.partWake
		lnClosed := l.pipe.closed
		netClosed := n.closedCh
		n.mu.Unlock()

		select {
		case <-acceptWake:
		case <-partWake:
		case <-lnClosed:
			return nil, net.ErrClosed
		case <-netClosed:
			return nil, net.ErrClosed
		}
	}
}

func applyStreamBufferSize(pipe *PipeListener, readBufSize int) {
	if readBufSize == 0 {
		pipe.SetReadBufferSize(DefaultPipeBufferSize)
		return
	}
	pipe.SetReadBufferSize(readBufSize)
}

func (l *StreamListener) isClosed() bool {
	select {
	case <-l.pipe.closed:
		return true
	default:
		return false
	}
}

// SetConfig updates the [StreamConfig] for future connections. On a [Net],
// pending dials that have already created a pipe retain their configuration.
// It panics if cfg is invalid.
func (l *StreamListener) SetConfig(cfg StreamConfig) {
	validateStreamConfig(cfg)
	l.setConfigValidated(cfg)
}

func (l *StreamListener) setConfigValidated(cfg StreamConfig) {
	l.mu.Lock()
	l.cfg = cfg
	applyStreamBufferSize(l.pipe, cfg.ReadBufferSize)
	l.mu.Unlock()
}

// Config returns the listener's active [StreamConfig].
func (l *StreamListener) Config() StreamConfig {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.cfg
}

// Stats returns a snapshot of connection and fault counters on l.
func (l *StreamListener) Stats() StreamStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stats
}

// Faults returns a copy of the [StreamFault] values drawn for accepted
// connections in accept order.
func (l *StreamListener) Faults() []StreamFault {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]StreamFault, len(l.faults))
	copy(out, l.faults)
	return out
}

// DialContext connects to l, or to address across l's parent [Net] when l is
// bound on a [Net] and address is non-empty. When l is bound on a [Net],
// supported network values are "", "pipe", "tcp", "tcp4", and "tcp6";
// DialContext routes through [Net.DialContext] so virtual addresses, name
// resolution, and partition rules apply, and it returns [net.ErrClosed] once l
// is closed. When l is standalone, DialContext pairs directly over the
// underlying [PipeListener].
func (l *StreamListener) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if l.net != nil {
		if ctx == nil {
			panic("wiretest: nil Context")
		}
		dialNet := "tcp"
		switch network {
		case "", "pipe":
		case "tcp", "tcp4", "tcp6":
			dialNet = network
		default:
			return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
		}
		if l.isClosed() {
			return nil, &net.OpError{Op: "dial", Net: dialNet, Err: net.ErrClosed}
		}
		target := l.tcpAddr.String()
		if address != "" {
			target = address
		}
		return l.net.DialContext(ctx, dialNet, target)
	}
	c, err := l.pipe.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.stats.Dialed++
	l.mu.Unlock()
	return c, nil
}

// Accept waits for an inbound connection and draws a deterministic
// [StreamFault] from the listener seed. On a [Net], the draw also uses the local
// address the client dialed from, with port 0 for an allocated port, and how many
// connections l already accepted from that address. On a standalone listener,
// the draw uses the number of connections accepted so far. Concurrent Accept
// calls can swap the faults of consecutive connections. If any fault is active,
// Accept wraps the server connection with [WrapConn]. Otherwise Accept returns
// the underlying [*PipeConn] directly.
func (l *StreamListener) Accept() (net.Conn, error) {
	var (
		c   net.Conn
		err error
	)
	if l.net != nil {
		c, err = l.acceptFromNet()
	} else {
		c, err = l.pipe.Accept()
	}
	if err != nil {
		return nil, err
	}
	var dialCfg StreamConfig
	var hasDialCfg bool
	seed := l.seed
	var client netip.AddrPort
	if l.net != nil {
		dialCfg, client, hasDialCfg = l.net.dialInfoForConn(c)
		seed = hashAddrPort(l.seed, client)
	}
	l.mu.Lock()
	seq := l.acceptedByClient[client]
	l.acceptedByClient[client]++
	cfg := l.cfg
	if hasDialCfg {
		cfg = dialCfg
	}
	fault := drawStreamFault(seed, seq, cfg)
	l.faults = append(l.faults, fault)
	l.stats.Accepted++
	if fault.MaxSegment > 0 {
		l.stats.SegmentedConns++
	}
	if fault.Delay > 0 || fault.Jitter > 0 {
		l.stats.DelayedConns++
	}
	if fault.DisconnectAfterBytes > 0 {
		l.stats.Disconnects++
		if fault.ResetOnDisconnect {
			l.stats.Resets++
		}
	}
	l.mu.Unlock()

	if !fault.active() {
		if l.net != nil && !l.net.registerAcceptedStream(c, nil, fault) {
			_ = c.Close()
			return nil, net.ErrClosed
		}
		return c, nil
	}

	fc := WrapConn(c, fault)
	if l.net != nil && !l.net.registerAcceptedStream(c, fc, fault) {
		_ = fc.Close()
		return nil, net.ErrClosed
	}
	return fc, nil
}

// Close closes l and, when bound on a [Net], unregisters its TCP address so the
// port can be rebound. Close is idempotent.
func (l *StreamListener) Close() error {
	if l.net != nil {
		l.net.mu.Lock()
		defer l.net.mu.Unlock()
		l.net.unregisterListenerLocked(l)
	}
	return l.pipe.Close()
}

// Addr returns a cloned [*net.TCPAddr] when bound on a [Net], or the underlying
// pipe address for a standalone listener.
func (l *StreamListener) Addr() net.Addr {
	if l.tcpAddr != nil {
		return cloneTCPAddr(l.tcpAddr)
	}
	return l.pipe.Addr()
}

func drawDurationInclusive(rng *rand.Rand, maxVal time.Duration) time.Duration {
	if maxVal <= 0 {
		return 0
	}
	if maxVal == math.MaxInt64 {
		return time.Duration(rng.Uint64() & math.MaxInt64)
	}
	return time.Duration(rng.Int64N(int64(maxVal) + 1))
}

func drawStreamFault(seed, connSeq uint64, cfg StreamConfig) StreamFault {
	rng := rand.New(rand.NewPCG(seed, connSeq))

	minD := cfg.MinDelay
	maxD := max(cfg.MaxDelay, minD)
	delay := minD
	if span := maxD - minD; span > 0 {
		delay += drawDurationInclusive(rng, span)
	}

	var jitter time.Duration
	if cfg.MaxJitter > 0 {
		jitter = drawDurationInclusive(rng, cfg.MaxJitter)
		if jitter > 0 && delay > math.MaxInt64-(jitter-1) {
			jitter = 0
		}
	}

	var maxSeg int
	if cfg.MaxSegment > 0 {
		minSeg := max(cfg.MinSegment, 1)
		if cfg.MaxSegment > minSeg {
			maxSeg = minSeg + rng.IntN(cfg.MaxSegment-minSeg+1)
		} else {
			maxSeg = minSeg
		}
	} else if cfg.MinSegment > 0 {
		maxSeg = cfg.MinSegment
	}

	var discBytes int64
	var resetOnDisc bool
	if cfg.DisconnectRate > 0 && rng.Float64() < cfg.DisconnectRate {
		minB := max(cfg.MinDisconnectByte, 1)
		maxB := max(cfg.MaxDisconnectByte, minB)
		if span := maxB - minB; span > 0 {
			discBytes = minB + rng.Int64N(span+1)
		} else {
			discBytes = minB
		}
		if cfg.ResetRate > 0 && rng.Float64() < cfg.ResetRate {
			resetOnDisc = true
		}
	}

	return StreamFault{
		Delay:                delay,
		Jitter:               jitter,
		MaxSegment:           maxSeg,
		DisconnectAfterBytes: discBytes,
		ResetOnDisconnect:    resetOnDisc,
		Direction:            cfg.Direction,
		Seed:                 rng.Uint64(),
	}
}

type addrFamily uint8

const (
	famAny addrFamily = iota
	fam4
	fam6
)

func parseNetFamily(network, prefix string) (addrFamily, bool) {
	switch network {
	case prefix:
		return famAny, true
	case prefix + "4":
		return fam4, true
	case prefix + "6":
		return fam6, true
	default:
		return 0, false
	}
}

func defaultLoopbackFor(remIP netip.Addr) netip.Addr {
	if remIP.Is6() {
		return ipv6Loopback
	}
	return ipv4Loopback
}

func parseVirtualHostPort(address string, fam addrFamily, allowZeroPort, preferV6Default bool) (netip.Addr, int, error) {
	if address == "" {
		if !allowZeroPort {
			return netip.Addr{}, 0, net.InvalidAddrError("missing address")
		}
		address = ":0"
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	var port int
	if portStr == "" {
		if !allowZeroPort {
			return netip.Addr{}, 0, net.InvalidAddrError("missing port")
		}
		port = 0
	} else {
		port, err = strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 || (!allowZeroPort && port == 0) {
			return netip.Addr{}, 0, net.InvalidAddrError("invalid port")
		}
	}

	useV6Default := fam == fam6 || (fam == famAny && preferV6Default)
	if host == "" || strings.EqualFold(host, "localhost") {
		if useV6Default {
			return ipv6Loopback, port, nil
		}
		return ipv4Loopback, port, nil
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, err
	}
	ip = ip.WithZone("").Unmap()
	if fam == fam4 && ip.Is6() {
		return netip.Addr{}, 0, net.InvalidAddrError("non-IPv4 address")
	}
	if fam == fam6 && ip.Is4() {
		return netip.Addr{}, 0, net.InvalidAddrError("non-IPv6 address")
	}
	if ip.IsUnspecified() {
		return defaultLoopbackFor(ip), port, nil
	}
	return ip, port, nil
}

func parseLocalDialAddr(address string, fam addrFamily, preferV6Default bool) (netip.Addr, int, addrFamily, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return netip.Addr{}, 0, fam, err
	}
	var port int
	if portStr != "" {
		port, err = strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return netip.Addr{}, 0, fam, net.InvalidAddrError("invalid port")
		}
	}

	useV6Default := fam == fam6 || (fam == famAny && preferV6Default)
	if host == "" || strings.EqualFold(host, "localhost") {
		if useV6Default {
			return ipv6Loopback, port, fam, nil
		}
		return ipv4Loopback, port, fam, nil
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, fam, err
	}
	ip = ip.WithZone("").Unmap()
	if fam == fam4 && ip.Is6() {
		return netip.Addr{}, 0, fam, net.InvalidAddrError("non-IPv4 address")
	}
	if fam == fam6 && ip.Is4() {
		return netip.Addr{}, 0, fam, net.InvalidAddrError("non-IPv6 address")
	}
	if ip.Is6() {
		if ip.IsUnspecified() {
			return ipv6Loopback, port, fam6, nil
		}
		return ip, port, fam6, nil
	}
	if ip.IsUnspecified() {
		return ipv4Loopback, port, fam4, nil
	}
	return ip, port, fam4, nil
}

func resolvePacketDestAddrPort(addr net.Addr, senderIs6 bool) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	fam := fam4
	if senderIs6 {
		fam = fam6
	}
	if u, ok := addr.(*net.UDPAddr); ok {
		if u == nil || u.Port <= 0 || u.Port > 65535 {
			return netip.AddrPort{}, false
		}
		if len(u.IP) == 0 {
			if senderIs6 {
				return netip.AddrPortFrom(ipv6Loopback, uint16(u.Port)), true
			}
			return netip.AddrPortFrom(ipv4Loopback, uint16(u.Port)), true
		}
		ip, ok := netip.AddrFromSlice(u.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		ip = ip.WithZone("").Unmap()
		if ip.IsUnspecified() {
			if ip.Is6() != senderIs6 {
				return netip.AddrPort{}, false
			}
			if senderIs6 {
				return netip.AddrPortFrom(ipv6Loopback, uint16(u.Port)), true
			}
			return netip.AddrPortFrom(ipv4Loopback, uint16(u.Port)), true
		}
		if ip.Is6() != senderIs6 {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip, uint16(u.Port)), true
	}
	ip, port, err := parseVirtualHostPort(addr.String(), fam, false, senderIs6)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}

func mustLinkKey(method string, from, to net.Addr) linkKey {
	fromSel, ok1 := parseAddrSelector(from)
	toSel, ok2 := parseAddrSelector(to)
	if !ok1 || !ok2 {
		panic(fmt.Sprintf("wiretest: %s requires valid addresses, got (%v, %v)", method, from, to))
	}
	return linkKey{from: fromSel, to: toSel}
}

func parseAddrSelector(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil {
			return netip.AddrPort{}, false
		}
		return selectorFromIPPort(a.IP, a.Port)
	case *net.TCPAddr:
		if a == nil {
			return netip.AddrPort{}, false
		}
		return selectorFromIPPort(a.IP, a.Port)
	case *net.IPAddr:
		if a == nil {
			return netip.AddrPort{}, false
		}
		return selectorFromIPPort(a.IP, 0)
	case pipeAddr:
		return netip.AddrPort{}, false
	default:
		s := addr.String()
		if host, portStr, err := net.SplitHostPort(s); err == nil {
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 0 || port > 65535 {
				return netip.AddrPort{}, false
			}
			if host == "" {
				if port == 0 {
					return netip.AddrPort{}, false
				}
				return netip.AddrPortFrom(ipv4Loopback, uint16(port)), true
			}
			if strings.EqualFold(host, "localhost") {
				return netip.AddrPortFrom(ipv4Loopback, uint16(port)), true
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return netip.AddrPort{}, false
			}
			ip = ip.WithZone("").Unmap()
			if ip.IsUnspecified() {
				if port == 0 {
					return netip.AddrPort{}, false
				}
				return netip.AddrPortFrom(defaultLoopbackFor(ip), uint16(port)), true
			}
			return netip.AddrPortFrom(ip, uint16(port)), true
		}
		if strings.EqualFold(s, "localhost") {
			return netip.AddrPortFrom(ipv4Loopback, 0), true
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return netip.AddrPort{}, false
		}
		ip = ip.WithZone("").Unmap()
		if ip.IsUnspecified() {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ip, 0), true
	}
}

func selectorFromIPPort(rawIP net.IP, port int) (netip.AddrPort, bool) {
	if port < 0 || port > 65535 {
		return netip.AddrPort{}, false
	}
	if len(rawIP) == 0 {
		if port == 0 {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(ipv4Loopback, uint16(port)), true
	}
	ip, ok := netip.AddrFromSlice(rawIP)
	if !ok {
		return netip.AddrPort{}, false
	}
	ip = ip.WithZone("").Unmap()
	if ip.IsUnspecified() {
		if port == 0 {
			return netip.AddrPort{}, false
		}
		return netip.AddrPortFrom(defaultLoopbackFor(ip), uint16(port)), true
	}
	return netip.AddrPortFrom(ip, uint16(port)), true
}

func tcpAddrFromAddrPort(ap netip.AddrPort) *net.TCPAddr {
	return &net.TCPAddr{
		IP:   netIPFromAddr(ap.Addr()),
		Port: int(ap.Port()),
	}
}

func udpAddrFromAddrPort(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{
		IP:   netIPFromAddr(ap.Addr()),
		Port: int(ap.Port()),
	}
}

func netIPFromAddr(addr netip.Addr) net.IP {
	if addr.Is4() {
		a4 := addr.As4()
		return net.IPv4(a4[0], a4[1], a4[2], a4[3]).To4()
	}
	a16 := addr.As16()
	return append(net.IP(nil), a16[:]...)
}

func cloneUDPAddrIfNonNil(addr *net.UDPAddr) net.Addr {
	if addr == nil {
		return nil
	}
	return cloneUDPAddr(addr)
}
