package wiretest

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/amikai/antlion/internal/lock"
	"github.com/amikai/antlion/wiretest/internal/core"
)

const (
	firstEphemeralPort = 40000
	lastEphemeralPort  = 65535
)

var (
	ipv4Loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	ipv6Loopback = netip.AddrFrom16([16]byte{15: 1})
	ipv4Bcast    = netip.AddrFrom4([4]byte{255, 255, 255, 255})

	errWriteToConnected = net.ErrWriteToConnected
	errWriteUnconnected = syscall.EDESTADDRREQ

	_ net.PacketConn = (*PacketEndpoint)(nil)
	_ net.Conn       = (*PacketEndpoint)(nil)
	_ net.Listener   = (*StreamListener)(nil)
)

type linkKey struct {
	from netip.AddrPort
	to   netip.AddrPort
}

func (sel linkKey) covers(target linkKey) bool {
	return selectorCovers(sel.from, target.from) && selectorCovers(sel.to, target.to)
}

func selectorCovers(sel, target netip.AddrPort) bool {
	if sel.Addr() != target.Addr() {
		if !sel.Addr().IsUnspecified() || sel.Addr().Is4() != target.Addr().Is4() {
			return false
		}
	}
	return sel.Port() == 0 || sel.Port() == target.Port()
}

func selectorCoversDual(sel, target netip.AddrPort, dual bool) bool {
	if selectorCovers(sel, target) {
		return true
	}
	if dual && target.Addr().Is4() {
		return selectorCovers(sel, netip.AddrPortFrom(netip.IPv6Unspecified(), target.Port()))
	}
	return false
}

type routedPacket struct {
	fromHost hostID
	toHost   hostID
	link     linkKey
	linkSeq  uint64
	isDup    bool
	from     netip.AddrPort
	data     []byte
	queueCap int
	origDel  time.Duration
}

type heldPacket struct {
	routedPacket
	delay time.Duration
}

type eventKind uint8

const (
	evPacketDeliver eventKind = iota + 1
	evBlackholeCheck
	evKeepAliveCheck
)

type scheduledEvent struct {
	kind     eventKind
	pkt      routedPacket
	stream   *activeStream
	fromCli  bool
	writeSeq uint64
	bhGen    uint64
	kaGen    uint64
}

type traceDispatch struct {
	ev      TraceEvent
	payload []byte
}

type packetPolicyEntry struct {
	id  uint64
	pol PacketPolicy
}

type packetHookFunc func(PacketInfo) PacketAction

func (f packetHookFunc) PreFanout(PacketInfo) (PacketAction, error) { return PacketAction{}, nil }

func (f packetHookFunc) PostFanout(info PacketInfo) (PacketAction, bool) {
	act := f(info)
	return act, act.isExplicit()
}

type connHookEntry struct {
	id   uint64
	hook ConnHook
}

type observerEntry struct {
	id  uint64
	obs Observer
}

type activeStream struct {
	seq                 uint64
	clientSeq           uint64
	ln                  *StreamListener
	cliHost             hostID
	srvHost             hostID
	dialedAP            netip.AddrPort
	cliAP               netip.AddrPort
	srvAP               netip.AddrPort
	cliAddr             net.Addr
	srvAddr             net.Addr
	srvConn             *StreamConn
	cliConn             *StreamConn
	dialC2SCfg          StreamConfig
	dialS2CCfg          StreamConfig
	srvDualStack        bool
	accepted            bool
	disconnected        bool
	resetRecorded       bool
	resetClaimed        bool
	cliCloseClaimed     bool
	srvCloseClaimed     bool
	cliCrashed          bool
	srvCrashed          bool
	cliToSrvBlocked     bool
	srvToCliBlocked     bool
	cliToSrvPartBlocked bool
	srvToCliPartBlocked bool
	dirty               bool
	synthEpochSeq       uint64
	cliUnackedSeq       uint64
	cliUnackedSince     time.Time
	srvUnackedSeq       uint64
	srvUnackedSince     time.Time
	cliBlackholeSeq     uint64
	srvBlackholeSeq     uint64
	cliBlackholeGen     uint64
	srvBlackholeGen     uint64
	cliBlackholeTimeout time.Duration
	srvBlackholeTimeout time.Duration
	cliKeepAliveGen     uint64
	srvKeepAliveGen     uint64
	cliKeepAliveOn      bool
	srvKeepAliveOn      bool
	cliKeepAliveCfg     net.KeepAliveConfig
	srvKeepAliveCfg     net.KeepAliveConfig
}

func (st *activeStream) isTerminatedLocked() bool {
	if st.cliCrashed || st.srvCrashed || st.disconnected || st.resetClaimed || (st.cliCloseClaimed && st.srvCloseClaimed) {
		return true
	}
	cliSnap := st.cliConn.end.Snapshot()
	srvSnap := st.srvConn.end.Snapshot()
	if cliSnap.Aborted || srvSnap.Aborted {
		return true
	}
	if cliSnap.State == core.LifeDisconnected || srvSnap.State == core.LifeDisconnected {
		return true
	}
	return cliSnap.State != core.LifeOpen && srvSnap.State != core.LifeOpen
}

type hostPortKey struct {
	host hostID
	ip   netip.Addr
}

// Net is an in-memory IPv4 and IPv6 virtual network switch that routes TCP
// streams ([StreamListener], [StreamConn]) and UDP datagrams ([PacketEndpoint])
// across isolated [Host] namespaces.
//
// Topology methods change reachability at runtime: [Net.SetPartition],
// [Net.PartitionHalves], [Net.PartitionBridge], [Net.PartitionMajoritiesRing],
// and [Net.Isolate] blackhole traffic ([Net.Heal] and [Net.HealAll] restore
// it); [Net.Hold] queues datagrams and stream writes in flight until
// [Net.Release] or [Net.ReleaseAll] delivers them together; and
// [Net.RefuseDials], [Net.CloseConnections], and [Net.ResetConnections] reject
// or cut TCP streams. Address parameters act as selectors: a [*net.TCPAddr] or
// [*net.UDPAddr] with a non-zero port matches one endpoint, while a
// [*net.IPAddr] or port 0 matches all ports on that IP.
//
// [StreamConfig] and [PacketConfig] configure seeded link faults switch-wide or
// on one directed path ([Net.SetLinkStreamConfig], [Net.SetLinkPacketConfig]).
// [Net.AddPacketHook], [Net.AddPacketPolicy], and [Net.AddConnHook] intercept
// individual datagrams or TCP handshakes and accepts, and [Net.AddObserver]
// delivers [TraceEvent] records to [TraceBuffer] or custom [Observer] taps.
//
// Sending UDP to a partitioned, isolated, paused, or lossy path returns
// (len(p), nil) like an OS UDP socket dropping packets downstream; sending on a
// closed endpoint or to an incompatible address family returns an error
// immediately. [StreamListener.Accept] timeout errors report "tcp" and
// [PacketEndpoint] deadline errors report "udp" in [*net.OpError.Net] rather
// than family-specific names.
//
// When running inside [testing/synctest.Test], create [Net] and all of its
// hosts and endpoints inside the bubble callback and call [Net.Close] before
// returning; crossing a bubble boundary panics under [testing/synctest].
type Net struct {
	mu        lock.Mutex
	seed      uint64
	pktCfg    PacketConfig
	streamCfg StreamConfig
	resolver  *net.Resolver

	closeCtx    context.Context
	closeCancel context.CancelFunc
	closed      bool
	closedCh    chan struct{}
	partWake    chan struct{}

	events          core.EventHeap[scheduledEvent]
	inFlightPackets int
	sched           *core.Scheduler

	nextHostID  hostID
	nextAutoIP  uint32
	hosts       map[hostID]*hostState
	ipToHost    map[netip.Addr]hostID
	subnetBcast map[netip.Addr]bool

	tcpPortOffsets map[hostPortKey]int
	udpPortOffsets map[hostPortKey]int
	tcpListeners   map[hostAddrPort]*StreamListener
	tcpClientPorts map[hostAddrPort]uint64
	dialTagSeq     uint64
	udpEndpoints   map[hostAddrPort]*PacketEndpoint
	streams        map[*StreamConn]*activeStream

	blockedDials tcpDialQueue

	partitions     map[linkKey]bool
	isolated       map[netip.AddrPort]bool
	holds          map[linkKey]bool
	refused        map[netip.AddrPort]bool
	held           []heldPacket
	linkPktCfgs    map[linkKey]PacketConfig
	linkStreamCfgs map[linkKey]StreamConfig

	linkRNGs map[linkKey]*packetFaultRNG
	pktSeq   map[linkKey]uint64
	maxDeliv map[linkKey]uint64
	traceSeq uint64
	connSeq  uint64

	nextHookID     uint64
	packetPolicies []packetPolicyEntry
	connHooks      []connHookEntry
	policyFactory  StreamPolicyFactory
	observers      []observerEntry
	traceQueue     []traceDispatch
	traceHead      int
	traceDraining  bool
	tracePending   atomic.Bool

	pktStats    PacketStats
	streamStats StreamStats
}

// NewNet creates a virtual network switch seeded deterministically by seed.
func NewNet(seed uint64) *Net {
	ctx, cancel := context.WithCancel(context.Background())
	n := &Net{
		seed:           seed,
		closeCtx:       ctx,
		closeCancel:    cancel,
		closedCh:       make(chan struct{}),
		partWake:       make(chan struct{}),
		nextHostID:     defaultHostID,
		hosts:          map[hostID]*hostState{defaultHostID: {id: defaultHostID, groups: make(map[netip.Addr]bool)}},
		ipToHost:       make(map[netip.Addr]hostID),
		subnetBcast:    make(map[netip.Addr]bool),
		tcpPortOffsets: make(map[hostPortKey]int),
		udpPortOffsets: make(map[hostPortKey]int),
		tcpListeners:   make(map[hostAddrPort]*StreamListener),
		tcpClientPorts: make(map[hostAddrPort]uint64),
		udpEndpoints:   make(map[hostAddrPort]*PacketEndpoint),
		streams:        make(map[*StreamConn]*activeStream),
		partitions:     make(map[linkKey]bool),
		isolated:       make(map[netip.AddrPort]bool),
		holds:          make(map[linkKey]bool),
		refused:        make(map[netip.AddrPort]bool),
		linkPktCfgs:    make(map[linkKey]PacketConfig),
		linkStreamCfgs: make(map[linkKey]StreamConfig),
		linkRNGs:       make(map[linkKey]*packetFaultRNG),
		pktSeq:         make(map[linkKey]uint64),
		maxDeliv:       make(map[linkKey]uint64),
	}
	n.sched = core.NewScheduler(
		&n.mu,
		&n.closed,
		n.closedCh,
		func() (time.Time, bool) {
			ev, ok := n.events.Peek()
			if !ok {
				return time.Time{}, false
			}
			return ev.At, true
		},
		func(now time.Time) func() {
			aborts := n.flushDueLocked(now)
			if !n.tracePending.Load() && len(aborts) == 0 {
				return nil
			}
			return func() {
				n.finishPostUnlock(aborts)
			}
		},
	)
	return n
}

func (n *Net) finishPostUnlock(aborts []*StreamConn) {
	if len(aborts) > 0 {
		n.abortStreamLocalAfterUnlock(aborts)
	}
	n.dispatchTrace()
}

// AddPacketPolicy appends a two-phase [PacketPolicy] and returns an idempotent
// remove function. Panics if p is nil.
func (n *Net) AddPacketPolicy(p PacketPolicy) func() {
	if p == nil {
		panic("wiretest: nil PacketPolicy")
	}
	n.mu.Lock()
	n.nextHookID++
	id := n.nextHookID
	n.packetPolicies = append(n.packetPolicies, packetPolicyEntry{id: id, pol: p})
	n.mu.Unlock()
	return func() {
		n.mu.Lock()
		n.packetPolicies = slices.DeleteFunc(n.packetPolicies, func(e packetPolicyEntry) bool { return e.id == id })
		n.mu.Unlock()
	}
}

// AddPacketHook appends a Post-Fanout callback to the packet policy chain and
// returns an idempotent remove function. Returning a non-zero PacketAction
// short-circuits subsequent policies. Panics if fn is nil.
func (n *Net) AddPacketHook(fn func(PacketInfo) PacketAction) func() {
	if fn == nil {
		panic("wiretest: nil packet hook")
	}
	return n.AddPacketPolicy(packetHookFunc(fn))
}

// AddConnHook appends a [ConnHook] (OnHandshake / OnAccept) to n and returns
// an idempotent remove function.
func (n *Net) AddConnHook(h ConnHook) func() {
	n.mu.Lock()
	n.nextHookID++
	id := n.nextHookID
	n.connHooks = append(n.connHooks, connHookEntry{id: id, hook: h})
	n.mu.Unlock()
	return func() {
		n.mu.Lock()
		n.connHooks = slices.DeleteFunc(n.connHooks, func(e connHookEntry) bool { return e.id == id })
		n.mu.Unlock()
	}
}

// SetStreamPolicyFactory installs or clears the [StreamPolicyFactory] used for
// newly established TCP streams.
func (n *Net) SetStreamPolicyFactory(f StreamPolicyFactory) {
	n.mu.Lock()
	n.policyFactory = f
	n.mu.Unlock()
}

// AddObserver appends a read-only [Observer] tap and returns an idempotent
// remove function. When no observers are attached, zero trace allocations
// occur. Panics if obs is nil.
func (n *Net) AddObserver(obs Observer) func() {
	if obs == nil {
		panic("wiretest: nil Observer")
	}
	n.mu.Lock()
	n.nextHookID++
	id := n.nextHookID
	n.observers = append(n.observers, observerEntry{id: id, obs: obs})
	n.mu.Unlock()
	return func() {
		n.mu.Lock()
		n.observers = slices.DeleteFunc(n.observers, func(e observerEntry) bool { return e.id == id })
		n.mu.Unlock()
	}
}

// SetResolver installs a custom DNS resolver used for non-literal hostnames.
func (n *Net) SetResolver(r *net.Resolver) {
	n.mu.Lock()
	n.resolver = r
	n.mu.Unlock()
}

// Resolver returns the configured custom resolver, or nil.
func (n *Net) Resolver() *net.Resolver {
	n.mu.Lock()
	r := n.resolver
	n.mu.Unlock()
	return r
}

func (n *Net) recordTraceLocked(ev TraceEvent, payload []byte) {
	if len(n.observers) == 0 {
		return
	}
	n.traceSeq++
	ev.Seq = n.traceSeq
	ev.PayloadLen = len(payload)
	n.traceQueue = append(n.traceQueue, traceDispatch{ev: ev, payload: payload})
	n.tracePending.Store(true)
}

func (n *Net) dispatchTrace() {
	if !n.tracePending.Load() {
		return
	}
	n.mu.Lock()
	if n.traceDraining || n.traceHead >= len(n.traceQueue) {
		n.mu.Unlock()
		return
	}
	n.traceDraining = true
	finished := false
	defer func() {
		if !finished {
			n.mu.Lock()
			n.traceDraining = false
			n.mu.Unlock()
		}
	}()
	var obsBuf [4]Observer
	for n.traceHead < len(n.traceQueue) {
		if len(n.observers) == 0 {
			clear(n.traceQueue)
			n.traceQueue = n.traceQueue[:0]
			n.traceHead = 0
			n.tracePending.Store(false)
			break
		}
		d := n.traceQueue[n.traceHead]
		n.traceQueue[n.traceHead] = traceDispatch{}
		n.traceHead++
		if n.traceHead == len(n.traceQueue) {
			n.traceQueue = n.traceQueue[:0]
			n.traceHead = 0
			n.tracePending.Store(false)
		} else if n.traceHead >= 64 && n.traceHead*2 >= len(n.traceQueue) {
			rem := copy(n.traceQueue, n.traceQueue[n.traceHead:])
			clear(n.traceQueue[rem:])
			n.traceQueue = n.traceQueue[:rem]
			n.traceHead = 0
		}
		var obs []Observer
		if len(n.observers) <= len(obsBuf) {
			obs = obsBuf[:len(n.observers)]
		} else {
			obs = make([]Observer, len(n.observers))
		}
		for i, e := range n.observers {
			obs[i] = e.obs
		}
		n.mu.Unlock()
		for _, o := range obs {
			o.OnEvent(d.ev, d.payload)
		}
		n.mu.Lock()
	}
	n.traceDraining = false
	finished = true
	n.mu.Unlock()
}

func (n *Net) snapshotPacketPoliciesLocked() []PacketPolicy {
	if len(n.packetPolicies) == 0 {
		return nil
	}
	out := make([]PacketPolicy, len(n.packetPolicies))
	for i, e := range n.packetPolicies {
		out[i] = e.pol
	}
	return out
}

func (n *Net) snapshotConnHooksLocked(ln *StreamListener) []ConnHook {
	var out []ConnHook
	for _, e := range n.connHooks {
		out = append(out, e.hook)
	}
	if ln != nil {
		ln.mu.Lock()
		for _, e := range ln.hooks {
			out = append(out, e.hook)
		}
		ln.mu.Unlock()
	}
	return out
}

func runHandshakeHooks(hooks []ConnHook, info ConnInfo) {
	for _, h := range hooks {
		if h.OnHandshake != nil {
			h.OnHandshake(info)
		}
	}
}

func runAcceptHooks(hooks []ConnHook, info ConnInfo) {
	for _, h := range hooks {
		if h.OnAccept != nil {
			h.OnAccept(info)
		}
	}
}

func (n *Net) ensureAutoHostIPLocked(hs *hostState, is6 bool) netip.Addr {
	if is6 {
		if hs.autoV6.IsValid() {
			return hs.autoV6
		}
		for range 131070 {
			n.nextAutoIP++
			seq := n.nextAutoIP
			if seq == 0 {
				n.nextAutoIP++
				seq = n.nextAutoIP
			}
			var b [16]byte
			b[0], b[1], b[2], b[3] = 0xfd, 0xff, 0xff, 0xff
			binary.BigEndian.PutUint32(b[12:], seq)
			ip := netip.AddrFrom16(b)
			if _, used := n.ipToHost[ip]; !used {
				hs.autoV6 = ip
				n.ipToHost[ip] = hs.id
				return ip
			}
		}
		return ipv6Loopback
	}
	if hs.autoV4.IsValid() {
		return hs.autoV4
	}
	for range 131070 {
		n.nextAutoIP++
		offset := (n.nextAutoIP-1)%131070 + 1
		ip := netip.AddrFrom4([4]byte{198, byte(18 + (offset >> 16)), byte(offset >> 8), byte(offset)})
		if _, used := n.ipToHost[ip]; !used {
			hs.autoV4 = ip
			n.ipToHost[ip] = hs.id
			return ip
		}
	}
	return ipv4Loopback
}

func (n *Net) ensureHostForIPLocked(ip netip.Addr) hostID {
	ip = ip.WithZone("").Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || !ip.IsValid() {
		return defaultHostID
	}
	if id, ok := n.ipToHost[ip]; ok {
		return id
	}
	n.nextHostID++
	id := n.nextHostID
	n.hosts[id] = &hostState{
		id:       id,
		prefixes: []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())},
		ips:      []netip.Addr{ip},
		groups:   make(map[netip.Addr]bool),
	}
	n.ipToHost[ip] = id
	return id
}

func (n *Net) resolveHostForAddrPortLocked(explicit hostID, ap netip.AddrPort) (hostID, error) {
	ip := ap.Addr().WithZone("").Unmap()
	if explicit != 0 {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return explicit, nil
		}
		if owner, ok := n.ipToHost[ip]; ok && owner != explicit {
			return 0, syscall.EADDRNOTAVAIL
		}
		hs := n.hosts[explicit]
		if hs != nil && !hs.ownsIP(ip) {
			return 0, syscall.EADDRNOTAVAIL
		}
		return explicit, nil
	}
	return n.ensureHostForIPLocked(ip), nil
}

func parseVirtualHostPort(address string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("wiretest: invalid port %q", portStr)
	}
	if host == "" {
		return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port)), nil
	}
	if strings.EqualFold(host, "localhost") {
		return netip.AddrPortFrom(ipv4Loopback, uint16(port)), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("wiretest: invalid IP %q: %w", host, err)
	}
	return netip.AddrPortFrom(ip.WithZone("").Unmap(), uint16(port)), nil
}

func parseVirtualNetworkFamily(network, kind string) (family string, err error) {
	switch network {
	case kind:
		return "", nil
	case kind + "4":
		return "4", nil
	case kind + "6":
		return "6", nil
	default:
		return "", net.UnknownNetworkError(network)
	}
}

type parsedBindAddr struct {
	ap          netip.AddrPort
	v6Only      bool
	unspecified bool
	localhost   bool
}

func parseBindSpec(address, family string) (parsedBindAddr, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return parsedBindAddr{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return parsedBindAddr{}, fmt.Errorf("wiretest: invalid port %q", portStr)
	}
	var ip netip.Addr
	switch {
	case host == "":
		switch family {
		case "4":
			return parsedBindAddr{ap: netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port)), unspecified: true}, nil
		case "6":
			return parsedBindAddr{ap: netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(port)), v6Only: true, unspecified: true}, nil
		default:
			return parsedBindAddr{ap: netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(port)), unspecified: true}, nil
		}
	case strings.EqualFold(host, "localhost"):
		if family == "6" {
			return parsedBindAddr{ap: netip.AddrPortFrom(ipv6Loopback, uint16(port)), v6Only: true, localhost: true}, nil
		}
		return parsedBindAddr{ap: netip.AddrPortFrom(ipv4Loopback, uint16(port)), localhost: true}, nil
	default:
		parsed, perr := netip.ParseAddr(host)
		if perr != nil {
			return parsedBindAddr{}, fmt.Errorf("wiretest: invalid IP %q: %w", host, perr)
		}
		ip = parsed.WithZone("").Unmap()
	}
	ap, v6Only, err := normalizeBindAddr(netip.AddrPortFrom(ip, uint16(port)), family)
	if err != nil {
		return parsedBindAddr{}, err
	}
	return parsedBindAddr{ap: ap, v6Only: v6Only}, nil
}

func (n *Net) resolveBindHostAndAddrLocked(explicit hostID, fam string, spec parsedBindAddr) (hostID, netip.AddrPort, bool, error) {
	ap := spec.ap
	v6Only := spec.v6Only
	if explicit != 0 {
		hs := n.hosts[explicit]
		if hs != nil && len(hs.ips) > 0 {
			allowV4 := hs.hasFamily(false)
			allowV6 := hs.hasFamily(true)
			if (fam == "4" && !allowV4) || (fam == "6" && !allowV6) {
				return 0, netip.AddrPort{}, false, syscall.EAFNOSUPPORT
			}
			switch {
			case spec.unspecified:
				if fam == "" {
					if allowV4 && !allowV6 {
						ap = netip.AddrPortFrom(netip.IPv4Unspecified(), ap.Port())
						v6Only = false
					} else if !allowV4 && allowV6 {
						ap = netip.AddrPortFrom(netip.IPv6Unspecified(), ap.Port())
						v6Only = true
					}
				}
			case spec.localhost:
				if fam == "" && !allowV4 && allowV6 {
					ap = netip.AddrPortFrom(ipv6Loopback, ap.Port())
					v6Only = true
				}
			default:
				if (ap.Addr().Is4() && !allowV4) || (ap.Addr().Is6() && !allowV6) {
					return 0, netip.AddrPort{}, false, syscall.EAFNOSUPPORT
				}
				if !allowV4 && allowV6 && ap.Addr().IsUnspecified() {
					v6Only = true
				}
			}
		}
	}
	hid, err := n.resolveHostForAddrPortLocked(explicit, ap)
	if err != nil {
		return 0, netip.AddrPort{}, false, err
	}
	return hid, ap, v6Only, nil
}

func normalizeBindAddr(ap netip.AddrPort, family string) (netip.AddrPort, bool, error) {
	ip := ap.Addr().WithZone("").Unmap()
	switch family {
	case "4":
		if ip.IsUnspecified() {
			ip = netip.IPv4Unspecified()
		} else if !ip.Is4() {
			return netip.AddrPort{}, false, syscall.EAFNOSUPPORT
		}
		return netip.AddrPortFrom(ip, ap.Port()), false, nil
	case "6":
		if ip.IsUnspecified() {
			ip = netip.IPv6Unspecified()
		} else if !ip.Is6() {
			return netip.AddrPort{}, false, syscall.EAFNOSUPPORT
		}
		return netip.AddrPortFrom(ip, ap.Port()), true, nil
	default:
		return netip.AddrPortFrom(ip, ap.Port()), false, nil
	}
}

type addrBinding interface {
	addrKeyed
	isV6Only() bool
}

func bindingsOverlap(apA netip.AddrPort, v6OnlyA bool, apB netip.AddrPort, v6OnlyB bool) bool {
	if apA.Port() != apB.Port() {
		return false
	}
	ipA, ipB := apA.Addr(), apB.Addr()
	if ipA == ipB {
		return true
	}
	v4WildA := ipA.IsUnspecified() && (ipA.Is4() || !v6OnlyA)
	v6WildA := ipA.IsUnspecified() && ipA.Is6()
	v4WildB := ipB.IsUnspecified() && (ipB.Is4() || !v6OnlyB)
	v6WildB := ipB.IsUnspecified() && ipB.Is6()
	if ipA.IsUnspecified() && ipB.IsUnspecified() {
		return (v4WildA && v4WildB) || (v6WildA && v6WildB)
	}
	if ipA.IsUnspecified() {
		return (ipB.Is4() && v4WildA) || (ipB.Is6() && v6WildA)
	}
	if ipB.IsUnspecified() {
		return (ipA.Is4() && v4WildB) || (ipA.Is6() && v6WildB)
	}
	return false
}

func hasOverlappingBindingLocked[V addrBinding](m map[hostAddrPort]V, hid hostID, ap netip.AddrPort, v6Only bool) bool {
	if _, exists := m[hostAddrPort{host: hid, ap: ap}]; exists {
		return true
	}
	ip := ap.Addr()
	port := ap.Port()
	if ip.IsUnspecified() {
		for k, v := range m {
			if k.host != hid || k.ap.Port() != port {
				continue
			}
			if bindingsOverlap(ap, v6Only, k.ap, v.isV6Only()) {
				return true
			}
		}
		return false
	}
	if ip.Is4() {
		if _, exists := m[hostAddrPort{host: hid, ap: netip.AddrPortFrom(netip.IPv4Unspecified(), port)}]; exists {
			return true
		}
	}
	if v, exists := m[hostAddrPort{host: hid, ap: netip.AddrPortFrom(netip.IPv6Unspecified(), port)}]; exists {
		if ip.Is6() || !v.isV6Only() {
			return true
		}
	}
	return false
}

func (n *Net) hasOverlappingTCPClientPortLocked(hid hostID, ap netip.AddrPort, v6Only bool) bool {
	if n.tcpClientPorts[hostAddrPort{host: hid, ap: ap}] != 0 {
		return true
	}
	if !ap.Addr().IsUnspecified() {
		return false
	}
	port := ap.Port()
	for k := range n.tcpClientPorts {
		if k.host != hid || k.ap.Port() != port {
			continue
		}
		if bindingsOverlap(ap, v6Only, k.ap, false) {
			return true
		}
	}
	return false
}

func (n *Net) allocTCPPortLocked(hid hostID, ip netip.Addr, v6Only bool) (uint16, error) {
	span := lastEphemeralPort - firstEphemeralPort + 1
	kp := hostPortKey{host: hid, ip: ip}
	off := n.tcpPortOffsets[kp]
	for i := range span {
		p := uint16(firstEphemeralPort + (off+i)%span)
		ap := netip.AddrPortFrom(ip, p)
		if n.hasOverlappingTCPClientPortLocked(hid, ap, v6Only) {
			continue
		}
		if hasOverlappingBindingLocked(n.tcpListeners, hid, ap, v6Only) {
			continue
		}
		n.tcpPortOffsets[kp] = (off + i + 1) % span
		return p, nil
	}
	return 0, syscall.EADDRNOTAVAIL
}

func (n *Net) allocUDPPortLocked(hid hostID, ip netip.Addr, v6Only bool) (uint16, error) {
	span := lastEphemeralPort - firstEphemeralPort + 1
	kp := hostPortKey{host: hid, ip: ip}
	off := n.udpPortOffsets[kp]
	for i := range span {
		p := uint16(firstEphemeralPort + (off+i)%span)
		ap := netip.AddrPortFrom(ip, p)
		if hasOverlappingBindingLocked(n.udpEndpoints, hid, ap, v6Only) {
			continue
		}
		n.udpPortOffsets[kp] = (off + i + 1) % span
		return p, nil
	}
	return 0, syscall.EADDRNOTAVAIL
}

func (n *Net) isDualStackAddrLocked(hid hostID, ap netip.AddrPort) bool {
	if !ap.Addr().Is4() || ap.Port() == 0 {
		return false
	}
	key := hostAddrPort{host: hid, ap: netip.AddrPortFrom(netip.IPv6Unspecified(), ap.Port())}
	if ln := n.tcpListeners[key]; ln != nil && !ln.v6Only {
		return true
	}
	if ep := n.udpEndpoints[key]; ep != nil && !ep.v6Only {
		return true
	}
	return false
}

func isDualStackListener(ln *StreamListener) bool {
	return ln != nil && !ln.v6Only && ln.ap.Addr() == netip.IPv6Unspecified()
}

func (n *Net) effectiveStreamCfgForListenerLocked(ln *StreamListener, from, to netip.AddrPort, fromDual, toDual bool) StreamConfig {
	if cfg, ok := lookupLinkValueDual(n.linkStreamCfgs, from, to, fromDual, toDual); ok {
		return cfg
	}
	if ln != nil && !ln.closed {
		ln.mu.Lock()
		cfg := ln.cfg
		ln.mu.Unlock()
		return cfg
	}
	return n.streamCfg
}

func (n *Net) effectiveStreamCfgForHalfLocked(st *activeStream, fromCli bool) StreamConfig {
	if fromCli {
		return n.effectiveStreamCfgForListenerLocked(st.ln, st.cliAP, st.srvAP, false, st.srvDualStack)
	}
	return n.effectiveStreamCfgForListenerLocked(st.ln, st.srvAP, st.cliAP, st.srvDualStack, false)
}

const resolveGlobalQueueCap = 0

func (n *Net) packetConfigLocked(fromHost, toHost hostID, from, to netip.AddrPort) (cfg PacketConfig, isLink bool) {
	if lcfg, ok := lookupLinkValueDual(n.linkPktCfgs, from, to, n.isDualStackAddrLocked(fromHost, from), n.isDualStackAddrLocked(toHost, to)); ok {
		if lcfg.QueueCap == 0 {
			lcfg.QueueCap = n.pktCfg.QueueCap
		}
		return lcfg, true
	}
	c := n.pktCfg
	c.QueueCap = resolveGlobalQueueCap
	return c, false
}

func linkCandidates(ap netip.AddrPort, dual bool) ([6]netip.AddrPort, int) {
	var cands [6]netip.AddrPort
	unspec := netip.IPv4Unspecified()
	if ap.Addr().Is6() {
		unspec = netip.IPv6Unspecified()
	}
	cands[0] = ap
	cands[1] = netip.AddrPortFrom(ap.Addr(), 0)
	cands[2] = netip.AddrPortFrom(unspec, ap.Port())
	if dual && ap.Addr().Is4() {
		cands[3] = netip.AddrPortFrom(netip.IPv6Unspecified(), ap.Port())
		cands[4] = netip.AddrPortFrom(unspec, 0)
		cands[5] = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
		return cands, 6
	}
	cands[3] = netip.AddrPortFrom(unspec, 0)
	return cands, 4
}

func lookupLinkValueDual[V any](m map[linkKey]V, from, to netip.AddrPort, fromDual, toDual bool) (V, bool) {
	if len(m) == 0 {
		var zero V
		return zero, false
	}
	fromCands, fn := linkCandidates(from, fromDual)
	toCands, tn := linkCandidates(to, toDual)
	for i := range fn {
		for j := range tn {
			if v, ok := m[linkKey{from: fromCands[i], to: toCands[j]}]; ok {
				return v, true
			}
		}
	}
	var zero V
	return zero, false
}

// PacketStats flushes due events and returns cumulative UDP counters.
func (n *Net) PacketStats() PacketStats {
	n.mu.Lock()
	var aborts []*StreamConn
	if !n.closed {
		aborts = n.flushDueLocked(time.Now())
	}
	st := n.pktStats
	n.mu.Unlock()
	n.finishPostUnlock(aborts)
	return st
}

// StreamStats returns cumulative TCP counters.
func (n *Net) StreamStats() StreamStats {
	n.mu.Lock()
	st := n.streamStats
	n.mu.Unlock()
	return st
}

// InFlightPackets flushes due events and returns the count of scheduled UDP
// packets still in flight.
func (n *Net) InFlightPackets() int {
	n.mu.Lock()
	var aborts []*StreamConn
	if !n.closed {
		aborts = n.flushDueLocked(time.Now())
	}
	count := n.inFlightPackets
	n.mu.Unlock()
	n.finishPostUnlock(aborts)
	return count
}

// HeldPackets returns the number of UDP packets currently held.
func (n *Net) HeldPackets() int {
	n.mu.Lock()
	c := len(n.held)
	n.mu.Unlock()
	return c
}

// Close shuts down the switch, closes all listeners, UDP endpoints, and active
// TCP connections, cancels in-flight DNS lookups, and stops background packet
// delivery. Close is idempotent.
func (n *Net) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		n.sched.Wait()
		return nil
	}
	n.closed = true
	close(n.closedCh)
	n.closeCancel()
	n.events.Clear()
	n.inFlightPackets = 0
	n.held = nil
	n.packetPolicies = nil
	n.connHooks = nil
	n.observers = nil
	clear(n.traceQueue)
	n.traceQueue = nil
	n.traceHead = 0
	n.tracePending.Store(false)
	clear(n.partitions)
	clear(n.isolated)
	clear(n.holds)
	clear(n.refused)
	listeners := valuesByAddr(n.tcpListeners)
	endpoints := valuesByAddr(n.udpEndpoints)
	streams := n.sortedStreamsLocked()
	for _, ln := range listeners {
		ln.closed = true
		close(ln.closedCh)
		ln.pending = nil
	}
	n.blockedDials.closeLocked(net.ErrClosed)
	for _, ep := range endpoints {
		ep.closeLocked()
	}
	clear(n.tcpListeners)
	clear(n.udpEndpoints)
	clear(n.streams)
	clear(n.tcpClientPorts)
	clear(n.linkRNGs)
	clear(n.pktSeq)
	clear(n.maxDeliv)
	n.sched.CloseLocked()
	n.mu.Unlock()

	for _, st := range streams {
		_ = st.srvConn.Close()
		_ = st.cliConn.Close()
	}
	n.sched.Wait()
	return nil
}

func (n *Net) sortedStreamsLocked() []*activeStream {
	m := n.streams
	out := make([]*activeStream, 0, len(m))
	for _, st := range m {
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b *activeStream) int {
		if c := a.cliAP.Addr().Compare(b.cliAP.Addr()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.cliAP.Port(), b.cliAP.Port()); c != 0 {
			return c
		}
		if c := a.srvAP.Addr().Compare(b.srvAP.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.srvAP.Port(), b.srvAP.Port())
	})
	return out
}

type addrKeyed interface {
	sortKey() (hostID, netip.AddrPort)
}

func valuesByAddr[V addrKeyed](m map[hostAddrPort]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b V) int {
		ah, aap := a.sortKey()
		bh, bap := b.sortKey()
		if c := aap.Addr().Compare(bap.Addr()); c != 0 {
			return c
		}
		if c := cmp.Compare(aap.Port(), bap.Port()); c != 0 {
			return c
		}
		return cmp.Compare(ah, bh)
	})
	return out
}

func hashAddrPort(seed uint64, ap netip.AddrPort) uint64 {
	var b [18]byte
	a16 := ap.Addr().As16()
	copy(b[:16], a16[:])
	binary.BigEndian.PutUint16(b[16:], ap.Port())
	h := seed
	h = splitMix64(h ^ binary.BigEndian.Uint64(b[:8]))
	h = splitMix64(h ^ binary.BigEndian.Uint64(b[8:16]))
	h = splitMix64(h ^ uint64(binary.BigEndian.Uint16(b[16:])))
	return h
}

func tcpAddrFromAddrPort(ap netip.AddrPort) *net.TCPAddr {
	return &net.TCPAddr{IP: netIPFromAddr(ap.Addr()), Port: int(ap.Port())}
}

func udpAddrFromAddrPort(ap netip.AddrPort) *net.UDPAddr {
	return &net.UDPAddr{IP: netIPFromAddr(ap.Addr()), Port: int(ap.Port())}
}

func mustAddrSelector(method string, addr net.Addr) netip.AddrPort {
	if addr == nil {
		panic(fmt.Sprintf("wiretest: %s received nil address", method))
	}
	switch v := addr.(type) {
	case *net.IPAddr:
		if v == nil {
			panic(fmt.Sprintf("wiretest: %s received invalid IPAddr <nil>", method))
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			panic(fmt.Sprintf("wiretest: %s received invalid IPAddr %v", method, addr))
		}
		return netip.AddrPortFrom(ip.WithZone("").Unmap(), 0)
	case *net.TCPAddr:
		if v == nil {
			panic(fmt.Sprintf("wiretest: %s received invalid TCPAddr <nil>", method))
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok || v.Port < 0 || v.Port > 65535 {
			panic(fmt.Sprintf("wiretest: %s received invalid TCPAddr %v", method, addr))
		}
		return netip.AddrPortFrom(ip.WithZone("").Unmap(), uint16(v.Port))
	case *net.UDPAddr:
		if v == nil {
			panic(fmt.Sprintf("wiretest: %s received invalid UDPAddr <nil>", method))
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok || v.Port < 0 || v.Port > 65535 {
			panic(fmt.Sprintf("wiretest: %s received invalid UDPAddr %v", method, addr))
		}
		return netip.AddrPortFrom(ip.WithZone("").Unmap(), uint16(v.Port))
	default:
		s := addr.String()
		if ap, err := netip.ParseAddrPort(s); err == nil {
			return netip.AddrPortFrom(ap.Addr().WithZone("").Unmap(), ap.Port())
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			return netip.AddrPortFrom(ip.WithZone("").Unmap(), 0)
		}
		if strings.EqualFold(s, "localhost") {
			return netip.AddrPortFrom(ipv4Loopback, 0)
		}
		if ap, err := parseVirtualHostPort(s); err == nil {
			return ap
		}
		panic(fmt.Sprintf("wiretest: %s received invalid address %q", method, s))
	}
}

func mustAddrSelectors(method string, addrs []net.Addr) []netip.AddrPort {
	out := make([]netip.AddrPort, len(addrs))
	for i, a := range addrs {
		out[i] = mustAddrSelector(method, a)
	}
	return out
}

func matchesAnySelector(sels []netip.AddrPort, target netip.AddrPort) bool {
	for _, s := range sels {
		if selectorCovers(s, target) {
			return true
		}
	}
	return false
}

func matchesAnySelectorDual(sels []netip.AddrPort, target netip.AddrPort, dual bool) bool {
	for _, s := range sels {
		if selectorCoversDual(s, target, dual) {
			return true
		}
	}
	return false
}
