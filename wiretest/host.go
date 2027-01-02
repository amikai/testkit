package wiretest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/amikai/antlion/wiretest/internal/core"
)

type hostID uint64

const defaultHostID hostID = 1

type hostAddrPort struct {
	host hostID
	ap   netip.AddrPort
}

type hostState struct {
	id       hostID
	explicit bool
	prefixes []netip.Prefix
	ips      []netip.Addr
	autoV4   netip.Addr
	autoV6   netip.Addr
	groups   map[netip.Addr]bool
	paused   bool
	isolated bool
	crashGen uint64
}

func (hs *hostState) hasFamily(is6 bool) bool {
	if len(hs.ips) == 0 {
		return true
	}
	for _, ip := range hs.ips {
		if ip.Is6() == is6 {
			return true
		}
	}
	return false
}

func (hs *hostState) firstIP(is6 bool) (netip.Addr, bool) {
	for _, ip := range hs.ips {
		if ip.Is6() == is6 {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func (hs *hostState) ownsIP(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	if ip == hs.autoV4 || ip == hs.autoV6 {
		return true
	}
	return slices.Contains(hs.ips, ip)
}

func subnetBroadcastAddr(p netip.Prefix) netip.Addr {
	mp := p.Masked()
	a4 := mp.Addr().As4()
	hostBits := 32 - mp.Bits()
	var mask uint32
	if hostBits >= 32 {
		mask = 0xffffffff
	} else {
		mask = (uint32(1) << hostBits) - 1
	}
	v := uint32(a4[0])<<24 | uint32(a4[1])<<16 | uint32(a4[2])<<8 | uint32(a4[3])
	v |= mask
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Host is a handle to one virtual machine on a [Net], created via
// [Net.NewHost].
//
// Each Host owns its configured IP addresses and CIDR prefixes, an isolated
// loopback namespace (127.0.0.1 and ::1), wildcard port bindings that do not
// collide with other hosts, and multicast memberships ([Host.JoinGroup]). Pass
// [Host.DialContext] to [net/http.Transport] or third-party Go clients to dial
// from this host, and use [Host.Isolate], [Host.Rejoin], [Host.Pause],
// [Host.Resume], or [Host.Crash] to simulate node outages and restarts.
// Copying via [Host.WithTimeout] bounds per-dial timeouts while sharing the
// same underlying host state inside [Net].
type Host struct {
	net     *Net
	id      hostID
	timeout time.Duration
}

func parseHostPrefix(raw string) netip.Prefix {
	if p, err := netip.ParsePrefix(raw); err == nil {
		addr := p.Addr().WithZone("").Unmap()
		if addr.IsUnspecified() {
			panic(fmt.Sprintf("wiretest: NewHost requires non-unspecified address, got %q", raw))
		}
		if addr.IsLoopback() {
			panic(fmt.Sprintf("wiretest: NewHost requires non-loopback address, got %q", raw))
		}
		bits := p.Bits()
		if p.Addr().Is4In6() {
			if bits >= 96 {
				bits -= 96
			} else {
				bits = 0
			}
		}
		if addr.Is4() && bits > 32 {
			bits = 32
		}
		return netip.PrefixFrom(addr, bits)
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		panic(fmt.Sprintf("wiretest: NewHost requires a valid IP or CIDR, got %q", raw))
	}
	if ip.Zone() != "" {
		panic(fmt.Sprintf("wiretest: NewHost does not accept zoned IP, got %q", raw))
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		panic(fmt.Sprintf("wiretest: NewHost requires non-unspecified address, got %q", raw))
	}
	if ip.IsLoopback() {
		panic(fmt.Sprintf("wiretest: NewHost requires non-loopback address, got %q", raw))
	}
	return netip.PrefixFrom(ip, ip.BitLen())
}

// NewHost registers a virtual host on n with its own isolated loopback
// namespace and optional CIDR/IP addresses (bare IPs default to /32 or /128).
// Calling NewHost repeatedly with the same bare single IP (/32 or /128) is
// idempotent and returns a handle to the existing single-IP host. Panics if n
// is nil, any address is invalid, zoned, unspecified, or loopback, an IP is
// already owned by another explicit host (or with a different prefix), or
// reclaiming an implicit host would orphan active bindings.
func (n *Net) NewHost(addrs ...string) *Host {
	if n == nil {
		panic("wiretest: NewHost requires non-nil Net")
	}
	prefixes := make([]netip.Prefix, 0, len(addrs))
	ips := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, raw := range addrs {
		p := parseHostPrefix(raw)
		ip := p.Addr()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		prefixes = append(prefixes, p)
		ips = append(ips, ip)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if h := n.tryReuseSingleIPHostLocked(prefixes, ips); h != nil {
		return h
	}
	var reclaimIDs []hostID
	for _, ip := range ips {
		existingID, exists := n.ipToHost[ip]
		if !exists {
			continue
		}
		hs := n.hosts[existingID]
		if hs != nil && hs.explicit {
			panic(fmt.Sprintf("wiretest: host IP %s is already assigned", ip))
		}
		if n.hasActiveBindingsLocked(existingID) {
			panic("wiretest: NewHost cannot reclaim IP with active bindings")
		}
		if hs != nil && !slices.Contains(reclaimIDs, existingID) {
			reclaimIDs = append(reclaimIDs, existingID)
		}
	}
	for _, oldID := range reclaimIDs {
		delete(n.hosts, oldID)
	}
	n.nextHostID++
	id := n.nextHostID
	hs := &hostState{
		id:       id,
		explicit: true,
		prefixes: prefixes,
		ips:      ips,
		groups:   make(map[netip.Addr]bool),
	}
	n.hosts[id] = hs
	for _, ip := range ips {
		n.ipToHost[ip] = id
	}
	for _, p := range prefixes {
		if p.Addr().Is4() && p.Bits() > 0 && p.Bits() < 31 {
			n.subnetBcast[subnetBroadcastAddr(p)] = true
		}
	}
	return &Host{net: n, id: id}
}

func (n *Net) tryReuseSingleIPHostLocked(prefixes []netip.Prefix, ips []netip.Addr) *Host {
	if len(ips) != 1 || prefixes[0].Bits() != ips[0].BitLen() {
		return nil
	}
	existingID, exists := n.ipToHost[ips[0]]
	if !exists {
		return nil
	}
	hs := n.hosts[existingID]
	if hs == nil || len(hs.ips) != 1 || hs.ips[0] != ips[0] || len(hs.prefixes) != 1 || hs.prefixes[0] != prefixes[0] {
		return nil
	}
	hs.explicit = true
	return &Host{net: n, id: existingID}
}

func (n *Net) hasActiveBindingsLocked(hid hostID) bool {
	for _, ln := range n.tcpListeners {
		if ln.host == hid {
			return true
		}
	}
	for _, ep := range n.udpEndpoints {
		if ep.host == hid {
			return true
		}
	}
	for _, st := range n.streams {
		if st.cliHost == hid || st.srvHost == hid {
			return true
		}
	}
	for k := range n.tcpClientPorts {
		if k.host == hid {
			return true
		}
	}
	for _, pd := range n.blockedDials {
		if pd.cliHost == hid || pd.srvHost == hid {
			return true
		}
	}
	return false
}

// Addr returns the host's primary IP address as a fresh [*net.IPAddr], or
// 127.0.0.1 if no addresses were configured.
func (h *Host) Addr() net.Addr {
	h.net.mu.Lock()
	hs := h.net.hosts[h.id]
	var ip netip.Addr
	if hs != nil && len(hs.ips) > 0 {
		ip = hs.ips[0]
	} else {
		ip = ipv4Loopback
	}
	h.net.mu.Unlock()
	return &net.IPAddr{IP: netIPFromAddr(ip)}
}

// Addrs returns all configured IP addresses on h.
func (h *Host) Addrs() []net.Addr {
	h.net.mu.Lock()
	hs := h.net.hosts[h.id]
	var out []net.Addr
	if hs != nil {
		out = make([]net.Addr, len(hs.ips))
		for i, ip := range hs.ips {
			out[i] = &net.IPAddr{IP: netIPFromAddr(ip)}
		}
	}
	h.net.mu.Unlock()
	return out
}

// Prefixes returns a copy of the host's configured CIDR prefixes.
func (h *Host) Prefixes() []netip.Prefix {
	h.net.mu.Lock()
	hs := h.net.hosts[h.id]
	var out []netip.Prefix
	if hs != nil {
		out = slices.Clone(hs.prefixes)
	}
	h.net.mu.Unlock()
	return out
}

// WithTimeout returns a shallow handle copy bounding each Dial/DialContext call
// by timeout without forking host state. Panics if h is nil or timeout < 0.
func (h *Host) WithTimeout(timeout time.Duration) *Host {
	if h == nil {
		panic("wiretest: WithTimeout requires non-nil Host")
	}
	if timeout < 0 {
		panic("wiretest: negative dial timeout")
	}
	cp := *h
	cp.timeout = timeout
	return &cp
}

// Timeout returns the per-dial timeout set by [Host.WithTimeout].
func (h *Host) Timeout() time.Duration { return h.timeout }

// Listen binds a TCP [StreamListener] inside h's namespace. Wildcard (:port,
// 0.0.0.0:port, [::]:port) and loopback bindings never collide with other
// hosts. Unbracketed wildcard (":port") and "localhost:port" binds on "tcp"
// resolve using h's configured address families at bind time; explicit
// opposite-family literals or networks return a [*net.OpError] wrapping
// [syscall.EAFNOSUPPORT].
func (h *Host) Listen(network, address string) (*StreamListener, error) {
	return h.net.listenOnHost(h.id, network, address)
}

// MustListen is like [Host.Listen] but panics on error.
func (h *Host) MustListen(network, address string) *StreamListener {
	ln, err := h.Listen(network, address)
	if err != nil {
		panic(fmt.Sprintf("wiretest: Host.MustListen(%q, %q): %v", network, address, err))
	}
	return ln
}

// ListenPacket binds a UDP [PacketEndpoint] inside h's namespace. Unbracketed
// wildcard (":port") and "localhost:port" binds on "udp" resolve using h's
// configured address families at bind time; explicit opposite-family literals
// or networks return a [*net.OpError] wrapping [syscall.EAFNOSUPPORT].
func (h *Host) ListenPacket(network, address string) (*PacketEndpoint, error) {
	return h.net.listenPacketOnHost(h.id, network, address)
}

// MustListenPacket is like [Host.ListenPacket] but panics on error.
func (h *Host) MustListenPacket(network, address string) *PacketEndpoint {
	ep, err := h.ListenPacket(network, address)
	if err != nil {
		panic(fmt.Sprintf("wiretest: Host.MustListenPacket(%q, %q): %v", network, address, err))
	}
	return ep
}

// Dial connects to address on network from h using [context.Background].
func (h *Host) Dial(network, address string) (net.Conn, error) {
	return h.DialContext(context.Background(), network, address)
}

// DialContext connects to address on network from h, isolating loopback targets
// to h and restricting targets to h's configured address families. Panics if
// ctx is nil.
func (h *Host) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		panic("wiretest: nil Context")
	}
	if h.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, h.timeout)
		defer cancel()
	}
	return h.net.dialFromHostContext(ctx, h.id, network, "", address)
}

// JoinGroup joins the multicast group addr on h.
func (h *Host) JoinGroup(group netip.Addr) error {
	group = group.WithZone("").Unmap()
	if !group.IsMulticast() {
		return errors.New("wiretest: JoinGroup requires a multicast address")
	}
	h.net.mu.Lock()
	if h.net.closed {
		h.net.mu.Unlock()
		return net.ErrClosed
	}
	if hs := h.net.hosts[h.id]; hs != nil {
		hs.groups[group] = true
	}
	h.net.mu.Unlock()
	return nil
}

// LeaveGroup leaves the multicast group addr on h. Returns an error if group
// is not a multicast address or [net.ErrClosed] if the owning [Net] is closed.
func (h *Host) LeaveGroup(group netip.Addr) error {
	group = group.WithZone("").Unmap()
	if !group.IsMulticast() {
		return errors.New("wiretest: LeaveGroup requires a multicast address")
	}
	h.net.mu.Lock()
	if h.net.closed {
		h.net.mu.Unlock()
		return net.ErrClosed
	}
	if hs := h.net.hosts[h.id]; hs != nil {
		delete(hs.groups, group)
	}
	h.net.mu.Unlock()
	return nil
}

// Isolate partitions h and all configured IPs on h from the rest of the network.
func (h *Host) Isolate() {
	h.net.mu.Lock()
	if h.net.closed {
		h.net.mu.Unlock()
		return
	}
	if hs := h.net.hosts[h.id]; hs != nil {
		hs.isolated = true
		now := time.Now()
		for _, ip := range hs.ips {
			sel := netip.AddrPortFrom(ip, 0)
			h.net.isolated[sel] = true
			h.net.recordTraceLocked(TraceEvent{
				At:     now,
				Kind:   TracePartitionChanged,
				From:   sel,
				Reason: "isolate",
			}, nil)
		}
		if len(hs.ips) == 0 {
			h.net.recordTraceLocked(TraceEvent{
				At:     now,
				Kind:   TracePartitionChanged,
				Reason: "isolate",
			}, nil)
		}
		h.net.syncActiveStreamsLocked()
		core.NotifyChan(&h.net.partWake)
	}
	h.net.mu.Unlock()
	h.net.dispatchTrace()
}

// Rejoin lifts isolation rules on h and all configured IPs on h.
func (h *Host) Rejoin() {
	var healResets []*activeStream
	h.net.mu.Lock()
	if h.net.closed {
		h.net.mu.Unlock()
		return
	}
	if hs := h.net.hosts[h.id]; hs != nil {
		hs.isolated = false
		now := time.Now()
		for _, ip := range hs.ips {
			sel := netip.AddrPortFrom(ip, 0)
			delete(h.net.isolated, sel)
			h.net.recordTraceLocked(TraceEvent{
				At:     now,
				Kind:   TracePartitionChanged,
				From:   sel,
				Reason: "rejoin",
			}, nil)
		}
		if len(hs.ips) == 0 {
			h.net.recordTraceLocked(TraceEvent{
				At:     now,
				Kind:   TracePartitionChanged,
				Reason: "rejoin",
			}, nil)
		}
		healResets = h.net.syncActiveStreamsLocked()
		core.NotifyChan(&h.net.partWake)
	}
	h.net.mu.Unlock()
	h.net.applyHealResets(healResets)
	h.net.dispatchTrace()
}

// Pause freezes h's virtual NIC bidirectionally while keeping UDP WriteTo
// non-blocking.
func (h *Host) Pause() {
	h.net.setHostPaused(h.id, true)
}

// Resume unfreezes h's virtual NIC.
func (h *Host) Resume() {
	h.net.setHostPaused(h.id, false)
}

// Crash atomically resets active connections touching h, discards unsent
// queued packets/inflight buffers for h, and synchronously closes and unbinds
// all listeners and UDP endpoints owned by h. Crash clears any active
// [Host.Pause] state and does not install new [Net.RefuseDials] rules, while
// preserving pre-existing [Net.RefuseDials] rules, [Host.Isolate] state, and
// multicast [Host.JoinGroup] memberships.
func (h *Host) Crash() {
	h.net.crashHost(h.id)
}
