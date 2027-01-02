package wiretest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/amikai/antlion/wiretest/internal/core"
)

// ListenPacket binds a virtual UDP [PacketEndpoint] on address.
func (n *Net) ListenPacket(network, address string) (*PacketEndpoint, error) {
	return n.listenPacketOnHost(0, network, address)
}

func (n *Net) listenPacketOnHost(explicit hostID, network, address string) (*PacketEndpoint, error) {
	fam, err := parseVirtualNetworkFamily(network, "udp")
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	spec, err := parseBindSpec(address, fam)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, &net.OpError{Op: "listen", Net: network, Err: net.ErrClosed}
	}
	hid, ap, v6Only, err := n.resolveBindHostAndAddrLocked(explicit, fam, spec)
	if err != nil {
		return nil, &net.OpError{Op: "listen", Net: network, Err: err}
	}
	if ap.Port() == 0 {
		port, err := n.allocUDPPortLocked(hid, ap.Addr(), v6Only)
		if err != nil {
			return nil, &net.OpError{Op: "listen", Net: network, Err: err}
		}
		ap = netip.AddrPortFrom(ap.Addr(), port)
	}
	key := hostAddrPort{host: hid, ap: ap}
	if hasOverlappingBindingLocked(n.udpEndpoints, hid, ap, v6Only) {
		return nil, &net.OpError{Op: "listen", Net: network, Addr: udpAddrFromAddrPort(ap), Err: syscall.EADDRINUSE}
	}
	ep := newPacketEndpoint(n, hid, ap, netip.AddrPort{}, false, fam, v6Only)
	n.udpEndpoints[key] = ep
	return ep, nil
}

// MustListenPacket is like [Net.ListenPacket] but panics on error.
func (n *Net) MustListenPacket(network, address string) *PacketEndpoint {
	ep, err := n.ListenPacket(network, address)
	if err != nil {
		panic(fmt.Sprintf("wiretest: MustListenPacket(%q, %q): %v", network, address, err))
	}
	return ep
}

func (n *Net) scheduleReleasedLocked(now time.Time, pkts []heldPacket) (int, []*StreamConn) {
	if len(pkts) == 0 || n.closed {
		return 0, nil
	}
	released := 0
	preemptedAny := false
	for _, hp := range pkts {
		if n.isBlockedByPartOrPauseLocked(hp.fromHost, hp.toHost, hp.link.from, hp.link.to) {
			n.pktStats.Partitioned++
			n.recordTraceLocked(TraceEvent{
				At:     now,
				Kind:   TracePacketPartitioned,
				From:   hp.link.from,
				To:     hp.link.to,
				Reason: "partition",
			}, hp.data)
			continue
		}
		n.pktStats.Released++
		released++
		due := addDurationClamped(now, hp.delay)
		_, preempted := n.events.Push(due, scheduledEvent{kind: evPacketDeliver, pkt: hp.routedPacket})
		n.inFlightPackets++
		if preempted {
			preemptedAny = true
		}
		n.recordTraceLocked(TraceEvent{
			At:           now,
			Kind:         TracePacketReleased,
			From:         hp.link.from,
			To:           hp.link.to,
			SampledDelay: hp.delay,
			TotalDelay:   hp.delay,
			Reason:       "release",
		}, hp.data)
	}
	if released == 0 {
		return 0, nil
	}
	aborts := n.flushDueLocked(now)
	n.sched.EnsureStartedLocked(n.events.Len() > 0, preemptedAny)
	return released, aborts
}

func (n *Net) flushDueLocked(now time.Time) (aborts []*StreamConn) {
	n.events.DrainDue(now, func(ev core.Event[scheduledEvent]) {
		switch ev.Item.kind {
		case evPacketDeliver:
			n.inFlightPackets--
			n.deliverLocked(now, ev.Item.pkt)
		case evBlackholeCheck:
			if sc := n.handleBlackholeCheckLocked(now, ev.Item); sc != nil {
				aborts = append(aborts, sc)
			}
		case evKeepAliveCheck:
			if sc := n.handleKeepAliveCheckLocked(now, ev.Item); sc != nil {
				aborts = append(aborts, sc)
			}
		}
	})
	return aborts
}

func (n *Net) deliverLocked(now time.Time, pkt routedPacket) {
	if n.closed {
		return
	}
	ep := n.lookupUDPEndpointLocked(pkt.toHost, pkt.link.to)
	if ep == nil || ep.closed {
		return
	}
	if ep.connected && ep.remoteAP != pkt.from {
		return
	}
	if pkt.fromHost != pkt.toHost && pkt.from.Addr().IsLoopback() {
		if ep.loopbackPeers == nil {
			ep.loopbackPeers = make(map[netip.AddrPort]hostID)
		}
		ep.loopbackPeers[pkt.from] = pkt.fromHost
	}
	if !pkt.isDup {
		prevMax := n.maxDeliv[pkt.link]
		if pkt.linkSeq < prevMax {
			n.pktStats.Reordered++
		} else {
			n.maxDeliv[pkt.link] = pkt.linkSeq
		}
	}
	qCap := pkt.queueCap
	if qCap <= 0 {
		qCap = n.pktCfg.QueueCap
	}
	if qCap <= 0 {
		qCap = DefaultPacketQueueCap
	}
	msg := datagram{data: pkt.data, from: udpAddrFromAddrPort(pkt.from)}
	if !ep.queue.TryPush(msg, qCap) {
		n.pktStats.QueueDropped++
		n.pktStats.Dropped++
		n.recordTraceLocked(TraceEvent{
			At:     now,
			Kind:   TracePacketQueueDropped,
			From:   pkt.link.from,
			To:     pkt.link.to,
			Reason: "queue-full",
		}, pkt.data)
		return
	}
	n.pktStats.Delivered++
	core.NotifyChan(&ep.readable)
	n.recordTraceLocked(TraceEvent{
		At:           now,
		Kind:         TracePacketDelivered,
		From:         pkt.link.from,
		To:           pkt.link.to,
		SampledDelay: pkt.origDel,
		TotalDelay:   pkt.origDel,
		Reason:       "deliver",
	}, pkt.data)
}

func (n *Net) lookupUDPEndpointLocked(dstHost hostID, dstAP netip.AddrPort) *PacketEndpoint {
	if ep := n.udpEndpoints[hostAddrPort{host: dstHost, ap: dstAP}]; ep != nil {
		return ep
	}
	unspec := netip.IPv4Unspecified()
	if dstAP.Addr().Is6() {
		unspec = netip.IPv6Unspecified()
	}
	if ep := n.udpEndpoints[hostAddrPort{host: dstHost, ap: netip.AddrPortFrom(unspec, dstAP.Port())}]; ep != nil {
		return ep
	}
	if dstAP.Addr().Is4() {
		if ep := n.udpEndpoints[hostAddrPort{host: dstHost, ap: netip.AddrPortFrom(netip.IPv6Unspecified(), dstAP.Port())}]; ep != nil && !ep.v6Only {
			return ep
		}
	}
	return nil
}

type udpTarget struct {
	host hostID
	ap   netip.AddrPort
}

func (n *Net) resolveTargetAddrLocked(ep *PacketEndpoint, is6 bool, preferredIP netip.Addr) netip.AddrPort {
	if !ep.ap.Addr().IsUnspecified() {
		return ep.ap
	}
	if preferredIP.IsValid() && preferredIP.Is6() == is6 {
		return netip.AddrPortFrom(preferredIP, ep.ap.Port())
	}
	if hs := n.hosts[ep.host]; hs != nil {
		if ip, ok := hs.firstIP(is6); ok {
			return netip.AddrPortFrom(ip, ep.ap.Port())
		}
	}
	return ep.ap
}

func (n *Net) resolveUDPDstHostLocked(srcEP *PacketEndpoint, dstAP netip.AddrPort) hostID {
	dstIP := dstAP.Addr().WithZone("").Unmap()
	if dstIP.IsLoopback() {
		if hs := n.hosts[srcEP.host]; hs != nil && hs.explicit {
			if n.lookupUDPEndpointLocked(srcEP.host, dstAP) != nil {
				return srcEP.host
			}
			if !srcEP.ap.Addr().IsLoopback() {
				if peerHost, ok := srcEP.loopbackPeers[dstAP]; ok && n.lookupUDPEndpointLocked(peerHost, dstAP) != nil {
					return peerHost
				}
				if ep := n.lookupUDPEndpointLocked(defaultHostID, dstAP); ep != nil && ep.connected &&
					n.resolveDstHostLocked(defaultHostID, ep.remoteAP) == srcEP.host &&
					ep.remoteAP.Port() == srcEP.ap.Port() {
					return defaultHostID
				}
			}
			return srcEP.host
		}
		return defaultHostID
	}
	return n.resolveDstHostLocked(srcEP.host, dstAP)
}

func (n *Net) expandUDPTargetsLocked(buf []udpTarget, srcEP *PacketEndpoint, dstAP netip.AddrPort) []udpTarget {
	srcHost := srcEP.host
	dstIP := dstAP.Addr().WithZone("").Unmap()
	port := dstAP.Port()

	if dstIP == ipv4Bcast {
		out := buf[:0]
		for _, ep := range valuesByAddr(n.udpEndpoints) {
			if ep.host == srcHost || ep.closed || ep.ap.Port() != port || ep.ap.Addr().IsLoopback() || !ep.acceptsFamily(false) {
				continue
			}
			hs := n.hosts[ep.host]
			if ep.ap.Addr().IsUnspecified() && hs != nil && !hs.hasFamily(false) {
				continue
			}
			out = append(out, udpTarget{host: ep.host, ap: n.resolveTargetAddrLocked(ep, false, netip.Addr{})})
		}
		return out
	}
	if dstIP.IsMulticast() {
		is6 := dstIP.Is6()
		out := buf[:0]
		for _, ep := range valuesByAddr(n.udpEndpoints) {
			if ep.closed || ep.ap.Port() != port || ep.ap.Addr().IsLoopback() || !ep.acceptsFamily(is6) {
				continue
			}
			hs := n.hosts[ep.host]
			if hs == nil || !hs.groups[dstIP] {
				continue
			}
			if ep.ap.Addr().IsUnspecified() && !hs.hasFamily(is6) {
				continue
			}
			out = append(out, udpTarget{host: ep.host, ap: n.resolveTargetAddrLocked(ep, is6, netip.Addr{})})
		}
		return out
	}
	if dstIP.Is4() && !dstIP.IsLoopback() && n.subnetBcast[dstIP] {
		out := buf[:0]
		for _, ep := range valuesByAddr(n.udpEndpoints) {
			if ep.host == srcHost || ep.closed || ep.ap.Port() != port || ep.ap.Addr().IsLoopback() || !ep.acceptsFamily(false) {
				continue
			}
			hs := n.hosts[ep.host]
			if hs == nil {
				continue
			}
			epIP := ep.ap.Addr()
			for _, p := range hs.prefixes {
				if !p.Addr().Is4() || p.Bits() == 0 || p.Bits() >= 31 {
					continue
				}
				if subnetBroadcastAddr(p) != dstIP {
					continue
				}
				if epIP.IsUnspecified() || (epIP.Is4() && p.Contains(epIP)) {
					out = append(out, udpTarget{host: ep.host, ap: n.resolveTargetAddrLocked(ep, false, p.Addr())})
					break
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	dstHost := n.resolveUDPDstHostLocked(srcEP, dstAP)
	return append(buf[:0], udpTarget{host: dstHost, ap: dstAP})
}

func (n *Net) resolveWildcardSrcLocked(hid, dstHost hostID, srcAP, dstAP netip.AddrPort) (netip.AddrPort, error) {
	if !srcAP.Addr().IsUnspecified() {
		return srcAP, nil
	}
	dstIP := dstAP.Addr().WithZone("").Unmap()
	is6 := dstIP.Is6()
	if dstIP.IsLoopback() && dstHost == hid {
		if is6 {
			return netip.AddrPortFrom(ipv6Loopback, srcAP.Port()), nil
		}
		return netip.AddrPortFrom(ipv4Loopback, srcAP.Port()), nil
	}
	if hs := n.hosts[hid]; hs != nil {
		if ip, ok := hs.firstIP(is6); ok {
			return netip.AddrPortFrom(ip, srcAP.Port()), nil
		}
		if len(hs.ips) > 0 {
			return netip.AddrPort{}, syscall.ENETUNREACH
		}
		if hs.explicit {
			return netip.AddrPortFrom(n.ensureAutoHostIPLocked(hs, is6), srcAP.Port()), nil
		}
	}
	if is6 {
		return netip.AddrPortFrom(ipv6Loopback, srcAP.Port()), nil
	}
	return netip.AddrPortFrom(ipv4Loopback, srcAP.Port()), nil
}

func (n *Net) rngForLinkLocked(lk linkKey) *packetFaultRNG {
	rng := n.linkRNGs[lk]
	if rng == nil {
		rng = newPacketFaultRNG(n.seed, lk.from, lk.to)
		n.linkRNGs[lk] = rng
	}
	return rng
}

// PacketEndpoint is a UDP endpoint bound on a [Net].
type PacketEndpoint struct {
	net        *Net
	host       hostID
	ap         netip.AddrPort
	fam        string
	v6Only     bool
	localAddr  *net.UDPAddr
	remoteAP   netip.AddrPort
	remoteAddr *net.UDPAddr
	connected  bool

	closed        bool
	closedCh      chan struct{}
	queue         core.PacketQueue[datagram]
	loopbackPeers map[netip.AddrPort]hostID
	readable      chan struct{}
	readWake      chan struct{}
	readDeadline  time.Time
	writeDeadline time.Time
}

func newPacketEndpoint(n *Net, hid hostID, localAP, remoteAP netip.AddrPort, connected bool, fam string, v6Only bool) *PacketEndpoint {
	ep := &PacketEndpoint{
		net:       n,
		host:      hid,
		ap:        localAP,
		fam:       fam,
		v6Only:    v6Only,
		localAddr: udpAddrFromAddrPort(localAP),
		remoteAP:  remoteAP,
		connected: connected,
		closedCh:  make(chan struct{}),
		readable:  make(chan struct{}),
		readWake:  make(chan struct{}),
	}
	if connected {
		ep.remoteAddr = udpAddrFromAddrPort(remoteAP)
	}
	ep.queue.Init(DefaultPacketQueueCap)
	return ep
}

func (e *PacketEndpoint) sortKey() (hostID, netip.AddrPort) { return e.host, e.ap }

func (e *PacketEndpoint) isV6Only() bool { return e.v6Only }

func (e *PacketEndpoint) acceptsFamily(is6 bool) bool {
	if e.fam == "4" {
		return !is6
	}
	if e.fam == "6" || e.v6Only {
		return is6
	}
	ip := e.ap.Addr()
	if ip.IsUnspecified() {
		if ip.Is4() {
			return !is6
		}
		return true
	}
	return ip.Is6() == is6
}

// LocalAddr returns the endpoint's bound local UDP address.
func (e *PacketEndpoint) LocalAddr() net.Addr { return cloneUDPAddr(e.localAddr) }

// RemoteAddr returns the connected peer's UDP address for endpoints created via
// Dial or DialContext, or nil for unconnected endpoints created via ListenPacket.
func (e *PacketEndpoint) RemoteAddr() net.Addr {
	if !e.connected {
		return nil
	}
	return cloneUDPAddr(e.remoteAddr)
}

// DialContext connects to address on network from this endpoint's owning [Host]
// and [Net]. Panics if ctx is nil.
func (e *PacketEndpoint) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		panic("wiretest: nil Context")
	}
	e.net.mu.Lock()
	closed := e.closed || e.net.closed
	e.net.mu.Unlock()
	if closed {
		return nil, &net.OpError{Op: "dial", Net: network, Source: cloneUDPAddr(e.localAddr), Err: net.ErrClosed}
	}
	return e.net.dialFromHostContext(ctx, e.host, network, "", address)
}

// Read reads the next delivered datagram payload into b.
func (e *PacketEndpoint) Read(b []byte) (int, error) {
	n, _, err := e.ReadFrom(b)
	return n, err
}

// Write sends b to the connected peer. On an unconnected endpoint created by
// ListenPacket, Write fails with [syscall.EDESTADDRREQ].
func (e *PacketEndpoint) Write(b []byte) (int, error) {
	if !e.connected {
		return 0, &net.OpError{Op: "write", Net: "udp", Source: cloneUDPAddr(e.localAddr), Err: errWriteUnconnected}
	}
	return e.writeTo(b, e.remoteAP)
}

// TryReadFrom dequeues one delivered datagram without blocking or checking deadlines.
func (e *PacketEndpoint) TryReadFrom(p []byte) (n int, addr net.Addr, ok bool) {
	e.net.mu.Lock()
	var aborts []*StreamConn
	if !e.net.closed && !e.closed {
		aborts = e.net.flushDueLocked(time.Now())
	}
	var msg datagram
	if !e.closed {
		msg, ok = e.queue.Pop()
	}
	e.net.mu.Unlock()
	e.net.finishPostUnlock(aborts)
	if !ok {
		return 0, nil, false
	}
	return copy(p, msg.data), cloneUDPAddr(msg.from), true
}

func (e *PacketEndpoint) opErr(op string, addr net.Addr, err error) error {
	return &net.OpError{Op: op, Net: "udp", Source: cloneUDPAddr(e.localAddr), Addr: addr, Err: err}
}

// ReadFrom waits for and copies the next delivered datagram into p, returning
// the number of bytes copied and the sender's UDP address.
func (e *PacketEndpoint) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		e.net.mu.Lock()
		var aborts []*StreamConn
		if !e.net.closed && !e.closed {
			aborts = e.net.flushDueLocked(time.Now())
		}
		if e.closed || e.net.closed {
			e.net.mu.Unlock()
			e.net.finishPostUnlock(aborts)
			return 0, nil, e.opErr("read", nil, net.ErrClosed)
		}
		if !e.readDeadline.IsZero() && !time.Now().Before(e.readDeadline) {
			e.net.mu.Unlock()
			e.net.finishPostUnlock(aborts)
			return 0, nil, e.opErr("read", nil, os.ErrDeadlineExceeded)
		}
		if msg, ok := e.queue.Pop(); ok {
			e.net.mu.Unlock()
			e.net.finishPostUnlock(aborts)
			return copy(p, msg.data), cloneUDPAddr(msg.from), nil
		}
		dl := e.readDeadline
		readable := e.readable
		readWake := e.readWake
		closedCh := e.closedCh
		netClosedCh := e.net.closedCh
		e.net.mu.Unlock()
		e.net.finishPostUnlock(aborts)
		core.WaitDeadline(dl, closedCh, netClosedCh, readable, readWake)
	}
}

func isUDPNetwork(network string) bool {
	return network == "udp" || network == "udp4" || network == "udp6"
}

// WriteTo sends p as a UDP datagram to addr (supporting unicast, broadcast, and
// multicast targets). On a connected endpoint created by Dial or DialContext,
// WriteTo fails with [net.ErrWriteToConnected]. Addresses whose Network() is
// not "udp", "udp4", or "udp6" fail with a [*net.OpError] wrapping
// [syscall.EINVAL].
func (e *PacketEndpoint) WriteTo(p []byte, addr net.Addr) (int, error) {
	if e.connected {
		return 0, &net.OpError{Op: "write", Net: "udp", Source: cloneUDPAddr(e.localAddr), Addr: addr, Err: errWriteToConnected}
	}
	if addr == nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Source: cloneUDPAddr(e.localAddr), Err: errors.New("missing address")}
	}
	if !isUDPNetwork(addr.Network()) {
		e.net.mu.Lock()
		if e.closed || e.net.closed {
			e.net.mu.Unlock()
			return 0, e.opErr("write", addr, net.ErrClosed)
		}
		if !e.writeDeadline.IsZero() && !time.Now().Before(e.writeDeadline) {
			e.net.mu.Unlock()
			return 0, e.opErr("write", addr, os.ErrDeadlineExceeded)
		}
		e.net.mu.Unlock()
		return 0, e.opErr("write", addr, syscall.EINVAL)
	}
	dstAP, err := parseVirtualHostPort(addr.String())
	if err != nil {
		e.net.mu.Lock()
		if e.closed || e.net.closed {
			e.net.mu.Unlock()
			return 0, e.opErr("write", addr, net.ErrClosed)
		}
		if !e.writeDeadline.IsZero() && !time.Now().Before(e.writeDeadline) {
			e.net.mu.Unlock()
			return 0, e.opErr("write", addr, os.ErrDeadlineExceeded)
		}
		e.net.mu.Unlock()
		return 0, net.InvalidAddrError(err.Error())
	}
	return e.writeTo(p, dstAP)
}

func applyPacketActionPayload(data []byte, act PacketAction) (out []byte, didTrunc, didCorrupt, modified bool) {
	out = data
	if act.hasReplace {
		if !bytes.Equal(out, act.replace) {
			if len(act.replace) < len(out) && bytes.HasPrefix(out, act.replace) {
				didTrunc = true
			} else {
				didCorrupt = true
			}
			modified = true
		}
		out = bytes.Clone(act.replace)
	}
	if act.hasTrunc && act.truncTo < len(out) {
		out = out[:act.truncTo]
		didTrunc = true
		modified = true
	}
	if act.hasCorrupt && act.corruptIdx < len(out) && act.corruptXOR != 0 {
		out[act.corruptIdx] ^= act.corruptXOR
		didCorrupt = true
		modified = true
	}
	return out, didTrunc, didCorrupt, modified
}

type preFanoutResult struct {
	act        PacketAction
	data       []byte
	didTrunc   bool
	didCorrupt bool
	modified   bool
}

func (e *PacketEndpoint) writeTo(p []byte, dstAP netip.AddrPort) (int, error) {
	data := bytes.Clone(p)
	n := e.net

	n.mu.Lock()
	if e.closed || n.closed {
		n.mu.Unlock()
		return 0, e.opErr("write", udpAddrFromAddrPort(dstAP), net.ErrClosed)
	}
	if !e.writeDeadline.IsZero() && !time.Now().Before(e.writeDeadline) {
		n.mu.Unlock()
		return 0, e.opErr("write", udpAddrFromAddrPort(dstAP), os.ErrDeadlineExceeded)
	}
	if !e.acceptsFamily(dstAP.Addr().Is6()) {
		n.mu.Unlock()
		return 0, e.opErr("write", udpAddrFromAddrPort(dstAP), syscall.EAFNOSUPPORT)
	}
	policies := n.snapshotPacketPoliciesLocked()
	n.mu.Unlock()

	pre := preFanoutResult{data: bytes.Clone(data)}
	for _, pol := range policies {
		act, perr := pol.PreFanout(PacketInfo{
			From: e.ap,
			To:   dstAP,
			Data: bytes.Clone(pre.data),
		})
		if perr != nil {
			return 0, perr
		}
		if !act.isExplicit() {
			continue
		}
		pre.act = mergePacketAction(pre.act, act)
		var dt, dc, mod bool
		pre.data, dt, dc, mod = applyPacketActionPayload(pre.data, act)
		pre.didTrunc = pre.didTrunc || dt
		pre.didCorrupt = pre.didCorrupt || dc
		pre.modified = pre.modified || mod
		if pre.act.drop {
			break
		}
	}
	if pre.act.drop {
		n.mu.Lock()
		now := time.Now()
		if e.closed || n.closed {
			n.mu.Unlock()
			return 0, e.opErr("write", udpAddrFromAddrPort(dstAP), net.ErrClosed)
		}
		if !e.writeDeadline.IsZero() && !now.Before(e.writeDeadline) {
			n.mu.Unlock()
			return 0, e.opErr("write", udpAddrFromAddrPort(dstAP), os.ErrDeadlineExceeded)
		}
		srcAP := e.ap
		if resolved, err := n.resolveWildcardSrcLocked(e.host, n.resolveUDPDstHostLocked(e, dstAP), e.ap, dstAP); err == nil {
			srcAP = resolved
		}
		n.pktStats.Sent++
		n.pktStats.Dropped++
		n.recordTraceLocked(TraceEvent{
			At:   now,
			Kind: TracePacketSent,
			From: srcAP,
			To:   dstAP,
		}, data)
		n.recordTraceLocked(TraceEvent{
			At:     now,
			Kind:   TracePacketDropped,
			From:   srcAP,
			To:     dstAP,
			Reason: "drop",
		}, pre.data)
		n.mu.Unlock()
		n.dispatchTrace()
		return len(p), nil
	}

	var aborts []*StreamConn
	var targetBuf [1]udpTarget
	n.mu.Lock()
	if e.closed || n.closed {
		n.mu.Unlock()
		return 0, e.opErr("write", udpAddrFromAddrPort(dstAP), net.ErrClosed)
	}
	if !e.writeDeadline.IsZero() && !time.Now().Before(e.writeDeadline) {
		n.mu.Unlock()
		return 0, e.opErr("write", udpAddrFromAddrPort(dstAP), os.ErrDeadlineExceeded)
	}
	targets := n.expandUDPTargetsLocked(targetBuf[:0], e, dstAP)
	policies = n.snapshotPacketPoliciesLocked()
	n.mu.Unlock()

	for _, tgt := range targets {
		if err := e.sendToOneTarget(tgt, data, pre, policies, &aborts); err != nil {
			n.finishPostUnlock(aborts)
			return 0, err
		}
	}
	n.finishPostUnlock(aborts)
	return len(p), nil
}

func (e *PacketEndpoint) sendToOneTarget(tgt udpTarget, origData []byte, pre preFanoutResult, policies []PacketPolicy, aborts *[]*StreamConn) error {
	n := e.net

	n.mu.Lock()
	if e.closed || n.closed {
		n.mu.Unlock()
		return e.opErr("write", udpAddrFromAddrPort(tgt.ap), net.ErrClosed)
	}
	if !e.writeDeadline.IsZero() && !time.Now().Before(e.writeDeadline) {
		n.mu.Unlock()
		return e.opErr("write", udpAddrFromAddrPort(tgt.ap), os.ErrDeadlineExceeded)
	}
	srcAP, srcErr := n.resolveWildcardSrcLocked(e.host, tgt.host, e.ap, tgt.ap)
	if srcErr != nil {
		n.mu.Unlock()
		return e.opErr("write", udpAddrFromAddrPort(tgt.ap), srcErr)
	}
	lk := linkKey{from: srcAP, to: tgt.ap}
	if n.isBlockedByPartOrPauseLocked(e.host, tgt.host, srcAP, tgt.ap) {
		n.pktStats.Sent++
		n.pktStats.Partitioned++
		n.recordTraceLocked(TraceEvent{
			At:     time.Now(),
			Kind:   TracePacketPartitioned,
			From:   srcAP,
			To:     tgt.ap,
			Reason: "partition",
		}, origData)
		n.mu.Unlock()
		return nil
	}
	n.pktSeq[lk]++
	linkSeq := n.pktSeq[lk]
	n.mu.Unlock()

	act := pre.act
	outData := bytes.Clone(pre.data)
	didTrunc := pre.didTrunc
	didCorrupt := pre.didCorrupt
	modified := pre.modified
	if len(policies) > 0 {
		for _, pol := range policies {
			info := PacketInfo{
				From: srcAP,
				To:   tgt.ap,
				Seq:  linkSeq,
				Data: bytes.Clone(outData),
			}
			pa, stop := pol.PostFanout(info)
			if pa.isExplicit() {
				act = mergePacketAction(act, pa)
				var dt, dc, mod bool
				outData, dt, dc, mod = applyPacketActionPayload(outData, pa)
				didTrunc = didTrunc || dt
				didCorrupt = didCorrupt || dc
				modified = modified || mod
			}
			if stop || act.drop {
				break
			}
		}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if e.closed || n.closed {
		return e.opErr("write", udpAddrFromAddrPort(tgt.ap), net.ErrClosed)
	}
	now := time.Now()
	if !e.writeDeadline.IsZero() && !now.Before(e.writeDeadline) {
		return e.opErr("write", udpAddrFromAddrPort(tgt.ap), os.ErrDeadlineExceeded)
	}
	n.pktStats.Sent++
	if n.isBlockedByPartOrPauseLocked(e.host, tgt.host, srcAP, tgt.ap) {
		n.pktStats.Partitioned++
		n.recordTraceLocked(TraceEvent{
			At:     now,
			Kind:   TracePacketPartitioned,
			From:   srcAP,
			To:     tgt.ap,
			Reason: "partition",
		}, origData)
		return nil
	}

	cfg, isLink := n.packetConfigLocked(e.host, tgt.host, srcAP, tgt.ap)
	qCap := 0
	if isLink {
		qCap = cfg.QueueCap
	}
	rng := n.rngForLinkLocked(lk)

	n.recordTraceLocked(TraceEvent{
		At:   now,
		Kind: TracePacketSent,
		From: srcAP,
		To:   tgt.ap,
	}, origData)

	if act.drop {
		n.pktStats.Dropped++
		n.recordTraceLocked(TraceEvent{
			At:     now,
			Kind:   TracePacketDropped,
			From:   srcAP,
			To:     tgt.ap,
			Reason: "drop",
		}, outData)
		return nil
	}

	var delay time.Duration
	var dup bool
	var dupDelay time.Duration
	if act.isExplicit() {
		if didTrunc {
			n.pktStats.Truncated++
		}
		if didCorrupt {
			n.pktStats.Corrupted++
		}
		if modified {
			n.recordTraceLocked(TraceEvent{
				At:     now,
				Kind:   TracePacketModified,
				From:   srcAP,
				To:     tgt.ap,
				Reason: "modify",
			}, outData)
		}
		if act.hasDelay {
			delay = act.delay
		} else {
			delay = rng.drawDelay(cfg)
		}
		if act.hasDup {
			dup = true
			dupDelay = act.dupDelay
		}
	} else {
		var dropped bool
		outData, delay, dup, dupDelay, dropped = n.applyPacketConfigLocked(now, rng, cfg, srcAP, tgt.ap, outData)
		if dropped {
			return nil
		}
	}

	rp := routedPacket{
		fromHost: e.host,
		toHost:   tgt.host,
		link:     lk,
		linkSeq:  linkSeq,
		from:     srcAP,
		data:     outData,
		queueCap: qCap,
		origDel:  delay,
	}
	var dupPkt routedPacket
	if dup {
		dupPkt = rp
		dupPkt.isDup = true
		dupPkt.data = bytes.Clone(outData)
		dupPkt.origDel = addDurationDurClamped(delay, dupDelay)
		n.pktStats.Duplicated++
		n.recordTraceLocked(TraceEvent{
			At:           now,
			Kind:         TracePacketDuplicated,
			From:         srcAP,
			To:           tgt.ap,
			SampledDelay: dupPkt.origDel,
			Reason:       "duplicate",
		}, outData)
	}
	if act.hold || n.isHeldLocked(e.host, tgt.host, srcAP, tgt.ap) {
		n.held = append(n.held, heldPacket{routedPacket: rp, delay: delay})
		n.pktStats.Held++
		n.recordTraceLocked(TraceEvent{
			At:           now,
			Kind:         TracePacketHeld,
			From:         srcAP,
			To:           tgt.ap,
			SampledDelay: delay,
			Reason:       "hold",
		}, outData)
		if dup {
			n.held = append(n.held, heldPacket{routedPacket: dupPkt, delay: dupPkt.origDel})
			n.pktStats.Held++
		}
		return nil
	}

	_, preempted := n.events.Push(addDurationClamped(now, delay), scheduledEvent{kind: evPacketDeliver, pkt: rp})
	n.inFlightPackets++
	if dup {
		_, dupPre := n.events.Push(addDurationClamped(now, dupPkt.origDel), scheduledEvent{kind: evPacketDeliver, pkt: dupPkt})
		n.inFlightPackets++
		if dupPre {
			preempted = true
		}
	}
	flAborts := n.flushDueLocked(now)
	*aborts = append(*aborts, flAborts...)
	n.sched.EnsureStartedLocked(n.events.Len() > 0, preempted)
	return nil
}

func (e *PacketEndpoint) closeLocked() {
	if !e.closed {
		e.closed = true
		e.queue.Clear()
		e.loopbackPeers = nil
		close(e.closedCh)
	}
}

// Close unbinds and closes the endpoint, discarding unread queued datagrams and
// unblocking pending ReadFrom calls with [net.ErrClosed].
func (e *PacketEndpoint) Close() error {
	e.net.mu.Lock()
	delete(e.net.udpEndpoints, hostAddrPort{host: e.host, ap: e.ap})
	e.closeLocked()
	e.net.mu.Unlock()
	return nil
}

func (e *PacketEndpoint) setClosedErr() error {
	return &net.OpError{Op: "set", Net: "udp", Addr: cloneUDPAddr(e.localAddr), Err: net.ErrClosed}
}

// SetDeadline sets both read and write deadlines on e.
func (e *PacketEndpoint) SetDeadline(t time.Time) error {
	e.net.mu.Lock()
	if e.closed || e.net.closed {
		e.net.mu.Unlock()
		return e.setClosedErr()
	}
	e.readDeadline, e.writeDeadline = t, t
	core.NotifyChan(&e.readWake)
	e.net.mu.Unlock()
	return nil
}

// SetReadDeadline sets the read deadline on e.
func (e *PacketEndpoint) SetReadDeadline(t time.Time) error {
	e.net.mu.Lock()
	if e.closed || e.net.closed {
		e.net.mu.Unlock()
		return e.setClosedErr()
	}
	e.readDeadline = t
	core.NotifyChan(&e.readWake)
	e.net.mu.Unlock()
	return nil
}

// SetWriteDeadline sets the write deadline on e.
func (e *PacketEndpoint) SetWriteDeadline(t time.Time) error {
	e.net.mu.Lock()
	if e.closed || e.net.closed {
		e.net.mu.Unlock()
		return e.setClosedErr()
	}
	e.writeDeadline = t
	e.net.mu.Unlock()
	return nil
}
