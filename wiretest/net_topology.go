package wiretest

import (
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/amikai/antlion/wiretest/internal/core"
)

func (n *Net) isHostPausedLocked(hid hostID) bool {
	hs := n.hosts[hid]
	return hs != nil && hs.paused
}

func (n *Net) isHostIsolatedLocked(hid hostID) bool {
	hs := n.hosts[hid]
	return hs != nil && hs.isolated
}

func (n *Net) clearHostIsolationForSelectorLocked(sel netip.AddrPort) {
	for _, hs := range n.hosts {
		if !hs.isolated {
			continue
		}
		for _, ip := range hs.ips {
			if selectorCovers(sel, netip.AddrPortFrom(ip, 0)) {
				hs.isolated = false
				break
			}
		}
		if hs.isolated && hs.autoV4.IsValid() && selectorCovers(sel, netip.AddrPortFrom(hs.autoV4, 0)) {
			hs.isolated = false
		}
		if hs.isolated && hs.autoV6.IsValid() && selectorCovers(sel, netip.AddrPortFrom(hs.autoV6, 0)) {
			hs.isolated = false
		}
	}
}

func matchesAddrSet(m map[netip.AddrPort]bool, ap netip.AddrPort, dual bool) bool {
	if len(m) == 0 {
		return false
	}
	if m[ap] || m[netip.AddrPortFrom(ap.Addr(), 0)] {
		return true
	}
	unspec := netip.IPv4Unspecified()
	if ap.Addr().Is6() {
		unspec = netip.IPv6Unspecified()
	}
	if m[netip.AddrPortFrom(unspec, ap.Port())] || m[netip.AddrPortFrom(unspec, 0)] {
		return true
	}
	if dual && ap.Addr().Is4() {
		return m[netip.AddrPortFrom(netip.IPv6Unspecified(), ap.Port())] || m[netip.AddrPortFrom(netip.IPv6Unspecified(), 0)]
	}
	return false
}

func (n *Net) isPartitionedDualLocked(from, to netip.AddrPort, fromDual, toDual bool) bool {
	if matchesAddrSet(n.isolated, from, fromDual) || matchesAddrSet(n.isolated, to, toDual) {
		return true
	}
	blocked, _ := lookupLinkValueDual(n.partitions, from, to, fromDual, toDual)
	return blocked
}

func (n *Net) isBlockedByPartOrPauseLocked(fromHost, toHost hostID, from, to netip.AddrPort) bool {
	if n.isHostPausedLocked(fromHost) || n.isHostPausedLocked(toHost) {
		return true
	}
	selfLoop := fromHost == toHost && from.Addr().IsLoopback() && (to.Addr().IsLoopback() || to.Addr().IsUnspecified())
	if !selfLoop && (n.isHostIsolatedLocked(fromHost) || n.isHostIsolatedLocked(toHost)) {
		return true
	}
	return n.isPartitionedDualLocked(from, to, n.isDualStackAddrLocked(fromHost, from), n.isDualStackAddrLocked(toHost, to))
}

func (n *Net) isHeldDualLocked(from, to netip.AddrPort, fromDual, toDual bool) bool {
	held, _ := lookupLinkValueDual(n.holds, from, to, fromDual, toDual)
	return held
}

func (n *Net) isHeldLocked(fromHost, toHost hostID, from, to netip.AddrPort) bool {
	return n.isHeldDualLocked(from, to, n.isDualStackAddrLocked(fromHost, from), n.isDualStackAddrLocked(toHost, to))
}

func (n *Net) isRefusedLocked(cliHost, srvHost hostID, cliAP, srvAP netip.AddrPort) bool {
	return matchesAddrSet(n.refused, cliAP, n.isDualStackAddrLocked(cliHost, cliAP)) ||
		matchesAddrSet(n.refused, srvAP, n.isDualStackAddrLocked(srvHost, srvAP))
}

func (n *Net) setHostPaused(hid hostID, paused bool) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	hs := n.hosts[hid]
	if hs == nil {
		n.mu.Unlock()
		return
	}
	hs.paused = paused
	reason := "resume"
	if paused {
		reason = "pause"
	}
	var hostFrom netip.AddrPort
	if len(hs.ips) > 0 {
		hostFrom = netip.AddrPortFrom(hs.ips[0], 0)
	}
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TraceHostPaused,
		From:   hostFrom,
		Reason: reason,
	}, nil)
	healResets := n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.applyHealResets(healResets)
	n.dispatchTrace()
}

func (n *Net) crashHost(hid hostID) {
	var (
		crashConns []*StreamConn
		backlog    []*StreamConn
	)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	now := time.Now()
	var crashFrom netip.AddrPort
	if hs := n.hosts[hid]; hs != nil {
		hs.paused = false
		hs.crashGen++
		if len(hs.ips) > 0 {
			crashFrom = netip.AddrPortFrom(hs.ips[0], 0)
		}
	}
	for _, ln := range valuesByAddr(n.tcpListeners) {
		if ln.host == hid {
			delete(n.tcpListeners, hostAddrPort{host: ln.host, ap: ln.ap})
			ln.closed = true
			close(ln.closedCh)
			for _, pd := range ln.pending {
				if pd.srvConn != nil {
					backlog = append(backlog, pd.srvConn)
					if st := n.streams[pd.srvConn]; st != nil {
						st.srvCrashed = true
						if st.cliHost == hid && !st.cliCrashed {
							st.cliCrashed = true
							backlog = append(backlog, st.cliConn)
						}
						n.recordTraceLocked(TraceEvent{
							ConnSeq: st.seq,
							At:      now,
							Kind:    TraceConnReset,
							From:    st.cliAP,
							To:      st.srvAP,
							Reason:  "crash",
						}, nil)
					}
				}
			}
			ln.pending = nil
		}
	}
	for _, ep := range valuesByAddr(n.udpEndpoints) {
		if ep.host == hid {
			delete(n.udpEndpoints, hostAddrPort{host: ep.host, ap: ep.ap})
			ep.closeLocked()
		}
	}
	for k := range n.tcpClientPorts {
		if k.host == hid {
			delete(n.tcpClientPorts, k)
		}
	}
	for _, st := range n.sortedStreamsLocked() {
		if !st.accepted && st.ln != nil && st.ln.host == hid {
			continue
		}
		var hit bool
		if st.cliHost == hid && !st.cliCrashed {
			st.cliCrashed = true
			crashConns = append(crashConns, st.cliConn)
			hit = true
		}
		if st.srvHost == hid && !st.srvCrashed {
			st.srvCrashed = true
			crashConns = append(crashConns, st.srvConn)
			hit = true
		}
		if hit {
			n.recordTraceLocked(TraceEvent{
				ConnSeq: st.seq,
				At:      now,
				Kind:    TraceConnReset,
				From:    st.cliAP,
				To:      st.srvAP,
				Reason:  "crash",
			}, nil)
		}
	}
	for _, pd := range n.blockedDials {
		if pd.cliHost == hid && pd.closeErr == nil {
			pd.closeErr = syscall.ECONNRESET
			core.NotifyChan(&pd.blockWake)
		}
	}
	n.syncActiveStreamsLocked()
	n.blockedDials.refuseLocked(func(pd *pendingTCPDial) bool {
		return pd.srvHost == hid
	})
	for _, pd := range n.blockedDials {
		if pd.ln != nil && pd.ln.host == hid && !pd.ended() {
			pd.ln = nil
		}
	}
	n.held = slices.DeleteFunc(n.held, func(hp heldPacket) bool {
		return hp.fromHost == hid || hp.toHost == hid
	})
	var keep []core.Event[scheduledEvent]
	for {
		ev, ok := n.events.Pop()
		if !ok {
			break
		}
		if ev.Item.kind == evPacketDeliver && (ev.Item.pkt.fromHost == hid || ev.Item.pkt.toHost == hid) {
			n.inFlightPackets--
			continue
		}
		if ev.Item.stream != nil && (ev.Item.stream.cliHost == hid || ev.Item.stream.srvHost == hid) {
			continue
		}
		keep = append(keep, ev)
	}
	for _, ev := range keep {
		n.events.Push(ev.At, ev.Item)
	}
	n.recordTraceLocked(TraceEvent{
		At:     now,
		Kind:   TraceHostCrashed,
		From:   crashFrom,
		Reason: "crash",
	}, nil)
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()

	for _, sc := range backlog {
		_ = sc.abortPeer(syscall.ECONNRESET, false)
		sc.gate.MarkClosed()
	}
	for _, sc := range crashConns {
		_ = sc.abortPeer(syscall.ECONNRESET, false)
		sc.gate.MarkClosed()
	}
	n.dispatchTrace()
}

// SetPartition toggles a directed blackhole partition between from and to.
// Panics if from or to is nil or invalid.
func (n *Net) SetPartition(from, to net.Addr, blocked bool) {
	lk := linkKey{
		from: mustAddrSelector("SetPartition", from),
		to:   mustAddrSelector("SetPartition", to),
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	if blocked {
		n.partitions[lk] = true
	} else {
		delete(n.partitions, lk)
	}
	reason := "heal"
	if blocked {
		reason = "partition"
	}
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TracePartitionChanged,
		From:   lk.from,
		To:     lk.to,
		Reason: reason,
	}, nil)
	healResets := n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.applyHealResets(healResets)
	n.dispatchTrace()
}

// Isolate blackholes all traffic to and from addr. Panics if addr is nil or
// invalid.
func (n *Net) Isolate(addr net.Addr) {
	sel := mustAddrSelector("Isolate", addr)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.isolated[sel] = true
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TracePartitionChanged,
		From:   sel,
		Reason: "isolate",
	}, nil)
	n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.dispatchTrace()
}

// Rejoin removes the exact isolation rule on addr. Panics if addr is nil or
// invalid.
func (n *Net) Rejoin(addr net.Addr) {
	sel := mustAddrSelector("Rejoin", addr)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	delete(n.isolated, sel)
	n.clearHostIsolationForSelectorLocked(sel)
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TracePartitionChanged,
		From:   sel,
		Reason: "rejoin",
	}, nil)
	healResets := n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.applyHealResets(healResets)
	n.dispatchTrace()
}

// Hold stalls outbound datagrams and TCP writes along the directed link
// (from -> to) until Release or ReleaseAll. Panics if from or to is nil or
// invalid.
func (n *Net) Hold(from, to net.Addr) {
	lk := linkKey{
		from: mustAddrSelector("Hold", from),
		to:   mustAddrSelector("Hold", to),
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	n.holds[lk] = true
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TraceHoldChanged,
		From:   lk.from,
		To:     lk.to,
		Reason: "hold",
	}, nil)
	n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.dispatchTrace()
}

// Release lifts Hold rules covered by (from -> to) and schedules held UDP
// datagrams. Returns the number of packets released. Panics if from or to is
// nil or invalid.
func (n *Net) Release(from, to net.Addr) int {
	sel := linkKey{
		from: mustAddrSelector("Release", from),
		to:   mustAddrSelector("Release", to),
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return 0
	}
	for lk := range n.holds {
		if sel.covers(lk) {
			delete(n.holds, lk)
		}
	}
	var toRelease []heldPacket
	var kept []heldPacket
	for _, hp := range n.held {
		fromCovers := selectorCoversDual(sel.from, hp.link.from, n.isDualStackAddrLocked(hp.fromHost, hp.link.from))
		toCovers := selectorCoversDual(sel.to, hp.link.to, n.isDualStackAddrLocked(hp.toHost, hp.link.to))
		if fromCovers && toCovers && !n.isHeldLocked(hp.fromHost, hp.toHost, hp.link.from, hp.link.to) {
			toRelease = append(toRelease, hp)
		} else {
			kept = append(kept, hp)
		}
	}
	n.held = kept
	released, aborts := n.scheduleReleasedLocked(time.Now(), toRelease)
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TraceHoldChanged,
		From:   sel.from,
		To:     sel.to,
		Reason: "release",
	}, nil)
	healResets := n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	if len(aborts) > 0 {
		n.abortStreamLocalAfterUnlock(aborts)
	}
	n.applyHealResets(healResets)
	n.dispatchTrace()
	return released
}

// ReleaseAll lifts all Hold rules and schedules all held UDP datagrams.
func (n *Net) ReleaseAll() int {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return 0
	}
	clear(n.holds)
	toRelease := n.held
	n.held = nil
	released, aborts := n.scheduleReleasedLocked(time.Now(), toRelease)
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TraceHoldChanged,
		Reason: "release-all",
	}, nil)
	healResets := n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.finishPostUnlock(aborts)
	n.applyHealResets(healResets)
	return released
}

// Heal removes partition and isolation rules covered by any selector in addrs.
// Panics if any selector in addrs is nil or invalid.
func (n *Net) Heal(addrs ...net.Addr) {
	if len(addrs) == 0 {
		return
	}
	sels := mustAddrSelectors("Heal", addrs)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	for lk := range n.partitions {
		for _, sel := range sels {
			if selectorCovers(sel, lk.from) || selectorCovers(sel, lk.to) {
				delete(n.partitions, lk)
				break
			}
		}
	}
	for iso := range n.isolated {
		for _, sel := range sels {
			if selectorCovers(sel, iso) {
				delete(n.isolated, iso)
				break
			}
		}
	}
	for _, sel := range sels {
		n.clearHostIsolationForSelectorLocked(sel)
		n.recordTraceLocked(TraceEvent{
			At:     time.Now(),
			Kind:   TracePartitionChanged,
			From:   sel,
			Reason: "heal",
		}, nil)
	}
	healResets := n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.applyHealResets(healResets)
	n.dispatchTrace()
}

// HealAll removes all partition and isolation rules.
func (n *Net) HealAll() {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	clear(n.partitions)
	clear(n.isolated)
	for _, hs := range n.hosts {
		hs.isolated = false
	}
	n.recordTraceLocked(TraceEvent{
		At:     time.Now(),
		Kind:   TracePartitionChanged,
		Reason: "heal-all",
	}, nil)
	healResets := n.syncActiveStreamsLocked()
	core.NotifyChan(&n.partWake)
	n.mu.Unlock()
	n.applyHealResets(healResets)
	n.dispatchTrace()
}

// RefuseDials refuses subsequent and unblocked pending TCP dials touching any
// selector in addrs with syscall.ECONNREFUSED. Panics if any selector in addrs
// is nil or invalid.
func (n *Net) RefuseDials(addrs ...net.Addr) {
	if len(addrs) == 0 {
		return
	}
	sels := mustAddrSelectors("RefuseDials", addrs)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return
	}
	for _, sel := range sels {
		n.refused[sel] = true
	}
	n.refusePendingDialsLocked()
	n.mu.Unlock()
}

// AllowDials removes refusal rules covered by any selector in addrs. Panics if
// any selector in addrs is nil or invalid.
func (n *Net) AllowDials(addrs ...net.Addr) {
	if len(addrs) == 0 {
		return
	}
	sels := mustAddrSelectors("AllowDials", addrs)
	n.mu.Lock()
	for ap := range n.refused {
		if matchesAnySelector(sels, ap) {
			delete(n.refused, ap)
		}
	}
	n.mu.Unlock()
}

// CloseConnections closes accepted live TCP streams touching any selector in
// addrs. Streams already terminated or whose matched endpoints are already
// closed are skipped, so repeated calls return 0. Single-side graceful closes
// leave [Net.ActiveConnections] counting the stream (CLOSE_WAIT) until both
// endpoints close. Passing no addrs is a no-op returning 0. Panics if any
// selector in addrs is nil or invalid.
func (n *Net) CloseConnections(addrs ...net.Addr) int {
	return n.cutConnections("CloseConnections", false, addrs...)
}

// ResetConnections resets accepted live TCP streams touching any selector in
// addrs, skipping streams that have already been terminated. When a selector
// matches only an endpoint that already closed gracefully (CLOSE_WAIT), the
// still-open peer is aborted with [syscall.ECONNRESET] so the stream terminates
// immediately and repeated calls return 0. Passing no addrs is a no-op
// returning 0. Panics if any selector in addrs is nil or invalid.
func (n *Net) ResetConnections(addrs ...net.Addr) int {
	return n.cutConnections("ResetConnections", true, addrs...)
}

func (n *Net) cutConnections(method string, reset bool, addrs ...net.Addr) int {
	if len(addrs) == 0 {
		return 0
	}
	sels := mustAddrSelectors(method, addrs)
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return 0
	}
	type target struct {
		srv, cli           *StreamConn
		closeSrv, closeCli bool
		abortSrv, abortCli bool
	}
	var targets []target
	for _, st := range n.sortedStreamsLocked() {
		if !st.accepted || st.isTerminatedLocked() {
			continue
		}
		closeSrv := matchesAnySelectorDual(sels, st.srvAP, st.srvDualStack)
		closeCli := matchesAnySelector(sels, st.cliAP)
		if !closeSrv && !closeCli {
			continue
		}
		if reset {
			st.resetClaimed = true
			srvSnap := st.srvConn.end.Snapshot()
			cliSnap := st.cliConn.end.Snapshot()
			srvClosedBoth := st.srvCloseClaimed || srvSnap.State != core.LifeOpen || (srvSnap.Read.Closed && srvSnap.Write.Closed)
			cliClosedBoth := st.cliCloseClaimed || cliSnap.State != core.LifeOpen || (cliSnap.Read.Closed && cliSnap.Write.Closed)
			abortSrv := !closeSrv && closeCli && cliClosedBoth && srvSnap.State == core.LifeOpen
			abortCli := !closeCli && closeSrv && srvClosedBoth && cliSnap.State == core.LifeOpen
			targets = append(targets, target{
				srv:      st.srvConn,
				cli:      st.cliConn,
				closeSrv: closeSrv,
				closeCli: closeCli,
				abortSrv: abortSrv,
				abortCli: abortCli,
			})
			continue
		}
		if closeSrv && (st.srvCloseClaimed || st.srvConn.end.Snapshot().State != core.LifeOpen) {
			closeSrv = false
		}
		if closeCli && (st.cliCloseClaimed || st.cliConn.end.Snapshot().State != core.LifeOpen) {
			closeCli = false
		}
		if closeSrv || closeCli {
			if closeSrv {
				st.srvCloseClaimed = true
			}
			if closeCli {
				st.cliCloseClaimed = true
			}
			targets = append(targets, target{srv: st.srvConn, cli: st.cliConn, closeSrv: closeSrv, closeCli: closeCli})
		}
	}
	n.mu.Unlock()

	for _, t := range targets {
		if reset {
			if t.closeSrv {
				_ = t.srv.Reset()
			}
			if t.closeCli {
				_ = t.cli.Reset()
			}
			if t.abortSrv {
				_ = t.srv.abortLocal(syscall.ECONNRESET)
				t.srv.gate.NotifyDeadline(true)
				t.srv.gate.NotifyDeadline(false)
			}
			if t.abortCli {
				_ = t.cli.abortLocal(syscall.ECONNRESET)
				t.cli.gate.NotifyDeadline(true)
				t.cli.gate.NotifyDeadline(false)
			}
		} else {
			if t.closeSrv {
				_ = t.srv.Close()
			}
			if t.closeCli {
				_ = t.cli.Close()
			}
		}
	}
	return len(targets)
}

func (n *Net) syncActiveStreamsLocked() (healResets []*activeStream) {
	for _, st := range n.sortedStreamsLocked() {
		if n.syncOneStreamLocked(st) {
			healResets = append(healResets, st)
		}
	}
	n.syncPendingDialsLocked()
	n.refusePendingDialsLocked()
	return healResets
}

func (n *Net) syncOneStreamLocked(st *activeStream) (healReset bool) {
	wasBlocked := st.cliToSrvBlocked || st.srvToCliBlocked
	wasPartBlocked := st.cliToSrvPartBlocked || st.srvToCliPartBlocked
	c2sPart := n.isBlockedByPartOrPauseLocked(st.cliHost, st.srvHost, st.cliAP, st.srvAP)
	s2cPart := n.isBlockedByPartOrPauseLocked(st.srvHost, st.cliHost, st.srvAP, st.cliAP)
	if st.srvDualStack && st.srvAP.Addr().Is4() {
		c2sPart = c2sPart || n.isPartitionedDualLocked(st.cliAP, st.srvAP, false, true)
		s2cPart = s2cPart || n.isPartitionedDualLocked(st.srvAP, st.cliAP, true, false)
	}
	c2s := c2sPart || n.isHeldLocked(st.cliHost, st.srvHost, st.cliAP, st.srvAP) || (st.srvDualStack && st.srvAP.Addr().Is4() && n.isHeldDualLocked(st.cliAP, st.srvAP, false, true))
	s2c := s2cPart || n.isHeldLocked(st.srvHost, st.cliHost, st.srvAP, st.cliAP) || (st.srvDualStack && st.srvAP.Addr().Is4() && n.isHeldDualLocked(st.srvAP, st.cliAP, true, false))
	st.cliToSrvPartBlocked = c2sPart
	st.srvToCliPartBlocked = s2cPart
	st.cliToSrvBlocked = c2s
	st.srvToCliBlocked = s2c
	cliHadInflight := st.cliConn.setWriteBlocked(c2s, s2c)
	srvHadInflight := st.srvConn.setWriteBlocked(s2c, c2s)
	nowBlocked := c2s || s2c
	nowPartBlocked := c2sPart || s2cPart

	if !wasPartBlocked && nowPartBlocked {
		if (cliHadInflight && c2sPart) || (srvHadInflight && s2cPart) {
			st.dirty = true
		}
	}
	if wasPartBlocked && !nowPartBlocked && st.dirty {
		st.dirty = false
		if !st.cliCrashed && !st.srvCrashed {
			c2sCfg := n.effectiveStreamCfgForHalfLocked(st, true)
			s2cCfg := n.effectiveStreamCfgForHalfLocked(st, false)
			if c2sCfg.HealReset || s2cCfg.HealReset {
				healReset = true
			}
		}
	}
	if wasBlocked && !nowBlocked {
		st.cliUnackedSeq = 0
		st.cliUnackedSince = time.Time{}
		st.cliBlackholeSeq = 0
		st.cliBlackholeGen++
		st.cliBlackholeTimeout = 0
		st.srvUnackedSeq = 0
		st.srvUnackedSince = time.Time{}
		st.srvBlackholeSeq = 0
		st.srvBlackholeGen++
		st.srvBlackholeTimeout = 0
		st.cliKeepAliveGen++
		st.srvKeepAliveGen++
	} else if !wasBlocked && nowBlocked {
		now := time.Now()
		if cliHadInflight {
			if st.cliUnackedSeq == 0 {
				st.synthEpochSeq++
				st.cliUnackedSeq = (uint64(1) << 63) | st.synthEpochSeq
				st.cliUnackedSince = now
			}
		}
		if srvHadInflight {
			if st.srvUnackedSeq == 0 {
				st.synthEpochSeq++
				st.srvUnackedSeq = (uint64(1) << 63) | st.synthEpochSeq
				st.srvUnackedSince = now
			}
		}
		if st.cliUnackedSeq != 0 {
			n.armBlackholeCheckLocked(st, true)
		}
		if st.srvUnackedSeq != 0 {
			n.armBlackholeCheckLocked(st, false)
		}
		if st.cliKeepAliveOn {
			n.armKeepAliveLocked(st, true)
		}
		if st.srvKeepAliveOn {
			n.armKeepAliveLocked(st, false)
		}
	}
	return healReset
}

func (n *Net) applyHealResets(streams []*activeStream) {
	if len(streams) == 0 {
		return
	}
	n.mu.Lock()
	now := time.Now()
	for _, st := range streams {
		n.recordTraceLocked(TraceEvent{
			ConnSeq: st.seq,
			At:      now,
			Kind:    TraceConnReset,
			From:    st.cliAP,
			To:      st.srvAP,
			Reason:  "heal-reset",
		}, nil)
	}
	n.mu.Unlock()
	for _, st := range streams {
		_ = st.cliConn.abortLocal(syscall.ECONNRESET)
		st.cliConn.gate.NotifyDeadline(true)
		st.cliConn.gate.NotifyDeadline(false)
		_ = st.srvConn.abortLocal(syscall.ECONNRESET)
		st.srvConn.gate.NotifyDeadline(true)
		st.srvConn.gate.NotifyDeadline(false)
	}
	n.dispatchTrace()
}

func (n *Net) syncPendingDialsLocked() {
	for _, pd := range n.blockedDials {
		if pd.ended() {
			continue
		}
		part := n.isBlockedByPartOrPauseLocked(pd.cliHost, pd.srvHost, pd.cliAP, pd.srvAP) || n.isBlockedByPartOrPauseLocked(pd.srvHost, pd.cliHost, pd.srvAP, pd.cliAP)
		held := !part && (n.isHeldLocked(pd.cliHost, pd.srvHost, pd.cliAP, pd.srvAP) || n.isHeldLocked(pd.srvHost, pd.cliHost, pd.srvAP, pd.cliAP))
		wasBlocked := pd.blocked
		pd.blocked = part || held
		if pd.blocked {
			pd.blockedByPart = part
		}
		if wasBlocked != pd.blocked {
			core.NotifyChan(&pd.blockWake)
		}
	}
}

func (n *Net) refusePendingDialsLocked() {
	match := func(pd *pendingTCPDial) bool {
		return n.isRefusedLocked(pd.cliHost, pd.srvHost, pd.cliAP, pd.srvAP)
	}
	n.blockedDials.refuseLocked(match)
}
