package wiretest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/amikai/antlion/wiretest/internal/core"
)

type pendingTCPDial struct {
	seq           uint64
	clientSeq     uint64
	cliHost       hostID
	srvHost       hostID
	cliAP         netip.AddrPort
	srvAP         netip.AddrPort
	ctxDone       <-chan struct{}
	blockedDone   <-chan struct{}
	ln            *StreamListener
	handshaking   bool
	blocked       bool
	blockedByPart bool
	blockWake     chan struct{}
	closeErr      error
	srvConn       *StreamConn
}

func (pd *pendingTCPDial) ended() bool {
	if pd.closeErr != nil || chanClosed(pd.ctxDone) {
		return true
	}
	return pd.blocked && chanClosed(pd.blockedDone)
}

type tcpDialQueue []*pendingTCPDial

func (q tcpDialQueue) refuseLocked(match func(*pendingTCPDial) bool) {
	for _, pd := range q {
		if pd.closeErr != nil || pd.blocked || !match(pd) {
			continue
		}
		pd.closeErr = syscall.ECONNREFUSED
		core.NotifyChan(&pd.blockWake)
	}
}

func (q tcpDialQueue) closeLocked(err error) {
	for _, pd := range q {
		if pd.ended() {
			continue
		}
		pd.closeErr = err
		core.NotifyChan(&pd.blockWake)
	}
}

func (q tcpDialQueue) remove(target *pendingTCPDial) tcpDialQueue {
	if idx := slices.Index(q, target); idx >= 0 {
		return slices.Delete(q, idx, idx+1)
	}
	return q
}

// Dial connects to address on network using [context.Background].
func (n *Net) Dial(network, address string) (net.Conn, error) {
	return n.DialContext(context.Background(), network, address)
}

// DialContext connects to address on network using ctx. Panics if ctx is nil.
func (n *Net) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return n.dialFromHostContext(ctx, 0, network, "", address)
}

// DialFromContext connects to remoteAddr from localAddr on network using ctx.
// Panics if ctx is nil.
func (n *Net) DialFromContext(ctx context.Context, network, localAddr, remoteAddr string) (net.Conn, error) {
	return n.dialFromHostContext(ctx, 0, network, localAddr, remoteAddr)
}

func (n *Net) dialFromHostContext(ctx context.Context, explicitHost hostID, network, localAddr, remoteAddr string) (net.Conn, error) {
	if ctx == nil {
		panic("wiretest: nil Context")
	}
	isTCP := false
	fam := ""
	switch {
	case strings.HasPrefix(network, "tcp"):
		var err error
		fam, err = parseVirtualNetworkFamily(network, "tcp")
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
		isTCP = true
	case strings.HasPrefix(network, "udp"):
		var err error
		fam, err = parseVirtualNetworkFamily(network, "udp")
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
	default:
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}

	var localAP netip.AddrPort
	localAnyFamily := false
	if localAddr != "" {
		lhost, _, lerr := net.SplitHostPort(localAddr)
		if lerr == nil && (lhost == "" || strings.EqualFold(lhost, "localhost")) {
			localAnyFamily = true
		}
		var err error
		localAP, err = parseVirtualHostPort(localAddr)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
	}

	if !isTCP {
		if err := ctx.Err(); err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
	}
	targets, err := n.resolveDialTargets(ctx, explicitHost, fam, localAP, localAnyFamily, remoteAddr)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	if len(targets) == 0 {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("wiretest: no dial targets resolved")}
	}

	var lastErr error
	for i, dst := range targets {
		dialCtx := ctx
		var cancel context.CancelFunc
		if isTCP {
			if pdl, ok := withPartialDeadline(time.Now(), ctx, len(targets)-i); ok {
				dialCtx, cancel = context.WithDeadline(ctx, pdl)
			}
		}
		dialLocalAP := localAP
		if localAnyFamily {
			dialLocalAP = netip.AddrPortFrom(netip.IPv4Unspecified(), localAP.Port())
		}
		var conn net.Conn
		if isTCP {
			conn, lastErr = n.dialTCP(dialCtx, ctx, explicitHost, dialLocalAP, dst)
		} else {
			conn, lastErr = n.dialUDP(explicitHost, fam, dialLocalAP, dst)
		}
		if cancel != nil {
			cancel()
		}
		if lastErr == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func withPartialDeadline(now time.Time, ctx context.Context, addrsRemaining int) (time.Time, bool) {
	deadline, ok := ctx.Deadline()
	if !ok || addrsRemaining <= 1 {
		return time.Time{}, false
	}
	timeRemaining := deadline.Sub(now)
	if timeRemaining <= 0 {
		return deadline, true
	}
	timeout := timeRemaining / time.Duration(addrsRemaining)
	const saneMinimum = 2 * time.Second
	if timeout < saneMinimum {
		if timeRemaining < saneMinimum {
			timeout = timeRemaining
		} else {
			timeout = saneMinimum
		}
	}
	return now.Add(timeout), true
}

func (n *Net) resolveDialTargets(ctx context.Context, explicitHost hostID, fam string, localAP netip.AddrPort, localAnyFamily bool, remoteAddr string) ([]netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("wiretest: invalid port %q", portStr)
	}

	var allowV4, allowV6 = true, true
	switch fam {
	case "4":
		allowV6 = false
	case "6":
		allowV4 = false
	}
	if !localAnyFamily && localAP.IsValid() {
		if localAP.Addr().Is4() {
			allowV6 = false
		} else {
			allowV4 = false
		}
	} else if explicitHost != 0 {
		n.mu.Lock()
		hs := n.hosts[explicitHost]
		if hs != nil && len(hs.ips) > 0 {
			allowV4 = allowV4 && hs.hasFamily(false)
			allowV6 = allowV6 && hs.hasFamily(true)
		}
		n.mu.Unlock()
	}

	filterTargets := func(ips []netip.Addr) []netip.AddrPort {
		var out []netip.AddrPort
		for _, ip := range ips {
			u := ip.WithZone("").Unmap()
			if (u.Is4() && !allowV4) || (u.Is6() && !allowV6) {
				continue
			}
			out = append(out, netip.AddrPortFrom(u, uint16(port)))
		}
		return out
	}

	if host == "" {
		if allowV4 {
			return []netip.AddrPort{netip.AddrPortFrom(ipv4Loopback, uint16(port))}, nil
		}
		if allowV6 {
			return []netip.AddrPort{netip.AddrPortFrom(ipv6Loopback, uint16(port))}, nil
		}
		return nil, syscall.EAFNOSUPPORT
	}
	if strings.EqualFold(host, "localhost") {
		return filterTargets([]netip.Addr{ipv4Loopback, ipv6Loopback}), nil
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		out := filterTargets([]netip.Addr{ip})
		if len(out) == 0 {
			return nil, syscall.EAFNOSUPPORT
		}
		return out, nil
	}

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, net.ErrClosed
	}
	res := n.resolver
	closeCtx := n.closeCtx
	n.mu.Unlock()
	if res == nil {
		return nil, fmt.Errorf("wiretest: cannot resolve %q without Net.SetResolver", host)
	}

	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	stop := context.AfterFunc(closeCtx, func() {
		defer close(done)
		cancel()
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()

	lookupNet := "ip"
	if allowV4 && !allowV6 {
		lookupNet = "ip4"
	} else if allowV6 && !allowV4 {
		lookupNet = "ip6"
	}
	ips, err := res.LookupNetIP(lookupCtx, lookupNet, host)
	if err != nil {
		n.mu.Lock()
		closed := n.closed
		n.mu.Unlock()
		if closed {
			return nil, net.ErrClosed
		}
		return nil, err
	}
	n.mu.Lock()
	closed := n.closed
	n.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	return filterTargets(ips), nil
}

func (n *Net) chooseClientAddrLocked(explicit hostID, localAP, dstAP netip.AddrPort) (hostID, netip.AddrPort, error) {
	dstIP := dstAP.Addr().WithZone("").Unmap()
	is6 := dstIP.Is6()

	var cliHost hostID
	var srcIP netip.Addr
	if explicit != 0 {
		cliHost = explicit
		hs := n.hosts[explicit]
		if localAP.IsValid() && !localAP.Addr().IsUnspecified() {
			srcIP = localAP.Addr().WithZone("").Unmap()
		} else if dstIP.IsLoopback() {
			if is6 {
				srcIP = ipv6Loopback
			} else {
				srcIP = ipv4Loopback
			}
		} else if hs != nil {
			if ip, ok := hs.firstIP(is6); ok {
				srcIP = ip
			} else if hs.explicit && len(hs.ips) == 0 {
				srcIP = n.ensureAutoHostIPLocked(hs, is6)
			}
		}
		if !srcIP.IsValid() {
			if is6 {
				srcIP = ipv6Loopback
			} else {
				srcIP = ipv4Loopback
			}
		}
	} else if localAP.IsValid() && !localAP.Addr().IsUnspecified() {
		srcIP = localAP.Addr().WithZone("").Unmap()
		cliHost = n.ensureHostForIPLocked(srcIP)
	} else {
		cliHost = defaultHostID
		if is6 {
			srcIP = ipv6Loopback
		} else {
			srcIP = ipv4Loopback
		}
	}

	port := uint16(0)
	if localAP.IsValid() {
		port = localAP.Port()
	}
	return cliHost, netip.AddrPortFrom(srcIP, port), nil
}

func (n *Net) resolveDstHostLocked(cliHost hostID, dstAP netip.AddrPort) hostID {
	dstIP := dstAP.Addr().WithZone("").Unmap()
	if dstIP.IsLoopback() || dstIP.IsUnspecified() {
		if hs := n.hosts[cliHost]; hs != nil && !hs.explicit {
			return defaultHostID
		}
		return cliHost
	}
	if id, ok := n.ipToHost[dstIP]; ok {
		return id
	}
	return n.ensureHostForIPLocked(dstIP)
}

func (n *Net) dialUDP(explicitHost hostID, fam string, localAP, dstAP netip.AddrPort) (net.Conn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil, &net.OpError{Op: "dial", Net: "udp", Addr: udpAddrFromAddrPort(dstAP), Err: net.ErrClosed}
	}
	cliHost, srcAP, err := n.chooseClientAddrLocked(explicitHost, localAP, dstAP)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "udp", Addr: udpAddrFromAddrPort(dstAP), Err: err}
	}
	if srcAP.Port() == 0 {
		p, err := n.allocUDPPortLocked(cliHost, srcAP.Addr(), false)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: "udp", Addr: udpAddrFromAddrPort(dstAP), Err: err}
		}
		srcAP = netip.AddrPortFrom(srcAP.Addr(), p)
	}
	key := hostAddrPort{host: cliHost, ap: srcAP}
	if hasOverlappingBindingLocked(n.udpEndpoints, cliHost, srcAP, false) {
		return nil, &net.OpError{Op: "dial", Net: "udp", Source: udpAddrFromAddrPort(srcAP), Addr: udpAddrFromAddrPort(dstAP), Err: syscall.EADDRINUSE}
	}
	ep := newPacketEndpoint(n, cliHost, srcAP, dstAP, true, fam, fam == "6")
	n.udpEndpoints[key] = ep
	return ep, nil
}

func (n *Net) hostCrashGenLocked(hid hostID) uint64 {
	if hs := n.hosts[hid]; hs != nil {
		return hs.crashGen
	}
	return 0
}

func (n *Net) releaseClientPortLocked(key hostAddrPort, tag uint64) {
	if tag != 0 && n.tcpClientPorts[key] == tag {
		delete(n.tcpClientPorts, key)
	}
}

func (n *Net) dialTCP(ctx, parentCtx context.Context, explicitHost hostID, localAP, dstAP netip.AddrPort) (net.Conn, error) {
	ctxDone := parentCtx.Done()
	blockedDone := ctx.Done()

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: tcpAddrFromAddrPort(dstAP), Err: net.ErrClosed}
	}
	cliHost, srcAP, err := n.chooseClientAddrLocked(explicitHost, localAP, dstAP)
	if err != nil {
		n.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: tcpAddrFromAddrPort(dstAP), Err: err}
	}
	dialedAP := srcAP
	if srcAP.Port() == 0 {
		p, err := n.allocTCPPortLocked(cliHost, srcAP.Addr(), false)
		if err != nil {
			n.mu.Unlock()
			return nil, &net.OpError{Op: "dial", Net: "tcp", Addr: tcpAddrFromAddrPort(dstAP), Err: err}
		}
		srcAP = netip.AddrPortFrom(srcAP.Addr(), p)
	}
	cliKey := hostAddrPort{host: cliHost, ap: srcAP}
	if n.hasOverlappingTCPClientPortLocked(cliHost, srcAP, false) || hasOverlappingBindingLocked(n.tcpListeners, cliHost, srcAP, false) {
		n.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Source: tcpAddrFromAddrPort(srcAP), Addr: tcpAddrFromAddrPort(dstAP), Err: syscall.EADDRINUSE}
	}
	n.dialTagSeq++
	portTag := (uint64(1) << 63) | n.dialTagSeq
	n.tcpClientPorts[cliKey] = portTag
	cliCrashGen := n.hostCrashGenLocked(cliHost)

	dstHost := n.resolveDstHostLocked(cliHost, dstAP)
	ln := n.lookupTCPListenerLocked(dstHost, dstAP)
	lnDual := isDualStackListener(ln)
	c2sCfg := n.effectiveStreamCfgForListenerLocked(ln, srcAP, dstAP, false, lnDual)
	s2cCfg := n.effectiveStreamCfgForListenerLocked(ln, dstAP, srcAP, lnDual, false)

	pd := &pendingTCPDial{
		cliHost:     cliHost,
		srvHost:     dstHost,
		cliAP:       srcAP,
		srvAP:       dstAP,
		ctxDone:     ctxDone,
		blockedDone: blockedDone,
		ln:          ln,
		blockWake:   make(chan struct{}),
	}

	failDial := func(fctx context.Context, err error) (net.Conn, error) {
		n.releaseClientPortLocked(cliKey, portTag)
		n.mu.Unlock()
		return nil, n.dialFailure(fctx, srcAP, dstAP, err)
	}

	for {
		if pd.closeErr != nil {
			return failDial(ctx, pd.closeErr)
		}
		if pd.blocked && chanClosed(blockedDone) {
			n.releaseClientPortLocked(cliKey, portTag)
			n.mu.Unlock()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {
				n.mu.Lock()
				n.recordTCPBlockedTimeoutLocked(pd)
				n.mu.Unlock()
			}
			return nil, n.dialFailure(ctx, srcAP, dstAP, nil)
		}
		if n.closed {
			return failDial(ctx, net.ErrClosed)
		}
		part := n.isBlockedByPartOrPauseLocked(cliHost, dstHost, srcAP, dstAP) || n.isBlockedByPartOrPauseLocked(dstHost, cliHost, dstAP, srcAP)
		held := !part && (n.isHeldLocked(cliHost, dstHost, srcAP, dstAP) || n.isHeldLocked(dstHost, cliHost, dstAP, srcAP))
		if !part && !held {
			pd.blocked = false
			if chanClosed(ctxDone) {
				return failDial(parentCtx, nil)
			}
			break
		}
		pd.blocked = true
		pd.blockedByPart = part
		if chanClosed(blockedDone) {
			n.releaseClientPortLocked(cliKey, portTag)
			n.mu.Unlock()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {
				n.mu.Lock()
				n.recordTCPBlockedTimeoutLocked(pd)
				n.mu.Unlock()
			}
			return nil, n.dialFailure(ctx, srcAP, dstAP, nil)
		}
		if chanClosed(ctxDone) {
			return failDial(parentCtx, nil)
		}
		n.blockedDials = append(n.blockedDials, pd)
		partWake := n.partWake
		blockWake := pd.blockWake
		n.mu.Unlock()
		select {
		case <-n.closedCh:
		case <-ctxDone:
		case <-blockedDone:
		case <-partWake:
		case <-blockWake:
		}
		n.mu.Lock()
		n.blockedDials = n.blockedDials.remove(pd)
		if pd.closeErr != nil {
			return failDial(ctx, pd.closeErr)
		}
	}

	if pd.closeErr != nil {
		return failDial(ctx, pd.closeErr)
	}
	if n.hostCrashGenLocked(cliHost) != cliCrashGen {
		return failDial(ctx, syscall.ECONNRESET)
	}
	if n.isRefusedLocked(cliHost, dstHost, srcAP, dstAP) {
		return failDial(ctx, syscall.ECONNREFUSED)
	}
	if pd.ln == nil {
		pd.ln = n.lookupTCPListenerLocked(dstHost, dstAP)
	}
	if pd.ln == nil || pd.ln.closed {
		return failDial(ctx, syscall.ECONNREFUSED)
	}

	delay := max(c2sCfg.HandshakeDelay, s2cCfg.HandshakeDelay)
	if delay > 0 {
		shareExpired, parentCanceled, blockedTimeout, herr := n.waitHandshakeDelayLocked(pd, delay)
		if shareExpired || parentCanceled || blockedTimeout || herr != nil {
			if parentCanceled {
				return failDial(parentCtx, nil)
			}
			if blockedTimeout {
				n.releaseClientPortLocked(cliKey, portTag)
				n.mu.Unlock()
				if errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {
					n.mu.Lock()
					n.recordTCPBlockedTimeoutLocked(pd)
					n.mu.Unlock()
				}
				return nil, n.dialFailure(ctx, srcAP, dstAP, nil)
			}
			if shareExpired {
				return failDial(ctx, nil)
			}
			return failDial(ctx, herr)
		}
	}

	if n.closed {
		return failDial(ctx, net.ErrClosed)
	}
	if pd.closeErr != nil {
		return failDial(ctx, pd.closeErr)
	}
	if n.hostCrashGenLocked(cliHost) != cliCrashGen {
		return failDial(ctx, syscall.ECONNRESET)
	}
	if n.isRefusedLocked(cliHost, dstHost, srcAP, dstAP) || pd.ln == nil || pd.ln.closed {
		return failDial(ctx, syscall.ECONNREFUSED)
	}
	ln = pd.ln
	if len(ln.pending)+ln.handshaking >= ln.backlog {
		return failDial(ctx, syscall.ECONNREFUSED)
	}

	lnDual = isDualStackListener(ln)
	liveC2S := n.effectiveStreamCfgForListenerLocked(ln, srcAP, dstAP, false, lnDual)
	liveS2C := n.effectiveStreamCfgForListenerLocked(ln, dstAP, srcAP, lnDual, false)
	srvBuf := liveC2S.effectiveBufferSize()
	cliBuf := liveS2C.effectiveBufferSize()
	srvAddr := tcpAddrFromAddrPort(dstAP)
	cliAddr := tcpAddrFromAddrPort(srcAP)

	n.connSeq++
	seq := n.connSeq
	if n.tcpClientPorts[cliKey] == portTag {
		n.tcpClientPorts[cliKey] = seq
	}
	portTag = seq

	var srvConn, cliConn *StreamConn
	srvConn, cliConn = newAddressedPipePair(srvBuf, cliBuf, srvAddr, cliAddr, func() {
		n.removeStream(srvConn, cliHost, srcAP, seq)
	})
	ln.mu.Lock()
	ln.acceptedByClient[dialedAP]++
	clientSeq := ln.acceptedByClient[dialedAP]
	ln.mu.Unlock()

	st := &activeStream{
		seq:          seq,
		clientSeq:    clientSeq,
		ln:           ln,
		cliHost:      cliHost,
		srvHost:      dstHost,
		dialedAP:     dialedAP,
		cliAP:        srcAP,
		srvAP:        dstAP,
		cliAddr:      cliAddr,
		srvAddr:      srvAddr,
		srvConn:      srvConn,
		cliConn:      cliConn,
		dialC2SCfg:   c2sCfg,
		dialS2CCfg:   s2cCfg,
		srvDualStack: lnDual,
	}
	n.streams[srvConn] = st
	n.attachStreamHooksLocked(st)
	n.syncOneStreamLocked(st)

	c2sMeta, s2cMeta := n.streamLinkMetas(st)
	factory := n.policyFactory
	_, c2sOver := lookupLinkValueDual(n.linkStreamCfgs, st.cliAP, st.srvAP, false, st.srvDualStack)
	_, s2cOver := lookupLinkValueDual(n.linkStreamCfgs, st.srvAP, st.cliAP, st.srvDualStack, false)
	hasOverride := c2sOver || s2cOver

	pd.seq = seq
	pd.clientSeq = clientSeq
	pd.srvConn = srvConn
	ln.handshaking++

	info := ConnInfo{
		Seq:        seq,
		ClientSeq:  clientSeq,
		ClientAddr: tcpAddrFromAddrPort(srcAP),
		ServerAddr: tcpAddrFromAddrPort(dstAP),
		Conn:       srvConn,
	}
	hooks := n.snapshotConnHooksLocked(ln)
	n.recordTraceLocked(TraceEvent{
		ConnSeq: seq,
		At:      time.Now(),
		Kind:    TraceConnDialed,
		From:    srcAP,
		To:      dstAP,
		Reason:  "dial",
	}, nil)
	n.mu.Unlock()

	var c2sDefault *defaultStreamPolicy
	func() {
		panicked := true
		defer func() {
			if !panicked {
				return
			}
			n.mu.Lock()
			ln.handshaking--
			delete(n.streams, srvConn)
			n.releaseClientPortLocked(cliKey, portTag)
			n.mu.Unlock()
			_ = srvConn.abortPeer(syscall.ECONNRESET, false)
			srvConn.gate.MarkClosed()
			_ = cliConn.Close()
			n.dispatchTrace()
		}()
		var c2sPol, s2cPol StreamOutboundPolicy
		if factory != nil {
			c2sPol = factory(c2sMeta)
			s2cPol = factory(s2cMeta)
		}
		if c2sPol == nil {
			c2sDefault = newDefaultStreamPolicy(c2sMeta, st.dialC2SCfg)
			c2sPol = c2sDefault
		}
		if s2cPol == nil {
			s2cPol = newDefaultStreamPolicy(s2cMeta, st.dialS2CCfg)
		}
		st.cliConn.setOutboundPolicy(c2sPol)
		st.srvConn.setOutboundPolicy(s2cPol)
		runHandshakeHooks(hooks, info)
		panicked = false
	}()

	n.mu.Lock()
	ln.handshaking--
	cliCrashed := n.hostCrashGenLocked(cliHost) != cliCrashGen
	if n.closed || ln.closed || pd.ended() || cliCrashed {
		cerr := pd.closeErr
		if n.closed {
			cerr = net.ErrClosed
		} else if cliCrashed {
			cerr = syscall.ECONNRESET
		} else if cerr == nil && !chanClosed(ctxDone) && !chanClosed(blockedDone) {
			cerr = syscall.ECONNREFUSED
		}
		delete(n.streams, srvConn)
		n.releaseClientPortLocked(cliKey, portTag)
		n.mu.Unlock()
		_ = srvConn.abortPeer(syscall.ECONNRESET, false)
		srvConn.gate.MarkClosed()
		_ = cliConn.Close()
		n.dispatchTrace()
		return nil, n.dialFailure(ctx, srcAP, dstAP, cerr)
	}
	n.streamStats.Dialed++
	ln.mu.Lock()
	ln.stats.Dialed++
	if c2sDefault != nil && !hasOverride {
		if c2sDefault.segmented {
			n.streamStats.SegmentedConns++
			ln.stats.SegmentedConns++
		}
		if c2sDefault.delayed {
			n.streamStats.DelayedConns++
			ln.stats.DelayedConns++
		}
	}
	ln.mu.Unlock()
	ln.pending = append(ln.pending, pd)
	core.NotifyChan(&ln.acceptWake)
	n.recordTraceLocked(TraceEvent{
		ConnSeq: seq,
		At:      time.Now(),
		Kind:    TraceConnEstablished,
		From:    srcAP,
		To:      dstAP,
		Reason:  "handshake",
	}, nil)
	n.mu.Unlock()
	n.dispatchTrace()
	return cliConn, nil
}

func (n *Net) waitHandshakeDelayLocked(pd *pendingTCPDial, delay time.Duration) (shareExpired, parentCanceled, blockedTimeout bool, err error) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	delayDone := false
	pd.handshaking = true
	n.blockedDials = append(n.blockedDials, pd)
	defer func() {
		pd.handshaking = false
		n.blockedDials = n.blockedDials.remove(pd)
	}()

	for {
		if pd.closeErr != nil {
			return false, false, false, pd.closeErr
		}
		if pd.blocked && chanClosed(pd.blockedDone) {
			return false, false, true, nil
		}
		if !pd.blocked {
			if n.closed {
				return false, false, false, net.ErrClosed
			}
			if n.isRefusedLocked(pd.cliHost, pd.srvHost, pd.cliAP, pd.srvAP) || pd.ln == nil || pd.ln.closed {
				return false, false, false, syscall.ECONNREFUSED
			}
			if chanClosed(pd.ctxDone) {
				return false, true, false, nil
			}
		}
		part := n.isBlockedByPartOrPauseLocked(pd.cliHost, pd.srvHost, pd.cliAP, pd.srvAP) || n.isBlockedByPartOrPauseLocked(pd.srvHost, pd.cliHost, pd.srvAP, pd.cliAP)
		held := !part && (n.isHeldLocked(pd.cliHost, pd.srvHost, pd.cliAP, pd.srvAP) || n.isHeldLocked(pd.srvHost, pd.cliHost, pd.srvAP, pd.cliAP))
		if part || held {
			pd.blocked = true
			pd.blockedByPart = part
			if chanClosed(pd.blockedDone) {
				return false, false, true, nil
			}
			if chanClosed(pd.ctxDone) {
				return false, true, false, nil
			}
		} else {
			pd.blocked = false
			if n.closed {
				return false, false, false, net.ErrClosed
			}
			if n.isRefusedLocked(pd.cliHost, pd.srvHost, pd.cliAP, pd.srvAP) || pd.ln == nil || pd.ln.closed {
				return false, false, false, syscall.ECONNREFUSED
			}
			if chanClosed(pd.ctxDone) {
				return false, true, false, nil
			}
			if chanClosed(pd.blockedDone) {
				return true, false, false, nil
			}
			if delayDone {
				return false, false, false, nil
			}
		}
		if n.closed {
			return false, false, false, net.ErrClosed
		}

		var lnClosed <-chan struct{}
		if !pd.blocked && pd.ln != nil {
			lnClosed = pd.ln.closedCh
		}
		shareDone := pd.blockedDone
		waitTimer := timer.C
		if delayDone {
			waitTimer = nil
		}
		partWake := n.partWake
		blockWake := pd.blockWake
		n.mu.Unlock()
		select {
		case <-waitTimer:
			delayDone = true
		case <-n.closedCh:
		case <-pd.ctxDone:
		case <-shareDone:
		case <-lnClosed:
		case <-partWake:
		case <-blockWake:
		}
		n.mu.Lock()
	}
}

func (n *Net) dialFailure(ctx context.Context, srcAP, dstAP netip.AddrPort, err error) error {
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = os.ErrDeadlineExceeded
	}
	return &net.OpError{
		Op:     "dial",
		Net:    "tcp",
		Source: tcpAddrFromAddrPort(srcAP),
		Addr:   tcpAddrFromAddrPort(dstAP),
		Err:    err,
	}
}

func (n *Net) recordTCPBlockedTimeoutLocked(pd *pendingTCPDial) {
	if pd.blockedByPart {
		n.streamStats.Partitioned++
		if pd.ln != nil {
			pd.ln.mu.Lock()
			pd.ln.stats.Partitioned++
			pd.ln.mu.Unlock()
		}
	} else {
		n.streamStats.Held++
		if pd.ln != nil {
			pd.ln.mu.Lock()
			pd.ln.stats.Held++
			pd.ln.mu.Unlock()
		}
	}
}
