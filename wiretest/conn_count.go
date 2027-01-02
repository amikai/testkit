package wiretest

import (
	"net"
	"net/netip"
)

// ActiveConnections returns the number of accepted live TCP streams on n
// touching any address in addrs (or all accepted live TCP streams when addrs
// is empty).
//
// Single-side graceful closes (CLOSE_WAIT) remain counted until both endpoints
// close. Streams terminated by Reset, Disconnect, HealReset, BlackholeTimeout
// or keepalive abort, [Host.Crash], or both halves closing are excluded
// immediately. Panics if any selector in addrs is nil or invalid.
func (n *Net) ActiveConnections(addrs ...net.Addr) int {
	var sels []netip.AddrPort
	if len(addrs) > 0 {
		sels = mustAddrSelectors("ActiveConnections", addrs)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return 0
	}

	count := 0
	for _, st := range n.sortedStreamsLocked() {
		if !st.accepted || st.isTerminatedLocked() {
			continue
		}
		if len(sels) == 0 || matchesAnySelectorDual(sels, st.srvAP, st.srvDualStack) || matchesAnySelector(sels, st.cliAP) {
			count++
		}
	}
	return count
}
