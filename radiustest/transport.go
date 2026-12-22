package radiustest

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const readBufferSize = 65536

func listenLoopbackUDP() net.PacketConn {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err == nil {
		return conn
	}
	conn6, err6 := net.ListenPacket("udp6", "[::1]:0")
	if err6 == nil {
		return conn6
	}
	panic(fmt.Sprintf("radiustest: failed to listen on loopback UDP: %v; %v", err, err6))
}

func listenLoopbackTCP() net.Listener {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		return ln
	}
	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	if err6 == nil {
		return ln6
	}
	panic(fmt.Sprintf("radiustest: failed to listen on loopback TCP: %v; %v", err, err6))
}

func dialableAddr(addr net.Addr) string {
	if ap, ok := addrToAddrPort(addr); ok && ap.Addr().IsUnspecified() {
		host := "::1"
		if ap.Addr().Is4() {
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, strconv.Itoa(int(ap.Port())))
	}
	return addr.String()
}

func addrToAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a != nil {
			if ap := a.AddrPort(); ap.IsValid() {
				return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
			}
		}
		return netip.AddrPort{}, false
	case *net.TCPAddr:
		if a != nil {
			if ap := a.AddrPort(); ap.IsValid() {
				return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
			}
		}
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
