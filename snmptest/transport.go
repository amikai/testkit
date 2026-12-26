package snmptest

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const readBufferSize = 65536

// ErrClosed is returned by [TrapReceiver.WaitFor] and [Agent.WaitForRequest]
// when the server is closed before a matching packet arrives. The returned
// error also matches [net.ErrClosed].
var ErrClosed = errors.New("snmptest: server closed")

func newUSMProcessor() *usmProcessor {
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err == nil {
		return newUSMProcessorWithSeed(binary.BigEndian.Uint64(seed[:]))
	}
	return newUSMProcessorWithSeed(1)
}

func listenLoopbackUDP() net.PacketConn {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err == nil {
		return allowMaxDatagram(conn)
	}
	conn6, err6 := net.ListenPacket("udp6", "[::1]:0")
	if err6 == nil {
		return allowMaxDatagram(conn6)
	}
	panic(fmt.Sprintf("snmptest: failed to listen on loopback UDP: %v; %v", err, err6))
}

// allowMaxDatagram lets conn send datagrams up to the UDP limit. macOS rejects
// datagrams larger than the send buffer, which holds 9216 bytes by default. The
// size is above the Linux default, so it does not shrink the buffer there.
func allowMaxDatagram(conn net.PacketConn) net.PacketConn {
	if c, ok := conn.(*net.UDPConn); ok {
		_ = c.SetWriteBuffer(256 << 10)
	}
	return conn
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
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		if ap := udp.AddrPort(); ap.IsValid() {
			return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
		}
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func splitHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return host
}

func splitPort(addr string) uint16 {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(p)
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
