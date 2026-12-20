package dnstest

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const (
	udpReadBufferSize = 65535
	tcpReadWindow     = 4096
)

func listenLoopbackUDP() net.PacketConn {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err == nil {
		return pc
	}
	pc6, err6 := net.ListenPacket("udp6", "[::1]:0")
	if err6 == nil {
		return pc6
	}
	panic(fmt.Sprintf("dnstest: failed to listen on loopback UDP: %v; %v", err, err6))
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
	panic(fmt.Sprintf("dnstest: failed to listen on loopback TCP: %v; %v", err, err6))
}

// listenLoopbackDual binds a TCP listener and a UDP PacketConn on the exact
// same loopback host:port so clients receiving TC=1 on UDP can fall back to TCP
// using the same address.
func listenLoopbackDual() (net.PacketConn, net.Listener) {
	var lastErr error
	for range 16 {
		ln := listenLoopbackTCP()
		addr := ln.Addr().String()
		network := "udp4"
		if ap, ok := addrToAddrPort(ln.Addr()); ok && ap.Addr().Is6() {
			network = "udp6"
		}
		pc, err := net.ListenPacket(network, addr)
		if err == nil {
			return pc, ln
		}
		_ = ln.Close()
		lastErr = err
	}
	panic(fmt.Sprintf("dnstest: failed to bind dual UDP+TCP loopback port: %v", lastErr))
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

func readTCPFrame(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 {
		return nil, ErrTruncatedPacket
	}
	if n <= tcpReadWindow {
		msg := make([]byte, n)
		if _, err := io.ReadFull(r, msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		return msg, nil
	}
	var msg []byte
	chunk := make([]byte, tcpReadWindow)
	for rem := n; rem > 0; {
		step := min(rem, tcpReadWindow)
		if _, err := io.ReadFull(r, chunk[:step]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		msg = append(msg, chunk[:step]...)
		rem -= step
	}
	return msg, nil
}

func writeTCPFrame(w io.Writer, wire []byte) error {
	if len(wire) > 0xFFFF {
		return fmt.Errorf("dnstest: TCP DNS message length %d exceeds 65535", len(wire))
	}
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(wire)))
	copy(frame[2:], wire)
	n, err := w.Write(frame)
	if err != nil {
		return err
	}
	if n != len(frame) {
		return io.ErrShortWrite
	}
	return nil
}
