package tacacstest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const tacacsReadWindow = 4096

func listenLoopbackTCP() net.Listener {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		return ln
	}
	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	if err6 == nil {
		return ln6
	}
	panic(fmt.Sprintf("tacacstest: failed to listen on loopback TCP: %v; %v", err, err6))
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
	if tc, ok := addr.(*net.TCPAddr); ok && tc != nil {
		if ap := tc.AddrPort(); ap.IsValid() {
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

func responseDelay(base, extra time.Duration) time.Duration {
	base = max(base, 0)
	extra = max(extra, 0)
	if base > time.Duration(math.MaxInt64)-extra {
		return time.Duration(math.MaxInt64)
	}
	return base + extra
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

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// ReadPacketFrame reads a single TACACS+ header and body from r, enforcing
// maxBody and reading large bodies in 4 KiB windows so truncated oversized
// headers cannot trigger upfront allocation spikes. It returns the parsed
// header, the complete raw wire frame, and the obfuscated body bytes.
func ReadPacketFrame(r io.Reader, maxBody uint32) (Header, []byte, []byte, error) {
	if maxBody == 0 {
		maxBody = MaxBodyLength
	}
	var hdrBuf [HeaderLength]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return Header{}, nil, nil, ErrTruncatedPacket
		}
		return Header{}, nil, nil, err
	}
	hdr, err := decodeHeaderRaw(hdrBuf[:])
	if err != nil {
		return Header{}, nil, nil, err
	}
	if hdr.Length > maxBody {
		return Header{}, nil, nil, fmt.Errorf("%w: %d > %d", ErrBodyTooLarge, hdr.Length, maxBody)
	}

	bodyLen := int(hdr.Length)
	if bodyLen <= tacacsReadWindow {
		wire := make([]byte, HeaderLength+bodyLen)
		copy(wire[:HeaderLength], hdrBuf[:])
		body := wire[HeaderLength:]
		if bodyLen > 0 {
			if _, err := io.ReadFull(r, body); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return Header{}, nil, nil, ErrTruncatedPacket
				}
				return Header{}, nil, nil, err
			}
		}
		return hdr, wire, bytes.Clone(body), nil
	}

	wire := make([]byte, HeaderLength, tacacsReadWindow)
	copy(wire, hdrBuf[:])
	for rem := bodyLen; rem > 0; {
		avail := cap(wire) - len(wire)
		if avail == 0 {
			nextCap := min(HeaderLength+bodyLen, cap(wire)+tacacsReadWindow)
			grown := make([]byte, len(wire), nextCap)
			copy(grown, wire)
			wire = grown
			avail = cap(wire) - len(wire)
		}
		step := min(rem, avail)
		start := len(wire)
		wire = wire[:start+step]
		if _, err := io.ReadFull(r, wire[start:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return Header{}, nil, nil, ErrTruncatedPacket
			}
			return Header{}, nil, nil, err
		}
		rem -= step
	}
	return hdr, wire, bytes.Clone(wire[HeaderLength:]), nil
}
