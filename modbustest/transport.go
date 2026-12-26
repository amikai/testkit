package modbustest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const modbusReadWindow = 4096

func listenLoopbackTCP() net.Listener {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err == nil {
		return ln
	}
	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	if err6 == nil {
		return ln6
	}
	panic(fmt.Sprintf("modbustest: failed to listen on loopback TCP: %v; %v", err, err6))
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

// ReadFrame reads a single MBAP-framed Modbus TCP message from r, enforcing
// maxPDU (defaulting to [MaxPDULength] when <= 0) and reading oversized custom
// payloads in 4 KiB windows so truncated headers cannot trigger upfront
// allocation spikes.
//
// When r hits a clean EOF before reading any byte of the next frame, ReadFrame
// returns [io.EOF]. Any partial frame or invalid MBAP header returns a framing
// error ([ErrTruncatedFrame], [ErrInvalidProtocolID], [ErrInvalidLength], or
// [ErrFrameTooLarge]). A read error other than EOF is returned as is before the
// first byte of a frame, and wrapped with [ErrTruncatedFrame] after it.
func ReadFrame(r io.Reader, maxPDU int) (Frame, []byte, error) {
	if maxPDU <= 0 {
		maxPDU = MaxPDULength
	}
	if maxPDU > 65534 {
		maxPDU = 65534
	}

	var hdrBuf [MBAPHeaderLength]byte
	n, err := io.ReadFull(r, hdrBuf[:])
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return Frame{}, nil, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{}, nil, ErrTruncatedFrame
		}
		if n > 0 {
			err = fmt.Errorf("%w: %w", ErrTruncatedFrame, err)
		}
		return Frame{}, nil, err
	}

	hdr, err := ParseMBAPHeader(hdrBuf[:])
	if err != nil {
		return Frame{}, nil, err
	}
	pduLen := int(hdr.Length) - 1
	if pduLen > maxPDU {
		return Frame{}, nil, fmt.Errorf("%w: PDU %d > %d", ErrFrameTooLarge, pduLen, maxPDU)
	}

	if pduLen <= modbusReadWindow {
		wire := make([]byte, MBAPHeaderLength+pduLen)
		copy(wire[:MBAPHeaderLength], hdrBuf[:])
		if _, err := io.ReadFull(r, wire[MBAPHeaderLength:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return Frame{}, nil, ErrTruncatedFrame
			}
			return Frame{}, nil, fmt.Errorf("%w: %w", ErrTruncatedFrame, err)
		}
		return Frame{
			Header:   hdr,
			Function: FunctionCode(wire[MBAPHeaderLength]),
			Data:     bytes.Clone(wire[MBAPHeaderLength+1:]),
		}, wire, nil
	}

	wire := make([]byte, MBAPHeaderLength, modbusReadWindow)
	copy(wire, hdrBuf[:])
	for rem := pduLen; rem > 0; {
		avail := cap(wire) - len(wire)
		if avail == 0 {
			nextCap := min(MBAPHeaderLength+pduLen, cap(wire)+modbusReadWindow)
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
				return Frame{}, nil, ErrTruncatedFrame
			}
			return Frame{}, nil, fmt.Errorf("%w: %w", ErrTruncatedFrame, err)
		}
		rem -= step
	}
	return Frame{
		Header:   hdr,
		Function: FunctionCode(wire[MBAPHeaderLength]),
		Data:     bytes.Clone(wire[MBAPHeaderLength+1:]),
	}, wire, nil
}
