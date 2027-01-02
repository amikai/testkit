package tacacstest

import (
	"errors"
	"fmt"
	"io"
	"math"
)

const tacacsReadWindow = 4096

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

// ReadPacketFrame reads a single TACACS+ header and body from r, validating
// major version and packet type immediately after the 12-byte header, enforcing
// maxBody (a zero maxBody defaults to [MaxBodyLength], 65535), and reading
// large bodies in 4 KiB windows so truncated oversized headers cannot trigger
// upfront allocation spikes. It returns the parsed header and the complete wire
// frame. The obfuscated body is frame[HeaderLength:].
//
// When r hits a clean EOF before reading any byte of the frame, ReadPacketFrame
// returns [io.EOF]. A read error other than EOF is returned as is before the
// first byte of a frame, and wrapped with [ErrTruncatedPacket] after it.
func ReadPacketFrame(r io.Reader, maxBody uint32) (hdr Header, frame []byte, err error) {
	if maxBody == 0 {
		maxBody = MaxBodyLength
	}
	var hdrBuf [HeaderLength]byte
	n, err := io.ReadFull(r, hdrBuf[:])
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return Header{}, nil, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Header{}, nil, ErrTruncatedPacket
		}
		if n > 0 {
			err = fmt.Errorf("%w: %w", ErrTruncatedPacket, err)
		}
		return Header{}, nil, err
	}
	hdr, err = ParseHeader(hdrBuf[:])
	if err != nil {
		return Header{}, nil, err
	}
	limit := min(uint64(maxBody), uint64(math.MaxInt-HeaderLength))
	if uint64(hdr.Length) > limit {
		return Header{}, nil, fmt.Errorf("%w: %d > %d", ErrBodyTooLarge, hdr.Length, limit)
	}

	bodyLen := int(hdr.Length)
	if bodyLen <= tacacsReadWindow {
		wire := make([]byte, HeaderLength+bodyLen)
		copy(wire[:HeaderLength], hdrBuf[:])
		body := wire[HeaderLength:]
		if bodyLen > 0 {
			if _, err := io.ReadFull(r, body); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return Header{}, nil, ErrTruncatedPacket
				}
				return Header{}, nil, fmt.Errorf("%w: %w", ErrTruncatedPacket, err)
			}
		}
		return hdr, wire, nil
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
				return Header{}, nil, ErrTruncatedPacket
			}
			return Header{}, nil, fmt.Errorf("%w: %w", ErrTruncatedPacket, err)
		}
		rem -= step
	}
	return hdr, wire, nil
}
