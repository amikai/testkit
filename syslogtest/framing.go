package syslogtest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

const (
	defaultMaxFrameSize = 1 << 20
	octetReadWindow     = 4096
)

var (
	errInvalidFraming = errors.New("syslogtest: invalid stream framing")
	errFrameTooLarge  = errors.New("syslogtest: frame exceeds maximum size")
)

func readFrame(r *bufio.Reader, maxSize int) ([]byte, Framing, error) {
	for {
		first, err := r.Peek(1)
		if err != nil {
			return nil, FramingNone, err
		}
		if first[0] >= '0' && first[0] <= '9' {
			return readOctetCountedFrame(r, maxSize)
		}
		buf, err := readNonTransparentFrame(r, maxSize)
		if err != nil {
			return buf, FramingNonTransparent, err
		}
		if len(buf) == 0 {
			continue
		}
		return buf, FramingNonTransparent, nil
	}
}

func readOctetCountedFrame(r *bufio.Reader, maxSize int) ([]byte, Framing, error) {
	var rawPrefix []byte
	size := 0
	digits := 0
	for {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && digits > 0 {
				return rawPrefix, FramingOctetCounting, io.ErrUnexpectedEOF
			}
			return rawPrefix, FramingOctetCounting, err
		}
		rawPrefix = append(rawPrefix, b)
		if b == ' ' {
			if digits == 0 {
				return rawPrefix, FramingOctetCounting, fmt.Errorf("%w: missing octet count length", errInvalidFraming)
			}
			break
		}
		if b < '0' || b > '9' {
			return rawPrefix, FramingOctetCounting, fmt.Errorf("%w: unexpected byte %q in octet count", errInvalidFraming, b)
		}
		if digits == 0 && b == '0' {
			return rawPrefix, FramingOctetCounting, fmt.Errorf("%w: leading zero in octet count", errInvalidFraming)
		}
		digit := int(b - '0')
		if digit > maxSize || size > (maxSize-digit)/10 {
			return rawPrefix, FramingOctetCounting, fmt.Errorf("%w: octet count exceeds %d bytes", errFrameTooLarge, maxSize)
		}
		digits++
		size = size*10 + digit
	}

	var buf []byte
	for rem := size; rem > 0; {
		step := min(rem, octetReadWindow)
		start := len(buf)
		buf = append(buf, make([]byte, step)...)
		n, err := io.ReadFull(r, buf[start:])
		buf = buf[:start+n]
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return buf, FramingOctetCounting, err
		}
		rem -= n
	}
	return buf, FramingOctetCounting, nil
}

func readNonTransparentFrame(r *bufio.Reader, maxSize int) ([]byte, error) {
	var buf []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) > 0 {
				return buf, nil
			}
			return buf, err
		}
		if b == '\n' {
			if len(buf) > 0 && buf[len(buf)-1] == '\r' {
				buf = buf[:len(buf)-1]
			}
			return buf, nil
		}
		if b == 0 {
			return buf, nil
		}
		if len(buf) == maxSize && b == '\r' {
			next, peekErr := r.Peek(1)
			if peekErr == nil && next[0] == '\n' {
				_, _ = r.ReadByte()
				return buf, nil
			}
		}
		if len(buf) >= maxSize {
			return buf, fmt.Errorf("%w: frame exceeds %d bytes", errFrameTooLarge, maxSize)
		}
		buf = append(buf, b)
	}
}
