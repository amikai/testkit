package syslogtest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

const defaultMaxFrameSize = 1 << 20 // 1 MiB

var (
	errInvalidFraming = errors.New("syslogtest: invalid stream framing")
	errFrameTooLarge  = errors.New("syslogtest: frame exceeds maximum size")
)

// readFrame reads one RFC 6587 message from r, auto-detecting framing per
// message. Leading ASCII digits '0'..'9' enter octet-counting (RFC 6587 §3.4.1,
// where leading '0' fails as an invalid length); all other bytes enter
// non-transparent framing delimited by LF, CRLF, or NUL (RFC 6587 §3.4.2).
// Empty non-transparent frames are skipped.
//
// On error, readFrame returns any partial bytes already consumed so callers
// can log diagnostics when a peer disconnects mid-frame.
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

	buf := make([]byte, size)
	n, err := io.ReadFull(r, buf)
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return buf[:n], FramingOctetCounting, err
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
		// Allow a single trailing CR at maxSize when followed by LF.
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
