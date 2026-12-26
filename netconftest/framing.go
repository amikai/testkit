package netconftest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// maxMessageSize bounds one framed message so a runaway client cannot exhaust
// test memory.
const maxMessageSize = 64 << 20

const (
	eom             = "]]>]]>"
	maxChunkSize    = 4294967295 // RFC 6242 §4.2
	chunkReadWindow = 4096
)

var (
	errMessageTooLarge = errors.New("netconftest: message exceeds size limit")
	errBadChunk        = errors.New("netconftest: malformed chunked framing")
	errUnframable      = errors.New("netconftest: message contains ]]>]]> and cannot be sent with base:1.0 framing")
)

// framer reads and writes NETCONF messages over SSH channel data using the
// end-of-message delimiter (base:1.0) or chunked framing (base:1.1, RFC 6242
// §4.2). Both directions switch together after the hello exchange.
type framer struct {
	r       *bufio.Reader
	w       io.Writer
	chunked bool
}

func newFramer(r io.Reader, w io.Writer) *framer {
	return &framer{r: bufio.NewReader(r), w: w}
}

func (f *framer) readMsg() ([]byte, error) {
	if f.chunked {
		return readChunked(f.r)
	}
	return readEOM(f.r)
}

func (f *framer) writeMsg(msg []byte) error {
	var buf []byte
	if f.chunked {
		buf = appendChunked(nil, msg)
	} else {
		if bytes.Contains(msg, []byte(eom)) {
			return errUnframable
		}
		buf = append(append(buf, msg...), eom...)
	}
	_, err := f.w.Write(buf)
	return err
}

// readEOM reads one message up to its delimiter. Clients such as scrapligo
// send a newline after the delimiter, so an EOF after nothing but white space
// is a clean end, returned as io.EOF.
func readEOM(r *bufio.Reader) ([]byte, error) {
	var msg []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && !isXMLSpace(msg) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		msg = append(msg, b)
		if b == '>' && bytes.HasSuffix(msg, []byte(eom)) {
			if len(msg)-len(eom) > maxMessageSize {
				return nil, errMessageTooLarge
			}
			return msg[:len(msg)-len(eom)], nil
		}
		if len(msg) > maxMessageSize+len(eom) {
			return nil, errMessageTooLarge
		}
	}
}

func readChunked(r *bufio.Reader) ([]byte, error) {
	var msg []byte
	for first := true; ; first = false {
		if err := expect(r, "\n#", first); err != nil {
			return nil, err
		}
		c, err := r.ReadByte()
		if err != nil {
			return nil, unexpectedEOF(err)
		}
		if c == '#' {
			if err := expect(r, "\n", false); err != nil {
				return nil, err
			}
			if first {
				return nil, fmt.Errorf("%w: end-of-chunks before any chunk", errBadChunk)
			}
			return msg, nil
		}
		size, err := readChunkSize(r, c)
		if err != nil {
			return nil, err
		}
		if uint64(len(msg))+size > maxMessageSize {
			return nil, errMessageTooLarge
		}
		for rem := int(size); rem > 0; {
			step := min(rem, chunkReadWindow)
			start := len(msg)
			msg = append(msg, make([]byte, step)...)
			if _, err := io.ReadFull(r, msg[start:]); err != nil {
				return nil, unexpectedEOF(err)
			}
			rem -= step
		}
	}
}

// readChunkSize parses chunk-size = [1-9][0-9]* up to maxChunkSize followed
// by LF, where first is the already-read leading digit.
func readChunkSize(r *bufio.Reader, first byte) (uint64, error) {
	if first < '1' || first > '9' {
		return 0, fmt.Errorf("%w: chunk-size starts with %q", errBadChunk, first)
	}
	digits := []byte{first}
	for {
		c, err := r.ReadByte()
		if err != nil {
			return 0, unexpectedEOF(err)
		}
		if c == '\n' {
			break
		}
		if c < '0' || c > '9' || len(digits) == 10 {
			return 0, fmt.Errorf("%w: bad chunk-size", errBadChunk)
		}
		digits = append(digits, c)
	}
	n, err := strconv.ParseUint(string(digits), 10, 64)
	if err != nil || n > maxChunkSize {
		return 0, fmt.Errorf("%w: chunk-size %s out of range", errBadChunk, digits)
	}
	return n, nil
}

// expect consumes want. A clean EOF before the first byte of a message is
// returned as io.EOF so the session ends quietly.
func expect(r *bufio.Reader, want string, messageStart bool) error {
	for i := range len(want) {
		c, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && messageStart && i == 0 {
				return io.EOF
			}
			return unexpectedEOF(err)
		}
		if c != want[i] {
			return fmt.Errorf("%w: got %q, want %q", errBadChunk, c, want[i])
		}
	}
	return nil
}

func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func appendChunked(dst, msg []byte) []byte {
	for len(msg) > 0 {
		n := len(msg)
		// A variable, not the constant, so int conversion compiles on 32-bit
		// platforms, where len(msg) never reaches the limit.
		if limit := uint64(maxChunkSize); uint64(n) > limit {
			n = int(limit)
		}
		dst = append(dst, "\n#"...)
		dst = strconv.AppendInt(dst, int64(n), 10)
		dst = append(dst, '\n')
		dst = append(dst, msg[:n]...)
		msg = msg[n:]
	}
	return append(dst, "\n##\n"...)
}
