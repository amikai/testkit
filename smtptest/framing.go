package smtptest

import (
	"bufio"
	"errors"
	"io"
	"time"
)

const (
	maxCommandLine     = 512 // RFC 5321 §4.5.3.1.4, including CRLF
	sizeParamAllowance = 26  // RFC 1870 §3
	authParamAllowance = 500
	maxTextLine        = 1000  // RFC 5321 §4.5.3.1.6, including CRLF
	maxAuthLine        = 12288 // RFC 4954 §4 suggested limit
	defaultMaxSize     = 10 << 20
	maxRecipients      = 1000 // RFC 5321 §4.5.3.1.8 requires at least 100
	maxReadLine        = maxCommandLine + sizeParamAllowance + authParamAllowance
	tlsQuitLinger      = time.Second
)

var (
	errLineTooLong = errors.New("smtptest: line too long")
	errBareNewline = errors.New("smtptest: bare CR or LF")
)

func readLine(br *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	n := 0
	prevCR := false
	for {
		chunk, err := br.ReadSlice('\n')
		for _, c := range chunk {
			if prevCR != (c == '\n') {
				return nil, errBareNewline
			}
			prevCR = c == '\r'
		}
		n += len(chunk)
		if n <= limit {
			line = append(line, chunk...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if errors.Is(err, io.EOF) && prevCR {
			return nil, errBareNewline
		}
		if err != nil {
			return nil, err
		}
		break
	}
	if n > limit {
		return nil, errLineTooLong
	}
	return line[:len(line)-2], nil
}
