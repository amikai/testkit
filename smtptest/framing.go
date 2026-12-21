package smtptest

import (
	"bufio"
	"errors"
	"io"
	"time"
)

const (
	maxCommandLine         = 512 // RFC 5321 §4.5.3.1.4, including CRLF
	sizeParamAllowance     = 26  // RFC 1870 §3
	authParamAllowance     = 500
	smtputf8ParamAllowance = 10    // RFC 6531 §3.4 (" SMTPUTF8")
	maxTextLine            = 1000  // RFC 5321 §4.5.3.1.6, including CRLF
	maxAuthLine            = 12288 // RFC 4954 §4 suggested limit
	defaultMaxSize         = 10 << 20
	maxRecipients          = 1000 // RFC 5321 §4.5.3.1.8 requires at least 100
	maxReadLine            = maxCommandLine + sizeParamAllowance + authParamAllowance + smtputf8ParamAllowance
	tlsQuitLinger          = time.Second
)

var (
	errLineTooLong = errors.New("smtptest: line too long")
	errBareNewline = errors.New("smtptest: bare CR or LF")
)

// consumed counts every byte read on every return path, including bytes
// discarded past limit and the chunk holding a framing error.
func readLine(br *bufio.Reader, limit int) (line []byte, consumed int, err error) {
	prevCR := false
	for {
		var chunk []byte
		chunk, err = br.ReadSlice('\n')
		consumed += len(chunk)
		for _, c := range chunk {
			if prevCR != (c == '\n') {
				return nil, consumed, errBareNewline
			}
			prevCR = c == '\r'
		}
		if consumed <= limit {
			line = append(line, chunk...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if errors.Is(err, io.EOF) && prevCR {
			return nil, consumed, errBareNewline
		}
		if err != nil {
			return nil, consumed, err
		}
		break
	}
	if consumed > limit {
		return nil, consumed, errLineTooLong
	}
	return line[:len(line)-2], consumed, nil
}
