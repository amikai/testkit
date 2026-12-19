package syslogtest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadFrameMixedAndDelimiters(t *testing.T) {
	multiline := "<14>1 - host app - - - line1\nline2\x00line3"
	utf8Msg := "<14>1 - host app - - - 你好世界"

	var stream bytes.Buffer
	fmt.Fprintf(&stream, "%d %s", len(multiline), multiline)
	stream.WriteString("\n")
	stream.WriteString("<14>1 - host app - - - lf-frame\n")
	stream.WriteString("<14>1 - host app - - - crlf-frame\r\n")
	stream.WriteString("<14>1 - host app - - - nul-frame\x00")
	fmt.Fprintf(&stream, "%d %s", len(utf8Msg), utf8Msg)
	stream.WriteString("<14>1 - host app - - - eof-unterminated")

	br := bufio.NewReader(iotest.OneByteReader(&stream))

	type want struct {
		data    string
		framing Framing
	}
	wants := []want{
		{multiline, FramingOctetCounting},
		{"<14>1 - host app - - - lf-frame", FramingNonTransparent},
		{"<14>1 - host app - - - crlf-frame", FramingNonTransparent},
		{"<14>1 - host app - - - nul-frame", FramingNonTransparent},
		{utf8Msg, FramingOctetCounting},
		{"<14>1 - host app - - - eof-unterminated", FramingNonTransparent},
	}

	for i, w := range wants {
		got, framing, err := readFrame(br, defaultMaxFrameSize)
		if err != nil {
			t.Fatalf("frame %d error: %v", i, err)
		}
		if framing != w.framing {
			t.Fatalf("frame %d framing = %v, want %v", i, framing, w.framing)
		}
		if string(got) != w.data {
			t.Fatalf("frame %d data = %q, want %q", i, got, w.data)
		}
	}

	if _, _, err := readFrame(br, defaultMaxFrameSize); !errors.Is(err, io.EOF) {
		t.Fatalf("final readFrame err = %v, want io.EOF", err)
	}
}

func TestReadFrameEdgeCasesAndErrors(t *testing.T) {
	t.Run("ExactMaxSizeWithCRLF", func(t *testing.T) {
		payload := strings.Repeat("x", 16)
		br := bufio.NewReader(strings.NewReader(payload + "\r\n"))
		got, framing, err := readFrame(br, 16)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if framing != FramingNonTransparent || string(got) != payload {
			t.Fatalf("got (%q, %v)", got, framing)
		}
	})

	t.Run("StandaloneCRPreserved", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("<14>a\rb\n"))
		got, _, err := readFrame(br, 64)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if string(got) != "<14>a\rb" {
			t.Fatalf("got %q, want %q", got, "<14>a\rb")
		}
	})

	t.Run("LeadingZeroRejected", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("0 <14>hi"))
		partial, framing, err := readFrame(br, 64)
		if !errors.Is(err, errInvalidFraming) || framing != FramingOctetCounting || string(partial) != "0" {
			t.Fatalf("got partial=%q framing=%v err=%v", partial, framing, err)
		}
	})

	t.Run("NonDigitInOctetCount", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("12x <14>hi"))
		_, _, err := readFrame(br, 64)
		if !errors.Is(err, errInvalidFraming) {
			t.Fatalf("err = %v, want errInvalidFraming", err)
		}
	})

	t.Run("OctetCountOverflowRejected", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("99999999999999999999999 <14>hi"))
		_, _, err := readFrame(br, 64)
		if !errors.Is(err, errFrameTooLarge) {
			t.Fatalf("err = %v, want errFrameTooLarge", err)
		}
	})

	t.Run("SingleDigitExceedsSmallMaxSize", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("9 abcdefghi"))
		_, _, err := readFrame(br, 8)
		if !errors.Is(err, errFrameTooLarge) {
			t.Fatalf("err = %v, want errFrameTooLarge", err)
		}
	})

	t.Run("NonTransparentTooLarge", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("<14>" + strings.Repeat("a", 20) + "\n"))
		partial, _, err := readFrame(br, 16)
		if !errors.Is(err, errFrameTooLarge) || len(partial) != 16 {
			t.Fatalf("got len=%d err=%v", len(partial), err)
		}
	})

	t.Run("TruncatedOctetCountBody", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("20 <14>short"))
		partial, framing, err := readFrame(br, 64)
		if !errors.Is(err, io.ErrUnexpectedEOF) || framing != FramingOctetCounting || string(partial) != "<14>short" {
			t.Fatalf("got partial=%q framing=%v err=%v", partial, framing, err)
		}
	})

	t.Run("MultiWindowOctetCountFullAndTruncated", func(t *testing.T) {
		full := strings.Repeat("0123456789", 1000)
		br := bufio.NewReader(strings.NewReader(fmt.Sprintf("%d %s", len(full), full)))
		got, framing, err := readFrame(br, defaultMaxFrameSize)
		if err != nil || framing != FramingOctetCounting || string(got) != full {
			t.Fatalf("full multi-window: len=%d framing=%v err=%v", len(got), framing, err)
		}

		half := full[:5000]
		brTrunc := bufio.NewReader(strings.NewReader(fmt.Sprintf("%d %s", len(full), half)))
		partial, framing, err := readFrame(brTrunc, defaultMaxFrameSize)
		if !errors.Is(err, io.ErrUnexpectedEOF) || framing != FramingOctetCounting || string(partial) != half {
			t.Fatalf("truncated multi-window: len=%d framing=%v err=%v", len(partial), framing, err)
		}
	})

	t.Run("EOFInsideOctetCountPrefix", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("12"))
		partial, _, err := readFrame(br, 64)
		if !errors.Is(err, io.ErrUnexpectedEOF) || string(partial) != "12" {
			t.Fatalf("got partial=%q err=%v", partial, err)
		}
	})

	t.Run("OctetCountMaxSizeExactBoundaries", func(t *testing.T) {
		br9 := bufio.NewReader(strings.NewReader("9 123456789"))
		got9, fr9, err := readFrame(br9, 9)
		if err != nil || fr9 != FramingOctetCounting || string(got9) != "123456789" {
			t.Fatalf("maxSize=9: got (%q, %v, %v)", got9, fr9, err)
		}

		br25 := bufio.NewReader(strings.NewReader("25 " + strings.Repeat("x", 25)))
		got25, _, err := readFrame(br25, 25)
		if err != nil || len(got25) != 25 {
			t.Fatalf("maxSize=25 len=25: got (len=%d, err=%v)", len(got25), err)
		}
		for _, bad := range []string{"25 " + strings.Repeat("x", 25), "100 " + strings.Repeat("x", 100)} {
			if _, _, err := readFrame(bufio.NewReader(strings.NewReader(bad)), 24); !errors.Is(err, errFrameTooLarge) {
				t.Fatalf("maxSize=24 input=%q: err = %v, want errFrameTooLarge", bad[:4], err)
			}
		}
	})

	t.Run("ReaderErrorsAndMaxSizeCRBoundary", func(t *testing.T) {
		errBoom := errors.New("boom-io")

		if _, _, err := readOctetCountedFrame(bufio.NewReader(strings.NewReader("")), 16); !errors.Is(err, io.EOF) {
			t.Fatalf("empty readOctetCountedFrame err = %v, want io.EOF", err)
		}
		if _, _, err := readOctetCountedFrame(bufio.NewReader(strings.NewReader(" <14>x")), 16); !errors.Is(err, errInvalidFraming) {
			t.Fatalf("space-first readOctetCountedFrame err = %v, want errInvalidFraming", err)
		}

		rOctErr := io.MultiReader(strings.NewReader("1"), iotest.ErrReader(errBoom))
		if _, _, err := readFrame(bufio.NewReader(rOctErr), 64); !errors.Is(err, errBoom) {
			t.Fatalf("octet ErrReader err = %v, want errBoom", err)
		}

		if _, err := readNonTransparentFrame(bufio.NewReader(strings.NewReader("")), 16); !errors.Is(err, io.EOF) {
			t.Fatalf("empty readNonTransparentFrame err = %v, want io.EOF", err)
		}
		rNTErr := io.MultiReader(strings.NewReader("<14>partial"), iotest.ErrReader(errBoom))
		if _, _, err := readFrame(bufio.NewReader(rNTErr), 64); !errors.Is(err, errBoom) {
			t.Fatalf("non-transparent ErrReader err = %v, want errBoom", err)
		}

		for _, input := range []string{"abcd\r", "abcd\rX\n", "abcdX\n"} {
			br := bufio.NewReader(strings.NewReader(input))
			if _, _, err := readFrame(br, 4); !errors.Is(err, errFrameTooLarge) {
				t.Fatalf("input %q at maxSize=4: err = %v, want errFrameTooLarge", input, err)
			}
		}
	})
}

func TestReadOctetCountedFrameTruncatedAllocationBounded(t *testing.T) {
	cases := []struct {
		name        string
		in          string
		maxSize     int
		wantPartial string
	}{
		{"1MiB empty body", "1048576 ", defaultMaxFrameSize, ""},
		{"1MiB partial body", "1048576 abc", defaultMaxFrameSize, "abc"},
		{"32MiB empty body", "33554432 ", 32 << 20, ""},
	}
	const runs = 10
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var sr strings.Reader
			br := bufio.NewReader(&sr)
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range runs {
				sr.Reset(tc.in)
				br.Reset(&sr)
				got, framing, err := readFrame(br, tc.maxSize)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("err = %v, want %v", err, io.ErrUnexpectedEOF)
				}
				if framing != FramingOctetCounting {
					t.Fatalf("framing = %v, want %v", framing, FramingOctetCounting)
				}
				if string(got) != tc.wantPartial {
					t.Fatalf("partial = %q, want %q", got, tc.wantPartial)
				}
			}
			runtime.ReadMemStats(&after)
			bytesPerCall := (after.TotalAlloc - before.TotalAlloc) / runs
			t.Logf("allocated %d bytes/call", bytesPerCall)
			if bytesPerCall > 16<<10 {
				t.Fatalf("allocated %d bytes/call for %d-byte truncated input, want <= %d", bytesPerCall, len(tc.in), 16<<10)
			}
		})
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add([]byte("16 <14>1 - - - - - \n<14>lf\n<14>crlf\r\n<14>nul\x00"), uint16(64))
	f.Add([]byte("0 <14>leading-zero"), uint16(64))
	f.Add([]byte("16 xxxxxxxxxxxxxxxx\r\n"), uint16(16))
	f.Add([]byte("xxxxxxxxxxxxxxxx\r\n"), uint16(16))
	f.Add([]byte("\n\r\n\x00<14>after-empty\n"), uint16(32))
	f.Add([]byte("99999999999999999999999 <14>overflow"), uint16(64))

	f.Fuzz(func(t *testing.T, raw []byte, rawMax uint16) {
		maxSize := 1 + int(rawMax%512)

		br := bufio.NewReader(bytes.NewReader(raw))
		firstRead := true
		for {
			frame, framing, err := readFrame(br, maxSize)
			if firstRead && len(raw) > 0 && raw[0] == '0' {
				if framing != FramingOctetCounting || !errors.Is(err, errInvalidFraming) {
					t.Fatalf("leading zero: got framing=%v err=%v, want FramingOctetCounting + errInvalidFraming", framing, err)
				}
			}
			firstRead = false
			if err != nil {
				break
			}
			if len(frame) > maxSize {
				t.Fatalf("frame len %d exceeds maxSize %d", len(frame), maxSize)
			}
			switch framing {
			case FramingOctetCounting:
			case FramingNonTransparent:
				if len(frame) == 0 {
					t.Fatal("non-transparent readFrame returned empty frame with nil error")
				}
				if bytes.IndexByte(frame, '\n') >= 0 || bytes.IndexByte(frame, 0) >= 0 {
					t.Fatalf("non-transparent frame retained delimiter: %q", frame)
				}
			default:
				t.Fatalf("unexpected framing %v on nil error", framing)
			}
		}

		type expectedFrame struct {
			payload []byte
			framing Framing
		}
		var (
			stream bytes.Buffer
			wants  []expectedFrame
		)
		for i := 0; i < len(raw) && len(wants) < 16; {
			mode := raw[i] % 4
			i++
			wantLen := 1
			if i < len(raw) {
				if raw[i]%5 == 0 {
					wantLen = maxSize
				} else {
					wantLen = 1 + int(raw[i])%maxSize
				}
				i++
			}
			payload := make([]byte, wantLen)
			n := copy(payload, raw[i:])
			i += n
			for j := n; j < wantLen; j++ {
				payload[j] = byte('a' + (j % 26))
			}

			if mode == 0 {
				fmt.Fprintf(&stream, "%d ", len(payload))
				stream.Write(payload)
				wants = append(wants, expectedFrame{payload: payload, framing: FramingOctetCounting})
				continue
			}

			for j, b := range payload {
				if b == '\n' || b == 0 {
					payload[j] = '<'
				}
			}
			if payload[0] >= '0' && payload[0] <= '9' {
				payload[0] = '<'
			}
			var delim string
			switch mode {
			case 1:
				delim = "\n"
				if payload[len(payload)-1] == '\r' {
					payload[len(payload)-1] = 'R'
				}
			case 2:
				delim = "\r\n"
			default:
				delim = "\x00"
			}
			stream.Write(payload)
			stream.WriteString(delim)
			wants = append(wants, expectedFrame{payload: payload, framing: FramingNonTransparent})
		}

		wireBytes := stream.Bytes()
		for _, oneByte := range []bool{false, true} {
			var r io.Reader = bytes.NewReader(wireBytes)
			if oneByte {
				r = iotest.OneByteReader(r)
			}
			mbr := bufio.NewReader(r)
			for idx, w := range wants {
				got, framing, err := readFrame(mbr, maxSize)
				if err != nil {
					t.Fatalf("oneByte=%v frame[%d] (mode=%v len=%d max=%d) err: %v", oneByte, idx, w.framing, len(w.payload), maxSize, err)
				}
				if framing != w.framing {
					t.Fatalf("oneByte=%v frame[%d] framing = %v, want %v", oneByte, idx, framing, w.framing)
				}
				if !bytes.Equal(got, w.payload) {
					t.Fatalf("oneByte=%v frame[%d] payload mismatch:\n got: %q\nwant: %q", oneByte, idx, got, w.payload)
				}
			}
			if _, _, err := readFrame(mbr, maxSize); !errors.Is(err, io.EOF) {
				t.Fatalf("oneByte=%v trailing readFrame err = %v, want io.EOF", oneByte, err)
			}
		}
	})
}
