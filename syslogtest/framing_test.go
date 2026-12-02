package syslogtest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadFrameMixedAndDelimiters(t *testing.T) {
	multiline := "<14>1 - host app - - - line1\nline2\x00line3"
	utf8Msg := "<14>1 - host app - - - 你好世界"

	var stream bytes.Buffer
	fmt.Fprintf(&stream, "%d %s", len(multiline), multiline)
	stream.WriteString("\n") // blank line after octet-counted frame must be skipped
	stream.WriteString("<14>1 - host app - - - lf-frame\n")
	stream.WriteString("<14>1 - host app - - - crlf-frame\r\n")
	stream.WriteString("<14>1 - host app - - - nul-frame\x00")
	fmt.Fprintf(&stream, "%d %s", len(utf8Msg), utf8Msg)
	stream.WriteString("<14>1 - host app - - - eof-unterminated")

	// Wrap with OneByteReader to stress split reads across every boundary.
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

	t.Run("EOFInsideOctetCountPrefix", func(t *testing.T) {
		br := bufio.NewReader(strings.NewReader("12"))
		partial, _, err := readFrame(br, 64)
		if !errors.Is(err, io.ErrUnexpectedEOF) || string(partial) != "12" {
			t.Fatalf("got partial=%q err=%v", partial, err)
		}
	})
}
