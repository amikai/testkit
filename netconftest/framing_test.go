package netconftest

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestReadChunked(t *testing.T) {
	largeChunk := strings.Repeat("0123456789", 1000)
	cases := []struct {
		name, in string
		want     string
		err      error
	}{
		{"one chunk", "\n#5\nhello\n##\n", "hello", nil},
		{"multi-window chunk", "\n#10000\n" + largeChunk + "\n##\n", largeChunk, nil},
		{"EOF in multi-window chunk", "\n#10000\n" + largeChunk[:5000], "", io.ErrUnexpectedEOF},
		{"split chunks", "\n#4\n<rpc\n#17\n message-id=\"1\"/>\n##\n", `<rpc message-id="1"/>`, nil},
		{"chunk holds LF", "\n#3\na\nb\n##\n", "a\nb", nil},
		{"clean EOF", "", "", io.EOF},
		{"EOF in header", "\n#1", "", io.ErrUnexpectedEOF},
		{"EOF in data", "\n#5\nhel", "", io.ErrUnexpectedEOF},
		{"EOF before end", "\n#1\na", "", io.ErrUnexpectedEOF},
		{"zero size", "\n#0\n\n##\n", "", errBadChunk},
		{"leading zero", "\n#01\na\n##\n", "", errBadChunk},
		{"too large", "\n#4294967296\n", "", errBadChunk},
		{"max chunk size exceeds message limit", "\n#4294967295\n", "", errMessageTooLarge},
		{"above message limit", "\n#3000000000\n", "", errMessageTooLarge},
		{"too many digits", "\n#12345678901\n", "", errBadChunk},
		{"non-digit", "\n#1a\n", "", errBadChunk},
		{"below-zero non-digit", "\n#1/\n", "", errBadChunk},
		{"no chunks", "\n##\n", "", errBadChunk},
		{"missing LF", "#5\nhello\n##\n", "", errBadChunk},
		{"EOM framing", "<hello/>]]>]]>", "", errBadChunk},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readChunked(bufio.NewReader(strings.NewReader(tc.in)))
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if string(got) != tc.want {
				t.Errorf("msg = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReadEOM(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("<a>]]></a>]]>]]><b/>]]>]]><c"))
	for _, want := range []string{"<a>]]></a>", "<b/>"} {
		got, err := readEOM(r)
		if err != nil || string(got) != want {
			t.Fatalf("readEOM = %q, %v; want %q", got, err, want)
		}
	}
	if _, err := readEOM(r); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated message err = %v", err)
	}
	if _, err := readEOM(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, io.EOF) {
		t.Fatalf("empty stream err = %v", err)
	}
}

func TestFramerSwitchesToChunked(t *testing.T) {
	var out bytes.Buffer
	f := newFramer(strings.NewReader(""), &out)
	if err := f.writeMsg([]byte("<hello/>")); err != nil {
		t.Fatal(err)
	}
	f.chunked = true
	if err := f.writeMsg([]byte("<ok/>")); err != nil {
		t.Fatal(err)
	}
	if want := "<hello/>]]>]]>\n#5\n<ok/>\n##\n"; out.String() != want {
		t.Errorf("wire = %q, want %q", out.String(), want)
	}
}

func FuzzChunkedRoundTrip(f *testing.F) {
	f.Add([]byte("<rpc/>"))
	f.Add([]byte("\n##\n"))
	f.Add([]byte("]]>]]>"))
	f.Fuzz(func(t *testing.T, msg []byte) {
		if len(msg) == 0 {
			return
		}
		got, err := readChunked(bufio.NewReader(bytes.NewReader(appendChunked(nil, msg))))
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("round trip = %q, %v; want %q", got, err, msg)
		}
	})
}

func FuzzReadChunked(f *testing.F) {
	f.Add([]byte("\n#5\nhello\n##\n"))
	f.Add([]byte("\n#4294967295\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := readChunked(bufio.NewReader(bytes.NewReader(in)))
		if err == nil && len(got) == 0 {
			t.Fatalf("accepted an empty message from %q", in)
		}
	})
}

func TestCheckFragment(t *testing.T) {
	for _, ok := range []string{
		"", "text", "<a/>", `<a xmlns="urn:x"><b>1</b></a><c/>`,
		`<p:a xmlns:p="urn:p" p:k="1" k="2" xml:lang="en"><!-- c --><![CDATA[<x>]]><?pi x?></p:a>`,
		`<a xmlns="urn:x" xmlns:p="xmlns" p:xmlns="1"/>`, `<a xmlns:p="xmlns" xmlns:foo="urn:foo" p:foo="1"/>`,
		`<a xmlns:k="urn:k" k="1"/>`,
		"<\u00e9l\u00e9ment xmlns=\"urn:x\"\n  a=\"1\"\n  b=\"2\"/>", `<a>&#x1F600;&amp;</a>`, `<a><!-- &#xD800; --></a>`,
	} {
		if err := checkFragment(ok); err != nil {
			t.Errorf("checkFragment(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{
		"<a>", "<a></b>", "<root xmlns:p=\"urn:1\" xmlns:q=\"urn:2\"><p:a></q:a></root>", "</x><injected/><x>", "</x>",
		"<!DOCTYPE model>", `<?xml version="1.0"?><a/>`, `<a k="1" k="2"/>`,
		`<a xmlns:p="urn:p" xmlns:q="urn:p" p:k="1" q:k="2"/>`, "<u:a/>", `<a u:k="1"/>`,
		`<?XML version="1.0"?>`, `<a b="&#0;"/>`,
	} {
		if checkFragment(bad) == nil {
			t.Errorf("checkFragment(%q) accepted malformed XML", bad)
		}
	}
}

func TestReadChunkedTruncatedAllocationBounded(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"empty body", "\n#67108864\n"},
		{"short body", "\n#67108864\nhello"},
		{"second chunk short body", "\n#4\n<rpc\n#67108860\nhello"},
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
				got, err := readChunked(br)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("err = %v, want %v", err, io.ErrUnexpectedEOF)
				}
				if got != nil {
					t.Fatalf("got = %q, want nil", got)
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
