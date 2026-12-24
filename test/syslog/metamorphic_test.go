package syslog_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"testing"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/syslogtest"
	"github.com/amikai/testkit/wiretest"
)

type metaSyslogTB interface {
	Helper()
	Fatalf(string, ...any)
}

func TestMetamorphicSyslogStreamSegmentationInvariance(t *testing.T) {
	tortureFrames := [][]byte{
		[]byte("\n\r\n\x00"),
		metaOctetFrame([]byte("<34>1 2026-04-19T08:15:30.123456Z host1 app1 4242 ID47 [meta@32473 q=\"a\\\"b\\\\c\\]d\" utf8=\"caf\xc3\xa9 \xe6\xbc\xa2\xe5\xad\x97 \xf0\x9f\x9a\x80\"] \xef\xbb\xbfhello\r\nmultiline\x00world")),
		[]byte("<165>1 2026-12-31T23:59:59+08:00 edge.local collector - - [a@1 x=\"1\"][b@2 y=\"\\\\slash\\\\\"] \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e\n"),
		[]byte("\r\n\n"),
		[]byte("<13>Apr  9 07:08:09 router1 sshd[99]: Accepted key for \xcf\x80-user\r\n"),
		[]byte("\x00"),
		[]byte("<85>Dec 25 23:59:59 cron: nightly job \xf0\x9f\x8c\x90\x00"),
		metaOctetFrame([]byte("777raw-digit-prefixed-payload-\xc3\xbc")),
		[]byte("<999>malformed overflow pri \xe9\x9b\xaa\n"),
		[]byte("<01>leading zero pri\r\n"),
		metaOctetFrame([]byte("<34>2 2026-04-19T08:15:30Z host1 app1 1 id - unsupported-version-2")),
		[]byte("no-pri-header-at-all-\xce\xbb\n"),
		[]byte("\n\x00\r\n"),
	}
	tortureStream := bytes.Join(tortureFrames, nil)

	t.Run("deterministic_1byte_split", func(t *testing.T) {
		msgs1 := metaRunSyslogStream(t, [][]byte{tortureStream})
		msgs2 := metaRunSyslogStream(t, metaSyslogSingleBytes(tortureStream))
		if len(msgs1) != 9 {
			t.Fatalf("torture stream message count = %d, want 9", len(msgs1))
		}
		metaAssertSyslogEquivalent(t, msgs1, msgs2)
	})

	rapid.Check(t, func(rt *rapid.T) {
		stream, wantCount := metaDrawSyslogStream(rt)
		chunks := metaSplitSyslogChunks(rt, stream)

		msgs1 := metaRunSyslogStream(rt, [][]byte{stream})
		msgs2 := metaRunSyslogStream(rt, chunks)
		if len(msgs1) != wantCount {
			rt.Fatalf("single-write message count = %d, want %d", len(msgs1), wantCount)
		}
		metaAssertSyslogEquivalent(rt, msgs1, msgs2)
	})
}

func metaOctetFrame(payload []byte) []byte {
	hdr := strconv.Itoa(len(payload)) + " "
	out := make([]byte, 0, len(hdr)+len(payload))
	out = append(out, hdr...)
	out = append(out, payload...)
	return out
}

func metaSyslogSingleBytes(stream []byte) [][]byte {
	out := make([][]byte, len(stream))
	for i := range stream {
		out[i] = stream[i : i+1]
	}
	return out
}

func metaRunSyslogStream(tb metaSyslogTB, chunks [][]byte) []syslogtest.Message {
	tb.Helper()
	ln := wiretest.NewPipeListener()
	ln.SetReadBufferSize(-1)

	srv := syslogtest.NewUnstartedServer(nil)
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	cli, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		tb.Fatalf("DialContext: %v", err)
	}
	defer cli.Close()

	for _, chunk := range chunks {
		if len(chunk) == 0 {
			continue
		}
		if _, werr := cli.Write(chunk); werr != nil {
			tb.Fatalf("Write: %v", werr)
		}
	}
	if cw, ok := cli.(interface{ CloseWrite() error }); ok {
		if cerr := cw.CloseWrite(); cerr != nil {
			tb.Fatalf("CloseWrite: %v", cerr)
		}
	}
	if _, rerr := io.ReadAll(cli); rerr != nil {
		tb.Fatalf("ReadAll drain: %v", rerr)
	}
	return srv.Messages()
}

func metaSplitSyslogChunks(rt *rapid.T, stream []byte) [][]byte {
	if rapid.IntRange(0, 7).Draw(rt, "allSingle") == 0 {
		return metaSyslogSingleBytes(stream)
	}
	var chunks [][]byte
	for off := 0; off < len(stream); {
		b := stream[off]
		isBoundary := (b >= '0' && b <= '9') || b == ' ' || b == '\r' || b == '\n' || b == 0 || b >= 0x80
		if isBoundary && rapid.IntRange(0, 3).Draw(rt, "forceOne") != 0 {
			chunks = append(chunks, stream[off:off+1])
			off++
			continue
		}
		maxStep := 9
		if isBoundary {
			maxStep = 3
		}
		span := min(rapid.IntRange(1, maxStep).Draw(rt, "chunkLen"), len(stream)-off)
		chunks = append(chunks, stream[off:off+span])
		off += span
	}
	return chunks
}

func metaDrawSyslogStream(rt *rapid.T) ([]byte, int) {
	var buf bytes.Buffer
	appendEmptyDelims := func() {
		n := rapid.IntRange(0, 3).Draw(rt, "emptyDelims")
		for range n {
			d := rapid.SampledFrom([]string{"\n", "\r\n", "\x00"}).Draw(rt, "emptyDelim")
			buf.WriteString(d)
		}
	}

	frameCount := rapid.IntRange(3, 15).Draw(rt, "frameCount")
	for i := range frameCount {
		appendEmptyDelims()
		payload := metaDrawSyslogPayload(rt, i)
		mustOctet := len(payload) == 0 ||
			(payload[0] >= '0' && payload[0] <= '9') ||
			payload[0] == 0x16 ||
			bytes.IndexByte(payload, '\n') >= 0 ||
			bytes.IndexByte(payload, '\r') >= 0 ||
			bytes.IndexByte(payload, 0) >= 0

		useOctet := mustOctet || rapid.Bool().Draw(rt, "useOctet")
		if useOctet {
			buf.Write(metaOctetFrame(payload))
			continue
		}
		buf.Write(payload)
		isLast := i == frameCount-1
		if isLast && rapid.IntRange(0, 5).Draw(rt, "eofTerminated") == 0 {
			return buf.Bytes(), frameCount
		}
		delim := rapid.SampledFrom([]string{"\n", "\r\n", "\x00"}).Draw(rt, "frameDelim")
		buf.WriteString(delim)
	}
	appendEmptyDelims()
	return buf.Bytes(), frameCount
}

func metaDrawSyslogPayload(rt *rapid.T, idx int) []byte {
	pri := rapid.IntRange(0, 191).Draw(rt, fmt.Sprintf("pri_%d", idx))
	switch rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("kind_%d", idx)) {
	case 0, 1:
		ts := rapid.SampledFrom([]string{
			"-",
			"2026-04-19T08:15:30Z",
			"2026-04-19T16:15:30.123456+08:00",
			"2026-11-02T03:04:05.9-05:00",
		}).Draw(rt, "ts5424")
		host := rapid.SampledFrom([]string{"-", "gw01.example.test", "node-7", "192.0.2.10"}).Draw(rt, "host5424")
		app := rapid.SampledFrom([]string{"-", "collector", "authd", "net-agent"}).Draw(rt, "app5424")
		proc := rapid.SampledFrom([]string{"-", "1", "9876", "worker-3"}).Draw(rt, "proc5424")
		msgid := rapid.SampledFrom([]string{"-", "ID01", "AUDIT", " Evt9"}).Draw(rt, "msgid5424")
		if msgid == " Evt9" {
			msgid = "EVT9"
		}
		sd := rapid.SampledFrom([]string{
			"-",
			`[ex@32473 k="v"]`,
			`[meta@32473 quote="a\"b" slash="c\\d" bracket="e\]f" raw="\n\t" utf8="caf` + "\xc3\xa9 \xe6\xbc\xa2\xe5\xad\x97 \xf0\x9f\x9a\x80" + `"]`,
			`[s1@10 a="1" b="2"][s2@20 msg="\]\"\\ok"]`,
		}).Draw(rt, "sd5424")

		header := fmt.Sprintf("<%d>1 %s %s %s %s %s %s", pri, ts, host, app, proc, msgid, sd)
		if rapid.IntRange(0, 5).Draw(rt, "noMsg5424") == 0 {
			return []byte(header)
		}
		bom := ""
		if rapid.Bool().Draw(rt, "withBOM") {
			bom = "\xef\xbb\xbf"
		}
		msg := rapid.SampledFrom([]string{
			"plain ascii event",
			"utf8 \xc3\xa9\xc3\xa0 \xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e \xf0\x9f\x8c\x8d",
			"embedded\r\ncrlf\nand\x00nul",
			"",
		}).Draw(rt, "msg5424")
		return []byte(header + " " + bom + msg)

	case 2:
		stamp := rapid.SampledFrom([]string{
			"Jan  5 09:01:02",
			"Oct 23 18:45:00",
			"2026-06-15T12:00:00Z",
		}).Draw(rt, "ts3164")
		body := rapid.SampledFrom([]string{
			"router1 sshd[1234]: session opened for \xc3\xbcser",
			"switch2 kernel: port 4 up \xe2\x9c\x93",
			"daemon[77]: standalone tag without host \xe9\x9b\xaa",
			"10.0.0.1 plain message after ip host",
		}).Draw(rt, "body3164")
		return []byte(fmt.Sprintf("<%d>%s %s", pri, stamp, body))

	case 3:
		soft := rapid.SampledFrom([]string{
			fmt.Sprintf("<%d>2 2026-04-19T08:15:30Z host app 1 id - bad-version-2", pri),
			fmt.Sprintf("<%d>1 2026-04-19T08:15:30.123456789Z host app 1 id - nine-frac-digits", pri),
			fmt.Sprintf("<%d>1 - host app 1 id [dup@1 a=\"1\"][dup@1 b=\"2\"] dup-sd", pri),
		}).Draw(rt, "conformance5424")
		return []byte(soft)

	default:
		malformed := rapid.SampledFrom([]string{
			"<999>pri-above-191 \xcf\x80",
			"<00>leading-zero-pri",
			"<>empty-pri-brackets",
			"unframed-legacy-text \xe6\xbc\xa2\xe5\xad\x97",
			"123digit-leading-raw-payload",
			fmt.Sprintf("<%d>Jan  2 03:04:05", pri),
		}).Draw(rt, "malformedPayload")
		return []byte(malformed)
	}
}

func metaSyslogWireVersion(raw []byte) int {
	if len(raw) < 5 || raw[0] != '<' {
		return 0
	}
	gt := bytes.IndexByte(raw, '>')
	if gt < 2 || gt > 4 || gt+2 >= len(raw) {
		return 0
	}
	rest := raw[gt+1:]
	if rest[0] < '1' || rest[0] > '9' {
		return 0
	}
	v := 0
	i := 0
	for i < len(rest) && i < 3 && rest[i] >= '0' && rest[i] <= '9' {
		v = v*10 + int(rest[i]-'0')
		i++
	}
	if i >= len(rest) || rest[i] != ' ' {
		return 0
	}
	return v
}

func metaEqualSD(a, b []syslogtest.SDElement) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID || !slices.Equal(a[i].Params, b[i].Params) {
			return false
		}
	}
	return true
}

func metaErrText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func metaAssertSyslogEquivalent(tb metaSyslogTB, msgs1, msgs2 []syslogtest.Message) {
	tb.Helper()
	if len(msgs1) != len(msgs2) {
		tb.Fatalf("message count mismatch: single=%d chunked=%d", len(msgs1), len(msgs2))
	}
	for i := range msgs1 {
		a, b := msgs1[i], msgs2[i]
		if !bytes.Equal(a.Raw, b.Raw) ||
			a.Framing != b.Framing ||
			a.Format != b.Format ||
			a.Facility != b.Facility ||
			a.Severity != b.Severity ||
			metaSyslogWireVersion(a.Raw) != metaSyslogWireVersion(b.Raw) ||
			!a.Timestamp.Equal(b.Timestamp) ||
			a.Hostname != b.Hostname ||
			a.AppName != b.AppName ||
			a.ProcID != b.ProcID ||
			a.MsgID != b.MsgID ||
			!metaEqualSD(a.StructuredData, b.StructuredData) ||
			a.HasBOM != b.HasBOM ||
			a.Msg != b.Msg ||
			(a.ParseErr == nil) != (b.ParseErr == nil) ||
			metaErrText(a.ParseErr) != metaErrText(b.ParseErr) {
			tb.Fatalf("message[%d] mismatch:\nsingle:  framing=%v format=%v fac=%v sev=%v ts=%v host=%q app=%q proc=%q msgid=%q sd=%+v bom=%v msg=%q err=%v raw=%q\nchunked: framing=%v format=%v fac=%v sev=%v ts=%v host=%q app=%q proc=%q msgid=%q sd=%+v bom=%v msg=%q err=%v raw=%q",
				i,
				a.Framing, a.Format, a.Facility, a.Severity, a.Timestamp, a.Hostname, a.AppName, a.ProcID, a.MsgID, a.StructuredData, a.HasBOM, a.Msg, a.ParseErr, a.Raw,
				b.Framing, b.Format, b.Facility, b.Severity, b.Timestamp, b.Hostname, b.AppName, b.ProcID, b.MsgID, b.StructuredData, b.HasBOM, b.Msg, b.ParseErr, b.Raw)
		}
	}
}
