package smtp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func TestMetamorphicSMTPStreamSegmentationInvariance(t *testing.T) {
	tortureStreams := []struct {
		name    string
		maxSize int64
		stream  []byte
	}{
		{
			name:    "multi_tx_full_command_mix_with_quit",
			maxSize: 384,
			stream: []byte(strings.Join([]string{
				"EHLO meta.client.example",
				"NOOP",
				"VRFY alice@example.com",
				"VRFY",
				"HELP",
				"EXPN staff",
				"XYZZY unknown-arg",
				"XOVERLONG " + strings.Repeat("A", 520),
				"XHUGE " + strings.Repeat("B", 1080),
				"MAIL FROM:bad-syntax",
				"MAIL FROM:<sender1@example.com> SIZE=120 BODY=8BITMIME",
				"RCPT TO:<bad-rcpt>",
				"RCPT TO:<rcpt1@example.com>",
				"RCPT TO:<postmaster>",
				"RCPT TO:<rcpt2@example.com>",
				"DATA",
				"Subject: first\r\n\r\n..leading-single-dot\r\n...leading-double-dot\r\n..\r\n\r\ncaf\xc3\xa9 line",
				".",
				"HELO legacy.client.example",
				"MAIL FROM:<legacy@example.com> SIZE=10",
				"MAIL FROM:<>",
				"RCPT TO:<rcpt3@example.com>",
				"DATA extra-arg",
				"DATA",
				strings.Repeat("L", 1005),
				".",
				"EHLO recovered.client.example",
				"MAIL FROM:<big@example.com> SIZE=100",
				"RCPT TO:<rcpt4@example.com>",
				"DATA",
				strings.Repeat("0123456789abcdef\r\n", 30),
				".",
				"MAIL FROM:<mid@example.com>",
				"RSET",
				"MAIL FROM:<sender2@example.com> BODY=8BITMIME SIZE=90",
				"RCPT TO:<rcpt5@example.com>",
				"DATA",
				"..dot-at-start\r\n\r\nsecond committed body\r\n..another-dot",
				".",
				"MAIL FROM:<寄件者@例子.測試> BODY=8BITMIME SMTPUTF8",
				"RCPT TO:<收件者@例子.測試>",
				"BDAT 14\r\n..raw-dot\nbareBDAT 9 LAST\r\n\r\n.\r\ndoneQUIT",
			}, "\r\n") + "\r\n"),
		},
		{
			name:    "pipelined_eof_without_quit",
			maxSize: 256,
			stream: []byte(strings.Join([]string{
				"EHLO eof.client.example",
				"MAIL FROM:<eof@example.com> SIZE=40 BODY=7BIT",
				"RCPT TO:<dest@example.com>",
				"DATA",
				"..",
				"",
				"eof-terminated-session",
				".",
				"NOOP trailing",
			}, "\r\n") + "\r\n"),
		},
	}

	for _, tc := range tortureStreams {
		t.Run(tc.name, func(t *testing.T) {
			wire1, msgs1 := metaRunSMTPStream(t, tc.maxSize, [][]byte{tc.stream})
			wire2, msgs2 := metaRunSMTPStream(t, tc.maxSize, metaSplitSingleBytes(tc.stream))
			metaAssertSMTPEquivalent(t, wire1, msgs1, wire2, msgs2)
			if len(msgs1) == 0 {
				t.Fatalf("expected committed messages in torture stream %s", tc.name)
			}
		})
	}

	rapid.Check(t, func(rt *rapid.T) {
		maxSize := int64(rapid.IntRange(256, 1024).Draw(rt, "maxSize"))
		stream := metaDrawSMTPStream(rt, maxSize)
		chunks := metaSplitSMTPChunks(rt, stream)

		wire1, msgs1 := metaRunSMTPStream(rt, maxSize, [][]byte{stream})
		wire2, msgs2 := metaRunSMTPStream(rt, maxSize, chunks)
		metaAssertSMTPEquivalent(rt, wire1, msgs1, wire2, msgs2)
	})
}

type metaSMTPTB interface {
	Helper()
	Fatalf(string, ...any)
}

func metaRunSMTPStream(tb metaSMTPTB, maxSize int64, chunks [][]byte) ([]byte, []smtptest.Message) {
	tb.Helper()
	ln := wiretest.NewPipeListener()
	ln.SetReadBufferSize(-1)

	srv := smtptest.NewUnstartedServer(nil)
	srv.Listener = ln
	srv.Hostname = "meta.smtp.test"
	srv.MaxMessageSize = maxSize
	srv.Start()
	defer srv.Close()

	cli, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		tb.Fatalf("DialContext: %v", err)
	}
	defer cli.Close()

	type readResult struct {
		wire []byte
		err  error
	}
	done := make(chan readResult, 1)
	go func() {
		b, rerr := io.ReadAll(cli)
		done <- readResult{wire: b, err: rerr}
	}()

	for _, chunk := range chunks {
		if len(chunk) == 0 {
			continue
		}
		if _, werr := cli.Write(chunk); werr != nil {
			if errors.Is(werr, io.ErrClosedPipe) || errors.Is(werr, net.ErrClosed) {
				break
			}
			tb.Fatalf("Write: %v", werr)
		}
	}
	if cw, ok := cli.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}

	res := <-done
	if res.err != nil {
		tb.Fatalf("ReadAll: %v", res.err)
	}
	return res.wire, srv.Messages()
}

func metaSplitSingleBytes(stream []byte) [][]byte {
	out := make([][]byte, len(stream))
	for i := range stream {
		out[i] = stream[i : i+1]
	}
	return out
}

func metaSplitSMTPChunks(rt *rapid.T, stream []byte) [][]byte {
	if rapid.IntRange(0, 7).Draw(rt, "allOneByte") == 0 {
		return metaSplitSingleBytes(stream)
	}
	var chunks [][]byte
	for off := 0; off < len(stream); {
		b := stream[off]
		if b == '\r' || b == '\n' || b == '.' {
			chunks = append(chunks, stream[off:off+1])
			off++
			continue
		}
		span := min(rapid.IntRange(1, 11).Draw(rt, "chunkLen"), len(stream)-off)
		for k := 1; k < span; k++ {
			c := stream[off+k]
			if c == '\r' || c == '\n' || c == '.' {
				span = k
				break
			}
		}
		chunks = append(chunks, stream[off:off+span])
		off += span
	}
	return chunks
}

func metaDrawSMTPStream(rt *rapid.T, maxSize int64) []byte {
	const (
		stInit = iota
		stReady
		stMail
		stRcpt
	)
	state := stInit
	esmtp := false

	var buf bytes.Buffer
	writeLine := func(s string) {
		buf.WriteString(s)
		buf.WriteString("\r\n")
	}

	steps := rapid.IntRange(5, 20).Draw(rt, "steps")
	for step := range steps {
		op := rapid.IntRange(0, 12).Draw(rt, fmt.Sprintf("op_%d", step))
		switch op {
		case 0, 1:
			if rapid.IntRange(0, 5).Draw(rt, "ehloInvalid") == 0 {
				writeLine("EHLO")
			} else {
				dom := rapid.SampledFrom([]string{"alpha.test", "beta.example.org", "mx1.local"}).Draw(rt, "ehloDom")
				writeLine("EHLO " + dom)
				state = stReady
				esmtp = true
			}
		case 2:
			if rapid.IntRange(0, 5).Draw(rt, "heloInvalid") == 0 {
				writeLine("HELO bad domain")
			} else {
				dom := rapid.SampledFrom([]string{"helo.test", "legacy.local"}).Draw(rt, "heloDom")
				writeLine("HELO " + dom)
				state = stReady
				esmtp = false
			}
		case 3, 4:
			variant := rapid.IntRange(0, 6).Draw(rt, "mailVariant")
			switch variant {
			case 0:
				writeLine("MAIL FROM:missing-angles@example.com")
			case 1:
				writeLine("MAIL FROM:<bad_mailbox>")
			case 2:
				writeLine(fmt.Sprintf("MAIL FROM:<over@example.com> SIZE=%d", maxSize+100))
			case 3:
				writeLine("MAIL FROM:<dup@example.com> BODY=7BIT BODY=8BITMIME")
			default:
				from := rapid.SampledFrom([]string{"<alice@example.com>", "<bob@example.org>", "<>"}).Draw(rt, "mailFrom")
				var params []string
				if esmtp {
					if rapid.Bool().Draw(rt, "withSize") {
						sz := rapid.Int64Range(0, maxSize).Draw(rt, "sizeVal")
						params = append(params, "SIZE="+strconv.FormatInt(sz, 10))
					}
					if rapid.Bool().Draw(rt, "withBody") {
						bodyParam := rapid.SampledFrom([]string{"BODY=8BITMIME", "BODY=7BIT"}).Draw(rt, "bodyVal")
						params = append(params, bodyParam)
					}
				} else if rapid.IntRange(0, 3).Draw(rt, "heloParamReject") == 0 {
					writeLine("MAIL FROM:" + from + " SIZE=10")
					break
				}
				line := "MAIL FROM:" + from
				if len(params) > 0 {
					line += " " + strings.Join(params, " ")
				}
				writeLine(line)
				if state == stReady {
					state = stMail
				}
			}
		case 5, 6:
			rcptCount := rapid.IntRange(1, 3).Draw(rt, "rcptCount")
			for range rcptCount {
				if rapid.IntRange(0, 4).Draw(rt, "rcptBad") == 0 {
					badLine := rapid.SampledFrom([]string{
						"RCPT TO:no-brackets",
						"RCPT TO:<not-a-mailbox>",
						"RCPT TO:<u@example.com> NOTIFY=NEVER",
					}).Draw(rt, "badRcptLine")
					writeLine(badLine)
					continue
				}
				addr := rapid.SampledFrom([]string{
					"<r1@example.com>",
					"<r2@example.org>",
					"<postmaster>",
					"<ops@sub.example.test>",
				}).Draw(rt, "rcptAddr")
				writeLine("RCPT TO:" + addr)
				if state == stMail || state == stRcpt {
					state = stRcpt
				}
			}
		case 7, 8:
			if state != stRcpt || rapid.IntRange(0, 6).Draw(rt, "dataBadArg") == 0 {
				if state == stRcpt {
					writeLine("DATA unexpected")
				} else {
					writeLine("DATA")
				}
				continue
			}
			if esmtp && rapid.Bool().Draw(rt, "useBDAT") {
				nChunks := rapid.IntRange(1, 3).Draw(rt, "nBdatChunks")
				for ci := range nChunks {
					piece := rapid.SampledFrom([]string{
						"",
						"..raw-dot\r\n.\r\n",
						"bare\nlf-chunk\n",
						"Subject: bdat meta\r\n\r\nutf8 內容\r\n",
					}).Draw(rt, fmt.Sprintf("bdatPiece_%d", ci))
					cmd := fmt.Sprintf("BDAT %d", len(piece))
					if ci == nChunks-1 {
						cmd += " LAST"
					}
					writeLine(cmd)
					buf.WriteString(piece)
				}
				state = stReady
				continue
			}
			writeLine("DATA")
			bodyKind := rapid.IntRange(0, 5).Draw(rt, "bodyKind")
			switch bodyKind {
			case 0:
				overLen := rapid.SampledFrom([]int{1001, 1060}).Draw(rt, "overLineLen")
				writeLine(strings.Repeat("X", overLen))
			case 1:
				chunk := "0123456789abcdef0123456789abcdef"
				lines := int(maxSize)/len(chunk) + 3
				for range lines {
					writeLine(chunk)
				}
			default:
				nLines := rapid.IntRange(1, 6).Draw(rt, "nDataLines")
				used := int64(0)
				for range nLines {
					line := rapid.SampledFrom([]string{
						"",
						"..",
						"..leading-dot-line",
						"...two-dots",
						"Subject: metamorphic check",
						"plain ascii payload",
						"utf8 payload \xc3\xa9\xe2\x9c\x93",
					}).Draw(rt, "dataLine")
					wireLine := line
					unstuffedLen := len(line)
					if strings.HasPrefix(wireLine, ".") {
						unstuffedLen--
					}
					if used+int64(unstuffedLen)+2 > maxSize {
						break
					}
					used += int64(unstuffedLen) + 2
					writeLine(wireLine)
				}
			}
			writeLine(".")
			state = stReady
		case 9:
			if rapid.IntRange(0, 4).Draw(rt, "rsetBad") == 0 {
				writeLine("RSET arg")
			} else {
				writeLine("RSET")
				if state > stReady {
					state = stReady
				}
			}
		case 10:
			aux := rapid.SampledFrom([]string{
				"NOOP",
				"NOOP keepalive",
				"VRFY user@example.com",
				"VRFY",
				"HELP",
				"HELP MAIL",
				"EXPN list",
			}).Draw(rt, "auxCmd")
			writeLine(aux)
		case 11:
			unk := rapid.SampledFrom([]string{
				"UNKNOWN",
				"XYZZY 1 2 3",
				"TURN",
			}).Draw(rt, "unkCmd")
			writeLine(unk)
		case 12:
			longLen := rapid.SampledFrom([]int{515, 1060}).Draw(rt, "overCmdLen")
			writeLine("NOOP " + strings.Repeat("Z", longLen))
		}
	}

	if state == stInit || rapid.Bool().Draw(rt, "appendFinalTx") {
		if state == stInit {
			writeLine("EHLO final.meta.test")
			esmtp = true
		} else if state != stReady {
			writeLine("RSET")
		}
		if esmtp {
			writeLine("MAIL FROM:<final@example.com> BODY=8BITMIME")
		} else {
			writeLine("MAIL FROM:<final@example.com>")
		}
		writeLine("RCPT TO:<final-rcpt@example.com>")
		writeLine("DATA")
		writeLine("..final-leading-dot")
		writeLine("")
		writeLine("committed tail line")
		writeLine(".")
	}

	if rapid.IntRange(0, 4).Draw(rt, "withQuit") != 0 {
		writeLine("QUIT")
	}
	return buf.Bytes()
}

func metaAssertSMTPEquivalent(
	tb metaSMTPTB,
	wire1 []byte,
	msgs1 []smtptest.Message,
	wire2 []byte,
	msgs2 []smtptest.Message,
) {
	tb.Helper()
	if !bytes.Equal(wire1, wire2) {
		tb.Fatalf("server wire output mismatch:\n--- single write (%d bytes) ---\n%q\n--- chunked writes (%d bytes) ---\n%q",
			len(wire1), wire1, len(wire2), wire2)
	}
	if len(msgs1) != len(msgs2) {
		tb.Fatalf("recorded message count mismatch: single=%d chunked=%d", len(msgs1), len(msgs2))
	}
	for i := range msgs1 {
		a, b := msgs1[i], msgs2[i]
		if a.Helo != b.Helo ||
			a.ESMTP != b.ESMTP ||
			a.From != b.From ||
			!slices.Equal(a.MailParams, b.MailParams) ||
			!slices.Equal(a.To, b.To) ||
			!bytes.Equal(a.Data, b.Data) {
			tb.Fatalf("message[%d] envelope/data mismatch:\nsingle:  helo=%q esmtp=%v from=%q params=%v to=%v data=%q\nchunked: helo=%q esmtp=%v from=%q params=%v to=%v data=%q",
				i,
				a.Helo, a.ESMTP, a.From, a.MailParams, a.To, a.Data,
				b.Helo, b.ESMTP, b.From, b.MailParams, b.To, b.Data)
		}
	}
}
