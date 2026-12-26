package syslogtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
	"time"
)

func TestSansIOCoreHasNoIOOrClockDependencies(t *testing.T) {
	t.Parallel()

	coreFiles := []string{
		"message.go",
		"server_core.go",
	}

	forbiddenImports := map[string]bool{
		"crypto/rand": true,
		"net":         true,
		"context":     true,
		"os":          true,
		"io":          true,
		"log":         true,
		"testing":     true,
		"sync":        true,
		"github.com/amikai/testkit/internal/lock": true,
	}

	forbiddenTimeCalls := map[string]bool{
		"Now":       true,
		"Since":     true,
		"Until":     true,
		"Sleep":     true,
		"After":     true,
		"AfterFunc": true,
		"NewTimer":  true,
		"NewTicker": true,
		"Tick":      true,
	}

	fset := token.NewFileSet()
	for _, filename := range coreFiles {
		file, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", filename, err)
		}

		timeAliases := map[string]bool{}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: unquote import %s: %v", filename, imp.Path.Value, err)
			}
			if forbiddenImports[path] {
				t.Errorf("%s imports forbidden package %q", filename, path)
			}
			if path == "time" {
				if imp.Name != nil {
					timeAliases[imp.Name.Name] = true
				} else {
					timeAliases["time"] = true
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if timeAliases[ident.Name] && forbiddenTimeCalls[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls wall-clock/timer function %s.%s", filename, pos.Line, ident.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestFormalSyslogCoreProtocolMatrix(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name         string
		raw          []byte
		framing      Framing
		wantRecorded bool
		wantFormat   Format
		wantParseErr bool
	}{
		{
			name:         "empty_udp_ignored",
			raw:          nil,
			framing:      FramingNone,
			wantRecorded: false,
		},
		{
			name:         "rfc5424_with_sd",
			raw:          []byte(`<165>1 2026-06-01T12:00:00Z host app 123 ID47 [exampleSDID@32473 iut="3"] hello`),
			framing:      FramingOctetCounting,
			wantRecorded: true,
			wantFormat:   FormatRFC5424,
		},
		{
			name:         "rfc3164_with_pid",
			raw:          []byte(`<34>Oct 11 22:14:15 mymachine su[1234]: 'su root' failed`),
			framing:      FramingNone,
			wantRecorded: true,
			wantFormat:   FormatRFC3164,
		},
		{
			name:         "invalid_pri",
			raw:          []byte(`not a syslog message`),
			framing:      FramingNonTransparent,
			wantRecorded: true,
			wantFormat:   FormatUnknown,
			wantParseErr: true,
		},
	}

	var core serverCore
	var hookMsgs []Message
	core.onMessage = func(m Message) {
		m.Raw[0] ^= 0xff // mutating callback copy must not mutate stored message
		hookMsgs = append(hookMsgs, m)
	}

	wantSeq := 0
	for _, tc := range cases {
		msg, ok := core.step(now, tc.raw, "192.0.2.1:5140", tc.framing, nil)
		if ok != tc.wantRecorded {
			t.Fatalf("%s: recorded=%v, want %v", tc.name, ok, tc.wantRecorded)
		}
		if !ok {
			continue
		}
		wantSeq++
		if msg.Seq != wantSeq || !msg.ReceivedAt.Equal(now.UTC()) || msg.Framing != tc.framing {
			t.Fatalf("%s: unexpected metadata: %+v", tc.name, msg)
		}
		if msg.Format != tc.wantFormat || (msg.ParseErr != nil) != tc.wantParseErr {
			t.Fatalf("%s: format=%v parseErr=%v, want (%v, %v)", tc.name, msg.Format, msg.ParseErr, tc.wantFormat, tc.wantParseErr)
		}
		stored := core.msgs[len(core.msgs)-1]
		if len(tc.raw) > 0 && stored.Raw[0] != tc.raw[0] {
			t.Fatalf("%s: onMessage mutated stored Raw slice", tc.name)
		}
	}

	if len(hookMsgs) != wantSeq {
		t.Fatalf("hookMsgs = %d, want %d", len(hookMsgs), wantSeq)
	}

	// Reset clears msgs and bumps gen while preserving monotonic Seq.
	core.reset()
	if len(core.msgs) != 0 || core.gen != 1 {
		t.Fatalf("after reset: len=%d gen=%d", len(core.msgs), core.gen)
	}
	msg, ok := core.step(now.Add(time.Second), []byte(`<14>1 - - - - - after-reset`), "192.0.2.1:5140", FramingNone, nil)
	if !ok || msg.Seq != wantSeq+1 {
		t.Fatalf("post-reset seq = %d, want %d", msg.Seq, wantSeq+1)
	}
}

func FuzzServerCoreStep(f *testing.F) {
	f.Add([]byte(`<165>1 2026-06-01T12:00:00Z host app 123 ID47 [sd@1 a="b"] msg`))
	f.Add([]byte(`<34>Oct 11 22:14:15 mymachine su[1234]: hello`))
	f.Add([]byte(`garbage`))
	f.Add([]byte{})

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, raw []byte) {
		var core serverCore
		msg, ok := core.step(now, raw, "127.0.0.1:5140", FramingNone, nil)
		if len(raw) == 0 {
			if ok || len(core.msgs) != 0 {
				t.Fatalf("empty FramingNone datagram was recorded")
			}
			return
		}
		if !ok || len(core.msgs) != 1 || msg.Seq != 1 || !msg.ReceivedAt.Equal(now.UTC()) {
			t.Fatalf("unexpected step result: ok=%v len=%d msg=%+v", ok, len(core.msgs), msg)
		}
	})
}

func TestSyslogCoreStepAllocBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc bound check in short mode")
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	raw := []byte(`<165>1 2026-06-01T12:00:00Z host app 123 ID47 - hello`)
	var core serverCore

	allocs := testing.AllocsPerRun(200, func() {
		core.msgs = core.msgs[:0]
		_, ok := core.step(now, raw, "127.0.0.1:5140", FramingNone, nil)
		if !ok {
			t.Fatal("expected recorded")
		}
	})
	if allocs > 16 {
		t.Fatalf("syslog serverCore.step allocs = %.1f, want <= 16", allocs)
	}
}

func BenchmarkSyslogCoreStep(b *testing.B) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	raw := []byte(`<165>1 2026-06-01T12:00:00Z host app 123 ID47 - hello`)
	var core serverCore

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		core.msgs = core.msgs[:0]
		_, _ = core.step(now, raw, "127.0.0.1:5140", FramingNone, nil)
	}
}
