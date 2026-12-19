package syslogtest

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

func TestSyslogCoreStatefulRandomWalk(t *testing.T) {
	t.Parallel()

	for _, seed := range []uint64{1, 2, 3, 4} {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		var core serverCore
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

		var (
			refSeq  int
			refGen  uint64
			refMsgs []int // expected Seq values currently retained
		)

		for stepIdx := range 150 {
			now = now.Add(time.Duration(rng.IntN(500)) * time.Millisecond)
			switch rng.IntN(4) {
			case 0: // Valid RFC 5424
				raw := []byte(fmt.Sprintf(`<165>1 2026-06-01T12:00:00Z host app 100 ID%d - msg-%d`, stepIdx, stepIdx))
				msg, ok := core.step(now, raw, "192.0.2.1:5140", FramingOctetCounting, nil)
				refSeq++
				refMsgs = append(refMsgs, refSeq)
				if !ok || msg.Seq != refSeq || msg.Format != FormatRFC5424 || msg.ParseErr != nil {
					t.Fatalf("seed=%d step=%d RFC5424 failed: ok=%v msg=%+v", seed, stepIdx, ok, msg)
				}

			case 1: // Valid RFC 3164
				raw := []byte(fmt.Sprintf(`<34>Oct 11 22:14:15 host app[%d]: hello-%d`, stepIdx, stepIdx))
				msg, ok := core.step(now, raw, "192.0.2.1:5140", FramingNone, nil)
				refSeq++
				refMsgs = append(refMsgs, refSeq)
				if !ok || msg.Seq != refSeq || msg.Format != FormatRFC3164 || msg.ParseErr != nil {
					t.Fatalf("seed=%d step=%d RFC3164 failed: ok=%v msg=%+v", seed, stepIdx, ok, msg)
				}

			case 2: // Empty FramingNone datagram (must be ignored)
				msg, ok := core.step(now, nil, "192.0.2.1:5140", FramingNone, nil)
				if ok || msg.Seq != 0 {
					t.Fatalf("seed=%d step=%d empty UDP was recorded: %+v", seed, stepIdx, msg)
				}

			case 3: // Reset (clears msgs, increments gen, preserves monotonic seq)
				core.reset()
				refGen++
				refMsgs = nil
			}

			snap := core.snapshot()
			if len(snap) != len(refMsgs) || core.gen != refGen || core.seq != refSeq {
				t.Fatalf("seed=%d step=%d state mismatch: len=%d/%d gen=%d/%d seq=%d/%d",
					seed, stepIdx, len(snap), len(refMsgs), core.gen, refGen, core.seq, refSeq)
			}
			for i, wantSeq := range refMsgs {
				if snap[i].Seq != wantSeq {
					t.Fatalf("seed=%d step=%d snap[%d].Seq=%d, want %d", seed, stepIdx, i, snap[i].Seq, wantSeq)
				}
			}
		}
	}
}

func TestSyslogCoreMetamorphicDeterminismAndCloneIsolation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	raw := []byte(`<165>1 2026-06-01T12:00:00Z router1 sshd 42 ID9 [meta@1 k="v"] auth ok`)

	var c1, c2 serverCore
	m1, ok1 := c1.step(now, raw, "192.0.2.9:514", FramingOctetCounting, nil)
	m2, ok2 := c2.step(now, raw, "192.0.2.9:514", FramingOctetCounting, nil)
	if !ok1 || !ok2 {
		t.Fatalf("expected both steps recorded")
	}
	if m1.Seq != m2.Seq || m1.Format != m2.Format || m1.PRI() != m2.PRI() ||
		m1.Hostname != m2.Hostname || m1.AppName != m2.AppName || m1.Msg != m2.Msg ||
		!m1.ReceivedAt.Equal(m2.ReceivedAt) || !bytes.Equal(m1.Raw, m2.Raw) {
		t.Fatalf("identical syslog steps diverged: %+v vs %+v", m1, m2)
	}

	// Mutating returned snapshot must not mutate core state.
	m1.Raw[0] = 'X'
	snap := c1.snapshot()
	if snap[0].Raw[0] != '<' {
		t.Fatalf("mutating step return corrupted stored Raw: %q", snap[0].Raw)
	}
}
