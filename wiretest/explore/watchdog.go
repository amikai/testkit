package explore

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/amikai/antlion/internal/lock"
)

type stallNotification struct {
	fail   Failure
	cbDone <-chan struct{}
}

type watchdog struct {
	timeout       time.Duration
	poll          time.Duration
	globalOnStall []func()

	mu          lock.Mutex
	active      bool
	fired       bool
	gen         uint64
	runIdx      int
	iter        *iterState
	lastSeq     uint64
	lastAdvance time.Time
	timer       *time.Timer
	inFlight    int
	idleCh      chan struct{}
}

func newWatchdog(timeout time.Duration, globalOnStall []func()) *watchdog {
	poll := min(max(timeout/4, time.Millisecond), 25*time.Millisecond)
	return &watchdog{
		timeout:       timeout,
		poll:          poll,
		globalOnStall: slices.Clone(globalOnStall),
	}
}

func (w *watchdog) arm(runIdx int, iter *iterState) {
	iter.progressSeq.Add(1)
	seq := iter.progressSeq.Load()
	now := time.Now()

	w.mu.Lock()
	w.stopTimerLocked()
	w.gen++
	gen := w.gen
	w.active = true
	w.fired = false
	w.runIdx = runIdx
	w.iter = iter
	w.lastSeq = seq
	w.lastAdvance = now
	w.inFlight++
	w.timer = time.AfterFunc(min(w.poll, w.timeout), func() { w.check(gen, iter) })
	w.mu.Unlock()
}

func (w *watchdog) disarm() {
	w.mu.Lock()
	w.gen++
	w.active = false
	w.iter = nil
	w.stopTimerLocked()
	w.mu.Unlock()
}

func (w *watchdog) stopTimerLocked() {
	if w.timer == nil {
		return
	}
	t := w.timer
	w.timer = nil
	if t.Stop() {
		w.releaseInFlightLocked()
	}
}

func (w *watchdog) releaseInFlightLocked() {
	w.inFlight--
	if w.inFlight == 0 && w.idleCh != nil {
		close(w.idleCh)
		w.idleCh = nil
	}
}

func (w *watchdog) stop() {
	w.mu.Lock()
	w.gen++
	w.active = false
	w.iter = nil
	w.stopTimerLocked()
	if w.inFlight == 0 {
		w.mu.Unlock()
		return
	}
	ch := w.idleCh
	if ch == nil {
		ch = make(chan struct{})
		w.idleCh = ch
	}
	w.mu.Unlock()
	<-ch
}

func (w *watchdog) check(gen uint64, iter *iterState) {
	seq := iter.progressSeq.Load()
	now := time.Now()

	w.mu.Lock()
	if w.gen != gen || !w.active || w.fired || w.iter != iter {
		w.releaseInFlightLocked()
		w.mu.Unlock()
		return
	}
	if seq != w.lastSeq {
		w.lastSeq = seq
		w.lastAdvance = now
		w.timer = time.AfterFunc(min(w.poll, w.timeout), func() { w.check(gen, iter) })
		w.mu.Unlock()
		return
	}
	elapsed := now.Sub(w.lastAdvance)
	if elapsed < w.timeout {
		w.timer = time.AfterFunc(max(min(w.poll, w.timeout-elapsed), time.Millisecond), func() { w.check(gen, iter) })
		w.mu.Unlock()
		return
	}
	w.fired = true
	w.timer = nil
	runIdx := w.runIdx
	globalHooks := w.globalOnStall
	w.mu.Unlock()

	defer func() {
		w.mu.Lock()
		w.releaseInFlightLocked()
		w.mu.Unlock()
	}()

	bubbleTag := iter.currentBubbleTag()
	rawStacks := captureAllStacks()
	formattedStacks := formatStallStacks(rawStacks, bubbleTag)
	msg := fmt.Sprintf(
		"iteration stalled with no progress for %s real wall-clock time (%s)",
		elapsed.Round(time.Millisecond),
		w.timeout,
	)
	cbDone := make(chan struct{})
	fail, iterOnStall, ok := iter.recordStall(runIdx, msg, formattedStacks, cbDone)
	if !ok {
		return
	}
	if len(globalHooks) == 0 && len(iterOnStall) == 0 {
		close(cbDone)
	} else {
		go func() {
			defer close(cbDone)
			for _, fn := range globalHooks {
				runOnStallCallback(fn, iter)
			}
			for _, fn := range iterOnStall {
				runOnStallCallback(fn, iter)
			}
		}()
	}

	select {
	case iter.stallCh <- stallNotification{fail: fail, cbDone: cbDone}:
	default:
	}
}

func runOnStallCallback(fn func(), iter *iterState) {
	defer func() {
		if r := recover(); r != nil {
			iter.recordStallCallbackPanic(fmt.Sprintf("explore: OnStall callback panicked: %v", r))
		}
	}()
	fn()
}

func currentBubbleTag() string {
	var buf [256]byte
	n := runtime.Stack(buf[:], false)
	header, _, _ := strings.Cut(string(buf[:n]), "\n")
	return parseBubbleTag(header)
}

func parseBubbleTag(header string) string {
	const needle = "synctest bubble "
	idx := strings.Index(header, needle)
	if idx < 0 {
		return ""
	}
	rest := header[idx:]
	end := strings.IndexAny(rest, ",]:")
	if end < 0 {
		return strings.TrimSpace(rest)
	}
	return strings.TrimSpace(rest[:end])
}

func captureAllStacks() string {
	buf := make([]byte, 64<<10)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return string(buf[:n])
		}
		buf = make([]byte, len(buf)*2)
	}
}

func formatStallStacks(allStacks, bubbleTag string) string {
	var nonDurable []string
	var durable []string
	var fallback []string

	for raw := range strings.SplitSeq(allStacks, "\n\n") {
		block := strings.TrimSpace(raw)
		if block == "" {
			continue
		}
		header, _, _ := strings.Cut(block, "\n")

		if bubbleTag != "" {
			if !headerHasBubbleTag(header, bubbleTag) {
				continue
			}
			if strings.Contains(header, "(durable)") {
				durable = append(durable, block)
			} else {
				nonDurable = append(nonDurable, block)
			}
			continue
		}

		if strings.Contains(header, "synctest bubble ") {
			if strings.Contains(header, "(durable)") {
				durable = append(durable, block)
			} else {
				nonDurable = append(nonDurable, block)
			}
			continue
		}

		if !strings.Contains(block, "explore.(*watchdog).check") &&
			!strings.Contains(block, "explore.captureAllStacks") {
			fallback = append(fallback, block)
		}
	}

	var b strings.Builder
	if len(nonDurable) > 0 {
		b.WriteString("stalled non-durable bubble goroutines (clock blockers):\n")
		b.WriteString(strings.Join(nonDurable, "\n\n"))
	}
	if len(durable) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		}
		b.WriteString("durably blocked bubble goroutines:\n")
		b.WriteString(strings.Join(durable, "\n\n"))
	}
	if b.Len() == 0 && len(fallback) > 0 {
		b.WriteString(strings.Join(fallback, "\n\n"))
	}
	return b.String()
}

func headerHasBubbleTag(header, bubbleTag string) bool {
	return parseBubbleTag(header) == bubbleTag
}
