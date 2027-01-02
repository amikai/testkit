package explore

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/internal/lock"
)

type envRestore struct {
	key   string
	val   string
	unset bool
}

type tempDirEntry struct {
	dir  string
	file string
	line int
}

// ObservedPoint records one fault decision point visited within MaxPerSite.
type ObservedPoint struct {
	// Site is the fault site identifier.
	Site string
	// At is the 1-based occurrence count of Site within the iteration.
	At uint64
	// Actions lists the candidate fault actions evaluated at this point.
	Actions []string
	// Action is "" on pass, or the committed injected fault action.
	Action string
}

type iterState struct {
	// chooserMu serializes dynamic Chooser calls within an iteration.
	// Strict lock order: chooserMu -> mu. watchdog, Log, Fatal, and Cleanup
	// never acquire chooserMu.
	chooserMu lock.ChanMutex
	chooser   Chooser

	mu             lock.Mutex
	runIdx         int
	plan           Plan
	maxFaults      int
	maxPerSite     uint64
	isReplay       bool
	targets        map[stepTarget]string
	fired          map[stepTarget]bool
	pendingFaults  int
	siteCounts     map[string]uint64
	observed       []ObservedPoint
	perSiteCapped  bool
	faultPoints    uint64
	seq            int
	recentPass     []PointEvent
	recentPassHead int
	injected       []PointEvent
	helperPCs      map[uintptr]struct{}
	helperNames    map[string]struct{}
	logs           []string
	skipReason     string
	cleanups       []func()
	tempDirs       []tempDirEntry
	artifactDir    string
	envRestores    []envRestore
	origWD         string
	hostRetired    bool
	bubbleTag      string
	finished       bool
	onStall        []func()
	stallCbDone    <-chan struct{}
	failures       []Failure
	stagedTrue     map[string]int
	startTime      time.Time
	progressSeq    atomic.Uint64
	contractPanic  atomic.Pointer[string]
	stallCh        chan stallNotification
	failed         atomic.Bool
	skipped        atomic.Bool
	hookClaims     map[any]struct{}
}

type chooserContractPanic struct {
	msg string
}

func newIterState(runIdx int, plan Plan, chooser Chooser, isReplay bool, cfg *config) *iterState {
	var targets map[stepTarget]string
	if chooser == nil {
		targets = make(map[stepTarget]string, len(plan.steps))
		for _, s := range plan.steps {
			targets[stepTarget{site: s.Site, at: s.At}] = s.Action
		}
	}
	return &iterState{
		chooser:    chooser,
		runIdx:     runIdx,
		plan:       plan,
		maxFaults:  cfg.maxFaults,
		maxPerSite: cfg.maxPerSite,
		isReplay:   isReplay,
		targets:    targets,
		fired:      make(map[stepTarget]bool, len(plan.steps)),
		siteCounts: make(map[string]uint64),
		helperPCs:  make(map[uintptr]struct{}),
		stagedTrue: make(map[string]int),
		stallCh:    make(chan stallNotification, 1),
	}
}

func (s *iterState) claimHook(key any) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.hookClaims[key]; exists {
		return false
	}
	if s.hookClaims == nil {
		s.hookClaims = make(map[any]struct{})
	}
	s.hookClaims[key] = struct{}{}
	return true
}

func (s *iterState) effectivePlanLocked() Plan {
	if s.chooser == nil {
		return s.plan
	}
	if len(s.injected) == 0 {
		return Plan{}
	}
	steps := make([]Step, len(s.injected))
	for i, ev := range s.injected {
		steps[i] = Step{Site: ev.Site, At: ev.At, Action: ev.Action}
	}
	return Plan{steps: steps}
}

func (s *iterState) decideChooser(
	target stepTarget,
	actions []string,
	frame runtime.Frame,
	elapsed time.Duration,
	recordPass bool,
) (chosen string, capOrBudget bool) {
	cappedBySite := s.maxPerSite > 0 && target.at > s.maxPerSite
	budgetFull := s.maxFaults == 0 || len(s.fired)+s.pendingFaults >= s.maxFaults
	if cappedBySite || budgetFull {
		if cappedBySite && !budgetFull {
			s.perSiteCapped = true
		} else if !cappedBySite {
			s.recordObservedLocked(target, actions, "", false)
		}
		if recordPass {
			s.recordPassLocked(target, frame, elapsed)
		}
		return "", true
	}
	cp := ChoicePoint{
		Site:      target.site,
		At:        target.at,
		Actions:   slices.Clone(actions),
		Injected:  len(s.fired),
		MaxFaults: s.maxFaults,
	}
	s.mu.Unlock()
	chosen = s.chooser(cp)
	s.mu.Lock()
	if chosen != "" && !slices.Contains(actions, chosen) {
		msg := fmt.Sprintf("explore: Chooser returned invalid action %q for site %s@%d (valid actions: %s)",
			chosen, target.site, target.at, strings.Join(actions, ", "))
		s.contractPanic.CompareAndSwap(nil, &msg)
		s.mu.Unlock()
		panic(chooserContractPanic{msg: msg})
	}
	return chosen, false
}

func (s *iterState) setBubbleTag(tag string) {
	if tag == "" {
		return
	}
	s.mu.Lock()
	s.bubbleTag = tag
	s.mu.Unlock()
}

func (s *iterState) currentBubbleTag() string {
	s.mu.Lock()
	tag := s.bubbleTag
	s.mu.Unlock()
	return tag
}

func (s *iterState) markFinished() {
	s.mu.Lock()
	if s.stallCbDone == nil {
		s.finished = true
	}
	s.mu.Unlock()
}

func (s *iterState) stageSometimesHit(name string) {
	s.mu.Lock()
	s.stagedTrue[name]++
	s.mu.Unlock()
}

func (s *iterState) recordStall(runIdx int, msg, formattedStacks string, cbDone <-chan struct{}) (Failure, []func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.finished || s.stallCbDone != nil {
		return Failure{}, nil, false
	}
	s.failed.Store(true)
	s.stallCbDone = cbDone
	fail := Failure{
		Kind:     FailureStall,
		RunIndex: runIdx,
		Plan:     s.effectivePlanLocked(),
		Message:  msg,
		Stack:    formattedStacks,
		Injected: slices.Clone(s.injected),
		Trace:    s.compactTraceLocked(),
		Logs:     slices.Clone(s.logs),
	}
	s.failures = append([]Failure{fail}, s.failures...)
	return fail, slices.Clone(s.onStall), true
}

func (s *iterState) recordStallCallbackPanic(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, msg)
	for i := range s.failures {
		if s.failures[i].Kind == FailureStall {
			s.failures[i].Logs = append(slices.Clone(s.failures[i].Logs), msg)
			break
		}
	}
}

func (s *iterState) stallCallbackDone() (<-chan struct{}, Failure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stallCbDone == nil {
		return nil, Failure{}
	}
	var stallFail Failure
	for _, f := range s.failures {
		if f.Kind == FailureStall {
			stallFail = f
			stallFail.Logs = slices.Clone(f.Logs)
			break
		}
	}
	return s.stallCbDone, stallFail
}

func (s *iterState) compactTraceLocked() []PointEvent {
	nInj := len(s.injected)
	nPass := len(s.recentPass)
	if nInj == 0 && nPass == 0 {
		return nil
	}
	out := make([]PointEvent, 0, nInj+nPass)
	out = append(out, s.injected...)
	for j := range nPass {
		out = append(out, s.recentPass[(s.recentPassHead+j)%nPass])
	}
	slices.SortFunc(out, func(a, b PointEvent) int {
		return cmp.Compare(a.Seq, b.Seq)
	})
	return out
}

func (s *iterState) recordFailure(kind FailureKind, msg, file string, line int, stack string) {
	s.failed.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures = append(s.failures, Failure{
		Kind:     kind,
		RunIndex: s.runIdx,
		Plan:     s.effectivePlanLocked(),
		Message:  msg,
		File:     file,
		Line:     line,
		Stack:    stack,
		Injected: slices.Clone(s.injected),
		Trace:    s.compactTraceLocked(),
		Logs:     slices.Clone(s.logs),
	})
}

func (s *iterState) ensureFailureRecorded(file string, line int) {
	s.failed.Store(true)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.failures) == 0 {
		s.failures = append(s.failures, Failure{
			Kind:     FailureAssertion,
			RunIndex: s.runIdx,
			Plan:     s.effectivePlanLocked(),
			Message:  "test failed via Fail/FailNow",
			File:     file,
			Line:     line,
			Injected: slices.Clone(s.injected),
			Trace:    s.compactTraceLocked(),
			Logs:     slices.Clone(s.logs),
		})
	}
}

func (s *iterState) runCleanups() {
	defer func() {
		s.mu.Lock()
		more := len(s.cleanups) > 0
		s.mu.Unlock()
		if more {
			s.runCleanups()
		}
	}()
	for {
		s.mu.Lock()
		n := len(s.cleanups)
		if n == 0 {
			s.mu.Unlock()
			return
		}
		fn := s.cleanups[n-1]
		s.cleanups = s.cleanups[:n-1]
		s.mu.Unlock()
		fn()
	}
}

func (s *iterState) finishHostState(g *hostStateGuard) {
	if g != nil {
		g.mu.Lock()
	}
	s.mu.Lock()
	s.hostRetired = true
	dirs := slices.Clone(s.tempDirs)
	s.tempDirs = nil
	envs := slices.Clone(s.envRestores)
	s.envRestores = nil
	origWD := s.origWD
	s.origWD = ""
	s.mu.Unlock()

	if origWD != "" {
		_ = os.Chdir(origWD)
	}
	for i := len(envs) - 1; i >= 0; i-- {
		e := envs[i]
		if e.unset {
			_ = os.Unsetenv(e.key)
		} else {
			_ = os.Setenv(e.key, e.val)
		}
	}
	if g != nil {
		g.mu.Unlock()
	}
	for _, td := range dirs {
		if err := os.RemoveAll(td.dir); err != nil {
			s.recordFailure(
				FailureAssertion,
				fmt.Sprintf("TempDir RemoveAll cleanup: %v", err),
				td.file,
				td.line,
				"",
			)
			forceRemoveAll(td.dir)
		}
	}
}

func forceRemoveAll(root string) {
	makeWritableTree(root)
	_ = os.RemoveAll(root)
}

func makeWritableTree(path string) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	if !info.IsDir() {
		_ = os.Chmod(path, info.Mode()|0o200)
		return
	}
	_ = os.Chmod(path, info.Mode()|0o700)
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		makeWritableTree(filepath.Join(path, e.Name()))
	}
}

type iterResult struct {
	plan             Plan
	failures         []Failure
	skipped          bool
	skipReason       string
	observed         []ObservedPoint
	perSiteCapped    bool
	stagedTrue       map[string]int
	faultPoints      uint64
	allTargetsFired  bool
	unfired          []Step
	injected         []PointEvent
	trace            []PointEvent
	logs             []string
	unrecoveredStall bool
}

func executeIteration(
	outerT testing.TB,
	outerName string,
	fn func(x *T),
	runIdx int,
	plan Plan,
	chooser Chooser,
	isReplay bool,
	cfg *config,
	st *sometimesTable,
	wd *watchdog,
	hostGuard *hostStateGuard,
) iterResult {
	iter := newIterState(runIdx, plan, chooser, isReplay, cfg)
	defer iter.finishHostState(hostGuard)

	if wd != nil {
		wd.arm(runIdx, iter)
		defer wd.disarm()
	}

	doneCh := make(chan struct{})
	var runnerPanic any
	var runnerStack string
	var deadlockStacks string

	runBody := func(tb testing.TB, parentCtx context.Context) {
		if chooser != nil {
			iter.chooserMu = lock.NewChanMutex()
		}
		iter.mu.Lock()
		iter.startTime = time.Now()
		iter.mu.Unlock()

		if !cfg.realTime {
			iter.setBubbleTag(currentBubbleTag())
		}

		ctx, cancel := context.WithCancel(parentCtx)
		x := &T{
			embeddedTB: tb,
			outerT:     outerT,
			outerName:  outerName,
			runIdx:     runIdx,
			isReplay:   isReplay,
			ctx:        ctx,
			cancel:     cancel,
			iter:       iter,
			sometimes:  st,
			hostGuard:  hostGuard,
		}
		x.bumpProgress()

		bodyDone := make(chan struct{})
		go func() {
			defer close(bodyDone)
			finished := false
			defer func() {
				if r := recover(); r != nil {
					if cp, ok := r.(chooserContractPanic); ok {
						msg := cp.msg
						iter.contractPanic.CompareAndSwap(nil, &msg)
						return
					}
					frame := x.caller()
					iter.recordFailure(
						FailurePanic,
						fmt.Sprintf("panic: %v", r),
						frame.File,
						frame.Line,
						string(debug.Stack()),
					)
					return
				}
				if !finished && !iter.failed.Load() && !iter.skipped.Load() {
					iter.recordFailure(
						FailureAssertion,
						"scenario exited via runtime.Goexit without calling Fail or Skip on *explore.T (did you call FailNow/Fatal/SkipNow on the outer *testing.T?)",
						"",
						0,
						"",
					)
				}
			}()
			func() {
				defer iter.runCleanups()
				defer cancel()
				runScenario(fn, x)
			}()
			finished = true
		}()
		<-bodyDone
		x.bumpProgress()
	}

	go func() {
		defer close(doneCh)
		defer func() {
			if r := recover(); r != nil {
				runnerPanic = r
				msg := fmt.Sprint(r)
				if strings.HasPrefix(msg, "deadlock: ") {
					deadlockStacks = formatStallStacks(captureAllStacks(), iter.currentBubbleTag())
				} else {
					runnerStack = string(debug.Stack())
				}
			}
		}()
		if cfg.realTime {
			if outerT != nil {
				runBody(outerT, outerT.Context())
			} else {
				runBody(&testing.T{}, context.Background())
			}
		} else {
			if realT, ok := outerT.(*testing.T); ok && realT != nil {
				synctest.Test(realT, func(bt *testing.T) {
					runBody(bt, bt.Context())
				})
			} else {
				var synT testing.T
				synctest.Test(&synT, func(bt *testing.T) {
					runBody(bt, bt.Context())
				})
			}
		}
	}()

	if wd == nil {
		<-doneCh
		iter.markFinished()
	} else {
		var notifiedCbDone <-chan struct{}
		var notifiedFail Failure
		doneClosed := false

		select {
		case <-doneCh:
			doneClosed = true
			iter.markFinished()
		case ev := <-iter.stallCh:
			notifiedCbDone = ev.cbDone
			notifiedFail = ev.fail
		}

		cbDone, stallFail := iter.stallCallbackDone()
		if cbDone == nil && notifiedCbDone != nil {
			cbDone = notifiedCbDone
			stallFail = notifiedFail
		}
		if cbDone != nil {
			grace := min(max(cfg.stallTimeout, 350*time.Millisecond), 5*time.Second)
			graceTimer := time.NewTimer(grace)
			cbClosed := false
			select {
			case <-cbDone:
				cbClosed = true
			case <-graceTimer.C:
			}
			if !cbClosed {
				select {
				case <-cbDone:
					cbClosed = true
				default:
				}
			}
			if !doneClosed && cbClosed {
				select {
				case <-doneCh:
					doneClosed = true
				case <-graceTimer.C:
				}
			}
			if !doneClosed {
				select {
				case <-doneCh:
					doneClosed = true
				default:
				}
			}
			graceTimer.Stop()
			if !doneClosed || !cbClosed {
				if _, latest := iter.stallCallbackDone(); latest.Kind == FailureStall {
					stallFail = latest
				}
				if !cbClosed {
					stallFail.Logs = append(
						slices.Clone(stallFail.Logs),
						fmt.Sprintf("explore: OnStall callback did not finish within %s grace window", grace),
					)
				}
				iter.finishHostState(hostGuard)
				return iterResult{
					plan:             stallFail.Plan,
					failures:         []Failure{stallFail},
					injected:         stallFail.Injected,
					trace:            stallFail.Trace,
					logs:             stallFail.Logs,
					unrecoveredStall: true,
				}
			}
		}
	}

	if runnerPanic != nil {
		msg := fmt.Sprint(runnerPanic)
		kind := FailurePanic
		stack := runnerStack
		if strings.HasPrefix(msg, "deadlock: ") {
			kind = FailureDeadlock
			stack = deadlockStacks
		}
		iter.recordFailure(kind, msg, "", 0, stack)
	}

	iter.finishHostState(hostGuard)
	if msg := iter.contractPanic.Load(); msg != nil {
		panic(*msg)
	}
	return collectIterResult(iter)
}

func runScenario(fn func(x *T), x *T) {
	fn(x)
}

func collectIterResult(iter *iterState) iterResult {
	iter.mu.Lock()
	defer iter.mu.Unlock()

	var unfired []Step
	if iter.chooser == nil {
		for _, s := range iter.plan.steps {
			if !iter.fired[stepTarget{site: s.Site, at: s.At}] {
				unfired = append(unfired, s)
			}
		}
	}

	failures := slices.Clone(iter.failures)
	for i := range failures {
		failures[i].Logs = slices.Clone(failures[i].Logs)
	}

	return iterResult{
		plan:            iter.effectivePlanLocked(),
		failures:        failures,
		skipped:         iter.skipped.Load() && !iter.failed.Load(),
		skipReason:      iter.skipReason,
		observed:        slices.Clone(iter.observed),
		perSiteCapped:   iter.perSiteCapped,
		stagedTrue:      maps.Clone(iter.stagedTrue),
		faultPoints:     iter.faultPoints,
		allTargetsFired: iter.chooser != nil || len(iter.fired) == len(iter.plan.steps),
		unfired:         unfired,
		injected:        slices.Clone(iter.injected),
		trace:           iter.compactTraceLocked(),
		logs:            slices.Clone(iter.logs),
	}
}

func (s *iterState) allocOccurrenceLocked(site string) (uint64, string, bool) {
	at, sched, hasSched := s.allocOccurrenceNoCountLocked(site)
	s.faultPoints++
	return at, sched, hasSched
}

func (s *iterState) allocOccurrenceNoCountLocked(site string) (uint64, string, bool) {
	at := s.siteCounts[site] + 1
	s.siteCounts[site] = at
	sched, hasSched := s.targets[stepTarget{site: site, at: at}]
	return at, sched, hasSched
}

func (s *iterState) reserveSeqLocked() int {
	s.seq++
	return s.seq
}

func (s *iterState) recordInjectedLocked(target stepTarget, action string, frame runtime.Frame, elapsed time.Duration) {
	s.recordInjectedAtLocked(s.reserveSeqLocked(), target, action, frame, elapsed)
}

func (s *iterState) recordInjectedAtLocked(seq int, target stepTarget, action string, frame runtime.Frame, elapsed time.Duration) {
	s.fired[target] = true
	ev := PointEvent{
		Seq:      seq,
		Elapsed:  elapsed,
		Site:     target.site,
		At:       target.at,
		Action:   action,
		Injected: true,
		File:     frame.File,
		Line:     frame.Line,
		Func:     frame.Function,
	}
	i := len(s.injected)
	for i > 0 && s.injected[i-1].Seq > seq {
		i--
	}
	s.injected = slices.Insert(s.injected, i, ev)
}

func (s *iterState) recordPassLocked(target stepTarget, frame runtime.Frame, elapsed time.Duration) {
	s.recordPassAtLocked(s.reserveSeqLocked(), target, frame, elapsed)
}

func (s *iterState) recordPassAtLocked(seq int, target stepTarget, frame runtime.Frame, elapsed time.Duration) {
	ev := PointEvent{
		Seq:      seq,
		Elapsed:  elapsed,
		Site:     target.site,
		At:       target.at,
		Action:   "pass",
		Injected: false,
		File:     frame.File,
		Line:     frame.Line,
		Func:     frame.Function,
	}
	if len(s.recentPass) < maxRecentPassTrace {
		s.recentPass = append(s.recentPass, ev)
		return
	}
	minIdx := s.recentPassHead
	minSeq := s.recentPass[minIdx].Seq
	for idx := range s.recentPass {
		if s.recentPass[idx].Seq < minSeq {
			minSeq = s.recentPass[idx].Seq
			minIdx = idx
		}
	}
	if seq < minSeq {
		return
	}
	s.recentPass[minIdx] = ev
	if minIdx == s.recentPassHead {
		s.recentPassHead = (s.recentPassHead + 1) % maxRecentPassTrace
	}
}

func (s *iterState) recordObservedLocked(target stepTarget, actions []string, action string, markCapped bool) {
	if s.maxPerSite > 0 && target.at > s.maxPerSite {
		if markCapped && len(s.plan.steps) < s.maxFaults && len(s.fired) == len(s.plan.steps) {
			s.perSiteCapped = true
		}
		return
	}
	s.observed = append(s.observed, ObservedPoint{
		Site:    target.site,
		At:      target.at,
		Actions: slices.Clone(actions),
		Action:  action,
	})
}
