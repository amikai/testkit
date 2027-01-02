package explore

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/lock"
)

const (
	// ReplayEnvVar selects a single fault plan when set to a JSON array of
	// [Step] objects (for example, `[{"site":"op:write","at":1,"action":"fail-after"}]`
	// or `[]` for baseline) unless overridden by [Replay] or [WithReplay].
	ReplayEnvVar = "WIRETEST_EXPLORE_REPLAY"

	// StallEnvVar overrides the wall-clock stall watchdog timeout using
	// [time.ParseDuration] syntax ("0" or "0s" disables the watchdog) unless
	// overridden by [WithStallTimeout]. A malformed duration fails immediately
	// with [FailureStall] and Report.Runs == 0.
	StallEnvVar = "WIRETEST_EXPLORE_STALL"

	// DefaultMaxFaults bounds exploration to 0-, 1-, and 2-fault plans.
	DefaultMaxFaults = 2

	// DefaultMaxPerSite caps discovered fault occurrences per distinct site key
	// within one run so polling and heartbeat loops stay bounded by default.
	DefaultMaxPerSite uint64 = 3

	// DefaultStallTimeout is the real wall-clock duration without progress after
	// which the watchdog aborts a stalled iteration.
	DefaultStallTimeout = 5 * time.Second

	maxRecentPassTrace = 256
)

type exploreMode uint8

const (
	exploreDefault exploreMode = iota
	exploreChooser
	exploreStrategy
)

type config struct {
	maxFaults       int
	maxPerSite      uint64
	maxPlans        int
	hasReplay       bool
	replayPlan      Plan
	exploreMode     exploreMode
	chooser         Chooser
	newStrategy     func(SearchConfig) Strategy
	shrink          bool
	shrinkMatch     func(orig, cand Failure) bool
	stallTimeout    time.Duration
	hasStallTimeout bool
	onStall         []func()
	realTime        bool
	allowNoFaults   bool
	sometimesNames  []string
	assertSometimes bool
	keepGoing       bool
	maxFailures     int
}

func defaultConfig() config {
	return config{
		maxFaults:    DefaultMaxFaults,
		maxPerSite:   DefaultMaxPerSite,
		stallTimeout: DefaultStallTimeout,
	}
}

// Option configures [Run], [Replay], and [Check].
type Option struct {
	apply func(*config)
}

// WithMaxFaults sets the maximum faults injected per plan (default 2; 0 runs
// only the baseline pass). It panics if n < 0.
func WithMaxFaults(n int) Option {
	if n < 0 {
		panic("explore: negative MaxFaults")
	}
	return Option{apply: func(c *config) {
		c.maxFaults = n
	}}
}

// WithMaxPerSite caps discovered occurrences per site key in one run (default 3;
// 0 removes the per-site limit).
func WithMaxPerSite(n uint64) Option {
	return Option{apply: func(c *config) { c.maxPerSite = n }}
}

// WithMaxPlans caps the number of non-baseline plans executed (default 0,
// bounded only by MaxFaults and MaxPerSite). Dynamic attempts with
// Attempt.Chooser != nil and repeated baseline attempts emitted by a custom
// [Strategy] count toward this limit. It panics if n < 0.
func WithMaxPlans(n int) Option {
	if n < 0 {
		panic("explore: negative MaxPlans")
	}
	return Option{apply: func(c *config) { c.maxPlans = n }}
}

// WithReplay runs only plan, overriding [ReplayEnvVar].
func WithReplay(plan Plan) Option {
	return Option{apply: func(c *config) {
		c.hasReplay = true
		c.replayPlan = plan
	}}
}

// WithStallTimeout sets the real wall-clock stall timeout per iteration
// (default 5s; <= 0 disables the watchdog), overriding [StallEnvVar].
func WithStallTimeout(d time.Duration) Option {
	return Option{apply: func(c *config) {
		c.stallTimeout = d
		c.hasStallTimeout = true
	}}
}

// WithOnStall registers an external recovery callback invoked outside the
// synctest bubble after the watchdog snapshots a stall diagnostic. Panics in
// individual callbacks are recovered and recorded in the failure logs so
// subsequent callbacks still run.
func WithOnStall(fn func()) Option {
	return Option{apply: func(c *config) {
		if fn != nil {
			c.onStall = append(c.onStall, fn)
		}
	}}
}

// WithRealTime runs each iteration on the real clock without [testing/synctest],
// for tests that wrap real OS sockets or exercise third-party libraries that
// retain timers or channels across bubbles (for example, in a package-global
// [sync.Pool]). Unless [WithStallTimeout] or [StallEnvVar] is explicitly set,
// the wall-clock stall watchdog is disabled under WithRealTime. Calling [Run],
// [Replay], or [Check] from inside an existing [testing/synctest.Test] bubble
// still fails with [FailureAssertion] even when WithRealTime is set.
func WithRealTime() Option {
	return Option{apply: func(c *config) { c.realTime = true }}
}

// WithAllowNoFaults allows exploration with MaxFaults > 0 to pass even when the
// baseline run reaches zero fault points.
func WithAllowNoFaults() Option {
	return Option{apply: func(c *config) { c.allowNoFaults = true }}
}

// WithSometimes pre-registers named reachability assertions before Run 0 so
// expectations placed inside unreached branches still fail when never hit.
// It panics if any name is empty.
func WithSometimes(names ...string) Option {
	for _, name := range names {
		if name == "" {
			panic("explore: empty Sometimes name")
		}
	}
	cloned := slices.Clone(names)
	return Option{apply: func(c *config) {
		c.sometimesNames = append(c.sometimesNames, cloned...)
	}}
}

// WithAssertSometimes enforces registered [T.Sometimes] and [T.Goal] checks
// during single-plan replay and single-run [WithChooser] mode in addition to
// full exploration.
func WithAssertSometimes() Option {
	return Option{apply: func(c *config) { c.assertSometimes = true }}
}

// WithKeepGoing continues exploring after a failing plan until maxFailures
// failing plans are recorded (or all plans when maxFailures <= 0).
func WithKeepGoing(maxFailures int) Option {
	return Option{apply: func(c *config) {
		c.keepGoing = true
		c.maxFailures = maxFailures
	}}
}

func normalizeTB(t testing.TB) testing.TB {
	if t == nil {
		return nil
	}
	rv := reflect.ValueOf(t)
	if rv.Kind() == reflect.Pointer && rv.IsNil() {
		return nil
	}
	return t
}

// Run systematically runs fn across bounded fault plans (or replays one
// plan when configured via [WithReplay] or [ReplayEnvVar]).
// On failure, Run calls t.Fatalf with caller file:line traces and replay
// snippets.
//
// Run executes the 0-fault baseline, all discovered 1-fault plans, and up to
// [DefaultMaxFaults] (2) faults per plan in breadth-first order, capping
// discovered occurrences per site at [DefaultMaxPerSite] (3). Because plans run
// shortest-first, the first failure reports a minimum-fault counterexample.
//
// Each iteration executes inside an isolated [testing/synctest.Test] bubble by
// default, or on the real clock when [WithRealTime] is passed. Blocking inside
// a [testing/synctest] bubble on a contended [sync.Mutex], an unbubbled
// channel, or a busy loop freezes virtual time without triggering native
// synctest deadlock detection; Run watches wall-clock progress from outside the
// bubble ([WithStallTimeout], [StallEnvVar], [T.Heartbeat], [T.OnStall]) and
// fails stalled iterations with [FailureStall] and bubble goroutine stacks.
func Run(t testing.TB, fn func(x *T), opts ...Option) *Report {
	t = normalizeTB(t)
	if t == nil {
		panic("explore: nil testing.TB")
	}
	t.Helper()
	rep, err := Check(t, fn, opts...)
	if err != nil {
		t.Fatalf("\n%v", err)
	}
	if rep.Runs > 0 && rep.SkippedRuns == rep.Runs {
		if rep.skipReason != "" {
			t.Skip(rep.skipReason)
		}
		t.SkipNow()
	}
	return rep
}

// Replay executes fn once against plan and fails t if fn fails or any step in
// plan goes unfired during a passing run. Replay overrides [ReplayEnvVar].
func Replay(t testing.TB, plan Plan, fn func(x *T), opts ...Option) *Report {
	t = normalizeTB(t)
	if t == nil {
		panic("explore: nil testing.TB")
	}
	t.Helper()
	all := make([]Option, 0, len(opts)+1)
	all = append(all, opts...)
	all = append(all, WithReplay(plan))
	rep, err := Check(t, fn, all...)
	if err != nil {
		t.Fatalf("\n%v", err)
	}
	if rep.Runs > 0 && rep.SkippedRuns == rep.Runs {
		if rep.skipReason != "" {
			t.Skip(rep.skipReason)
		}
		t.SkipNow()
	}
	return rep
}

// Check executes the same exploration or replay as [Run] and returns
// (*Report, error) without marking the outer t as failed when an iteration
// fails through [*T], panics, deadlocks, misses a [T.Sometimes] or [T.Goal]
// assertion, reaches zero fault points, leaves a replay step unfired, or trips
// the stall watchdog. On failure the returned error has concrete type [*Error].
// Passing a nil t runs in headless mode without a test harness.
//
// Calling Check (or [Run] or [Replay]) from inside [testing/synctest.Test]
// fails immediately with [FailureAssertion] even when [WithRealTime] is set.
// A malformed [StallEnvVar] value fails immediately with [FailureStall] and
// Report.Runs == 0.
func Check(t testing.TB, fn func(x *T), opts ...Option) (*Report, error) {
	if fn == nil {
		panic("explore: nil scenario callback")
	}
	t = normalizeTB(t)
	outerName := ""
	if t != nil {
		outerName = t.Name()
	}
	entryFrame := externalCallerFrame(nil, "")

	cfg := defaultConfig()
	for _, opt := range opts {
		if opt.apply != nil {
			opt.apply(&cfg)
		}
	}

	st := newSometimesTable()
	for _, name := range cfg.sometimesNames {
		st.register(name, entryFrame.File, entryFrame.Line)
	}

	rep := &Report{
		Sometimes: make(map[string]SometimesStat),
	}

	if currentBubbleTag() != "" {
		fail := Failure{
			Kind:    FailureAssertion,
			Message: "explore: Run, Replay, and Check must be called outside testing/synctest.Test",
			File:    entryFrame.File,
			Line:    entryFrame.Line,
		}
		rep.Sometimes = st.snapshot()
		return rep, &Error{TestName: outerName, Failures: []Failure{fail}}
	}

	if !cfg.hasStallTimeout {
		if rawStall := os.Getenv(StallEnvVar); rawStall != "" {
			if rawStall == "0" || rawStall == "0s" {
				cfg.stallTimeout = 0
			} else {
				d, err := time.ParseDuration(rawStall)
				if err != nil {
					fail := Failure{
						Kind:    FailureStall,
						Message: fmt.Sprintf("invalid %s=%q: %v", StallEnvVar, rawStall, err),
						File:    entryFrame.File,
						Line:    entryFrame.Line,
					}
					rep.Sometimes = st.snapshot()
					return rep, &Error{TestName: outerName, Failures: []Failure{fail}}
				}
				cfg.stallTimeout = d
			}
		} else if cfg.realTime {
			cfg.stallTimeout = 0
		}
	}

	isReplay, targetPlan, replayErr := resolveReplayPlan(&cfg)
	rep.Replay = isReplay
	if replayErr != nil {
		fail := Failure{
			Kind:    FailureReplay,
			Message: replayErr.Error(),
			File:    entryFrame.File,
			Line:    entryFrame.Line,
		}
		rep.Sometimes = st.snapshot()
		return rep, &Error{TestName: outerName, Failures: []Failure{fail}}
	}

	var wd *watchdog
	if cfg.stallTimeout > 0 {
		wd = newWatchdog(cfg.stallTimeout, cfg.onStall)
		defer wd.stop()
	}

	hostGuard := &hostStateGuard{outerT: t}
	if t == nil {
		defer hostGuard.cleanup()
	}
	var failures []Failure

	if isReplay {
		res := executeIteration(t, outerName, fn, 0, targetPlan, nil, true, &cfg, st, wd, hostGuard)
		rep.Runs = 1
		if !targetPlan.IsBaseline() {
			rep.FaultPlans = 1
		}
		if res.skipped {
			rep.SkippedRuns = 1
			rep.skipReason = res.skipReason
		}
		failures = append(failures, res.failures...)

		if len(failures) == 0 && !res.skipped {
			if len(res.unfired) > 0 {
				failures = append(failures, Failure{
					Kind:         FailureReplay,
					RunIndex:     0,
					Plan:         targetPlan,
					Message:      fmt.Sprintf("%d of %d scheduled replay steps never fired", len(res.unfired), targetPlan.Len()),
					File:         entryFrame.File,
					Line:         entryFrame.Line,
					Injected:     res.injected,
					Trace:        res.trace,
					Logs:         res.logs,
					UnfiredSteps: res.unfired,
				})
			} else {
				st.commit(res.stagedTrue)
			}
		}

		if len(failures) == 0 && !res.skipped && cfg.assertSometimes {
			if unreached := st.unreached(); len(unreached) > 0 {
				failures = append(failures, Failure{
					Kind:               FailureSometimes,
					RunIndex:           0,
					Plan:               targetPlan,
					UnreachedSometimes: unreached,
				})
			}
		}

		rep.Sometimes = st.snapshot()
		if len(failures) > 0 {
			return rep, &Error{TestName: outerName, TotalRuns: rep.Runs, Failures: failures}
		}
		return rep, nil
	}

	if cfg.exploreMode == exploreChooser {
		res := executeIteration(t, outerName, fn, 0, Plan{}, cfg.chooser, false, &cfg, st, wd, hostGuard)
		rep.Runs = 1
		if !res.plan.IsBaseline() {
			rep.FaultPlans = 1
		}
		if res.perSiteCapped {
			rep.PerSiteCapped = true
		}
		if res.skipped {
			rep.SkippedRuns = 1
			rep.skipReason = res.skipReason
		}
		iterFailures := res.failures
		if cfg.shrink && !res.unrecoveredStall && len(iterFailures) > 0 && iterFailures[0].Plan.Len() > 1 && isShrinkableKind(iterFailures[0].Kind) {
			iterFailures, _ = shrinkFailure(t, outerName, fn, &cfg, wd, hostGuard, iterFailures)
		}
		failures = append(failures, iterFailures...)
		if len(failures) == 0 && !res.skipped {
			st.commit(res.stagedTrue)
		}
		if len(failures) == 0 && !res.skipped && cfg.assertSometimes {
			if unreached := st.unreached(); len(unreached) > 0 {
				failures = append(failures, Failure{
					Kind:               FailureSometimes,
					RunIndex:           0,
					Plan:               res.plan,
					UnreachedSometimes: unreached,
				})
			}
		}
		rep.Sometimes = st.snapshot()
		if len(failures) > 0 {
			return rep, &Error{TestName: outerName, TotalRuns: rep.Runs, Failures: failures}
		}
		return rep, nil
	}

	newStrat := cfg.newStrategy
	if newStrat == nil {
		newStrat = NewBFSStrategy
	}
	strat := newStrat(SearchConfig{
		MaxFaults:  cfg.maxFaults,
		MaxPerSite: cfg.maxPerSite,
		MaxPlans:   cfg.maxPlans,
	})
	if strat == nil {
		panic("explore: WithStrategy factory returned nil Strategy")
	}
	var sawBaseline bool
	var baselineFaultPoints uint64
	var baselineSkipped bool
	var nonSkippedRuns int
	var totalFaultPoints uint64
	executedNonBaseline := 0
	failedPlans := 0

	for {
		attempt, ok := strat.Next()
		if !ok {
			break
		}
		isNonBaseline := attempt.Chooser != nil || !attempt.Plan.IsBaseline() || sawBaseline
		if isNonBaseline && cfg.maxPlans > 0 && executedNonBaseline >= cfg.maxPlans {
			rep.Truncated = true
			break
		}
		if isNonBaseline {
			executedNonBaseline++
		}

		runIdx := rep.Runs
		res := executeIteration(t, outerName, fn, runIdx, attempt.Plan, attempt.Chooser, false, &cfg, st, wd, hostGuard)
		rep.Runs++
		if !res.plan.IsBaseline() {
			rep.FaultPlans++
		}
		if !sawBaseline && attempt.Chooser == nil && attempt.Plan.IsBaseline() {
			sawBaseline = true
			baselineFaultPoints = res.faultPoints
			baselineSkipped = res.skipped
		}
		if !res.skipped {
			nonSkippedRuns++
			totalFaultPoints += res.faultPoints
		}
		if res.perSiteCapped {
			rep.PerSiteCapped = true
		}

		if res.skipped {
			rep.SkippedRuns++
			if res.skipReason != "" {
				rep.skipReason = res.skipReason
			}
		}

		var goals []string
		if !res.skipped && len(res.failures) == 0 && res.allTargetsFired {
			st.commit(res.stagedTrue)
			goals = reachedGoals(res.stagedTrue)
		}

		strat.Observe(Outcome{
			RunIndex:         runIdx,
			Plan:             res.plan,
			Skipped:          res.skipped,
			Failed:           len(res.failures) > 0,
			Failures:         slices.Clone(res.failures),
			UnrecoveredStall: res.unrecoveredStall,
			AllTargetsFired:  res.allTargetsFired,
			FaultPoints:      res.faultPoints,
			PerSiteCapped:    res.perSiteCapped,
			Observed:         res.observed,
			Trace:            res.trace,
			ReachedGoals:     goals,
		})

		if res.skipped {
			continue
		}

		if len(res.failures) > 0 {
			failedPlans++
			iterFailures := res.failures
			shrinkStalled := false
			if cfg.shrink && !res.unrecoveredStall && iterFailures[0].Plan.Len() > 1 && isShrinkableKind(iterFailures[0].Kind) {
				iterFailures, shrinkStalled = shrinkFailure(t, outerName, fn, &cfg, wd, hostGuard, iterFailures)
			}
			failures = append(failures, iterFailures...)
			if res.unrecoveredStall || shrinkStalled || !cfg.keepGoing || (cfg.maxFailures > 0 && failedPlans >= cfg.maxFailures) {
				break
			}
			continue
		}
	}

	if dp, ok := strat.(interface{ DiscoveredPlans() int }); ok {
		rep.DiscoveredPlans = dp.DiscoveredPlans()
	}

	if len(failures) == 0 {
		allSkipped := rep.Runs > 0 && nonSkippedRuns == 0
		noFaultsBaseline := sawBaseline && !baselineSkipped && baselineFaultPoints == 0
		noFaultsCustom := !sawBaseline && nonSkippedRuns > 0 && totalFaultPoints == 0
		if (noFaultsBaseline || noFaultsCustom) && cfg.maxFaults > 0 && !cfg.allowNoFaults && rep.DiscoveredPlans == 0 && rep.FaultPlans == 0 {
			msg := "baseline run reached 0 fault sites while MaxFaults > 0 (attach explorer hooks or pass WithAllowNoFaults)"
			if !sawBaseline {
				msg = "strategy runs reached 0 fault sites while MaxFaults > 0 (attach explorer hooks or pass WithAllowNoFaults)"
			}
			failures = append(failures, Failure{
				Kind:    FailureNoFaults,
				Message: msg,
				File:    entryFrame.File,
				Line:    entryFrame.Line,
			})
		} else if !allSkipped {
			if unreached := st.unreached(); len(unreached) > 0 {
				var note string
				if rep.Truncated {
					if rep.DiscoveredPlans > 0 {
						note = fmt.Sprintf("exploration truncated by WithMaxPlans(%d) after %d discovered fault plans",
							cfg.maxPlans, rep.DiscoveredPlans)
					} else {
						note = fmt.Sprintf("exploration truncated by WithMaxPlans(%d) after %d executed runs",
							cfg.maxPlans, rep.Runs)
					}
				}
				failures = append(failures, Failure{
					Kind:               FailureSometimes,
					Message:            note,
					UnreachedSometimes: unreached,
				})
			}
		}
	}

	rep.Sometimes = st.snapshot()
	if len(failures) > 0 {
		return rep, &Error{TestName: outerName, TotalRuns: rep.Runs, Failures: failures}
	}
	return rep, nil
}

func resolveReplayPlan(cfg *config) (bool, Plan, error) {
	if cfg.hasReplay {
		return true, cfg.replayPlan, nil
	}
	raw := os.Getenv(ReplayEnvVar)
	if raw == "" {
		return false, Plan{}, nil
	}
	var p Plan
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return true, Plan{}, err
	}
	return true, p, nil
}

type sometimesTable struct {
	mu      lock.Mutex
	order   []string
	entries map[string]*SometimesStat
}

func newSometimesTable() *sometimesTable {
	return &sometimesTable{
		entries: make(map[string]*SometimesStat),
	}
}

func (s *sometimesTable) register(name, file string, line int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.entries[name]; !ok {
		s.order = append(s.order, name)
		s.entries[name] = &SometimesStat{
			Name: name,
			File: file,
			Line: line,
		}
	}
}

func (s *sometimesTable) recordEval(name, file string, line int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.entries[name]
	if !ok {
		s.order = append(s.order, name)
		ent = &SometimesStat{
			Name: name,
			File: file,
			Line: line,
		}
		s.entries[name] = ent
	}
	ent.EvalCount++
}

func (s *sometimesTable) commit(stagedTrue map[string]int) {
	if len(stagedTrue) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, count := range stagedTrue {
		if ent, ok := s.entries[name]; ok {
			ent.TrueCount += count
		}
	}
}

func (s *sometimesTable) unreached() []SometimesStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SometimesStat
	for _, name := range s.order {
		ent := s.entries[name]
		if ent.TrueCount == 0 {
			out = append(out, *ent)
		}
	}
	return out
}

func (s *sometimesTable) snapshot() map[string]SometimesStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]SometimesStat, len(s.entries))
	for name, ent := range s.entries {
		out[name] = *ent
	}
	return out
}

type embeddedTB interface {
	testing.TB
}

const parallelGuardProbeEnv = "__WIRETEST_EXPLORE_PARALLEL_GUARD__"

type hostStateGuard struct {
	mu           lock.Mutex
	outerT       testing.TB
	checkedOnce  bool
	artifactBase string
	usedRunDirs  map[int]int
}

func (g *hostStateGuard) ensureParallelAllowedLocked() {
	if g.checkedOnce {
		return
	}
	if g.outerT == nil {
		g.checkedOnce = true
		return
	}
	prev, had := os.LookupEnv(parallelGuardProbeEnv)
	g.outerT.Setenv(parallelGuardProbeEnv, prev)
	if !had {
		_ = os.Unsetenv(parallelGuardProbeEnv)
	}
	g.checkedOnce = true
}

func (g *hostStateGuard) cleanup() {
	g.mu.Lock()
	base := g.artifactBase
	g.artifactBase = ""
	g.mu.Unlock()
	if base != "" {
		if err := os.RemoveAll(base); err != nil {
			forceRemoveAll(base)
		}
	}
}
