package explore_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/internal/leaktest"
	"github.com/amikai/antlion/wiretest/explore"
)

func TestDynamicRetrySecondFaultAndBFSMinimality(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	var failLine int
	var executedPlans []explore.Plan

	runClient := func(x *explore.T) {
		var committed int
		var primarySeen, fallbackSeen bool

		act1 := x.RunOp("op:primary", func() {
			if !primarySeen {
				primarySeen = true
				committed++
			}
		})
		if act1 != explore.OpPass {
			act2 := x.RunOp("op:fallback", func() {
				if !primarySeen && !fallbackSeen {
					fallbackSeen = true
					committed++
				}
			})
			if act2 != explore.OpPass {
				_ = x.RunOp("op:primary", func() {
					if !primarySeen {
						primarySeen = true
						committed++
					}
				})
			}
		}

		if committed != 1 {
			failLine = callerLine(0) + 1
			x.Fatalf("committed count = %d, want 1", committed)
		}
	}

	rep, err := explore.Check(t, func(x *explore.T) {
		executedPlans = append(executedPlans, x.Plan())
		runClient(x)
	})
	if err == nil {
		t.Fatal("Check succeeded; want 2-fault duplicate-commit failure")
	}

	var expErr *explore.Error
	if !errors.As(err, &expErr) {
		t.Fatalf("err = %T (%v), want *explore.Error", err, err)
	}
	if len(expErr.Failures) != 1 {
		t.Fatalf("len(Failures) = %d, want 1", len(expErr.Failures))
	}
	f := expErr.Failures[0]
	if f.Kind != explore.FailureAssertion {
		t.Fatalf("Kind = %v, want FailureAssertion", f.Kind)
	}
	wantPlan := explore.MustPlan(
		explore.Step{Site: "op:primary", At: 1, Action: "fail-before"},
		explore.Step{Site: "op:fallback", At: 1, Action: "fail-after"},
	)
	if !f.Plan.Equal(wantPlan) {
		t.Fatalf("Plan = %s, want %s (executed: %v)", f.Plan, wantPlan, executedPlans)
	}
	if !strings.HasSuffix(f.File, "explore_test.go") || f.Line != failLine {
		t.Fatalf("failure loc = %s:%d, want explore_test.go:%d", f.File, f.Line, failLine)
	}
	if !strings.Contains(expErr.Error(), "WIRETEST_EXPLORE_REPLAY='"+wantPlan.String()+"'") {
		t.Fatalf("error output missing CLI replay:\n%s", expErr.Error())
	}
	wantGoReplay := `explore.Replay(t, explore.MustPlan(explore.Step{Site: "op:primary", At: 1, Action: "fail-before"}, explore.Step{Site: "op:fallback", At: 1, Action: "fail-after"}), fn)`
	if !strings.Contains(expErr.Error(), wantGoReplay) {
		t.Fatalf("error output missing Go struct replay %q:\n%s", wantGoReplay, expErr.Error())
	}

	for i := 1; i < len(executedPlans); i++ {
		if executedPlans[i].Len() < executedPlans[i-1].Len() {
			t.Fatalf("non-monotonic BFS fault count: %v", executedPlans)
		}
	}
	if rep.Runs != len(executedPlans) {
		t.Fatalf("rep.Runs = %d, want %d", rep.Runs, len(executedPlans))
	}

	t.Setenv(explore.ReplayEnvVar, wantPlan.String())
	replayRep, replayErr := explore.Check(t, func(x *explore.T) {
		if !x.IsReplay() {
			x.Fatal("IsReplay() = false during env replay")
		}
		runClient(x)
	})
	if replayErr == nil || replayRep.Runs != 1 || !replayRep.Replay {
		t.Fatalf("env replay = (runs=%d, replay=%v, err=%v), want 1 failing replay run",
			replayRep.Runs, replayRep.Replay, replayErr)
	}
}

func TestConcurrentPreFirstFaultRaceClosure(t *testing.T) {
	planA := explore.MustPlan(explore.Step{Site: "A", At: 1, Action: "fault"})
	_, err := explore.Check(t, func(x *explore.T) {
		var aFault, bFault bool
		if x.Plan().Equal(planA) {
			bFault = x.Fault("B")
			aFault = x.Fault("A")
		} else {
			aFault = x.Fault("A")
			bFault = x.Fault("B")
		}
		if aFault && bFault {
			x.Fatal("caught concurrent t=0 double fault")
		}
	})
	var expErr *explore.Error
	if !errors.As(err, &expErr) {
		t.Fatalf("err = %v, want *explore.Error catching concurrent 2-fault pair", err)
	}
	steps := expErr.Failures[0].Plan.Steps()
	if len(steps) != 2 {
		t.Fatalf("Plan = %q, want 2-fault plan", expErr.Failures[0].Plan.String())
	}
}

func TestBeginOpFailBeforeAndFailAfter(t *testing.T) {
	var seenPlans []string
	rep := explore.Run(t, func(x *explore.T) {
		seenPlans = append(seenPlans, x.Plan().String())
		recBefore := x.Goal("recovered-before")
		recAfter := x.Goal("recovered-after")

		state := 0
		attempt := func() bool {
			op := x.BeginOp("op:set")
			if op.FailBefore() {
				return false
			}
			state++
			if op.FailAfter() {
				return false
			}
			return true
		}

		if !attempt() {
			if state == 0 {
				recBefore.Reach()
			} else {
				recAfter.Reach()
			}
			state = 0
			_ = attempt()
		}
	}, explore.WithMaxFaults(1))

	for _, want := range []explore.Plan{
		{},
		explore.MustPlan(explore.Step{Site: "op:set", At: 1, Action: "fail-before"}),
		explore.MustPlan(explore.Step{Site: "op:set", At: 1, Action: "fail-after"}),
	} {
		if !slices.Contains(seenPlans, want.String()) {
			t.Fatalf("seenPlans %v missing %s", seenPlans, want)
		}
	}
	if rep.Sometimes["recovered-before"].TrueCount == 0 || rep.Sometimes["recovered-after"].TrueCount == 0 {
		t.Fatalf("Sometimes stats = %+v, want both goals satisfied", rep.Sometimes)
	}
}

func TestSometimesAndGoalSemantics(t *testing.T) {
	var regLine int
	_, err := explore.Check(t, func(x *explore.T) {
		_ = x.Fault("pkt")
		regLine = callerLine(0) + 1
		x.Sometimes("never-hit", false)
	})
	var expErr *explore.Error
	if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureSometimes {
		t.Fatalf("unreached Sometimes err = %v, want FailureSometimes", err)
	}
	st := expErr.Failures[0].UnreachedSometimes
	if len(st) != 1 || st[0].Name != "never-hit" || st[0].Line != regLine {
		t.Fatalf("UnreachedSometimes = %+v, want line %d", st, regLine)
	}

	repFailOrSkip, err := explore.Check(t, func(x *explore.T) {
		g := x.Goal("only-hit-on-failed-or-skipped-runs")
		act := x.Point("step", "skip-me", "fail-me")
		switch act {
		case "skip-me":
			g.Reach()
			x.Skip("skipping after Reach")
		case "fail-me":
			g.Reach()
			x.Fatal("failing after Reach")
		}
	}, explore.WithKeepGoing(10))
	if !errors.As(err, &expErr) {
		t.Fatalf("err = %v, want *explore.Error", err)
	}
	if repFailOrSkip.Sometimes["only-hit-on-failed-or-skipped-runs"].TrueCount != 0 {
		t.Fatalf("TrueCount = %d, want 0 when only failed or skipped runs reached goal",
			repFailOrSkip.Sometimes["only-hit-on-failed-or-skipped-runs"].TrueCount)
	}
	rep, errSkipOnly := explore.Check(t, func(x *explore.T) {
		g := x.Goal("only-on-skip")
		if x.Fault("step") {
			g.Reach()
			x.SkipNow()
		}
	})
	if !errors.As(errSkipOnly, &expErr) || expErr.Failures[0].Kind != explore.FailureSometimes {
		t.Fatalf("skip-only Goal err = %v, want FailureSometimes", errSkipOnly)
	}
	if rep.Sometimes["only-on-skip"].TrueCount != 0 {
		t.Fatalf("TrueCount = %d, want 0 when only skipped run reached goal", rep.Sometimes["only-on-skip"].TrueCount)
	}

	explore.Replay(t, explore.Plan{}, func(x *explore.T) {
		_ = x.Fault("step")
		x.Sometimes("fault-recovery-branch", false)
	})

	_, errReplayAssert := explore.Check(t, func(x *explore.T) {
		_ = x.Fault("step")
		x.Sometimes("fault-recovery-branch", false)
	}, explore.WithReplay(explore.Plan{}), explore.WithAssertSometimes())
	if !errors.As(errReplayAssert, &expErr) || expErr.Failures[0].Kind != explore.FailureSometimes {
		t.Fatalf("WithAssertSometimes err = %v, want FailureSometimes", errReplayAssert)
	}
}

func TestReplayFailuresAndHelperCallerLocation(t *testing.T) {
	_, err := explore.Check(t, func(x *explore.T) {
		_ = x.Fault("op:connect")
	}, explore.WithReplay(explore.MustPlan(explore.Step{Site: "op:connect", At: 99, Action: "fault"})))
	var expErr *explore.Error
	if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureReplay {
		t.Fatalf("unfired replay err = %v, want FailureReplay", err)
	}
	if len(expErr.Failures[0].UnfiredSteps) != 1 || expErr.Failures[0].UnfiredSteps[0].At != 99 {
		t.Fatalf("UnfiredSteps = %+v, want op:connect@99=fault", expErr.Failures[0].UnfiredSteps)
	}

	_, err = explore.Check(t, func(x *explore.T) {
		_ = x.Op("op:write", explore.ReadOnly())
	}, explore.WithReplay(explore.MustPlan(explore.Step{Site: "op:write", At: 1, Action: "fail-after"})))
	if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureReplay {
		t.Fatalf("unknown action err = %v, want FailureReplay", err)
	}
	if !strings.Contains(expErr.Error(), "valid actions: fail-before") {
		t.Fatalf("unknown action message missing valid actions:\n%s", expErr.Error())
	}

	assertHelper := func(x *explore.T) {
		x.Helper()
		x.Errorf("boom from helper")
	}
	var wantLine int
	_, err = explore.Check(t, func(x *explore.T) {
		if x.Fault("trigger") {
			wantLine = callerLine(0) + 1
			assertHelper(x)
		}
	})
	if !errors.As(err, &expErr) || expErr.Failures[0].Line != wantLine {
		t.Fatalf("helper line = %d, want %d\n%v", expErr.Failures[0].Line, wantLine, err)
	}

	_, err = explore.Check(t, func(x *explore.T) {})
	if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureNoFaults {
		t.Fatalf("zero-faults err = %v, want FailureNoFaults", err)
	}
	explore.Run(t, func(x *explore.T) {}, explore.WithAllowNoFaults())

	var cleanupOrder []int
	rep := explore.Run(t, func(x *explore.T) {
		cleanupOrder = nil
		x.Cleanup(func() { cleanupOrder = append(cleanupOrder, 1) })
		x.Cleanup(func() { cleanupOrder = append(cleanupOrder, 2) })
		for range 10 {
			_ = x.Fault("poll")
		}
		time.Sleep(5 * time.Minute)
	}, explore.WithMaxFaults(1), explore.WithMaxPerSite(2))

	if rep.FaultPlans != 2 {
		t.Fatalf("FaultPlans with MaxPerSite(2) = %d, want 2", rep.FaultPlans)
	}
	if !slices.Equal(cleanupOrder, []int{2, 1}) {
		t.Fatalf("cleanupOrder = %v, want LIFO [2 1]", cleanupOrder)
	}
}

func TestPanicIsolationMaxPlansRealTimeAndTBMethods(t *testing.T) {
	_, err := explore.Check(t, func(x *explore.T) {
		x.Logf("starting plan %s", x.Plan())
		if x.Fault("boom") {
			panic("injected boom")
		}
	})
	var expErr *explore.Error
	if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailurePanic {
		t.Fatalf("panic err = %v, want FailurePanic", err)
	}
	wantBoomPlan := explore.MustPlan(explore.Step{Site: "boom", At: 1, Action: "fault"}).String()
	if !strings.Contains(expErr.Error(), "injected boom") || !strings.Contains(expErr.Error(), "starting plan "+wantBoomPlan) {
		t.Fatalf("panic Error() missing panic text or buffered log:\n%s", expErr.Error())
	}

	rep := explore.Run(t, func(x *explore.T) {
		_ = x.Point("step", "a", "b", "c")
	}, explore.WithMaxFaults(1), explore.WithMaxPlans(2))
	if rep.FaultPlans != 2 || rep.Runs != 3 || !rep.Truncated || rep.DiscoveredPlans != 3 {
		t.Fatalf("WithMaxPlans(2) report = %+v, want Runs=3 FaultPlans=2 DiscoveredPlans=3 Truncated=true", rep)
	}

	t.Setenv(explore.ReplayEnvVar, "bad-env-token-overridden-by-Replay")
	const envKey = "WIRETEST_EXPLORE_ITER_TMP_ENV"
	var ctxErrInCleanup error
	var dirPath string

	explore.Replay(t, explore.MustPlan(explore.Step{Site: "rt", At: 1, Action: "fault"}), func(x *explore.T) {
		x.Heartbeat()
		dirPath = x.TempDir()
		x.Setenv(envKey, "active")
		if got := os.Getenv(envKey); got != "active" {
			x.Fatalf("Getenv = %q, want active", got)
		}
		ctx := x.Context()
		x.Cleanup(func() {
			ctxErrInCleanup = ctx.Err()
		})
		if !x.Fault("rt") {
			x.Fatal("expected rt@1=fault during Replay")
		}
	}, explore.WithRealTime())

	if ctxErrInCleanup == nil {
		t.Fatal("expected x.Context() canceled before Cleanup runs")
	}
	if _, ok := os.LookupEnv(envKey); ok {
		t.Fatalf("Setenv(%q) leaked after iteration finished", envKey)
	}
	if _, statErr := os.Stat(dirPath); !os.IsNotExist(statErr) {
		t.Fatalf("TempDir %q still exists after iteration: %v", dirPath, statErr)
	}
}

func TestPlannerPreFirstTracksActionAndUnfiredPlansDoNotCommitSometimes(t *testing.T) {
	t.Run("begin_op_fail_before_does_not_pair_unreachable_fail_after", func(t *testing.T) {
		var executedPlans []string
		explore.Run(t, func(x *explore.T) {
			executedPlans = append(executedPlans, x.Plan().String())
			op := x.BeginOp("op")
			if !op.FailBefore() && !x.Fault("transport") {
				_ = op.FailAfter()
			}
		}, explore.WithMaxFaults(2))

		bad1 := explore.MustPlan(
			explore.Step{Site: "transport", At: 1, Action: "fault"},
			explore.Step{Site: "op", At: 1, Action: "fail-after"},
		).String()
		bad2 := explore.MustPlan(
			explore.Step{Site: "op", At: 1, Action: "fail-after"},
			explore.Step{Site: "transport", At: 1, Action: "fault"},
		).String()
		if slices.Contains(executedPlans, bad1) || slices.Contains(executedPlans, bad2) {
			t.Fatalf("planner enqueued unreachable 2-fault plan in %v", executedPlans)
		}
	})

	t.Run("unfired_replay_does_not_commit_sometimes", func(t *testing.T) {
		rep, err := explore.Check(t, func(x *explore.T) {
			x.Sometimes("reached-on-unfired-replay", true)
			_ = x.Fault("step")
		}, explore.WithReplay(explore.MustPlan(explore.Step{Site: "step", At: 99, Action: "fault"})))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureReplay {
			t.Fatalf("err = %v, want FailureReplay", err)
		}
		if got := rep.Sometimes["reached-on-unfired-replay"].TrueCount; got != 0 {
			t.Fatalf("TrueCount = %d, want 0 when replay step never fired", got)
		}
	})

	t.Run("partially_fired_explore_plan_does_not_commit_sometimes", func(t *testing.T) {
		planA := explore.MustPlan(explore.Step{Site: "A", At: 1, Action: "fault"})
		rep, err := explore.Check(t, func(x *explore.T) {
			plan := x.Plan()
			if plan.Equal(planA) {
				_ = x.Fault("B")
				_ = x.Fault("A")
			} else {
				if !x.Fault("A") {
					_ = x.Fault("B")
				}
			}
			x.Sometimes("only-on-partially-fired-plan", plan.Len() == 2 && x.InjectedFaults() < plan.Len())
		}, explore.WithMaxFaults(2))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureSometimes {
			t.Fatalf("err = %v, want FailureSometimes when goal only hit on partially-fired plan", err)
		}
		if got := rep.Sometimes["only-on-partially-fired-plan"].TrueCount; got != 0 {
			t.Fatalf("TrueCount = %d, want 0", got)
		}
	})
}

func TestSkippedBaselineEnforcesSometimesAndPropagatesOuterSkip(t *testing.T) {
	t.Run("all_skipped_explore_skips_instead_of_failure_sometimes", func(t *testing.T) {
		rep, err := explore.Check(t, func(x *explore.T) {
			_ = x.Goal("goal-in-scenario")
			if !x.Fault("write") {
				x.Skip("skip baseline")
			}
		})
		if err != nil {
			t.Fatalf("Check err = %v, want nil when all iterations skip", err)
		}
		if rep.Runs != 1 || rep.SkippedRuns != 1 {
			t.Fatalf("report = %+v, want Runs=1 SkippedRuns=1", rep)
		}

		var outerSkipped bool
		t.Run("outer_run_skip_with_goal", func(st *testing.T) {
			defer func() { outerSkipped = st.Skipped() }()
			explore.Run(st, func(x *explore.T) {
				_ = x.Goal("never-reached-when-skipped")
				x.Skip("missing external tool")
			})
		})
		if !outerSkipped {
			t.Fatal("Run did not skip outer *testing.T when all iterations skipped with Goal")
		}
	})

	t.Run("skipped_replay_and_chooser_with_assert_sometimes_skip_cleanly", func(t *testing.T) {
		rep, err := explore.Check(t, func(x *explore.T) {
			_ = x.Goal("replay-goal")
			x.Skip("skip replay")
		}, explore.WithReplay(explore.Plan{}), explore.WithAssertSometimes())
		if err != nil {
			t.Fatalf("Replay Check err = %v, want nil on skipped run", err)
		}
		if rep.Runs != 1 || rep.SkippedRuns != 1 {
			t.Fatalf("replay report = %+v, want Runs=1 SkippedRuns=1", rep)
		}

		var replayOuterSkipped bool
		t.Run("outer_replay_skip_with_assert_sometimes", func(st *testing.T) {
			defer func() { replayOuterSkipped = st.Skipped() }()
			explore.Replay(st, explore.Plan{}, func(x *explore.T) {
				_ = x.Goal("replay-goal")
				x.Skip("missing external tool")
			}, explore.WithAssertSometimes())
		})
		if !replayOuterSkipped {
			t.Fatal("Replay did not skip outer *testing.T when skipped with WithAssertSometimes")
		}

		repCh, errCh := explore.Check(t, func(x *explore.T) {
			_ = x.Goal("chooser-goal")
			x.Skip("skip chooser")
		}, explore.WithChooser(func(explore.ChoicePoint) string { return "" }),
			explore.WithAssertSometimes())
		if errCh != nil {
			t.Fatalf("Chooser Check err = %v, want nil on skipped run", errCh)
		}
		if repCh.Runs != 1 || repCh.SkippedRuns != 1 {
			t.Fatalf("chooser report = %+v, want Runs=1 SkippedRuns=1", repCh)
		}

		var chooserOuterSkipped bool
		t.Run("outer_chooser_skip_with_assert_sometimes", func(st *testing.T) {
			defer func() { chooserOuterSkipped = st.Skipped() }()
			explore.Run(st, func(x *explore.T) {
				_ = x.Goal("chooser-goal")
				x.Skip("missing external tool")
			}, explore.WithChooser(func(explore.ChoicePoint) string { return "" }),
				explore.WithAssertSometimes())
		})
		if !chooserOuterSkipped {
			t.Fatal("Run(WithChooser) did not skip outer *testing.T when skipped with WithAssertSometimes")
		}
	})

	t.Run("all_skipped_explore_and_replay_mark_outer_test_skipped", func(t *testing.T) {
		var exploreOuterSkipped bool
		t.Run("outer_explore_skip", func(st *testing.T) {
			defer func() {
				exploreOuterSkipped = st.Skipped()
			}()
			explore.Run(st, func(x *explore.T) {
				x.Skip("missing external tool")
			})
		})
		if !exploreOuterSkipped {
			t.Fatal("Run did not mark outer *testing.T skipped when all runs skipped")
		}

		var replayOuterSkipped bool
		t.Run("outer_replay_skip", func(st *testing.T) {
			defer func() {
				replayOuterSkipped = st.Skipped()
			}()
			explore.Replay(st, explore.Plan{}, func(x *explore.T) {
				x.Skip("missing external tool")
			})
		})
		if !replayOuterSkipped {
			t.Fatal("Replay did not mark outer *testing.T skipped when replay run skipped")
		}
	})
}

func TestReplayCommandEscapesRegexSegmentsAndShellQuotes(t *testing.T) {
	t.Run("v[1]+(a'b)", func(st *testing.T) {
		_, err := explore.Check(st, func(x *explore.T) {
			if x.Fault("op'quote") {
				x.Fatal("boom")
			}
		})
		var expErr *explore.Error
		if !errors.As(err, &expErr) {
			st.Fatalf("err = %v, want *explore.Error", err)
		}
		wantCLI := `WIRETEST_EXPLORE_REPLAY='[{"site":"op'\''quote","at":1,"action":"fault"}]' go test -v -run '^TestReplayCommandEscapesRegexSegmentsAndShellQuotes$/^v\[1\]\+\(a'\''b\)$'`
		if !strings.Contains(expErr.Error(), wantCLI) {
			st.Fatalf("Error() missing properly escaped CLI replay:\nwant: %s\ngot:\n%s", wantCLI, expErr.Error())
		}
	})
}

func TestSetenvAndChdirEnforceParallelGuardsAndRestorePerIteration(t *testing.T) {
	const envKey = "WIRETEST_EXPLORE_PARALLEL_GUARD_ENV"
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	targetDir := t.TempDir()

	t.Run("sequential_restores_env_and_cwd_between_runs_and_denies_later_parallel", func(st *testing.T) {
		var seenEnv []string
		var seenWD []string

		explore.Run(st, func(x *explore.T) {
			_, hasEnv := os.LookupEnv(envKey)
			if hasEnv {
				x.Fatalf("env %s leaked from prior iteration", envKey)
			}
			wd, wdErr := os.Getwd()
			if wdErr != nil {
				x.Fatalf("Getwd: %v", wdErr)
			}
			seenWD = append(seenWD, wd)
			seenEnv = append(seenEnv, os.Getenv(envKey))

			if x.Fault("mutate-host") {
				x.Setenv(envKey, "mutated")
				x.Chdir(x.TempDir())
			}
			_ = x.Fault("after")
		}, explore.WithMaxFaults(1))

		if len(seenWD) < 3 {
			st.Fatalf("expected >= 3 iterations, got %d", len(seenWD))
		}
		for i, wd := range seenWD {
			if wd != origWD {
				st.Fatalf("run %d started in wd %q, want %q", i, wd, origWD)
			}
			if seenEnv[i] != "" {
				st.Fatalf("run %d saw env %q, want empty", i, seenEnv[i])
			}
		}

		var parallelPanic any
		func() {
			defer func() {
				parallelPanic = recover()
			}()
			st.Parallel()
		}()
		if parallelPanic == nil || !strings.Contains(parallelPanicString(parallelPanic), "can not use t.Parallel") {
			st.Fatalf("st.Parallel() after x.Setenv/x.Chdir panic = %v, want parallel conflict panic", parallelPanic)
		}
	})

	t.Run("parallel_test_rejects_setenv_and_chdir_without_mutating_process_state", func(pt *testing.T) {
		pt.Parallel()

		_, setenvErr := explore.Check(pt, func(x *explore.T) {
			x.Setenv(envKey, "illegal-parallel-value")
			if got := os.Getenv(envKey); got == "illegal-parallel-value" {
				x.Error("os.Setenv executed inside parallel test")
			}
		}, explore.WithAllowNoFaults())

		var expErr *explore.Error
		if !errors.As(setenvErr, &expErr) || expErr.Failures[0].Kind != explore.FailurePanic ||
			!strings.Contains(expErr.Error(), "can not use t.Parallel") {
			pt.Fatalf("parallel x.Setenv err = %v, want FailurePanic with parallel conflict", setenvErr)
		}
		if _, ok := os.LookupEnv(envKey); ok {
			pt.Fatalf("env %s was set in parallel test", envKey)
		}

		_, chdirErr := explore.Check(pt, func(x *explore.T) {
			x.Chdir(targetDir)
		}, explore.WithAllowNoFaults())

		if !errors.As(chdirErr, &expErr) || expErr.Failures[0].Kind != explore.FailurePanic ||
			!strings.Contains(expErr.Error(), "can not use t.Parallel") {
			pt.Fatalf("parallel x.Chdir err = %v, want FailurePanic with parallel conflict", chdirErr)
		}
		if wd, wdErr := os.Getwd(); wdErr != nil || wd != origWD {
			pt.Fatalf("cwd after parallel x.Chdir = (%q, %v), want %q", wd, wdErr, origWD)
		}
	})
}

func parallelPanicString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestWithKeepGoingCountsFailedPlansSeparatelyFromAssertions(t *testing.T) {
	rep, err := explore.Check(t, func(x *explore.T) {
		switch x.Point("step", "fail-1", "fail-2", "fail-3") {
		case "fail-1":
			x.Error("first assertion in plan 1")
			x.Error("second assertion in plan 1")
		case "fail-2":
			x.Error("assertion in plan 2")
		case "fail-3":
			x.Error("assertion in plan 3")
		}
	}, explore.WithMaxFaults(1), explore.WithKeepGoing(2))

	var expErr *explore.Error
	if !errors.As(err, &expErr) {
		t.Fatalf("err = %v, want *explore.Error", err)
	}
	if rep.FaultPlans != 2 {
		t.Fatalf("FaultPlans = %d, want 2 failing plans executed under WithKeepGoing(2)", rep.FaultPlans)
	}
	if len(expErr.Failures) != 3 {
		t.Fatalf("len(Failures) = %d, want 3 assertion records across 2 failing plans", len(expErr.Failures))
	}
	mustPanic(t, "WithKeepGoing negative", func() {
		explore.WithKeepGoing(-1)
	})
}

func TestWithOpActionsRestrictsExploredModes(t *testing.T) {
	var seen []explore.OpAction
	rep := explore.Run(t, func(x *explore.T) {
		seen = append(seen, x.Op("op:write", explore.WithOpActions(explore.OpFailAfter)))
	}, explore.WithMaxFaults(1))
	if rep.Runs != 2 || rep.FaultPlans != 1 {
		t.Fatalf("report = %+v, want Runs=2 FaultPlans=1", rep)
	}
	if !slices.Equal(seen, []explore.OpAction{explore.OpPass, explore.OpFailAfter}) {
		t.Fatalf("seen = %v, want [pass fail-after]", seen)
	}
	if explore.OpPass.String() != "pass" || explore.OpFailBefore.String() != "fail-before" || explore.OpFailAfter.String() != "fail-after" {
		t.Fatal("unexpected OpAction.String() output")
	}
}

func TestHostStateGuardInvalidCallsConcurrencyFDCountAndArtifactDir(t *testing.T) {
	t.Run("invalid_setenv_records_assertion_without_failing_outer_t", func(st *testing.T) {
		_, err := explore.Check(st, func(x *explore.T) {
			x.Setenv("BAD=KEY", "1")
		}, explore.WithAllowNoFaults())

		var expErr *explore.Error
		if st.Failed() || !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureAssertion {
			st.Fatalf("st.Failed()=%v, err=%v; want st.Failed()=false and FailureAssertion", st.Failed(), err)
		}
	})

	t.Run("invalid_chdir_records_assertion_without_failing_outer_t", func(st *testing.T) {
		missing := filepath.Join(st.TempDir(), "nonexistent-dir")
		_, err := explore.Check(st, func(x *explore.T) {
			x.Chdir(missing)
		}, explore.WithAllowNoFaults())

		var expErr *explore.Error
		if st.Failed() || !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureAssertion {
			st.Fatalf("st.Failed()=%v, err=%v; want st.Failed()=false and FailureAssertion", st.Failed(), err)
		}
	})

	t.Run("concurrent_setenv_and_chdir_within_iteration_run_race_free", func(st *testing.T) {
		const (
			keyA = "WIRETEST_EXPLORE_CONC_ENV_A"
			keyB = "WIRETEST_EXPLORE_CONC_ENV_B"
		)
		origWD, err := os.Getwd()
		if err != nil {
			st.Fatalf("Getwd: %v", err)
		}

		explore.Run(st, func(x *explore.T) {
			d1 := x.TempDir()
			d2 := x.TempDir()
			var wg sync.WaitGroup
			wg.Add(4)
			go func() {
				defer wg.Done()
				x.Setenv(keyA, "alpha")
			}()
			go func() {
				defer wg.Done()
				x.Setenv(keyB, "beta")
			}()
			go func() {
				defer wg.Done()
				x.Chdir(d1)
			}()
			go func() {
				defer wg.Done()
				x.Chdir(d2)
			}()
			wg.Wait()
			_ = x.Fault("conc")
		}, explore.WithMaxFaults(1))

		if wd, wdErr := os.Getwd(); wdErr != nil || wd != origWD {
			st.Fatalf("cwd after concurrent Chdir = (%q, %v), want %q", wd, wdErr, origWD)
		}
		if _, ok := os.LookupEnv(keyA); ok {
			st.Fatalf("env %s leaked after Run", keyA)
		}
		if _, ok := os.LookupEnv(keyB); ok {
			st.Fatalf("env %s leaked after Run", keyB)
		}
	})

	t.Run("repeated_chdir_across_many_plans_does_not_leak_open_fds", func(st *testing.T) {
		fdDir := "/proc/self/fd"
		if _, err := os.ReadDir(fdDir); err != nil {
			fdDir = "/dev/fd"
			if _, err2 := os.ReadDir(fdDir); err2 != nil {
				st.Skip("no /proc/self/fd or /dev/fd on this platform")
			}
		}
		countOpenFDs := func() int {
			entries, rErr := os.ReadDir(fdDir)
			if rErr != nil {
				st.Fatalf("ReadDir(%s): %v", fdDir, rErr)
			}
			n := 0
			for _, e := range entries {
				if _, aErr := strconv.Atoi(e.Name()); aErr == nil {
					n++
				}
			}
			return n
		}

		explore.Replay(st, explore.Plan{}, func(x *explore.T) {
			x.Chdir(x.TempDir())
		})

		actions := make([]string, 32)
		for i := range actions {
			actions[i] = "a" + strconv.Itoa(i)
		}

		before := countOpenFDs()
		explore.Run(st, func(x *explore.T) {
			x.Chdir(x.TempDir())
			x.Chdir(x.TempDir())
			_ = x.Point("step", actions...)
		}, explore.WithMaxFaults(1))
		after := countOpenFDs()

		if after > before+4 {
			st.Fatalf("open FDs grew from %d to %d across 66 x.Chdir calls", before, after)
		}
	})

	t.Run("artifact_dir_is_distinct_per_iteration_under_real_time", func(st *testing.T) {
		seen := make(map[string]int)
		rep := explore.Run(st, func(x *explore.T) {
			d1 := x.ArtifactDir()
			d2 := x.ArtifactDir()
			if d1 == "" || d1 != d2 {
				x.Fatalf("ArtifactDir() = (%q, %q), want non-empty stable per-run path", d1, d2)
			}
			if err := os.WriteFile(filepath.Join(d1, "artifact.txt"), []byte(x.Name()), 0o644); err != nil {
				x.Fatalf("WriteFile in ArtifactDir: %v", err)
			}
			if prevRun, dup := seen[d1]; dup {
				x.Fatalf("run %d reused ArtifactDir %q from run %d", x.RunIndex(), d1, prevRun)
			}
			seen[d1] = x.RunIndex()
			_ = x.Point("rt-step", "one", "two")
		}, explore.WithRealTime(), explore.WithMaxFaults(1))

		if len(seen) != rep.Runs || rep.Runs != 3 {
			st.Fatalf("distinct ArtifactDirs = %d across %d runs, want 3", len(seen), rep.Runs)
		}
	})

	t.Run("separate_explorations_on_same_test_get_distinct_artifact_dirs", func(st *testing.T) {
		var dir1, dir1Again, dir2 string
		explore.Replay(st, explore.Plan{}, func(x *explore.T) {
			dir1 = x.ArtifactDir()
			dir1Again = x.ArtifactDir()
			if err := os.WriteFile(filepath.Join(dir1, "out.txt"), []byte("first"), 0o644); err != nil {
				x.Fatalf("WriteFile first: %v", err)
			}
		})
		explore.Replay(st, explore.Plan{}, func(x *explore.T) {
			dir2 = x.ArtifactDir()
			if err := os.WriteFile(filepath.Join(dir2, "out.txt"), []byte("second"), 0o644); err != nil {
				x.Fatalf("WriteFile second: %v", err)
			}
		})
		if dir1 == "" || dir1 != dir1Again {
			st.Fatalf("same-iteration ArtifactDir = (%q, %q), want stable non-empty path", dir1, dir1Again)
		}
		if dir1 == dir2 {
			st.Fatalf("separate Replay calls reused the same ArtifactDir %q", dir1)
		}
		got1, err := os.ReadFile(filepath.Join(dir1, "out.txt"))
		if err != nil || string(got1) != "first" {
			st.Fatalf("first artifact file = (%q, %v), want (\"first\", nil)", string(got1), err)
		}
		got2, err := os.ReadFile(filepath.Join(dir2, "out.txt"))
		if err != nil || string(got2) != "second" {
			st.Fatalf("second artifact file = (%q, %v), want (\"second\", nil)", string(got2), err)
		}
	})
}

func TestArtifactDirGoexitReleasesHostLockAndRecordsFailure(t *testing.T) {
	if os.Getenv("WIRETEST_EXPLORE_ARTIFACT_GOEXIT_HELPER") == "1" {
		artifactsRoot := os.Getenv("WIRETEST_EXPLORE_ARTIFACTS_ROOT")
		if err := os.Chmod(artifactsRoot, 0o555); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		defer func() { _ = os.Chmod(artifactsRoot, 0o755) }()

		_, err := explore.Check(t, func(x *explore.T) {
			_ = x.ArtifactDir()
		}, explore.WithStallTimeout(30*time.Millisecond), explore.WithAllowNoFaults())

		var expErr *explore.Error
		if errors.As(err, &expErr) && len(expErr.Failures) > 0 && expErr.Failures[0].Kind == explore.FailureAssertion {
			t.Log("CHECK_RECORDED_ASSERTION")
		} else {
			t.Logf("CHECK_UNEXPECTED_ERR=%v", err)
		}
		return
	}

	t.Run("default_artifacts_failure_does_not_fail_outer_t", func(st *testing.T) {
		missing := filepath.Join(st.TempDir(), "does-not-exist", "gotmpdir")
		_, err := explore.Check(st, func(x *explore.T) {
			x.Setenv("GOTMPDIR", missing)
			_ = x.ArtifactDir()
		}, explore.WithStallTimeout(30*time.Millisecond), explore.WithAllowNoFaults())

		var expErr *explore.Error
		if st.Failed() || !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailureAssertion {
			st.Fatalf("st.Failed()=%v, err=%v; want st.Failed()=false and FailureAssertion", st.Failed(), err)
		}
	})

	t.Run("artifacts_flag_goexit_releases_host_lock_and_records_assertion", func(st *testing.T) {
		if os.Geteuid() == 0 {
			st.Skip("root ignores read-only directory permissions")
		}
		outDir := st.TempDir()
		artifactsRoot := filepath.Join(outDir, "_artifacts")
		if err := os.MkdirAll(artifactsRoot, 0o755); err != nil {
			st.Fatalf("MkdirAll: %v", err)
		}
		defer func() { _ = os.Chmod(artifactsRoot, 0o755) }()

		ctx, cancel := context.WithTimeout(st.Context(), 3*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, os.Args[0],
			"-test.v",
			"-test.artifacts",
			"-test.outputdir="+outDir,
			"-test.run=^TestArtifactDirGoexitReleasesHostLockAndRecordsFailure$",
		)
		cmd.Env = append(os.Environ(),
			"WIRETEST_EXPLORE_ARTIFACT_GOEXIT_HELPER=1",
			"WIRETEST_EXPLORE_ARTIFACTS_ROOT="+artifactsRoot,
		)
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			st.Fatalf("subprocess timed out (hostGuard.mu deadlock):\n%s", string(out))
		}
		if !strings.Contains(string(out), "CHECK_RECORDED_ASSERTION") {
			st.Fatalf("subprocess did not record FailureAssertion (err=%v):\n%s", err, string(out))
		}
	})
}

func TestAbandonedStalledIterationCannotMutateProcessState(t *testing.T) {
	const envKey = "WIRETEST_EXPLORE_ABANDONED_LATE_ENV"
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	lateDir := t.TempDir()
	secondTmpDir := t.TempDir()
	unblock := make(chan struct{})
	cleanupDone := make(chan struct{})

	var secondRan bool
	var lateArtifactReturned bool

	rep, checkErr := explore.Check(t, func(x *explore.T) {
		switch x.Point("step", "stall-first", "unblock-second") {
		case "stall-first":
			_ = x.ArtifactDir()
			x.Cleanup(func() {
				defer close(cleanupDone)
				if x.ArtifactDir() != "" {
					lateArtifactReturned = true
				}
			})
			x.Cleanup(func() {
				x.Setenv(envKey, "late")
				x.Chdir(lateDir)
				_ = x.TempDir()
			})
			<-unblock
		case "unblock-second":
			secondRan = true
			x.Fatal("should not run after unrecovered stall")
		}
	}, explore.WithMaxFaults(1), explore.WithKeepGoing(2), explore.WithStallTimeout(30*time.Millisecond))

	t.Setenv("TMPDIR", secondTmpDir)
	close(unblock)
	<-cleanupDone

	var expErr *explore.Error
	if !errors.As(checkErr, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureStall {
		t.Fatalf("checkErr = %v, want 1 FailureStall", checkErr)
	}
	if secondRan || rep.Runs != 2 {
		t.Fatalf("secondRan=%v rep.Runs=%d, want WithKeepGoing to stop after unrecovered stall", secondRan, rep.Runs)
	}
	if afterEnv, ok := os.LookupEnv(envKey); ok {
		t.Fatalf("caller after Check observed late env %q, want unset", afterEnv)
	}
	if afterWD, wdErr := os.Getwd(); wdErr != nil || afterWD != origWD {
		t.Fatalf("caller after Check observed cwd (%q, %v), want %q", afterWD, wdErr, origWD)
	}
	entries, rErr := os.ReadDir(secondTmpDir)
	if rErr != nil {
		t.Fatalf("ReadDir(%s): %v", secondTmpDir, rErr)
	}
	if len(entries) != 0 {
		t.Fatalf("retired iteration TempDir leaked %d entries into TMPDIR: %v", len(entries), entries)
	}
	if lateArtifactReturned {
		t.Fatal("retired iteration ArtifactDir returned cached path instead of exiting")
	}
}

func TestExploreTExplicitlyDefinesAllTestingTBMethods(t *testing.T) {
	tbType := reflect.TypeFor[testing.TB]()
	tType := reflect.TypeFor[*explore.T]()
	for i := range tbType.NumMethod() {
		m := tbType.Method(i)
		if !m.IsExported() {
			continue
		}
		got, ok := tType.MethodByName(m.Name)
		if !ok {
			t.Errorf("*explore.T missing testing.TB method %s", m.Name)
			continue
		}
		if got.Func.Pointer() == 0 {
			t.Errorf("*explore.T method %s has nil func pointer", m.Name)
		}
		fnName := runtime.FuncForPC(got.Func.Pointer()).Name()
		if !strings.Contains(fnName, "(*T)."+m.Name) {
			t.Errorf("*explore.T.%s is promoted (%s) instead of explicitly overridden on *explore.T", m.Name, fnName)
		}
	}
}

func TestNestedSynctestRealTimeWatchdogPerSiteCappedAndSkipReason(t *testing.T) {
	t.Run("rejects_nested_synctest_bubble", func(t *testing.T) {
		var checkErr error
		synctest.Test(t, func(st *testing.T) {
			_, checkErr = explore.Check(st, func(x *explore.T) {
				_ = x.Fault("step")
			})
		})
		var expErr *explore.Error
		if !errors.As(checkErr, &expErr) || len(expErr.Failures) == 0 || !strings.Contains(expErr.Failures[0].Message, "outside testing/synctest.Test") {
			t.Fatalf("nested synctest err = %v, want explicit outside-synctest error", checkErr)
		}
	})

	t.Run("per_site_capped_flag_set_when_max_per_site_omits_occurrences", func(t *testing.T) {
		rep := explore.Run(t, func(x *explore.T) {
			for range 4 {
				_ = x.Fault("loop")
			}
		}, explore.WithMaxFaults(1), explore.WithMaxPerSite(2))
		if !rep.PerSiteCapped {
			t.Fatalf("Report.PerSiteCapped = false, want true when 4 occurrences exceed MaxPerSite(2)")
		}
		if rep.FaultPlans != 2 {
			t.Fatalf("FaultPlans = %d, want 2", rep.FaultPlans)
		}
	})

	t.Run("with_real_time_disables_default_watchdog", func(t *testing.T) {
		rep := explore.Run(t, func(x *explore.T) {
			_ = x.Fault("rt")
			time.Sleep(5 * time.Millisecond)
		}, explore.WithRealTime(), explore.WithMaxFaults(1))
		if rep.Runs != 2 {
			t.Fatalf("Runs = %d, want 2", rep.Runs)
		}
	})

	t.Run("skip_reason_propagates_to_outer_t", func(t *testing.T) {
		if os.Getenv("WIRETEST_EXPLORE_SKIP_REASON_HELPER") == "1" {
			explore.Run(t, func(x *explore.T) {
				x.Skip("missing external tool")
			})
			return
		}
		cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestNestedSynctestRealTimeWatchdogPerSiteCappedAndSkipReason/skip_reason_propagates_to_outer_t$")
		cmd.Env = append(os.Environ(), "WIRETEST_EXPLORE_SKIP_REASON_HELPER=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("subprocess failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "missing external tool") {
			t.Fatalf("expected skip reason in output:\n%s", out)
		}
	})
}

func TestBoundedPassTraceRetention(t *testing.T) {
	t.Run("heap_retention_stays_bounded_during_iteration", func(st *testing.T) {
		const (
			warmupPasses     = 512
			measuredPasses   = 30_000
			maxRetainedBytes = 512 << 10
		)

		var beforeAlloc, afterAlloc uint64
		explore.Replay(st, explore.Plan{}, func(x *explore.T) {
			for range warmupPasses {
				_ = x.Fault("pass")
			}
			runtime.GC()
			runtime.GC()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)
			beforeAlloc = before.HeapAlloc

			for range measuredPasses {
				_ = x.Fault("pass")
			}
			runtime.GC()
			runtime.GC()
			var after runtime.MemStats
			runtime.ReadMemStats(&after)
			afterAlloc = after.HeapAlloc
		}, explore.WithRealTime())

		var retained uint64
		if afterAlloc > beforeAlloc {
			retained = afterAlloc - beforeAlloc
		}
		if retained > maxRetainedBytes {
			st.Fatalf("live heap grew by %d bytes across %d pass events (before=%d, after=%d), want <= %d bytes",
				retained, measuredPasses, beforeAlloc, afterAlloc, maxRetainedBytes)
		}
	})

	t.Run("trace_preserves_all_injected_and_last_256_passes", func(st *testing.T) {
		const passCap = 256

		cases := []struct {
			name     string
			total    int
			injected []int
		}{
			{
				name:  "empty",
				total: 0,
			},
			{
				name:  "passes_only_wrapped",
				total: passCap + 50,
			},
			{
				name:     "injected_only",
				total:    2,
				injected: []int{1, 2},
			},
			{
				name:     "below_cap_mixed",
				total:    12,
				injected: []int{1, 7},
			},
			{
				name:     "exact_cap_mixed",
				total:    passCap + 3,
				injected: []int{1, 130, passCap + 3},
			},
			{
				name:     "one_over_cap_evicts_first_pass",
				total:    passCap + 1 + 2,
				injected: []int{1, passCap + 3},
			},
			{
				name:     "high_throughput_10k_mixed",
				total:    10_300,
				injected: []int{1, 100, 10_100, 10_250, 10_300},
			},
		}

		for _, tc := range cases {
			st.Run(tc.name, func(t *testing.T) {
				var plan explore.Plan
				if len(tc.injected) > 0 {
					steps := make([]explore.Step, len(tc.injected))
					for i, at := range tc.injected {
						steps[i] = explore.Step{Site: "op", At: uint64(at), Action: "fault"}
					}
					plan = explore.MustPlan(steps...)
				}

				_, err := explore.Check(t, func(x *explore.T) {
					for range tc.total {
						_ = x.Fault("op")
					}
					x.Fatal("inspect trace")
				}, explore.WithReplay(plan), explore.WithRealTime())

				var expErr *explore.Error
				if !errors.As(err, &expErr) || len(expErr.Failures) != 1 {
					t.Fatalf("Check err = %v, want *explore.Error with 1 failure", err)
				}
				got := expErr.Failures[0].Trace

				injectedSet := make(map[int]bool, len(tc.injected))
				for _, at := range tc.injected {
					injectedSet[at] = true
				}
				var allPasses []int
				for at := 1; at <= tc.total; at++ {
					if !injectedSet[at] {
						allPasses = append(allPasses, at)
					}
				}
				keepPassFrom := 0
				if len(allPasses) > passCap {
					keepPassFrom = len(allPasses) - passCap
				}
				keptPasses := make(map[int]bool, len(allPasses)-keepPassFrom)
				for _, at := range allPasses[keepPassFrom:] {
					keptPasses[at] = true
				}

				type wantEvent struct {
					seq      int
					at       uint64
					injected bool
					action   string
				}
				var want []wantEvent
				for at := 1; at <= tc.total; at++ {
					if injectedSet[at] {
						want = append(want, wantEvent{seq: at, at: uint64(at), injected: true, action: "fault"})
					} else if keptPasses[at] {
						want = append(want, wantEvent{seq: at, at: uint64(at), injected: false, action: "pass"})
					}
				}

				if len(got) != len(want) {
					t.Fatalf("len(Trace) = %d, want %d", len(got), len(want))
				}
				for i, w := range want {
					ev := got[i]
					if ev.Seq != w.seq || ev.At != w.at || ev.Injected != w.injected || ev.Action != w.action {
						t.Fatalf("Trace[%d] = {Seq:%d At:%d Injected:%v Action:%q}, want %+v",
							i, ev.Seq, ev.At, ev.Injected, ev.Action, w)
					}
				}
			})
		}
	})
}

func TestBeginOpOptionsAndUnusedFaultPointAccounting(t *testing.T) {
	t.Run("read_only_restricts_exploration_and_rejects_fail_after_replay", func(t *testing.T) {
		var seen []string
		rep := explore.Run(t, func(x *explore.T) {
			seen = append(seen, x.Plan().String())
			op := x.BeginOp("op:read", explore.ReadOnly())
			if op.FailBefore() {
				return
			}
			if op.FailAfter() {
				x.Fatal("ReadOnly BeginOp must never inject FailAfter")
			}
		}, explore.WithMaxFaults(1))

		wantBefore := explore.MustPlan(explore.OpStep("op:read", 1, explore.OpFailBefore)).String()
		if rep.FaultPlans != 1 || !slices.Equal(seen, []string{"[]", wantBefore}) {
			t.Fatalf("seen=%v FaultPlans=%d, want [\"[]\" %s] and 1", seen, rep.FaultPlans, wantBefore)
		}

		// Replay targeting OpFailAfter must fail with FailureReplay whether FailBefore or only FailAfter is called.
		for _, callBefore := range []bool{true, false} {
			_, err := explore.Check(t, func(x *explore.T) {
				op := x.BeginOp("op:read", explore.ReadOnly())
				if callBefore && op.FailBefore() {
					return
				}
				_ = op.FailAfter()
			}, explore.WithReplay(explore.MustPlan(explore.OpStep("op:read", 1, explore.OpFailAfter))))
			var expErr *explore.Error
			if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureReplay {
				t.Fatalf("callBefore=%v: err = %v, want FailureReplay", callBefore, err)
			}
			if !strings.Contains(expErr.Error(), "valid actions: fail-before") {
				t.Fatalf("callBefore=%v: unexpected replay error:\n%s", callBefore, expErr.Error())
			}
		}
	})

	t.Run("with_op_actions_fail_after_only", func(t *testing.T) {
		var seen []string
		rep := explore.Run(t, func(x *explore.T) {
			seen = append(seen, x.Plan().String())
			op := x.BeginOp("op:commit", explore.WithOpActions(explore.OpFailAfter))
			if op.FailBefore() {
				x.Fatal("OpFailAfter-only BeginOp must never inject FailBefore")
			}
			_ = op.FailAfter()
		}, explore.WithMaxFaults(1))

		wantAfter := explore.MustPlan(explore.OpStep("op:commit", 1, explore.OpFailAfter)).String()
		if rep.FaultPlans != 1 || !slices.Equal(seen, []string{"[]", wantAfter}) {
			t.Fatalf("seen=%v FaultPlans=%d, want [\"[]\" %s] and 1", seen, rep.FaultPlans, wantAfter)
		}

		_, err := explore.Check(t, func(x *explore.T) {
			op := x.BeginOp("op:commit", explore.WithOpActions(explore.OpFailAfter))
			_ = op.FailBefore()
			_ = op.FailAfter()
		}, explore.WithReplay(explore.MustPlan(explore.OpStep("op:commit", 1, explore.OpFailBefore))))
		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureReplay {
			t.Fatalf("err = %v, want FailureReplay", err)
		}
		if !strings.Contains(expErr.Error(), "valid actions: fail-after") {
			t.Fatalf("unexpected replay error:\n%s", expErr.Error())
		}
	})

	t.Run("unused_begin_op_does_not_suppress_failure_no_faults", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			_ = x.BeginOp("op:unused")
		})
		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureNoFaults {
			t.Fatalf("unused BeginOp err = %v, want FailureNoFaults", err)
		}

		_, errRO := explore.Check(t, func(x *explore.T) {
			op := x.BeginOp("op:ro-unused", explore.ReadOnly())
			_ = op.FailAfter()
		})
		if !errors.As(errRO, &expErr) || expErr.Failures[0].Kind != explore.FailureNoFaults {
			t.Fatalf("ReadOnly BeginOp calling only FailAfter err = %v, want FailureNoFaults", errRO)
		}

		// Occurrence numbering stays consistent when an earlier BeginOp is unused.
		var seen []string
		rep := explore.Run(t, func(x *explore.T) {
			seen = append(seen, x.Plan().String())
			_ = x.BeginOp("op:seq")
			op2 := x.BeginOp("op:seq", explore.ReadOnly())
			_ = op2.FailBefore()
		}, explore.WithMaxFaults(1))
		want := explore.MustPlan(explore.OpStep("op:seq", 2, explore.OpFailBefore)).String()
		if rep.FaultPlans != 1 || !slices.Equal(seen, []string{"[]", want}) {
			t.Fatalf("seen=%v FaultPlans=%d, want [\"[]\" %s] and 1", seen, rep.FaultPlans, want)
		}
	})
}

func TestBareGoexitFailsIteration(t *testing.T) {
	t.Run("bare_goexit_in_scenario_body", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			runtime.Goexit()
		}, explore.WithAllowNoFaults())

		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureAssertion {
			t.Fatalf("bare Goexit err = %v, want FailureAssertion", err)
		}
		if !strings.Contains(expErr.Failures[0].Message, "runtime.Goexit") {
			t.Fatalf("unexpected failure message: %q", expErr.Failures[0].Message)
		}
	})

	t.Run("bare_goexit_in_cleanup", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			x.Cleanup(func() {
				runtime.Goexit()
			})
		}, explore.WithAllowNoFaults())

		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureAssertion {
			t.Fatalf("bare Goexit in Cleanup err = %v, want FailureAssertion", err)
		}
	})
}

func TestScenarioPanicPreservedAcrossCleanupSkipOrFatal(t *testing.T) {
	t.Run("cleanup_skip_now_does_not_mask_scenario_panic", func(t *testing.T) {
		rep, err := explore.Check(t, func(x *explore.T) {
			x.Cleanup(func() {
				x.SkipNow()
			})
			panic("scenario boom before skip cleanup")
		}, explore.WithMaxFaults(0))

		if rep.SkippedRuns != 0 {
			t.Fatalf("SkippedRuns = %d, want 0", rep.SkippedRuns)
		}
		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailurePanic {
			t.Fatalf("err = %v, want FailurePanic", err)
		}
		if !strings.Contains(expErr.Failures[0].Message, "scenario boom before skip cleanup") {
			t.Fatalf("unexpected failure message: %q", expErr.Failures[0].Message)
		}
	})

	t.Run("cleanup_fatalf_preserves_scenario_panic_first", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			x.Cleanup(func() {
				x.Fatalf("cleanup fatal detail")
			})
			panic("scenario boom before fatal cleanup")
		}, explore.WithMaxFaults(0))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) < 2 {
			t.Fatalf("err = %v, want FailurePanic followed by cleanup FailureAssertion", err)
		}
		if expErr.Failures[0].Kind != explore.FailurePanic || !strings.Contains(expErr.Failures[0].Message, "scenario boom before fatal cleanup") {
			t.Fatalf("first failure = %+v, want scenario FailurePanic", expErr.Failures[0])
		}
		if expErr.Failures[1].Kind != explore.FailureAssertion || !strings.Contains(expErr.Failures[1].Message, "cleanup fatal detail") {
			t.Fatalf("second failure = %+v, want cleanup FailureAssertion", expErr.Failures[1])
		}
	})

	t.Run("cleanup_bare_goexit_preserves_scenario_panic", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			x.Cleanup(func() {
				runtime.Goexit()
			})
			panic("scenario boom before goexit cleanup")
		}, explore.WithMaxFaults(0))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailurePanic {
			t.Fatalf("err = %v, want FailurePanic", err)
		}
		if !strings.Contains(expErr.Failures[0].Message, "scenario boom before goexit cleanup") {
			t.Fatalf("unexpected failure message: %q", expErr.Failures[0].Message)
		}
	})
}
