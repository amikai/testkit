package explore_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/leaktest"
	"github.com/amikai/antlion/wiretest/explore"
)

func callerLine(skip int) int {
	_, _, line, _ := runtime.Caller(skip + 1)
	return line
}

const watchdogSubprocEnv = "WIRETEST_EXPLORE_WATCHDOG_SUBPROC"

func TestWatchdogDetectsUnbubbledChanAndSyncMutexStallsCleanly(t *testing.T) {
	base := leaktest.Snapshot()

	t.Run("unbubbled_channel_stall_recovers_with_zero_leaks", func(t *testing.T) {
		// Create channel OUTSIDE synctest so receiving on it inside the bubble
		// is a non-durable block that freezes the virtual clock.
		unblock := make(chan struct{})
		var closeOnce sync.Once

		_, err := explore.Check(t, func(x *explore.T) {
			stopDurable := make(chan struct{})
			x.Cleanup(func() { close(stopDurable) })
			go func() {
				select {
				case <-time.After(10 * time.Minute):
				case <-stopDurable:
				}
			}()

			if x.Fault("op:step") {
				<-unblock
			}
		},
			explore.WithStallTimeout(30*time.Millisecond),
			explore.WithOnStall(func() {
				closeOnce.Do(func() { close(unblock) })
			}),
		)

		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureStall {
			t.Fatalf("err = %v, want FailureStall", err)
		}
		f := expErr.Failures[0]
		wantPlan := explore.MustPlan(explore.Step{Site: "op:step", At: 1, Action: "fault"})
		if !f.Plan.Equal(wantPlan) {
			t.Fatalf("stalled Plan = %s, want %s", f.Plan, wantPlan)
		}
		nonDurableIdx := strings.Index(f.Stack, "stalled non-durable bubble goroutines (clock blockers):")
		durableIdx := strings.Index(f.Stack, "durably blocked bubble goroutines:")
		if nonDurableIdx < 0 || durableIdx < 0 || nonDurableIdx >= durableIdx {
			t.Fatalf("expected non-durable culprit section sorted before durable section:\n%s", f.Stack)
		}
		if !strings.Contains(f.Stack, "watchdog_test.go") {
			t.Fatalf("stall stack missing watchdog_test.go:\n%s", f.Stack)
		}
	})

	t.Run("sync_mutex_contention_across_virtual_sleep_recovers_with_zero_leaks", func(t *testing.T) {
		var externalMu sync.Mutex
		var held sync.Mutex
		var isLocked bool

		lockExternal := func() {
			held.Lock()
			if !isLocked {
				externalMu.Lock()
				isLocked = true
			}
			held.Unlock()
		}
		unlockExternal := func() {
			held.Lock()
			if isLocked {
				isLocked = false
				externalMu.Unlock()
			}
			held.Unlock()
		}
		defer unlockExternal()

		_, err := explore.Check(t, func(x *explore.T) {
			if x.Fault("ssh:write") {
				lockExternal()
				done := make(chan struct{})
				go func() {
					defer close(done)
					time.Sleep(5 * time.Second)
					unlockExternal()
				}()
				var acquires int
				externalMu.Lock()
				acquires++
				externalMu.Unlock()
				if acquires != 1 {
					x.Fatalf("acquires = %d, want 1", acquires)
				}
				<-done
			}
		},
			explore.WithStallTimeout(30*time.Millisecond),
			explore.WithOnStall(unlockExternal),
		)

		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailureStall {
			t.Fatalf("err = %v, want FailureStall", err)
		}
		if !strings.Contains(expErr.Failures[0].Stack, "stalled non-durable bubble goroutines") {
			t.Fatalf("missing non-durable culprit header:\n%s", expErr.Failures[0].Stack)
		}
	})

	t.Run("multi_minute_virtual_sleeps_cause_zero_false_positives", func(t *testing.T) {
		explore.Run(t, func(x *explore.T) {
			if x.Fault("retry") {
				time.Sleep(30 * time.Minute)
			}
			time.Sleep(15 * time.Minute)
		}, explore.WithStallTimeout(40*time.Millisecond))
	})

	t.Run("stall_fires_near_timeout_not_2x", func(t *testing.T) {
		unblock := make(chan struct{})
		var closeOnce sync.Once
		start := time.Now()
		_, err := explore.Check(t, func(x *explore.T) {
			if x.Fault("op:stall-timing") {
				<-unblock
			}
		},
			explore.WithStallTimeout(30*time.Millisecond),
			explore.WithOnStall(func() {
				closeOnce.Do(func() { close(unblock) })
			}),
		)
		elapsed := time.Since(start)
		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailureStall {
			t.Fatalf("err = %v, want FailureStall", err)
		}
		if elapsed >= 55*time.Millisecond {
			t.Fatalf("stall timeout took %s, want < 55ms for 30ms timeout", elapsed)
		}
	})

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after watchdog tests:\n%s", leaked)
	}
}

func TestWatchdogRecordsStallBeforeHooksAndBoundsStuckCallbacks(t *testing.T) {
	base := leaktest.Snapshot()

	t.Run("slow_on_stall_cleanup_still_reports_failure_stall", func(t *testing.T) {
		unblock := make(chan struct{})
		var closeOnce sync.Once

		_, err := explore.Check(t, func(x *explore.T) {
			if x.Fault("op:slow-hook") {
				<-unblock
			}
		},
			explore.WithStallTimeout(25*time.Millisecond),
			explore.WithOnStall(func() {
				closeOnce.Do(func() { close(unblock) })
				time.Sleep(45 * time.Millisecond)
			}),
		)

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailureStall {
			t.Fatalf("err = %v, want FailureStall when OnStall sleeps after unblocking", err)
		}
		wantPlan := explore.MustPlan(explore.Step{Site: "op:slow-hook", At: 1, Action: "fault"})
		if got := expErr.Failures[0].Plan; !got.Equal(wantPlan) {
			t.Fatalf("stalled Plan = %s, want %s", got, wantPlan)
		}
	})

	t.Run("stuck_on_stall_callback_returns_within_bounded_grace", func(t *testing.T) {
		iterUnblock := make(chan struct{})
		hookRelease := make(chan struct{})
		cbExited := make(chan struct{})
		var closeIterOnce, closeHookOnce, exitOnce sync.Once

		releaseAll := func() {
			closeHookOnce.Do(func() { close(hookRelease) })
			closeIterOnce.Do(func() { close(iterUnblock) })
		}
		defer releaseAll()

		resCh := make(chan error, 1)
		go func() {
			_, err := explore.Check(t, func(x *explore.T) {
				x.OnStall(func() {
					<-hookRelease
				})
				if x.Fault("op:stuck-hook") {
					<-iterUnblock
				}
			},
				explore.WithStallTimeout(25*time.Millisecond),
				explore.WithOnStall(func() {
					defer exitOnce.Do(func() { close(cbExited) })
					closeIterOnce.Do(func() { close(iterUnblock) })
					<-hookRelease
				}),
			)
			resCh <- err
		}()

		select {
		case err := <-resCh:
			releaseAll()
			<-cbExited
			var expErr *explore.Error
			if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailureStall {
				t.Fatalf("err = %v, want FailureStall", err)
			}
		case <-time.After(750 * time.Millisecond):
			releaseAll()
			<-resCh
			<-cbExited
			t.Fatal("Check hung waiting on stuck OnStall callback")
		}
	})

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after watchdog hook tests:\n%s", leaked)
	}
}

func TestWatchdogUnrecoverableStallAndNativeDeadlockSubprocess(t *testing.T) {
	switch os.Getenv(watchdogSubprocEnv) {
	case "unrecoverable_stall":
		var mu sync.Mutex
		mu.Lock()
		explore.Run(t, func(x *explore.T) {
			if x.Fault("wedge") {
				mu.Lock()
			}
		})
		return

	case "native_deadlock":
		explore.Run(t, func(x *explore.T) {
			if x.Fault("deadlock-trigger") {
				ch := make(chan struct{})
				<-ch
			}
		})
		return
	}

	t.Run("unrecoverable_stall_exits_fast_via_StallEnvVar", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		start := time.Now()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWatchdogUnrecoverableStallAndNativeDeadlockSubprocess$")
		cmd.Env = append(os.Environ(),
			watchdogSubprocEnv+"=unrecoverable_stall",
			explore.StallEnvVar+"=35ms",
		)
		out, err := cmd.CombinedOutput()
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("subprocess exited 0; want non-zero stall failure:\n%s", out)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("subprocess took %s; want fast abort < 2s:\n%s", elapsed, out)
		}
		text := string(out)
		wantPlan := explore.MustPlan(explore.Step{Site: "wedge", At: 1, Action: "fault"}).String()
		for _, want := range []string{
			"[stall] (plan: " + wantPlan + ")",
			"stalled non-durable bubble goroutines (clock blockers):",
			"WIRETEST_EXPLORE_REPLAY='" + wantPlan + "'",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("subprocess output missing %q:\n%s", want, text)
			}
		}
	})

	t.Run("native_synctest_durable_deadlock_reports_plan_and_replay", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWatchdogUnrecoverableStallAndNativeDeadlockSubprocess$")
		cmd.Env = append(os.Environ(), watchdogSubprocEnv+"=native_deadlock")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("subprocess exited 0; want non-zero deadlock failure:\n%s", out)
		}
		text := string(out)
		wantPlan := explore.MustPlan(explore.Step{Site: "deadlock-trigger", At: 1, Action: "fault"}).String()
		for _, want := range []string{
			"[deadlock] (plan: " + wantPlan + ")",
			"deadlock: all goroutines in bubble are blocked",
			"WIRETEST_EXPLORE_REPLAY='" + wantPlan + "'",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("subprocess output missing %q:\n%s", want, text)
			}
		}
	})
}

func TestWatchdogIsolatesPerIterationProgressAndPreventsLateStallBleed(t *testing.T) {
	base := leaktest.Snapshot()

	t.Run("abandoned_stalled_iteration_stops_keep_going", func(t *testing.T) {
		stopAll := make(chan struct{})
		var secondRan atomic.Bool
		var helperMu sync.Mutex
		var stopped bool
		var helperWG sync.WaitGroup

		cleanupAll := func() {
			helperMu.Lock()
			if !stopped {
				stopped = true
				close(stopAll)
			}
			helperMu.Unlock()
			helperWG.Wait()
		}
		defer cleanupAll()

		resCh := make(chan error, 1)
		go func() {
			_, err := explore.Check(t, func(x *explore.T) {
				switch x.Point("step", "abandon", "stall-second") {
				case "abandon":
					var startOnce sync.Once
					x.OnStall(func() {
						startOnce.Do(func() {
							helperMu.Lock()
							if stopped {
								helperMu.Unlock()
								return
							}
							helperWG.Add(1)
							helperMu.Unlock()
							go func() {
								defer helperWG.Done()
								ticker := time.NewTicker(3 * time.Millisecond)
								defer ticker.Stop()
								for {
									select {
									case <-stopAll:
										return
									case <-ticker.C:
										x.Heartbeat()
									}
								}
							}()
						})
					})
					<-stopAll

				case "stall-second":
					secondRan.Store(true)
				}
			},
				explore.WithMaxFaults(1),
				explore.WithStallTimeout(30*time.Millisecond),
				explore.WithKeepGoing(10),
			)
			resCh <- err
		}()

		select {
		case err := <-resCh:
			cleanupAll()
			var expErr *explore.Error
			if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureStall {
				t.Fatalf("err = %v, want 1 FailureStall record", err)
			}
			if secondRan.Load() {
				t.Fatal("WithKeepGoing unexpectedly started next iteration after unrecovered stall")
			}
		case <-time.After(900 * time.Millisecond):
			cleanupAll()
			<-resCh
			t.Fatal("Check hung after unrecovered stall")
		}
	})

	t.Run("finished_iteration_never_runs_late_on_stall_or_bleeds_stall_channel", func(t *testing.T) {
		parkDone := make(chan struct{})
		var parkWG sync.WaitGroup
		for range 200 {
			parkWG.Add(1)
			go func() {
				defer parkWG.Done()
				<-parkDone
			}()
		}
		defer func() {
			close(parkDone)
			parkWG.Wait()
		}()

		for attempt := range 24 {
			var run0OnStall atomic.Bool
			var cbWG sync.WaitGroup
			sleepDur := 11*time.Millisecond + time.Duration(attempt%8)*500*time.Microsecond

			rep, err := explore.Check(t, func(x *explore.T) {
				if x.RunIndex() == 0 {
					x.OnStall(func() {
						cbWG.Add(1)
						defer cbWG.Done()
						run0OnStall.Store(true)
					})
				}
				if x.Fault("step") {
					time.Sleep(3 * time.Millisecond)
					return
				}
				time.Sleep(sleepDur)
			},
				explore.WithRealTime(),
				explore.WithStallTimeout(12*time.Millisecond),
				explore.WithMaxFaults(1),
			)
			time.Sleep(4 * time.Millisecond)
			cbWG.Wait()

			if err == nil && run0OnStall.Load() {
				t.Fatalf("attempt %d: run 0 OnStall fired even though Check returned nil error", attempt)
			}
			if rep.Runs == 2 {
				if run0OnStall.Load() {
					t.Fatalf("attempt %d: run 0 completed and Check advanced to run 1, yet run 0 OnStall fired (err=%v)", attempt, err)
				}
				var expErr *explore.Error
				if errors.As(err, &expErr) {
					for _, f := range expErr.Failures {
						if f.RunIndex == 0 {
							t.Fatalf("attempt %d: run 0 stall bled into run 1 after run 0 completed: %v", attempt, expErr)
						}
					}
				}
			}
		}
	})

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after watchdog isolation tests:\n%s", leaked)
	}
}

func TestWatchdogRecoversPanickingOnStallCallbacks(t *testing.T) {
	base := leaktest.Snapshot()

	unblock := make(chan struct{})
	var closeOnce sync.Once
	var secondGlobalRan atomic.Bool
	var secondIterRan atomic.Bool

	_, err := explore.Check(t, func(x *explore.T) {
		x.OnStall(func() {
			panic("iter on-stall boom")
		})
		x.OnStall(func() {
			secondIterRan.Store(true)
			closeOnce.Do(func() { close(unblock) })
		})
		if x.Fault("op:panic-hook") {
			<-unblock
		}
	},
		explore.WithStallTimeout(25*time.Millisecond),
		explore.WithOnStall(func() {
			panic("global on-stall boom")
		}),
		explore.WithOnStall(func() {
			secondGlobalRan.Store(true)
		}),
	)

	var expErr *explore.Error
	if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailureStall {
		t.Fatalf("err = %v, want FailureStall", err)
	}
	if !secondGlobalRan.Load() {
		t.Fatal("subsequent global WithOnStall callback did not run after earlier callback panicked")
	}
	if !secondIterRan.Load() {
		t.Fatal("subsequent per-iteration OnStall callback did not run after earlier callback panicked")
	}
	formatted := expErr.Error()
	for _, want := range []string{"global on-stall boom", "iter on-stall boom"} {
		if !strings.Contains(formatted, want) {
			t.Fatalf("stall error logs missing %q:\n%s", want, formatted)
		}
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after panicking OnStall test:\n%s", leaked)
	}
}

func TestWatchdogSlowAndStuckOnStallCallbacks(t *testing.T) {
	base := leaktest.Snapshot()

	t.Run("slow_on_stall_completes_captures_late_panic_and_serializes_keep_going", func(t *testing.T) {
		unblock := make(chan struct{})
		var closeOnce sync.Once
		var secondHookDone atomic.Bool
		var secondPlanRan atomic.Bool

		_, err := explore.Check(t, func(x *explore.T) {
			switch x.Point("step", "slow-stall", "after-stall") {
			case "slow-stall":
				x.OnStall(func() {
					closeOnce.Do(func() { close(unblock) })
					time.Sleep(180 * time.Millisecond)
					panic("late slow-hook panic")
				})
				x.OnStall(func() {
					secondHookDone.Store(true)
				})
				<-unblock
			case "after-stall":
				secondPlanRan.Store(true)
				if !secondHookDone.Load() {
					x.Fatal("next WithKeepGoing iteration overlapped previous OnStall callback")
				}
			}
		},
			explore.WithMaxFaults(1),
			explore.WithStallTimeout(25*time.Millisecond),
			explore.WithKeepGoing(10),
		)

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureStall {
			t.Fatalf("err = %v, want 1 FailureStall", err)
		}
		if !secondHookDone.Load() {
			t.Fatal("second OnStall callback did not finish before Check returned")
		}
		if !secondPlanRan.Load() {
			t.Fatal("expected WithKeepGoing to run second plan after slow OnStall recovered")
		}
		if !strings.Contains(expErr.Error(), "late slow-hook panic") {
			t.Fatalf("stall failure missing late callback panic in logs:\n%s", expErr.Error())
		}
	})

	t.Run("stuck_on_stall_after_unblocking_stops_keep_going_within_bounded_grace", func(t *testing.T) {
		iterUnblock := make(chan struct{})
		hookRelease := make(chan struct{})
		cbExited := make(chan struct{})
		var closeIterOnce, closeHookOnce, exitOnce sync.Once
		var secondPlanRan atomic.Bool

		releaseAll := func() {
			closeHookOnce.Do(func() { close(hookRelease) })
			closeIterOnce.Do(func() { close(iterUnblock) })
		}
		defer releaseAll()

		resCh := make(chan error, 1)
		go func() {
			_, err := explore.Check(t, func(x *explore.T) {
				switch x.Point("step", "stuck-hook", "should-not-run") {
				case "stuck-hook":
					x.OnStall(func() {
						defer exitOnce.Do(func() { close(cbExited) })
						closeIterOnce.Do(func() { close(iterUnblock) })
						<-hookRelease
					})
					<-iterUnblock
				case "should-not-run":
					secondPlanRan.Store(true)
				}
			},
				explore.WithMaxFaults(1),
				explore.WithStallTimeout(25*time.Millisecond),
				explore.WithKeepGoing(10),
			)
			resCh <- err
		}()

		select {
		case err := <-resCh:
			releaseAll()
			<-cbExited
			var expErr *explore.Error
			if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureStall {
				t.Fatalf("err = %v, want 1 FailureStall", err)
			}
			if secondPlanRan.Load() {
				t.Fatal("WithKeepGoing started next iteration while previous OnStall was still stuck")
			}
			if !strings.Contains(expErr.Error(), "OnStall callback did not finish within") {
				t.Fatalf("stall failure missing OnStall grace-timeout log:\n%s", expErr.Error())
			}
		case <-time.After(750 * time.Millisecond):
			releaseAll()
			<-resCh
			<-cbExited
			t.Fatal("Check hung waiting on stuck OnStall callback under WithKeepGoing")
		}
	})

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after slow/stuck OnStall tests:\n%s", leaked)
	}
}
