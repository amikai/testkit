package explore_test

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/leaktest"
	"github.com/amikai/antlion/wiretest"
	"github.com/amikai/antlion/wiretest/explore"
)

func mustPanic(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("%s: expected panic, got none", name)
		}
	}()
	fn()
}

func TestChooserAndTBGuardsPanic(t *testing.T) {
	mustPanic(t, "WithChooser(nil)", func() {
		explore.WithChooser(nil)
	})
	mustPanic(t, "Run(nil)", func() {
		explore.Run(nil, func(*explore.T) {})
	})
	mustPanic(t, "Replay(nil)", func() {
		explore.Replay(nil, explore.Plan{}, func(*explore.T) {})
	})
	mustPanic(t, "Run((*testing.T)(nil))", func() {
		explore.Run((*testing.T)(nil), func(*explore.T) {})
	})
	mustPanic(t, "Replay((*testing.T)(nil))", func() {
		explore.Replay((*testing.T)(nil), explore.Plan{}, func(*explore.T) {})
	})
	for _, tc := range []struct {
		name string
		opts []explore.Option
	}{
		{name: "static", opts: []explore.Option{explore.WithMaxFaults(0)}},
		{name: "chooser", opts: []explore.Option{explore.WithChooser(func(explore.ChoicePoint) string { return "" })}},
	} {
		_, err := explore.Check(t, func(x *explore.T) {
			op := x.BeginOp("op:order")
			_ = op.FailAfter()
			_ = op.FailBefore()
		}, tc.opts...)
		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailurePanic ||
			!strings.Contains(expErr.Failures[0].Message, "OpScope.FailBefore called after FailAfter") {
			t.Fatalf("OpScope.FailBefore after FailAfter (%s): err = %v, want FailurePanic", tc.name, err)
		}
	}
	mustPanic(t, "Chooser invalid action", func() {
		_, _ = explore.Check(t, func(x *explore.T) {
			_ = x.Point("op:a", "fail")
		}, explore.WithChooser(func(explore.ChoicePoint) string {
			return "bogus"
		}))
	})
	mustPanic(t, "Chooser returns pass literal", func() {
		_, _ = explore.Check(t, func(x *explore.T) {
			_ = x.Point("op:a", "fail")
		}, explore.WithChooser(func(explore.ChoicePoint) string {
			return "pass"
		}))
	})
	mustPanic(t, "Chooser invalid action swallowed by child recover", func() {
		_, _ = explore.Check(t, func(x *explore.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = recover() }()
				_ = x.Point("op:child", "fail")
			}()
			<-done
		}, explore.WithChooser(func(explore.ChoicePoint) string {
			return "bogus"
		}))
	})
}

func TestChooserShortCircuitsBudgetAndPerSite(t *testing.T) {
	t.Run("max_faults_zero_never_calls_chooser", func(t *testing.T) {
		var calls int
		rep, err := explore.Check(t, func(x *explore.T) {
			if x.Fault("op:a") || x.Fault("op:b") {
				x.Fatal("unexpected fault")
			}
		}, explore.WithMaxFaults(0), explore.WithChooser(func(explore.ChoicePoint) string {
			calls++
			return "fault"
		}))
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if calls != 0 {
			t.Fatalf("calls = %d, want 0", calls)
		}
		if rep.Runs != 1 || rep.FaultPlans != 0 {
			t.Fatalf("report = %+v, want Runs=1 FaultPlans=0", rep)
		}
	})

	t.Run("max_faults_k_stops_calling_after_budget_spent", func(t *testing.T) {
		var calls int
		rep, err := explore.Check(t, func(x *explore.T) {
			var fired int
			for range 5 {
				if x.Fault("op:step") {
					fired++
				}
			}
			if fired != 2 {
				x.Fatalf("fired = %d, want 2", fired)
			}
			if x.IsReplay() {
				x.Fatal("expected IsReplay=false in chooser mode")
			}
			wantFirstTwo := explore.MustPlan(
				explore.Step{Site: "op:step", At: 1, Action: "fault"},
				explore.Step{Site: "op:step", At: 2, Action: "fault"},
			)
			if got := x.Plan(); !got.Equal(wantFirstTwo) {
				x.Fatalf("x.Plan() = %s, want %s", got, wantFirstTwo)
			}
		}, explore.WithMaxFaults(2), explore.WithMaxPerSite(10), explore.WithChooser(func(cp explore.ChoicePoint) string {
			calls++
			if cp.Injected != calls-1 {
				t.Errorf("call %d: cp.Injected = %d, want %d", calls, cp.Injected, calls-1)
			}
			if cp.MaxFaults != 2 {
				t.Errorf("cp.MaxFaults = %d, want 2", cp.MaxFaults)
			}
			return cp.Actions[0]
		}))
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if calls != 2 {
			t.Fatalf("calls = %d, want 2", calls)
		}
		if rep.Runs != 1 || rep.FaultPlans != 1 {
			t.Fatalf("report = %+v, want Runs=1 FaultPlans=1", rep)
		}
	})

	t.Run("max_per_site_short_circuits_and_sets_capped", func(t *testing.T) {
		var calls int
		rep, err := explore.Check(t, func(x *explore.T) {
			for range 5 {
				_ = x.Fault("op:poll")
			}
		}, explore.WithMaxFaults(3), explore.WithMaxPerSite(2), explore.WithChooser(func(explore.ChoicePoint) string {
			calls++
			return ""
		}))
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if calls != 2 {
			t.Fatalf("calls = %d, want 2", calls)
		}
		if !rep.PerSiteCapped {
			t.Fatal("expected PerSiteCapped=true")
		}
	})

	t.Run("max_per_site_and_budget_full_does_not_set_capped", func(t *testing.T) {
		var calls int
		rep, err := explore.Check(t, func(x *explore.T) {
			for range 3 {
				_ = x.Fault("op:poll")
			}
		}, explore.WithMaxFaults(2), explore.WithMaxPerSite(2), explore.WithChooser(func(explore.ChoicePoint) string {
			calls++
			return "fault"
		}))
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if calls != 2 {
			t.Fatalf("calls = %d, want 2", calls)
		}
		if rep.PerSiteCapped {
			t.Fatal("expected PerSiteCapped=false when budget is already full at cap site")
		}
	})
}

func TestChooserBeginOpAndReplayRoundTrip(t *testing.T) {
	cases := []struct {
		name     string
		choose   func(explore.ChoicePoint) string
		wantPlan explore.Plan
		wantRes  string
	}{
		{
			name: "fail_before",
			choose: func(cp explore.ChoicePoint) string {
				if cp.Actions[0] == explore.OpFailBefore.String() {
					return explore.OpFailBefore.String()
				}
				return ""
			},
			wantPlan: explore.MustPlan(explore.Step{Site: "op:write", At: 1, Action: "fail-before"}),
			wantRes:  "before",
		},
		{
			name: "pass_before_fail_after",
			choose: func(cp explore.ChoicePoint) string {
				if cp.Actions[0] == explore.OpFailAfter.String() {
					return explore.OpFailAfter.String()
				}
				return ""
			},
			wantPlan: explore.MustPlan(explore.Step{Site: "op:write", At: 1, Action: "fail-after"}),
			wantRes:  "after",
		},
		{
			name: "both_pass",
			choose: func(explore.ChoicePoint) string {
				return ""
			},
			wantPlan: explore.Plan{},
			wantRes:  "ok",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scenario := func(x *explore.T) {
				op := x.BeginOp("op:write")
				got := "ok"
				if op.FailBefore() {
					got = "before"
				} else if op.FailAfter() {
					got = "after"
				}
				if got == tc.wantRes && !tc.wantPlan.IsBaseline() {
					x.Fatalf("hit %s", got)
				}
				if tc.wantPlan.IsBaseline() && got != "ok" {
					x.Fatalf("got %s, want ok", got)
				}
			}

			_, err := explore.Check(t, scenario, explore.WithChooser(tc.choose))
			if tc.wantPlan.IsBaseline() {
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				return
			}
			var expErr *explore.Error
			if !errors.As(err, &expErr) || len(expErr.Failures) != 1 {
				t.Fatalf("err = %v, want single Failure", err)
			}
			gotPlan := expErr.Failures[0].Plan
			if !gotPlan.Equal(tc.wantPlan) {
				t.Fatalf("plan = %s, want %s", gotPlan, tc.wantPlan)
			}

			_, repErr := explore.Check(t, scenario, explore.WithReplay(gotPlan))
			var repExpErr *explore.Error
			if !errors.As(repErr, &repExpErr) || repExpErr.Failures[0].Kind != explore.FailureAssertion {
				t.Fatalf("replay err = %v, want FailureAssertion", repErr)
			}
			if !strings.Contains(repExpErr.Failures[0].Message, "hit "+tc.wantRes) {
				t.Fatalf("replay message = %q, want hit %s", repExpErr.Failures[0].Message, tc.wantRes)
			}
		})
	}
}

func TestChooserDeferredDropSilentEOFRefundsBudget(t *testing.T) {
	var calls int
	rep, err := explore.Check(t, func(x *explore.T) {
		vnet := wiretest.NewNet(0)
		ln, err := vnet.Listen("tcp", "10.0.0.1:8080")
		if err != nil {
			x.Fatal(err)
		}
		x.Cleanup(func() { _ = ln.Close() })

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}()

		raw, err := vnet.DialContext(x.Context(), "tcp", "10.0.0.1:8080")
		if err != nil {
			x.Fatal(err)
		}
		c := x.WrapConn(raw, "tcp:cli",
			explore.WithWriteFaults(),
			explore.WithReadFaults(explore.TransferDropSilent()),
		)
		defer c.Close()

		var buf [16]byte
		n, rerr := c.Read(buf[:])
		if n != 0 || !errors.Is(rerr, io.EOF) {
			x.Fatalf("Read = (%d, %v), want (0, EOF)", n, rerr)
		}
		<-srvDone

		// Budget must have been refunded after EOF so this fault still runs.
		if !x.Fault("op:after-eof") {
			x.Fatal("expected op:after-eof to receive refunded fault budget")
		}
		wantAfterEOF := explore.MustPlan(explore.Step{Site: "op:after-eof", At: 1, Action: "fault"})
		if got := x.Plan(); !got.Equal(wantAfterEOF) {
			x.Fatalf("x.Plan() = %s, want %s (EOF drop must not enter plan)", got, wantAfterEOF)
		}
	}, explore.WithMaxFaults(1), explore.WithChooser(func(cp explore.ChoicePoint) string {
		calls++
		return cp.Actions[0]
	}))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (deferred EOF + refunded op:after-eof)", calls)
	}
	if rep.FaultPlans != 1 {
		t.Fatalf("FaultPlans = %d, want 1", rep.FaultPlans)
	}
}

func TestChooserSerializesConcurrentCallsAndDoesNotBlockWatchdog(t *testing.T) {
	base := leaktest.Snapshot()

	t.Run("serializes_concurrent_calls_race_free", func(t *testing.T) {
		var unsyncedCounter int
		const workers = 8
		const perWorker = 4
		_, err := explore.Check(t, func(x *explore.T) {
			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range perWorker {
						_ = x.Fault("op:concurrent")
					}
				}()
			}
			wg.Wait()
		},
			explore.WithMaxFaults(workers*perWorker),
			explore.WithMaxPerSite(0),
			explore.WithChooser(func(cp explore.ChoicePoint) string {
				// Deliberately unsynchronized: -race proves explore serializes calls.
				unsyncedCounter++
				return ""
			}),
		)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if unsyncedCounter != workers*perWorker {
			t.Fatalf("counter = %d, want %d", unsyncedCounter, workers*perWorker)
		}
	})

	t.Run("blocked_chooser_does_not_block_watchdog", func(t *testing.T) {
		unblock := make(chan struct{})
		var closeOnce sync.Once

		_, err := explore.Check(t, func(x *explore.T) {
			_ = x.Fault("op:first")
			_ = x.Fault("op:second")
		},
			explore.WithMaxFaults(2),
			explore.WithStallTimeout(25*time.Millisecond),
			explore.WithOnStall(func() {
				closeOnce.Do(func() { close(unblock) })
			}),
			explore.WithChooser(func(cp explore.ChoicePoint) string {
				if cp.Site == "op:first" {
					return "fault"
				}
				<-unblock
				return ""
			}),
		)
		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || expErr.Failures[0].Kind != explore.FailureStall {
			t.Fatalf("err = %v, want FailureStall", err)
		}
		wantFirst := explore.MustPlan(explore.Step{Site: "op:first", At: 1, Action: "fault"})
		if got := expErr.Failures[0].Plan; !got.Equal(wantFirst) {
			t.Fatalf("stalled Plan = %s, want %s", got, wantFirst)
		}
	})

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestChooserReconstructsPlanAcrossAllFailureKindsAndReplays(t *testing.T) {
	wantAB := explore.MustPlan(
		explore.Step{Site: "op:a", At: 1, Action: "fault"},
		explore.Step{Site: "op:b", At: 1, Action: "fault"},
	)
	if os.Getenv("WIRETEST_EXPLORE_CHOOSER_DEADLOCK_SUBPROC") == "1" {
		scenario := func(x *explore.T) {
			if x.Fault("op:a") && x.Fault("op:b") {
				ch := make(chan struct{})
				<-ch
			}
		}
		checkChooserAndReplay(t, scenario, explore.FailureDeadlock, wantAB, nil)
		os.Exit(0)
	}

	base := leaktest.Snapshot()

	t.Run("assertion", func(t *testing.T) {
		scenario := func(x *explore.T) {
			a := x.Fault("op:a")
			b := x.Fault("op:b")
			if a && b {
				x.Fatal("boom-assertion")
			}
		}
		checkChooserAndReplay(t, scenario, explore.FailureAssertion, wantAB, nil)
	})

	t.Run("panic", func(t *testing.T) {
		scenario := func(x *explore.T) {
			if x.Fault("op:a") && x.Fault("op:b") {
				panic("boom-panic")
			}
		}
		checkChooserAndReplay(t, scenario, explore.FailurePanic, wantAB, nil)
	})

	t.Run("deadlock", func(t *testing.T) {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestChooserReconstructsPlanAcrossAllFailureKindsAndReplays$")
		cmd.Env = append(os.Environ(), "WIRETEST_EXPLORE_CHOOSER_DEADLOCK_SUBPROC=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("deadlock subprocess failed: %v\n%s", err, out)
		}
	})

	t.Run("stall", func(t *testing.T) {
		// Channels must be allocated outside synctest so receiving on them is a non-durable stall.
		unblocks := []chan struct{}{make(chan struct{}), make(chan struct{})}
		var mu sync.Mutex
		next := 0
		var active chan struct{}
		getUnblock := func() chan struct{} {
			mu.Lock()
			ch := unblocks[next]
			next++
			active = ch
			mu.Unlock()
			return ch
		}
		release := func() {
			mu.Lock()
			ch := active
			active = nil
			mu.Unlock()
			if ch != nil {
				close(ch)
			}
		}
		scenario := func(x *explore.T) {
			if x.Fault("op:a") && x.Fault("op:b") {
				<-getUnblock()
			}
		}
		checkChooserAndReplay(t, scenario, explore.FailureStall, wantAB, []explore.Option{
			explore.WithStallTimeout(25 * time.Millisecond),
			explore.WithOnStall(release),
		})
	})

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func checkChooserAndReplay(
	t *testing.T,
	scenario func(*explore.T),
	wantKind explore.FailureKind,
	wantPlan explore.Plan,
	extra []explore.Option,
) {
	t.Helper()
	opts := append(append([]explore.Option(nil), extra...), explore.WithChooser(func(cp explore.ChoicePoint) string {
		return cp.Actions[0]
	}))
	_, err := explore.Check(t, scenario, opts...)
	var expErr *explore.Error
	if !errors.As(err, &expErr) || len(expErr.Failures) == 0 {
		t.Fatalf("err = %v, want *explore.Error", err)
	}
	f := expErr.Failures[0]
	if f.Kind != wantKind {
		t.Fatalf("kind = %v, want %v (err=%v)", f.Kind, wantKind, err)
	}
	if !f.Plan.Equal(wantPlan) {
		t.Fatalf("plan = %s, want %s", f.Plan, wantPlan)
	}

	var parsed explore.Plan
	if parseErr := json.Unmarshal([]byte(f.Plan.String()), &parsed); parseErr != nil {
		t.Fatalf("json.Unmarshal(%q): %v", f.Plan.String(), parseErr)
	}
	replayOpts := append(append([]explore.Option(nil), extra...), explore.WithReplay(parsed))
	_, repErr := explore.Check(t, scenario, replayOpts...)
	var repExpErr *explore.Error
	if !errors.As(repErr, &repExpErr) || len(repExpErr.Failures) == 0 {
		t.Fatalf("replay err = %v, want *explore.Error", repErr)
	}
	if repExpErr.Failures[0].Kind != wantKind {
		t.Fatalf("replay kind = %v, want %v", repExpErr.Failures[0].Kind, wantKind)
	}
}

func TestReplayOverridesWithChooser(t *testing.T) {
	chooserCalled := false
	scenario := func(x *explore.T) {
		if x.Fault("op:a") {
			x.Fatal("faulted")
		}
	}

	t.Run("WithReplay", func(t *testing.T) {
		chooserCalled = false
		_, err := explore.Check(t, scenario,
			explore.WithChooser(func(explore.ChoicePoint) string {
				chooserCalled = true
				return "fault"
			}),
			explore.WithReplay(explore.Plan{}),
		)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if chooserCalled {
			t.Fatal("Chooser was called despite WithReplay")
		}
	})

	t.Run("ReplayEnvVar", func(t *testing.T) {
		t.Setenv(explore.ReplayEnvVar, "[]")
		chooserCalled = false
		_, err := explore.Check(t, scenario,
			explore.WithChooser(func(explore.ChoicePoint) string {
				chooserCalled = true
				return "fault"
			}),
		)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if chooserCalled {
			t.Fatal("Chooser was called despite ReplayEnvVar")
		}
	})
}

func TestChooserWithAssertSometimes(t *testing.T) {
	scenario := func(x *explore.T) {
		g := x.Goal("hit-on-fault")
		if x.Fault("op:step") {
			g.Reach()
		}
	}

	t.Run("unreached_fails_when_asserted", func(t *testing.T) {
		_, err := explore.Check(t, scenario,
			explore.WithChooser(func(explore.ChoicePoint) string { return "" }),
			explore.WithAssertSometimes(),
		)
		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureSometimes {
			t.Fatalf("err = %v, want FailureSometimes", err)
		}
	})

	t.Run("reached_passes_when_asserted", func(t *testing.T) {
		rep, err := explore.Check(t, scenario,
			explore.WithChooser(func(explore.ChoicePoint) string { return "fault" }),
			explore.WithAssertSometimes(),
		)
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if rep.Sometimes["hit-on-fault"].TrueCount != 1 {
			t.Fatalf("Sometimes = %+v, want TrueCount=1", rep.Sometimes)
		}
	})
}

func TestHeadlessCheckAndBenchmarkTB(t *testing.T) {
	const envKey = "WIRETEST_EXPLORE_HEADLESS_TEST_ENV"
	origEnv, hadEnv := os.LookupEnv(envKey)
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	subDir := t.TempDir()

	for _, tc := range []struct {
		name     string
		tb       testing.TB
		realTime bool
	}{
		{name: "headless_synctest", tb: nil, realTime: false},
		{name: "headless_realtime", tb: nil, realTime: true},
		{name: "typed_nil_synctest", tb: (*testing.T)(nil), realTime: false},
		{name: "typed_nil_realtime", tb: (*testing.T)(nil), realTime: true},
	} {
		opts := []explore.Option{explore.WithAllowNoFaults()}
		if tc.realTime {
			opts = append(opts, explore.WithRealTime())
		}
		t.Run(tc.name, func(t *testing.T) {
			var gotName, tempDir, artifactDir string
			rep, err := explore.Check(tc.tb, func(x *explore.T) {
				gotName = x.Name()
				tempDir = x.TempDir()
				artifactDir = x.ArtifactDir()
				if err := os.WriteFile(filepath.Join(artifactDir, "out.txt"), []byte("ok"), 0o644); err != nil {
					x.Fatal(err)
				}
				x.Setenv(envKey, "inside")
				x.Chdir(subDir)
				g := x.Goal("reached-headless")
				g.Reach()
				x.Sometimes("always-true", true)
			}, opts...)
			if err != nil {
				t.Fatalf("headless Check: %v", err)
			}
			if gotName != "headless/run#0[[]]" {
				t.Fatalf("x.Name() = %q, want headless/run#0[[]]", gotName)
			}
			if rep.Sometimes["reached-headless"].TrueCount == 0 || rep.Sometimes["always-true"].TrueCount == 0 {
				t.Fatalf("sometimes = %+v, want both reached", rep.Sometimes)
			}
			if _, statErr := os.Stat(tempDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("tempDir %q leaked: %v", tempDir, statErr)
			}
			if _, statErr := os.Stat(artifactDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("artifactDir %q leaked: %v", artifactDir, statErr)
			}
			curEnv, curHad := os.LookupEnv(envKey)
			if curHad != hadEnv || curEnv != origEnv {
				t.Fatalf("env not restored: got (%q, %v), want (%q, %v)", curEnv, curHad, origEnv, hadEnv)
			}
			curWD, wdErr := os.Getwd()
			if wdErr != nil || curWD != origWD {
				t.Fatalf("wd not restored: got (%q, %v), want %q", curWD, wdErr, origWD)
			}
		})
	}

	t.Run("headless_error_omits_run_flag", func(t *testing.T) {
		_, err := explore.Check(nil, func(x *explore.T) {
			if x.Fault("op:fail") {
				x.Fatal("headless boom")
			}
		})
		var expErr *explore.Error
		if !errors.As(err, &expErr) {
			t.Fatalf("err = %v, want *explore.Error", err)
		}
		if expErr.TestName != "" {
			t.Fatalf("TestName = %q, want empty", expErr.TestName)
		}
		msg := expErr.Error()
		if strings.Contains(msg, "-run ") {
			t.Fatalf("headless replay CLI unexpectedly included -run:\n%s", msg)
		}
		wantHeadlessCLI := "WIRETEST_EXPLORE_REPLAY='" + explore.MustPlan(explore.Step{Site: "op:fail", At: 1, Action: "fault"}).String() + "' go test -v"
		if !strings.Contains(msg, wantHeadlessCLI) {
			t.Fatalf("headless replay CLI missing expected command %q:\n%s", wantHeadlessCLI, msg)
		}
	})
}

func BenchmarkExploreTB(b *testing.B) {
	for b.Loop() {
		_, err := explore.Check(b, func(x *explore.T) {
			_ = x.Fault("op:bench")
		}, explore.WithMaxFaults(0))
		if err != nil {
			b.Fatal(err)
		}
	}
	explore.Run(b, func(x *explore.T) {
		_ = x.Fault("op:bench-run")
	}, explore.WithMaxFaults(1))
}

func TestByteChooserEncoding(t *testing.T) {
	eval := func(data []byte, n int) []string {
		ch := explore.ByteChooser(data)
		out := make([]string, n)
		for i := range n {
			out[i] = ch(explore.ChoicePoint{
				Site:    "op:s",
				At:      uint64(i + 1),
				Actions: []string{"a", "b"},
			})
		}
		return out
	}

	if got := strings.Join(eval(nil, 4), ","); got != ",,," {
		t.Fatalf("empty = %q, want all pass", got)
	}
	if got := strings.Join(eval([]byte{5}, 4), ","); got != ",,," {
		t.Fatalf("single odd byte = %q, want all pass", got)
	}
	if got := strings.Join(eval([]byte{0, 0}, 3), ","); got != "a,," {
		t.Fatalf("[0,0] = %q, want a,,", got)
	}
	res := eval([]byte{10, 0, 5, 1, 7}, 19)
	for i, got := range res {
		want := ""
		switch i {
		case 10:
			want = "a"
		case 16:
			want = "b"
		}
		if got != want {
			t.Fatalf("idx %d = %q, want %q (all=%v)", i, got, want, res)
		}
	}
	buf := []byte{0, 0, 1, 1}
	ch := explore.ByteChooser(buf)
	buf[0], buf[1], buf[2], buf[3] = 9, 1, 9, 0
	if got := ch(explore.ChoicePoint{Site: "op:s", At: 1, Actions: []string{"a", "b"}}); got != "a" {
		t.Fatalf("cloned chooser[0] = %q, want a", got)
	}
	if got := ch(explore.ChoicePoint{Site: "op:s", At: 2, Actions: []string{"a", "b"}}); got != "" {
		t.Fatalf("cloned chooser[1] = %q, want pass", got)
	}
	if got := ch(explore.ChoicePoint{Site: "op:s", At: 3, Actions: []string{"a", "b"}}); got != "b" {
		t.Fatalf("cloned chooser[2] = %q, want b", got)
	}
}

func FuzzByteChooser(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{1, 0, 2, 1})
	f.Add([]byte{0, 0, 0, 1, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		scenario := func(x *explore.T) {
			f1 := x.Point("op:step", "a", "b")
			f2 := x.Point("op:step", "a", "b")
			f3 := x.Point("op:step", "a", "b")
			if f1 == "a" && f2 == "b" && f3 == "a" {
				x.Fatal("3-fault bug")
			}
		}
		_, err := explore.Check(t, scenario,
			explore.WithMaxFaults(3),
			explore.WithMaxPerSite(5),
			explore.WithChooser(explore.ByteChooser(data)),
		)
		if err != nil {
			wantFuzzPlan := explore.MustPlan(
				explore.Step{Site: "op:step", At: 1, Action: "a"},
				explore.Step{Site: "op:step", At: 2, Action: "b"},
				explore.Step{Site: "op:step", At: 3, Action: "a"},
			)
			var expErr *explore.Error
			if !errors.As(err, &expErr) || !expErr.Failures[0].Plan.Equal(wantFuzzPlan) {
				t.Fatalf("unexpected error: %v", err)
			}
			// Verify replay round-trip for every discovered failure.
			_, repErr := explore.Check(t, scenario, explore.WithReplay(expErr.Failures[0].Plan))
			var repExpErr *explore.Error
			if !errors.As(repErr, &repExpErr) || repExpErr.Failures[0].Kind != explore.FailureAssertion {
				t.Fatalf("replay failed to reproduce: %v", repErr)
			}
		}
	})
}

type panicReadConn struct {
	net.Conn
}

func (panicReadConn) Read([]byte) (int, error) {
	panic("simulated raw Read panic")
}

func TestChooserTransferDropSilentReadPanicRefundsPendingFaults(t *testing.T) {
	var seenSites []string
	var afterFired bool

	rep, err := explore.Check(t, func(x *explore.T) {
		a, b := net.Pipe()
		x.Cleanup(func() {
			_ = a.Close()
			_ = b.Close()
		})
		ec := x.WrapConn(
			panicReadConn{Conn: a},
			"pipe",
			explore.WithWriteFaults(),
			explore.WithReadFaults(explore.TransferDropSilent()),
		)

		func() {
			defer func() {
				if r := recover(); r == nil {
					x.Fatal("expected raw Read panic")
				}
			}()
			var buf [8]byte
			_, _ = ec.Read(buf[:])
		}()

		afterFired = x.Fault("after-panic")
	},
		explore.WithMaxFaults(1),
		explore.WithChooser(func(cp explore.ChoicePoint) string {
			seenSites = append(seenSites, cp.Site)
			if cp.Site == "pipe:read" {
				return "drop-silent"
			}
			if cp.Site == "after-panic" {
				if cp.Injected != 0 {
					return ""
				}
				return "fault"
			}
			return ""
		}),
	)
	if err != nil {
		t.Fatalf("Check err = %v", err)
	}
	if !afterFired {
		t.Fatalf("after-panic did not fire (seenSites=%v); pendingFaults was not refunded on Read panic", seenSites)
	}
	if rep.FaultPlans != 1 {
		t.Fatalf("FaultPlans = %d, want 1", rep.FaultPlans)
	}
}

func TestChooserBeginOpWithOptions(t *testing.T) {
	var seenActions []string
	_, err := explore.Check(t, func(x *explore.T) {
		ro := x.BeginOp("op:ro", explore.ReadOnly())
		if ro.FailBefore() {
			return
		}
		if ro.FailAfter() {
			x.Fatal("ReadOnly BeginOp must not invoke FailAfter in chooser mode")
		}

		afterOnly := x.BeginOp("op:after", explore.WithOpActions(explore.OpFailAfter))
		if afterOnly.FailBefore() {
			x.Fatal("FailAfter-only BeginOp must not invoke FailBefore in chooser mode")
		}
		if !afterOnly.FailAfter() {
			x.Fatal("expected FailAfter to be injected")
		}
	},
		explore.WithMaxFaults(1),
		explore.WithChooser(func(cp explore.ChoicePoint) string {
			seenActions = append(seenActions, cp.Site+"="+strings.Join(cp.Actions, ","))
			if cp.Site == "op:after" {
				return explore.OpFailAfter.String()
			}
			return ""
		}),
	)
	if err != nil {
		t.Fatalf("Check err = %v", err)
	}
	want := []string{"op:ro=fail-before", "op:after=fail-after"}
	if strings.Join(seenActions, ";") != strings.Join(want, ";") {
		t.Fatalf("seenActions = %v, want %v", seenActions, want)
	}
}

func TestChooserDeferredPartialResetEOFRefundsBudget(t *testing.T) {
	var calls int
	rep, err := explore.Check(t, func(x *explore.T) {
		vnet := wiretest.NewNet(0)
		x.Cleanup(func() { _ = vnet.Close() })
		ln := vnet.MustListen("tcp", "10.0.0.1:8182")
		x.Cleanup(func() { _ = ln.Close() })

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			conn, lErr := ln.Accept()
			if lErr != nil {
				return
			}
			_ = conn.Close()
		}()

		raw, dErr := vnet.DialContext(x.Context(), "tcp", "10.0.0.1:8182")
		if dErr != nil {
			x.Fatal(dErr)
		}
		c := x.WrapConn(raw, "tcp:cli",
			explore.WithWriteFaults(),
			explore.WithReadFaults(explore.TransferPartialReset(4)),
		)
		defer c.Close()

		var buf [16]byte
		n, rerr := c.Read(buf[:])
		if n != 0 || !errors.Is(rerr, io.EOF) {
			x.Fatalf("Read = (%d, %v), want (0, EOF)", n, rerr)
		}
		<-srvDone

		if !x.Fault("op:after-eof") {
			x.Fatal("expected op:after-eof to receive refunded fault budget")
		}
		wantAfterEOF := explore.MustPlan(explore.Step{Site: "op:after-eof", At: 1, Action: "fault"})
		if got := x.Plan(); !got.Equal(wantAfterEOF) {
			x.Fatalf("x.Plan() = %s, want %s (EOF partial-reset must not enter plan)", got, wantAfterEOF)
		}
	}, explore.WithMaxFaults(1), explore.WithChooser(func(cp explore.ChoicePoint) string {
		calls++
		return cp.Actions[0]
	}))
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (deferred EOF + refunded op:after-eof)", calls)
	}
	if rep.FaultPlans != 1 {
		t.Fatalf("FaultPlans = %d, want 1", rep.FaultPlans)
	}
}
