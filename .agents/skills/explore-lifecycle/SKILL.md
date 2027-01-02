---
name: explore-lifecycle
description: Formally verifies wiretest/explore's cross-bubble iteration lifecycle, wall-clock watchdog refcounting and stop liveness, OnStall grace recovery, host-state retirement lock order, and scenario panic/Goexit/Cleanup unwinding with TLA+ (TLC). Use whenever editing or reviewing wiretest/explore/watchdog.go, iter.go, t.go (host state or Fail/Skip/Cleanup), or explore.go's Check loop.
---

# `wiretest/explore` Iteration Lifecycle, Watchdog & Unwinding Verification

Checks the two concurrency and unwinding protocols at the heart of `wiretest/explore` with TLA+ (`TLC` `v1.7.4`) against 14 synchronization and control-flow facts extracted directly from the Go AST:

1. **`ExploreWatchdog.tla`** — Cross-bubble wall-clock watchdog (`watchdog.go`), `executeIteration` coordinator (`iter.go`), `OnStall` grace recovery, and `hostStateGuard` retirement (`t.go`, `explore.go`).
2. **`ExploreUnwind.tla`** — Scenario goroutine `defer` LIFO cleanup, panic, `apiContractPanic`, `FailNow`, `SkipNow`, and `runtime.Goexit()` unwinding (`iter.go`, `t.go`).

## Coverage and Sync Record

- **Last confirmed sync commit:** `3dffba35ee5f7db3f4fc2071eeaf536e8827a69a`
- **Covered files (`wiretest/explore/`):**
  - `watchdog.go`: `(*watchdog).arm`, `disarm`, `stopTimerLocked`, `releaseInFlightLocked`, `stop`, `check`, `runOnStallCallback`
  - `iter.go`: `executeIteration`, `collectIterResult`, `(*iterState).markFinished`, `recordStall`, `recordStallCallbackPanic`, `stallCallbackDone`, `recordFailure`, `ensureFailureRecorded`, `runCleanups`, `finishHostState`, `decideChooser`
  - `t.go`: `(*T).TempDir`, `ArtifactDir`, `Setenv`, `Chdir`, `Fail`, `Fatal`, `Fatalf`, `FailNow`, `Skip`, `Skipf`, `SkipNow`, `Cleanup`, `OnStall`, `recordWatermark`, `(*hostStateGuard).ensureArtifactDir`
  - `explore.go`: `Check` (`newWatchdog`, `defer wd.stop()`, `unrecoveredStall` loop exit), `(*hostStateGuard).ensureParallelAllowedLocked`, `cleanup`
- **Pinned AST digest:** Stored in `scripts/check.go` (`coveredScopes`, SHA-256 `92191e1ddd9b85d0eb2b6f93d5ec179d8aa8291751a35d4202357edb82d12f65`), enforced without Java by `go test ./.agents/verification` via `--drift-only` and in CI via `--strict-drift`. Comment edits and changes to other files in `wiretest/explore/` do not alter the digest.
- **Advancing the sync record:** Move the sync commit above and the pinned SHA-256 digest in `scripts/check.go` forward **only after** confirming that `ExploreWatchdog.tla`, `ExploreUnwind.tla`, and the AST extractors in `scripts/check.go` accurately describe the modified code and rerunning `--thorough --strict-drift`.

Check whether covered files drifted from the pinned digest:

```sh
go run ./.agents/skills/explore-lifecycle/scripts/check.go --drift-only
```

## Run the Check

From the repository root (prefix with `mise exec java@temurin-21 --` when `java` is not on `PATH`):

```sh
go run ./.agents/skills/explore-lifecycle/scripts/check.go
```

For the thorough sweep (`MaxIters = 2, MaxReschedules = 1` for `ExploreWatchdog`; `MaxCleanups = 2, AllowNestedCleanup = TRUE` for `ExploreUnwind`), pass `--thorough --strict-drift`:

```sh
go run ./.agents/skills/explore-lifecycle/scripts/check.go --thorough --strict-drift
```

Use `--model watchdog` or `--model unwind` to run only one model. `check.go` parses `watchdog.go`, `iter.go`, `t.go`, and `explore.go` with `go/ast`, writes `CodeFacts.tla` into a temporary staging directory outside the repository, resolves pinned `tla2tools.jar` `v1.7.4` (SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`), and runs TLC.

To export the staged models, extracted `CodeFacts.tla`, chart configs, and view modules to a scratch folder outside the checkout:

```sh
go run ./.agents/skills/explore-lifecycle/scripts/check.go --export-dir /tmp/explore-tla-stage
```

Read every TLA+ result with the pstack `/statechart` skill on the exported `ExploreWatchdog.tla` or `ExploreUnwind.tla` (using the default `.cfg` for shortest counterexample paths, or `ExploreWatchdogChart.cfg` + `ExploreWatchdogView.mjs` and `ExploreUnwindChart.cfg` + `ExploreUnwindView.mjs` to draw the `<500`-state lifecycle diagrams).

## Verified Properties and Harms

### `ExploreWatchdog` Safety Invariants

1. **`ExactInFlightAccounting`:** `watchdog.inFlight` always equals the exact number of live timers plus running `w.check` callbacks and never goes negative. Breaking `arm` (`ArmIncrementsGenAndInFlight`) or decrementing `inFlight` when `t.Stop()` returns false (`StopTimerReleasesOnlyOnStop`) causes `wd.stop()` to hang forever or return while callbacks are still running.
2. **`StaleGenNeverStallsNewIter`:** A late `w.check` callback from iteration `i` never records a stall against iteration `i+1`. Weakening the `w.gen != gen || !w.active || w.fired || w.iter != iter` check (`CheckGuardsGenActiveFiredIter`) injects spurious `FailureStall` failures into subsequent iterations.
3. **`StallVsFinishMutualExclusion`:** For every iteration, `iter.finished` and `iter.stallCbDone != nil` are never both true. Breaking `markFinished` or `recordStall` mutual exclusion (`MarkFinishedAndRecordStallMutEx`) lets a stall fire after the iteration already completed cleanly.
4. **`NoDroppedStallOrUnsyncedPanic`:** A recorded stall is never silently dropped when `doneCh` closes concurrently, and `runnerPanic` is never read before `doneCh` closes. Skipping the post-`select` `iter.stallCallbackDone()` check (`ExecuteChecksStallAfterDone`) hides stalls behind a winning `<-doneCh` branch and can race with `runnerPanic`.
5. **`HostStateRetirementMonotonic`:** After `finishHostState` sets `iter.hostRetired = true`, no leaked bubble goroutine can mutate process environment variables, working directory, or allocate uncleaned temp/artifact directories. Dropping `hostGuard.mu` synchronization or the `hostRetired` check (`HostStateChecksRetiredUnderGuardMu`) corrupts process-global state in unrelated tests.
6. **`NoLockOrderCycle`:** `watchdog.mu` is a strict leaf lock (never held across `iter.recordStall`, `iter.currentBubbleTag`, or `hostGuard.mu`), and host-state paths always lock `hostGuard.mu` before `iter.mu` (`WatchdogMuIsLeafLock`, `HostStateChecksRetiredUnderGuardMu`). Inverting either order deadlocks `executeIteration` against the watchdog or cleanup path.
7. **`OnStallBoundedOrUnrecovered`:** Whenever `executeIteration` returns `unrecoveredStall == false` (allowing `Check` to start the next iteration, shrink, or return past `wd.stop()`), no `OnStall` goroutine from that iteration is still running (`GraceTimeoutMarksUnrecoveredWhenCbPending`). When violated, a slow or stuck `OnStall` callback runs concurrently with subsequent iterations and can drop `apiContractPanic` or callback panic logs.

### `ExploreWatchdog` Temporal Progress

1. **`WatchdogStopTerminates`:** Once `Check` enters `defer wd.stop()`, `wd.stop()` eventually returns under weak fairness on in-flight `w.check` callbacks and wakeup (`StopWaitsForInFlightZero`). Losing the `close(w.idleCh)` wakeup hangs `go test` until the outer test timeout kills the binary.

### `ExploreUnwind` Safety Invariants

1. **`BareGoexitAlwaysFails`:** Calling `runtime.Goexit()` directly without `Fail`/`Skip` on `*explore.T` always records a failure (`BareGoexitCheckedWhenNotFailedOrSkipped`). Dropping this check turns accidental calls to outer `*testing.T.FailNow()` into false-green passing runs.
2. **`ContractPanicAlwaysPropagates`:** An `apiContractPanic` raised during scenario execution always sets `iter.contractPanic` and re-panics out of `executeIteration` (`ContractPanicStoredBeforePanic`), even if cleanups run `runtime.Goexit()`. Dropping pre-panic atomic storage hides API misuse bugs.
3. **`CleanupsAlwaysDrain`:** Every registered `x.Cleanup` (including nested cleanups registered during cleanup) executes before the outer defer finishes (`RunCleanupsResumesOnPanicOrGoexit`). Dropping the recursive deferred continuation leaks resources when a cleanup panics or calls `FailNow`/`SkipNow`.
4. **`FailureBeatsSkip`:** When both a failure and `SkipNow` are recorded, `collectIterResult` reports the iteration as failed rather than skipped (`CollectIterResultFailureBeatsSkip`). Breaking this lets a cleanup `SkipNow` mask an earlier `x.Error`/`x.Fail`.
5. **`PanicNeverMaskedAsSkipped`:** A panic inside `runScenario(fn, x)` is never turned into a passing skipped run (`skipped == true`, zero failures). Capturing scenario panics before `iter.runCleanups()` runs (`ScenarioPanicCapturedBeforeCleanups`) prevents a `Cleanup` calling `x.SkipNow()` from canceling the active panic via `runtime.Goexit()` and masking it as a passing skip.
6. **`PanicNeverDroppedByCleanup`:** A panic inside `runScenario(fn, x)` never loses its `FailurePanic` record and stack trace when a `Cleanup` calls `x.FailNow()`, `x.Fatalf()`, or `runtime.Goexit()` (`ScenarioPanicCapturedBeforeCleanups`).

## Bounds and Exclusions

- **`ExploreWatchdog` bounds:**
  - Default (`ExploreWatchdog.cfg`): `MaxIters = 2`, `MaxReschedules = 0`, `AllowLeakedHostOp = TRUE`, `CheckStopLiveness = TRUE` (`2,487` distinct states).
  - Thorough (`ExploreWatchdogThorough.cfg`): `MaxIters = 2`, `MaxReschedules = 1`, `AllowLeakedHostOp = TRUE`, `CheckStopLiveness = TRUE` (`8,845` distinct states).
  - Chart (`ExploreWatchdogChart.cfg`): `MaxIters = 1`, `MaxReschedules = 0`, `AllowLeakedHostOp = FALSE`, `CheckStopLiveness = FALSE` (`163` distinct states).
- **`ExploreUnwind` bounds:**
  - Default & Chart (`ExploreUnwind.cfg`, `ExploreUnwindChart.cfg`): `MaxCleanups = 1`, `AllowNestedCleanup = FALSE` (`99` distinct states).
  - Thorough (`ExploreUnwindThorough.cfg`): `MaxCleanups = 2`, `AllowNestedCleanup = TRUE` (`724` distinct states).
- **Exclusions:** Real wall-clock timing accuracy of `time.AfterFunc` and `graceTimer`, stack-trace string formatting (`formatStallStacks`), `synctest` internal bubble scheduler behavior, fault-point `Chooser` budget / `Conn.waitStall` concurrency, and BFS/`ddmin` strategy search logic. Those are covered by `wiretest/explore`'s unit, `-race`, and subprocess suites.

## Telling a Real Bug from Modeling Drift

1. Export the staged files with `--export-dir` and read every result with `/statechart` to see the shortest counterexample path in plain words.
2. Check the `AST detail:` lines printed by `check.go` to see which Go function and guard caused a fact to become `false`.
3. Reproduce the counterexample sequence directly against `wiretest/explore` in a Go test.
4. If the Go test reproduces the broken invariant (for example, a leaked `OnStall` callback running concurrently with the next iteration, a scenario panic masked as skipped, a hung `wd.stop()`, or post-retirement host mutation), the bug is in product code — fix `wiretest/explore`, never weaken the model or invariants.
5. If an intentional refactor preserved the guarantee using different Go syntax (for example renaming a helper or restructuring a lock scope), update the AST check in `scripts/check.go` (and the `.tla` model if atomic steps changed), rerun `--thorough`, confirm each broken variant still fails TLC, and only then advance the sync commit in this file and the pinned SHA-256 digest in `scripts/check.go` so `--thorough --strict-drift` passes.
