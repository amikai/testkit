# `wiretest/explore` architecture and design considerations

> Experimental: `wiretest/explore` may still change its API before v1.

This document explains why [`wiretest/explore`](../wiretest/explore) splits fault exploration into two orthogonal seams, documents the runtime invariants that keep fault replay reliable, and lists the non-goals and future boundaries of the current design.

For usage examples and quick-start guides, see [docs/explore.md](explore.md).

## Problem and constraints

`wiretest/explore` started with a single built-in breadth-first search (BFS) planner coupled directly to `explore.Check` and `iterState`. That design blocked two classes of external search engines:

1. **Inversion-of-control (IoC) drivers**: Go native `testing.F`, `pgregory.net/rapid`, and `github.com/ironpark/homun` own the outer execution loop and shrink their own inputs or choice tapes. They cannot be driven by a pull-based `Next()` loop without violating framework contracts (for example, `rapid.T.Draw` is bound to the active `rapid.Check` call and is not goroutine-safe).
2. **Ask-tell search algorithms**: Black-box optimizers (`goptuna`), multi-armed bandits (`go-bandit`), MCTS, and seeded random search expect `explore.Run` or `explore.Check` to own the loop, aggregate `Sometimes` and `Goal` reachability, share stall watchdog and host-state teardown, and pass structured per-iteration feedback.

Two repository constraints shaped the solution:

- **Zero external dependencies in the root module**: `wiretest` and `wiretest/explore` must build on Go 1.26 with standard-library packages only. Every external framework adapter test lives in the separate `test/` module.
- **Minimal API surface**: Extend the existing `Run`, `Replay`, and `Check` entry points instead of adding a parallel runner hierarchy.

## Architecture overview

```mermaid
flowchart LR
	subgraph Callers["Callers (shared scenario callback)"]
		TTest["go test (*testing.T / *testing.B)"]
		TFuzz["testing.F (Fuzz)"]
		PBT["rapid / homun"]
		CLI["Headless CLI / rapid.MakeFuzz"]
	end

	subgraph Entry["Entry points (explore.go)"]
		Run["Run / Replay (testing.TB)"]
		Check["Check (testing.TB, nil = headless)"]
	end

	subgraph Control["Control layer"]
		ReplayMode["Replay (static single plan)"]
		IoCMode["WithChooser (Layer 1 single dynamic run)"]
		StratMode["WithStrategy / NewBFSStrategy (Layer 2 ask-tell)"]
	end

	subgraph Engine["Single-iteration runtime (iter.go, watchdog.go)"]
		Bubble["Isolated synctest bubble or WithRealTime"]
		Decider["Static Plan lookup or serialized Chooser"]
		Watchdog["time.AfterFunc poll watchdog"]
		Hooks["HookPackets / HookAccept / WrapDialContext / WrapConn / Op / Point"]
	end

	subgraph Post["Post-processing (strategy.go, report.go)"]
		Reconstruct["effectivePlanLocked() Plan reconstruction"]
		Shrink["WithShrink / WithShrinkMatch (ddmin)"]
		Output["Report / *Error with Replay snippets"]
	end

	TTest --> Run
	TTest --> Check
	TFuzz --> Run
	PBT --> Check
	CLI --> Check

	Run --> Check
	Check --> ReplayMode
	Check --> IoCMode
	Check --> StratMode

	ReplayMode --> Engine
	IoCMode --> Engine
	StratMode --> Engine

	Engine --> Reconstruct
	Reconstruct --> Shrink
	Shrink --> Output
	Reconstruct --> StratMode
```

### Testing carrier (`testing.TB` and headless `Check(nil, ...)`)

`Run`, `Replay`, and `Check` accept `testing.TB`. `Run` and `Replay` panic on a nil `testing.TB` because they report failures and skips directly through `t.Fatalf` and `t.Skip`. `Check` accepts `nil` (and normalizes typed-nil pointers such as `(*testing.T)(nil)` via `normalizeTB`) to run headless inside `rapid.MakeFuzz` or standalone CLIs.

| Dependency | `*testing.T` | `*testing.B` or custom `testing.TB` | `nil` (headless) |
| --- | --- | --- | --- |
| `testing/synctest.Test` | Uses outer `*testing.T` | Local `var synT testing.T` | Local `var synT testing.T` |
| `x.Name()` | `<t.Name()>/run#<i>[<plan>]` | `<t.Name()>/run#<i>[<plan>]` | `headless/run#<i>[<plan>]` |
| `WithRealTime()` context | `t.Context()` | `t.Context()` | `context.Background()` |
| `T.Setenv` / `T.Chdir` guard | Probes `t.Setenv` for `t.Parallel()` | Probes `t.Setenv` for `t.Parallel()` | Skips parallel probe; still restores env and cwd |
| `T.ArtifactDir()` cleanup | `t.ArtifactDir()` + `t.Cleanup` | `t.ArtifactDir()` + `t.Cleanup` | Temp root removed via `defer` when `Check` returns |

### Layer 1: IoC decision primitive (`Chooser`)

`WithChooser(c Chooser)` executes a single dynamic iteration. At each eligible fault site, `explore` passes a `ChoicePoint` (`Site`, `At`, read-only `Actions`, `Injected`, `MaxFaults`) to `c`. Returning `""` passes without faulting; returning any action in `cp.Actions` injects that fault.

`ByteChooser(data []byte)` provides a zero-dependency adapter for `testing.F`. It defensively clones `data` and consumes sparse 2-byte `(skip, actionByte)` pairs. An empty slice executes the 0-fault baseline, and a 4-byte slice can reach deep fault points without exhausting `MaxFaults` on early sites. Truncating the slice removes faults directly, which aligns with Go's fuzzer shrinker.

### Layer 2: Ask-tell search primitive (`Strategy`)

`WithStrategy(newStrategy func(SearchConfig) Strategy)` replaces the default search loop in `Run` and `Check`. On each `Check` call, `explore` resolves all options into `SearchConfig{MaxFaults, MaxPerSite, MaxPlans}` and calls `newStrategy(cfg)` once.

Each call to `Strategy.Next()` returns an `Attempt`:

- When `Attempt.Chooser != nil`, the iteration runs dynamically and reconstructs `Outcome.Plan` from committed injections.
- When `Attempt.Chooser == nil`, the iteration executes the static `Attempt.Plan`.

After every iteration (passing, skipped, or failing), `Check` calls `Strategy.Observe(Outcome)`. `Outcome` carries the executed or reconstructed `Plan`, `Failures`, `AllTargetsFired`, `Observed` points within `MaxPerSite`, compact `Trace`, and `ReachedGoals`. The built-in shortest-first search is implemented on top of this same interface as `NewBFSStrategy(SearchConfig)` with no special-case BFS branch in `Check`.

### Orthogonal plan shrinking (`WithShrink` and `WithShrinkMatch`)

`WithShrink()` runs a post-failure minimization pass whenever a failing iteration has `Plan.Len() > 1`, is not an unrecovered stall, and is not `FailureReplay`, `FailureSometimes`, or `FailureNoFaults`. Shrinking is ignored in single-plan replay mode, passing `WithShrink()` after `WithShrinkMatch(...)` resets the custom matcher (last option wins), and shrink candidate runs are excluded from `Report.Runs` and `Error.TotalRuns`.

The minimizer checks the 0-fault baseline (`Plan{}`) first, then runs Zeller's delta-debugging (`ddmin`) over `Plan.Steps()` up to `max(64, 4*n*n)` candidate runs. By default it accepts a candidate only when the first failure has the same `FailureKind`. `WithShrinkMatch(match func(orig, cand Failure) bool)` allows callers to pin a stricter predicate, such as matching a specific assertion message so shrinking cannot collapse bug A into an unrelated bug B.

## Key design decisions and tradeoffs

### Why keep both `Chooser` and `Strategy`?

Neither seam replaces the other cleanly:

- `Strategy` cannot drive `testing.F`, `rapid`, or `homun` without inverting their outer loops across goroutines, which breaks `testing.F` and `rapid.T` contracts and prevents joint shrinking of workload inputs and faults.
- `Chooser` alone forces every ask-tell search algorithm to re-implement `Sometimes` aggregation, `WithMaxPlans` accounting, `WithKeepGoing`, `FailureNoFaults`, and `WIRETEST_EXPLORE_REPLAY` short-circuiting.

Having `Attempt` carry either a static `Plan` or a dynamic `Chooser` unifies both layers inside `executeIteration`: online strategies (`goptuna`, seeded random) use `Attempt.Chooser`, offline strategies (BFS, `go-bandit`) use `Attempt.Plan`, and both produce replayable `(Site, At)`-keyed `Plan` values.

### Why pass a factory `func(SearchConfig) Strategy` to `WithStrategy`?

Passing a pre-built `Strategy` instance created two bugs during design and review:

1. **Duplicate bounds**: Callers had to pass `maxFaults` both to the strategy constructor (`NewBFSStrategy(k)` or `banditStrategy{maxFaults: k}`) and to `WithMaxFaults(k)`, causing mismatches in `FailureNoFaults` and `PerSiteCapped`.
2. **Accidental state reuse**: Reusing a `WithStrategy(s)` option slice across two `Check` calls leaked queues, trial state, or seen-sets from the first run into the second.

Taking `func(SearchConfig) Strategy` gives every strategy a single source of truth from `explore.Option` and guarantees a fresh instance per `Check` call.

### Why keep `WithShrink` separate from `Strategy`?

BFS finds minimal counterexamples by construction. Every non-BFS strategy (TPE, bandits, MCTS, random) can discover a 5-fault failure where 2 or 3 faults are irrelevant. Keeping `WithShrink` / `WithShrinkMatch` outside `Strategy` preserves a 2-method `Strategy` interface (`Next` and `Observe`) and gives every strategy `(Site, At)`-keyed minimization without duplicating delta-debugging logic.

### Why accept `testing.TB` (with `nil`) instead of adding a `Runner` type?

A stateful `Runner` with `NewRunner` / `Close` would overlap with `WithChooser` and expand the public lifecycle model. Switching the stall watchdog to `time.AfterFunc` removed the per-call goroutine cost in tight `testing.F` loops, leaving cross-run `Sometimes` accumulation in external IoC loops as the only remaining `Runner` benefit. Callers that want cross-run `Sometimes` checks inside `rapid.Check` can sum `rep.Sometimes[name].TrueCount` across iterations in a few lines.

### Why `ByteChooser` uses sparse `(skip, action)` pairs

Dense 1-byte-per-point encoding forces a fuzzer to synthesize 50+ bytes to reach late fault sites and quickly burns `MaxFaults` on the first two points. Hash-indexed encoding (`hash(site, at) % len(data)`) is order-independent across concurrent sites, but breaks shrinking because shortening `data` remaps every hash bucket. Sparse `(skip, action)` pairs reach deep fault points in 4 bytes, map `[]byte{}` to baseline, and shrink cleanly when the fuzzer truncates or decrements bytes.

### Why Choice-Tape frameworks should pre-draw under concurrency or `recover()`

`explore` serializes concurrent `Chooser` invocations under `chooserMu`, which prevents data races in `rapid.T.Draw`. However, both `rapid` (`bufBitStream` `invalidData("overrun")`) and `homun` (`tape.OverrunSignal`) signal choice-tape exhaustion during shrinking by panicking with unexported sentinel values.

If a scenario calls `recover()` internally (as `gosnmp` does on send paths) or invokes a fault point from a worker goroutine (as `snmptest` or `sync.WaitGroup.Go` does), a lazy `Draw` inside `Chooser` will either have its overrun panic swallowed by the client library or crash the test process from the worker goroutine. Pre-drawing a decision slice on the main goroutine before calling `explore.Check` eliminates both hazards while keeping shrinking deterministic.

### Why `Plan` uses structs, standard JSON, and typed `*Step` builders instead of a custom DSL

`Plan` previously used a custom single-line token grammar (`<site>@<at>=<action>`, comma separators, `"none"` for baseline, and `%XX` percent escaping). That grammar required a hand-written parser, escaped IPv6 and reserved delimiters, and deferred spelling and syntax errors to runtime.

The current design separates three concerns cleanly:

1. **Core data representation (`Plan`, `Step`, JSON)**: `Plan` is constructed in Go from `Step{Site string, At uint64, Action string}` values via `NewPlan` or `MustPlan`. `Plan` implements `json.Marshaler` and `json.Unmarshaler` as a JSON array of `Step` objects (`[]` for baseline, with HTML escaping disabled so `->` stays readable). `WIRETEST_EXPLORE_REPLAY` decodes that standard JSON array with `DisallowUnknownFields` and `NewPlan` validation.
2. **Why `Step.Site` and `Step.Action` stay `string` in core**: Fault sites are an open set across operations, UDP packets, TCP accepts, dials, streams, and custom `T.Point` sites. Turning `Step.Site` into a fat struct would pull transport fields (`From`, `To`, `Dir`) back into core and allow invalid field combinations. Turning it into an interface would require JSON type tags and a registry. Keeping `Site` and `Action` as opaque strings preserves Go map-key comparability, deterministic lexicographic sorting, and zero `wiretest` imports in all core files (`explore.go`, `iter.go`, `t.go`, `op.go`, `plan.go`, `report.go`, `chooser.go`, `strategy.go`, `watchdog.go`).
3. **Outer typed `*Step` builders (`net.go`, `stream.go`, `op.go`)**: To catch misspelled action tokens (`"cut-out:32:reset"`, `"partial-reset:6"`) and site suffixes (`"udp:"`, `"tcp:"`, `":conn:read"`) at compile time without changing core types, each adapter layer exposes flat constructors that reuse the existing fault types and share the runtime site-naming helpers:
   - `PacketStep(from, to, at, PacketFault)` and `AcceptStep(client, server, at, AcceptFault)` normalize endpoints idempotently (bracketed IPv6 hosts, IPv4-mapped IPv6 unmapping, zone stripping, and client port stripping on accept).
   - `DialStep`, `DialWriteStep`, `DialReadStep`, `WriteStep`, `ReadStep`, and `OpStep` align directly with `WrapDialContext`, `WrapConn`, and `Op`/`BeginOp` (where `OpAction` is a closed `uint8` enum marshaled to `"fail-before"` / `"fail-after"` wire tokens). Every `*Step` builder rejects `at == 0` immediately. Providing `DialWriteStep` and `DialReadStep` alongside `DialStep` aligns with `WithDialSite` propagating `<dialSite>:conn` into `WithDialStreamOptions` and avoids colliding with the dial site itself.
   - Custom `T.Point` and custom site classifiers still construct `explore.Step{Site: ..., At: ..., Action: ...}` directly.
4. **Why failure reports emit raw `explore.Step{...}`**: `report.go` formats `replay (Go)` as `explore.Replay(t, explore.MustPlan(explore.Step{...}), fn)` rather than reverse-parsing `Site` and `Action` strings back into `*Step(...)` calls. Reverse parsing would re-introduce a partial string parser, couple `report.go` to adapter symbol names, and break 1:1 visual correspondence with the trace and `WIRETEST_EXPLORE_REPLAY` JSON.

### Internal `wiretest` adapter boundary

Core exploration files have zero `github.com/amikai/antlion/wiretest` imports, zero `init()` hooks, and zero package-global mutable state:

- `net.go` registers `HookPackets` and `HookAccept` independently using `iterState.claimHook(netHookKey{vnet, kind})`, attaching only the requested hook (`AddPacketHook` or `AddConnHook`) and its cleanup.
- `net.go` and `stream.go` pass `wiretestPkgPath` explicitly into `T.point` / `T.evalPoint` so stack-frame attribution skips `wiretest` frames across `wiretest.Net` callbacks and outer `wiretest.WrapConn` compositions without coupling core files to `wiretest`.
- `stream.go` wraps standard `net.Conn` and `DialFunc` values and imports `wiretest` only for `wiretest.Direction` in its public `TransferInfo` and `TransferCustom` types (plus sharing `wiretestPkgPath` for stack-frame attribution).

## Core runtime invariants

1. **Mode precedence**: `WithReplay` > `WIRETEST_EXPLORE_REPLAY` (JSON `[]Step`) > `WithChooser` / `WithStrategy` > default `NewBFSStrategy`. Passing both `WithChooser` and `WithStrategy` panics immediately.
2. **Strict lock ordering**: `iterState.chooserMu` (allocated inside `runBody` as a bubble-local `lock.ChanMutex` so waiters stay durably blocked in `testing/synctest`) is always acquired outside `iterState.mu`. `watchdog`, `Log`, `Fatal`, and `Cleanup` acquire only `iterState.mu`, so a slow or stalled `Chooser` never blocks stall diagnostics.
3. **Boundary enforcement**: `decideChooser` short-circuits to pass without invoking `Chooser` when `maxFaults == 0`, `len(fired)+pendingFaults >= maxFaults`, or `maxPerSite > 0 && at > maxPerSite`. Returning a non-empty action outside `cp.Actions` stores the message in `iterState.contractPanic` before panicking, so `Check` always re-panics even if an intermediate child goroutine runs `recover()`.
4. **Unique `(Site, At)` replay fidelity**:
   - `BeginOp(site, opts...)` evaluates `FailBefore()` (`["fail-before"]`) and `FailAfter()` (`["fail-after"]`) under one `(Site, At)` counter, respecting `ReadOnly()` / `WithOpActions(...)` both during exploration and replay, counting a fault point only when an enabled boundary is evaluated, injecting at most once, and panicking on duplicate or out-of-order calls.
   - Deferred `TransferDropSilent` and `TransferPartialReset(maxBytes > 0)` on `Conn.Read` reserve `pendingFaults++` before `raw.Read` and refund via `defer` on `n == 0` (EOF, deadline, or error) or a recovered panic in `raw.Read`, so unfired reads never consume `MaxFaults`, reset the connection, or pollute the reconstructed `Plan`. When `TransferPartialReset(maxBytes > 0)` reads `n > 0` bytes alongside `io.EOF`, it commits the fault, resets the connection, and returns `(n, syscall.ECONNRESET)` so clean EOF cannot mask the injected RST.
   - `effectivePlanLocked()` builds the `Plan` from committed `s.injected` entries in `recordFailure`, `ensureFailureRecorded`, `recordStall`, `collectIterResult`, `x.Plan()`, and `x.Name()`. Stalls and deadlocks under dynamic `Chooser` mode report the exact faults that fired before the hang.
5. **Watchdog and scenario exit safety**: `watchdog` schedules a `time.AfterFunc` timer at `poll := min(max(timeout/4, 1ms), 25ms)` and re-arms only while the iteration runs. Fast iterations finish before the first timer fires with zero background goroutines; stalled iterations fire within `timeout + poll`. Each `OnStall` callback runs under its own `defer recover()` so a panicking hook records its failure in the stall logs without crashing the test binary or skipping later hooks. `executeIteration` waits up to `grace := min(max(stallTimeout, 350ms), 5s)` for both the `OnStall` callback goroutine and the scenario bubble to finish; if either exceeds grace, it marks `unrecoveredStall = true` so `Check` halts immediately (including `WithKeepGoing` and `WithShrink`) without overlapping a still-running callback or wedged bubble. `stop()` waits for any in-flight watchdog timer check so `leaktest` reports zero leaked goroutines on recovered runs. Scenario goroutines track normal completion across `runScenario` and `runCleanups` so a bare `runtime.Goexit()` (such as calling `Fatal` on the outer `*testing.T`) fails with `FailureAssertion` instead of passing silently.
6. **Shrinker isolation**: `shrinkFailure` uses a fresh `sometimesTable` (preventing shrink candidates from mutating `Report.Sometimes`), excludes shrink candidate runs from `Report.Runs` and `Error.TotalRuns`, allocates unique `run-<idx>-<n>` `ArtifactDir` subdirectories via `hostStateGuard.usedRunDirs`, and halts immediately (including `WithKeepGoing`) if any candidate hits an unrecovered stall.

## Non-goals and future boundaries

The following capabilities are intentionally excluded from this design. Each has a clear additive path if needed later:

- **Parallel multi-core iteration execution (`WithWorkers(n)`)**: `Check` currently runs iterations sequentially. Parallelizing `Next` / `Observe` requires locking strategy calls and forbidding process-global `T.Setenv` / `T.Chdir` under `WithWorkers > 1`, without changing `Strategy`.
- **Continuous fault parameters**: `ChoicePoint.Actions` is a finite discrete `[]string` set so every injected action is validated and replayable as a `Step`. Exploring continuous parameters (arbitrary millisecond delays or byte offsets) would require a parameterized decision point alongside `Point`.
- **White-box compiler edge coverage in `Outcome`**: Go does not expose `internal/fuzz` coverage bitmaps to third-party packages. Coverage-guided fuzzing uses Layer 1 (`testing.F` + `ByteChooser`). If Go exposes coverage APIs later, fields can be added to `Outcome` without breaking callers.
- **Built-in advanced search algorithms**: `wiretest/explore` ships only `NewBFSStrategy` and `ByteChooser`. Optimizers, bandits, and PBT engines remain external.
- **Nested `synctest.Test` bubble execution**: Calling `explore` inside an existing bubble (including `rapid.SyncTest`) remains rejected so every iteration owns an isolated virtual clock and goroutine bubble.
- **Automatic topology fault search**: Directed partitions, host crashes, host pauses, and link holds are separate hook work; once added as fault sites, existing strategies and `WithShrink` will search them automatically.

## Verification strategy

Verification is split into two tiers to preserve root-module zero-dependency hygiene:

1. **Root contract suite (`wiretest/explore/*_test.go`, zero external dependencies)**:
   - BFS parity with prior `planner` (including `k = 1` concurrent `preFirst` pairing and `DiscoveredPlans`).
   - `Chooser` limits (`MaxFaults`, `MaxPerSite`, `PerSiteCapped`), `BeginOp`, deferred `TransferDropSilent` EOF refund, `-race` concurrent serialization, child-goroutine `recover()` contract panic propagation, and replay round-trips across assertion, panic, deadlock, and stall failures.
   - `testing.TB` and headless (`Check(nil, ...)`, typed-nil `(*testing.T)(nil)`, `*testing.B`) under both `synctest` and `WithRealTime`.
   - `Strategy` factories (`SearchConfig` forwarding, fresh instances per call, `WithMaxPlans` truncation including repeated baseline attempts, `FailureNoFaults`), `WithShrink` / `WithShrinkMatch`, `AfterFunc` watchdog timing, `TestPublicGoDoc`, `TestNoDirectSyncMutexInRootModule`, `deadlocktest`, `staticcheck`, and Go 1.26 (`min-go`) compatibility.
2. **Cross-ecosystem compatibility suite (`test/examples/explore_adapters_test.go`)**:
   - Exercises five distinct external drivers against two shared scenarios (the real `gosnmp`/`snmptest` failover scenario and a 3-fault concurrent quorum scenario that passes default `MaxFaults = 2` BFS):
     - Go stdlib `testing.F` (`ByteChooser`)
     - `pgregory.net/rapid` (`rapid.Check` and headless `rapid.MakeFuzz`)
     - `github.com/ironpark/homun`
     - `github.com/c-bata/goptuna` (TPE ask-tell optimizer + `WithShrink`)
     - `github.com/alextanhongpin/go-bandit` (UCB1 bandit + `WithShrink`)
   - Every adapter catches the target multi-fault bug deterministically under `-race` with zero leaked goroutines, and every extracted `Plan` reproduces the failure in one `explore.Replay` run.
