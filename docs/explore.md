# Exploring multi-fault bugs with `wiretest/explore`

> Experimental: `wiretest/explore` may still change its API before v1.

A hand-written fault test picks one moment to break the network. When a client survives that single drop, the test passes even if a second drop on the fallback path breaks it. [`wiretest/explore`](../wiretest/explore) runs the same scenario inside `testing/synctest` bubbles across the 0-fault baseline and bounded 1- and 2-fault plans shortest-first, then reports the smallest plan that fails.

This guide walks through two runnable examples in [`test/examples`](../test/examples):

- [`TestExploreSNMPFailover`](../test/examples/explore_snmp_failover_test.go): `gosnmp` and `snmptest` over UDP (`HookPackets`).
- [`TestExploreMQTTQoS2Reconnect`](../test/examples/explore_mqtt_qos2_test.go): `comqtt` v2 and `paho.golang/packets` over TCP (`WrapDialContext`).

## Quick start

Call `explore.Run` directly from a standard `func TestXxx(t *testing.T)` test (never from inside `synctest.Test`; `explore.Run` creates one isolated bubble per iteration):

```go
func TestClientRetriesPacketLoss(t *testing.T) {
	explore.Run(t, func(x *explore.T) {
		retried := x.Goal("retried-after-loss")

		vnet := wiretest.NewNet(1)
		x.Cleanup(func() { _ = vnet.Close() })

		srv := vnet.MustListenPacket("udp", "10.0.0.1:9000")
		x.HookPackets(vnet, explore.WithPacketServers(srv.LocalAddr()))

		// Start your server and run your client against vnet.
		// Call retried.Reach() inside the recovery branch.
	})
}
```

## When to use `explore`

Pick the testing layer that matches the bug class you want to catch:

- **Use `explore`** for bounded, deterministic shortest-first fault search on packet drops, dial failures, TCP accept faults, stream transfer resets, and operation hooks (`Op`, `RunOp`, `BeginOp`). Every failure prints copy-pasteable Go (`explore.MustPlan`) and CLI (`WIRETEST_EXPLORE_REPLAY` JSON) replay snippets.
- **Use hand-written `wiretest` scripts** for topology scenarios that `explore` does not search yet (multi-node partitions, host crashes, link holds, or exact virtual-time sequences like [`TestK8sLeaderElection`](../test/examples/k8s_leaderelection_test.go)).
- **Use `rapid`** for arbitrary stateful interleavings across concurrent actions and clock advances (like [`TestRapidFencedLeaseSafety`](../test/examples/rapid_fencing_test.go)).

## Attaching hooks

Pick the hook layer that matches the transport you want to fault:

- **UDP datagrams**: `x.HookPackets(vnet, explore.WithPacketServers(primaryAddr, backupAddr))` normalizes ephemeral client ports so retries across fresh sockets share one site key (`udp:<clientIP>-><serverIP:port>`).
- **TCP accept side**: `x.HookAccept(vnet)` faults accepted server connections with resets, closes, inbound drops, cuts, or stalls. Use `explore.WithAcceptFilter` to target a specific listener address when multiple listeners share `vnet`.
- **TCP client side**: `x.WrapDialContext(host.DialContext, "dial:mqtt", ...)` faults dials and wraps dialed stream connections with read or write faults (`TransferReset`, `TransferClose`, `TransferDropSilent`, `TransferPartialReset`, `TransferStall`, `TransferFail`). Connections that implement `net.PacketConn` (UDP sockets) pass through unwrapped. Use `WithDialSite` to classify dials for the full connection lifecycle (returning `ok=false` or `""` skips both dial faults and stream wrapping; returning `(dialSite, true)` sets `DialInfo.Site` and propagates `<dialSite>:conn` into `WithDialStreamOptions`, still overridable by `WithTransferSite`). Use `WithDialFilter` when you only want to filter dial faults while still wrapping the resulting stream connection. Multiple `WithDialStreamOptions` calls append their stream options in order. If `ctx` is already canceled on entry, `WrapDialContext` returns `(nil, ctx.Err())` immediately without invoking `WithDialSite`, `WithDialFilter`, dial fault points, or `dial`. If the underlying dialer returns `(conn, err)` with a non-nil `err`, `WrapDialContext` returns `(nil, err)`.
- **Single stream connection**: `x.WrapConn(conn, "stream", ...)` turns `Read` and `Write` calls into systematic fault points. Unlike `wiretest.WrapConn`, it does not expose manual fault controls (`Fail`, `Stall`, `DropNext`).
- **Operation boundaries**: `x.Op(site, opts...)`, `x.RunOp(site, effect, opts...)`, and `x.BeginOp(site, opts...)` evaluate pre-effect (`OpFailBefore`) and post-effect (`OpFailAfter`) faults returning the closed `OpAction` (`uint8`) enum (`OpPass`, `OpFailBefore`, `OpFailAfter`). Pass `ReadOnly()` or `WithOpActions(...)` on any of the three to restrict explored and replayed fault modes. Merely calling `BeginOp` without evaluating an enabled `FailBefore` or `FailAfter` boundary does not count as a fault point.

Keep three lifecycle rules in mind:

- Register `x.Cleanup(func() { _ = vnet.Close() })` **before** starting servers whose helpers register their own `x.Cleanup(server.Close)`. Cleanups run LIFO, so closing the server before `vnet` avoids spurious `use of closed network connection` errors from receive loops.
- Close idle client pools in `x.Cleanup` (for example, `transport.CloseIdleConnections()` on `net/http.Transport`) so background worker goroutines exit cleanly before the `testing/synctest` bubble closes.
- Create fresh client and server state inside each `func(x *explore.T)` iteration. Reusing structs that hold a `chan`, `time.Timer`, `sync.WaitGroup`, or mutable request counters across iterations either leaks state between runs or panics across `testing/synctest` bubble boundaries. Third-party packages that cache `*time.Timer` or channels in a package-global `sync.Pool` (such as `hashicorp/yamux`) trigger the same cross-bubble panic; pass `explore.WithRealTime()` for those clients. Even with `WithRealTime()`, calling `Run`, `Replay`, or `Check` from inside an existing `synctest.Test` bubble fails immediately with `FailureAssertion`.
- `x.Setenv` and `x.Chdir` restore the host environment and working directory after all `x.Cleanup` callbacks finish, so cleanup code sees the iteration's environment and directory.
- Multi-axis wrappers accept zero arguments to disable one axis (`WithDialFaults()`, `WithWriteFaults()`, `WithReadFaults()`), whereas single-axis hooks panic on zero arguments (`WithPacketFaults`, `WithAcceptFaults`, `WithOpActions`). Passing a nil classifier to `With*Site`, a nil address to `WithPacketServers`, an empty/`"pass"` name or nil callback to `*Custom`, `at == 0` to any `*Step` builder, or calling `OpScope.FailBefore`/`FailAfter` out of order or twice panics immediately.

## Reading a minimal counterexample

In [`TestExploreSNMPFailover`](../test/examples/explore_snmp_failover_test.go), a `gosnmp` client queries a primary agent and falls back to a backup agent. With `Retries: 0` on both, any single drop succeeds via the backup. `explore.Check` with `WithMaxFaults(2)` runs shortest-first and stops at the first 2-fault failure:

```text
explore: TestExploreSNMPFailover/FindsMinimalTwoFaultCounterexample failed on run 3 [assertion] (plan: [{"site":"udp:10.0.0.10->10.0.1.1:16100","at":1,"action":"drop"},{"site":"udp:10.0.0.10->10.0.1.2:16100","at":1,"action":"drop"}])
  assertion failed at explore_snmp_failover_test.go:67: failover query failed (primaryRetries=0 backupRetries=0): request timeout (after 0 retries): max retries exceeded
  injected faults (2/2 fired):
    [1] t=+0s udp:10.0.0.10->10.0.1.1:16100@1=drop at marshal.go:277 (github.com/gosnmp/gosnmp.(*GoSNMP).sendOneRequest)
    [2] t=+40ms udp:10.0.0.10->10.0.1.2:16100@1=drop at marshal.go:277 (github.com/gosnmp/gosnmp.(*GoSNMP).sendOneRequest)
  recent fault points (2 shown):
    1. t=+0s udp:10.0.0.10->10.0.1.1:16100@1 -> drop (marshal.go:277) [FAULT 1]
    2. t=+40ms udp:10.0.0.10->10.0.1.2:16100@1 -> drop (marshal.go:277) [FAULT 2]
  replay (CLI):
    WIRETEST_EXPLORE_REPLAY='[{"site":"udp:10.0.0.10->10.0.1.1:16100","at":1,"action":"drop"},{"site":"udp:10.0.0.10->10.0.1.2:16100","at":1,"action":"drop"}]' go test -v -run '^TestExploreSNMPFailover$/^FindsMinimalTwoFaultCounterexample$'
  replay (Go):
    explore.Replay(t, explore.MustPlan(explore.Step{Site: "udp:10.0.0.10->10.0.1.1:16100", At: 1, Action: "drop"}, explore.Step{Site: "udp:10.0.0.10->10.0.1.2:16100", At: 1, Action: "drop"}), fn)
```

In [`TestExploreMQTTQoS2Reconnect`](../test/examples/explore_mqtt_qos2_test.go), a publisher talks to a real `comqtt` v2 broker (which includes the fix for [wind-c/comqtt#246](https://github.com/wind-c/comqtt/issues/246)). A publisher that stops retrying after a mid-handshake reset fails on run 4 with a 1-fault counterexample:

```text
explore: TestExploreMQTTQoS2Reconnect/FindsMinimalOneFaultCounterexample failed on run 4 [assertion] (plan: [{"site":"dial:mqtt:conn","at":3,"action":"reset"}])
  assertion failed at explore_mqtt_qos2_test.go:129: QoS 2 publish did not complete
  injected faults (1/1 fired):
    [1] t=+0s dial:mqtt:conn@3=reset at net.go:858 (net.(*Buffers).WriteTo)
  recent fault points (4 shown):
    1. t=+0s dial:mqtt@1 -> pass (explore_mqtt_qos2_test.go:85)
    2. t=+0s dial:mqtt:conn@1 -> pass (net.go:858)
    3. t=+0s dial:mqtt:conn@2 -> pass (net.go:858)
    4. t=+0s dial:mqtt:conn@3 -> reset (net.go:858) [FAULT 1]
```

## Replaying a plan

Set `WIRETEST_EXPLORE_REPLAY` to a JSON array of `explore.Step` objects (`[]` for baseline) to reproduce one plan from the command line, or pin a struct `Plan` as a regression test with `explore.Replay`. For built-in hooks, use the typed step builders (`PacketStep`, `AcceptStep`, `DialStep`, `DialWriteStep`, `DialReadStep`, `WriteStep`, `ReadStep`, `OpStep`) so site prefixes and fault action names are checked at compile time:

```go
explore.Replay(t, explore.MustPlan(
	explore.PacketStep("10.0.0.10", "10.0.1.1:16100", 1, explore.PacketDrop()),
	explore.PacketStep("10.0.0.10", "10.0.1.2:16100", 1, explore.PacketDrop()),
), runScenario(0, 1))
```

Custom `T.Point` sites or custom site classifiers construct `explore.Step{Site: ..., At: ..., Action: ...}` directly.

Each built-in hook derives its default `Step.Site` string as follows (IPv6 host addresses are bracketed, IPv4-mapped IPv6 addresses are unmapped, and zone identifiers are stripped):

| Hook | Default `Step.Site` | Typed builder |
| --- | --- | --- |
| `HookPackets` (default) | `udp:<fromIP:port>-><toIP:port>` | `PacketStep(from, to, at, fault)` |
| `HookPackets` (`WithPacketServers`) | `udp:<clientIP>-><serverIP:port>` / `udp:<serverIP:port>-><clientIP>` | `PacketStep(from, to, at, fault)` |
| `HookAccept` | `tcp:<clientIP>-><serverIP:port>` | `AcceptStep(client, server, at, fault)` |
| `WrapConn` (`Write` / `Read`) | `<site>` / `<site>:read` | `WriteStep` / `ReadStep` |
| `WrapDialContext` (dial / `Write` / `Read`) | `<site>` / `<site>:conn` / `<site>:conn:read` | `DialStep` / `DialWriteStep` / `DialReadStep` |
| `Op`, `RunOp`, `BeginOp` | `<site>` | `OpStep(site, at, action)` |

Prefer the typed builders in Go code so site prefixes and fault action tokens are checked at compile time; read raw `Step.Site` strings mainly when inspecting traces, JSON plans, or custom `T.Point` sites.

`Replay` fails with `FailureReplay` if any scheduled step never fires during a passing run. In the SNMP example, setting `primaryRetries=1` recovers from the first drop on primary and never contacts backup, so the second step (`PacketStep("10.0.0.10", "10.0.1.2:16100", 1, PacketDrop())`) goes unfired and `Replay` flags the mismatch instead of silently passing. Pinning `(0, 1)` keeps both steps live: primary drops and fails over, backup drops attempt 1 and succeeds on retry.

## Preventing false greens with `Sometimes` and `Goal`

A passing `explore.Run` only proves no explored plan tripped an assertion. If a retry or failover branch was never reached, the test can pass without exercising recovery. Register `x.Goal("...")` unconditionally at the start of the scenario and call `Reach()` inside the recovery branch:

```go
failedOver := x.Goal("failed-over-to-backup")
retriedPrimary := x.Goal("retried-on-primary")
```

For `TestExploreSNMPFailover/PassesWithRetriesAndFailover` (`WithMaxFaults(2), WithMaxPerSite(2)`), the sweep passes across 7 runs (6 fault plans) with `retried=2` and `failover=4`. For `TestExploreMQTTQoS2Reconnect/PassesWithPersistentQoS2Retry` (`WithMaxFaults(1), WithMaxPerSite(8)`), it passes across 9 runs (8 fault plans) with `retried=8` and `resumedPubrel=2`, exercising resets during CONNECT, PUBLISH, and PUBREL without duplicate delivery. If a goal stays unreached in every passing run, `explore.Run` fails with `FailureSometimes`.

## Pluggable strategies and external drivers

`Run`, `Replay`, and `Check` accept any `testing.TB`, and `Check(nil, ...)` runs headless without a test harness (for example inside `rapid.MakeFuzz` or a standalone tool). Two orthogonal extension points plug external engines into the same scenario callback without adding dependencies to the root module:

- **Single-run dynamic chooser (`WithChooser`, `ByteChooser`)**: For inversion-of-control frameworks that own the outer loop and shrinking (`testing.F`, `rapid`, `homun`), pass `explore.WithChooser(c)`. `explore` serializes concurrent calls to `c`, reconstructs the replayable `Plan` from committed injections (including stalls and deadlocks), and ships `explore.ByteChooser` for sparse `(skip, action)` fuzz slices. When pairing Choice-Tape frameworks (`rapid`, `homun`) with scenarios that call `recover()` internally (such as `gosnmp`) or hit fault points from background goroutines (such as `snmptest`), pre-draw the decision slice on the main goroutine so tape-overrun panics are neither swallowed nor raised off-goroutine.
- **Ask-tell search strategy (`WithStrategy`, `SearchConfig`, `NewBFSStrategy`)**: For search loops driven by `explore.Run` or `explore.Check` (TPE optimizers, bandits, coverage-guided mutators), pass a factory `func(explore.SearchConfig) explore.Strategy` implementing `Next() (Attempt, bool)` and `Observe(Outcome)`. The factory receives resolved `MaxFaults`, `MaxPerSite`, and `MaxPlans` bounds once per call. The built-in shortest-first BFS is exposed as `explore.NewBFSStrategy`.
- **Post-failure plan shrinking (`WithShrink`, `WithShrinkMatch`)**: Pair `WithShrink()` with any non-shortest-first chooser or strategy to delta-debug a multi-fault counterexample down to a 1-minimal `Plan` of the same `FailureKind`, or use `WithShrinkMatch(func(orig, cand Failure) bool)` to preserve a specific failure signature. Passing `WithShrink()` after `WithShrinkMatch(...)` resets the matcher (last option wins). Shrinking is ignored in replay mode, and shrink candidate runs are excluded from `Report.Runs` and `Error.TotalRuns`.
- **Reachability checks on replay (`WithAssertSometimes`)**: Pair `WithAssertSometimes()` with `Replay`, `WithReplay`, or `WithChooser` to enforce registered `T.Sometimes` and `T.Goal` assertions outside full exploration. When every executed iteration skips (`x.Skip`/`x.Skipf`/`x.SkipNow`), reachability checks are skipped too and `Run`/`Replay` skip the outer test cleanly.

See [`test/examples/explore_adapters_test.go`](../test/examples/explore_adapters_test.go) for runnable adapters covering `testing.F`, `rapid`, `homun`, `goptuna`, and `go-bandit` against both the SNMP failover scenario and a 3-fault concurrent quorum scenario that passes default `MaxFaults=2` BFS. For the design rationale, runtime invariants, non-goals, and future extension boundaries behind these seams, see [docs/explore-architecture.md](explore-architecture.md).

## Current limits

- **No topology fault exploration.** `explore` searches packet, dial, accept, stream transfer, and `Op` faults. It does not automatically explore directed partitions, host crashes, host pauses, or link holds.
- **Default BFS has occurrence caps.** The default `NewBFSStrategy` runs breadth-first up to `WithMaxFaults` (default 2), capped per site by `WithMaxPerSite` (default 3; check `Report.PerSiteCapped`) and optionally globally by `WithMaxPlans` (`Report.Truncated`; counts dynamic `Attempt.Chooser != nil` runs and repeated baseline attempts emitted by custom strategies). Concurrent out-of-order discovery pairs independent sites at `k = 1` (for 2-fault plans) and does not generalize to 3 or more concurrent sites under `WithMaxFaults(>=3)`; use `WithChooser` or `WithStrategy` (plus `WithShrink`) to search deeper concurrent combinations.
- **Stall configuration and unrecovered stalls.** A malformed `WIRETEST_EXPLORE_STALL` duration fails immediately with `FailureStall` and `Report.Runs == 0`. Panics inside `OnStall` callbacks are recovered individually and recorded in the failure logs so later recovery callbacks still run. When either a stalled iteration or an `OnStall` callback fails to exit within the grace window, `Check` marks the stall unrecovered and stops immediately (even under `WithKeepGoing` or `WithShrink`) instead of starting another iteration on top of the live stalled bubble or still-running callback; the wedged goroutine remains blocked until the test process exits.
- **Stdlib caller resolution on vectored writes.** When a client writes through `net.Buffers.WriteTo` (as `paho.golang/packets` does), injected fault frames report `net.go:858` rather than the caller line in the test or client package.
- **Goroutine scheduling stays nondeterministic.** `testing/synctest` makes virtual time deterministic, while Go still schedules runnable goroutines in nondeterministic order.
