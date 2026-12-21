---
name: wiretest-synchronization
description: Formally verifies wiretest PipeConn, FaultConn, and Net lock ordering, blackhole partition isolation, half-close and reset semantics, waiter wakeups, and testing/synctest progress with TLA+ and TLC. Run whenever editing or reviewing wiretest/pipe.go, wiretest/fault.go, or wiretest/net.go.
---

# Wiretest synchronization, partition, and synctest progress verification

This skill checks the concurrent synchronization protocol of `wiretest` with TLA+ and `TLC` `v1.7.4`. It extracts synchronization facts directly from the Go AST of `wiretest/pipe.go`, `wiretest/fault.go`, and `wiretest/net.go`.

## Coverage and sync record

The last confirmed sync commit is `d48a67d`. Advance the sync commit and pinned digests only after `WiretestSync.tla` matches the updated Go critical sections and passes `--thorough`. When covered files change without a recheck, run `/maintain-formal-verification-skill`.

CI enforces these LF-normalized SHA-256 digests with `--strict-drift`:

- `wiretest/pipe.go` has digest `18024f0934a93e439ac219224391f15197fa0b97919bfb440ad94f76cf03ae31`. Covered functions are `newAddressedPipePair`, `newPairCloseTracker`, `(*PipeConn).lockHalves`, `(*PipeConn).Reset`, `(*PipeConn).SetDeadline`, `(*pipeHalf).setBlocked`, `(*pipeHalf).localReadErrLocked`, `(*pipeHalf).writeErrLocked`, `(*pipeHalf).acquireWrite`, `(*pipeHalf).read`, `(*pipeHalf).write`, `(*pipeHalf).closeRead`, `(*pipeHalf).closeWrite`, `(*pipeHalf).resetReadLocked`, and `(*pipeHalf).resetWriteLocked`.
- `wiretest/fault.go` has digest `4fc6f0d028f9a61616fd6b302574c51d575be5b725f1ab0e4d6c00a06acac71e`. Covered functions are `(*faultGate).closeLocked`, `(*faultGate).closeReadLocked`, `(*faultGate).closeWriteLocked`, `(*faultGate).disconnectLocked`, `(*faultGate).acquireDir`, `(*faultGate).waitUntil`, `(*FaultPacketConn).Close`, `(*FaultConn).Close`, and `(*FaultConn).Reset`.
- `wiretest/net.go` has digest `7687ce7da8b02d4a21aa21008bc705d442ed267fa7e82d39c19ae0bb5fe24320`. Covered functions are `(*Net).dialTCP`, `(*Net).removeStream`, `(*Net).SetPartition`, `(*Net).Isolate`, `(*Net).HealAll`, `(*Net).syncActiveStreamsLocked`, and `(*Net).Close`.

Check whether covered files or `SKILL.md` drifted from the pinned digests:

```sh
go run ./.agents/skills/wiretest-synchronization/scripts/check.go --strict-drift
```

## Run the check

Run the fast default check from the repository root:

```sh
go run ./.agents/skills/wiretest-synchronization/scripts/check.go
```

Before you commit edits to covered files, run the full-duplex sweep with strict drift detection:

```sh
go run ./.agents/skills/wiretest-synchronization/scripts/check.go --thorough --strict-drift
```

The `scripts/check.go` runner parses `wiretest/pipe.go`, `wiretest/fault.go`, and `wiretest/net.go` with `go/parser` and `go/ast` and writes `CodeFacts.tla` into a temporary directory outside the repository. It verifies `tla2tools.jar` `v1.7.4` against SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` and runs TLC with deadlock detection enabled.

To inspect a counterexample or render the lifecycle diagram, stage the model files and `CodeFacts.tla` in a scratch directory outside the repository:

```sh
go run ./.agents/skills/wiretest-synchronization/scripts/check.go --export-dir /tmp/wiretest-tla-stage
```

Read every TLA+ result with `/statechart` on the staged `WiretestSync.tla`, `WiretestChart.cfg`, and `WiretestView.mjs` files in `/tmp/wiretest-tla-stage`.

## Verified properties and harms

1. **NoLockOrderCycle.** Multi-lock operations acquire `Net.mu`, then `pipeHalf[0].mu`, then `pipeHalf[1].mu`, and `pairCloseTracker.fire` plus `(*Net).Close` stream teardown run after releasing `pipeHalf.mu` and `Net.mu`. Reversing either lock boundary causes an AB-BA deadlock between concurrent `Reset` or `SetDeadline` calls, or between `PipeConn.Close` and `Net.SetPartition`.
2. **NoSynctestBusySpin.** When `pipeHalf.blocked` is true, `read`, `acquireWrite`, and `write` set peer close and `readable` channels to `nil` before `waitDeadline`. Leaving an already-closed peer channel active while `blocked` prevents loop exit causes `select` to spin without blocking and freezes the `testing/synctest` clock.
3. **PartitionBlackholeIsolation.** An active `Net` partition prevents TCP handshakes, buffered bytes, `io.EOF`, `syscall.ECONNRESET`, and `io.ErrClosedPipe` from reaching the peer, while local `Close` and local deadlines still return immediately. Leaking peer signals across a blackhole partition breaks split-brain and retry tests.
4. **NoStrandedWaiterAfterHealOrClose.** Unblocking a half or healing a `Net` partition signals `readWake`, `writeWake`, and `partWake`, and closing or disconnecting a `faultGate` closes `closedCh` and directional close channels. Dropping any signal leaves a blocked reader, backpressured writer, partitioned `DialContext`, or delayed `FaultConn` call hung indefinitely.
5. **HalfCloseAndResetSemantics.** `CloseWrite` retains unread FIFO bytes until the peer drains them before `io.EOF`, `Reset` and `CloseRead` discard unread bytes, and `Read` checks `net.ErrClosed` then `os.ErrDeadlineExceeded` then `syscall.ECONNRESET` before data or `io.EOF`. Skipping buffer discard or changing error order breaks TCP half-close and RST semantics.
6. **StreamRegistryCleanOnTeardown.** After all four half-directions close, a partitioned dial cancels, or `Net.Close` runs, `Net` deletes the stream entry and frees the client ephemeral TCP port. Leaking either registration produces false `syscall.EADDRINUSE` errors or stale partition updates on closed streams.

## Bounds and exclusions

- **Default scope in `WiretestSync.cfg`.** Explores `101,906` distinct states across one TCP stream pair over two ordered `pipeHalf` buffers with `DataHalves = {0}`, `BufMax = 1`, `MaxWrites = 1`, and `MaxChunkSize = 2`. Includes a second concurrent writer on `acquireWrite`, one `Net` partition and heal cycle, concurrent dual-lock `Reset` and `SetDeadline`, read and write deadlines, `faultGate` waiters, and two-phase `Net.Close`.
- **Thorough scope in `WiretestThorough.cfg`.** Explores `1,525,431` distinct states with `DataHalves = {0, 1}`, `BufMax = 1`, `MaxWrites = 2`, and `MaxChunkSize = 1` for full-duplex concurrent reads, writes, independent four-half closes, directional partitions, dual-lock operations, `faultGate` waiters, and `Net.Close`.
- **Chart scope in `WiretestChart.cfg`.** Explores `351` distinct states for the single-direction dial, partition, heal, FIFO write, half-close drain, and teardown state diagram.
- **Exclusions.** Leaves out UDP `PacketEndpoint` queueing, the lazy `(*Net).runScheduler` packet delivery loop and `packetHeap` ordering, PRNG statistical distributions in `math/rand/v2`, and host-port string parsing in `parseVirtualHostPort`. Unit tests, `-race` `synctest` checks, `rapid` property suites, and `FuzzNetDeterminism` in `wiretest/net_test.go` cover those paths.

## Distinguish a product bug from model drift

1. Inspect the shortest counterexample path with `/statechart`.
2. Replay each transition inside a `synctest.Test` in `wiretest/pipe_test.go`, `wiretest/fault_test.go`, or `wiretest/net_test.go`.
3. If the Go test deadlocks, freezes the `synctest` clock, leaks peer state across a partition, strands a waiter, reorders errors, or leaks a client port, fix `wiretest`. Never weaken the TLA+ invariant to make a broken run pass.
4. If an intentional Go change added a guard or changed lock boundaries so the counterexample cannot occur, update `scripts/check.go` and `model/WiretestSync.tla` to match the new critical sections. Confirm each invariant still fails when its guard is broken, rerun `--thorough`, and update the sync commit and pinned SHA-256 digests in `scripts/check.go` and `SKILL.md`.
