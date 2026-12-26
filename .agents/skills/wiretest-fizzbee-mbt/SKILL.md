---
name: wiretest-fizzbee-mbt
description: Formally checks wiretest.Net TCP dial, partition, isolation, hold, release, accept, cancel, timeout, port reuse, and StreamStats behavior with FizzBee and executes model-based tests against real wiretest.Net inside testing/synctest bubbles. Run whenever editing or reviewing wiretest/net.go.
---

# Wiretest TCP dial FizzBee model check and model-based testing

This skill checks the TCP dial, link fault, listener accept, teardown, port reuse, and `StreamStats` state machine of `wiretest.Net` with FizzBee `v0.6.1`, then executes model-based tests against the real `wiretest.Net` implementation with `fizzbee-mbt` `v0.2.0` inside `testing/synctest` bubbles. The Go test adapter lives in an isolated Go module under `mbt/` so the root `go.mod` and `go.sum` stay unchanged.

## Coverage and sync record

The last confirmed sync commit is `8765bf5`. Advance the sync commit and pinned digest only after `model/WiretestNetDial.fizz` and `mbt/wiretest_net_dial_adapters.go` match the updated Go code and pass `--thorough --strict-drift --check-scaffold`.

The runner checks the LF-normalized SHA-256 digest of the covered file with `--strict-drift`:

- `wiretest/net.go` has digest `89285c76b44597295295749ac9e8c2bb7ca71f6b48632b300494fdb4e7255acd`. Covered paths are `(*Net).Listen`, `(*Net).DialFromContext`, `(*Net).dialTCP`, `(*Net).dialFailure`, `(*Net).syncPendingDialsLocked`, `(tcpDialQueue).refuseLocked`, `(*Net).removeStream`, `(*Net).recordTCPBlockedTimeoutLocked`, `(*Net).registerAcceptedStream`, `(*Net).unregisterListenerLocked`, `(*Net).SetPartition`, `(*Net).Isolate`, `(*Net).Rejoin`, `(*Net).HealAll`, `(*Net).Hold`, `(*Net).Release`, `(*Net).ReleaseAll`, `(*Net).StreamStats`, `(*StreamListener).Accept`, `(*StreamListener).acceptFromNet`, `(*StreamListener).Close`, and `(*StreamListener).Stats`.

Pinned tool versions and archive SHA-256 digests live in `scripts/check.go`:

- `fizzbee` `v0.6.1` (`linux/amd64` `10b5993d3050da0b9af640b5fd58654e597eaafd827b2eaff912647e651249e1`, `linux/arm64` `4c6c95a99c8eef5d1fd32ed50667f5c7379ccb56f0b32b91582c14efece8c5e6`, `darwin/amd64` `47bc709a9bdf21acc8425a4f6d9c0fedf909fa8791f4ff6595bea838bb829934`, `darwin/arm64` `d1823dfee85a8dffd4508cefd0588be7dddeb6244fc99099473f87881f36be71`).
- `fizzbee-mbt` `v0.2.0` (`linux/amd64` `14228be2ea9773178fc2cf6d6cddc4eb9728d2d6e4fd08c990210f8814169dba`, `linux/arm64` `7c6eea80e6e8e0a47adabbb85e7d104a71e2df902556afff4a2a80973ac41333`, `darwin/amd64` `bec7335e238eb44150fdd6d80793b5364d2f0190915f0ed95549f0c90e3a085b`, `darwin/arm64` `ae9296700d3b22aa67510cb5d3fe9e4f2b2cc2ecaa688cf14168cb5721888102`).
- `github.com/fizzbee-io/fizzbee/mbt/lib/go` at `v0.0.0-20261225224720-8eb81595efe1` (commit `8eb81595efe1d55d03ecc321c78fa0621506bbdb`).

## Run the check

Run the default model check, scaffold check, and Go MBT suite from the repository root:

```sh
go run ./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go --strict-drift --check-scaffold
```

Before you commit changes to `wiretest/net.go`, run the thorough sweep:

```sh
go run ./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go --thorough --strict-drift --check-scaffold
```

To run only the FizzBee state-space check without starting `fizzbee-mbt-server` or `go test`:

```sh
go run ./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go --model-only --check-scaffold
```

To stage the model and generated state graph in a scratch directory outside the repository:

```sh
go run ./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go --export-dir /tmp/wiretest-fizzbee-stage
```

To replay a single failing sequential trace reported by `fizzbee-mbt-runner`, pass its seed:

```sh
go run ./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go --seq-seed <seed> --max-parallel-runs 0
```

Pass `--states-dir /path/to/out` to reuse a previously exported FizzBee state graph without re-running `fizz` (mutually exclusive with `--model-only` and `--export-dir`). Pass `--overlay /path/to/overlay.json` to test a temporary mutation of `wiretest/net.go` without modifying tracked files. Set `FIZZBEE_ARCHIVE` or `FIZZBEE_MBT_ARCHIVE` to point at pre-downloaded release tarballs; `scripts/check.go` verifies their SHA-256 digests before extraction.

## Verified properties and harms

The FizzBee model `model/WiretestNetDial.fizz` checks seven safety invariants across all `6,026` unique reachable states, and `mbt/wiretest_net_dial_adapters.go` checks that real `wiretest.Net` matches every transition under `go test -race -vet=all`:

1. **BlockedDialRequiresBlocker.** A dial stays in `blocked` or `queued_blocked` only while at least one directional partition, client isolation, or directional hold covers the link. Clearing the last blocker must wake the dial into `await_accept`, `open`, or `refused`.
2. **OpenListenerStatsParity.** While the listener stays open, `Net.StreamStats().Partitioned` equals `StreamListener.Stats().Partitioned` and `Net.StreamStats().Held` equals `StreamListener.Stats().Held`. Recording a held timeout as partitioned or dropping listener counters breaks fault assertions.
3. **DialedEqualsAccepted.** Every completed TCP handshake increments both `Dialed` and `Accepted` on both `Net` and `StreamListener`.
4. **NetStatsGeListenerStats.** After `StreamListener.Close` unregisters the listener, subsequent timeouts of pre-queue `blocked` dials increment `Net.StreamStats()` without updating the closed listener, while blocked queued dials (`queued_blocked`, moved to `Net.refusedDials`) still attribute timeouts to the closed listener as well, so switch counters stay greater than or equal to listener counters.
5. **NoAwaitAcceptWithoutListener.** Closing a listener fails any unblocked dial parked in `await_accept` with `syscall.ECONNREFUSED`, frees the client port, and leaves dials parked in `blocked` or `queued_blocked` until unblocked, canceled, or timed out.
6. **NoAcceptWaitingWhenAwaitAcceptOrClosed.** A waiting `Accept` call cannot coexist with an unblocked `await_accept` dial on an open listener or remain waiting after `StreamListener.Close` (while a blocked queued dial in `queued_blocked` may coexist with a parked `Accept`).
7. **OpenConnRequiresAccepted.** A connection enters `open` only after a real `DialFromContext` and `StreamListener.Accept` handshake completes.
8. **PortReservationAndReuse.** `ProbeDuplicatePort` verifies that dialing from `10.0.0.1:41001` while a dial is `blocked`, `await_accept`, `queued_blocked`, or `open` returns `syscall.EADDRINUSE` without mutating counters. Subsequent `StartDial` calls verify that cancel, timeout, refused dial, and `CloseConn` release `10.0.0.1:41001` for reuse.
9. **BubbleTeardownAndRaceFreedom.** Every trace creates `wiretest.Net` and its goroutines inside a fresh `testing/synctest` bubble and verifies on `Cleanup` that zero goroutines leak and zero bubble deadlocks remain under `-race`.

## Bounds and exclusions

- **State space.** `model/WiretestNetDial.fizz` explores `6,026` unique states and `114,494` links for one `NetSwitch` role over fixed addresses `10.0.0.1:41001` and `10.0.1.1:8080`, five fault booleans (`part_c2s`, `part_s2c`, `isolated_cli`, `hold_c2s`, `hold_s2c`), one TCP listener, and at most two dial attempts per trace (`dials_started < 2`).
- **Total actions.** Every action ends with `else: pass` when its transition guard does not hold. FizzBee emits an explicit self-loop link for `else: pass`, which lets `fizzbee-mbt-server` validate 100 percent of every action in every random trace instead of aborting on the first disabled action.
- **Default and thorough MBT sweeps.** The default run executes `200` sequential traces (`25` actions each) and `50` parallel runs. The `--thorough` flag executes `1000` sequential traces (`35` actions each) and `200` parallel runs. Parallel runs exercise concurrent gRPC dispatch against `NetSwitchRoleAdapter`'s serialized `synctest` command bridge rather than concurrent lock-free `wiretest.Net` calls.
- **Exclusions.** The model omits post-handshake data transfer (`Read`, `Write`, `CloseRead`, `CloseWrite`, `Reset`), `StreamFault` delay, segmentation, and disconnect draws, UDP routing and scheduling, ephemeral port allocation (`allocEphemeralPort`), DNS resolution (`resolveDialTargets`), and multi-client concurrent dials. Those paths are covered by `.agents/skills/wiretest-synchronization/` and `wiretest/net_test.go`.

## Distinguish a product bug from model drift

1. Replay the failing trace with `--seq-seed <seed> --max-parallel-runs 0` and read the mismatched role field and action history printed by `fizzbee-mbt-runner`.
2. Reproduce the exact sequence inside a `synctest.Test` in `wiretest/net_test.go`.
3. If `wiretest.Net` misclassifies a timeout counter, leaks a client TCP port, skips a partition or hold block, leaves an accept goroutine stuck, or panics on bubble teardown, fix `wiretest/net.go`. Never weaken an assertion in `model/WiretestNetDial.fizz` or mask a real counter in `mbt/wiretest_net_dial_adapters.go`.
4. If an intentional change in `wiretest/net.go` alters documented behavior, update `model/WiretestNetDial.fizz`, regenerate `mbt/wiretest_net_dial_interfaces.go` and `mbt/wiretest_net_dial_test.go` with `fizz mbt-scaffold` and `gofmt`, update `mbt/wiretest_net_dial_adapters.go`, rerun `--thorough --strict-drift --check-scaffold`, and update the sync commit and SHA-256 digest in `scripts/check.go` and `SKILL.md`.
