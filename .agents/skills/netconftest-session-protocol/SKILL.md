---
name: netconftest-session-protocol
description: Formally verifies netconftest multi-session locking, candidate and confirmed-commit rollback, RPC recording atomicity, notification write-lock ordering, and synctest durable blocking with TLA+ (TLC). Use whenever editing or reviewing netconftest/server.go, netconftest/session.go, or netconftest/ops.go.
---

# NETCONF Session, Lock, Confirmed-Commit, Notification, and Teardown Verification

Checks the concurrent session and datastore protocol of `netconftest` with TLA+ (`TLC` `v1.7.4`) against synchronization and RFC 6241 / RFC 5277 facts extracted directly from the Go AST.

## Coverage and Sync Record

The last confirmed sync commit is `1ea94f1`.

- **Pinned covered-file SHA-256 digests (LF-normalized, enforced in CI via `--strict-drift`):**
  - `netconftest/server.go`: `71f279ee52c518a0e70865dd22ed50e5c782875a7b5b68170168be66df12cf95` (`(*Server).Close`, `(*Server).SetConfig`, `(*Server).Config`, `(*Server).stopConfirmedLocked`, `(*Server).rollbackConfirmedLocked`, `(*Server).startConfirmTimerLocked`, `(*Server).Notify`, `(*Server).RPCs`, `(*Server).ResetRPCs`, `(*Server).WaitForRPC`)
  - `netconftest/session.go`: `d000beedc88e9f1061186a4e572f5e74b074816901ab6778aaa5b10ecedc9471` (`type session`, `type chanMutex`, `(*Server).runSession`, `(*Server).endSession`, `(*session).teardownLocked`, `(*Server).releaseLocksLocked`, `(*Server).unlockLocked`, `(*session).handleMessage`, `(*session).handleParseError`, `(*session).respond`, `(*Server).recordLocked`, `(*session).abortWith`, `(*session).queueNotificationLocked`, `(*session).deliverNotifications`, `(*session).sleep`)
  - `netconftest/ops.go`: `eb7e385a5b9f261d122b1580ef7013b4a9d95431a27fd3ab2794b29fccceb5ee` (`(*session).builtinLocked`, `(*Server).parseCommitParamsLocked`, `(*session).commitLocked`, `(*session).cancelCommitLocked`, `(*session).killSessionLocked`, `(*session).writableLocked`, `(*session).notLockedByOtherLocked`)

Check whether covered files drifted from the pinned model digests (CI runs `--thorough --strict-drift`):

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --strict-drift
```

## Run the Check

From the repository root, run:

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go
```

For the full 3-RPC, 6.92M-state multi-session sweep, pass `--thorough`:

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --thorough
```

`check.go` parses `netconftest/server.go`, `netconftest/session.go`, and `netconftest/ops.go` with `go/ast`, writes `CodeFacts.tla` into a temporary directory outside the repository, resolves pinned `tla2tools.jar` `v1.7.4` (SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`), and runs TLC.

To stage the TLA+ model, `CodeFacts.tla`, `NetconfChart.cfg`, and `NetconfView.mjs` in an external scratch folder and inspect the result or state diagram, export to a new folder outside the checkout and read every TLA+ result with the pstack `/statechart` skill:

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --export-dir /tmp/netconf-tla-stage
```

Each TLC invocation uses a unique metadata directory and removes it after success or failure. Reusing `--export-dir` preserves the staged model files.

Then run `/statechart` on `/tmp/netconf-tla-stage/NetconfSessionProtocol.tla` (using `NetconfSessionProtocol.cfg` for counterexample shortest paths, or `NetconfChart.cfg` and `NetconfView.mjs` to draw the `<500`-state lifecycle chart).

See the [verification matrix](../../verification/README.md) for each invariant's Go code, extracted facts, regression tests, and mutation command.

## Sequential replay against Go

Run the tagged test to compare 7,440 traces from `NetconfReplay.tla` against
the Go server after each RPC. The checker flag `--replay` selects this bounded
projection separately from the concurrent safety sweep. It uses two named sessions,
ten operations and at most three RPCs. The abstract write `copy_inline_cand`
uses `copy-config` because built-in `edit-config` only validates targets and locks.
Keep the model, replay mapping and depth counts in sync when changing operations.

```sh
go test -tags=tlareplay -race -count=1 -v -run '^TestTLAReplay$' ./netconftest
```

## Confirmed commit timeout progress

The normal and thorough checks also run `NetconfTimeout.cfg` without symmetry
reduction. The timed model reuses session actions for two sessions and at most
three sequential RPCs. It explores 163,943 distinct states. Timer ticks and
callback dispatch can interleave with RPC stages. The two ticks distinguish
pending, partially elapsed and due timers. Each accepted renewal replaces
the active timer while a previously awakened callback may still run.

`ConfirmedCommitEventuallyResolves` requires a pending commit to clear under
weak fairness of timer ticks and callback dispatch. Clients need not act.
`TimeoutEffects` checks rollback to the original running image, checks that
uncommitted candidate edits survive it, and rejects
stale callbacks that modify the session state. The checker inspects the timer
arm in `Server.startConfirmTimerLocked` and the rollback helper. Use
`TestSynctestRejectedRenewalKeepsOriginalTimeout` and the confirmed-commit
`synctest` tests to check exact durations. The separate replay model excludes
timeouts.

## Verified Properties and Harms

1. **`NoLockOrderCycle` and `NoDeadlock`:** Every path that takes both locks acquires `session.wmu` before `Server.mu`. Reversing that order lets `respond` hold `Server.mu` waiting for `session.wmu` while `deliverNotifications` holds `session.wmu` waiting for `Server.mu`, deadlocking every session and `Server.Close`.
2. **`NoDeadSessionHoldsLock`:** Ending a session (`close-session`, `kill-session`, handler `Disconnect`/`SendRaw`/panic, client EOF, or `Server.Close`) removes it from `Server.live` and releases all locks it held. Leaving a dead session's lock behind wedges surviving NETCONF clients with `lock-denied` or `in-use`.
3. **`CandidateLockAndRollbackSafety`:** A modified `<candidate/>` cannot be locked (RFC 6241 section 7.5), releasing a held candidate lock always discards uncommitted candidate changes back to `<running/>` (RFC 6241 section 8.3.5.2), and confirmed-commit rollback restores `<running/>` but keeps uncommitted `<candidate/>` edits, locked or not. An unmodified `<candidate/>` follows the restored `<running/>`. Clearing the candidate in the rollback would silently drop edits that another session staged after the confirmed commit.
4. **`ForeignLockProtectsDatastore`:** Neither `<candidate/>` edits, `<commit/>` (including confirmed/persistent commits), nor `<cancel-commit/>` can mutate a datastore locked by another session (RFC 6241 section 8.3.4.1 & section 8.4). Missing a lock check lets an unprivileged session overwrite or revert a locked `running` or `candidate` datastore.
5. **`RPCEffectAtomicity`:** `respond` re-checks `se.ctx.Err() != nil` inside `Server.mu` and applies the datastore/lock/confirmed-commit/subscription mutation and `Server.recordLocked` in one critical section; `handleParseError` likewise checks `se.ctx.Err()` under `session.wmu` and `Server.mu`. Without that check, an RPC killed during `Request.Delay` or while waiting on `session.wmu` still mutates server state or leaks into `Server.RPCs()`.
6. **`NotificationFramingOrder`:** Holding `session.wmu` from before the `Server.mu` state transition through the end of `writeLocked` guarantees no `<notification>` frame precedes `<create-subscription>`'s `<ok/>`, and no frame follows `<close-session>`'s `<ok/>` or `Request.SendRaw` bytes. Releasing `Server.mu` before acquiring `session.wmu` lets `Server.Notify` and `deliverNotifications` race ahead of `<ok/>` on the SSH stream and break RFC 5277 clients.
7. **`SynctestWmuDurableBlocking`:** `session.wmu` uses the 1-buffered channel mutex `chanMutex` rather than `sync.Mutex`. Under Go `testing/synctest`, blocking on `sync.Mutex` while a peer write sleeps on a `wiretest.FaultConn` virtual timer freezes the bubble clock permanently.
8. **`ConfirmedCommitSafety`:** Ephemeral confirmed commits (RFC 6241 section 8.4.1) are rolled back immediately whenever their owning session terminates (`close-session`, `kill-session`, `SendRaw`, or disconnect) or `confirm-timeout` expires, whereas persistent confirmed commits (`<persist>`) survive owning session termination without retaining a dangling session owner and can be confirmed or canceled via `<persist-id>` from any session.
9. **`RunningLockExcludesForeignConfirmedCommit`:** `<running/>` cannot be locked while another session has an ongoing confirmed commit (RFC 6241 section 7.5). Granting that lock makes the issuing session's own confirming `<commit>` fail with `in-use`, so its commit rolls back at `confirm-timeout`.

## Bounds and What Is Left Out

- **Verified scope:** 2 concurrent sessions (`Sessions = {s1, s2}` under permutation symmetry), `running` and `candidate` datastores, 17 operations (`lock`, `unlock`, `copy-config` with inline XML targeting candidate, `commit`, `commit_confirmed`, `commit_persist`, `confirm_persist`, `cancel_commit`, `cancel_persist`, `discard-changes`, `create-subscription`, `close-session`, `kill-session`, `parse_err`, `SendRaw`), asynchronous `confirm-timeout` expiration, concurrent `Server.Notify`, outbound virtual write delays, abrupt client disconnects, and `Server.Close`, up to `MaxRPCs = 2` (default, `171,991` distinct states) or `MaxRPCs = 3` (`--thorough`, `6,918,499` distinct states).
- **Left out:** XML tokenization and namespace rewriting (`netconftest/message.go`), RFC 6242 chunked byte framing (`netconftest/framing.go`), SSH handshake cryptography (`golang.org/x/crypto/ssh`), and unbounded notification queues (`> MaxNotifs`). Those layers are covered by unit, `rapid` property, DST, and `Fuzz*` suites.

## Telling a Real Bug from Modeling Drift

1. Read the shortest counterexample path with `/statechart`.
2. Replay each step of the counterexample against the real Go server inside `netconftest/formal_test.go` or a `synctest.Test` in `netconftest/synctest_test.go` using `wiretest.NewPipeListener` (or `wiretest.WrapListener` for outbound write delays).
3. If the Go test reproduces the bad wire order, leaked lock, dirty candidate, leaked unconfirmed commit, recorded interrupted RPC, or `synctest` deadlock, the defect is in product code. Report or fix the root cause in `netconftest`.
4. If the Go code rejects or prevents the transition because of a new guard or changed lock structure not yet captured by `check.go` or `NetconfSessionProtocol.tla`, update `scripts/check.go` and `model/NetconfSessionProtocol.tla` so every indivisible step matches the new Go critical sections, rerun `--thorough`, verify each invariant still fails when its guard is broken, and only then update the pinned SHA-256 digests in both `SKILL.md` and `scripts/check.go` (so `--thorough --strict-drift` passes).
