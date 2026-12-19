---
name: netconftest-session-protocol
description: Formally verifies netconftest multi-session locking, candidate rollback, RPC recording atomicity, notification write-lock ordering, and synctest durable blocking with TLA+ (TLC). Use whenever editing or reviewing netconftest/server.go, netconftest/session.go, or netconftest/ops.go.
---

# NETCONF Session, Lock, Notification, and Teardown Verification

Checks the concurrent session and datastore protocol of `netconftest` with TLA+ (`TLC` `v1.7.4`) against synchronization and RFC 6241 / RFC 5277 facts extracted directly from the Go AST.

## Coverage and Sync Record

- **Pinned covered-file SHA-256 digests (LF-normalized, enforced in CI via `--strict-drift`):**
  - `netconftest/server.go`: `0daf1ca67c355e6c4b176be5b5234f21f1f03a33cf71487005ea71ba17888faf` (`(*Server).Close`, `(*Server).SetConfig`, `(*Server).Config`, `(*Server).Notify`, `(*Server).RPCs`, `(*Server).WaitRPC`)
  - `netconftest/session.go`: `e363d98fa816903bda74d6a6e7de184acc725fe280b7a08cf260504917c998c8` (`type session`, `type chanMutex`, `(*Server).runSession`, `(*Server).endSession`, `(*session).teardownLocked`, `(*Server).releaseLocksLocked`, `(*Server).unlockLocked`, `(*session).handleMessage`, `(*session).handleParseError`, `(*session).respond`, `(*session).abortWith`, `(*session).queueNotificationLocked`, `(*session).deliverNotifications`, `(*session).sleep`)
  - `netconftest/ops.go`: `3e75e25af8efaa5ac189e38bc440e6e00d3863442a61a2ed660e09ff3f0a18d1` (`(*session).builtinLocked`, `(*session).killSessionLocked`, `(*session).writableLocked`, `(*session).notLockedByOtherLocked`)

Check whether covered files drifted from the pinned model digests (CI runs `--thorough --strict-drift`):

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --strict-drift
```

## Run the Check

From the repository root (`/Users/amikai/Workspace/testkit`), run:

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go
```

For the full 3-RPC, 2.3M-state multi-session sweep (`~16s`), pass `--thorough`:

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --thorough
```

`check.go` parses `netconftest/session.go` and `netconftest/ops.go` with `go/ast`, writes `CodeFacts.tla` into a temporary directory outside the repository, resolves pinned `tla2tools.jar` `v1.7.4` (SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`), and runs TLC.

To stage the TLA+ model, `CodeFacts.tla`, `NetconfChart.cfg`, and `NetconfView.mjs` in an external scratch folder and inspect the result or state diagram, export to a new folder outside the checkout and read every TLA+ result with the pstack `/statechart` skill:

```sh
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --export-dir /tmp/netconf-tla-stage
```

Then run `/statechart` on `/tmp/netconf-tla-stage/NetconfSessionProtocol.tla` (using `NetconfSessionProtocol.cfg` for counterexample shortest paths, or `NetconfChart.cfg` and `NetconfView.mjs` to draw the `<500`-state lifecycle chart).

## Verified Properties and Harms

1. **`NoLockOrderCycle` and `NoDeadlock`:** Every path that takes both locks acquires `session.wmu` before `Server.mu`. Reversing that order lets `respond` hold `Server.mu` waiting for `session.wmu` while `deliverNotifications` holds `session.wmu` waiting for `Server.mu`, deadlocking every session and `Server.Close`.
2. **`NoDeadSessionHoldsLock`:** Ending a session (`close-session`, `kill-session`, handler `Disconnect`/`SendRaw`/panic, client EOF, or `Server.Close`) removes it from `Server.live` and releases all locks it held. Leaving a dead session's lock behind wedges surviving NETCONF clients with `lock-denied` or `in-use`.
3. **`CandidateLockAndRollbackSafety`:** A modified `<candidate/>` cannot be locked (RFC 6241 section 7.5), and releasing a held candidate lock always discards uncommitted candidate changes back to `<running/>` (RFC 6241 section 8.3.5.2). Skipping either rule leaks partial edits across sessions.
4. **`ForeignLockProtectsDatastore`:** Neither `<candidate/>` edits nor `<commit/>` can mutate a datastore locked by another session (RFC 6241 section 8.3.4.1). Missing either lock check lets an unprivileged session overwrite a locked `running` or `candidate` datastore.
5. **`RPCEffectAtomicity`:** `respond` re-checks `se.ctx.Err() != nil` inside `Server.mu` and applies the datastore/lock/subscription mutation and `Server.recordLocked` in one critical section; `handleParseError` likewise checks `se.ctx.Err()` under `session.wmu` and `Server.mu`. Without that check, an RPC killed during `Request.Delay` or while waiting on `session.wmu` still mutates server state or leaks into `Server.RPCs()`.
6. **`NotificationFramingOrder`:** Holding `session.wmu` from before the `Server.mu` state transition through the end of `writeLocked` guarantees no `<notification>` frame precedes `<create-subscription>`'s `<ok/>`, and no frame follows `<close-session>`'s `<ok/>` or `Request.SendRaw` bytes. Releasing `Server.mu` before acquiring `session.wmu` lets `Server.Notify` and `deliverNotifications` race ahead of `<ok/>` on the SSH stream and break RFC 5277 clients.
7. **`SynctestWmuDurableBlocking`:** `session.wmu` uses the 1-buffered channel mutex `chanMutex` rather than `sync.Mutex`. Under Go `testing/synctest`, blocking on `sync.Mutex` while a peer write sleeps on a `wiretest.FaultConn` virtual timer freezes the bubble clock permanently.

## Bounds and What Is Left Out

- **Verified scope:** 2 concurrent sessions (`Sessions = {s1, s2}` under permutation symmetry), `running` and `candidate` datastores, 12 operations (`lock`, `unlock`, `edit/copy-config`, `commit`, `discard-changes`, `create-subscription`, `close-session`, `kill-session`, `parse_err`, `SendRaw`), concurrent `Server.Notify`, outbound virtual write delays, abrupt client disconnects, and `Server.Close`, up to `MaxRPCs = 2` (default) or `MaxRPCs = 3` (`--thorough`, `2,307,881` distinct states).
- **Left out:** XML tokenization and namespace rewriting (`netconftest/message.go`), RFC 6242 chunked byte framing (`netconftest/framing.go`), SSH handshake cryptography (`golang.org/x/crypto/ssh`), and unbounded notification queues (`> MaxNotifs`). Those layers are covered by unit, `rapid` property, DST, and `Fuzz*` suites.

## Telling a Real Bug from Modeling Drift

1. Read the shortest counterexample path with `/statechart`.
2. Replay each step of the counterexample against the real Go server inside `netconftest/formal_test.go` or a `synctest.Test` in `netconftest/synctest_test.go` using `wiretest.NewPipeListener` (or `wiretest.WrapListener` for outbound write delays).
3. If the Go test reproduces the bad wire order, leaked lock, dirty candidate, recorded interrupted RPC, or `synctest` deadlock, the defect is in product code. Report or fix the root cause in `netconftest`.
4. If the Go code rejects or prevents the transition because of a new guard or changed lock structure not yet captured by `check.go` or `NetconfSessionProtocol.tla`, update `scripts/check.go` and `model/NetconfSessionProtocol.tla` so every indivisible step matches the new Go critical sections, rerun `--thorough`, verify each invariant still fails when its guard is broken, and only then update the pinned SHA-256 digests in both `SKILL.md` and `scripts/check.go` (so `--thorough --strict-drift` passes).
