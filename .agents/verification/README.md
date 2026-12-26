# Go, TLA+, and FizzBee verification

The two TLA+ checkers extract facts from Go syntax and run TLC on bounded models.
The FizzBee checker verifies a bounded `wiretest.Net` TCP dial model and runs model-based tests against real `wiretest.Net` instances inside `testing/synctest` bubbles.
A digest tracks source changes. An AST fact describes a specific code pattern.
A counterexample shows how the model can fail when that fact changes.
The checks cover 23 TLA+ state invariants, seven FizzBee assertions, four conditional liveness properties, one action property, and
a bounded comparison of NETCONF executions. They do not cover every Go execution.

## Running the checks

Run from the repository root with Go and Java. Each TLA+ checker verifies its pinned
TLC jar and downloads it if necessary. Use an absolute path for `TLA2TOOLS_JAR`
when supplying the jar locally. The FizzBee checker verifies and downloads pinned
`fizzbee` and `fizzbee-mbt` archives into `~/.cache/testkit-fizzbee`, or reads local
archives from `FIZZBEE_ARCHIVE` and `FIZZBEE_MBT_ARCHIVE`.

```sh
go run ./.agents/skills/wiretest-synchronization/scripts/check.go --thorough --strict-drift
go run ./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go --thorough --strict-drift --check-scaffold
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --thorough --strict-drift
go test -count=1 -race -vet=all ./wiretest ./netconftest
go test -tags=tlareplay -race -vet=all -count=1 -v -run '^TestTLAReplay$' ./netconftest
go test -count=1 -v -timeout=15m ./.agents/verification
go test -count=1 -v ./.agents/verification -run 'TestMutations/wiretest/notify-close$'
```

The hidden test package needs an explicit path. Pull requests run the thorough
checks, replay the NETCONF traces and validate the matrix. The weekly and manual workflow runs the mutation suite.
Each sweep copies the package and checker to a temporary directory, checks a clean
baseline with strict digests, then builds each mutant separately. It uses the fast
configuration with one TLC worker. Only the mutated copies run without strict digests.

- `DETECTED` requires a changed fact and a TLC trace for the expected property.
- `SURVIVED` means the checker accepted the mutant. Stale edit sites, build errors,
  unexpected traces and tool failures also fail the suite.
- `AST REJECTED` separately verifies that removing a wake channel from
  `waitDeadline`, the closed-endpoint guard from `deliverLocked`, or hold rule
  removal from `Release` or `ReleaseAll` stops extraction before TLC. These
  checks do not count as detections.
- `MBT MISMATCH` verifies that Go `-overlay` mutations of `wiretest/net.go` fail
  `fizzbee-mbt-runner` trace validation against the unmodified FizzBee model.
- `MODEL VIOLATION` verifies that removing dial unblock from `HealAll` in
  `WiretestNetDial.fizz` fails the FizzBee model checker on
  `BlockedDialRequiresBlocker`.

The tables name representative Go tests, which run on the original implementation.
The suite compiles the mutants and checks their extracted facts. It does not run
the Go tests on every mutant. For example, removing the scheduler wake in
`timer-wake` also makes the Go timer regression deliver the 10 ms packet at 100 ms.
The Go tests do not fail on `reset-buffer`: a reset connection never reads its
buffer again, so keeping the bytes has no visible effect. `half-lock-order` and
`close-under-lock` depend on goroutine timing, so a single run can miss them.
Where several invariants fail together, the table identifies the expected first
report for the target model. NETCONF checks RPC atomicity before stale lock ownership
because a cancelled RPC can also acquire a lock.

## NETCONF trace replay

[NetconfReplay.tla](../skills/netconftest-session-protocol/model/NetconfReplay.tla)
uses the session model's existing actions. Both sessions open before the first
request. The caller waits for each reply before issuing the next request.
The ten operations cover locking and unlocking running and candidate, copying
inline XML to candidate, commit, confirmed commit, cancel, discard and killing
the other session. Each session writes a distinct value. Built-in `edit-config`
checks the target and lock without changing XML, so the write uses `copy-config`.

[TestTLAReplay](../../netconftest/tla_replay_test.go) invokes the checker with
`--replay --strict-drift` and uses the in-memory SSH channels from `formal_test.go`.
The test requires 20 one-RPC, 380 two-RPC and 7,040 three-RPC traces.
After each request it compares reply success or failure, running and candidate
values, candidate dirtiness, lock owners, pending commit mode, owner and rollback
value, and session membership. It also checks the Go RPC log against the requests.
A mismatch reports the request prefix and both states. This projection excludes
concurrent requests, timers, notifications, persistence and SSH transport.

The `tlareplay` build tag keeps Java optional for ordinary Go tests.
`TestReplayDetectsMissingRollback` uses a Go build overlay to remove restoration
of running configuration while preserving the model inputs. It requires a
`REPLAY MISMATCH` on the running value.

## Scheduler liveness

The fast and thorough configurations both check these properties. Weak
fairness means that a continuously enabled action eventually executes.
The controls in `TestMutations/wiretest` each isolate one temporal property,
keep all safety invariants and remove one fairness assumption. TLC must show
infinite stuttering in a state with an outstanding obligation. The controls
are reported separately from the Go mutation count.

| Property | When progress is required | Fairness control | Related Go test |
|---|---|---|---|
| CloseEventuallyCompletes | A call waiting on the scheduler must return | close-fairness | TestNetZeroVirtualTimeCloseAndLazyScheduler |
| PacketsEventuallySettle | Delayed packets must leave the heap | packet-fairness | TestNetDelayedDeliveryWakesBlockedReader |
| ReaderEventuallyReturns | A pending read must complete after data, a finite deadline or close | reader-fairness | TestNetPacketQueueOverflowAndShortenedDeadline, TestNetDelayedDeliveryWakesBlockedReader |

The scheduler must eventually process a ready timer, wake or close, run when
runnable, and release a waiting Close. The clock advances only when the model
permits a virtual tick. Reader fairness only resumes a pending read. The model
never requires a client to start reading or close the network. With bounded
sends, an open destination must account for each packet as partitioned,
dropped for capacity, held indefinitely, queued or read. A closed destination
can discard packets.
A read without data, deadline or close may remain blocked indefinitely.

## NetconfTimeout

[NetconfTimeout.tla](../skills/netconftest-session-protocol/model/NetconfTimeout.tla)
reuses the session transitions in a separate graph without symmetry reduction.
Both normal and thorough runs check two sessions, up to three sequential RPCs
and eight operations. Ticks and callbacks may interleave with RPC stages.
To bound the timer state space, this model includes `lock_cand` and client
disconnect but omits explicit `unlock_cand` and `kill_other`. The concurrent
session model checks both RPCs. It does not track the two-tick countdown.
An accepted confirmed commit arms a two-tick timer identified by its RPC
number. A successful renewal installs a new timer and retains the original
rollback image. A rejected request leaves the old deadline unchanged.

| Property | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| ConfirmedCommitEventuallyResolves | server.go Server.startConfirmTimerLocked, rollbackConfirmedLocked | ConfirmTimerCallsRollback | timer-no-rollback | TestSynctestConfirmedCommitDefaultTimeoutRollback, TestSynctestRejectedRenewalKeepsOriginalTimeout, TestSynctestConfirmedCommitPersistLifecycle |
| TimeoutEffects | server.go Server.startConfirmTimerLocked, rollbackConfirmedLocked | ConfirmTimerChecksIdentity, RollbackPreservesCandidate | timer-stale, rollback-candidate | TestConfirmTimerIgnoresSupersededCommit, TestSynctestConfirmedCommitFollowUpPreservesInitialRollback, TestSynctestConfirmedCommitConfirmStopsTimer, TestSynctestRollbackKeepsCandidateEdits |

Weak fairness applies to ticks and dispatch of expired callbacks. There is
no fairness assumption that a client sends another RPC or that rollback succeeds.
A pending commit must eventually clear. Confirmation, cancellation, ephemeral
owner disconnect and server shutdown can resolve it before timeout. Persistent
commits can outlive their owner. Without intervention the timer must resolve it.
The action property checks that a callback clearing the commit restores the
saved running value and keeps uncommitted candidate edits, and that a superseded callback leaves session state unchanged.
A callback may already be waiting for the server lock when a renewal arrives.
Ticks model ordering only. Go `synctest` tests check the actual timeout durations.

## WiretestSync

See [wiretest bounds](../skills/wiretest-synchronization/SKILL.md). Paths are relative to `wiretest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoLockOrderCycle | pipe.go PipeConn.lockHalves, pairCloseTracker.fire, net.go Net.dialTCP, dialFailure | LockHalvesOrdersByHalfOrder, CloseTrackerFiresOutsideHalfMu, ContextsCalledOutsideNetMu | half-lock-order, context-under-lock | TestPipeConnConcurrentBidirectionalDeadlineAndReset, TestNetDialTCPCancelThenHoldNoDeadlock, TestNetDialHostNameWithReentrantContext |
| NoSynctestBusySpin | pipe.go pipeHalf.read, acquireWrite, write | BlockedWaitOmitsPeerCloseAndReadable | busy-reader, busy-writer | TestNetPartitionedTCPPeerCloseAndResetNoBusySpin, TestNetOneWayHoldWakesFullWriter |
| PartitionBlackholeIsolation | pipe.go pipeHalf.writeErrLocked, read, net.go Net.dialTCP, tcpDialQueue.refuseLocked, StreamListener.acceptFromNet | PartitionGatesPeerObservations | partition-leak, reset-direction, refusal-leak | TestNetPartitionedTCPPeerCloseAndResetNoBusySpin, TestNetOneWayBlockGatesPeerSignalsByDirection, TestNetDialTCPBlockedWhileParkedOnAccept, TestNetBlockHidesRefusalFromPendingDial |
| ObservedSignalPersists | pipe.go PipeConn.Read, PipeConn.Write, pipeHalf.read, writeErrLocked, noteReadReset, noteWriteReset | ObservedPeerSignalsStick, ResetCarriedToOtherHalf | forgotten-eof, one-sided-reset | TestNetPartitionKeepsObservedPeerSignals |
| AcceptClaimsLiveDial | net.go StreamListener.acceptFromNet, pendingTCPDial.ended, Net.syncPendingDialsLocked | AcceptSkipsEndedDials | ended-dial | TestNetDialTCPCancelBeforeAcceptSkipsCanceledDial, TestNetDialTCPHoldAfterTimeoutDoesNotCountHeld |
| NoStrandedWaiterAfterHealOrClose | net.go Net.syncActiveStreamsLocked, Net.syncPendingDialsLocked, Net.unregisterListenerLocked, Net.dialTCP, StreamListener.acceptFromNet, pipe.go pipeHalf.setBlocked, resetReadLocked, packet.go notifyChan, fault.go faultGate.closeLocked | UnblockNotifiesReadAndWriteWake, BlockWakesPendingDial, RulesReachOrphanedDials, QueuedDialWakesAccept, NotifyChanClosesBeforeReplace, FaultCloseClosesGateChannels | heal-wake, heal-reverse, late-reset-wake, rejoin-wake, pending-dial-wake, orphaned-dial, accept-wake | TestNetOneWayHoldWakesFullWriter, TestNetDialTriesNextAddressWhenFirstIsBlocked, TestNetBlockHidesRefusalFromPendingDial, TestNetDialTCPBlockedWhileParkedOnAccept, TestNetStdlibHTTPKeepAliveIsolateFailoverAndHeal, TestNetBlockedOperationsCloseNoLeak, TestNetHoldReleaseMicroburstAndStall, TestNetPartialHealAndValidationPanics |
| HalfCloseAndResetSemantics | pipe.go pipeHalf.closeWrite, resetWriteLocked, PipeConn.Reset | HalfClosePreservesAndResetDiscards, ResetAfterCloseIsNoOp | reset-buffer, reset-after-close | TestPipeConnHalfClose, TestPipeConnReset, TestResetAfterCloseKeepsUnreadPeerData |
| StreamRegistryCleanOnTeardown | net.go Net.removeStream, Close | StreamTeardownUnregistersFromNet | port-leak | TestNetTCPClientPortReusableAfterClose, TestNetAddressErrorsRebindAndIPv6 |

## WiretestScheduler

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoSchedulerCloseDeadlock | net.go Net.Close, runScheduler | NetCloseAndSchedulerExitCleanly | close-under-lock | TestNetCloseDuringSchedulerWake, TestNetZeroVirtualTimeCloseAndLazyScheduler |
| NoSchedulerBusySpin | net.go Net.runScheduler | SchedulerSelectsWithoutDefaultSpin | scheduler-spin | TestNetGenuinePacketReordering |
| LazySchedulerOnlyForDelayedPackets | net.go PacketEndpoint.writeTo, Net.scheduleReleasedLocked, Net.flushDueLocked | SchedulerFlushesBeforeLazyStart, ReleaseFlushesBeforeLazyStart | lazy-start, release-lazy-start | TestNetZeroVirtualTimeCloseAndLazyScheduler |
| NoMissedTimerPreemption | net.go PacketEndpoint.writeTo, Net.scheduleReleasedLocked, Net.runScheduler, packet.go notifyChan | SchedulerWakesOnEmptyOrEarlierHead, ReleaseWakesOnEmptyOrEarlierHead, NotifyChanClosesBeforeReplace | timer-wake, release-timer-wake | TestNetEarlierPacketPreemptsSchedulerTimer |
| NoStrandedPacketOrReader | net.go Net.deliverLocked, PacketEndpoint.ReadFrom, packet.go notifyChan | DeliverNotifiesReadable, NotifyChanClosesBeforeReplace, PacketReadFromSnapshotsUnderMuAndFlushesDue | reader-wake, notify-close, notify-order | TestNetPacketQueueOverflowAndShortenedDeadline |
| QueueBoundAndDeliveryAccounting | net.go Net.deliverLocked, PacketEndpoint.writeTo, Net.Release, Net.ReleaseAll, Net.scheduleReleasedLocked | DeliverEnforcesQueueCap, HoldReleaseConservesAccounting, ReleaseForwardsHeldPackets, ReleaseDrainsHeldPackets | queue-cap, release-partition-drop, release-empty, release-all-empty, release-all-retained, release-retained, release-untrimmed | TestNetReleaseRemovesOnlyCoveredHolds, TestNetPacketQueueOverflowAndShortenedDeadline, TestNetQueueCapAtDelivery, TestNetHoldReleaseMicroburstAndStall |

## WiretestNetDial

See [wiretest FizzBee bounds](../skills/wiretest-fizzbee-mbt/SKILL.md). Paths are relative to `wiretest/`.
[WiretestNetDial.fizz](../skills/wiretest-fizzbee-mbt/model/WiretestNetDial.fizz) explores 6,026 unique states for one `NetSwitch` role over fixed client and server addresses, directional partitions, client isolation, directional holds, listener lifecycle, and up to two dials.
The Go adapter drives `wiretest.Net` inside `testing/synctest` bubbles and compares state snapshots after every action.
`TestFizzBeeMBTDetectsMutations` mutates `wiretest/net.go` through a Go build overlay, including `cancel-port-leak` to check client port release on blocked-dial cancellation.
`TestFizzBeeModelDetectsInvariantViolation` removes `maybe_unblock_dial` from `HealAll` in a temporary copy of the model.

| Invariant | Go implementation | Mutations | Related Go tests |
|---|---|---|---|
| BlockedDialRequiresBlocker | net.go Net.dialTCP, SetPartition, Isolate, Rejoin, HealAll, Hold, Release, ReleaseAll | fizzbee-unblock-guard, bypass-block-guard | TestNetHoldReleaseMicroburstAndStall, TestNetPartialHealAndValidationPanics, TestNetRejoinKeepsPartitions |
| OpenListenerStatsParity | net.go Net.recordTCPBlockedTimeoutLocked, Net.StreamStats, StreamListener.Stats | hold-counts-as-partition | TestNetHoldReleaseMicroburstAndStall, TestNetCanceledDialDoesNotCountAsTimeout |
| DialedEqualsAccepted | net.go Net.dialTCP, StreamListener.acceptFromNet, Net.registerAcceptedStream, StreamListener.Accept | - | TestNetMultiClientUDPRoutingAndDial, TestNetTCPClientPortReusableAfterClose |
| NetStatsGeListenerStats | net.go Net.recordTCPBlockedTimeoutLocked, Net.dialFailure, Net.syncPendingDialsLocked, Net.unregisterListenerLocked, StreamListener.Close | - | TestNetHoldReleaseMicroburstAndStall, TestNetBlockedOperationsCloseNoLeak |
| NoAwaitAcceptWithoutListener | net.go Net.dialTCP, StreamListener.Close | - | TestNetBlockedOperationsCloseNoLeak, TestNetAddressErrorsRebindAndIPv6 |
| NoAcceptWaitingWhenAwaitAcceptOrClosed | net.go Net.dialTCP, StreamListener.Accept, StreamListener.Close | - | TestNetBlockedOperationsCloseNoLeak, TestNetAddressErrorsRebindAndIPv6 |
| OpenConnRequiresAccepted | net.go Net.dialTCP, StreamListener.Accept, Net.registerAcceptedStream | - | TestNetMultiClientUDPRoutingAndDial, TestNetPendingDialKeepsStreamConfig |

## WiretestNetDial MBT

Trace-level contracts checked by `fizzbee-mbt-runner` action sequences beyond the seven `always assertion` state invariants.

| Property | Go implementation | Mutations | Related Go tests |
|---|---|---|---|
| PortReservationAndReuse | net.go Net.dialTCP, Net.removeStream | cancel-port-leak | TestNetTCPClientPortReusableAfterClose, TestNetAddressErrorsRebindAndIPv6 |

## NetconfSessionProtocol

See [NETCONF bounds](../skills/netconftest-session-protocol/SKILL.md). Paths are relative to `netconftest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoLockOrderCycle | session.go session.respond | RespondLockOrder | inverted-locks | TestSynctestOutboundFaultDelayWithConcurrentNotify |
| NoDeadSessionHoldsLock | session.go session.teardownLocked, Server.releaseLocksLocked, unlockLocked | TeardownReleasesLocks | stale-lock, release-helper | TestKillSessionReleasesLocks, TestTLAReplay |
| CandidateLockAndRollbackSafety | ops.go session.builtinLocked, session.go Server.unlockLocked | LockRejectsDirtyCandidate, UnlockCandidateClearsDirty | dirty-lock | TestCandidateLockRules, TestReleasingCandidateLockDiscardsChanges, TestTLAReplay |
| ForeignLockProtectsDatastore | ops.go session.builtinLocked, notLockedByOtherLocked | CommitChecksRunningAndCandidateLocks, CancelCommitChecksLocks | foreign-lock | TestCommitRespectsRunningLock, TestTLAReplay |
| RunningLockExcludesForeignConfirmedCommit | ops.go session.builtinLocked | LockRejectsForeignConfirmedCommit | foreign-confirm-lock | TestLockRunningDuringConfirmedCommit, TestTLAReplay |
| RPCEffectAtomicity | session.go session.respond, handleParseError, abortWith, Server.recordLocked | RespondChecksCtxUnderSrvMu, RespondRecordsUnderSrvMu, ParseErrLocksWmuAndChecksCtx | cancelled-rpc, missing-record | TestKillSessionAbortsPendingWork, TestWaitForRPCReturnsAfterStateApplied |
| NotificationFramingOrder | session.go session.respond, deliverNotifications | RespondLockOrder | notification-order | TestNotificationNeverPrecedesSubscriptionReply |
| SynctestWmuDurableBlocking | session.go Server.runSession, chanMutex.Lock, Unlock | WmuIsChannelMutex | sync-mutex | TestSynctestOutboundFaultDelayWithConcurrentNotify |
| ConfirmedCommitSafety | session.go session.teardownLocked, server.go Server.rollbackConfirmedLocked | TeardownRollsBackConfirmed | no-rollback, rollback-helper | TestSynctestConfirmedCommitSessionTerminationRollback, TestTLAReplay |

The rollback fact groups owner checks, persistent detachment, clearing the pending
commit and restoring running configuration. The model treats failure of this pattern
as a missing teardown rollback. The invariant checks ownership, not byte-for-byte
configuration equality. Review syntax changes and the corresponding model together
before updating digests.
