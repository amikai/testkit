# Go and TLA+ verification

The two checkers extract facts from Go syntax and run TLC on bounded models.
A digest tracks source changes. An AST fact describes a specific code pattern.
A counterexample shows how the model can fail when that fact changes. These checks
do not establish that every Go execution is represented, or prove eventual progress.

## Running the checks

Run from the repository root with Go and Java. Each checker verifies its pinned
TLC jar and downloads it if necessary. Use an absolute path for `TLA2TOOLS_JAR`
when supplying the jar locally.

```sh
go run ./.agents/skills/wiretest-synchronization/scripts/check.go --thorough --strict-drift
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --thorough --strict-drift
go test -count=1 -race -vet=all ./wiretest ./netconftest
go test -count=1 -v -timeout=15m ./.agents/verification
go test -count=1 -v ./.agents/verification -run 'TestMutations/wiretest/notify-close$'
```

The hidden test package needs an explicit path. Pull requests run the thorough
checks and validate the matrix. The weekly and manual workflow runs the mutation suite.
Each sweep copies the package and checker to a temporary directory, checks a clean
baseline with strict digests, then builds each mutant separately. It uses the fast
configuration with one TLC worker. Only the mutated copies run without strict digests.

- `DETECTED` requires a changed fact and a TLC trace for the named invariant.
- `SURVIVED` means the checker accepted the mutant. Stale edit sites, build errors,
  unexpected traces and tool failures also fail the suite.
- `AST REJECTED` separately verifies that removing a wake channel from
  `waitDeadline` or the closed-endpoint guard from `deliverLocked` stops
  extraction before TLC. It does not count as a detection.

The tables name representative Go tests, which run on the original implementation.
The suite compiles the mutants and checks their extracted facts. It does not run
the Go tests on every mutant. For example, removing the scheduler wake in
`timer-wake` also makes the Go timer regression deliver the 10 ms packet at 100 ms.
Where several invariants fail together, the table identifies the expected first
report for the target model. NETCONF checks RPC atomicity before stale lock ownership
because a cancelled RPC can also acquire a lock.

## WiretestSync

See [wiretest bounds](../skills/wiretest-synchronization/SKILL.md). Paths are relative to `wiretest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoLockOrderCycle | pipe.go PipeConn.lockHalves, pairCloseTracker.fire | LockHalvesOrdersByHalfOrder, CloseTrackerFiresOutsideHalfMu | half-lock-order | TestPipeConnConcurrentBidirectionalDeadlineAndReset |
| NoSynctestBusySpin | pipe.go pipeHalf.read, acquireWrite, write | BlockedWaitOmitsPeerCloseAndReadable | busy-reader | TestNetPartitionedTCPPeerCloseAndResetNoBusySpin |
| PartitionBlackholeIsolation | pipe.go pipeHalf.writeErrLocked, read | PartitionGatesPeerObservations | partition-leak | TestNetPartitionedTCPPeerCloseAndResetNoBusySpin |
| NoStrandedWaiterAfterHealOrClose | pipe.go pipeHalf.setBlocked, packet.go notifyChan, fault.go faultGate.closeLocked | UnblockNotifiesReadAndWriteWake, NotifyChanClosesBeforeReplace, FaultCloseClosesGateChannels | heal-wake | TestNetStdlibHTTPKeepAliveIsolateFailoverAndHeal, TestNetBlockedOperationsCloseNoLeak |
| HalfCloseAndResetSemantics | pipe.go pipeHalf.closeWrite, resetWriteLocked | HalfClosePreservesAndResetDiscards | reset-buffer | TestPipeConnHalfClose, TestPipeConnReset |
| StreamRegistryCleanOnTeardown | net.go Net.removeStream, Close | StreamTeardownUnregistersFromNet | port-leak | TestNetAddressErrorsRebindAndIPv6 |

## WiretestScheduler

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoSchedulerCloseDeadlock | net.go Net.Close, runScheduler | NetCloseAndSchedulerExitCleanly | close-under-lock | TestNetZeroVirtualTimeCloseAndLazyScheduler |
| NoSchedulerBusySpin | net.go Net.runScheduler | SchedulerSelectsWithoutDefaultSpin | scheduler-spin | TestNetGenuinePacketReordering |
| LazySchedulerOnlyForDelayedPackets | net.go PacketEndpoint.WriteTo, Net.flushDueLocked | SchedulerFlushesBeforeLazyStart | lazy-start | TestNetZeroVirtualTimeCloseAndLazyScheduler |
| NoMissedTimerPreemption | net.go PacketEndpoint.WriteTo, Net.runScheduler, packet.go notifyChan | SchedulerWakesOnEmptyOrEarlierHead, NotifyChanClosesBeforeReplace | timer-wake | TestNetEarlierPacketPreemptsSchedulerTimer |
| NoStrandedPacketOrReader | net.go Net.deliverLocked, PacketEndpoint.ReadFrom, packet.go notifyChan | DeliverNotifiesReadable, NotifyChanClosesBeforeReplace, PacketReadFromSnapshotsUnderMuAndFlushesDue | reader-wake, notify-close, notify-order | TestNetPacketQueueOverflowAndShortenedDeadline |
| QueueBoundAndDeliveryAccounting | net.go Net.deliverLocked | DeliverEnforcesQueueCap | queue-cap | TestNetPacketQueueOverflowAndShortenedDeadline |

## NetconfSessionProtocol

See [NETCONF bounds](../skills/netconftest-session-protocol/SKILL.md). Paths are relative to `netconftest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoLockOrderCycle | session.go session.respond | RespondLockOrder | inverted-locks | TestSynctestOutboundFaultDelayWithConcurrentNotify |
| NoDeadSessionHoldsLock | session.go session.teardownLocked, Server.releaseLocksLocked, unlockLocked | TeardownReleasesLocks | stale-lock, release-helper | TestKillSessionReleasesLocks |
| CandidateLockAndRollbackSafety | ops.go session.builtinLocked, session.go Server.unlockLocked | LockRejectsDirtyCandidate, UnlockCandidateClearsDirty | dirty-lock | TestCandidateLockRules, TestReleasingCandidateLockDiscardsChanges |
| ForeignLockProtectsDatastore | ops.go session.builtinLocked, notLockedByOtherLocked | CommitChecksRunningAndCandidateLocks, CancelCommitChecksLocks | foreign-lock | TestCommitRespectsRunningLock |
| RPCEffectAtomicity | session.go session.respond, handleParseError, abortWith, Server.recordLocked | RespondChecksCtxUnderSrvMu, RespondRecordsUnderSrvMu, ParseErrLocksWmuAndChecksCtx | cancelled-rpc, missing-record | TestKillSessionAbortsPendingWork, TestWaitRPCReturnsAfterStateApplied |
| NotificationFramingOrder | session.go session.respond, deliverNotifications | RespondLockOrder | notification-order | TestNotificationNeverPrecedesSubscriptionReply |
| SynctestWmuDurableBlocking | session.go Server.runSession, chanMutex.Lock, Unlock | WmuIsChannelMutex | sync-mutex | TestSynctestOutboundFaultDelayWithConcurrentNotify |
| ConfirmedCommitSafety | session.go session.teardownLocked, server.go Server.rollbackConfirmedLocked | TeardownRollsBackConfirmed | no-rollback, rollback-helper | TestSynctestConfirmedCommitSessionTerminationRollback |

The rollback fact groups owner checks, persistent detachment, clearing the pending
commit and restoring running configuration. The model treats failure of this pattern
as a missing teardown rollback. The invariant checks ownership, not byte-for-byte
configuration equality. Review syntax changes and the corresponding model together
before updating digests.
