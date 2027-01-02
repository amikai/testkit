# Go, TLA+, and FizzBee verification

The four TLA+ checkers extract facts from Go syntax and run TLC on bounded models.
The FizzBee checker verifies a bounded `wiretest.Net` TCP dial model and runs model-based tests against real `wiretest.Net` instances inside `testing/synctest` bubbles.
A digest tracks source changes. An AST fact describes a specific code pattern.
A counterexample shows how the model can fail when that fact changes.
The checks cover 59 TLA+ state invariants, 11 FizzBee assertions, 10 conditional liveness properties, one action property, and
a bounded comparison of NETCONF executions. They do not cover every Go execution.

## Running the checks

Run from the repository root with Go and Java. Each TLA+ checker verifies its pinned
TLC jar and downloads it if necessary. Use an absolute path for `TLA2TOOLS_JAR`
when supplying the jar locally. The FizzBee checker verifies and downloads pinned
`fizzbee` and `fizzbee-mbt` archives into `~/.cache/antlion-fizzbee`, or reads local
archives from `FIZZBEE_ARCHIVE` and `FIZZBEE_MBT_ARCHIVE`.

```sh
go test -count=1 -vet=all ./.agents/verification
go run ./.agents/skills/wiretest-synchronization/scripts/check.go --thorough --strict-drift
go run ./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go --thorough --strict-drift --check-scaffold
go run ./.agents/skills/netconftest-session-protocol/scripts/check.go --thorough --strict-drift
go run ./.agents/skills/waitfor-notification/scripts/check.go --thorough --strict-drift
go run ./.agents/skills/explore-lifecycle/scripts/check.go --thorough --strict-drift
go test -count=1 -race -vet=all ./wiretest ./netconftest
go test -tags=tlareplay -race -vet=all -count=1 -v ./netconftest
go test -tags=mutation -count=1 -v -timeout=15m ./.agents/verification
go test -tags=mutation -count=1 -v ./.agents/verification -run '^TestMutations/wiretest/notify-close$'
go test -tags=mutation -count=1 -v ./.agents/verification -run '^TestFizzBeeMBTDetectsMutations/cancel-port-leak$'
go test -tags=mutation -count=1 -v ./.agents/verification -run '^TestFizzBeeModelDetectsInvariantViolation$'
go test -tags=mutation -count=1 -v ./.agents/verification -run '^TestReplayDetectsMissingRollback$'
```

The hidden test package needs an explicit path. Ordinary `go test ./.agents/verification` runs the fast matrix, skill-wiring, and `--drift-only` package AST checks without Java. The `mutation` build tag enables [mutations_test.go](mutations_test.go), which copies the package and checker to a temporary directory, checks a clean baseline with strict digests, and builds each mutant separately. Pull requests run the fast `.agents/verification` check, the thorough model sweeps, and NETCONF trace replay. The weekly and manual workflow runs `-tags=mutation`. When targeting a single mutant with `-run`, confirm the output logs `DETECTED`, `AST REJECTED`, `TEMPORAL COUNTEREXAMPLE`, `MBT MISMATCH`, `MODEL VIOLATION`, or `REPLAY MISMATCH`, because `go test -run` exits 0 when no test matches. Each TLA+ mutant must compare the full set of changed AST facts against its declared fact set (single-fact by default, plus explicit `extraFacts` where a shared helper feeds multiple facts) and fail its target property across both registration or write paths and teardown or `Close` paths.

- `DETECTED` requires a changed fact and a TLC trace for the expected property.
- `SURVIVED` means the checker accepted the mutant. Stale edit sites, build errors,
  unexpected traces and tool failures also fail the suite.
- `AST REJECTED` separately verifies that removing a wake channel from
  `waitDeadline` helpers, the closed-endpoint guard from `deliverLocked`, hold
  rule removal from `Release` or `ReleaseAll`, `wiretest.FaultConn` live-control
  delegation or snapshot guards, `wiretest.FaultPacketConn.Close` gate marking,
  post-`PostFanout` close and partition re-checks, or `StreamListener.Accept`
  and `Net.Close` connection-hook guards stops extraction before TLC.
  These checks do not count as detections.
- `MBT MISMATCH` verifies that Go `-overlay` mutations of `wiretest/net*.go` fail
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
the other session. Each session writes a distinct value using inline
`copy-config` (built-in `edit-config` mutates XML only when
`default-operation=replace` is selected).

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
| NoLockOrderCycle | internal/core/pipe.go PipeEnd.lockHalves, Close, AbortPeer, CloseRead, pairCloseTracker.fire, pipeHalf.read, write, net_dial.go Net.dialTCP, dialFailure | LockHalvesOrdersByHalfOrder, CloseTrackerFiresOutsideHalfMu, PipeHalfNeverLocksNetMu, ContextsCalledOutsideNetMu | half-lock-order, pipehalf-locks-net-mu, pipehalf-direct-net-mu-lock, context-under-lock | TestPipeConnConcurrentBidirectionalDeadlineAndReset, TestPipeConnSetLinger, TestStreamConnAsyncWriteNoSyncMutexDeadlockInSynctest, TestNetDialTCPCancelThenHoldNoDeadlock, TestNetDialHostNameWithReentrantContext |
| NoSynctestBusySpin | internal/core/pipe.go PipeEnd.Read, AcquireWriter, WaitWritable | BlockedWaitOmitsPeerCloseAndReadable, InflightCloseOmitsPeerClose | busy-reader, busy-writer, inflight-close-spin | TestNetPartitionedTCPPeerCloseAndResetNoBusySpin, TestNetOneWayHoldWakesFullWriter, TestStreamConnCloseWriteWithInflightNoBusySpin |
| PartitionBlackholeIsolation | internal/core/pipe.go pipeHalf.writeStateErrLocked, Read, net_dial.go Net.dialTCP, tcpDialQueue.refuseLocked, net_topology.go syncOneStreamLocked | PartitionGatesPeerObservations | partition-leak, reset-direction, refusal-leak, heal-reverse | TestNetPartitionedTCPPeerCloseAndResetNoBusySpin, TestNetOneWayBlockGatesPeerSignalsByDirection, TestNetDialTCPBlockedWhileParkedOnAccept, TestNetBlockHidesRefusalFromPendingDial |
| ObservedSignalPersists | internal/core/pipe.go PipeEnd.Read, AcquireWriter, WaitWritable, CommitWrite, pipeHalf.writeStateErrLocked, noteReadReset, noteWriteReset | ObservedPeerSignalsStick, ResetCarriedToOtherHalf | forgotten-eof, one-sided-reset | TestNetPartitionKeepsObservedPeerSignals |
| AcceptClaimsLiveDial | net_dial.go Net.dialTCP, pendingTCPDial.ended, net_topology.go Net.syncPendingDialsLocked | AcceptSkipsEndedDials | ended-dial | TestNetDialTCPCancelBeforeAcceptSkipsCanceledDial, TestNetDialTCPHoldAfterTimeoutDoesNotCountHeld |
| OnAcceptHookOutsideNetMu | net.go Net.Close, runHandshakeHooks, runAcceptHooks, net_dial.go Net.dialTCP, net_listener.go StreamListener.Accept | OnAcceptHookCalledOutsideNetMu, NetCloseClosesAcceptedStream | on-accept-under-lock, on-accept-close-skips-srv-conn | TestNetOnAcceptReentrancy, TestNetOnHandshakeDialWaitsForHookCompletionAcrossPartitionHealWakeup, TestNetOnAcceptCloseAndCutWhileHookBlocked, TestOnAcceptHookPanicCleansUpAndPreservesStats |
| NoStrandedWaiterAfterHealOrClose | net_topology.go Net.syncActiveStreamsLocked, Net.syncPendingDialsLocked, net_dial.go Net.dialTCP, net_listener.go StreamListener.Accept, internal/core/pipe.go PipeEnd.SetWriteBlocked, resetReadLocked, resetWriteLocked, internal/core/notify.go NotifyChan | UnblockNotifiesReadAndWriteWake, BlockWakesPendingDial, RulesReachOrphanedDials, QueuedDialWakesAccept, NotifyChanClosesBeforeReplace | heal-wake, late-reset-wake, late-reset-write-wake, rejoin-wake, pending-dial-wake, orphaned-dial, accept-wake | TestNetOneWayHoldWakesFullWriter, TestNetDialTriesNextAddressWhenFirstIsBlocked, TestNetBlockHidesRefusalFromPendingDial, TestNetDialTCPBlockedWhileParkedOnAccept, TestNetStdlibHTTPKeepAliveIsolateFailoverAndHeal, TestNetBlockedOperationsCloseNoLeak, TestNetHoldReleaseMicroburstAndStall, TestNetPartialHealAndValidationPanics |
| HalfCloseAndResetSemantics | internal/core/pipe.go pipeHalf.discardReadLocked, closeReadLocked, closeWriteImmediateLocked, resetReadLocked, resetWriteLocked, backpressureUsedLocked, PipeEnd.Read, WaitWritable, CommitWrite, SetWriteBlocked, RebaseInflight, AbortLocal, AbortPeer, pipe.go StreamConn.Close, Write | HalfClosePreservesAndResetDiscards, InflightPreservedBeforeEOF, InflightDeadBytesAccountedOnClose, ResetAfterCloseIsNoOp, CoreWriteTwoPhaseReserved, CoreBlockingFreezeAndRebase, CoreAbortLocalKeepsPeerOpen | close-write-discards-open-reader, reset-buffer, inflight-early-eof, inflight-close-read-leak, inflight-reverse-close-leak, inflight-hidden-write-leak, inflight-hidden-flush-leak, reset-after-close, linger-reset-after-close, core-write-no-reserve, core-write-over-reserve, core-write-counts-unblocked-inflight, core-write-ignores-blocked-inflight, core-write-flush-after-used, core-blocking-no-freeze, core-abort-local-no-discard | TestPipeConnHalfClose, TestPipeConnReset, TestResetAfterCloseKeepsUnreadPeerData, TestPipeConnSetLinger, TestStreamConnCloseWriteWithInflightNoBusySpin, TestStreamConnPartitionedCloseReadAccountsInflightDeadBytes, TestStreamHiddenReadCloseBackpressure, wiretest/internal/core.TestPipeTwoPhaseReservedWriteAcrossShrink, wiretest/internal/core.TestPipeUnblockedInflightDoesNotBlockUntilDue, wiretest/internal/core.TestPipeBlockedInflightCountsTowardBackpressureAndUnblockWakes, wiretest/internal/core.TestPipeReversePartitionCloseReadMatchesOpenPreDelivery, wiretest/internal/core.TestPipeHiddenCloseDiscardsPayloadAndRetiresMetadata, wiretest/internal/core.TestPipeHiddenCloseUnlimitedRetiresDueChunks, wiretest/internal/core.TestPipeBlockRebaseNoTeleport, wiretest/internal/core.TestPipeAbortLocalIsolatesPeerAndCloseSupersedes |
| StreamRegistryCleanOnTeardown | net_listener.go Net.removeStream, net.go Close, internal/core/pipe.go newPairCloseTracker | StreamTeardownUnregistersFromNet | port-leak | TestNetTCPClientPortReusableAfterClose, TestNetAddressErrorsRebindAndIPv6 |

## WiretestScheduler

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoSchedulerCloseDeadlock | net.go Net.Close, internal/core/heap.go Scheduler.CloseLocked, Wait, run | NetCloseAndSchedulerExitCleanly | close-under-lock | TestNetCloseDuringSchedulerWake, TestNetZeroVirtualTimeCloseAndLazyScheduler, wiretest/internal/core.TestSchedulerCloseWithoutStart |
| NoSchedulerBusySpin | internal/core/heap.go Scheduler.run | SchedulerSelectsWithoutDefaultSpin | scheduler-spin | TestNetGenuinePacketReordering |
| LazySchedulerOnlyForDelayedPackets | net_packet.go PacketEndpoint.sendToOneTarget, Net.scheduleReleasedLocked, flushDueLocked, internal/core/heap.go Scheduler.EnsureStartedLocked | SchedulerFlushesBeforeLazyStart, ReleaseFlushesBeforeLazyStart | lazy-start, release-lazy-start | TestNetZeroVirtualTimeCloseAndLazyScheduler, wiretest/internal/core.TestSchedulerLazyPreemptAndPostUnlock |
| NoMissedTimerPreemption | net_packet.go PacketEndpoint.sendToOneTarget, Net.scheduleReleasedLocked, internal/core/heap.go EventHeap.Push, Scheduler.EnsureStartedLocked, run, internal/core/notify.go NotifyChan | SchedulerWakesOnEmptyOrEarlierHead, ReleaseWakesOnEmptyOrEarlierHead, NotifyChanClosesBeforeReplace | timer-wake, release-timer-wake | TestNetEarlierPacketPreemptsSchedulerTimer, wiretest/internal/core.TestSchedulerLazyPreemptAndPostUnlock |
| NoStrandedPacketOrReader | net_packet.go Net.deliverLocked, PacketEndpoint.TryReadFrom, ReadFrom, SetDeadline, SetReadDeadline, closeLocked, internal/core/packet_queue.go PacketQueue.Clear, internal/core/notify.go NotifyChan | DeliverNotifiesReadable, NotifyChanClosesBeforeReplace, PacketReadFromSnapshotsUnderMuAndFlushesDue | reader-wake, notify-close, notify-order | TestNetPacketQueueOverflowAndShortenedDeadline, wiretest/internal/core.TestPacketQueueWrapResizeAndGCClear |
| QueueBoundAndDeliveryAccounting | net_packet.go Net.deliverLocked, PacketEndpoint.sendToOneTarget, Net.scheduleReleasedLocked, net_topology.go Net.Release, Net.ReleaseAll, internal/core/packet_queue.go PacketQueue.TryPush | DeliverEnforcesQueueCap, HoldReleaseConservesAccounting, ReleaseForwardsHeldPackets, ReleaseDrainsHeldPackets | queue-cap, release-partition-drop, release-empty, release-all-empty, release-all-retained, release-retained | TestNetReleaseRemovesOnlyCoveredHolds, TestNetPacketQueueOverflowAndShortenedDeadline, TestNetQueueCapAtDelivery, TestNetHoldReleaseMicroburstAndStall |
| OnPacketHookOutsideNetMu | net.go Net.Close, net_packet.go PacketEndpoint.writeTo, sendToOneTarget | OnPacketHookCalledOutsideNetMu | on-packet-under-lock | TestNetOnPacketReentrancyAndMutationIsolation, TestNetOnPacketHoldAndPrecedence, TestS61TwoPhasePacketPolicy |

## WiretestFaultTeardown

See [wiretest bounds](../skills/wiretest-synchronization/SKILL.md). Paths are relative to `wiretest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoDoubleUnderlyingTeardown | fault_conn.go FaultConn.teardownUnderlying, Close, recordTransferred, teardownDropUnlock, finishDropUnlock, Write | TeardownSerializesInFlightAndCachesResult | teardown-no-inflight-wait, teardown-no-cache | wiretest.TestFaultWrappersCloseIdempotentUnderlyingCall, wiretest.TestStreamDisconnectAfterBytes, wiretest.TestFaultConnDropNextVirtual |
| NoStrandedTeardownWaiter | fault.go closeOnce.do, fault_conn.go FaultConn.runTeardown | CloseOnceClosesDoneAndCachesErr, RunTeardownDefersClearAndCloseInFlight | close-once-no-close, close-once-no-cache, run-teardown-no-close-inflight, run-teardown-cache-unconditional | wiretest.TestFaultConcurrentCloseSynctestProgress, wiretest.TestCloseWakesBlockedDelay |
| TeardownResultMonotonicAndExact | fault_conn.go resetUnderlyingConn, FaultConn.teardownUnderlying, runTeardown, Reset | ResetUnsupportedLeavesFaultConnOpen | reset-unsupported-closes-gate, reset-unsupported-fallback-close, reset-linger-unsupported-closes, reset-close-unsupported-conflated | wiretest.TestFaultWrappersCloseIdempotentUnderlyingCall, wiretest.TestSetFaultDynamicHealingAndReset, wiretest.TestFaultConnResetViaSetLinger, wiretest.TestFaultConnRealTCPReset |

## Fault teardown liveness

| Property | When progress is required | Fairness control | Related Go test |
|---|---|---|---|
| FaultTeardownEventuallyCompletes | Every started teardownUnderlying or closeOnce.do call must complete | teardown-fairness | wiretest.TestFaultConcurrentCloseSynctestProgress |

## WiretestDialQueue

See [wiretest bounds](../skills/wiretest-synchronization/SKILL.md). Paths are relative to `wiretest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| PendingFIFOAndNoHOLBlocking | net_listener.go StreamListener.Accept, StreamListener.Close, net_dial.go Net.dialTCP | AcceptIteratesPendingInFIFOOrder, D14BoundedBacklogAndHandshakeOrder | accept-reverse-order, d14-backlog-no-cap | TestNetMultiClientUDPRoutingAndDial, TestNetDialTriesNextAddressWhenFirstIsBlocked, TestBoundedTCPAcceptBacklogAndHandshakeOrder |
| MultiDialBlockedTimeoutAccounting | net_listener.go StreamListener.Close, net_dial.go dialFailure, recordTCPBlockedTimeoutLocked | UnregisterClearsBlockedDialListenerAndRetainsRefused, BlockedTimeoutAttributesNetAndListener | unregister-keeps-blocked-ln, blocked-timeout-no-record, blocked-timeout-swap-held, blocked-timeout-no-listener-stats | TestNetHoldReleaseMicroburstAndStall, TestNetBlockedOperationsCloseNoLeak |
| ResolveCancellationAndNoLeak | net_dial.go Net.resolveDialTargets, net.go Close | ResolveCancelsOnNetCloseAndDrainsAfterFunc | resolve-no-drain-done, resolve-no-post-close-check, net-close-no-cancel | TestNetDialResolveWakesOnNetClose, TestNetDialHostNameWithReentrantContext |
| RefusedUnblockedDialNeverSucceeds | net_dial.go Net.dialTCP, net_topology.go Net.syncActiveStreamsLocked, Net.refusePendingDialsLocked, Net.RefuseDials, Net.AllowDials, Net.crashHost, Net.setHostPaused, net.go Net.Close, host.go Host.Crash, Pause, Resume | RefuseClearsUnblockedDialsUnderLock, D15HostCrashAndPauseSemantics | refuse-skips-blocked-dials, refuse-split-lock, d15-crash-no-refuse | TestNetRefuseAndAllowDials, TestNetRefuseInteractionWithBlockers, TestHostPauseResumeAndCrash |
| HandshakeRespectsTimerAndBlockers | net_listener.go Net.listenOnHost, net_dial.go Net.dialTCP, Net.waitHandshakeDelayLocked | HandshakeWaitsOutsideNetMuAndRespectsBlockers, HandshakeBlockedIgnoresClosedListener | handshake-skip-delay, handshake-watch-closed-ln-while-blocked | TestNetHandshakeDelayBasicAndEntrypoints, TestNetHandshakeDelayCancellationAndCloses, TestNetHandshakeDelayBlockersAndStats |

## Dial queue liveness

| Property | When progress is required | Fairness control | Related Go test |
|---|---|---|---|
| ResolveEventuallyExitsOnClose | A resolveDialTargets call blocked during Net.Close must cancel and exit | resolve-close-fairness | TestNetDialResolveWakesOnNetClose |

## StreamctlGate

See [wiretest bounds](../skills/wiretest-synchronization/SKILL.md). Paths are relative to `wiretest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| GateNoLockInversion | internal/streamctl/gate.go Gate, PreTransferHook, DisconnectReset, MarkClosed, MarkDisconnected, SyncFromBase | GateNeverLocksNetMu, GatePreTransferOutsideMu, GateLifecycleHooksOutsideMu | gate-locks-net-mu, gate-pre-transfer-under-mu, gate-lifecycle-under-mu | wiretest/internal/streamctl.TestGatePreTransferAndLifecycleHooksOutsideLock, wiretest/internal/streamctl.TestGateDisconnectResetHook |
| GateDirExclusive | internal/streamctl/gate.go Gate.AcquireDir, ReleaseDir, ClearDropOnRelease | GateAcquireSerializesAndReleases, GateClearDropOnReleaseAtomic | gate-clear-drop-after-unlock | wiretest/internal/streamctl.TestGateAcquireDirSerializationAndWake, wiretest/internal/streamctl.TestGateAcquireDirConcurrentRace, wiretest/internal/streamctl.TestGateClearDropOnReleaseAtomic |
| GateCancelPriorityOverReady | internal/core/pipe.go pipeHalf.localReadErrLocked, PipeEnd.Read | CoreReadChecksCancelBeforeReady | core-read-cancel-after-ready | wiretest/internal/core.TestPipeReadCancelPriorityOverReadyBytes |
| GateClosedMonotonic | internal/streamctl/gate.go Gate.markClosedLocked, markDisconnectedLocked, inspectLocked, dirStateErrLocked, AcquireDir, pipe.go baseSnapFromCore, StreamConn.Read, Write | GateAbortedReturnsWithoutSpin | gate-aborted-spin | wiretest/internal/streamctl.TestGateHalfCloseAndSyncFromBase, wiretest/internal/streamctl.TestGateAbortedPrecedenceAndNoBusySpin |
| GateNoStrandedWaiter | internal/streamctl/gate.go Gate.Fail, Stall, ArmDrop, ClearDropIfToken, markClosedLocked, markDisconnectedLocked, mergeDirLocked, AcquireDir, ReleaseDir, notifyChan, pipe.go StreamConn.Read, Write | GateCtrlNotifiesCancelAndWake, GateAcquireSerializesAndReleases, GateNotifyChanClosesBeforeReplace, GateAbortedReturnsWithoutSpin, GateBaseWakeOnStall | gate-ctrl-no-notify, gate-acquire-no-busy, gate-base-wake-drop | wiretest/internal/streamctl.TestGateFailStallAndCancelCh, wiretest/internal/streamctl.TestGateDropTokens, wiretest/internal/streamctl.TestGateAcquireDirSerializationAndWake, wiretest/internal/streamctl.TestGateBaseWakePreserved |

## Streamctl gate liveness

| Property | When progress is required | Fairness control | Related Go test |
|---|---|---|---|
| GateAcquireEventuallyExits | A caller blocked in AcquireDir, PreTransferHook, or transfer must eventually exit | gate-fairness | wiretest/internal/streamctl.TestGateAcquireDirSerializationAndWake |

## WaitForNotification

See [WaitFor notification bounds](../skills/waitfor-notification/SKILL.md). Covers all 12 servers across 11 protocol packages.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| TypeOK | All 12 WaitFor* servers | - | - | dnstest.TestConstructorsZoneMutationsAndWaitForQuery |
| NoLostWakeup | All 12 servers broadcastLocked, waitChanLocked, record*, Close, failServe, WaitFor* | BroadcastClosesBeforeReplace, RecordBroadcastsUnderMu, CloseAndFailServeBroadcast, WaitForSnapshotsChanUnderMu | broadcast-no-close, broadcast-replace-before-close, record-no-broadcast-restconf, record-no-broadcast-modbus, record-no-broadcast-netconf, close-no-broadcast-ntp, failserve-no-broadcast-radius, serve-inline-no-broadcast-ssh, chan-snapshot-outside-mu-syslog | dnstest.TestExternalTransportCloseWakesWaitForQuery, modbustest.TestExternalListenerCloseWakesWaitForRequestInSynctest, netconftest.TestWaitForRPCWakesOnExternalListenerCloseAndAcceptError, sshtest.TestWaitForCommandWakesOnExternalListenerCloseAndAcceptError |
| RecordWinsOverCancellation | All 12 servers WaitFor* select/rescan loop | WaitForRescansAfterCtxDone | ctx-direct-return-tacacs, ctx-read-after-unlock-snmp-agent, ctx-direct-return-snmp-trap | tacacstest.TestWaitForRequestPrefersRecordOverCancellation, smtptest.TestWaitForPrefersMessageOverCancellation, snmptest.TestSynctestAgentWaitForRequestTimeout, dnstest.TestWaitForQueryReturnsStoredMatchWhenContextIsDone |
| ResetAllowsPostResetMatch | All 12 servers Reset* and WaitFor* generation checks | ResetIncrementsGenAndBroadcasts, WaitForResetsCursorOnGenChange | reset-no-gen-smtp, reset-no-broadcast-syslog, gen-no-cursor-reset-netconf, gen-no-cursor-reset-ssh | netconftest.TestResetRPCsWakesWaitForRPCAndPreservesMonotonicSeq, restconftest.TestResetRequestsWakesWaitForRequestAndPreservesMonotonicSeq, smtptest.TestWaitAndWaitForEdgeCases, syslogtest.TestWaitWaitForResetAndOnMessage |
| OutOfOrderRecordNotSkipped | Out-of-order Seq servers (dnstest, modbustest, ntptest, radiustest, tacacstest) and append-only servers | OutOfOrderServersTrackSeenSeq | ooo-slice-cursor-dns, append-only-uses-insert-restconf | dnstest.TestWaitForQuerySeesQueryInsertedBeforeExaminedOnes, modbustest.TestRequestsAndWaitForRequestArrivalOrderWithOutOfOrderHooks, ntptest.TestRequestsResetAndWaitForRequest, radiustest.TestRequestsResetAndWaitForRequest |
| ValidTerminationResult | All 12 servers WaitFor* termination guards | - | - | tacacstest.TestServerWaitForRequestCanceledOnClose, snmptest.TestAgentWaitForRequestAndReset, snmptest.TestTrapReceiverMalformedResetWaitForAndPanic |

## WaitFor liveness

| Property | When progress is required | Fairness control | Related Go test |
|---|---|---|---|
| WaiterEventuallyReturnsOnMatch | A stored matching record must eventually wake and satisfy the waiter | match-fairness | netconftest.TestWaitForRPC, sshtest.TestWaitForCommand |
| WaiterEventuallyReturnsOnAbort | Close, failServe, or ctx cancellation must eventually terminate the waiter | abort-fairness | tacacstest.TestServerWaitForRequestCanceledOnClose, dnstest.TestExternalTransportCloseWakesWaitForQuery |

## WiretestNetDial

See [wiretest FizzBee bounds](../skills/wiretest-fizzbee-mbt/SKILL.md). Paths are relative to `wiretest/`.
[WiretestNetDial.fizz](../skills/wiretest-fizzbee-mbt/model/WiretestNetDial.fizz) explores 28,812 unique states for one `NetSwitch` role over fixed client and server addresses, directional partitions, client isolation, directional holds, dial refusal and immediate unblock-then-allow, optional `StreamConfig.HandshakeDelay`, listener lifecycle (bounded TCP accept backlog per `D14`), and up to two dials.
The Go adapter drives `wiretest.Net` inside `testing/synctest` bubbles and compares state snapshots after every action.
`TestFizzBeeMBTDetectsMutations` mutates `wiretest/net*.go` through a Go build overlay, including `cancel-port-leak` to check client port release on blocked-dial cancellation.
`TestFizzBeeModelDetectsInvariantViolation` removes `maybe_unblock_dial` from `HealAll` in a temporary copy of the model.

| Invariant | Go implementation | Mutations | Related Go tests |
|---|---|---|---|
| BlockedDialRequiresBlocker | net_dial.go Net.dialTCP, net_topology.go SetPartition, Isolate, Rejoin, HealAll, Hold, Release, ReleaseAll | fizzbee-unblock-guard, bypass-block-guard | TestNetHoldReleaseMicroburstAndStall, TestNetPartialHealAndValidationPanics, TestNetRejoinKeepsPartitions |
| OpenListenerStatsParity | net_dial.go Net.recordTCPBlockedTimeoutLocked, net.go Net.StreamStats, net_listener.go StreamListener.Stats | hold-counts-as-partition | TestNetHoldReleaseMicroburstAndStall, TestNetCanceledDialDoesNotCountAsTimeout |
| DialedGeAccepted | net_dial.go Net.dialTCP, net_listener.go StreamListener.Accept | - | TestNetMultiClientUDPRoutingAndDial, TestNetTCPClientPortReusableAfterClose |
| BacklogRequiresUnacceptedDial | net_dial.go Net.dialTCP, net_listener.go StreamListener.Accept, StreamListener.Close | - | TestBoundedTCPAcceptBacklogAndHandshakeOrder, TestNetMultiClientUDPRoutingAndDial |
| NetStatsGeListenerStats | net_dial.go Net.recordTCPBlockedTimeoutLocked, Net.dialFailure, net_topology.go Net.syncPendingDialsLocked, net_listener.go StreamListener.Close | - | TestNetHoldReleaseMicroburstAndStall, TestNetBlockedOperationsCloseNoLeak |
| NoBacklogWithoutListener | net_dial.go Net.dialTCP, net_listener.go StreamListener.Close | - | TestNetBlockedOperationsCloseNoLeak, TestNetAddressErrorsRebindAndIPv6, TestBoundedTCPAcceptBacklogAndHandshakeOrder |
| NoAcceptWaitingWhenBacklogOrClosed | net_dial.go Net.dialTCP, net_listener.go StreamListener.Accept, StreamListener.Close | - | TestNetBlockedOperationsCloseNoLeak, TestNetAddressErrorsRebindAndIPv6 |
| OpenConnRequiresAccepted | net_dial.go Net.dialTCP, net_listener.go StreamListener.Accept | - | TestNetMultiClientUDPRoutingAndDial, TestNetPendingDialKeepsStreamConfig |
| NoBacklogResetWithOpenListener | net_listener.go StreamListener.Close | - | TestBoundedTCPAcceptBacklogAndHandshakeOrder |
| NoHandshakingWithoutListener | net_dial.go Net.dialTCP, Net.waitHandshakeDelayLocked, net_listener.go StreamListener.Close | - | TestNetHandshakeDelayCancellationAndCloses, TestNetHandshakeDelayBlockersAndStats |
| NoHandshakingWhenRefused | net_dial.go Net.dialTCP, Net.waitHandshakeDelayLocked, net_topology.go Net.syncActiveStreamsLocked, Net.RefuseDials, Net.AllowDials | - | TestNetHandshakeDelayCancellationAndCloses, TestNetHandshakeDelayBlockersAndStats |

## WiretestNetDial MBT

Trace-level contracts checked by `fizzbee-mbt-runner` action sequences beyond the 11 `always assertion` state invariants.

| Property | Go implementation | Mutations | Related Go tests |
|---|---|---|---|
| PortReservationAndReuse | net_dial.go Net.dialTCP, net_listener.go Net.removeStream | cancel-port-leak | TestNetTCPClientPortReusableAfterClose, TestNetAddressErrorsRebindAndIPv6 |
| UnblockThenAllowRefusal | net_topology.go Net.syncActiveStreamsLocked, Net.refusePendingDialsLocked, Net.RefuseDials, Net.AllowDials | refuse-skips-blocked-dials | TestNetRefuseInteractionWithBlockers |

## NetconfSessionProtocol

See [NETCONF bounds](../skills/netconftest-session-protocol/SKILL.md). Paths are relative to `netconftest/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| NoLockOrderCycle | session.go session.respond | RespondLockOrder | inverted-locks | TestSynctestOutboundFaultDelayWithConcurrentNotify |
| NoDeadSessionHoldsLock | session.go session.teardownLocked, Server.releaseLocksLocked, unlockLocked | TeardownReleasesLocks | stale-lock, release-helper | TestKillSessionReleasesLocks, TestTLAReplay |
| CandidateLockAndRollbackSafety | ops.go session.builtinLocked, session.go Server.unlockLocked | LockRejectsDirtyCandidate, UnlockCandidateClearsDirty | dirty-lock | TestCandidateLockRules, TestReleasingCandidateLockDiscardsChanges, TestTLAReplay |
| ForeignLockProtectsDatastore | ops.go session.builtinLocked, editConfigLocked, writableLocked, notLockedByOtherLocked | CommitChecksRunningAndCandidateLocks, CancelCommitChecksLocks | foreign-lock, cancel-commit-unlocked, copy-config-readable, edit-config-unchecked-err, discard-changes-unlocked | TestCommitRespectsRunningLock, TestTLAReplay |
| RunningLockExcludesForeignConfirmedCommit | ops.go session.builtinLocked | LockRejectsForeignConfirmedCommit | foreign-confirm-lock | TestLockRunningDuringConfirmedCommit, TestTLAReplay |
| RPCEffectAtomicity | session.go session.respond, handleParseError, abortWith, Server.recordLocked | RespondChecksCtxUnderSrvMu, RespondRecordsUnderSrvMu, ParseErrLocksWmuAndChecksCtx | cancelled-rpc, missing-record | TestKillSessionAbortsPendingWork, TestWaitForRPCReturnsAfterStateApplied |
| NotificationFramingOrder | session.go session.respond, deliverNotifications | RespondLockOrder | notification-order | TestNotificationNeverPrecedesSubscriptionReply |
| SynctestWmuDurableBlocking | session.go Server.runSession, internal/lock/lock.go ChanMutex.Lock, Unlock | WmuIsChannelMutex | sync-mutex | TestSynctestOutboundFaultDelayWithConcurrentNotify |
| ConfirmedCommitSafety | session.go session.teardownLocked, server.go Server.rollbackConfirmedLocked | TeardownRollsBackConfirmed | no-rollback, rollback-helper | TestSynctestConfirmedCommitSessionTerminationRollback, TestTLAReplay |

The rollback fact groups owner checks, persistent detachment, clearing the pending
commit and restoring running configuration. The model treats failure of this pattern
as a missing teardown rollback. The invariant checks ownership, not byte-for-byte
configuration equality. Review syntax changes and the corresponding model together
before updating digests.

## ExploreWatchdog

See [explore lifecycle bounds](../skills/explore-lifecycle/SKILL.md). Paths are relative to `wiretest/explore/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| TypeOK | watchdog.go, iter.go, t.go, explore.go | - | - | wiretest/explore.TestWatchdogDetectsUnbubbledChanAndSyncMutexStallsCleanly |
| ExactInFlightAccounting | watchdog.go watchdog.arm, stopTimerLocked, releaseInFlightLocked, stop, check | ArmIncrementsGenAndInFlight, StopTimerReleasesOnlyOnStop, StopWaitsForInFlightZero | arm-no-in-flight, stop-timer-always-releases, release-no-close-idle | wiretest/explore.TestWatchdogDetectsUnbubbledChanAndSyncMutexStallsCleanly, wiretest/explore.TestWatchdogIsolatesPerIterationProgressAndPreventsLateStallBleed |
| StaleGenNeverStallsNewIter | watchdog.go watchdog.check, arm, disarm | CheckGuardsGenActiveFiredIter | check-no-gen-guard | wiretest/explore.TestWatchdogIsolatesPerIterationProgressAndPreventsLateStallBleed |
| StallVsFinishMutualExclusion | iter.go iterState.markFinished, recordStall | MarkFinishedAndRecordStallMutEx | mark-finished-unconditional | wiretest/explore.TestWatchdogRecordsStallBeforeHooksAndBoundsStuckCallbacks |
| NoDroppedStallOrUnsyncedPanic | iter.go executeIteration, iterState.stallCallbackDone | ExecuteChecksStallAfterDone | execute-skip-post-select-stall | wiretest/explore.TestWatchdogRecordsStallBeforeHooksAndBoundsStuckCallbacks, wiretest/explore.TestWatchdogUnrecoverableStallAndNativeDeadlockSubprocess |
| HostStateRetirementMonotonic | iter.go iterState.finishHostState, t.go T.TempDir, ArtifactDir, Setenv, Chdir, hostStateGuard.ensureArtifactDir | HostStateChecksRetiredUnderGuardMu | setenv-no-retired-check | wiretest/explore.TestAbandonedStalledIterationCannotMutateProcessState, wiretest/explore.TestHostStateGuardInvalidCallsConcurrencyFDCountAndArtifactDir |
| NoLockOrderCycle | watchdog.go watchdog methods, iter.go finishHostState, t.go host-state methods | WatchdogMuIsLeafLock, HostStateChecksRetiredUnderGuardMu | watchdog-locks-iter-mu | wiretest/explore.TestArtifactDirGoexitReleasesHostLockAndRecordsFailure, wiretest/explore.TestChooserSerializesConcurrentCallsAndDoesNotBlockWatchdog |
| OnStallBoundedOrUnrecovered | iter.go executeIteration, watchdog.go watchdog.check | GraceTimeoutMarksUnrecoveredWhenCbPending | grace-ignores-pending-cb | wiretest/explore.TestWatchdogStuckOnStallAfterDoneMarksUnrecovered, wiretest/explore.TestWatchdogRecordsStallBeforeHooksAndBoundsStuckCallbacks |

## Explore watchdog liveness

| Property | When progress is required | Fairness control | Related Go test |
|---|---|---|---|
| WatchdogStopTerminates | Once Check enters defer wd.stop(), stop must eventually return | watchdog-stop-fairness | wiretest/explore.TestWatchdogIsolatesPerIterationProgressAndPreventsLateStallBleed |

## ExploreUnwind

See [explore lifecycle bounds](../skills/explore-lifecycle/SKILL.md). Paths are relative to `wiretest/explore/`.

| Invariant | Go implementation | AST facts | Mutations | Related Go tests |
|---|---|---|---|---|
| TypeOK | iter.go runBody, runCleanups, collectIterResult, t.go FailNow, SkipNow | - | - | wiretest/explore.TestPanicIsolationMaxPlansRealTimeAndTBMethods |
| BareGoexitAlwaysFails | iter.go executeIteration runBody | BareGoexitCheckedWhenNotFailedOrSkipped | bare-goexit-no-check | wiretest/explore.TestBareGoexitFailsIteration |
| ContractPanicAlwaysPropagates | iter.go decideChooser, executeIteration, t.go recordWatermark | ContractPanicStoredBeforePanic | watermark-panic-without-cas | wiretest/explore.TestWatermarksContractPanicsPropagateAcrossChildRecover, wiretest/explore.TestWatermarksSkippedAndUnrecoveredStall |
| CleanupsAlwaysDrain | iter.go iterState.runCleanups | RunCleanupsResumesOnPanicOrGoexit | cleanups-no-defer-resume | wiretest/explore.TestPanicIsolationMaxPlansRealTimeAndTBMethods, wiretest/explore.TestBareGoexitFailsIteration |
| FailureBeatsSkip | iter.go collectIterResult | CollectIterResultFailureBeatsSkip | collect-skip-beats-fail | wiretest/explore.TestSkippedBaselineEnforcesSometimesAndPropagatesOuterSkip |
| PanicNeverMaskedAsSkipped | iter.go executeIteration runBody, runCleanups, collectIterResult | ScenarioPanicCapturedBeforeCleanups | - | wiretest/explore.TestScenarioPanicPreservedAcrossCleanupSkipOrFatal |
| PanicNeverDroppedByCleanup | iter.go executeIteration runBody, runCleanups | ScenarioPanicCapturedBeforeCleanups | panic-after-cleanups | wiretest/explore.TestScenarioPanicPreservedAcrossCleanupSkipOrFatal |
