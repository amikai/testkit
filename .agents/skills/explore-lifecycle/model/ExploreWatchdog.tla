--------------------------- MODULE ExploreWatchdog ---------------------------
EXTENDS Integers, Sequences, FiniteSets

(*
 * Formal model of wiretest/explore's cross-bubble iteration lifecycle,
 * out-of-bubble wall-clock stall watchdog, OnStall grace recovery, and
 * process-global host-state retirement.
 *
 * Maps directly to:
 *   - wiretest/explore/watchdog.go: arm, disarm, stopTimerLocked,
 *     releaseInFlightLocked, stop, check, runOnStallCallback
 *   - wiretest/explore/iter.go: executeIteration, markFinished, recordStall,
 *     stallCallbackDone, finishHostState
 *   - wiretest/explore/t.go: TempDir, ArtifactDir, Setenv, Chdir,
 *     hostStateGuard.ensureArtifactDir
 *   - wiretest/explore/explore.go: Check loop (defer wd.stop(),
 *     unrecoveredStall handling), hostStateGuard
 *)

CONSTANTS
    MaxIters,
    MaxReschedules,
    AllowLeakedHostOp,
    CheckStopLiveness

INSTANCE CodeFacts

IterIds == 1..MaxIters
MaxGen == MaxIters * 2 + 2

VARIABLES
    \* Watchdog state (protected by watchdog.mu in watchdog.go).
    wGen,
    wActive,
    wFired,
    wIter,
    wInFlight,
    wIdleCh,
    wTimer,
    \* Per-iteration in-flight w.check callback goroutine slot.
    checkSlots,
    \* Per-iteration OnStall callback goroutine state ("none" | "running" | "done").
    onStall,

    \* Per-iteration runner and iterState fields.
    runner,
    runnerHasPanic,
    iterFinished,
    iterStallCb,
    iterStallCh,
    iterHostRetired,
    leakedHostOp,

    \* Coordinator (executeIteration + Check loop) state.
    curIter,
    coordPC,
    doneClosed,
    sawStall,
    graceExpired,
    unrecovered,

    \* Ghost witnesses for safety invariants.
    iterHostMutatedAfterRetire,
    iterUnsyncedPanicRead,
    iterStallDropped,
    iterStaleStall,
    lockCycleWitness,
    leakedOnStallWitness

vars == <<
    wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
    checkSlots, onStall,
    runner, runnerHasPanic, iterFinished, iterStallCb, iterStallCh,
    iterHostRetired, leakedHostOp,
    curIter, coordPC, doneClosed, sawStall, graceExpired, unrecovered,
    iterHostMutatedAfterRetire, iterUnsyncedPanicRead, iterStallDropped,
    iterStaleStall, lockCycleWitness, leakedOnStallWitness
>>

CheckSlotInit == [state |-> "idle", gen |-> 0, rescheds |-> 0]
TimerNone == [active |-> FALSE, gen |-> 0, iter |-> 0]

Init ==
    /\ wGen = 0
    /\ wActive = FALSE
    /\ wFired = FALSE
    /\ wIter = 0
    /\ wInFlight = 0
    /\ wIdleCh = "none"
    /\ wTimer = TimerNone
    /\ checkSlots = [i \in IterIds |-> CheckSlotInit]
    /\ onStall = [i \in IterIds |-> "none"]
    /\ runner = [i \in IterIds |-> "idle"]
    /\ runnerHasPanic = [i \in IterIds |-> FALSE]
    /\ iterFinished = [i \in IterIds |-> FALSE]
    /\ iterStallCb = [i \in IterIds |-> FALSE]
    /\ iterStallCh = [i \in IterIds |-> FALSE]
    /\ iterHostRetired = [i \in IterIds |-> FALSE]
    /\ leakedHostOp = [i \in IterIds |-> "idle"]
    /\ curIter = 0
    /\ coordPC = "start_iter"
    /\ doneClosed = FALSE
    /\ sawStall = FALSE
    /\ graceExpired = FALSE
    /\ unrecovered = FALSE
    /\ iterHostMutatedAfterRetire = FALSE
    /\ iterUnsyncedPanicRead = FALSE
    /\ iterStallDropped = FALSE
    /\ iterStaleStall = FALSE
    /\ lockCycleWitness = FALSE
    /\ leakedOnStallWitness = FALSE

\* Helper: close w.idleCh when w.inFlight reaches 0 (releaseInFlightLocked).
NextIdleCh(nextInFlight, curIdleCh) ==
    IF nextInFlight = 0 /\ curIdleCh = "open"
    THEN "closed"
    ELSE curIdleCh

\* ---------------------------------------------------------------------------
\* Coordinator: executeIteration entry -> wd.arm(i, iter) + launch runner
\* ---------------------------------------------------------------------------

\* Stop existing timer under w.mu (stopTimerLocked): either t.Stop() returns
\* true (releasing inFlight) or false (callback already started on timer thread).
CoordStartIter ==
    /\ coordPC = "start_iter"
    /\ curIter < MaxIters
    /\ LET nextI == curIter + 1
           nextGen == IF ArmIncrementsGenAndInFlight THEN wGen + 1 ELSE wGen
           \* When a previous timer was active, stopTimerLocked stops it cleanly.
           \* (The case where the previous timer already fired before arm is
           \* covered by TimerFire executing prior to CoordStartIter.)
           stoppedOld == wTimer.active
           afterStopInFlight ==
               IF stoppedOld THEN wInFlight - 1 ELSE wInFlight
           nextInFlight ==
               IF ArmIncrementsGenAndInFlight THEN afterStopInFlight + 1 ELSE afterStopInFlight
       IN
       /\ curIter' = nextI
       /\ wGen' = nextGen
       /\ wActive' = TRUE
       /\ wFired' = FALSE
       /\ wIter' = nextI
       /\ wInFlight' = nextInFlight
       /\ wIdleCh' = NextIdleCh(afterStopInFlight, wIdleCh)
       /\ wTimer' = [active |-> TRUE, gen |-> nextGen, iter |-> nextI]
       /\ runner' = [runner EXCEPT ![nextI] = "running"]
       /\ coordPC' = "wait_select"
       /\ doneClosed' = FALSE
       /\ sawStall' = FALSE
       /\ graceExpired' = FALSE
       /\ unrecovered' = FALSE
       /\ UNCHANGED <<checkSlots, onStall, runnerHasPanic, iterFinished,
                      iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                      iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                      iterStallDropped, iterStaleStall, lockCycleWitness,
                      leakedOnStallWitness>>

\* ---------------------------------------------------------------------------
\* Watchdog timer and check(gen, iter) goroutines (watchdog.go)
\* ---------------------------------------------------------------------------

\* The runtime timer fires and invokes func() { w.check(gen, iter) }.
\* Models the window where w.timer is still non-nil (t.Stop() would return false)
\* or where TimerFire raced ahead of stopTimerLocked.
TimerFire ==
    /\ wTimer.active
    /\ LET i == wTimer.iter
           g == wTimer.gen
       IN
       /\ checkSlots[i].state = "idle"
       /\ wTimer' = TimerNone
       /\ checkSlots' = [checkSlots EXCEPT ![i] = [state |-> "started", gen |-> g, rescheds |-> @.rescheds]]
       /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, onStall,
                      runner, runnerHasPanic, iterFinished, iterStallCb,
                      iterStallCh, iterHostRetired, leakedHostOp,
                      curIter, coordPC, doneClosed, sawStall, graceExpired,
                      unrecovered, iterHostMutatedAfterRetire,
                      iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                      lockCycleWitness, leakedOnStallWitness>>

\* Model the broken stopTimerLocked case where StopTimerReleasesOnlyOnStop is FALSE:
\* stopTimerLocked decrements inFlight even though TimerFire already launched w.check.
BrokenStopReleasesRunningTimer ==
    /\ ~StopTimerReleasesOnlyOnStop
    /\ wTimer.active
    /\ LET i == wTimer.iter
           g == wTimer.gen
           nextInFlight == wInFlight - 1
       IN
       /\ checkSlots[i].state = "idle"
       /\ wTimer' = TimerNone
       /\ wInFlight' = nextInFlight
       /\ wIdleCh' = NextIdleCh(nextInFlight, wIdleCh)
       /\ checkSlots' = [checkSlots EXCEPT ![i] = [state |-> "started", gen |-> g, rescheds |-> @.rescheds]]
       /\ UNCHANGED <<wGen, wActive, wFired, wIter, onStall,
                      runner, runnerHasPanic, iterFinished, iterStallCb,
                      iterStallCh, iterHostRetired, leakedHostOp,
                      curIter, coordPC, doneClosed, sawStall, graceExpired,
                      unrecovered, iterHostMutatedAfterRetire,
                      iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                      lockCycleWitness, leakedOnStallWitness>>

\* w.check(gen, iter) acquires w.mu and inspects gen / active / fired / iter.
CheckEvalStaleExit(i) ==
    /\ checkSlots[i].state = "started"
    /\ LET stale == (wGen # checkSlots[i].gen \/ ~wActive \/ wFired \/ wIter # i)
       IN
       /\ stale
       /\ CheckGuardsGenActiveFiredIter
       /\ LET nextInFlight == wInFlight - 1
          IN
          /\ wInFlight' = nextInFlight
          /\ wIdleCh' = NextIdleCh(nextInFlight, wIdleCh)
          /\ checkSlots' = [checkSlots EXCEPT ![i].state = "idle"]
          /\ UNCHANGED <<wGen, wActive, wFired, wIter, wTimer, onStall,
                         runner, runnerHasPanic, iterFinished, iterStallCb,
                         iterStallCh, iterHostRetired, leakedHostOp,
                         curIter, coordPC, doneClosed, sawStall, graceExpired,
                         unrecovered, iterHostMutatedAfterRetire,
                         iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                         lockCycleWitness, leakedOnStallWitness>>

CheckReschedule(i) ==
    /\ checkSlots[i].state = "started"
    /\ checkSlots[i].rescheds < MaxReschedules
    /\ wGen = checkSlots[i].gen
    /\ wActive
    /\ ~wFired
    /\ wIter = i
    /\ ~wTimer.active
    /\ wTimer' = [active |-> TRUE, gen |-> checkSlots[i].gen, iter |-> i]
    /\ checkSlots' = [checkSlots EXCEPT ![i] = [state |-> "idle", gen |-> 0, rescheds |-> @.rescheds + 1]]
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, onStall,
                   runner, runnerHasPanic, iterFinished, iterStallCb,
                   iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, coordPC, doneClosed, sawStall, graceExpired,
                   unrecovered, iterHostMutatedAfterRetire,
                   iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                   lockCycleWitness, leakedOnStallWitness>>

CheckTriggerFire(i) ==
    /\ checkSlots[i].state = "started"
    /\ LET stale == (wGen # checkSlots[i].gen \/ ~wActive \/ wFired \/ wIter # i)
       IN
       /\ (~stale \/ ~CheckGuardsGenActiveFiredIter)
       /\ wFired' = TRUE
       /\ wTimer' = IF stale THEN wTimer ELSE TimerNone
       /\ checkSlots' = [checkSlots EXCEPT ![i].state = "firing"]
       /\ iterStaleStall' = (iterStaleStall \/ (stale /\ wIter > i))
       /\ lockCycleWitness' = (lockCycleWitness \/ ~WatchdogMuIsLeafLock)
       /\ UNCHANGED <<wGen, wActive, wIter, wInFlight, wIdleCh, onStall,
                      runner, runnerHasPanic, iterFinished, iterStallCb,
                      iterStallCh, iterHostRetired, leakedHostOp,
                      curIter, coordPC, doneClosed, sawStall, graceExpired,
                      unrecovered, iterHostMutatedAfterRetire,
                      iterUnsyncedPanicRead, iterStallDropped,
                      leakedOnStallWitness>>

\* After unlocking w.mu, w.check calls iter.recordStall(...), spawns OnStall if ok,
\* sends on iter.stallCh, and runs defer releaseInFlightLocked().
CheckCompleteFire(i) ==
    /\ checkSlots[i].state = "firing"
    /\ LET canRecord ==
               IF MarkFinishedAndRecordStallMutEx
               THEN (~iterFinished[i] /\ ~iterStallCb[i])
               ELSE (~iterStallCb[i])
           nextInFlight == wInFlight - 1
       IN
       /\ wInFlight' = nextInFlight
       /\ wIdleCh' = NextIdleCh(nextInFlight, wIdleCh)
       /\ checkSlots' = [checkSlots EXCEPT ![i].state = "idle"]
       /\ IF canRecord THEN
              /\ iterStallCb' = [iterStallCb EXCEPT ![i] = TRUE]
              /\ onStall' = [onStall EXCEPT ![i] = "running"]
              /\ iterStallCh' = [iterStallCh EXCEPT ![i] = TRUE]
          ELSE
              UNCHANGED <<iterStallCb, onStall, iterStallCh>>
       /\ UNCHANGED <<wGen, wActive, wFired, wIter, wTimer,
                      runner, runnerHasPanic, iterFinished,
                      iterHostRetired, leakedHostOp,
                      curIter, coordPC, doneClosed, sawStall, graceExpired,
                      unrecovered, iterHostMutatedAfterRetire,
                      iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                      lockCycleWitness, leakedOnStallWitness>>

\* Spawned OnStall goroutine finishes and closes cbDone.
OnStallComplete(i) ==
    /\ onStall[i] = "running"
    /\ onStall' = [onStall EXCEPT ![i] = "done"]
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, coordPC, doneClosed, sawStall, graceExpired,
                   unrecovered, iterHostMutatedAfterRetire,
                   iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                   lockCycleWitness, leakedOnStallWitness>>

\* ---------------------------------------------------------------------------
\* Runner goroutine (iter.go:378-413)
\* ---------------------------------------------------------------------------

RunnerPanic(i) ==
    /\ runner[i] = "running"
    /\ ~runnerHasPanic[i]
    /\ runner' = [runner EXCEPT ![i] = "panicked"]
    /\ runnerHasPanic' = [runnerHasPanic EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, iterFinished, iterStallCb, iterStallCh,
                   iterHostRetired, leakedHostOp,
                   curIter, coordPC, doneClosed, sawStall, graceExpired,
                   unrecovered, iterHostMutatedAfterRetire,
                   iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                   lockCycleWitness, leakedOnStallWitness>>

RunnerCloseDone(i) ==
    /\ runner[i] \in {"running", "panicked"}
    /\ runner' = [runner EXCEPT ![i] = "done"]
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, coordPC, doneClosed, sawStall, graceExpired,
                   unrecovered, iterHostMutatedAfterRetire,
                   iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                   lockCycleWitness, leakedOnStallWitness>>

\* ---------------------------------------------------------------------------
\* Leaked bubble goroutine host-state operation (TempDir/ArtifactDir/Setenv/Chdir)
\* ---------------------------------------------------------------------------

\* When HostStateChecksRetiredUnderGuardMu is TRUE, check + host mutation are
\* atomic under hostGuard.mu, so retired iterations never mutate host state.
\* When FALSE, a goroutine can observe hostRetired == FALSE, release/skip
\* hostGuard.mu, and mutate host state after finishHostState ran.
LeakedHostOpCheck(i) ==
    /\ AllowLeakedHostOp
    /\ ~HostStateChecksRetiredUnderGuardMu
    /\ runner[i] \in {"running", "panicked", "done"}
    /\ i <= curIter
    /\ leakedHostOp[i] = "idle"
    /\ ~iterHostRetired[i]
    /\ leakedHostOp' = [leakedHostOp EXCEPT ![i] = "checked_not_retired"]
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired,
                   curIter, coordPC, doneClosed, sawStall, graceExpired,
                   unrecovered, iterHostMutatedAfterRetire,
                   iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                   lockCycleWitness, leakedOnStallWitness>>

LeakedHostOpMutate(i) ==
    /\ AllowLeakedHostOp
    /\ leakedHostOp[i] = "checked_not_retired"
    /\ leakedHostOp' = [leakedHostOp EXCEPT ![i] = "done"]
    /\ iterHostMutatedAfterRetire' = (iterHostMutatedAfterRetire \/ iterHostRetired[i])
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired,
                   curIter, coordPC, doneClosed, sawStall, graceExpired,
                   unrecovered, iterUnsyncedPanicRead, iterStallDropped,
                   iterStaleStall, lockCycleWitness, leakedOnStallWitness>>

\* ---------------------------------------------------------------------------
\* Coordinator: select { <-doneCh | <-iter.stallCh }, grace wait, disarm, stop
\* ---------------------------------------------------------------------------

CoordSelectDone ==
    /\ coordPC = "wait_select"
    /\ runner[curIter] = "done"
    /\ doneClosed' = TRUE
    /\ iterFinished' =
           IF MarkFinishedAndRecordStallMutEx
           THEN [iterFinished EXCEPT ![curIter] = IF ~iterStallCb[curIter] THEN TRUE ELSE @]
           ELSE [iterFinished EXCEPT ![curIter] = TRUE]
    /\ coordPC' = "after_select"
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, sawStall, graceExpired, unrecovered,
                   iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                   iterStallDropped, iterStaleStall, lockCycleWitness,
                   leakedOnStallWitness>>

CoordSelectStall ==
    /\ coordPC = "wait_select"
    /\ iterStallCh[curIter]
    /\ sawStall' = TRUE
    /\ iterStallCh' = [iterStallCh EXCEPT ![curIter] = FALSE]
    /\ coordPC' = "after_select"
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterHostRetired, leakedHostOp,
                   curIter, doneClosed, graceExpired, unrecovered,
                   iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                   iterStallDropped, iterStaleStall, lockCycleWitness,
                   leakedOnStallWitness>>

CoordAfterSelect ==
    /\ coordPC = "after_select"
    /\ LET hasStall ==
               IF ExecuteChecksStallAfterDone
               THEN (sawStall \/ iterStallCb[curIter])
               ELSE sawStall
       IN
       /\ sawStall' = hasStall
       /\ coordPC' = IF hasStall THEN "wait_grace_cb" ELSE "finish_iter"
       /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                      checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                      iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                      curIter, doneClosed, graceExpired, unrecovered,
                      iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                      iterStallDropped, iterStaleStall, lockCycleWitness,
                      leakedOnStallWitness>>

CoordWaitGraceCbDone ==
    /\ coordPC = "wait_grace_cb"
    /\ onStall[curIter] = "done"
    /\ graceExpired' = FALSE
    /\ coordPC' = IF doneClosed THEN "finish_iter" ELSE "wait_grace_done"
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, doneClosed, sawStall, unrecovered,
                   iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                   iterStallDropped, iterStaleStall, lockCycleWitness,
                   leakedOnStallWitness>>

CoordWaitGraceCbTimeout ==
    /\ coordPC = "wait_grace_cb"
    /\ onStall[curIter] = "running"
    /\ graceExpired' = TRUE
    /\ coordPC' = IF doneClosed THEN "finish_iter" ELSE "wait_grace_done"
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, doneClosed, sawStall, unrecovered,
                   iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                   iterStallDropped, iterStaleStall, lockCycleWitness,
                   leakedOnStallWitness>>

CoordWaitGraceDoneClosed ==
    /\ coordPC = "wait_grace_done"
    /\ runner[curIter] = "done"
    /\ doneClosed' = TRUE
    /\ coordPC' = "finish_iter"
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, sawStall, graceExpired, unrecovered,
                   iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                   iterStallDropped, iterStaleStall, lockCycleWitness,
                   leakedOnStallWitness>>

CoordWaitGraceDoneTimeout ==
    /\ coordPC = "wait_grace_done"
    /\ runner[curIter] # "done"
    /\ coordPC' = "finish_iter"
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, doneClosed, sawStall, graceExpired, unrecovered,
                   iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                   iterStallDropped, iterStaleStall, lockCycleWitness,
                   leakedOnStallWitness>>

\* Finish executeIteration: decide unrecoveredStall, read runnerPanic if !unrecovered,
\* run finishHostState(hostGuard), and run defer wd.disarm().
CoordFinishIter ==
    /\ coordPC = "finish_iter"
    /\ LET isUnrecovered ==
               IF GraceTimeoutMarksUnrecoveredWhenCbPending
               THEN (~doneClosed \/ (sawStall /\ graceExpired))
               ELSE (sawStall /\ ~doneClosed)
           stoppedTimer == wTimer.active
           nextInFlight == IF stoppedTimer THEN wInFlight - 1 ELSE wInFlight
           droppedStall == (iterStallCb[curIter] /\ ~sawStall)
           unsyncedPanic == (~isUnrecovered /\ runner[curIter] # "done")
           leakedOnStall == (~isUnrecovered /\ onStall[curIter] = "running")
       IN
       /\ unrecovered' = isUnrecovered
       /\ iterHostRetired' = [iterHostRetired EXCEPT ![curIter] = TRUE]
       /\ wGen' = wGen + 1
       /\ wActive' = FALSE
       /\ wIter' = 0
       /\ wTimer' = TimerNone
       /\ wInFlight' = nextInFlight
       /\ wIdleCh' = NextIdleCh(nextInFlight, wIdleCh)
       /\ iterStallDropped' = (iterStallDropped \/ droppedStall)
       /\ iterUnsyncedPanicRead' = (iterUnsyncedPanicRead \/ unsyncedPanic)
       /\ leakedOnStallWitness' = (leakedOnStallWitness \/ leakedOnStall)
       /\ coordPC' = IF ~isUnrecovered /\ curIter < MaxIters
                     THEN "start_iter"
                     ELSE "wd_stopping"
       /\ UNCHANGED <<wFired, checkSlots, onStall, runner, runnerHasPanic,
                      iterFinished, iterStallCb, iterStallCh, leakedHostOp,
                      curIter, doneClosed, sawStall, graceExpired,
                      iterHostMutatedAfterRetire, iterStaleStall,
                      lockCycleWitness>>

\* Check's defer wd.stop() (watchdog.go:88-104).
CoordWatchdogStop ==
    /\ coordPC = "wd_stopping"
    /\ LET stoppedTimer == wTimer.active
           nextInFlight == IF stoppedTimer THEN wInFlight - 1 ELSE wInFlight
       IN
       /\ wGen' = wGen + 1
       /\ wActive' = FALSE
       /\ wIter' = 0
       /\ wTimer' = TimerNone
       /\ wInFlight' = nextInFlight
       /\ IF nextInFlight = 0 \/ ~StopWaitsForInFlightZero THEN
              /\ wIdleCh' = NextIdleCh(nextInFlight, wIdleCh)
              /\ coordPC' = "done"
          ELSE
              /\ wIdleCh' = "open"
              /\ coordPC' = "wd_waiting_idle"
       /\ UNCHANGED <<wFired, checkSlots, onStall, runner, runnerHasPanic,
                      iterFinished, iterStallCb, iterStallCh, iterHostRetired,
                      leakedHostOp, curIter, doneClosed, sawStall, graceExpired,
                      unrecovered, iterHostMutatedAfterRetire,
                      iterUnsyncedPanicRead, iterStallDropped, iterStaleStall,
                      lockCycleWitness, leakedOnStallWitness>>

CoordWatchdogStopWake ==
    /\ coordPC = "wd_waiting_idle"
    /\ StopWaitsForInFlightZero
    /\ wIdleCh = "closed"
    /\ coordPC' = "done"
    /\ UNCHANGED <<wGen, wActive, wFired, wIter, wInFlight, wIdleCh, wTimer,
                   checkSlots, onStall, runner, runnerHasPanic, iterFinished,
                   iterStallCb, iterStallCh, iterHostRetired, leakedHostOp,
                   curIter, doneClosed, sawStall, graceExpired, unrecovered,
                   iterHostMutatedAfterRetire, iterUnsyncedPanicRead,
                   iterStallDropped, iterStaleStall, lockCycleWitness,
                   leakedOnStallWitness>>

Done ==
    /\ coordPC = "done"
    /\ UNCHANGED vars

Next ==
    \/ CoordStartIter
    \/ TimerFire
    \/ BrokenStopReleasesRunningTimer
    \/ \E i \in IterIds :
           \/ CheckEvalStaleExit(i)
           \/ CheckReschedule(i)
           \/ CheckTriggerFire(i)
           \/ CheckCompleteFire(i)
           \/ OnStallComplete(i)
           \/ RunnerPanic(i)
           \/ RunnerCloseDone(i)
           \/ LeakedHostOpCheck(i)
           \/ LeakedHostOpMutate(i)
    \/ CoordSelectDone
    \/ CoordSelectStall
    \/ CoordAfterSelect
    \/ CoordWaitGraceCbDone
    \/ CoordWaitGraceCbTimeout
    \/ CoordWaitGraceDoneClosed
    \/ CoordWaitGraceDoneTimeout
    \/ CoordFinishIter
    \/ CoordWatchdogStop
    \/ CoordWatchdogStopWake
    \/ Done

\* Weak fairness for liveness: once wd.stop() is entered, in-flight w.check
\* callbacks must run to completion and CoordWatchdogStop/Wake must step.
Fairness ==
    /\ WF_vars(CoordWatchdogStop)
    /\ WF_vars(CoordWatchdogStopWake)
    /\ \A i \in IterIds :
           /\ WF_vars(CheckEvalStaleExit(i))
           /\ WF_vars(CheckTriggerFire(i))
           /\ WF_vars(CheckCompleteFire(i))

WatchdogSpec == Init /\ [][Next]_vars /\ (CheckStopLiveness => Fairness)

\* ---------------------------------------------------------------------------
\* Invariants & Liveness
\* ---------------------------------------------------------------------------

ActiveCheckCount ==
    Cardinality({i \in IterIds : checkSlots[i].state # "idle"})

LiveTimerCount ==
    IF wTimer.active THEN 1 ELSE 0

TypeOK ==
    /\ wGen \in 0..MaxGen
    /\ wActive \in BOOLEAN
    /\ wFired \in BOOLEAN
    /\ wIter \in 0..MaxIters
    /\ wInFlight \in -2..6
    /\ wIdleCh \in {"none", "open", "closed"}
    /\ curIter \in 0..MaxIters
    /\ coordPC \in {"start_iter", "wait_select", "after_select",
                    "wait_grace_cb", "wait_grace_done", "finish_iter",
                    "wd_stopping", "wd_waiting_idle", "done"}

\* 1. w.inFlight always matches exact live timers + running w.check callbacks,
\*    never underflows, and has drained to 0 whenever wd.stop() returns.
ExactInFlightAccounting ==
    /\ wInFlight >= 0
    /\ wInFlight = LiveTimerCount + ActiveCheckCount
    /\ (coordPC = "done" => wInFlight = 0)

\* 2. A stale w.check callback from iteration i never stalls a newer iteration j > i.
StaleGenNeverStallsNewIter ==
    ~iterStaleStall

\* 3. For every iteration, iter.finished and iter.stallCbDone != nil are mutually exclusive.
StallVsFinishMutualExclusion ==
    \A i \in IterIds : ~(iterFinished[i] /\ iterStallCb[i])

\* 4. A recorded stall is never dropped on concurrent doneCh close, and runnerPanic
\*    is never read before doneCh closes.
NoDroppedStallOrUnsyncedPanic ==
    ~iterStallDropped /\ ~iterUnsyncedPanicRead

\* 5. After finishHostState retires an iteration, no leaked bubble goroutine mutates host state.
HostStateRetirementMonotonic ==
    ~iterHostMutatedAfterRetire

\* 6. Strict lock order hostGuard.mu -> iter.mu with watchdog.mu as a leaf lock.
NoLockOrderCycle ==
    ~lockCycleWitness

\* 7. Whenever executeIteration returns unrecoveredStall == FALSE (allowing the next
\*    iteration or wd.stop() to proceed), no OnStall goroutine is still running.
OnStallBoundedOrUnrecovered ==
    ~leakedOnStallWitness

\* Liveness: once Check enters defer wd.stop(), wd.stop() eventually returns.
WatchdogStopTerminates ==
    (coordPC \in {"wd_stopping", "wd_waiting_idle"}) ~> (coordPC = "done")

=============================================================================
