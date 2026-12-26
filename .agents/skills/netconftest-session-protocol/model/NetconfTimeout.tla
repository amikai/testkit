---- MODULE NetconfTimeout ----
EXTENDS NetconfSessionProtocol

\* A confirmation period has two abstract ticks. Keep expired callbacks
\* separate from the active timer: the goroutine may have received t.C
\* and still be waiting for Server.mu when a client replaces the commit.
VARIABLES timer, ticks, ready
timedVars == <<vars, timer, ticks, ready>>
TimedInit == Init /\ timer = 0 /\ ticks = 0 /\ ready = {}

\* Serialize RPCs, but allow time and callbacks between their stages.
\* Keep both caller identities and both forms of confirmed commit.
SessionStep ==
    IF srvClosed THEN UNCHANGED vars
    ELSE IF \E s \in Sessions : sessPhase[s] = "unopened" THEN StepOpenSession
    ELSE IF \A s \in Sessions : rpcPC[s] = "idle"
         THEN StepBeginRPC \/ StepClientDisconnect \/ StepServerClose
         ELSE StepFinishDelay \/ StepRespondCommit \/ StepRespondFinishWrite

TimedSessionStep ==
    /\ SessionStep
    /\ UNCHANGED ready
    /\ IF ccMode' = "none"
       THEN /\ timer' = 0 /\ ticks' = 0
       ELSE IF \E s \in Sessions :
                  /\ rpcPC[s] = "wait_wmu" /\ pendingReply'[s] = "ok"
                  /\ curOp[s] \in {"commit_confirmed", "commit_persist"}
            THEN /\ timer' = rpcCount /\ ticks' = 2
            ELSE UNCHANGED <<timer, ticks>>

Tick ==
    /\ ticks > 0
    /\ ticks' = ticks - 1
    /\ ready' = IF ticks = 1 THEN ready \cup {timer} ELSE ready
    /\ UNCHANGED <<vars, timer>>

Dispatch(g) ==
    /\ g \in ready
    /\ ready' = ready \ {g}
    /\ IF ccMode # "none" /\ ConfirmTimerCallsRollback /\
          (g = timer \/ ~ConfirmTimerChecksIdentity)
       THEN /\ ConfirmTimeoutExpire /\ timer' = 0 /\ ticks' = 0
       ELSE UNCHANGED <<vars, timer, ticks>>

DispatchReady == \E g \in ready : Dispatch(g)
TimedNext == TimedSessionStep \/ Tick \/ DispatchReady

\* Fairness applies to the clock and dispatch, not to the rollback result.
\* Bounded RPCs mean a commit cannot be renewed indefinitely.
TimeoutSpec ==
    /\ TimedInit
    /\ [][TimedNext]_timedVars
    /\ WF_timedVars(Tick)
    /\ WF_timedVars(DispatchReady)

ConfirmedCommitEventuallyResolves == (ccMode # "none") ~> (ccMode = "none")

\* A superseded callback cannot affect the session state. If a callback
\* clears a pending commit, it must restore its original running image
\* and keep uncommitted candidate edits.
TimeoutEffects ==
    [][\A g \in (ready \ ready') :
        IF g # timer THEN UNCHANGED vars
        ELSE ccMode' = "none" =>
            /\ running' = ccRollback
            /\ candDirty' = candDirty
            /\ candDirty => candVal' = candVal]_timedVars
====
