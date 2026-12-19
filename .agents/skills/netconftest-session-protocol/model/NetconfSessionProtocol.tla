---- MODULE NetconfSessionProtocol ----
EXTENDS Naturals, Sequences, FiniteSets, TLC, CodeFacts

CONSTANTS
    Sessions,
    AllowedOps,
    MaxRPCs,
    MaxNotifs

Datastores == {"running", "candidate"}

AllOps == {
    "lock_run", "lock_cand",
    "unlock_run", "unlock_cand",
    "edit_cand", "commit", "discard",
    "subscribe", "close_session", "kill_other",
    "parse_err", "handler_raw"
}

Symmetry == Permutations(Sessions)

VARIABLES
    srvClosed,
    srvMuHeldBy,
    running,
    candDirty,
    candVal,
    candDirtyUnowned,
    locks,
    live,
    rpcs,
    appliedEffects,
    lockViolation,
    killedActed,
    sessPhase,
    ctxDone,
    subscribed,
    notifQ,
    wmu,
    wmuSleeping,
    rpcPC,
    curOp,
    pendingReply,
    pendingClose,
    notifPC,
    wire,
    rpcCount,
    notifCount

vars == <<
    srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
    locks, live, rpcs, appliedEffects, lockViolation, killedActed,
    sessPhase, ctxDone, subscribed, notifQ, wmu, wmuSleeping,
    rpcPC, curOp, pendingReply, pendingClose, notifPC, wire,
    rpcCount, notifCount
>>

OtherSession(s) ==
    IF \E o \in Sessions : o # s
    THEN CHOOSE o \in Sessions : o # s
    ELSE s

\* Server.releaseLocksLocked + Server.unlockLocked (netconftest/session.go).
ReleaseLocksFor(lks, sid) ==
    [ds \in Datastores |-> IF lks[ds] = sid THEN "none" ELSE lks[ds]]

CandDirtyAfterRelease(lks, sid, dirty) ==
    IF lks["candidate"] = sid /\ UnlockCandidateClearsDirty
    THEN FALSE
    ELSE dirty

CandValAfterRelease(lks, sid, dirty, cval, runVal) ==
    IF lks["candidate"] = sid /\ UnlockCandidateClearsDirty
    THEN runVal
    ELSE IF dirty THEN cval ELSE runVal

Init ==
    /\ srvClosed = FALSE
    /\ srvMuHeldBy = "none"
    /\ running = "init"
    /\ candDirty = FALSE
    /\ candVal = "init"
    /\ candDirtyUnowned = FALSE
    /\ locks = [ds \in Datastores |-> "none"]
    /\ live = {}
    /\ rpcs = << >>
    /\ appliedEffects = 0
    /\ lockViolation = FALSE
    /\ killedActed = FALSE
    /\ sessPhase = [s \in Sessions |-> "unopened"]
    /\ ctxDone = [s \in Sessions |-> FALSE]
    /\ subscribed = [s \in Sessions |-> FALSE]
    /\ notifQ = [s \in Sessions |-> << >>]
    /\ wmu = [s \in Sessions |-> "free"]
    /\ wmuSleeping = [s \in Sessions |-> FALSE]
    /\ rpcPC = [s \in Sessions |-> "idle"]
    /\ curOp = [s \in Sessions |-> "none"]
    /\ pendingReply = [s \in Sessions |-> "none"]
    /\ pendingClose = [s \in Sessions |-> FALSE]
    /\ notifPC = [s \in Sessions |-> "idle"]
    /\ wire = [s \in Sessions |-> << >>]
    /\ rpcCount = 0
    /\ notifCount = 0

\* Server.runSession hello completion (netconftest/session.go).
OpenSession(s) ==
    /\ srvMuHeldBy = "none"
    /\ ~srvClosed
    /\ sessPhase[s] = "unopened"
    /\ sessPhase' = [sessPhase EXCEPT ![s] = "active"]
    /\ live' = live \cup {s}
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, rpcs, appliedEffects, lockViolation, killedActed,
            ctxDone, subscribed, notifQ, wmu, wmuSleeping,
            rpcPC, curOp, pendingReply, pendingClose, notifPC, wire,
            rpcCount, notifCount
       >>

\* session.handleMessage dispatches parsed RPC or parse error (netconftest/session.go).
BeginRPC(s, op) ==
    /\ srvMuHeldBy = "none"
    /\ sessPhase[s] = "active"
    /\ rpcPC[s] = "idle"
    /\ ~ctxDone[s]
    /\ rpcCount < MaxRPCs
    /\ op \in (AllowedOps \cap AllOps)
    /\ (op = "kill_other" => Cardinality(Sessions) > 1)
    /\ rpcCount' = rpcCount + 1
    /\ curOp' = [curOp EXCEPT ![s] = op]
    /\ rpcPC' = [rpcPC EXCEPT ![s] = IF op = "parse_err" THEN "wait_wmu" ELSE "in_delay"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, notifQ, wmu, wmuSleeping,
            pendingReply, pendingClose, notifPC, wire, notifCount
       >>

\* session.sleep(req.Delay) inside session.respond (netconftest/session.go).
FinishDelay(s) ==
    /\ sessPhase[s] = "active"
    /\ rpcPC[s] = "in_delay"
    /\ curOp[s] # "handler_raw"
    /\ IF ctxDone[s]
       THEN /\ rpcPC' = [rpcPC EXCEPT ![s] = "idle"]
            /\ curOp' = [curOp EXCEPT ![s] = "none"]
            /\ sessPhase' = [sessPhase EXCEPT ![s] = "ended"]
       ELSE /\ rpcPC' = [rpcPC EXCEPT ![s] = "wait_wmu"]
            /\ UNCHANGED <<curOp, sessPhase>>
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            ctxDone, subscribed, notifQ, wmu, wmuSleeping,
            pendingReply, pendingClose, notifPC, wire, rpcCount, notifCount
       >>

\* session.abortWith(rec, raw) teardown step under Server.mu (netconftest/session.go).
AbortSendRawTearDown(s) ==
    /\ srvMuHeldBy = "none"
    /\ sessPhase[s] = "active"
    /\ rpcPC[s] = "in_delay"
    /\ curOp[s] = "handler_raw"
    /\ IF ~ctxDone[s]
       THEN /\ rpcs' = Append(rpcs, [sess |-> s, op |-> "handler_raw"])
            /\ appliedEffects' = appliedEffects + 1
            /\ rpcPC' = [rpcPC EXCEPT ![s] = "abort_raw_wait_wmu"]
            /\ sessPhase' = sessPhase
       ELSE /\ rpcs' = rpcs
            /\ appliedEffects' = appliedEffects
            /\ rpcPC' = [rpcPC EXCEPT ![s] = "idle"]
            /\ sessPhase' = [sessPhase EXCEPT ![s] = "ended"]
    /\ ctxDone' = [ctxDone EXCEPT ![s] = TRUE]
    /\ subscribed' = [subscribed EXCEPT ![s] = FALSE]
    /\ notifQ' = [notifQ EXCEPT ![s] = << >>]
    /\ live' = live \ {s}
    /\ locks' = ReleaseLocksFor(locks, s)
    /\ candDirty' = CandDirtyAfterRelease(locks, s, candDirty)
    /\ candVal' = CandValAfterRelease(locks, s, candDirty, candVal, running)
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirtyUnowned,
            lockViolation, killedActed, wmu, wmuSleeping,
            curOp, pendingReply, pendingClose, notifPC, wire, rpcCount, notifCount
       >>

AbortSendRawAcquireWmu(s) ==
    /\ rpcPC[s] = "abort_raw_wait_wmu"
    /\ wmu[s] = "free"
    /\ wmu' = [wmu EXCEPT ![s] = "raw"]
    /\ rpcPC' = [rpcPC EXCEPT ![s] = "abort_raw_write"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, notifQ, wmuSleeping,
            curOp, pendingReply, pendingClose, notifPC, wire, rpcCount, notifCount
       >>

AbortSendRawFinishWrite(s) ==
    /\ rpcPC[s] = "abort_raw_write"
    /\ wmu[s] = "raw"
    /\ wire' = [wire EXCEPT ![s] = Append(@, "raw")]
    /\ wmu' = [wmu EXCEPT ![s] = "free"]
    /\ wmuSleeping' = [wmuSleeping EXCEPT ![s] = FALSE]
    /\ rpcPC' = [rpcPC EXCEPT ![s] = "idle"]
    /\ curOp' = [curOp EXCEPT ![s] = "none"]
    /\ sessPhase' = [sessPhase EXCEPT ![s] = "ended"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            ctxDone, subscribed, notifQ, pendingReply, pendingClose, notifPC,
            rpcCount, notifCount
       >>

\* session.handleParseError (netconftest/session.go).
HandleParseError(s) ==
    /\ srvMuHeldBy = "none"
    /\ sessPhase[s] = "active"
    /\ rpcPC[s] = "wait_wmu"
    /\ curOp[s] = "parse_err"
    /\ IF ParseErrLocksWmuAndChecksCtx
       THEN /\ wmu[s] = "free"
            /\ IF ctxDone[s]
               THEN /\ rpcPC' = [rpcPC EXCEPT ![s] = "idle"]
                    /\ curOp' = [curOp EXCEPT ![s] = "none"]
                    /\ sessPhase' = [sessPhase EXCEPT ![s] = "ended"]
                    /\ wmu' = wmu
                    /\ pendingReply' = pendingReply
               ELSE /\ wmu' = [wmu EXCEPT ![s] = "rpc"]
                    /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                    /\ rpcPC' = [rpcPC EXCEPT ![s] = "write_reply"]
                    /\ UNCHANGED <<curOp, sessPhase>>
            /\ UNCHANGED <<wire, killedActed>>
       ELSE /\ wire' = [wire EXCEPT ![s] = Append(@, "err")]
            /\ killedActed' = (killedActed \/ ctxDone[s])
            /\ rpcPC' = [rpcPC EXCEPT ![s] = "idle"]
            /\ curOp' = [curOp EXCEPT ![s] = "none"]
            /\ UNCHANGED <<sessPhase, wmu, pendingReply>>
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation,
            ctxDone, subscribed, notifQ, wmuSleeping,
            pendingClose, notifPC, rpcCount, notifCount
       >>

\* session.builtinLocked inside Server.mu (netconftest/ops.go).
ApplyBuiltin(s, op) ==
    LET other == OtherSession(s) IN
    CASE op = "lock_run" ->
            IF locks["running"] # "none"
            THEN /\ locks' = locks
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ locks' = [locks EXCEPT !["running"] = s]
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
      [] op = "lock_cand" ->
            IF locks["candidate"] # "none" \/ (LockRejectsDirtyCandidate /\ candDirty)
            THEN /\ locks' = locks
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ locks' = [locks EXCEPT !["candidate"] = s]
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
      [] op = "unlock_run" ->
            IF locks["running"] # s
            THEN /\ locks' = locks
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ locks' = [locks EXCEPT !["running"] = "none"]
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
      [] op = "unlock_cand" ->
            IF locks["candidate"] # s
            THEN /\ locks' = locks
                 /\ candDirty' = candDirty
                 /\ candVal' = candVal
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ locks' = [locks EXCEPT !["candidate"] = "none"]
                 /\ candDirty' = IF UnlockCandidateClearsDirty THEN FALSE ELSE candDirty
                 /\ candVal' = IF UnlockCandidateClearsDirty THEN running ELSE candVal
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                 /\ UNCHANGED <<running, candDirtyUnowned, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
      [] op = "edit_cand" ->
            IF locks["candidate"] # "none" /\ locks["candidate"] # s
            THEN /\ candDirty' = candDirty
                 /\ candVal' = candVal
                 /\ candDirtyUnowned' = candDirtyUnowned
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, locks, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ candDirty' = TRUE
                 /\ candVal' = s
                 /\ candDirtyUnowned' = (locks["candidate"] = "none")
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                 /\ UNCHANGED <<running, locks, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
      [] op = "commit" ->
            LET runBlocked == locks["running"] # "none" /\ locks["running"] # s
                candBlocked == locks["candidate"] # "none" /\ locks["candidate"] # s
                rejected == IF CommitChecksRunningAndCandidateLocks
                            THEN (runBlocked \/ candBlocked)
                            ELSE candBlocked
            IN IF rejected
               THEN /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                    /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, locks, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
               ELSE /\ lockViolation' = (lockViolation \/ runBlocked \/ candBlocked)
                    /\ running' = IF candDirty THEN candVal ELSE running
                    /\ candDirty' = FALSE
                    /\ candVal' = IF candDirty THEN candVal ELSE running
                    /\ candDirtyUnowned' = FALSE
                    /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                    /\ UNCHANGED <<locks, subscribed, ctxDone, notifQ, live, pendingClose>>
      [] op = "discard" ->
            IF locks["candidate"] # "none" /\ locks["candidate"] # s
            THEN /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, locks, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ candDirty' = FALSE
                 /\ candVal' = running
                 /\ candDirtyUnowned' = FALSE
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                 /\ UNCHANGED <<running, locks, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
      [] op = "subscribe" ->
            IF subscribed[s]
            THEN /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, locks, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ subscribed' = [subscribed EXCEPT ![s] = TRUE]
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok_sub"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, locks, ctxDone, notifQ, live, lockViolation, pendingClose>>
      [] op = "close_session" ->
            /\ ctxDone' = [ctxDone EXCEPT ![s] = TRUE]
            /\ subscribed' = [subscribed EXCEPT ![s] = FALSE]
            /\ notifQ' = [notifQ EXCEPT ![s] = << >>]
            /\ live' = live \ {s}
            /\ locks' = ReleaseLocksFor(locks, s)
            /\ candDirty' = CandDirtyAfterRelease(locks, s, candDirty)
            /\ candVal' = CandValAfterRelease(locks, s, candDirty, candVal, running)
            /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok_close"]
            /\ pendingClose' = [pendingClose EXCEPT ![s] = TRUE]
            /\ UNCHANGED <<running, candDirtyUnowned, lockViolation>>
      [] op = "kill_other" ->
            IF other \notin live \/ other = s
            THEN /\ pendingReply' = [pendingReply EXCEPT ![s] = "err"]
                 /\ UNCHANGED <<running, candDirty, candVal, candDirtyUnowned, locks, subscribed, ctxDone, notifQ, live, lockViolation, pendingClose>>
            ELSE /\ ctxDone' = [ctxDone EXCEPT ![other] = TRUE]
                 /\ subscribed' = [subscribed EXCEPT ![other] = FALSE]
                 /\ notifQ' = [notifQ EXCEPT ![other] = << >>]
                 /\ live' = live \ {other}
                 /\ locks' = ReleaseLocksFor(locks, other)
                 /\ candDirty' = CandDirtyAfterRelease(locks, other, candDirty)
                 /\ candVal' = CandValAfterRelease(locks, other, candDirty, candVal, running)
                 /\ pendingReply' = [pendingReply EXCEPT ![s] = "ok"]
                 /\ UNCHANGED <<running, candDirtyUnowned, lockViolation, pendingClose>>

RespondInvertedBlockOnWmu(s) ==
    /\ RespondLockOrder = "inverted"
    /\ srvMuHeldBy = "none"
    /\ sessPhase[s] = "active"
    /\ rpcPC[s] = "wait_wmu"
    /\ curOp[s] \notin {"none", "parse_err", "handler_raw"}
    /\ wmu[s] # "free"
    /\ srvMuHeldBy' = s
    /\ rpcPC' = [rpcPC EXCEPT ![s] = "hold_srv_wait_wmu"]
    /\ UNCHANGED <<
            srvClosed, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, notifQ, wmu, wmuSleeping,
            curOp, pendingReply, pendingClose, notifPC, wire, rpcCount, notifCount
       >>

\* session.respond state-mutation and RPC-recording critical section (netconftest/session.go).
RespondCommitCriticalSection(s) ==
    /\ sessPhase[s] = "active"
    /\ curOp[s] \notin {"none", "parse_err", "handler_raw"}
    /\ \/ /\ RespondLockOrder = "outer"
          /\ srvMuHeldBy = "none"
          /\ rpcPC[s] = "wait_wmu"
          /\ wmu[s] = "free"
       \/ /\ RespondLockOrder = "inverted"
          /\ ((srvMuHeldBy = "none" /\ rpcPC[s] = "wait_wmu") \/ (srvMuHeldBy = s /\ rpcPC[s] = "hold_srv_wait_wmu"))
          /\ wmu[s] = "free"
       \/ /\ RespondLockOrder = "write_only"
          /\ srvMuHeldBy = "none"
          /\ rpcPC[s] = "wait_wmu"
    /\ srvMuHeldBy' = "none"
    /\ IF RespondChecksCtxUnderSrvMu /\ ctxDone[s]
       THEN /\ rpcPC' = [rpcPC EXCEPT ![s] = "idle"]
            /\ curOp' = [curOp EXCEPT ![s] = "none"]
            /\ sessPhase' = [sessPhase EXCEPT ![s] = "ended"]
            /\ UNCHANGED <<
                    running, candDirty, candVal, candDirtyUnowned, locks, live,
                    rpcs, appliedEffects, lockViolation, killedActed,
                    ctxDone, subscribed, notifQ, wmu, pendingReply, pendingClose
               >>
       ELSE /\ ApplyBuiltin(s, curOp[s])
            /\ rpcs' = Append(rpcs, [sess |-> s, op |-> curOp[s]])
            /\ appliedEffects' = appliedEffects + 1
            /\ killedActed' = (killedActed \/ ctxDone[s])
            /\ IF RespondLockOrder = "write_only"
               THEN /\ wmu' = wmu
                    /\ rpcPC' = [rpcPC EXCEPT ![s] = "write_only_wait_wmu"]
               ELSE /\ wmu' = [wmu EXCEPT ![s] = "rpc"]
                    /\ rpcPC' = [rpcPC EXCEPT ![s] = "write_reply"]
            /\ UNCHANGED <<curOp, sessPhase>>
    /\ UNCHANGED <<srvClosed, wmuSleeping, notifPC, wire, rpcCount, notifCount>>

RespondWriteOnlyAcquireWmu(s) ==
    /\ RespondLockOrder = "write_only"
    /\ rpcPC[s] = "write_only_wait_wmu"
    /\ wmu[s] = "free"
    /\ wmu' = [wmu EXCEPT ![s] = "rpc"]
    /\ rpcPC' = [rpcPC EXCEPT ![s] = "write_reply"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, notifQ, wmuSleeping,
            curOp, pendingReply, pendingClose, notifPC, wire, rpcCount, notifCount
       >>

\* Outbound FaultConn.Write virtual timer delay while holding session.wmu.
WmuWriteEnterVirtualDelay(s) ==
    /\ \/ (wmu[s] = "rpc" /\ rpcPC[s] = "write_reply")
       \/ (wmu[s] = "notif" /\ notifPC[s] = "writing")
       \/ (wmu[s] = "raw" /\ rpcPC[s] = "abort_raw_write")
    /\ ~wmuSleeping[s]
    /\ wmuSleeping' = [wmuSleeping EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, notifQ, wmu,
            rpcPC, curOp, pendingReply, pendingClose, notifPC, wire, rpcCount, notifCount
       >>

\* session.writeLocked(rep) completion and session.wmu.Unlock() (netconftest/session.go).
RespondFinishWrite(s) ==
    /\ rpcPC[s] = "write_reply"
    /\ wmu[s] = "rpc"
    /\ wire' = [wire EXCEPT ![s] = Append(@, pendingReply[s])]
    /\ wmu' = [wmu EXCEPT ![s] = "free"]
    /\ wmuSleeping' = [wmuSleeping EXCEPT ![s] = FALSE]
    /\ rpcPC' = [rpcPC EXCEPT ![s] = "idle"]
    /\ curOp' = [curOp EXCEPT ![s] = "none"]
    /\ pendingReply' = [pendingReply EXCEPT ![s] = "none"]
    /\ pendingClose' = [pendingClose EXCEPT ![s] = FALSE]
    /\ sessPhase' = [sessPhase EXCEPT ![s] = IF pendingClose[s] \/ ctxDone[s] THEN "ended" ELSE "active"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            ctxDone, subscribed, notifQ, notifPC, rpcCount, notifCount
       >>

\* Server.Notify(event) under Server.mu (netconftest/server.go).
ServerNotify ==
    /\ srvMuHeldBy = "none"
    /\ ~srvClosed
    /\ notifCount < MaxNotifs
    /\ \E s \in live : subscribed[s] /\ ~ctxDone[s]
    /\ notifCount' = notifCount + 1
    /\ notifQ' = [s \in Sessions |->
        IF s \in live /\ subscribed[s] /\ ~ctxDone[s]
        THEN Append(notifQ[s], "notif")
        ELSE notifQ[s]]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, wmu, wmuSleeping,
            rpcPC, curOp, pendingReply, pendingClose, notifPC, wire, rpcCount
       >>

\* session.deliverNotifications step 1: se.wmu.Lock() (netconftest/session.go).
NotifAcquireWmu(s) ==
    /\ sessPhase[s] # "unopened"
    /\ notifPC[s] = "idle"
    /\ (Len(notifQ[s]) > 0 \/ ctxDone[s])
    /\ wmu[s] = "free"
    /\ wmu' = [wmu EXCEPT ![s] = "notif"]
    /\ notifPC' = [notifPC EXCEPT ![s] = "wait_srv_mu"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, notifQ, wmuSleeping,
            rpcPC, curOp, pendingReply, pendingClose, wire, rpcCount, notifCount
       >>

\* session.deliverNotifications step 2: s.mu.Lock() -> pop notifQ -> s.mu.Unlock() (netconftest/session.go).
NotifInspectUnderSrvMu(s) ==
    /\ srvMuHeldBy = "none"
    /\ notifPC[s] = "wait_srv_mu"
    /\ wmu[s] = "notif"
    /\ IF Len(notifQ[s]) = 0 \/ ~subscribed[s] \/ ctxDone[s]
       THEN /\ wmu' = [wmu EXCEPT ![s] = "free"]
            /\ notifPC' = [notifPC EXCEPT ![s] = IF ctxDone[s] THEN "stopped" ELSE "idle"]
            /\ notifQ' = notifQ
       ELSE /\ wmu' = wmu
            /\ notifQ' = [notifQ EXCEPT ![s] = Tail(@)]
            /\ notifPC' = [notifPC EXCEPT ![s] = "writing"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, wmuSleeping,
            rpcPC, curOp, pendingReply, pendingClose, wire, rpcCount, notifCount
       >>

\* session.deliverNotifications step 3: se.writeLocked(msg) -> se.wmu.Unlock() (netconftest/session.go).
NotifFinishWrite(s) ==
    /\ notifPC[s] = "writing"
    /\ wmu[s] = "notif"
    /\ wire' = [wire EXCEPT ![s] = Append(@, "notif")]
    /\ wmu' = [wmu EXCEPT ![s] = "free"]
    /\ wmuSleeping' = [wmuSleeping EXCEPT ![s] = FALSE]
    /\ notifPC' = [notifPC EXCEPT ![s] = IF ctxDone[s] THEN "stopped" ELSE "idle"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, ctxDone, subscribed, notifQ,
            rpcPC, curOp, pendingReply, pendingClose, rpcCount, notifCount
       >>

\* Client channel EOF / abrupt disconnect (netconftest/session.go).
ClientDisconnect(s) ==
    /\ srvMuHeldBy = "none"
    /\ sessPhase[s] = "active"
    /\ ~ctxDone[s]
    /\ ctxDone' = [ctxDone EXCEPT ![s] = TRUE]
    /\ subscribed' = [subscribed EXCEPT ![s] = FALSE]
    /\ notifQ' = [notifQ EXCEPT ![s] = << >>]
    /\ live' = live \ {s}
    /\ locks' = ReleaseLocksFor(locks, s)
    /\ candDirty' = CandDirtyAfterRelease(locks, s, candDirty)
    /\ candVal' = CandValAfterRelease(locks, s, candDirty, candVal, running)
    /\ sessPhase' = [sessPhase EXCEPT ![s] = IF rpcPC[s] = "idle" THEN "ended" ELSE "active"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirtyUnowned,
            rpcs, appliedEffects, lockViolation, killedActed,
            wmu, wmuSleeping, rpcPC, curOp, pendingReply, pendingClose, notifPC, wire,
            rpcCount, notifCount
       >>

ReapKilledIdleSession(s) ==
    /\ sessPhase[s] = "active"
    /\ ctxDone[s]
    /\ rpcPC[s] = "idle"
    /\ sessPhase' = [sessPhase EXCEPT ![s] = "ended"]
    /\ UNCHANGED <<
            srvClosed, srvMuHeldBy, running, candDirty, candVal, candDirtyUnowned,
            locks, live, rpcs, appliedEffects, lockViolation, killedActed,
            ctxDone, subscribed, notifQ, wmu, wmuSleeping,
            rpcPC, curOp, pendingReply, pendingClose, notifPC, wire, rpcCount, notifCount
       >>

\* Server.Close() (netconftest/server.go).
ServerClose ==
    /\ srvMuHeldBy = "none"
    /\ ~srvClosed
    /\ srvClosed' = TRUE
    /\ ctxDone' = [s \in Sessions |-> TRUE]
    /\ subscribed' = [s \in Sessions |-> FALSE]
    /\ notifQ' = [s \in Sessions |-> << >>]
    /\ live' = {}
    /\ locks' = [ds \in Datastores |-> "none"]
    /\ candDirty' = IF locks["candidate"] # "none" /\ UnlockCandidateClearsDirty THEN FALSE ELSE candDirty
    /\ candVal' = IF locks["candidate"] # "none" /\ UnlockCandidateClearsDirty THEN running ELSE candVal
    /\ UNCHANGED <<
            srvMuHeldBy, running, candDirtyUnowned,
            rpcs, appliedEffects, lockViolation, killedActed,
            sessPhase, wmu, wmuSleeping, rpcPC, curOp, pendingReply, pendingClose,
            notifPC, wire, rpcCount, notifCount
       >>

AllStopped ==
    /\ srvClosed
    /\ srvMuHeldBy = "none"
    /\ \A s \in Sessions :
        /\ sessPhase[s] \in {"unopened", "ended"}
        /\ rpcPC[s] = "idle"
        /\ wmu[s] = "free"
        /\ notifPC[s] \in {"idle", "stopped"}

Done ==
    /\ AllStopped
    /\ UNCHANGED vars

StepOpenSession == \E s \in Sessions : OpenSession(s)
StepBeginRPC == \E s \in Sessions, op \in (AllowedOps \cap AllOps) : BeginRPC(s, op)
StepFinishDelay == \E s \in Sessions : FinishDelay(s)
StepAbortSendRawTearDown == \E s \in Sessions : AbortSendRawTearDown(s)
StepAbortSendRawAcquireWmu == \E s \in Sessions : AbortSendRawAcquireWmu(s)
StepAbortSendRawFinishWrite == \E s \in Sessions : AbortSendRawFinishWrite(s)
StepHandleParseError == \E s \in Sessions : HandleParseError(s)
StepRespondInvertedBlockOnWmu == \E s \in Sessions : RespondInvertedBlockOnWmu(s)
StepRespondCommit == \E s \in Sessions : RespondCommitCriticalSection(s)
StepRespondWriteOnlyAcquireWmu == \E s \in Sessions : RespondWriteOnlyAcquireWmu(s)
StepWmuEnterVirtualDelay == \E s \in Sessions : WmuWriteEnterVirtualDelay(s)
StepRespondFinishWrite == \E s \in Sessions : RespondFinishWrite(s)
StepServerNotify == ServerNotify
StepNotifAcquireWmu == \E s \in Sessions : NotifAcquireWmu(s)
StepNotifInspectUnderSrvMu == \E s \in Sessions : NotifInspectUnderSrvMu(s)
StepNotifFinishWrite == \E s \in Sessions : NotifFinishWrite(s)
StepClientDisconnect == \E s \in Sessions : ClientDisconnect(s)
StepReapKilledIdle == \E s \in Sessions : ReapKilledIdleSession(s)
StepServerClose == ServerClose
StepDone == Done

Next ==
    \/ StepOpenSession
    \/ StepBeginRPC
    \/ StepFinishDelay
    \/ StepAbortSendRawTearDown
    \/ StepAbortSendRawAcquireWmu
    \/ StepAbortSendRawFinishWrite
    \/ StepHandleParseError
    \/ StepRespondInvertedBlockOnWmu
    \/ StepRespondCommit
    \/ StepRespondWriteOnlyAcquireWmu
    \/ StepWmuEnterVirtualDelay
    \/ StepRespondFinishWrite
    \/ StepServerNotify
    \/ StepNotifAcquireWmu
    \/ StepNotifInspectUnderSrvMu
    \/ StepNotifFinishWrite
    \/ StepClientDisconnect
    \/ StepReapKilledIdle
    \/ StepServerClose
    \/ StepDone

\* 1. Lock-order safety: respond and deliverNotifications never form an AB-BA cycle on (Server.mu, session.wmu).
NoLockOrderCycle ==
    ~\E s \in Sessions :
        /\ srvMuHeldBy = s
        /\ wmu[s] = "notif"
        /\ notifPC[s] = "wait_srv_mu"

\* 2. Dead or ended sessions never remain in Server.live or hold any datastore lock (RFC 6241 §7.5, §7.9).
NoDeadSessionHoldsLock ==
    /\ \A s \in live : ~ctxDone[s] /\ ~srvClosed /\ sessPhase[s] = "active"
    /\ \A ds \in Datastores :
        locks[ds] # "none" => (locks[ds] \in live /\ ~ctxDone[locks[ds]])

\* 3. Modified candidate cannot be locked (RFC 6241 §7.5), and releasing a candidate lock
\*    always discards uncommitted edits back to running (RFC 6241 §8.3.5.2).
CandidateLockAndRollbackSafety ==
    /\ (locks["candidate"] # "none" => ~candDirtyUnowned)
    /\ ((locks["candidate"] = "none" /\ ~candDirtyUnowned) => (~candDirty /\ candVal = running))

\* 4. No datastore mutation ever bypasses a lock held by another session (RFC 6241 §7.5, §8.3.4.1).
ForeignLockProtectsDatastore ==
    ~lockViolation

\* 5. Server.RPCs() records an RPC in the exact atomic step that applies its effect,
\*    and a cancelled/killed session never mutates state, records an RPC, or writes a reply.
RPCEffectAtomicity ==
    /\ Len(rpcs) = appliedEffects
    /\ ~killedActed

\* 6. Per-session wire framing order (RFC 5277 §2.1 & RFC 6241 §7.8):
\*    - Every <notification> appears strictly after <create-subscription>'s <ok/>.
\*    - No frame is ever written after <close-session>'s <ok/> or SendRaw bytes.
NotificationFramingOrder ==
    \A s \in Sessions :
        \A i \in 1..Len(wire[s]) :
            /\ (wire[s][i] = "notif" =>
                \E j \in 1..(i - 1) : wire[s][j] = "ok_sub")
            /\ (wire[s][i] \in {"ok_close", "raw"} =>
                i = Len(wire[s]))

\* 7. Go 1.27 testing/synctest durability: wmu contention while a peer write sleeps
\*    on a virtual timer never blocks on a non-durable sync.Mutex.
SynctestWmuDurableBlocking ==
    WmuIsChannelMutex \/
    ~\E s \in Sessions :
        /\ wmuSleeping[s]
        /\ (rpcPC[s] \in {"wait_wmu", "write_only_wait_wmu", "abort_raw_wait_wmu"}
            \/ (notifPC[s] = "idle" /\ (Len(notifQ[s]) > 0 \/ ctxDone[s])))
====
