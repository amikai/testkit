---- MODULE WiretestSync ----
EXTENDS Naturals, Sequences, FiniteSets, TLC, CodeFacts

CONSTANTS
    DataHalves,
    SecondWriterHalves,
    BufMax,
    MaxWrites,
    MaxChunkSize,
    MaxPartOps,
    MaxDeadlines,
    EnableDualOps,
    EnableSecondWriter,
    EnableFaultGate,
    AllowNetClose

Halves == {0, 1}
Endpoints == {"srv", "cli"}

ReadHalf(e) == IF e = "srv" THEN 1 ELSE 0
WriteHalf(e) == IF e = "srv" THEN 0 ELSE 1

FirstHalf(e) == IF LockHalvesOrdersByHalfOrder THEN 0 ELSE ReadHalf(e)
SecondHalf(e) == IF LockHalvesOrdersByHalfOrder THEN 1 ELSE WriteHalf(e)

InitTrackerCount == IF StreamTeardownUnregistersFromNet THEN 4 ELSE 5

Min(a, b) == IF a < b THEN a ELSE b

RECURSIVE SeqRange(_, _)
SeqRange(start, count) ==
    IF count = 0
    THEN << >>
    ELSE << start >> \o SeqRange(start + 1, count - 1)

VARIABLES
    netMu,
    halfMu,
    netClosed,
    netCloseCleaning,
    netPartition,
    partPC,
    partWasUnblock,
    partOps,
    dialPC,
    dialWoken,
    netClientPortInUse,
    netStreamRegistered,
    trackerRem,
    pendingTrackerFire,
    closeHoldHalf,
    dualPC,
    dualKind,
    halfBlocked,
    buf,
    deadBytes,
    nextToken,
    delivered,
    sentBeforeFin,
    readClosed,
    writeClosed,
    readReset,
    writeReset,
    readDeadlineExpired,
    writeDeadlineExpired,
    writeBusy,
    readPC,
    readWoken,
    readEnteredBlocked,
    readWatchesPeer,
    peerReadablePulse,
    writePC,
    writeRem,
    writeWoken,
    writeEnteredBlocked,
    writeWatchesPeer,
    write2PC,
    write2Woken,
    write2EnteredBlocked,
    write2WatchesPeer,
    usedSecondWriter,
    writeCount,
    deadlineCount,
    gateState,
    gateReadClosed,
    faultWaitPC,
    faultWaitWoken,
    faultOps,
    partitionLeak,
    readSemViolation

lockVars == <<netMu, halfMu>>
netTopVars == <<netClosed, netCloseCleaning, netPartition, partPC, partWasUnblock, partOps>>
regVars == <<dialPC, dialWoken, netClientPortInUse, netStreamRegistered, trackerRem, pendingTrackerFire, closeHoldHalf>>
dualVars == <<dualPC, dualKind>>
halfStateVars == <<halfBlocked, buf, deadBytes, nextToken, delivered, sentBeforeFin, readClosed, writeClosed, readReset, writeReset, readDeadlineExpired, writeDeadlineExpired, writeBusy>>
halfWaitVars == <<readPC, readWoken, readEnteredBlocked, readWatchesPeer, peerReadablePulse, writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer, write2PC, write2Woken, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount>>
faultVars == <<gateState, gateReadClosed, faultWaitPC, faultWaitWoken, faultOps>>
obsVars == <<partitionLeak, readSemViolation>>

vars == <<
    netMu, halfMu,
    netClosed, netCloseCleaning, netPartition, partPC, partWasUnblock, partOps,
    dialPC, dialWoken, netClientPortInUse, netStreamRegistered, trackerRem, pendingTrackerFire, closeHoldHalf,
    dualPC, dualKind,
    halfBlocked, buf, deadBytes, nextToken, delivered, sentBeforeFin,
    readClosed, writeClosed, readReset, writeReset, readDeadlineExpired, writeDeadlineExpired, writeBusy,
    readPC, readWoken, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
    writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer,
    write2PC, write2Woken, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
    gateState, gateReadClosed, faultWaitPC, faultWaitWoken, faultOps,
    partitionLeak, readSemViolation
>>

Init ==
    /\ netMu = "free"
    /\ halfMu = [h \in Halves |-> "free"]
    /\ netClosed = FALSE
    /\ netCloseCleaning = FALSE
    /\ netPartition = [h \in Halves |-> FALSE]
    /\ partPC = "idle"
    /\ partWasUnblock = FALSE
    /\ partOps = 0
    /\ dialPC = "unstarted"
    /\ dialWoken = FALSE
    /\ netClientPortInUse = FALSE
    /\ netStreamRegistered = FALSE
    /\ trackerRem = 0
    /\ pendingTrackerFire = FALSE
    /\ closeHoldHalf = [h \in Halves |-> FALSE]
    /\ dualPC = [e \in Endpoints |-> "idle"]
    /\ dualKind = [e \in Endpoints |-> "none"]
    /\ halfBlocked = [h \in Halves |-> FALSE]
    /\ buf = [h \in Halves |-> << >>]
    /\ deadBytes = [h \in Halves |-> 0]
    /\ nextToken = [h \in Halves |-> 1]
    /\ delivered = [h \in Halves |-> << >>]
    /\ sentBeforeFin = [h \in Halves |-> 0]
    /\ readClosed = [h \in Halves |-> FALSE]
    /\ writeClosed = [h \in Halves |-> FALSE]
    /\ readReset = [h \in Halves |-> FALSE]
    /\ writeReset = [h \in Halves |-> FALSE]
    /\ readDeadlineExpired = [h \in Halves |-> FALSE]
    /\ writeDeadlineExpired = [h \in Halves |-> FALSE]
    /\ writeBusy = [h \in Halves |-> FALSE]
    /\ readPC = [h \in Halves |-> "idle"]
    /\ readWoken = [h \in Halves |-> FALSE]
    /\ readEnteredBlocked = [h \in Halves |-> FALSE]
    /\ readWatchesPeer = [h \in Halves |-> FALSE]
    /\ peerReadablePulse = [h \in Halves |-> FALSE]
    /\ writePC = [h \in Halves |-> "idle"]
    /\ writeRem = [h \in Halves |-> 0]
    /\ writeWoken = [h \in Halves |-> FALSE]
    /\ writeEnteredBlocked = [h \in Halves |-> FALSE]
    /\ writeWatchesPeer = [h \in Halves |-> FALSE]
    /\ write2PC = [h \in Halves |-> "idle"]
    /\ write2Woken = [h \in Halves |-> FALSE]
    /\ write2EnteredBlocked = [h \in Halves |-> FALSE]
    /\ write2WatchesPeer = [h \in Halves |-> FALSE]
    /\ usedSecondWriter = FALSE
    /\ writeCount = 0
    /\ deadlineCount = 0
    /\ gateState = "open"
    /\ gateReadClosed = FALSE
    /\ faultWaitPC = "idle"
    /\ faultWaitWoken = FALSE
    /\ faultOps = 0
    /\ partitionLeak = FALSE
    /\ readSemViolation = FALSE

DialBegin ==
    /\ netMu = "free"
    /\ ~netClosed
    /\ faultOps = 0
    /\ dialPC = "unstarted"
    /\ IF (netPartition[0] \/ netPartition[1]) /\ PartitionGatesPeerObservations
       THEN /\ dialPC' = "wait_part"
            /\ dialWoken' = FALSE
            /\ netClientPortInUse' = TRUE
            /\ netStreamRegistered' = FALSE
            /\ trackerRem' = 0
            /\ UNCHANGED <<halfBlocked, partitionLeak>>
       ELSE /\ halfMu[0] = "free"
            /\ halfMu[1] = "free"
            /\ dialPC' = "connected"
            /\ dialWoken' = FALSE
            /\ netClientPortInUse' = TRUE
            /\ netStreamRegistered' = TRUE
            /\ trackerRem' = InitTrackerCount
            /\ halfBlocked' = [h \in Halves |->
                IF PartitionGatesPeerObservations THEN netPartition[h] ELSE FALSE]
            /\ partitionLeak' = (partitionLeak \/ netPartition[0] \/ netPartition[1])
    /\ UNCHANGED <<
            lockVars, netTopVars, pendingTrackerFire, closeHoldHalf,
            dualVars, buf, deadBytes, nextToken, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired, writeBusy,
            halfWaitVars, faultVars, readSemViolation
       >>

DialRetryAfterWake ==
    /\ netMu = "free"
    /\ dialPC = "wait_part"
    /\ dialWoken
    /\ IF netClosed
       THEN /\ dialPC' = "aborted"
            /\ dialWoken' = FALSE
            /\ netClientPortInUse' = IF StreamTeardownUnregistersFromNet THEN FALSE ELSE netClientPortInUse
            /\ UNCHANGED <<netStreamRegistered, trackerRem, halfBlocked, partitionLeak>>
       ELSE IF (netPartition[0] \/ netPartition[1]) /\ PartitionGatesPeerObservations
            THEN /\ dialPC' = "wait_part"
                 /\ dialWoken' = FALSE
                 /\ UNCHANGED <<netClientPortInUse, netStreamRegistered, trackerRem, halfBlocked, partitionLeak>>
            ELSE /\ halfMu[0] = "free"
                 /\ halfMu[1] = "free"
                 /\ dialPC' = "connected"
                 /\ dialWoken' = FALSE
                 /\ netClientPortInUse' = TRUE
                 /\ netStreamRegistered' = TRUE
                 /\ trackerRem' = InitTrackerCount
                 /\ halfBlocked' = [h \in Halves |->
                     IF PartitionGatesPeerObservations THEN netPartition[h] ELSE FALSE]
                 /\ partitionLeak' = (partitionLeak \/ netPartition[0] \/ netPartition[1])
    /\ UNCHANGED <<
            lockVars, netTopVars, pendingTrackerFire, closeHoldHalf,
            dualVars, buf, deadBytes, nextToken, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired, writeBusy,
            halfWaitVars, faultVars, readSemViolation
       >>

DialCancel ==
    /\ netMu = "free"
    /\ dialPC = "wait_part"
    /\ dialPC' = "aborted"
    /\ dialWoken' = FALSE
    /\ netClientPortInUse' = IF StreamTeardownUnregistersFromNet THEN FALSE ELSE netClientPortInUse
    /\ UNCHANGED <<
            lockVars, netTopVars, netStreamRegistered, trackerRem, pendingTrackerFire, closeHoldHalf,
            dualVars, halfStateVars, halfWaitVars, faultVars, obsVars
       >>

NetPartitionBegin(h) ==
    /\ h \in DataHalves
    /\ netMu = "free"
    /\ ~netClosed
    /\ faultOps = 0
    /\ partPC = "idle"
    /\ partOps < MaxPartOps
    /\ ~netPartition[h]
    /\ dialPC # "aborted"
    /\ ~(dialPC = "connected" /\ readClosed[0] /\ writeClosed[0] /\ readClosed[1] /\ writeClosed[1])
    /\ netPartition' = [netPartition EXCEPT ![h] = TRUE]
    /\ partOps' = partOps + 1
    /\ partWasUnblock' = FALSE
    /\ IF netStreamRegistered
       THEN /\ netMu' = "part"
            /\ partPC' = "sync_h0"
       ELSE /\ netMu' = "free"
            /\ partPC' = "idle"
    /\ UNCHANGED <<
            halfMu, netClosed, netCloseCleaning, regVars, dualVars,
            halfStateVars, halfWaitVars, faultVars, obsVars
       >>

NetHealAllBegin ==
    /\ netMu = "free"
    /\ ~netClosed
    /\ partPC = "idle"
    /\ (netPartition[0] \/ netPartition[1])
    /\ dialPC # "aborted"
    /\ ~(dialPC = "connected" /\ readClosed[0] /\ writeClosed[0] /\ readClosed[1] /\ writeClosed[1])
    /\ netPartition' = [h \in Halves |-> FALSE]
    /\ partWasUnblock' = TRUE
    /\ IF netStreamRegistered
       THEN /\ netMu' = "part"
            /\ partPC' = "sync_h0"
            /\ dialWoken' = dialWoken
       ELSE /\ netMu' = "free"
            /\ partPC' = "idle"
            /\ dialWoken' = IF dialPC = "wait_part" /\ UnblockNotifiesReadAndWriteWake
                            THEN TRUE
                            ELSE dialWoken
    /\ UNCHANGED <<
            halfMu, netClosed, netCloseCleaning, partOps,
            dialPC, netClientPortInUse, netStreamRegistered, trackerRem, pendingTrackerFire, closeHoldHalf,
            dualVars, halfStateVars, halfWaitVars, faultVars, obsVars
       >>

NetPartitionSyncHalf0 ==
    /\ netMu = "part"
    /\ partPC = "sync_h0"
    /\ halfMu[0] = "free"
    /\ LET v == IF PartitionGatesPeerObservations THEN netPartition[0] ELSE FALSE
       IN /\ halfBlocked' = [halfBlocked EXCEPT ![0] = v]
          /\ deadBytes' = [deadBytes EXCEPT ![0] = IF ~v THEN 0 ELSE @]
          /\ readWoken' = [readWoken EXCEPT ![0] =
                IF ~v /\ readPC[0] = "waiting" /\ UnblockNotifiesReadAndWriteWake THEN TRUE ELSE @]
          /\ writeWoken' = [writeWoken EXCEPT ![0] =
                IF ~v /\ writePC[0] = "wait_space" /\ UnblockNotifiesReadAndWriteWake THEN TRUE ELSE @]
          /\ write2Woken' = [write2Woken EXCEPT ![0] =
                IF ~v /\ write2PC[0] = "wait_slot" /\ UnblockNotifiesReadAndWriteWake THEN TRUE ELSE @]
    /\ partPC' = "sync_h1"
    /\ UNCHANGED <<
            lockVars, netClosed, netCloseCleaning, netPartition, partWasUnblock, partOps,
            regVars, dualVars,
            buf, nextToken, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired, writeBusy,
            readPC, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars, obsVars
       >>

NetPartitionSyncHalf1AndUnlock ==
    /\ netMu = "part"
    /\ partPC = "sync_h1"
    /\ halfMu[1] = "free"
    /\ LET v == IF PartitionGatesPeerObservations THEN netPartition[1] ELSE FALSE
       IN /\ halfBlocked' = [halfBlocked EXCEPT ![1] = v]
          /\ deadBytes' = [deadBytes EXCEPT ![1] = IF ~v THEN 0 ELSE @]
          /\ readWoken' = [readWoken EXCEPT ![1] =
                IF ~v /\ readPC[1] = "waiting" /\ UnblockNotifiesReadAndWriteWake THEN TRUE ELSE @]
          /\ writeWoken' = [writeWoken EXCEPT ![1] =
                IF ~v /\ writePC[1] = "wait_space" /\ UnblockNotifiesReadAndWriteWake THEN TRUE ELSE @]
          /\ write2Woken' = [write2Woken EXCEPT ![1] =
                IF ~v /\ write2PC[1] = "wait_slot" /\ UnblockNotifiesReadAndWriteWake THEN TRUE ELSE @]
    /\ dialWoken' = IF partWasUnblock /\ dialPC = "wait_part" /\ UnblockNotifiesReadAndWriteWake
                    THEN TRUE
                    ELSE dialWoken
    /\ netMu' = "free"
    /\ partPC' = "idle"
    /\ partWasUnblock' = FALSE
    /\ UNCHANGED <<
            halfMu, netClosed, netCloseCleaning, netPartition, partOps,
            dialPC, netClientPortInUse, netStreamRegistered, trackerRem, pendingTrackerFire, closeHoldHalf,
            dualVars,
            buf, nextToken, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired, writeBusy,
            readPC, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars, obsVars
       >>

CloseReadHalf(h) ==
    /\ h \in DataHalves
    /\ dialPC = "connected"
    /\ halfMu[h] = "free"
    /\ ~readClosed[h]
    /\ LET dec == IF trackerRem > 0 THEN 1 ELSE 0
           newRem == trackerRem - dec
           hitZero == (dec = 1 /\ newRem = 0)
       IN /\ readClosed' = [readClosed EXCEPT ![h] = TRUE]
          /\ deadBytes' = [deadBytes EXCEPT ![h] = IF halfBlocked[h] THEN @ + Len(buf[h]) ELSE @]
          /\ buf' = [buf EXCEPT ![h] = << >>]
          /\ sentBeforeFin' = [sentBeforeFin EXCEPT ![h] = 0]
          /\ nextToken' = [nextToken EXCEPT ![h] = IF HalfClosePreservesAndResetDiscards THEN 1 ELSE @]
          /\ delivered' = [delivered EXCEPT ![h] = IF HalfClosePreservesAndResetDiscards THEN << >> ELSE @]
          /\ readDeadlineExpired' = [readDeadlineExpired EXCEPT ![h] = IF HalfClosePreservesAndResetDiscards THEN FALSE ELSE @]
          /\ readWoken' = [readWoken EXCEPT ![h] = IF readPC[h] = "waiting" THEN TRUE ELSE FALSE]
          /\ writeWoken' = [writeWoken EXCEPT ![h] =
                IF writePC[h] = "wait_space" /\ writeWatchesPeer[h] THEN TRUE ELSE @]
          /\ write2Woken' = [write2Woken EXCEPT ![h] =
                IF write2PC[h] = "wait_slot" /\ write2WatchesPeer[h] THEN TRUE ELSE @]
          /\ trackerRem' = newRem
          /\ IF hitZero
             THEN IF CloseTrackerFiresOutsideHalfMu
                  THEN /\ halfMu' = halfMu
                       /\ closeHoldHalf' = closeHoldHalf
                       /\ pendingTrackerFire' = TRUE
                  ELSE /\ halfMu' = [halfMu EXCEPT ![h] = "closer"]
                       /\ closeHoldHalf' = [closeHoldHalf EXCEPT ![h] = TRUE]
                       /\ pendingTrackerFire' = FALSE
             ELSE /\ halfMu' = halfMu
                  /\ closeHoldHalf' = closeHoldHalf
                  /\ pendingTrackerFire' = pendingTrackerFire
    /\ UNCHANGED <<
            netMu, netTopVars,
            dialPC, dialWoken, netClientPortInUse, netStreamRegistered,
            dualVars,
            halfBlocked,
            writeClosed, readReset, writeReset,
            writeDeadlineExpired, writeBusy,
            readPC, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars, obsVars
       >>

CloseWriteHalf(h) ==
    /\ h \in DataHalves
    /\ dialPC = "connected"
    /\ halfMu[h] = "free"
    /\ ~writeClosed[h]
    /\ LET dec == IF trackerRem > 0 THEN 1 ELSE 0
           newRem == trackerRem - dec
           hitZero == (dec = 1 /\ newRem = 0)
       IN /\ writeClosed' = [writeClosed EXCEPT ![h] = TRUE]
          /\ sentBeforeFin' = [sentBeforeFin EXCEPT ![h] = IF readClosed[h] \/ writeReset[h] THEN 0 ELSE nextToken[h] - 1]
          /\ buf' = [buf EXCEPT ![h] = IF HalfClosePreservesAndResetDiscards THEN @ ELSE << >>]
          /\ writeDeadlineExpired' = [writeDeadlineExpired EXCEPT ![h] = FALSE]
          /\ writeWoken' = [writeWoken EXCEPT ![h] = IF writePC[h] = "wait_space" THEN TRUE ELSE FALSE]
          /\ write2Woken' = [write2Woken EXCEPT ![h] = IF write2PC[h] = "wait_slot" THEN TRUE ELSE FALSE]
          /\ readWoken' = [readWoken EXCEPT ![h] =
                IF readPC[h] = "waiting" /\ readWatchesPeer[h] THEN TRUE ELSE @]
          /\ trackerRem' = newRem
          /\ IF hitZero
             THEN IF CloseTrackerFiresOutsideHalfMu
                  THEN /\ halfMu' = halfMu
                       /\ closeHoldHalf' = closeHoldHalf
                       /\ pendingTrackerFire' = TRUE
                  ELSE /\ halfMu' = [halfMu EXCEPT ![h] = "closer"]
                       /\ closeHoldHalf' = [closeHoldHalf EXCEPT ![h] = TRUE]
                       /\ pendingTrackerFire' = FALSE
             ELSE /\ halfMu' = halfMu
                  /\ closeHoldHalf' = closeHoldHalf
                  /\ pendingTrackerFire' = pendingTrackerFire
    /\ UNCHANGED <<
            netMu, netTopVars,
            dialPC, dialWoken, netClientPortInUse, netStreamRegistered,
            dualVars,
            halfBlocked, deadBytes, nextToken, delivered,
            readClosed, readReset, writeReset,
            readDeadlineExpired, writeBusy,
            readPC, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars, obsVars
       >>

CloseNonDataHalf(h) ==
    /\ h \in (Halves \ DataHalves)
    /\ dialPC = "connected"
    /\ (\A dh \in DataHalves : readClosed[dh] /\ writeClosed[dh])
    /\ halfMu[h] = "free"
    /\ (~readClosed[h] \/ ~writeClosed[h])
    /\ LET decR == IF ~readClosed[h] /\ trackerRem > 0 THEN 1 ELSE 0
           decW == IF ~writeClosed[h] /\ (trackerRem - decR) > 0 THEN 1 ELSE 0
           newRem == trackerRem - decR - decW
           hitZero == ((decR + decW) > 0 /\ newRem = 0)
       IN /\ readClosed' = [readClosed EXCEPT ![h] = TRUE]
          /\ writeClosed' = [writeClosed EXCEPT ![h] = TRUE]
          /\ trackerRem' = newRem
          /\ IF hitZero
             THEN IF CloseTrackerFiresOutsideHalfMu
                  THEN /\ halfMu' = halfMu
                       /\ closeHoldHalf' = closeHoldHalf
                       /\ pendingTrackerFire' = TRUE
                  ELSE /\ halfMu' = [halfMu EXCEPT ![h] = "closer"]
                       /\ closeHoldHalf' = [closeHoldHalf EXCEPT ![h] = TRUE]
                       /\ pendingTrackerFire' = FALSE
             ELSE /\ halfMu' = halfMu
                  /\ closeHoldHalf' = closeHoldHalf
                  /\ pendingTrackerFire' = pendingTrackerFire
    /\ UNCHANGED <<
            netMu, netTopVars,
            dialPC, dialWoken, netClientPortInUse, netStreamRegistered,
            dualVars,
            halfBlocked, buf, deadBytes, nextToken, delivered, sentBeforeFin,
            readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired, writeBusy,
            halfWaitVars, faultVars, obsVars
       >>

DualOpAcquireFirst(e, kind) ==
    /\ EnableDualOps
    /\ dialPC = "connected"
    /\ dualPC[e] = "idle"
    /\ halfMu[FirstHalf(e)] = "free"
    /\ IF kind = "reset"
       THEN /\ (~readReset[ReadHalf(e)] \/ ~writeReset[WriteHalf(e)])
            /\ deadlineCount' = deadlineCount
       ELSE /\ deadlineCount < MaxDeadlines
            /\ deadlineCount' = deadlineCount + 1
    /\ halfMu' = [halfMu EXCEPT ![FirstHalf(e)] = e]
    /\ dualPC' = [dualPC EXCEPT ![e] = "wait_second"]
    /\ dualKind' = [dualKind EXCEPT ![e] = kind]
    /\ UNCHANGED <<
            netMu, netTopVars, regVars, halfStateVars,
            readPC, readWoken, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2Woken, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount,
            faultVars, obsVars
       >>

DualOpAcquireSecondAndApply(e) ==
    /\ dualPC[e] = "wait_second"
    /\ halfMu[FirstHalf(e)] = e
    /\ halfMu[SecondHalf(e)] = "free"
    /\ LET rh == ReadHalf(e)
           wh == WriteHalf(e)
       IN IF dualKind[e] = "deadline"
          THEN /\ readDeadlineExpired' = [readDeadlineExpired EXCEPT ![rh] = IF rh \in DataHalves THEN TRUE ELSE @]
               /\ writeDeadlineExpired' = [writeDeadlineExpired EXCEPT ![wh] = IF wh \in DataHalves THEN TRUE ELSE @]
               /\ readWoken' = [readWoken EXCEPT ![rh] = IF readPC[rh] = "waiting" THEN TRUE ELSE @]
               /\ writeWoken' = [writeWoken EXCEPT ![wh] = IF writePC[wh] = "wait_space" THEN TRUE ELSE @]
               /\ write2Woken' = [write2Woken EXCEPT ![wh] = IF write2PC[wh] = "wait_slot" THEN TRUE ELSE @]
               /\ halfMu' = [halfMu EXCEPT ![0] = "free", ![1] = "free"]
               /\ dualPC' = [dualPC EXCEPT ![e] = "idle"]
               /\ dualKind' = [dualKind EXCEPT ![e] = "none"]
               /\ UNCHANGED <<
                       regVars, halfBlocked, buf, deadBytes, nextToken, delivered, sentBeforeFin,
                       readClosed, writeClosed, readReset, writeReset, writeBusy
                  >>
          ELSE LET decR == IF ~readClosed[rh] /\ trackerRem > 0 THEN 1 ELSE 0
                   decW == IF ~writeClosed[wh] /\ (trackerRem - decR) > 0 THEN 1 ELSE 0
                   newRem == trackerRem - decR - decW
                   hitZero == ((decR + decW) > 0 /\ newRem = 0)
               IN /\ readReset' = [readReset EXCEPT ![rh] = TRUE]
                  /\ writeReset' = [writeReset EXCEPT ![wh] = TRUE]
                  /\ deadBytes' = [deadBytes EXCEPT ![rh] = IF halfBlocked[rh] THEN @ + Len(buf[rh]) ELSE @]
                  /\ buf' = [buf EXCEPT
                        ![rh] = << >>,
                        ![wh] = IF HalfClosePreservesAndResetDiscards THEN << >> ELSE @]
                  /\ sentBeforeFin' = [sentBeforeFin EXCEPT ![rh] = 0, ![wh] = 0]
                  /\ nextToken' = [nextToken EXCEPT ![rh] = IF HalfClosePreservesAndResetDiscards THEN 1 ELSE @]
                  /\ delivered' = [delivered EXCEPT ![rh] = IF HalfClosePreservesAndResetDiscards THEN << >> ELSE @]
                  /\ readDeadlineExpired' = [readDeadlineExpired EXCEPT ![rh] = IF HalfClosePreservesAndResetDiscards THEN FALSE ELSE @]
                  /\ writeDeadlineExpired' = [writeDeadlineExpired EXCEPT ![wh] = FALSE]
                  /\ readClosed' = [readClosed EXCEPT ![rh] = TRUE]
                  /\ writeClosed' = [writeClosed EXCEPT ![wh] = TRUE]
                  /\ readWoken' = [h \in Halves |->
                        IF h = rh
                        THEN (IF readPC[rh] = "waiting" THEN TRUE ELSE FALSE)
                        ELSE (IF ~writeClosed[wh] /\ readPC[wh] = "waiting" /\ readWatchesPeer[wh] THEN TRUE ELSE readWoken[wh])]
                  /\ writeWoken' = [h \in Halves |->
                        IF h = wh
                        THEN (IF writePC[wh] = "wait_space" THEN TRUE ELSE FALSE)
                        ELSE (IF ~readClosed[rh] /\ writePC[rh] = "wait_space" /\ writeWatchesPeer[rh] THEN TRUE ELSE writeWoken[rh])]
                  /\ write2Woken' = [h \in Halves |->
                        IF h = wh
                        THEN (IF write2PC[wh] = "wait_slot" THEN TRUE ELSE FALSE)
                        ELSE (IF ~readClosed[rh] /\ write2PC[rh] = "wait_slot" /\ write2WatchesPeer[rh] THEN TRUE ELSE write2Woken[rh])]
                  /\ trackerRem' = newRem
                  /\ IF hitZero
                     THEN IF CloseTrackerFiresOutsideHalfMu
                          THEN /\ halfMu' = [halfMu EXCEPT ![0] = "free", ![1] = "free"]
                               /\ dualPC' = [dualPC EXCEPT ![e] = "idle"]
                               /\ dualKind' = [dualKind EXCEPT ![e] = "none"]
                               /\ pendingTrackerFire' = TRUE
                          ELSE /\ halfMu' = [halfMu EXCEPT ![0] = e, ![1] = e]
                               /\ dualPC' = [dualPC EXCEPT ![e] = "fire_tracker_holding_halves"]
                               /\ dualKind' = dualKind
                               /\ pendingTrackerFire' = FALSE
                     ELSE /\ halfMu' = [halfMu EXCEPT ![0] = "free", ![1] = "free"]
                          /\ dualPC' = [dualPC EXCEPT ![e] = "idle"]
                          /\ dualKind' = [dualKind EXCEPT ![e] = "none"]
                          /\ pendingTrackerFire' = pendingTrackerFire
                  /\ UNCHANGED <<
                          dialPC, dialWoken, netClientPortInUse, netStreamRegistered, closeHoldHalf,
                          halfBlocked, writeBusy
                     >>
    /\ UNCHANGED <<
            netMu, netTopVars,
            readPC, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars, obsVars
       >>

TrackerRemoveStream ==
    /\ netMu = "free"
    /\ \/ pendingTrackerFire
       \/ (\E h \in Halves : closeHoldHalf[h])
       \/ (\E e \in Endpoints : dualPC[e] = "fire_tracker_holding_halves")
    /\ netStreamRegistered' = IF StreamTeardownUnregistersFromNet THEN FALSE ELSE netStreamRegistered
    /\ netClientPortInUse' = IF StreamTeardownUnregistersFromNet THEN FALSE ELSE netClientPortInUse
    /\ pendingTrackerFire' = FALSE
    /\ halfMu' = [h \in Halves |->
        IF closeHoldHalf[h] \/ (\E e \in Endpoints : dualPC[e] = "fire_tracker_holding_halves" /\ halfMu[h] = e)
        THEN "free"
        ELSE halfMu[h]]
    /\ closeHoldHalf' = [h \in Halves |-> FALSE]
    /\ dualPC' = [e \in Endpoints |-> IF dualPC[e] = "fire_tracker_holding_halves" THEN "idle" ELSE dualPC[e]]
    /\ dualKind' = [e \in Endpoints |-> IF dualPC[e] = "fire_tracker_holding_halves" THEN "none" ELSE dualKind[e]]
    /\ UNCHANGED <<
            netMu, netTopVars, dialPC, dialWoken, trackerRem,
            halfStateVars, halfWaitVars, faultVars, obsVars
       >>

ExpireReadDeadline(h) ==
    /\ h \in DataHalves
    /\ dialPC = "connected"
    /\ halfMu[h] = "free"
    /\ ~readClosed[h]
    /\ ~readDeadlineExpired[h]
    /\ deadlineCount < MaxDeadlines
    /\ deadlineCount' = deadlineCount + 1
    /\ readDeadlineExpired' = [readDeadlineExpired EXCEPT ![h] = TRUE]
    /\ readWoken' = [readWoken EXCEPT ![h] = IF readPC[h] = "waiting" THEN TRUE ELSE @]
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars,
            halfBlocked, buf, deadBytes, nextToken, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset, writeDeadlineExpired, writeBusy,
            readPC, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2Woken, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount,
            faultVars, obsVars
       >>

ExpireWriteDeadline(h) ==
    /\ h \in DataHalves
    /\ dialPC = "connected"
    /\ halfMu[h] = "free"
    /\ ~writeClosed[h]
    /\ ~writeDeadlineExpired[h]
    /\ deadlineCount < MaxDeadlines
    /\ deadlineCount' = deadlineCount + 1
    /\ writeDeadlineExpired' = [writeDeadlineExpired EXCEPT ![h] = TRUE]
    /\ writeWoken' = [writeWoken EXCEPT ![h] = IF writePC[h] = "wait_space" THEN TRUE ELSE @]
    /\ write2Woken' = [write2Woken EXCEPT ![h] = IF write2PC[h] = "wait_slot" THEN TRUE ELSE @]
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars,
            halfBlocked, buf, deadBytes, nextToken, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset, readDeadlineExpired, writeBusy,
            readPC, readWoken, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount,
            faultVars, obsVars
       >>

ReaderStep(h) ==
    /\ h \in DataHalves
    /\ dialPC = "connected"
    /\ halfMu[h] = "free"
    /\ \/ (readPC[h] = "idle" /\ (~readClosed[h] \/ ~HalfClosePreservesAndResetDiscards))
       \/ (readPC[h] = "waiting" /\ readWoken[h])
    /\ LET canObsPeer == (~halfBlocked[h] \/ ~PartitionGatesPeerObservations)
       IN IF ~HalfClosePreservesAndResetDiscards /\ canObsPeer /\ Len(buf[h]) > 0
             /\ (readClosed[h] \/ readDeadlineExpired[h] \/ writeReset[h])
          THEN /\ buf' = [buf EXCEPT ![h] = Tail(@)]
               /\ delivered' = [delivered EXCEPT ![h] = Append(@, Head(buf[h]))]
               /\ writeWoken' = [writeWoken EXCEPT ![h] =
                    IF writePC[h] = "wait_space" /\ (Len(Tail(buf[h])) + deadBytes[h] < BufMax) THEN TRUE ELSE @]
               /\ readPC' = [readPC EXCEPT ![h] = "idle"]
               /\ readWoken' = [readWoken EXCEPT ![h] = FALSE]
               /\ readEnteredBlocked' = [readEnteredBlocked EXCEPT ![h] = FALSE]
               /\ readWatchesPeer' = [readWatchesPeer EXCEPT ![h] = FALSE]
               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] = FALSE]
               /\ partitionLeak' = (partitionLeak \/ halfBlocked[h])
               /\ readSemViolation' = TRUE
          ELSE IF readClosed[h]
          THEN /\ readPC' = [readPC EXCEPT ![h] = "idle"]
               /\ readWoken' = [readWoken EXCEPT ![h] = FALSE]
               /\ readEnteredBlocked' = [readEnteredBlocked EXCEPT ![h] = FALSE]
               /\ readWatchesPeer' = [readWatchesPeer EXCEPT ![h] = FALSE]
               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] = FALSE]
               /\ UNCHANGED <<buf, delivered, writeWoken, obsVars>>
          ELSE IF readDeadlineExpired[h]
          THEN /\ readPC' = [readPC EXCEPT ![h] = "idle"]
               /\ readWoken' = [readWoken EXCEPT ![h] = FALSE]
               /\ readEnteredBlocked' = [readEnteredBlocked EXCEPT ![h] = FALSE]
               /\ readWatchesPeer' = [readWatchesPeer EXCEPT ![h] = FALSE]
               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] = FALSE]
               /\ UNCHANGED <<buf, delivered, writeWoken, obsVars>>
          ELSE IF canObsPeer /\ writeReset[h]
          THEN /\ readPC' = [readPC EXCEPT ![h] = "idle"]
               /\ readWoken' = [readWoken EXCEPT ![h] = FALSE]
               /\ readEnteredBlocked' = [readEnteredBlocked EXCEPT ![h] = FALSE]
               /\ readWatchesPeer' = [readWatchesPeer EXCEPT ![h] = FALSE]
               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] = FALSE]
               /\ partitionLeak' = (partitionLeak \/ halfBlocked[h])
               /\ UNCHANGED <<buf, delivered, writeWoken, readSemViolation>>
          ELSE IF canObsPeer /\ Len(buf[h]) > 0
          THEN /\ buf' = [buf EXCEPT ![h] = Tail(@)]
               /\ delivered' = [delivered EXCEPT ![h] = Append(@, Head(buf[h]))]
               /\ writeWoken' = [writeWoken EXCEPT ![h] =
                    IF writePC[h] = "wait_space" /\ (Len(Tail(buf[h])) + deadBytes[h] < BufMax) THEN TRUE ELSE @]
               /\ readPC' = [readPC EXCEPT ![h] = "idle"]
               /\ readWoken' = [readWoken EXCEPT ![h] = FALSE]
               /\ readEnteredBlocked' = [readEnteredBlocked EXCEPT ![h] = FALSE]
               /\ readWatchesPeer' = [readWatchesPeer EXCEPT ![h] = FALSE]
               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] = FALSE]
               /\ partitionLeak' = (partitionLeak \/ halfBlocked[h])
               /\ UNCHANGED <<readSemViolation>>
          ELSE IF canObsPeer /\ writeClosed[h]
          THEN /\ readPC' = [readPC EXCEPT ![h] = "idle"]
               /\ readWoken' = [readWoken EXCEPT ![h] = FALSE]
               /\ readEnteredBlocked' = [readEnteredBlocked EXCEPT ![h] = FALSE]
               /\ readWatchesPeer' = [readWatchesPeer EXCEPT ![h] = FALSE]
               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] = FALSE]
               /\ partitionLeak' = (partitionLeak \/ halfBlocked[h])
               /\ readSemViolation' = (readSemViolation \/
                    ((~readClosed[h] /\ ~writeReset[h]) /\ Len(delivered[h]) # sentBeforeFin[h]))
               /\ UNCHANGED <<buf, delivered, writeWoken>>
          ELSE LET watches == ~(halfBlocked[h] /\ BlockedWaitOmitsPeerCloseAndReadable)
               IN /\ readPC' = [readPC EXCEPT ![h] = "waiting"]
                  /\ readEnteredBlocked' = [readEnteredBlocked EXCEPT ![h] = halfBlocked[h]]
                  /\ readWatchesPeer' = [readWatchesPeer EXCEPT ![h] = watches]
                  /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] = FALSE]
                  /\ readWoken' = [readWoken EXCEPT ![h] = (watches /\ writeClosed[h])]
                  /\ UNCHANGED <<buf, delivered, writeWoken, obsVars>>
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars,
            halfBlocked, deadBytes, nextToken, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired, writeBusy,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2Woken, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars
       >>

Writer1Start(h, chunks) ==
    /\ h \in DataHalves
    /\ dialPC = "connected"
    /\ halfMu[h] = "free"
    /\ writePC[h] = "idle"
    /\ ~writeBusy[h]
    /\ writeCount < MaxWrites
    /\ ~writeClosed[h]
    /\ writeCount' = writeCount + 1
    /\ LET peerErr == (~halfBlocked[h] \/ ~PartitionGatesPeerObservations) /\ readClosed[h]
       IN IF peerErr \/ writeDeadlineExpired[h]
          THEN /\ partitionLeak' = (partitionLeak \/ (peerErr /\ halfBlocked[h]))
               /\ UNCHANGED <<
                       buf, deadBytes, nextToken, writeBusy,
                       readWoken, peerReadablePulse,
                       writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer, write2Woken
                  >>
          ELSE LET used == Len(buf[h]) + deadBytes[h]
                   avail == IF BufMax > used THEN BufMax - used ELSE 0
                   take == Min(avail, chunks)
                   rem == chunks - take
                   watches == ~(halfBlocked[h] /\ BlockedWaitOmitsPeerCloseAndReadable)
               IN /\ IF take > 0
                     THEN IF readClosed[h]
                          THEN /\ deadBytes' = [deadBytes EXCEPT ![h] = @ + take]
                               /\ UNCHANGED <<buf, nextToken, readWoken, peerReadablePulse>>
                          ELSE /\ buf' = [buf EXCEPT ![h] = @ \o SeqRange(nextToken[h], take)]
                               /\ nextToken' = [nextToken EXCEPT ![h] = @ + take]
                               /\ readWoken' = [readWoken EXCEPT ![h] =
                                    IF readPC[h] = "waiting" /\ readWatchesPeer[h] THEN TRUE ELSE @]
                               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] =
                                    IF readPC[h] = "waiting" /\ readWatchesPeer[h] THEN TRUE ELSE @]
                               /\ UNCHANGED <<deadBytes>>
                     ELSE UNCHANGED <<buf, deadBytes, nextToken, readWoken, peerReadablePulse>>
                  /\ IF rem = 0
                     THEN /\ writeBusy' = [writeBusy EXCEPT ![h] = FALSE]
                          /\ writePC' = [writePC EXCEPT ![h] = "idle"]
                          /\ writeRem' = [writeRem EXCEPT ![h] = 0]
                          /\ writeWoken' = [writeWoken EXCEPT ![h] = FALSE]
                          /\ writeEnteredBlocked' = [writeEnteredBlocked EXCEPT ![h] = FALSE]
                          /\ writeWatchesPeer' = [writeWatchesPeer EXCEPT ![h] = FALSE]
                          /\ write2Woken' = [write2Woken EXCEPT ![h] = IF write2PC[h] = "wait_slot" THEN TRUE ELSE @]
                     ELSE /\ writeBusy' = [writeBusy EXCEPT ![h] = TRUE]
                          /\ writePC' = [writePC EXCEPT ![h] = "wait_space"]
                          /\ writeRem' = [writeRem EXCEPT ![h] = rem]
                          /\ writeEnteredBlocked' = [writeEnteredBlocked EXCEPT ![h] = halfBlocked[h]]
                          /\ writeWatchesPeer' = [writeWatchesPeer EXCEPT ![h] = watches]
                          /\ writeWoken' = [writeWoken EXCEPT ![h] = (watches /\ readClosed[h])]
                          /\ UNCHANGED <<write2Woken>>
                  /\ UNCHANGED <<partitionLeak>>
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars,
            halfBlocked, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired,
            readPC, readEnteredBlocked, readWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, deadlineCount,
            faultVars, readSemViolation
       >>

Writer1Step(h) ==
    /\ h \in DataHalves
    /\ writePC[h] = "wait_space"
    /\ writeWoken[h]
    /\ halfMu[h] = "free"
    /\ LET peerErr == (~halfBlocked[h] \/ ~PartitionGatesPeerObservations) /\ readClosed[h]
       IN IF writeClosed[h] \/ peerErr \/ writeDeadlineExpired[h]
          THEN /\ writeBusy' = [writeBusy EXCEPT ![h] = FALSE]
               /\ writePC' = [writePC EXCEPT ![h] = "idle"]
               /\ writeRem' = [writeRem EXCEPT ![h] = 0]
               /\ writeWoken' = [writeWoken EXCEPT ![h] = FALSE]
               /\ writeEnteredBlocked' = [writeEnteredBlocked EXCEPT ![h] = FALSE]
               /\ writeWatchesPeer' = [writeWatchesPeer EXCEPT ![h] = FALSE]
               /\ write2Woken' = [write2Woken EXCEPT ![h] = IF write2PC[h] = "wait_slot" THEN TRUE ELSE @]
               /\ partitionLeak' = (partitionLeak \/ (peerErr /\ halfBlocked[h]))
               /\ UNCHANGED <<buf, deadBytes, nextToken, readWoken, peerReadablePulse>>
          ELSE LET used == Len(buf[h]) + deadBytes[h]
                   avail == IF BufMax > used THEN BufMax - used ELSE 0
                   take == Min(avail, writeRem[h])
                   rem == writeRem[h] - take
                   watches == ~(halfBlocked[h] /\ BlockedWaitOmitsPeerCloseAndReadable)
               IN /\ IF take > 0
                     THEN IF readClosed[h]
                          THEN /\ deadBytes' = [deadBytes EXCEPT ![h] = @ + take]
                               /\ UNCHANGED <<buf, nextToken, readWoken, peerReadablePulse>>
                          ELSE /\ buf' = [buf EXCEPT ![h] = @ \o SeqRange(nextToken[h], take)]
                               /\ nextToken' = [nextToken EXCEPT ![h] = @ + take]
                               /\ readWoken' = [readWoken EXCEPT ![h] =
                                    IF readPC[h] = "waiting" /\ readWatchesPeer[h] THEN TRUE ELSE @]
                               /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] =
                                    IF readPC[h] = "waiting" /\ readWatchesPeer[h] THEN TRUE ELSE @]
                               /\ UNCHANGED <<deadBytes>>
                     ELSE UNCHANGED <<buf, deadBytes, nextToken, readWoken, peerReadablePulse>>
                  /\ IF rem = 0
                     THEN /\ writeBusy' = [writeBusy EXCEPT ![h] = FALSE]
                          /\ writePC' = [writePC EXCEPT ![h] = "idle"]
                          /\ writeRem' = [writeRem EXCEPT ![h] = 0]
                          /\ writeWoken' = [writeWoken EXCEPT ![h] = FALSE]
                          /\ writeEnteredBlocked' = [writeEnteredBlocked EXCEPT ![h] = FALSE]
                          /\ writeWatchesPeer' = [writeWatchesPeer EXCEPT ![h] = FALSE]
                          /\ write2Woken' = [write2Woken EXCEPT ![h] = IF write2PC[h] = "wait_slot" THEN TRUE ELSE @]
                     ELSE /\ writeBusy' = [writeBusy EXCEPT ![h] = TRUE]
                          /\ writePC' = [writePC EXCEPT ![h] = "wait_space"]
                          /\ writeRem' = [writeRem EXCEPT ![h] = rem]
                          /\ writeEnteredBlocked' = [writeEnteredBlocked EXCEPT ![h] = halfBlocked[h]]
                          /\ writeWatchesPeer' = [writeWatchesPeer EXCEPT ![h] = watches]
                          /\ writeWoken' = [writeWoken EXCEPT ![h] = (watches /\ readClosed[h])]
                          /\ UNCHANGED <<write2Woken>>
                  /\ UNCHANGED <<partitionLeak>>
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars,
            halfBlocked, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired,
            readPC, readEnteredBlocked, readWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars, readSemViolation
       >>

Writer2Start(h) ==
    /\ EnableSecondWriter
    /\ h \in SecondWriterHalves
    /\ ~usedSecondWriter
    /\ dialPC = "connected"
    /\ halfMu[h] = "free"
    /\ write2PC[h] = "idle"
    /\ writeBusy[h]
    /\ ~writeClosed[h]
    /\ usedSecondWriter' = TRUE
    /\ LET peerErr == (~halfBlocked[h] \/ ~PartitionGatesPeerObservations) /\ readClosed[h]
       IN IF peerErr \/ writeDeadlineExpired[h]
          THEN /\ partitionLeak' = (partitionLeak \/ (peerErr /\ halfBlocked[h]))
               /\ UNCHANGED <<write2PC, write2Woken, write2EnteredBlocked, write2WatchesPeer>>
          ELSE LET watches == ~(halfBlocked[h] /\ BlockedWaitOmitsPeerCloseAndReadable)
               IN /\ write2PC' = [write2PC EXCEPT ![h] = "wait_slot"]
                  /\ write2EnteredBlocked' = [write2EnteredBlocked EXCEPT ![h] = halfBlocked[h]]
                  /\ write2WatchesPeer' = [write2WatchesPeer EXCEPT ![h] = watches]
                  /\ write2Woken' = [write2Woken EXCEPT ![h] = (watches /\ readClosed[h])]
                  /\ UNCHANGED <<partitionLeak>>
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars, halfStateVars,
            readPC, readWoken, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer, writeCount, deadlineCount,
            faultVars, readSemViolation
       >>

Writer2Step(h) ==
    /\ EnableSecondWriter
    /\ h \in SecondWriterHalves
    /\ write2PC[h] = "wait_slot"
    /\ write2Woken[h]
    /\ halfMu[h] = "free"
    /\ LET peerErr == (~halfBlocked[h] \/ ~PartitionGatesPeerObservations) /\ readClosed[h]
       IN IF writeClosed[h] \/ peerErr \/ writeDeadlineExpired[h]
          THEN /\ write2PC' = [write2PC EXCEPT ![h] = "idle"]
               /\ write2Woken' = [write2Woken EXCEPT ![h] = FALSE]
               /\ write2EnteredBlocked' = [write2EnteredBlocked EXCEPT ![h] = FALSE]
               /\ write2WatchesPeer' = [write2WatchesPeer EXCEPT ![h] = FALSE]
               /\ partitionLeak' = (partitionLeak \/ (peerErr /\ halfBlocked[h]))
               /\ UNCHANGED <<
                       buf, deadBytes, nextToken, writeBusy,
                       readWoken, peerReadablePulse,
                       writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer
                  >>
          ELSE IF writeBusy[h]
          THEN LET watches == ~(halfBlocked[h] /\ BlockedWaitOmitsPeerCloseAndReadable)
               IN /\ write2PC' = [write2PC EXCEPT ![h] = "wait_slot"]
                  /\ write2EnteredBlocked' = [write2EnteredBlocked EXCEPT ![h] = halfBlocked[h]]
                  /\ write2WatchesPeer' = [write2WatchesPeer EXCEPT ![h] = watches]
                  /\ write2Woken' = [write2Woken EXCEPT ![h] = (watches /\ readClosed[h])]
                  /\ UNCHANGED <<
                          buf, deadBytes, nextToken, writeBusy,
                          readWoken, peerReadablePulse,
                          writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer, partitionLeak
                     >>
          ELSE LET used == Len(buf[h]) + deadBytes[h]
                   avail == IF BufMax > used THEN BufMax - used ELSE 0
                   watches == ~(halfBlocked[h] /\ BlockedWaitOmitsPeerCloseAndReadable)
               IN /\ write2PC' = [write2PC EXCEPT ![h] = "idle"]
                  /\ write2Woken' = [write2Woken EXCEPT ![h] = FALSE]
                  /\ write2EnteredBlocked' = [write2EnteredBlocked EXCEPT ![h] = FALSE]
                  /\ write2WatchesPeer' = [write2WatchesPeer EXCEPT ![h] = FALSE]
                  /\ IF avail > 0
                     THEN /\ IF readClosed[h]
                             THEN /\ deadBytes' = [deadBytes EXCEPT ![h] = @ + 1]
                                  /\ UNCHANGED <<buf, nextToken, readWoken, peerReadablePulse>>
                             ELSE /\ buf' = [buf EXCEPT ![h] = Append(@, nextToken[h])]
                                  /\ nextToken' = [nextToken EXCEPT ![h] = @ + 1]
                                  /\ readWoken' = [readWoken EXCEPT ![h] =
                                       IF readPC[h] = "waiting" /\ readWatchesPeer[h] THEN TRUE ELSE @]
                                  /\ peerReadablePulse' = [peerReadablePulse EXCEPT ![h] =
                                       IF readPC[h] = "waiting" /\ readWatchesPeer[h] THEN TRUE ELSE @]
                                  /\ UNCHANGED <<deadBytes>>
                          /\ UNCHANGED <<writeBusy, writePC, writeRem, writeWoken, writeEnteredBlocked, writeWatchesPeer>>
                     ELSE /\ writeBusy' = [writeBusy EXCEPT ![h] = TRUE]
                          /\ writePC' = [writePC EXCEPT ![h] = "wait_space"]
                          /\ writeRem' = [writeRem EXCEPT ![h] = 1]
                          /\ writeEnteredBlocked' = [writeEnteredBlocked EXCEPT ![h] = halfBlocked[h]]
                          /\ writeWatchesPeer' = [writeWatchesPeer EXCEPT ![h] = watches]
                          /\ writeWoken' = [writeWoken EXCEPT ![h] = (watches /\ readClosed[h])]
                          /\ UNCHANGED <<buf, deadBytes, nextToken, readWoken, peerReadablePulse>>
                  /\ UNCHANGED <<partitionLeak>>
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars,
            halfBlocked, delivered, sentBeforeFin,
            readClosed, writeClosed, readReset, writeReset,
            readDeadlineExpired, writeDeadlineExpired,
            readPC, readEnteredBlocked, readWatchesPeer, usedSecondWriter, writeCount, deadlineCount,
            faultVars, readSemViolation
       >>

FaultWaitEnter(mode) ==
    /\ EnableFaultGate
    /\ ~netClosed
    /\ dialPC = "unstarted"
    /\ partOps = 0
    /\ faultOps = 0
    /\ faultWaitPC = "idle"
    /\ gateState = "open"
    /\ (mode = "wait_half_read" => ~gateReadClosed)
    /\ faultOps' = 1
    /\ faultWaitPC' = mode
    /\ faultWaitWoken' = FALSE
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars, halfStateVars, halfWaitVars,
            gateState, gateReadClosed, obsVars
       >>

FaultClose ==
    /\ EnableFaultGate
    /\ faultWaitPC # "idle"
    /\ gateState = "open"
    /\ gateState' = "closed"
    /\ gateReadClosed' = TRUE
    /\ faultWaitWoken' = IF FaultCloseClosesGateChannels THEN TRUE ELSE faultWaitWoken
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars, halfStateVars, halfWaitVars,
            faultWaitPC, faultOps, obsVars
       >>

FaultDisconnect ==
    /\ EnableFaultGate
    /\ faultWaitPC # "idle"
    /\ gateState = "open"
    /\ gateState' = "disconnected"
    /\ faultWaitWoken' = IF FaultCloseClosesGateChannels THEN TRUE ELSE faultWaitWoken
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars, halfStateVars, halfWaitVars,
            gateReadClosed, faultWaitPC, faultOps, obsVars
       >>

FaultCloseRead ==
    /\ EnableFaultGate
    /\ faultWaitPC = "wait_half_read"
    /\ gateState = "open"
    /\ ~gateReadClosed
    /\ gateReadClosed' = TRUE
    /\ faultWaitWoken' = IF FaultCloseClosesGateChannels THEN TRUE ELSE faultWaitWoken
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars, halfStateVars, halfWaitVars,
            gateState, faultWaitPC, faultOps, obsVars
       >>

FaultWaitNormalFinish ==
    /\ EnableFaultGate
    /\ faultWaitPC # "idle"
    /\ gateState = "open"
    /\ (faultWaitPC = "wait_half_read" => ~gateReadClosed)
    /\ faultWaitPC' = "idle"
    /\ faultWaitWoken' = FALSE
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars, halfStateVars, halfWaitVars,
            gateState, gateReadClosed, faultOps, obsVars
       >>

FaultWaitWakeExit ==
    /\ EnableFaultGate
    /\ faultWaitPC # "idle"
    /\ faultWaitWoken
    /\ faultWaitPC' = "idle"
    /\ faultWaitWoken' = FALSE
    /\ UNCHANGED <<
            lockVars, netTopVars, regVars, dualVars, halfStateVars, halfWaitVars,
            gateState, gateReadClosed, faultOps, obsVars
       >>

NetClosePhase1 ==
    /\ AllowNetClose
    /\ netMu = "free"
    /\ ~netClosed
    /\ netClosed' = TRUE
    /\ dialWoken' = IF dialPC = "wait_part" THEN TRUE ELSE dialWoken
    /\ netStreamRegistered' = IF StreamTeardownUnregistersFromNet THEN FALSE ELSE netStreamRegistered
    /\ netClientPortInUse' = IF StreamTeardownUnregistersFromNet THEN FALSE ELSE netClientPortInUse
    /\ IF dialPC = "connected" \/ (EnableFaultGate /\ faultWaitPC # "idle" /\ gateState = "open")
       THEN /\ netCloseCleaning' = TRUE
       ELSE /\ netCloseCleaning' = FALSE
    /\ netMu' = "free"
    /\ UNCHANGED <<
            halfMu, netPartition, partPC, partWasUnblock, partOps,
            dialPC, trackerRem, pendingTrackerFire, closeHoldHalf,
            dualVars, halfStateVars, halfWaitVars, faultVars, obsVars
       >>

NetClosePhase2 ==
    /\ netCloseCleaning
    /\ netMu = "free"
    /\ halfMu[0] = "free"
    /\ halfMu[1] = "free"
    /\ netCloseCleaning' = FALSE
    /\ gateState' = IF EnableFaultGate /\ faultWaitPC # "idle" THEN "closed" ELSE gateState
    /\ gateReadClosed' = IF EnableFaultGate /\ faultWaitPC # "idle" THEN TRUE ELSE gateReadClosed
    /\ faultWaitWoken' = IF EnableFaultGate /\ faultWaitPC # "idle" /\ FaultCloseClosesGateChannels
                         THEN TRUE
                         ELSE faultWaitWoken
    /\ IF dialPC = "connected"
       THEN /\ readClosed' = [h \in Halves |-> TRUE]
            /\ writeClosed' = [h \in Halves |-> TRUE]
            /\ deadBytes' = [h \in Halves |-> 0]
            /\ sentBeforeFin' = [h \in Halves |-> 0]
            /\ buf' = [h \in Halves |-> << >>]
            /\ halfBlocked' = [h \in Halves |-> FALSE]
            /\ nextToken' = [h \in Halves |-> 1]
            /\ delivered' = [h \in Halves |-> << >>]
            /\ readReset' = [h \in Halves |-> FALSE]
            /\ writeReset' = [h \in Halves |-> FALSE]
            /\ readDeadlineExpired' = [h \in Halves |-> FALSE]
            /\ writeDeadlineExpired' = [h \in Halves |-> FALSE]
            /\ trackerRem' = 0
            /\ pendingTrackerFire' = FALSE
            /\ readWoken' = [h \in Halves |-> IF readPC[h] = "waiting" THEN TRUE ELSE FALSE]
            /\ writeWoken' = [h \in Halves |-> IF writePC[h] = "wait_space" THEN TRUE ELSE FALSE]
            /\ write2Woken' = [h \in Halves |-> IF write2PC[h] = "wait_slot" THEN TRUE ELSE FALSE]
       ELSE UNCHANGED <<
                readClosed, writeClosed, deadBytes, sentBeforeFin, buf,
                halfBlocked, nextToken, delivered,
                readReset, writeReset, readDeadlineExpired, writeDeadlineExpired,
                trackerRem, pendingTrackerFire, readWoken, writeWoken, write2Woken
            >>
    /\ netPartition' = [h \in Halves |-> FALSE]
    /\ partOps' = 0
    /\ usedSecondWriter' = TRUE
    /\ writeCount' = MaxWrites
    /\ deadlineCount' = MaxDeadlines
    /\ UNCHANGED <<
            lockVars, netClosed, partPC, partWasUnblock,
            dialPC, dialWoken, netClientPortInUse, netStreamRegistered, closeHoldHalf,
            dualVars,
            writeBusy,
            readPC, readEnteredBlocked, readWatchesPeer, peerReadablePulse,
            writePC, writeRem, writeEnteredBlocked, writeWatchesPeer,
            write2PC, write2EnteredBlocked, write2WatchesPeer,
            faultWaitPC, faultOps,
            obsVars
       >>

AllFourHalvesClosed ==
    /\ readClosed[0] /\ writeClosed[0] /\ readClosed[1] /\ writeClosed[1]

AllQuiescent ==
    /\ netMu = "free"
    /\ ~netCloseCleaning
    /\ halfMu[0] = "free"
    /\ halfMu[1] = "free"
    /\ partPC = "idle"
    /\ ~pendingTrackerFire
    /\ closeHoldHalf[0] = FALSE
    /\ closeHoldHalf[1] = FALSE
    /\ dualPC["srv"] = "idle"
    /\ dualPC["cli"] = "idle"
    /\ \A h \in Halves :
        /\ readPC[h] = "idle"
        /\ writePC[h] = "idle"
        /\ write2PC[h] = "idle"
    /\ faultWaitPC = "idle"
    /\ \/ netClosed
       \/ dialPC = "aborted"
       \/ (dialPC = "connected" /\ AllFourHalvesClosed)

Done ==
    /\ AllQuiescent
    /\ UNCHANGED vars

StepDialBegin == DialBegin
StepDialRetryAfterWake == DialRetryAfterWake
StepDialCancel == DialCancel
StepNetPartitionBegin == \E h \in DataHalves : NetPartitionBegin(h)
StepNetHealAllBegin == NetHealAllBegin
StepNetPartitionSyncHalf0 == NetPartitionSyncHalf0
StepNetPartitionSyncHalf1 == NetPartitionSyncHalf1AndUnlock
StepCloseReadHalf == \E h \in DataHalves : CloseReadHalf(h)
StepCloseWriteHalf == \E h \in DataHalves : CloseWriteHalf(h)
StepCloseNonDataHalf == \E h \in (Halves \ DataHalves) : CloseNonDataHalf(h)
StepDualOpAcquireFirst == \E e \in Endpoints, kind \in {"reset", "deadline"} : DualOpAcquireFirst(e, kind)
StepDualOpAcquireSecond == \E e \in Endpoints : DualOpAcquireSecondAndApply(e)
StepTrackerRemoveStream == TrackerRemoveStream
StepExpireReadDeadline == \E h \in DataHalves : ExpireReadDeadline(h)
StepExpireWriteDeadline == \E h \in DataHalves : ExpireWriteDeadline(h)
StepReaderStep == \E h \in DataHalves : ReaderStep(h)
StepWriter1Start == \E h \in DataHalves, c \in 1..MaxChunkSize : Writer1Start(h, c)
StepWriter1Step == \E h \in DataHalves : Writer1Step(h)
StepWriter2Start == \E h \in SecondWriterHalves : Writer2Start(h)
StepWriter2Step == \E h \in SecondWriterHalves : Writer2Step(h)
StepFaultWaitEnter == \E m \in {"wait_acquire", "wait_delay", "wait_half_read"} : FaultWaitEnter(m)
StepFaultClose == FaultClose
StepFaultDisconnect == FaultDisconnect
StepFaultCloseRead == FaultCloseRead
StepFaultWaitNormalFinish == FaultWaitNormalFinish
StepFaultWaitWakeExit == FaultWaitWakeExit
StepNetClosePhase1 == NetClosePhase1
StepNetClosePhase2 == NetClosePhase2
StepDone == Done

Next ==
    \/ StepDialBegin
    \/ StepDialRetryAfterWake
    \/ StepDialCancel
    \/ StepNetPartitionBegin
    \/ StepNetHealAllBegin
    \/ StepNetPartitionSyncHalf0
    \/ StepNetPartitionSyncHalf1
    \/ StepCloseReadHalf
    \/ StepCloseWriteHalf
    \/ StepCloseNonDataHalf
    \/ StepDualOpAcquireFirst
    \/ StepDualOpAcquireSecond
    \/ StepTrackerRemoveStream
    \/ StepExpireReadDeadline
    \/ StepExpireWriteDeadline
    \/ StepReaderStep
    \/ StepWriter1Start
    \/ StepWriter1Step
    \/ StepWriter2Start
    \/ StepWriter2Step
    \/ StepFaultWaitEnter
    \/ StepFaultClose
    \/ StepFaultDisconnect
    \/ StepFaultCloseRead
    \/ StepFaultWaitNormalFinish
    \/ StepFaultWaitWakeExit
    \/ StepNetClosePhase1
    \/ StepNetClosePhase2
    \/ StepDone

DualHalfABBACycle ==
    /\ dualPC["srv"] = "wait_second"
    /\ dualPC["cli"] = "wait_second"
    /\ halfMu[FirstHalf("srv")] = "srv"
    /\ halfMu[FirstHalf("cli")] = "cli"
    /\ SecondHalf("srv") = FirstHalf("cli")
    /\ SecondHalf("cli") = FirstHalf("srv")

TrackerHalfToNetCycle ==
    /\ netMu = "part"
    /\ \/ (partPC = "sync_h0" /\ (closeHoldHalf[0] \/ (\E e \in Endpoints : dualPC[e] = "fire_tracker_holding_halves" /\ halfMu[0] = e)))
       \/ (partPC = "sync_h1" /\ (closeHoldHalf[1] \/ (\E e \in Endpoints : dualPC[e] = "fire_tracker_holding_halves" /\ halfMu[1] = e)))

NoLockOrderCycle ==
    /\ ~DualHalfABBACycle
    /\ ~TrackerHalfToNetCycle

NoSynctestBusySpin ==
    \A h \in DataHalves :
        /\ ~(readPC[h] = "waiting"
             /\ readEnteredBlocked[h]
             /\ halfBlocked[h]
             /\ ~readClosed[h]
             /\ ~readDeadlineExpired[h]
             /\ readWatchesPeer[h]
             /\ (writeClosed[h] \/ peerReadablePulse[h]))
        /\ ~(writePC[h] = "wait_space"
             /\ writeEnteredBlocked[h]
             /\ halfBlocked[h]
             /\ ~writeClosed[h]
             /\ ~writeDeadlineExpired[h]
             /\ (Len(buf[h]) + deadBytes[h] >= BufMax)
             /\ writeWatchesPeer[h]
             /\ readClosed[h])
        /\ ~(write2PC[h] = "wait_slot"
             /\ write2EnteredBlocked[h]
             /\ halfBlocked[h]
             /\ ~writeClosed[h]
             /\ ~writeDeadlineExpired[h]
             /\ writeBusy[h]
             /\ write2WatchesPeer[h]
             /\ readClosed[h])

PartitionBlackholeIsolation ==
    /\ ~partitionLeak
    /\ ((netMu = "free" /\ halfMu[0] = "free" /\ halfMu[1] = "free" /\ ~netCloseCleaning) =>
        \A h \in DataHalves :
            /\ ((halfBlocked[h] /\ readPC[h] = "waiting" /\ (readClosed[h] \/ readDeadlineExpired[h]))
                => readWoken[h])
            /\ ((halfBlocked[h] /\ writePC[h] = "wait_space" /\ (writeClosed[h] \/ writeDeadlineExpired[h]))
                => writeWoken[h])
            /\ ((halfBlocked[h] /\ write2PC[h] = "wait_slot" /\ (writeClosed[h] \/ writeDeadlineExpired[h]))
                => write2Woken[h]))

LocksFreeAndNotMidClose ==
    /\ netMu = "free"
    /\ halfMu[0] = "free"
    /\ halfMu[1] = "free"
    /\ partPC = "idle"
    /\ ~netCloseCleaning

ReaderActionable(h) ==
    \/ readClosed[h]
    \/ readDeadlineExpired[h]
    \/ (~halfBlocked[h] /\ (writeReset[h] \/ Len(buf[h]) > 0 \/ writeClosed[h]))

Writer1Actionable(h) ==
    \/ writeClosed[h]
    \/ (~halfBlocked[h] /\ readClosed[h])
    \/ writeDeadlineExpired[h]
    \/ (Len(buf[h]) + deadBytes[h] < BufMax)

Writer2Actionable(h) ==
    \/ writeClosed[h]
    \/ (~halfBlocked[h] /\ readClosed[h])
    \/ writeDeadlineExpired[h]
    \/ ~writeBusy[h]

DialActionable ==
    \/ netClosed
    \/ (~netPartition[0] /\ ~netPartition[1])

FaultWaitActionable ==
    \/ gateState \in {"closed", "disconnected"}
    \/ (faultWaitPC = "wait_half_read" /\ gateReadClosed)

NoStrandedWaiterAfterHealOrClose ==
    LocksFreeAndNotMidClose =>
        /\ \A h \in DataHalves :
            /\ ((readPC[h] = "waiting" /\ ReaderActionable(h)) => readWoken[h])
            /\ ((writePC[h] = "wait_space" /\ Writer1Actionable(h)) => writeWoken[h])
            /\ ((write2PC[h] = "wait_slot" /\ Writer2Actionable(h)) => write2Woken[h])
        /\ ((dialPC = "wait_part" /\ DialActionable) => dialWoken)
        /\ ((faultWaitPC # "idle" /\ FaultWaitActionable) => faultWaitWoken)

HalfCloseAndResetSemantics ==
    /\ ~readSemViolation
    /\ (LocksFreeAndNotMidClose =>
        \A h \in Halves :
            /\ ((writeReset[h] \/ readReset[h] \/ readClosed[h]) => Len(buf[h]) = 0)
            /\ ((~halfBlocked[h]) => deadBytes[h] = 0)
            /\ (\A i \in 1..Len(delivered[h]) : delivered[h][i] = i))

NoPendingTracker ==
    /\ ~pendingTrackerFire
    /\ ~closeHoldHalf[0]
    /\ ~closeHoldHalf[1]
    /\ dualPC["srv"] # "fire_tracker_holding_halves"
    /\ dualPC["cli"] # "fire_tracker_holding_halves"

StreamRegistryCleanOnTeardown ==
    /\ trackerRem >= 0
    /\ ((LocksFreeAndNotMidClose /\ netClosed) =>
        (~netStreamRegistered /\ ~netClientPortInUse))
    /\ ((LocksFreeAndNotMidClose /\ dialPC = "aborted") =>
        (~netStreamRegistered /\ ~netClientPortInUse))
    /\ ((LocksFreeAndNotMidClose /\ dialPC = "connected" /\ AllFourHalvesClosed /\ NoPendingTracker) =>
        (trackerRem = 0 /\ ~netStreamRegistered /\ ~netClientPortInUse))
====
