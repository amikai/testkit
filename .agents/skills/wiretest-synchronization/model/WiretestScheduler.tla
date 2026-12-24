---- MODULE WiretestScheduler ----
EXTENDS Naturals, Sequences, FiniteSets, TLC, CodeFacts

CONSTANTS
    MaxSends,
    Delays,
    QueueCap,
    MaxPartOps,
    MaxHoldOps,
    MaxDeadlines,
    AllowEndpointClose,
    AllowNetClose

Min(a, b) == IF a < b THEN a ELSE b

MaxDelay == CHOOSE d \in Delays : \A d2 \in Delays : d >= d2
MaxTime == (MaxSends * MaxDelay) + MaxDeadlines + 1

MinDeliverAt(s) == Head(s)

RECURSIVE InsertSorted(_, _)
InsertSorted(s, v) ==
    IF Len(s) = 0
    THEN << v >>
    ELSE IF v < Head(s)
         THEN << v >> \o s
         ELSE << Head(s) >> \o InsertSorted(Tail(s), v)

RECURSIVE DueCount(_, _)
DueCount(s, t) ==
    IF Len(s) = 0 \/ Head(s) > t
    THEN 0
    ELSE 1 + DueCount(Tail(s), t)

RECURSIVE DropDue(_, _)
DropDue(s, t) ==
    IF Len(s) = 0 \/ Head(s) > t
    THEN s
    ELSE DropDue(Tail(s), t)

RECURSIVE RepeatOnes(_)
RepeatOnes(n) ==
    IF n = 0
    THEN << >>
    ELSE << 1 >> \o RepeatOnes(n - 1)

RECURSIVE HasPositiveDelay(_)
HasPositiveDelay(s) ==
    IF Len(s) = 0
    THEN FALSE
    ELSE (Head(s) > 0) \/ HasPositiveDelay(Tail(s))

RECURSIVE PushAllHeld(_, _, _)
PushAllHeld(s, base, t) ==
    IF Len(s) = 0
    THEN base
    ELSE PushAllHeld(Tail(s), InsertSorted(base, t + Head(s)), t)

VARIABLES
    netMu,
    now,
    netClosed,
    closePC,
    partitioned,
    partOps,
    linkHeld,
    holdOps,
    held,
    inflight,
    sawPositiveDelay,
    schedStarted,
    wgCount,
    schedPC,
    schedTimerDue,
    schedWoken,
    schedWatchesClose,
    schedBusySpun,
    epQueue,
    epClosed,
    readPC,
    readWoken,
    readSnapshottedUnderMu,
    readDeadlineSet,
    readDeadline,
    readSnapDeadlineSet,
    readSnapDeadline,
    deadlineCount,
    sendsCount,
    partitionedCount,
    queueDropped,
    deliveredCount

clockVars == <<netMu, now>>
closeVars == <<netClosed, closePC>>
partVars == <<partitioned, partOps>>
holdVars == <<linkHeld, holdOps, held>>
schedVars == <<inflight, sawPositiveDelay, schedStarted, wgCount, schedPC, schedTimerDue, schedWoken, schedWatchesClose, schedBusySpun>>
epVars == <<epQueue, epClosed, readPC, readWoken, readSnapshottedUnderMu, readDeadlineSet, readDeadline, readSnapDeadlineSet, readSnapDeadline, deadlineCount>>
statVars == <<sendsCount, partitionedCount, queueDropped, deliveredCount>>

vars == <<
    netMu, now,
    netClosed, closePC,
    partitioned, partOps,
    linkHeld, holdOps, held,
    inflight, sawPositiveDelay, schedStarted, wgCount, schedPC, schedTimerDue, schedWoken, schedWatchesClose, schedBusySpun,
    epQueue, epClosed, readPC, readWoken, readSnapshottedUnderMu, readDeadlineSet, readDeadline, readSnapDeadlineSet, readSnapDeadline, deadlineCount,
    sendsCount, partitionedCount, queueDropped, deliveredCount
>>

Init ==
    /\ netMu = "free"
    /\ now = 0
    /\ netClosed = FALSE
    /\ closePC = "idle"
    /\ partitioned = FALSE
    /\ partOps = 0
    /\ linkHeld = FALSE
    /\ holdOps = 0
    /\ held = << >>
    /\ inflight = << >>
    /\ sawPositiveDelay = FALSE
    /\ schedStarted = FALSE
    /\ wgCount = 0
    /\ schedPC = "unstarted"
    /\ schedTimerDue = 0
    /\ schedWoken = FALSE
    /\ schedWatchesClose = FALSE
    /\ schedBusySpun = FALSE
    /\ epQueue = << >>
    /\ epClosed = FALSE
    /\ readPC = "idle"
    /\ readWoken = FALSE
    /\ readSnapshottedUnderMu = FALSE
    /\ readDeadlineSet = FALSE
    /\ readDeadline = 0
    /\ readSnapDeadlineSet = FALSE
    /\ readSnapDeadline = 0
    /\ deadlineCount = 0
    /\ sendsCount = 0
    /\ partitionedCount = 0
    /\ queueDropped = 0
    /\ deliveredCount = 0

PacketWriteTo(delay) ==
    /\ delay \in Delays
    /\ netMu = "free"
    /\ ~netClosed
    /\ ~epClosed
    /\ sendsCount < MaxSends
    /\ sendsCount' = sendsCount + 1
    /\ IF partitioned
       THEN /\ partitionedCount' = partitionedCount + 1
            /\ UNCHANGED <<clockVars, closeVars, partVars, holdVars, schedVars, epVars, queueDropped, deliveredCount>>
       ELSE IF linkHeld
            THEN /\ held' = Append(held, delay)
                 /\ UNCHANGED <<clockVars, closeVars, partVars, linkHeld, holdOps, schedVars, epVars, partitionedCount, queueDropped, deliveredCount>>
            ELSE /\ sawPositiveDelay' = (sawPositiveDelay \/ delay > 0)
                 /\ LET hadHead == Len(inflight) > 0
                        prevHead == IF hadHead THEN Head(inflight) ELSE 0
                        pushed == InsertSorted(inflight, now + delay)
                        due == IF SchedulerFlushesBeforeLazyStart THEN DueCount(pushed, now) ELSE 0
                        afterFlush == IF SchedulerFlushesBeforeLazyStart THEN DropDue(pushed, now) ELSE pushed
                        effCap == IF DeliverEnforcesQueueCap THEN QueueCap ELSE (QueueCap + MaxSends + 1)
                        avail == IF effCap > Len(epQueue) THEN effCap - Len(epQueue) ELSE 0
                        enq == Min(due, avail)
                        dropped == due - enq
                    IN /\ inflight' = afterFlush
                       /\ epQueue' = epQueue \o RepeatOnes(enq)
                       /\ queueDropped' = queueDropped + dropped
                       /\ readWoken' = IF enq > 0 /\ DeliverNotifiesReadable /\ NotifyChanClosesBeforeReplace /\ readPC = "waiting" /\ readSnapshottedUnderMu
                                       THEN TRUE
                                       ELSE readWoken
                       /\ IF Len(afterFlush) > 0
                          THEN IF ~schedStarted
                               THEN /\ schedStarted' = TRUE
                                    /\ wgCount' = wgCount + 1
                                    /\ schedPC' = "runnable"
                                    /\ UNCHANGED <<schedTimerDue, schedWoken, schedWatchesClose>>
                               ELSE /\ IF NotifyChanClosesBeforeReplace /\ SchedulerWakesOnEmptyOrEarlierHead /\ (~hadHead \/ Head(afterFlush) < prevHead)
                                       THEN schedWoken' = IF schedPC \in {"wait_idle", "wait_timer"} THEN TRUE ELSE schedWoken
                                       ELSE schedWoken' = schedWoken
                                    /\ UNCHANGED <<schedStarted, wgCount, schedPC, schedTimerDue, schedWatchesClose>>
                          ELSE UNCHANGED <<schedStarted, wgCount, schedPC, schedTimerDue, schedWoken, schedWatchesClose>>
                 /\ UNCHANGED <<
                         clockVars, closeVars, partVars, holdVars, schedBusySpun,
                         epClosed, readPC, readSnapshottedUnderMu, readDeadlineSet, readDeadline, readSnapDeadlineSet, readSnapDeadline, deadlineCount,
                         partitionedCount, deliveredCount
                    >>

NetHold ==
    /\ netMu = "free"
    /\ ~netClosed
    /\ ~linkHeld
    /\ holdOps < MaxHoldOps
    /\ linkHeld' = TRUE
    /\ holdOps' = holdOps + 1
    /\ UNCHANGED <<clockVars, closeVars, partVars, held, schedVars, epVars, statVars>>

NetRelease ==
    /\ netMu = "free"
    /\ ~netClosed
    /\ linkHeld
    /\ linkHeld' = FALSE
    /\ held' = IF ReleaseDrainsHeldPackets THEN << >> ELSE held
    /\ IF Len(held) = 0
       THEN UNCHANGED <<clockVars, closeVars, partVars, holdOps, schedVars, epVars, statVars>>
       ELSE IF partitioned
            THEN /\ partitionedCount' = IF HoldReleaseConservesAccounting
                                        THEN partitionedCount + Len(held)
                                        ELSE partitionedCount
                 /\ UNCHANGED <<clockVars, closeVars, partVars, holdOps, schedVars, epVars, sendsCount, queueDropped, deliveredCount>>
            ELSE /\ sawPositiveDelay' = (sawPositiveDelay \/ HasPositiveDelay(held))
                 /\ LET hadHead == Len(inflight) > 0
                        prevHead == IF hadHead THEN Head(inflight) ELSE 0
                        pushed == IF ReleaseForwardsHeldPackets
                                  THEN PushAllHeld(held, inflight, now)
                                  ELSE inflight
                        due == IF ReleaseFlushesBeforeLazyStart THEN DueCount(pushed, now) ELSE 0
                        afterFlush == IF ReleaseFlushesBeforeLazyStart THEN DropDue(pushed, now) ELSE pushed
                        effCap == IF DeliverEnforcesQueueCap THEN QueueCap ELSE (QueueCap + MaxSends + 1)
                        canDeliver == ~epClosed
                        avail == IF canDeliver /\ effCap > Len(epQueue) THEN effCap - Len(epQueue) ELSE 0
                        enq == IF canDeliver THEN Min(due, avail) ELSE 0
                        dropped == IF canDeliver THEN due - enq ELSE 0
                    IN /\ inflight' = afterFlush
                       /\ epQueue' = epQueue \o RepeatOnes(enq)
                       /\ queueDropped' = queueDropped + dropped
                       /\ readWoken' = IF enq > 0 /\ DeliverNotifiesReadable /\ NotifyChanClosesBeforeReplace /\ readPC = "waiting" /\ readSnapshottedUnderMu
                                       THEN TRUE
                                       ELSE readWoken
                       /\ IF Len(afterFlush) > 0
                          THEN IF ~schedStarted
                               THEN /\ schedStarted' = TRUE
                                    /\ wgCount' = wgCount + 1
                                    /\ schedPC' = "runnable"
                                    /\ UNCHANGED <<schedTimerDue, schedWoken, schedWatchesClose>>
                               ELSE /\ IF NotifyChanClosesBeforeReplace /\ ReleaseWakesOnEmptyOrEarlierHead /\ (~hadHead \/ Head(afterFlush) < prevHead)
                                       THEN schedWoken' = IF schedPC \in {"wait_idle", "wait_timer"} THEN TRUE ELSE schedWoken
                                       ELSE schedWoken' = schedWoken
                                    /\ UNCHANGED <<schedStarted, wgCount, schedPC, schedTimerDue, schedWatchesClose>>
                          ELSE UNCHANGED <<schedStarted, wgCount, schedPC, schedTimerDue, schedWoken, schedWatchesClose>>
                 /\ UNCHANGED <<
                         clockVars, closeVars, partVars, holdOps, schedBusySpun,
                         epClosed, readPC, readSnapshottedUnderMu, readDeadlineSet, readDeadline, readSnapDeadlineSet, readSnapDeadline, deadlineCount,
                         sendsCount, partitionedCount, deliveredCount
                    >>

SchedulerLockAndStep ==
    /\ netMu = "free"
    /\ schedPC = "runnable"
    /\ IF netClosed
       THEN /\ schedPC' = "exited"
            /\ wgCount' = wgCount - 1
            /\ schedTimerDue' = 0
            /\ schedWoken' = FALSE
            /\ schedWatchesClose' = FALSE
            /\ UNCHANGED <<inflight, epQueue, readWoken, queueDropped>>
       ELSE LET due == DueCount(inflight, now)
                rem == DropDue(inflight, now)
                effCap == IF DeliverEnforcesQueueCap THEN QueueCap ELSE (QueueCap + MaxSends + 1)
                canDeliver == ~epClosed
                avail == IF canDeliver /\ effCap > Len(epQueue) THEN effCap - Len(epQueue) ELSE 0
                enq == IF canDeliver THEN Min(due, avail) ELSE 0
                dropped == IF canDeliver THEN due - enq ELSE 0
            IN /\ inflight' = rem
               /\ epQueue' = epQueue \o RepeatOnes(enq)
               /\ queueDropped' = queueDropped + dropped
               /\ readWoken' = IF enq > 0 /\ DeliverNotifiesReadable /\ NotifyChanClosesBeforeReplace /\ readPC = "waiting" /\ readSnapshottedUnderMu
                               THEN TRUE
                               ELSE readWoken
               /\ wgCount' = wgCount
               /\ schedWoken' = FALSE
               /\ schedWatchesClose' = NetCloseAndSchedulerExitCleanly
               /\ IF Len(rem) = 0
                  THEN /\ schedPC' = "wait_idle"
                       /\ schedTimerDue' = 0
                  ELSE /\ schedPC' = "wait_timer"
                       /\ schedTimerDue' = Head(rem)
    /\ UNCHANGED <<
            clockVars, closeVars, partVars, holdVars,
            sawPositiveDelay, schedStarted, schedBusySpun,
            epClosed, readPC, readSnapshottedUnderMu, readDeadlineSet, readDeadline, readSnapDeadlineSet, readSnapDeadline, deadlineCount,
            sendsCount, partitionedCount, deliveredCount
       >>

SchedulerWakeFromSelect ==
    /\ \/ (schedPC = "wait_idle" /\ schedWoken)
       \/ (schedPC = "wait_timer" /\ (schedWoken \/ now >= schedTimerDue))
    /\ schedPC' = "runnable"
    /\ schedTimerDue' = 0
    /\ schedWoken' = FALSE
    /\ schedWatchesClose' = FALSE
    /\ UNCHANGED <<
            clockVars, closeVars, partVars, holdVars,
            inflight, sawPositiveDelay, schedStarted, wgCount, schedBusySpun,
            epVars, statVars
       >>

SchedulerCloseFromSelect ==
    /\ schedPC \in {"wait_idle", "wait_timer"}
    /\ netClosed
    /\ schedWatchesClose
    /\ schedPC' = "exited"
    /\ wgCount' = wgCount - 1
    /\ schedTimerDue' = 0
    /\ schedWoken' = FALSE
    /\ schedWatchesClose' = FALSE
    /\ UNCHANGED <<
            clockVars, closeVars, partVars, holdVars,
            inflight, sawPositiveDelay, schedStarted, schedBusySpun,
            epVars, statVars
       >>

SchedulerSpuriousSpin ==
    /\ schedPC \in {"wait_idle", "wait_timer"}
    /\ ~SchedulerSelectsWithoutDefaultSpin
    /\ ~schedBusySpun
    /\ schedBusySpun' = TRUE
    /\ UNCHANGED <<
            clockVars, closeVars, partVars, holdVars,
            inflight, sawPositiveDelay, schedStarted, wgCount, schedPC, schedTimerDue, schedWoken, schedWatchesClose,
            epVars, statVars
       >>

PacketReadFromStep ==
    /\ netMu = "free"
    /\ \/ (readPC = "idle" /\ ~epClosed /\ ~netClosed /\ ~(readDeadlineSet /\ now >= readDeadline))
       \/ (readPC = "waiting" /\ (readWoken \/ (readSnapDeadlineSet /\ now >= readSnapDeadline)))
    /\ IF epClosed \/ netClosed \/ (readDeadlineSet /\ now >= readDeadline)
       THEN /\ readPC' = "idle"
            /\ readWoken' = FALSE
            /\ readSnapshottedUnderMu' = FALSE
            /\ readSnapDeadlineSet' = FALSE
            /\ readSnapDeadline' = 0
            /\ UNCHANGED <<inflight, epQueue, queueDropped, deliveredCount>>
       ELSE LET due == IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN DueCount(inflight, now) ELSE 0
                rem == IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN DropDue(inflight, now) ELSE inflight
                effCap == IF DeliverEnforcesQueueCap THEN QueueCap ELSE (QueueCap + MaxSends + 1)
                avail == IF effCap > Len(epQueue) THEN effCap - Len(epQueue) ELSE 0
                enq == Min(due, avail)
                dropped == due - enq
                qAfterFlush == epQueue \o RepeatOnes(enq)
            IN /\ inflight' = rem
               /\ queueDropped' = queueDropped + dropped
               /\ IF Len(qAfterFlush) > 0
                  THEN /\ epQueue' = Tail(qAfterFlush)
                       /\ deliveredCount' = deliveredCount + 1
                       /\ readPC' = "idle"
                       /\ readWoken' = FALSE
                       /\ readSnapshottedUnderMu' = FALSE
                       /\ readSnapDeadlineSet' = FALSE
                       /\ readSnapDeadline' = 0
                  ELSE /\ epQueue' = qAfterFlush
                       /\ deliveredCount' = deliveredCount
                       /\ readPC' = "waiting"
                       /\ readWoken' = FALSE
                       /\ readSnapshottedUnderMu' = PacketReadFromSnapshotsUnderMuAndFlushesDue
                       /\ readSnapDeadlineSet' = readDeadlineSet
                       /\ readSnapDeadline' = IF readDeadlineSet THEN readDeadline ELSE 0
    /\ UNCHANGED <<
            clockVars, closeVars, partVars, holdVars,
            sawPositiveDelay, schedStarted, wgCount, schedPC, schedTimerDue, schedWoken, schedWatchesClose, schedBusySpun,
            epClosed, readDeadlineSet, readDeadline, deadlineCount,
            sendsCount, partitionedCount
       >>

PacketSetReadDeadline(delta) ==
    /\ delta \in {0, 1}
    /\ netMu = "free"
    /\ ~netClosed
    /\ ~epClosed
    /\ deadlineCount < MaxDeadlines
    /\ deadlineCount' = deadlineCount + 1
    /\ readDeadlineSet' = TRUE
    /\ readDeadline' = now + delta
    /\ readWoken' = IF NotifyChanClosesBeforeReplace /\ readPC = "waiting" /\ readSnapshottedUnderMu /\ PacketReadFromSnapshotsUnderMuAndFlushesDue
                    THEN TRUE
                    ELSE readWoken
    /\ UNCHANGED <<
            clockVars, closeVars, partVars, holdVars, schedVars,
            epQueue, epClosed, readPC, readSnapshottedUnderMu, readSnapDeadlineSet, readSnapDeadline,
            statVars
       >>

NetSetPartition ==
    /\ netMu = "free"
    /\ ~netClosed
    /\ ~partitioned
    /\ partOps < MaxPartOps
    /\ partitioned' = TRUE
    /\ partOps' = partOps + 1
    /\ UNCHANGED <<clockVars, closeVars, holdVars, schedVars, epVars, statVars>>

NetHealAll ==
    /\ netMu = "free"
    /\ ~netClosed
    /\ partitioned
    /\ partitioned' = FALSE
    /\ UNCHANGED <<clockVars, closeVars, partOps, holdVars, schedVars, epVars, statVars>>

PacketEndpointClose ==
    /\ AllowEndpointClose
    /\ netMu = "free"
    /\ ~netClosed
    /\ ~epClosed
    /\ epClosed' = TRUE
    /\ epQueue' = IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN << >> ELSE epQueue
    /\ readWoken' = IF readPC = "waiting" /\ readSnapshottedUnderMu /\ PacketReadFromSnapshotsUnderMuAndFlushesDue
                    THEN TRUE
                    ELSE readWoken
    /\ UNCHANGED <<
            clockVars, closeVars, partVars, holdVars, schedVars,
            readPC, readSnapshottedUnderMu, readDeadlineSet, readDeadline, readSnapDeadlineSet, readSnapDeadline, deadlineCount,
            statVars
       >>

NetCloseBegin ==
    /\ AllowNetClose
    /\ netMu = "free"
    /\ ~netClosed
    /\ closePC = "idle"
    /\ netClosed' = TRUE
    /\ closePC' = "wait_wg"
    /\ netMu' = IF NetCloseAndSchedulerExitCleanly THEN "free" ELSE "close_wg"
    /\ inflight' = IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN << >> ELSE inflight
    /\ linkHeld' = IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN FALSE ELSE linkHeld
    /\ held' = IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN << >> ELSE held
    /\ epClosed' = IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN TRUE ELSE epClosed
    /\ epQueue' = IF PacketReadFromSnapshotsUnderMuAndFlushesDue THEN << >> ELSE epQueue
    /\ readWoken' = IF readPC = "waiting" /\ readSnapshottedUnderMu /\ PacketReadFromSnapshotsUnderMuAndFlushesDue
                    THEN TRUE
                    ELSE readWoken
    /\ UNCHANGED <<
            now, partVars, holdOps,
            sawPositiveDelay, schedStarted, wgCount, schedPC, schedTimerDue, schedWoken, schedWatchesClose, schedBusySpun,
            readPC, readSnapshottedUnderMu, readDeadlineSet, readDeadline, readSnapDeadlineSet, readSnapDeadline, deadlineCount,
            statVars
       >>

NetCloseFinishWgWait ==
    /\ closePC = "wait_wg"
    /\ wgCount = 0
    /\ closePC' = "done"
    /\ netMu' = "free"
    /\ UNCHANGED <<now, netClosed, partVars, holdVars, schedVars, epVars, statVars>>

SchedulerDurablyBlocked ==
    /\ schedPC # "runnable"
    /\ (schedPC = "wait_idle" => (~schedWoken /\ ~(netClosed /\ schedWatchesClose)))
    /\ (schedPC = "wait_timer" => (~schedWoken /\ ~(netClosed /\ schedWatchesClose) /\ now < schedTimerDue))

ReaderDurablyBlocked ==
    readPC = "waiting" =>
        (~readWoken /\ ~(readSnapDeadlineSet /\ now >= readSnapDeadline))

HasPendingTimer ==
    \/ (schedPC = "wait_timer" /\ now < schedTimerDue)
    \/ (readPC = "waiting" /\ readSnapDeadlineSet /\ now < readSnapDeadline)
    \/ (readDeadlineSet /\ ~epClosed /\ ~netClosed /\ now < readDeadline)

AdvanceClock ==
    /\ netMu = "free"
    /\ ~(closePC = "wait_wg" /\ wgCount = 0)
    /\ SchedulerDurablyBlocked
    /\ ReaderDurablyBlocked
    /\ HasPendingTimer
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<netMu, closeVars, partVars, holdVars, schedVars, epVars, statVars>>

AllQuiescent ==
    /\ netMu = "free"
    /\ Len(inflight) = 0
    /\ readPC = "idle"
    /\ \/ (netClosed /\ closePC = "done" /\ wgCount = 0 /\ schedPC \in {"unstarted", "exited"} /\ Len(epQueue) = 0 /\ Len(held) = 0)
       \/ (~AllowNetClose /\ epClosed /\ closePC = "idle" /\ schedPC \in {"unstarted", "wait_idle"} /\ ~schedWoken)
       \/ (~AllowNetClose /\ ~AllowEndpointClose /\ closePC = "idle" /\ sendsCount = MaxSends /\ Len(epQueue) = 0 /\ schedPC \in {"unstarted", "wait_idle"} /\ ~schedWoken)

Done ==
    /\ AllQuiescent
    /\ UNCHANGED vars

StepPacketWriteTo == \E d \in Delays : PacketWriteTo(d)
StepPacketSetReadDeadline == \E d \in {0, 1} : PacketSetReadDeadline(d)

Next ==
    \/ StepPacketWriteTo
    \/ NetHold
    \/ NetRelease
    \/ SchedulerLockAndStep
    \/ SchedulerWakeFromSelect
    \/ SchedulerCloseFromSelect
    \/ PacketReadFromStep
    \/ StepPacketSetReadDeadline
    \/ NetSetPartition
    \/ NetHealAll
    \/ PacketEndpointClose
    \/ NetCloseBegin
    \/ NetCloseFinishWgWait
    \/ AdvanceClock
    \/ SchedulerSpuriousSpin
    \/ Done

\* Once Close starts, an already runnable scheduler must be scheduled, a
\* parked scheduler must observe close, and a released Wait must return.
\* A timer or wake may move a parked scheduler to runnable first. Neither
\* closing the network, releasing an active Hold, nor initiating a new read
\* is required: holds may stay active indefinitely. Time can advance only
\* when the scheduler and any active reader are blocked.
ResumeReader == readPC = "waiting" /\ PacketReadFromStep

SchedulerSpec ==
    /\ Init
    /\ [][Next]_vars
    /\ WF_vars(SchedulerLockAndStep)
    /\ WF_vars(SchedulerCloseFromSelect)
    /\ WF_vars(NetCloseFinishWgWait)
    /\ WF_vars(AdvanceClock)
    /\ WF_vars(SchedulerWakeFromSelect)
    /\ WF_vars(ResumeReader)

CloseEventuallyCompletes == (closePC = "wait_wg") ~> (closePC = "done")

\* Sends are bounded. Every delayed packet that enters the flight heap must
\* leave it. While open, every non-partitioned send is accounted for across
\* capacity drops, queued packets, delivered reads, and indefinitely held
\* packets. Closing the destination or network permits discarding packets.
PacketsEventuallySettle ==
    (Len(inflight) > 0) ~>
        (Len(inflight) = 0 /\
            (netClosed \/ epClosed \/
             sendsCount = partitionedCount + queueDropped + Len(epQueue) + deliveredCount + Len(held)))

\* A deadline may be in the future. Merely changing it can cause a read
\* to re-park. A read without data, deadline or close may wait forever.
ReaderEventuallyReturns ==
    (readPC = "waiting" /\ (Len(epQueue) > 0 \/ readDeadlineSet \/ epClosed \/ netClosed))
        ~> (readPC = "idle")

NoSchedulerCloseDeadlock ==
    /\ ~(closePC = "wait_wg" /\ netMu # "free" /\ wgCount > 0)
    /\ ~(closePC = "wait_wg" /\ wgCount > 0 /\ schedPC \in {"wait_idle", "wait_timer"} /\ ~schedWatchesClose)

NoSchedulerBusySpin ==
    ~schedBusySpun

LazySchedulerOnlyForDelayedPackets ==
    ~sawPositiveDelay => (~schedStarted /\ wgCount = 0 /\ schedPC = "unstarted")

NoMissedTimerPreemption ==
    (netMu = "free" /\ ~netClosed /\ Len(inflight) > 0) =>
        /\ schedStarted
        /\ (schedPC = "wait_idle" => schedWoken)
        /\ (schedPC = "wait_timer" =>
            (schedWoken \/ (schedTimerDue <= MinDeliverAt(inflight) /\ now <= MinDeliverAt(inflight))))

NoStrandedPacketOrReader ==
    /\ ((netMu = "free" /\ readPC = "waiting") =>
        /\ ((epClosed \/ netClosed \/ Len(epQueue) > 0) => readWoken)
        /\ ((readDeadlineSet /\ now >= readDeadline) =>
            (readWoken \/ (readSnapDeadlineSet /\ now >= readSnapDeadline))))
    /\ ((netClosed /\ closePC = "done") =>
        (wgCount = 0 /\ schedPC \in {"unstarted", "exited"} /\ Len(inflight) = 0 /\ Len(held) = 0 /\ Len(epQueue) = 0))

QueueBoundAndDeliveryAccounting ==
    /\ Len(epQueue) <= QueueCap
    /\ ((~netClosed /\ ~epClosed) =>
        sendsCount = partitionedCount + queueDropped + deliveredCount + Len(epQueue) + Len(inflight) + Len(held))
====
