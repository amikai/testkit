package verification

import (
	"bytes"
	"go/ast"
	"go/build"
	"go/format"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/amikai/antlion/internal/checkscope"
)

type edit struct{ before, after string }

type mutation struct {
	name, dir      string
	edits          []edit
	fact, property string
	extraFacts     []string
}

type astReject struct {
	name, dir string
	edits     []edit
	want      string
}

type fairnessControl struct {
	name, model, property, remove, witness string
}

type fizzbeeMutation struct {
	name     string
	dir      string
	edits    []edit
	property string
	wantAny  []string
}

var wire = []mutation{
	{"notify-close", "internal/core", []edit{{"close(*ch)", ""}}, "NotifyChanClosesBeforeReplace", "NoStrandedPacketOrReader", nil},
	{"notify-order", "internal/core", []edit{{"close(*ch)\n\t*ch = make(chan struct{})", "*ch = make(chan struct{})\n\tclose(*ch)"}}, "NotifyChanClosesBeforeReplace", "NoStrandedPacketOrReader", nil},
	{"half-lock-order", "internal/core", []edit{{"first.order > second.order", "false"}}, "LockHalvesOrdersByHalfOrder", "NoLockOrderCycle", nil},
	{"pipehalf-locks-net-mu", "internal/core", []edit{{"\t\th.discardReadLocked()\n\t\tclose(h.readClosedCh)", "\t\th.discardReadLocked()\n\t\th.tracker.fire()\n\t\tclose(h.readClosedCh)"}}, "PipeHalfNeverLocksNetMu", "NoLockOrderCycle", []string{"CloseTrackerFiresOutsideHalfMu"}},
	{"pipehalf-direct-net-mu-lock", "internal/core", []edit{{"\t\th.discardReadLocked()\n\t\tclose(h.readClosedCh)", "\t\th.discardReadLocked()\n\t\tvar n struct{ mu struct{ Lock func() } }\n\t\tn.mu.Lock()\n\t\tclose(h.readClosedCh)"}}, "PipeHalfNeverLocksNetMu", "NoLockOrderCycle", nil},
	{"busy-reader", "internal/core", []edit{{"if blocked {\n\t\t\treadable = nil", "if blocked {"}}, "BlockedWaitOmitsPeerCloseAndReadable", "NoSynctestBusySpin", nil},
	{"busy-writer", "internal/core", []edit{{"wake := h.writeWake\n\tpeerResetAt := h.peerResetAt\n\treadClosedCh := h.readClosedCh\n\tif h.revBlocked || h.readClosed {", "wake := h.writeWake\n\tpeerResetAt := h.peerResetAt\n\treadClosedCh := h.readClosedCh\n\tif h.blocked {"}}, "BlockedWaitOmitsPeerCloseAndReadable", "NoSynctestBusySpin", nil},
	{"inflight-close-spin", "internal/core", []edit{{`} else if len(h.inflight) == 0 {`, `} else if len(h.inflight) >= 0 {`}}, "InflightCloseOmitsPeerClose", "NoSynctestBusySpin", nil},
	{"partition-leak", "internal/core", []edit{{"!h.blocked && !h.revBlocked && h.readClosed", "!h.blocked && h.readClosed"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation", nil},
	{"reset-direction", "internal/core", []edit{{"!h.revBlocked && h.readReset", "!h.blocked && h.readReset"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation", nil},
	{"refusal-leak", "", []edit{{"if pd.closeErr != nil || pd.blocked || !match(pd) {", "if pd.closeErr != nil || !match(pd) {"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation", nil},
	{"pending-dial-wake", "", []edit{{"\t\tif wasBlocked != pd.blocked {\n\t\t\tcore.NotifyChan(&pd.blockWake)\n\t\t}", "\t\tif wasBlocked != pd.blocked {\n\t\t}"}}, "BlockWakesPendingDial", "NoStrandedWaiterAfterHealOrClose", nil},
	{"accept-wake", "", []edit{{"core.NotifyChan(&ln.acceptWake)", ""}}, "QueuedDialWakesAccept", "NoStrandedWaiterAfterHealOrClose", nil},
	{"ended-dial", "", []edit{{"func (n *Net) syncPendingDialsLocked() {\n\tfor _, pd := range n.blockedDials {\n\t\tif pd.ended() {\n\t\t\tcontinue\n\t\t}", "func (n *Net) syncPendingDialsLocked() {\n\tfor _, pd := range n.blockedDials {"}}, "AcceptSkipsEndedDials", "AcceptClaimsLiveDial", nil},
	{"orphaned-dial", "", []edit{{"n.syncPendingDialsLocked()", ""}}, "RulesReachOrphanedDials", "NoStrandedWaiterAfterHealOrClose", nil},
	{"context-under-lock", "", []edit{{"pd.blocked = false\n\t\t\tif chanClosed(ctxDone) {\n\t\t\t\treturn failDial(parentCtx, nil)\n\t\t\t}", "pd.blocked = false\n\t\t\tif parentCtx.Err() != nil {\n\t\t\t\treturn failDial(parentCtx, nil)\n\t\t\t}"}}, "ContextsCalledOutsideNetMu", "NoLockOrderCycle", nil},
	{"forgotten-eof", "internal/core", []edit{{"h.readErr = io.EOF", ""}}, "ObservedPeerSignalsStick", "ObservedSignalPersists", nil},
	{"one-sided-reset", "internal/core", []edit{{"\tif err := h.writeStateErrLocked(cancel, true); err != nil {\n\t\t\tisReset := h.writeErrIsReset\n\t\t\th.mu.Unlock()\n\t\t\tif isReset {\n\t\t\t\te.r.noteReadReset(err)\n\t\t\t}\n\t\t\treturn err", "\tif err := h.writeStateErrLocked(cancel, true); err != nil {\n\t\t\tisReset := h.writeErrIsReset\n\t\t\th.mu.Unlock()\n\t\t\tif isReset {\n\t\t\t}\n\t\t\treturn err"}}, "ResetCarriedToOtherHalf", "ObservedSignalPersists", nil},
	{"heal-reverse", "", []edit{{"\tsrvHadInflight := st.srvConn.setWriteBlocked(s2c, c2s)\n", "\tsrvHadInflight := false\n"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation", nil},
	{"rejoin-wake", "", []edit{{"Reason: \"rejoin\",\n\t}, nil)\n\thealResets := n.syncActiveStreamsLocked()\n\tcore.NotifyChan(&n.partWake)", "Reason: \"rejoin\",\n\t}, nil)\n\thealResets := n.syncActiveStreamsLocked()"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose", nil},
	{"heal-wake", "internal/core", []edit{{"if !fwd || !rev {\n\t\tNotifyChan(&w.readWake)", "if !fwd || !rev {"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose", nil},
	{"late-reset-wake", "internal/core", []edit{{"\t} else {\n\t\tNotifyChan(&h.writeWake)\n\t}", "\t} else {\n\t}"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose", nil},
	{"late-reset-write-wake", "internal/core", []edit{{"NotifyChan(&h.readWake)\n\treturn false", "return false"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose", nil},
	{"close-write-discards-open-reader", "internal/core", []edit{{"if h.readClosed {\n\t\t\th.discardReadLocked()\n\t\t}", "h.discardReadLocked()"}}, "HalfClosePreservesAndResetDiscards", "HalfCloseAndResetSemantics", nil},
	{"reset-buffer", "internal/core", []edit{{"h.writeReset = true\n\th.readerResetErr = err\n\th.buf = bytes.Buffer{}", "h.writeReset = true\n\th.readerResetErr = err"}}, "HalfClosePreservesAndResetDiscards", "HalfCloseAndResetSemantics", nil},
	{"inflight-early-eof", "internal/core", []edit{{"if len(h.inflight) > 0 {\n\t\t\t\tif !h.inflight[0].pendingBlock {\n\t\t\t\t\tnextDeliver = h.inflight[0].deliverAt\n\t\t\t\t}", "if false && len(h.inflight) > 0 {\n\t\t\t\tif !h.inflight[0].pendingBlock {\n\t\t\t\t\tnextDeliver = h.inflight[0].deliverAt\n\t\t\t\t}"}}, "InflightPreservedBeforeEOF", "HalfCloseAndResetSemantics", nil},
	{"inflight-close-read-leak", "internal/core", []edit{{"ch.discarded += len(ch.data)", ""}}, "InflightDeadBytesAccountedOnClose", "HalfCloseAndResetSemantics", nil},
	{"inflight-reverse-close-leak", "internal/core", []edit{{"(h.blocked || h.revBlocked) && !h.writeClosed", "h.blocked && !h.writeClosed"}}, "InflightDeadBytesAccountedOnClose", "HalfCloseAndResetSemantics", nil},
	{"inflight-hidden-write-leak", "internal/core", []edit{{"ch.discarded = len(data)", "ch.discarded = 0"}}, "InflightDeadBytesAccountedOnClose", "HalfCloseAndResetSemantics", nil},
	{"inflight-hidden-flush-leak", "internal/core", []edit{{"h.deadBytes += ch.discarded", ""}}, "InflightDeadBytesAccountedOnClose", "HalfCloseAndResetSemantics", nil},
	{"reset-after-close", "internal/core", []edit{{"e.closeLocalChannelsLocked()\n\n\tif !e.r.readClosed || !e.w.writeClosed {\n\t\tif afterInflight && !e.w.readClosed && len(e.w.inflight) > 0 {", "e.closeLocalChannelsLocked()\n\n\tif true {\n\t\tif afterInflight && !e.w.readClosed && len(e.w.inflight) > 0 {"}}, "ResetAfterCloseIsNoOp", "HalfCloseAndResetSemantics", nil},
	{"linger-reset-after-close", "", []edit{{"if !snap.Read.Closed || !snap.Write.Closed {", "_ = snap\n\t\tif true {"}}, "ResetAfterCloseIsNoOp", "HalfCloseAndResetSemantics", nil},
	{"core-write-no-reserve", "internal/core", []edit{{"h.reservedBytes += reserved", ""}}, "CoreWriteTwoPhaseReserved", "HalfCloseAndResetSemantics", nil},
	{"core-write-over-reserve", "internal/core", []edit{{"reserved = min(wantLen, avail)", "reserved = min(wantLen, h.bufMax)"}}, "CoreWriteTwoPhaseReserved", "HalfCloseAndResetSemantics", nil},
	{"core-write-counts-unblocked-inflight", "internal/core", []edit{{"used := h.buf.Len() + h.deadBytes + h.reservedBytes", "used := h.buf.Len() + h.inflightBytes + h.deadBytes + h.reservedBytes"}}, "CoreWriteTwoPhaseReserved", "HalfCloseAndResetSemantics", nil},
	{"core-write-ignores-blocked-inflight", "internal/core", []edit{{"if h.blocked {\n\t\tused += h.inflightBytes\n\t}", "if h.blocked {\n\t}"}}, "CoreWriteTwoPhaseReserved", "HalfCloseAndResetSemantics", nil},
	{"core-write-flush-after-used", "internal/core", []edit{{"if !h.blocked && (h.bufMax != math.MaxInt || h.readClosed) && len(h.inflight) > 0 {\n\t\t\t_ = h.flushDueLocked(time.Now())\n\t\t}\n\t\tused := h.backpressureUsedLocked()", "used := h.backpressureUsedLocked()\n\t\tif !h.blocked && (h.bufMax != math.MaxInt || h.readClosed) && len(h.inflight) > 0 {\n\t\t\t_ = h.flushDueLocked(time.Now())\n\t\t}"}}, "CoreWriteTwoPhaseReserved", "HalfCloseAndResetSemantics", nil},
	{"core-blocking-no-freeze", "internal/core", []edit{{"w.freezeInflightLocked(time.Now())", ""}}, "CoreBlockingFreezeAndRebase", "HalfCloseAndResetSemantics", nil},
	{"core-abort-local-no-discard", "internal/core", []edit{{"e.w.inflight = nil", ""}}, "CoreAbortLocalKeepsPeerOpen", "HalfCloseAndResetSemantics", nil},
	{"core-read-cancel-after-ready", "internal/core", []edit{{"if chanClosed(cancel) {\n\t\treturn ErrCanceled\n\t}\n\tif !h.readDeadline.IsZero()", "if false && chanClosed(cancel) {\n\t\treturn ErrCanceled\n\t}\n\tif !h.readDeadline.IsZero()"}}, "CoreReadChecksCancelBeforeReady", "GateCancelPriorityOverReady", nil},
	{"port-leak", "", []edit{{"delete(n.streams, srvConn)\n\tn.releaseClientPortLocked(hostAddrPort{host: cliHost, ap: cliAP}, seq)", "delete(n.streams, srvConn)"}}, "StreamTeardownUnregistersFromNet", "StreamRegistryCleanOnTeardown", nil},
	{"close-under-lock", "", []edit{{"clear(n.maxDeliv)\n\tn.sched.CloseLocked()\n\tn.mu.Unlock()\n\n\tfor _, st := range streams {\n\t\t_ = st.srvConn.Close()\n\t\t_ = st.cliConn.Close()\n\t}\n\tn.sched.Wait()", "clear(n.maxDeliv)\n\tn.sched.CloseLocked()\n\tn.sched.Wait()\n\tn.mu.Unlock()\n\n\tfor _, st := range streams {\n\t\t_ = st.srvConn.Close()\n\t\t_ = st.cliConn.Close()\n\t}"}}, "NetCloseAndSchedulerExitCleanly", "NoSchedulerCloseDeadlock", nil},
	{"scheduler-spin", "internal/core", []edit{{"case <-wake:\n\t\t\t\tcontinue", "default:\n\t\t\t\tcontinue\n\t\t\tcase <-wake:\n\t\t\t\tcontinue"}}, "SchedulerSelectsWithoutDefaultSpin", "NoSchedulerBusySpin", nil},
	{"lazy-start", "", []edit{{"flAborts := n.flushDueLocked(now)\n\t*aborts = append(*aborts, flAborts...)\n\tn.sched.EnsureStartedLocked(n.events.Len() > 0, preempted)", "n.sched.EnsureStartedLocked(n.events.Len() > 0, preempted)"}}, "SchedulerFlushesBeforeLazyStart", "LazySchedulerOnlyForDelayedPackets", nil},
	{"timer-wake", "internal/core", []edit{{"if preempted {\n\t\tNotifyChan(&s.wake)\n\t}", "if preempted {\n\t}"}}, "SchedulerWakesOnEmptyOrEarlierHead", "NoMissedTimerPreemption", nil},
	{"reader-wake", "", []edit{{"core.NotifyChan(&ep.readable)", ""}}, "DeliverNotifiesReadable", "NoStrandedPacketOrReader", nil},
	{"queue-cap", "internal/core", []edit{{"q.count >= capLimit", "q.count > capLimit"}}, "DeliverEnforcesQueueCap", "QueueBoundAndDeliveryAccounting", nil},
	{"release-lazy-start", "", []edit{{"aborts := n.flushDueLocked(now)\n\tn.sched.EnsureStartedLocked(n.events.Len() > 0, preemptedAny)", "var aborts []*StreamConn\n\tn.sched.EnsureStartedLocked(n.events.Len() > 0, preemptedAny)"}}, "ReleaseFlushesBeforeLazyStart", "LazySchedulerOnlyForDelayedPackets", nil},
	{"release-timer-wake", "", []edit{{"if preempted {\n\t\t\tpreemptedAny = true\n\t\t}", "_ = preempted"}}, "ReleaseWakesOnEmptyOrEarlierHead", "NoMissedTimerPreemption", nil},
	{"release-all-retained", "", []edit{{"toRelease := n.held\n\tn.held = nil", "toRelease := n.held"}}, "ReleaseDrainsHeldPackets", "QueueBoundAndDeliveryAccounting", nil},
	{"release-retained", "", []edit{{"n.held = kept", ""}}, "ReleaseDrainsHeldPackets", "QueueBoundAndDeliveryAccounting", nil},
	{"release-all-empty", "", []edit{{"toRelease := n.held\n", "toRelease := n.held[:0]\n"}}, "ReleaseForwardsHeldPackets", "QueueBoundAndDeliveryAccounting", nil},
	{"release-empty", "", []edit{{"toRelease = append(toRelease, hp)", "toRelease = append(toRelease, hp)[:0]"}}, "ReleaseForwardsHeldPackets", "QueueBoundAndDeliveryAccounting", nil},
	{"release-partition-drop", "", []edit{{"n.pktStats.Partitioned++\n\t\t\tn.recordTraceLocked(TraceEvent{\n\t\t\t\tAt:     now,\n\t\t\t\tKind:   TracePacketPartitioned,\n\t\t\t\tFrom:   hp.link.from,\n\t\t\t\tTo:     hp.link.to,\n\t\t\t\tReason: \"partition\",\n\t\t\t}, hp.data)\n\t\t\tcontinue", "continue"}}, "HoldReleaseConservesAccounting", "QueueBoundAndDeliveryAccounting", nil},
	{"close-once-no-close", "", []edit{{"\tdefer close(done)\n\tc.err = fn()", "\tc.err = fn()"}}, "CloseOnceClosesDoneAndCachesErr", "NoStrandedTeardownWaiter", nil},
	{"close-once-no-cache", "", []edit{{"c.err = fn()\n\treturn c.err", "return fn()"}}, "CloseOnceClosesDoneAndCachesErr", "NoStrandedTeardownWaiter", nil},
	{"teardown-no-inflight-wait", "", []edit{{"if wait := f.closeInFlight; wait != nil {\n\t\t\tf.closeMu.Unlock()\n\t\t\t<-wait\n\t\t\tcontinue\n\t\t}", ""}}, "TeardownSerializesInFlightAndCachesResult", "NoDoubleUnderlyingTeardown", nil},
	{"teardown-no-cache", "", []edit{{"if f.closedUnderlying {\n\t\t\terr := f.closeErr\n\t\t\tf.closeMu.Unlock()\n\t\t\treturn true, err\n\t\t}", ""}}, "TeardownSerializesInFlightAndCachesResult", "NoDoubleUnderlyingTeardown", nil},
	{"run-teardown-no-close-inflight", "", []edit{{"f.closeInFlight = nil\n\t\tclose(inFlight)", "f.closeInFlight = nil"}}, "RunTeardownDefersClearAndCloseInFlight", "NoStrandedTeardownWaiter", nil},
	{"run-teardown-cache-unconditional", "", []edit{{"if closed {\n\t\t\tf.closedUnderlying = true\n\t\t\tf.closeErr = err\n\t\t}", "f.closedUnderlying = true\n\t\tf.closeErr = err"}}, "RunTeardownDefersClearAndCloseInFlight", "NoStrandedTeardownWaiter", nil},
	{"reset-unsupported-closes-gate", "", []edit{{"closed, err := f.teardownUnderlying(true, false)\n\tif !closed {\n\t\treturn err\n\t}", "_, err := f.teardownUnderlying(true, false)"}}, "ResetUnsupportedLeavesFaultConnOpen", "TeardownResultMonotonicAndExact", nil},
	{"reset-unsupported-fallback-close", "", []edit{{"if !allowFallback {\n\t\t\treturn false, err\n\t\t}", ""}}, "ResetUnsupportedLeavesFaultConnOpen", "TeardownResultMonotonicAndExact", nil},
	{"reset-linger-unsupported-closes", "", []edit{{"if errors.Is(err, errors.ErrUnsupported) {\n\t\t\t\t\treturn true, err\n\t\t\t\t}", ""}}, "ResetUnsupportedLeavesFaultConnOpen", "TeardownResultMonotonicAndExact", nil},
	{"reset-close-unsupported-conflated", "", []edit{{"return false, c.Close()", "return true, c.Close()"}}, "ResetUnsupportedLeavesFaultConnOpen", "TeardownResultMonotonicAndExact", nil},
	{"accept-reverse-order", "", []edit{{"claimed = l.pending[0]\n\t\t\tl.pending = slices.Delete(l.pending, 0, 1)", "claimed = l.pending[len(l.pending)-1]\n\t\t\tl.pending = l.pending[:len(l.pending)-1]"}}, "AcceptIteratesPendingInFIFOOrder", "PendingFIFOAndNoHOLBlocking", nil},
	{"d14-backlog-no-cap", "", []edit{{"if len(ln.pending)+ln.handshaking >= ln.backlog {", "if false && len(ln.pending)+ln.handshaking >= ln.backlog {"}}, "D14BoundedBacklogAndHandshakeOrder", "PendingFIFOAndNoHOLBlocking", nil},
	{"unregister-keeps-blocked-ln", "", []edit{{"if !pd.blocked && pd.closeErr == nil {\n\t\t\t\tpd.closeErr = syscall.ECONNREFUSED\n\t\t\t\tcore.NotifyChan(&pd.blockWake)\n\t\t\t}\n\t\t\tpd.ln = nil", "if !pd.blocked && pd.closeErr == nil {\n\t\t\t\tpd.closeErr = syscall.ECONNREFUSED\n\t\t\t\tcore.NotifyChan(&pd.blockWake)\n\t\t\t}"}}, "UnregisterClearsBlockedDialListenerAndRetainsRefused", "MultiDialBlockedTimeoutAccounting", nil},
	{"blocked-timeout-no-record", "", []edit{
		{"\t\tif pd.blocked && chanClosed(blockedDone) {\n\t\t\tn.releaseClientPortLocked(cliKey, portTag)\n\t\t\tn.mu.Unlock()\n\t\t\tif errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {\n\t\t\t\tn.mu.Lock()\n\t\t\t\tn.recordTCPBlockedTimeoutLocked(pd)\n\t\t\t\tn.mu.Unlock()\n\t\t\t}", "\t\tif pd.blocked && chanClosed(blockedDone) {\n\t\t\tn.releaseClientPortLocked(cliKey, portTag)\n\t\t\tn.mu.Unlock()\n\t\t\tif errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {\n\t\t\t\tn.mu.Lock()\n\t\t\t\tn.mu.Unlock()\n\t\t\t}"},
		{"\t\tpd.blockedByPart = part\n\t\tif chanClosed(blockedDone) {\n\t\t\tn.releaseClientPortLocked(cliKey, portTag)\n\t\t\tn.mu.Unlock()\n\t\t\tif errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {\n\t\t\t\tn.mu.Lock()\n\t\t\t\tn.recordTCPBlockedTimeoutLocked(pd)\n\t\t\t\tn.mu.Unlock()\n\t\t\t}", "\t\tpd.blockedByPart = part\n\t\tif chanClosed(blockedDone) {\n\t\t\tn.releaseClientPortLocked(cliKey, portTag)\n\t\t\tn.mu.Unlock()\n\t\t\tif errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {\n\t\t\t\tn.mu.Lock()\n\t\t\t\tn.mu.Unlock()\n\t\t\t}"},
		{"\t\t\tif blockedTimeout {\n\t\t\t\tn.releaseClientPortLocked(cliKey, portTag)\n\t\t\t\tn.mu.Unlock()\n\t\t\t\tif errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {\n\t\t\t\t\tn.mu.Lock()\n\t\t\t\t\tn.recordTCPBlockedTimeoutLocked(pd)\n\t\t\t\t\tn.mu.Unlock()\n\t\t\t\t}", "\t\t\tif blockedTimeout {\n\t\t\t\tn.releaseClientPortLocked(cliKey, portTag)\n\t\t\t\tn.mu.Unlock()\n\t\t\t\tif errors.Is(ctx.Err(), context.DeadlineExceeded) && !errors.Is(parentCtx.Err(), context.Canceled) {\n\t\t\t\t\tn.mu.Lock()\n\t\t\t\t\tn.mu.Unlock()\n\t\t\t\t}"},
	}, "BlockedTimeoutAttributesNetAndListener", "MultiDialBlockedTimeoutAccounting", nil},
	{"blocked-timeout-swap-held", "", []edit{{"n.streamStats.Held++", "n.streamStats.Partitioned++"}}, "BlockedTimeoutAttributesNetAndListener", "MultiDialBlockedTimeoutAccounting", nil},
	{"blocked-timeout-no-listener-stats", "", []edit{{"pd.ln.stats.Held++", ""}}, "BlockedTimeoutAttributesNetAndListener", "MultiDialBlockedTimeoutAccounting", nil},
	{"resolve-no-drain-done", "", []edit{{"defer func() {\n\t\tif !stop() {\n\t\t\t<-done\n\t\t}\n\t}()", "defer stop()"}}, "ResolveCancelsOnNetCloseAndDrainsAfterFunc", "ResolveCancellationAndNoLeak", nil},
	{"resolve-no-post-close-check", "", []edit{{"if closed {\n\t\treturn nil, net.ErrClosed\n\t}\n\treturn filterTargets(ips), nil", "_ = closed\n\treturn filterTargets(ips), nil"}}, "ResolveCancelsOnNetCloseAndDrainsAfterFunc", "ResolveCancellationAndNoLeak", nil},
	{"net-close-no-cancel", "", []edit{{"close(n.closedCh)\n\tn.closeCancel()", "close(n.closedCh)"}}, "ResolveCancelsOnNetCloseAndDrainsAfterFunc", "ResolveCancellationAndNoLeak", nil},
	{"refuse-skips-blocked-dials", "", []edit{{"n.blockedDials.refuseLocked(match)", "_ = match"}}, "RefuseClearsUnblockedDialsUnderLock", "RefusedUnblockedDialNeverSucceeds", nil},
	{"refuse-split-lock", "", []edit{{"for _, sel := range sels {\n\t\tn.refused[sel] = true\n\t}\n\tn.refusePendingDialsLocked()", "for _, sel := range sels {\n\t\tn.refused[sel] = true\n\t}\n\tn.mu.Unlock()\n\tn.mu.Lock()\n\tn.refusePendingDialsLocked()"}}, "RefuseClearsUnblockedDialsUnderLock", "RefusedUnblockedDialNeverSucceeds", nil},
	{"d15-crash-no-refuse", "", []edit{{"n.blockedDials.refuseLocked(func(pd *pendingTCPDial) bool {\n\t\treturn pd.srvHost == hid\n\t})", ""}}, "D15HostCrashAndPauseSemantics", "RefusedUnblockedDialNeverSucceeds", nil},
	{"handshake-skip-delay", "", []edit{{"delay := max(c2sCfg.HandshakeDelay, s2cCfg.HandshakeDelay)\n\tif delay > 0 {", "delay := max(c2sCfg.HandshakeDelay, s2cCfg.HandshakeDelay)\n\tif false && delay > 0 {"}}, "HandshakeWaitsOutsideNetMuAndRespectsBlockers", "HandshakeRespectsTimerAndBlockers", nil},
	{"handshake-watch-closed-ln-while-blocked", "", []edit{{"if !pd.blocked && pd.ln != nil {\n\t\t\tlnClosed = pd.ln.closedCh\n\t\t}", "if pd.ln != nil {\n\t\t\tlnClosed = pd.ln.closedCh\n\t\t}"}}, "HandshakeBlockedIgnoresClosedListener", "HandshakeRespectsTimerAndBlockers", nil},
	{"on-packet-under-lock", "", []edit{{"n.pktSeq[lk]++\n\tlinkSeq := n.pktSeq[lk]\n\tn.mu.Unlock()", "n.pktSeq[lk]++\n\tlinkSeq := n.pktSeq[lk]"}}, "OnPacketHookCalledOutsideNetMu", "OnPacketHookOutsideNetMu", nil},
	{"on-accept-under-lock", "", []edit{{"hooks := l.net.snapshotConnHooksLocked(l)\n\t\t\tl.net.mu.Unlock()", "hooks := l.net.snapshotConnHooksLocked(l)"}}, "OnAcceptHookCalledOutsideNetMu", "OnAcceptHookOutsideNetMu", nil},
	{"on-accept-close-skips-srv-conn", "", []edit{{"\tfor _, st := range streams {\n\t\t_ = st.srvConn.Close()\n\t\t_ = st.cliConn.Close()\n\t}", "\tfor _, st := range streams {\n\t\t_ = st.cliConn.Close()\n\t}"}}, "NetCloseClosesAcceptedStream", "OnAcceptHookOutsideNetMu", nil},
	{"gate-locks-net-mu", "internal/streamctl", []edit{{"func (g *Gate) ReleaseDir(isRead bool) {\n\tg.mu.Lock()", "func (g *Gate) ReleaseDir(isRead bool) {\n\tvar net struct{ mu struct{ Lock func() } }\n\tnet.mu.Lock()\n\tg.mu.Lock()"}}, "GateNeverLocksNetMu", "GateNoLockInversion", nil},
	{"gate-pre-transfer-under-mu", "internal/streamctl", []edit{{"fn := g.preTransfer\n\tg.mu.Unlock()\n\treturn fn", "fn := g.preTransfer\n\tdefer g.mu.Unlock()\n\treturn fn"}}, "GatePreTransferOutsideMu", "GateNoLockInversion", nil},
	{"gate-lifecycle-under-mu", "internal/streamctl", []edit{{"\t\tonClosed = g.onClosed\n\t}\n\tg.mu.Unlock()\n\tif onClosed != nil {\n\t\tonClosed()\n\t}", "\t\tonClosed = g.onClosed\n\t}\n\tif onClosed != nil {\n\t\tonClosed()\n\t}\n\tg.mu.Unlock()"}}, "GateLifecycleHooksOutsideMu", "GateNoLockInversion", nil},
	{"gate-ctrl-no-notify", "internal/streamctl", []edit{{"\tif d.dropToken == token {\n\t\td.clearDropLocked()\n\t\tnotifyChan(&d.cancelCh)", "\tif d.dropToken == token {\n\t\td.clearDropLocked()"}}, "GateCtrlNotifiesCancelAndWake", "GateNoStrandedWaiter", nil},
	{"gate-acquire-no-busy", "internal/streamctl", []edit{{"\t\tif !d.busy {\n\t\t\td.busy = true", "\t\tif !d.busy {"}}, "GateAcquireSerializesAndReleases", "GateNoStrandedWaiter", nil},
	{"gate-aborted-spin", "internal/streamctl", []edit{{"if base.Gate == GateAborted {", "if false && base.Gate == GateAborted {"}}, "GateAbortedReturnsWithoutSpin", "GateClosedMonotonic", nil},
	{"gate-base-wake-drop", "internal/streamctl", []edit{{"BaseWake:    base.Wake,", "BaseWake:    nil,"}}, "GateBaseWakeOnStall", "GateNoStrandedWaiter", nil},
	{"gate-clear-drop-after-unlock", "internal/streamctl", []edit{{
		"\t\tif tok := d.releaseDropToken; tok != 0 {\n\t\t\td.releaseDropToken = 0\n\t\t\tif d.dropToken == tok {\n\t\t\t\td.clearDropLocked()\n\t\t\t\tnotifyChan(&d.cancelCh)\n\t\t\t\tnotifyChan(&d.wake)\n\t\t\t}\n\t\t}\n\t\td.busy = false\n\t\tnotifyChan(&d.free)\n\t}\n\tg.mu.Unlock()",
		"\t\ttok := d.releaseDropToken\n\t\td.releaseDropToken = 0\n\t\td.busy = false\n\t\tnotifyChan(&d.free)\n\t\tg.mu.Unlock()\n\t\tg.ClearDropIfToken(isRead, tok)\n\t\treturn\n\t}\n\tg.mu.Unlock()",
	}}, "GateClearDropOnReleaseAtomic", "GateDirExclusive", nil},
}

var wireRejects = []astReject{
	{"wait-arm", "internal/core", []edit{{"case <-ch4:", ""}}, "waitDeadline helpers must block on all wake channels and timerC"},
	{"release-rule", "", []edit{{"delete(n.holds, lk)", ""}}, "Release and ReleaseAll must remove covered hold rules before collecting packets"},
	{"release-all-rules", "", []edit{{"clear(n.holds)\n\ttoRelease := n.held", "toRelease := n.held"}}, "Release and ReleaseAll must remove covered hold rules before collecting packets"},
	{"deliver-closed", "", []edit{{"if ep == nil || ep.closed {", "if ep == nil {"}}, "extract Go AST facts: deliverLocked must reject missing or closed endpoints before enqueue"},
	{"stall-no-closed-snapshot", "", []edit{{"dl, localWake := f.deadlineLocked(isRead)\n\tclosedCh := snap.ClosedCh", "dl, localWake := f.deadlineLocked(isRead)\n\tclosedCh := (chan struct{})(nil)"}}, "extract Go AST facts: wiretest.FaultConn.waitStallUnlock must snapshot deadline and close channels under f.mu before waitDeadline"},
	{"fail-no-gate-delegate", "", []edit{{"f.gate.Fail(true, err)", ""}}, "extract Go AST facts: wiretest.FaultConn Fail/Stall/DropNext must delegate to streamctl.Gate"},
	{"drop-reset-flag-missing", "", []edit{{"f.disconnectReset = true\n\t\tuseReset = true", "useReset = true"}}, "extract Go AST facts: wiretest.FaultConn.disconnectDropLocked must call gate.MarkDisconnected and set disconnectReset/useReset for DropReset"},
	{"packet-close-no-gate-mark", "", []edit{{"\tf.gate.MarkClosed()\n\tf.hasPending = false", "\tf.hasPending = false"}}, "extract Go AST facts: wiretest.FaultPacketConn.Close must mark gate closed before closeUnderlying"},
	{"on-packet-no-recheck-close", "", []edit{{"\tif e.closed || n.closed {\n\t\treturn e.opErr(\"write\", udpAddrFromAddrPort(tgt.ap), net.ErrClosed)\n\t}\n", ""}}, "extract Go AST facts: sendToOneTarget must invoke PostFanout outside Net.mu and re-check close, deadline, and partition"},
	{"on-packet-no-recheck-partition", "", []edit{{"\tif n.isBlockedByPartOrPauseLocked(e.host, tgt.host, srcAP, tgt.ap) {\n\t\tn.pktStats.Partitioned++\n\t\tn.recordTraceLocked(TraceEvent{\n\t\t\tAt:     now,\n\t\t\tKind:   TracePacketPartitioned,\n\t\t\tFrom:   srcAP,\n\t\t\tTo:     tgt.ap,\n\t\t\tReason: \"partition\",\n\t\t}, origData)\n\t\treturn nil\n\t}\n", ""}}, "extract Go AST facts: sendToOneTarget must invoke PostFanout outside Net.mu and re-check close, deadline, and partition"},
	{"on-accept-early-accepted", "", []edit{
		{"\t\t\thooks := l.net.snapshotConnHooksLocked(l)", "\t\t\tif st != nil {\n\t\t\t\tst.accepted = true\n\t\t\t}\n\t\t\thooks := l.net.snapshotConnHooksLocked(l)"},
		{"\t\t\tif st != nil {\n\t\t\t\tst.accepted = true\n\t\t\t}\n\t\t\tl.net.streamStats.Accepted++", "\t\t\tl.net.streamStats.Accepted++"},
	}, "extract Go AST facts: StreamListener.Accept must run OnAccept outside Net.mu and set st.accepted after"},
	{"on-accept-no-close-clear", "", []edit{{"\tn.connHooks = nil\n", ""}}, "extract Go AST facts: Net.Close must clear n.connHooks under Net.mu"},
}

const ctxGuard = "if se.ctx.Err() != nil {\n\t\ts.mu.Unlock()\n\t\treturn sessionAborted\n\t}\n\trep, effect"
const lockPair = "se.wmu.Lock()\n\tdefer se.wmu.Unlock()\n\ts.mu.Lock()\n\t" + ctxGuard

var netconf = []mutation{
	{"timer-no-rollback", "", []edit{{"if s.confirmed == cc && !s.closed {\n\t\t\t\ts.rollbackConfirmedLocked()\n\t\t\t}", "if s.confirmed == cc && !s.closed {\n\t\t\t}"}}, "ConfirmTimerCallsRollback", "ConfirmedCommitEventuallyResolves", nil},
	{"timer-stale", "", []edit{{"s.confirmed == cc && !s.closed", "s.confirmed != nil && !s.closed"}}, "ConfirmTimerChecksIdentity", "TimeoutEffects", nil},
	{"inverted-locks", "", []edit{{lockPair, "s.mu.Lock()\n\tse.wmu.Lock()\n\tdefer se.wmu.Unlock()\n\t" + ctxGuard}}, "RespondLockOrder", "NoLockOrderCycle", nil},
	{"stale-lock", "", []edit{{"se.srv.releaseLocksLocked(se.id)", ""}}, "TeardownReleasesLocks", "NoDeadSessionHoldsLock", nil},
	{"dirty-lock", "", []edit{{"if ds == Candidate && s.candidate != nil {", "if false {"}}, "LockRejectsDirtyCandidate", "CandidateLockAndRollbackSafety", nil},
	{"foreign-confirm-lock", "", []edit{{"cc != nil && cc.sessionID != se.id", "cc != nil && cc.sessionID == se.id"}}, "LockRejectsForeignConfirmedCommit", "RunningLockExcludesForeignConfirmedCommit", nil},
	{"foreign-lock", "", []edit{{"held && owner != se.id", "held && owner == se.id"}}, "CommitChecksRunningAndCandidateLocks", "ForeignLockProtectsDatastore", []string{"CancelCommitChecksLocks"}},
	{"cancel-commit-unlocked", "", []edit{{"\tcase \"cancel-commit\":\n\t\tpersistID, hasPersistID, rerr := parseCancelCommitParams(p.params)\n\t\tif rerr != nil {\n\t\t\treturn errorReply(*rerr), effectNone\n\t\t}\n\t\tif rerr := se.notLockedByOtherLocked(Running); rerr != nil {\n\t\t\treturn errorReply(*rerr), effectNone\n\t\t}", "\tcase \"cancel-commit\":\n\t\tpersistID, hasPersistID, rerr := parseCancelCommitParams(p.params)\n\t\tif rerr != nil {\n\t\t\treturn errorReply(*rerr), effectNone\n\t\t}"}}, "CancelCommitChecksLocks", "ForeignLockProtectsDatastore", nil},
	{"copy-config-readable", "", []edit{{"\t\ttarget, rerr := se.writableLocked(targetRef, Running, Candidate, Startup)", "\t\ttarget, rerr := s.readableLocked(targetRef, \"target\")"}}, "CommitChecksRunningAndCandidateLocks", "ForeignLockProtectsDatastore", []string{"CancelCommitChecksLocks"}},
	{"edit-config-unchecked-err", "", []edit{{"target, rerr := se.writableLocked(targetRef, Running, Candidate)\n\tif rerr != nil {\n\t\treturn errorReply(*rerr)\n\t}", "target, _ := se.writableLocked(targetRef, Running, Candidate)"}}, "CommitChecksRunningAndCandidateLocks", "ForeignLockProtectsDatastore", []string{"CancelCommitChecksLocks"}},
	{"discard-changes-unlocked", "", []edit{{"\tcase \"discard-changes\":\n\t\tif rerr := se.notLockedByOtherLocked(Candidate); rerr != nil {\n\t\t\treturn errorReply(*rerr), effectNone\n\t\t}", "\tcase \"discard-changes\":"}}, "CommitChecksRunningAndCandidateLocks", "ForeignLockProtectsDatastore", []string{"CancelCommitChecksLocks"}},
	{"cancelled-rpc", "", []edit{{ctxGuard, "rep, effect"}}, "RespondChecksCtxUnderSrvMu", "RPCEffectAtomicity", nil},
	{"missing-record", "", []edit{{"s.rpcs = append(s.rpcs, rec)", ""}}, "RespondRecordsUnderSrvMu", "RPCEffectAtomicity", nil},
	{"notification-order", "", []edit{
		{lockPair, "s.mu.Lock()\n\t" + ctxGuard},
		{"se.writeLocked(rep.render(p.env))", "se.write(rep.render(p.env))"},
	}, "RespondLockOrder", "NotificationFramingOrder", nil},
	{"sync-mutex", "", []edit{
		{"wmu lock.ChanMutex", "wmu sync.Mutex"},
		{"wmu:       lock.NewChanMutex(),", ""},
	}, "WmuIsChannelMutex", "SynctestWmuDurableBlocking", nil},
	{"release-helper", "", []edit{{"if owner == id {", "if owner != id {"}}, "TeardownReleasesLocks", "NoDeadSessionHoldsLock", nil},
	{"no-rollback", "", []edit{{"se.srv.rollbackConfirmedLocked()", ""}}, "TeardownRollsBackConfirmed", "ConfirmedCommitSafety", nil},
	{"rollback-helper", "", []edit{{"s.confirmed = nil\n\ts.running = cc.rollbackRunning", "s.running = cc.rollbackRunning"}}, "TeardownRollsBackConfirmed", "ConfirmedCommitSafety", []string{"ConfirmTimerCallsRollback", "RollbackPreservesCandidate"}},
	{"rollback-candidate", "", []edit{{"s.running = cc.rollbackRunning", "s.running = cc.rollbackRunning\n\ts.candidate = nil"}}, "RollbackPreservesCandidate", "TimeoutEffects", nil},
}

var schedulerControls = []fairnessControl{
	{"close-fairness", "WiretestScheduler", "CloseEventuallyCompletes", `/\ WF_vars(NetCloseFinishWgWait)`, `closePC = "wait_wg"`},
	{"packet-fairness", "WiretestScheduler", "PacketsEventuallySettle", `/\ WF_vars(SchedulerWakeFromSelect)`, `schedPC = "wait_timer"`},
	{"reader-fairness", "WiretestScheduler", "ReaderEventuallyReturns", `/\ WF_vars(ResumeReader)`, `readPC = "waiting"`},
}

var faultTeardownControls = []fairnessControl{
	{"teardown-fairness", "WiretestFaultTeardown", "FaultTeardownEventuallyCompletes", `/\ \A c \in Callers : WF_vars(TeardownProgress(c))`, `tdPC =`},
}

var dialQueueControls = []fairnessControl{
	{"resolve-close-fairness", "WiretestDialQueue", "ResolveEventuallyExitsOnClose", `/\ WF_vars(AfterFuncComplete)`, `netClosed = TRUE`},
}

var gateControls = []fairnessControl{
	{"gate-fairness", "StreamctlGate", "GateAcquireEventuallyExits", `/\ \A c \in Callers : WF_vars(CallerProgress(c))`, `busy = TRUE`},
}

var wireModelByProperty = map[string]string{
	"NoLockOrderCycle":                   "WiretestSync",
	"NoSynctestBusySpin":                 "WiretestSync",
	"PartitionBlackholeIsolation":        "WiretestSync",
	"ObservedSignalPersists":             "WiretestSync",
	"AcceptClaimsLiveDial":               "WiretestSync",
	"OnAcceptHookOutsideNetMu":           "WiretestSync",
	"NoStrandedWaiterAfterHealOrClose":   "WiretestSync",
	"HalfCloseAndResetSemantics":         "WiretestSync",
	"StreamRegistryCleanOnTeardown":      "WiretestSync",
	"NoSchedulerCloseDeadlock":           "WiretestScheduler",
	"NoSchedulerBusySpin":                "WiretestScheduler",
	"LazySchedulerOnlyForDelayedPackets": "WiretestScheduler",
	"NoMissedTimerPreemption":            "WiretestScheduler",
	"NoStrandedPacketOrReader":           "WiretestScheduler",
	"QueueBoundAndDeliveryAccounting":    "WiretestScheduler",
	"OnPacketHookOutsideNetMu":           "WiretestScheduler",
	"NoDoubleUnderlyingTeardown":         "WiretestFaultTeardown",
	"NoStrandedTeardownWaiter":           "WiretestFaultTeardown",
	"TeardownResultMonotonicAndExact":    "WiretestFaultTeardown",
	"PendingFIFOAndNoHOLBlocking":        "WiretestDialQueue",
	"MultiDialBlockedTimeoutAccounting":  "WiretestDialQueue",
	"ResolveCancellationAndNoLeak":       "WiretestDialQueue",
	"RefusedUnblockedDialNeverSucceeds":  "WiretestDialQueue",
	"HandshakeRespectsTimerAndBlockers":  "WiretestDialQueue",
	"GateNoLockInversion":                "StreamctlGate",
	"GateDirExclusive":                   "StreamctlGate",
	"GateCancelPriorityOverReady":        "StreamctlGate",
	"GateClosedMonotonic":                "StreamctlGate",
	"GateNoStrandedWaiter":               "StreamctlGate",
}

var waitforControls = []fairnessControl{
	{"match-fairness", "WaitForNotification", "WaiterEventuallyReturnsOnMatch", `/\ WF_vars(WaiterWakeOnChan)`, `wPC = "select"`},
	{"abort-fairness", "WaitForNotification", "WaiterEventuallyReturnsOnAbort", `/\ WF_vars(WaiterWakeOnCtx)`, `ctxCanceled = TRUE`},
}

var exploreWatchdogControls = []fairnessControl{
	{"watchdog-stop-fairness", "ExploreWatchdog", "WatchdogStopTerminates", `/\ WF_vars(CoordWatchdogStopWake)`, `coordPC = "wd_waiting_idle"`},
}

var exploreModelByProperty = map[string]string{
	"ExactInFlightAccounting":       "ExploreWatchdog",
	"StaleGenNeverStallsNewIter":    "ExploreWatchdog",
	"StallVsFinishMutualExclusion":  "ExploreWatchdog",
	"NoDroppedStallOrUnsyncedPanic": "ExploreWatchdog",
	"HostStateRetirementMonotonic":  "ExploreWatchdog",
	"NoLockOrderCycle":              "ExploreWatchdog",
	"OnStallBoundedOrUnrecovered":   "ExploreWatchdog",
	"BareGoexitAlwaysFails":         "ExploreUnwind",
	"ContractPanicAlwaysPropagates": "ExploreUnwind",
	"CleanupsAlwaysDrain":           "ExploreUnwind",
	"FailureBeatsSkip":              "ExploreUnwind",
	"PanicNeverMaskedAsSkipped":     "ExploreUnwind",
	"PanicNeverDroppedByCleanup":    "ExploreUnwind",
}

var explore = []mutation{
	{"arm-no-in-flight", "", []edit{{"\tw.lastAdvance = now\n\tw.inFlight++\n\tw.timer = time.AfterFunc(", "\tw.lastAdvance = now\n\tw.timer = time.AfterFunc("}}, "ArmIncrementsGenAndInFlight", "ExactInFlightAccounting", nil},
	{"stop-timer-always-releases", "", []edit{{"\tif t.Stop() {\n\t\tw.releaseInFlightLocked()\n\t}", "\t_ = t.Stop()\n\tw.releaseInFlightLocked()"}}, "StopTimerReleasesOnlyOnStop", "ExactInFlightAccounting", nil},
	{"release-no-close-idle", "", []edit{{"\tif w.inFlight == 0 && w.idleCh != nil {\n\t\tclose(w.idleCh)\n\t\tw.idleCh = nil\n\t}", "\tif w.inFlight == 0 && w.idleCh != nil {\n\t\tw.idleCh = nil\n\t}"}}, "StopWaitsForInFlightZero", "ExactInFlightAccounting", nil},
	{"check-no-gen-guard", "", []edit{{"\tif w.gen != gen || !w.active || w.fired || w.iter != iter {", "\tif !w.active || w.fired || w.iter != iter {"}}, "CheckGuardsGenActiveFiredIter", "StaleGenNeverStallsNewIter", nil},
	{"mark-finished-unconditional", "", []edit{{"\tif s.stallCbDone == nil {\n\t\ts.finished = true\n\t}", "\ts.finished = true"}}, "MarkFinishedAndRecordStallMutEx", "StallVsFinishMutualExclusion", nil},
	{"execute-skip-post-select-stall", "", []edit{{"\t\tcbDone, stallFail := iter.stallCallbackDone()\n\t\tif cbDone == nil && notifiedCbDone != nil {\n\t\t\tcbDone = notifiedCbDone\n\t\t\tstallFail = notifiedFail\n\t\t}", "\t\tcbDone := notifiedCbDone\n\t\tstallFail := notifiedFail"}}, "ExecuteChecksStallAfterDone", "NoDroppedStallOrUnsyncedPanic", nil},
	{"grace-ignores-pending-cb", "", []edit{{"\t\t\tif !doneClosed || graceExpired {", "\t\t\tif !doneClosed {"}}, "GraceTimeoutMarksUnrecoveredWhenCbPending", "OnStallBoundedOrUnrecovered", nil},
	{"setenv-no-retired-check", "", []edit{{"\tx.iter.mu.Lock()\n\tretired := x.iter.hostRetired\n\tx.iter.mu.Unlock()\n\tif retired {\n\t\treturn\n\t}\n\n\tx.hostGuard.ensureParallelAllowedLocked()\n\tprev, had := os.LookupEnv(key)", "\tx.iter.mu.Lock()\n\t_ = x.iter.hostRetired\n\tx.iter.mu.Unlock()\n\n\tx.hostGuard.ensureParallelAllowedLocked()\n\tprev, had := os.LookupEnv(key)"}}, "HostStateChecksRetiredUnderGuardMu", "HostStateRetirementMonotonic", nil},
	{"watchdog-locks-iter-mu", "", []edit{{"\trunIdx := w.runIdx\n\tglobalHooks := w.globalOnStall\n\tw.mu.Unlock()\n\n\tdefer func() {\n\t\tw.mu.Lock()\n\t\tw.releaseInFlightLocked()\n\t\tw.mu.Unlock()\n\t}()\n\n\tbubbleTag := iter.currentBubbleTag()", "\trunIdx := w.runIdx\n\tglobalHooks := w.globalOnStall\n\tbubbleTag := iter.currentBubbleTag()\n\tw.mu.Unlock()\n\n\tdefer func() {\n\t\tw.mu.Lock()\n\t\tw.releaseInFlightLocked()\n\t\tw.mu.Unlock()\n\t}()"}}, "WatchdogMuIsLeafLock", "NoLockOrderCycle", nil},
	{"panic-after-cleanups", "", []edit{{"\t\t\t\tdefer func() {\n\t\t\t\t\tif r := recover(); r != nil {\n\t\t\t\t\t\trecordPanic(r)\n\t\t\t\t\t}\n\t\t\t\t}()\n\t\t\t\trunScenario(fn, x)", "\t\t\t\trunScenario(fn, x)"}}, "ScenarioPanicCapturedBeforeCleanups", "PanicNeverDroppedByCleanup", nil},
	{"bare-goexit-no-check", "", []edit{{"\t\t\t\tif !finished && !iter.failed.Load() && !iter.skipped.Load() {\n\t\t\t\t\titer.recordFailure(\n\t\t\t\t\t\tFailureAssertion,\n\t\t\t\t\t\t\"scenario exited via runtime.Goexit without calling Fail or Skip on *explore.T (did you call FailNow/Fatal/SkipNow on the outer *testing.T?)\",\n\t\t\t\t\t\t\"\",\n\t\t\t\t\t\t0,\n\t\t\t\t\t\t\"\",\n\t\t\t\t\t)\n\t\t\t\t}", "\t\t\t\t_ = finished"}}, "BareGoexitCheckedWhenNotFailedOrSkipped", "BareGoexitAlwaysFails", nil},
	{"watermark-panic-without-cas", "", []edit{{"\tif name == \"\" {\n\t\tmsg := \"explore: empty watermark name\"\n\t\tx.iter.contractPanic.CompareAndSwap(nil, &msg)\n\t\tpanic(apiContractPanic{msg: msg})\n\t}", "\tif name == \"\" {\n\t\tmsg := \"explore: empty watermark name\"\n\t\tpanic(apiContractPanic{msg: msg})\n\t}"}}, "ContractPanicStoredBeforePanic", "ContractPanicAlwaysPropagates", nil},
	{"collect-skip-beats-fail", "", []edit{{"\t\tskipped:         iter.skipped.Load() && !iter.failed.Load(),", "\t\tskipped:         iter.skipped.Load(),"}}, "CollectIterResultFailureBeatsSkip", "FailureBeatsSkip", nil},
	{"cleanups-no-defer-resume", "", []edit{{"func (s *iterState) runCleanups() {\n\tdefer func() {\n\t\ts.mu.Lock()\n\t\tmore := len(s.cleanups) > 0\n\t\ts.mu.Unlock()\n\t\tif more {\n\t\t\ts.runCleanups()\n\t\t}\n\t}()\n\tfor {", "func (s *iterState) runCleanups() {\n\tfor {"}}, "RunCleanupsResumesOnPanicOrGoexit", "CleanupsAlwaysDrain", nil},
}

var waitforPackages = []string{
	"dnstest", "modbustest", "netconftest", "ntptest", "radiustest",
	"restconftest", "smtptest", "snmptest", "sshtest", "syslogtest", "tacacstest",
}

var waitfor = []mutation{
	{"broadcast-no-close", "dnstest", []edit{{"\tif s.notify != nil {\n\t\tclose(s.notify)\n\t\ts.notify = make(chan struct{})\n\t}", "\tif s.notify != nil {\n\t\ts.notify = make(chan struct{})\n\t}"}}, "BroadcastClosesBeforeReplace", "NoLostWakeup", nil},
	{"broadcast-replace-before-close", "netconftest", []edit{{"\tif s.notify != nil {\n\t\tclose(s.notify)\n\t}\n\ts.notify = make(chan struct{})", "\ts.notify = make(chan struct{})\n\tif s.notify != nil {\n\t\tclose(s.notify)\n\t}"}}, "BroadcastClosesBeforeReplace", "NoLostWakeup", nil},
	{"record-no-broadcast-restconf", "restconftest", []edit{{"\t\t\tStatusCode:    ex.StatusCode,\n\t\t})\n\t\ts.broadcastLocked()", "\t\t\tStatusCode:    ex.StatusCode,\n\t\t})"}}, "RecordBroadcastsUnderMu", "NoLostWakeup", nil},
	{"record-no-broadcast-modbus", "modbustest", []edit{{"\t\tres := s.core.commit(prep)\n\t\ts.broadcastLocked()\n\t\ts.mu.Unlock()", "\t\tres := s.core.commit(prep)\n\t\ts.mu.Unlock()"}}, "RecordBroadcastsUnderMu", "NoLostWakeup", nil},
	{"record-no-broadcast-netconf", "netconftest", []edit{{"func (s *Server) recordLocked(rec RPC) {\n\ts.rpcs = append(s.rpcs, rec)\n\ts.broadcastLocked()\n}", "func (s *Server) recordLocked(rec RPC) {\n\ts.rpcs = append(s.rpcs, rec)\n}"}}, "RecordBroadcastsUnderMu", "NoLostWakeup", nil},
	{"reset-no-gen-smtp", "smtptest", []edit{{"\ts.msgs = nil\n\ts.gen++\n\ts.broadcastLocked()", "\ts.msgs = nil\n\ts.broadcastLocked()"}}, "ResetIncrementsGenAndBroadcasts", "ResetAllowsPostResetMatch", nil},
	{"reset-no-broadcast-syslog", "syslogtest", []edit{{"\ts.core.reset()\n\ts.broadcastLocked()\n\ts.mu.Unlock()", "\ts.core.reset()\n\ts.mu.Unlock()"}}, "ResetIncrementsGenAndBroadcasts", "ResetAllowsPostResetMatch", nil},
	{"close-no-broadcast-ntp", "ntptest", []edit{{"\tcancel, conn := s.cancel, s.PacketConn\n\ts.broadcastLocked()\n\ts.mu.Unlock()", "\tcancel, conn := s.cancel, s.PacketConn\n\ts.mu.Unlock()"}}, "CloseAndFailServeBroadcast", "NoLostWakeup", nil},
	{"failserve-no-broadcast-radius", "radiustest", []edit{{"\tif !s.closed && s.serveErr == nil {\n\t\ts.serveErr = err\n\t\ts.broadcastLocked()\n\t}", "\tif !s.closed && s.serveErr == nil {\n\t\ts.serveErr = err\n\t}"}}, "CloseAndFailServeBroadcast", "NoLostWakeup", nil},
	{"serve-inline-no-broadcast-ssh", "sshtest", []edit{{"\t\t\t\tif !closed && s.serveErr == nil {\n\t\t\t\t\ts.serveErr = err\n\t\t\t\t\ts.broadcastLocked()\n\t\t\t\t}", "\t\t\t\tif !closed && s.serveErr == nil {\n\t\t\t\t\ts.serveErr = err\n\t\t\t\t}"}}, "CloseAndFailServeBroadcast", "NoLostWakeup", nil},
	{"chan-snapshot-outside-mu-syslog", "syslogtest", []edit{{"\t\tclosed := s.closed\n\t\tserveErr := s.serveErr\n\t\tch := s.waitChanLocked()\n\t\ts.mu.Unlock()", "\t\tclosed := s.closed\n\t\tserveErr := s.serveErr\n\t\ts.mu.Unlock()\n\t\tch := s.waitChanLocked()"}}, "WaitForSnapshotsChanUnderMu", "NoLostWakeup", nil},
	{"gen-no-cursor-reset-netconf", "netconftest", []edit{{"\t\t} else if s.rpcGen != gen {\n\t\t\tgen = s.rpcGen\n\t\t\tnext = 0\n\t\t}", "\t\t} else if s.rpcGen != gen {\n\t\t\tgen = s.rpcGen\n\t\t}"}}, "WaitForResetsCursorOnGenChange", "ResetAllowsPostResetMatch", nil},
	{"gen-no-cursor-reset-ssh", "sshtest", []edit{{"\t\tif s.commandGen != gen {\n\t\t\tgen = s.commandGen\n\t\t\tnext = 0\n\t\t}", "\t\tif s.commandGen != gen {\n\t\t\tgen = s.commandGen\n\t\t}"}}, "WaitForResetsCursorOnGenChange", "ResetAllowsPostResetMatch", nil},
	{"ctx-direct-return-tacacs", "tacacstest", []edit{{"case <-ctx.Done():\n\t\t\tctxErr = ctx.Err()", "case <-ctx.Done():\n\t\t\treturn RecordedRequest{}, fmt.Errorf(\"tacacstest: WaitForRequest failed: %w\", ctx.Err())"}}, "WaitForRescansAfterCtxDone", "RecordWinsOverCancellation", nil},
	{"ctx-read-after-unlock-snmp-agent", "snmptest", []edit{
		{"ctxErr := ctx.Err()\n\t\ta.mu.Lock()", "a.mu.Lock()"},
		{"ch := a.waitChanLocked()\n\t\ta.mu.Unlock()", "ch := a.waitChanLocked()\n\t\ta.mu.Unlock()\n\t\tctxErr := ctx.Err()"},
	}, "WaitForRescansAfterCtxDone", "RecordWinsOverCancellation", nil},
	{"ctx-direct-return-snmp-trap", "snmptest", []edit{{"\t\t\treturn Trap{}, fmt.Errorf(\"snmptest: WaitFor failed: %w\", ctxErr)\n\t\t}\n\n\t\tselect {\n\t\tcase <-ch:\n\t\tcase <-ctx.Done():\n\t\t}", "\t\t\treturn Trap{}, fmt.Errorf(\"snmptest: WaitFor failed: %w\", ctxErr)\n\t\t}\n\n\t\tselect {\n\t\tcase <-ch:\n\t\tcase <-ctx.Done():\n\t\t\treturn Trap{}, fmt.Errorf(\"snmptest: WaitFor failed: %w\", ctx.Err())\n\t\t}"}}, "WaitForRescansAfterCtxDone", "RecordWinsOverCancellation", nil},
	{"ooo-slice-cursor-dns", "dnstest", []edit{{"\t\tfor _, q := range s.core.queries {\n\t\t\tif _, ok := seen[q.Seq]; ok {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tif seen == nil {\n\t\t\t\tseen = make(map[int]struct{})\n\t\t\t}\n\t\t\tseen[q.Seq] = struct{}{}\n\t\t\tbatch = append(batch, cloneRecordedQuery(q))\n\t\t}", "\t\tfor _, q := range s.core.queries[len(seen):] {\n\t\t\tif seen == nil {\n\t\t\t\tseen = make(map[int]struct{})\n\t\t\t}\n\t\t\tseen[q.Seq] = struct{}{}\n\t\t\tbatch = append(batch, cloneRecordedQuery(q))\n\t\t}"}}, "OutOfOrderServersTrackSeenSeq", "OutOfOrderRecordNotSkipped", nil},
	{"append-only-uses-insert-restconf", "restconftest", []edit{{"\t\ts.requests = append(s.requests, RecordedRequest{\n\t\t\tSeq:           ex.Seq,", "\t\ts.requests = slices.Insert(s.requests, 0, RecordedRequest{\n\t\t\tSeq:           ex.Seq,"}}, "OutOfOrderServersTrackSeenSeq", "OutOfOrderRecordNotSkipped", nil},
}

const (
	fizzbeeModelMutationName     = "fizzbee-unblock-guard"
	fizzbeeModelMutationProperty = "BlockedDialRequiresBlocker"
	replayMissingRollbackTarget  = "s.running = cc.rollbackRunning"
)

var fizzbeeGoMutations = []fizzbeeMutation{
	{
		name:     "hold-counts-as-partition",
		dir:      "wiretest",
		edits:    []edit{{"n.streamStats.Held++", "n.streamStats.Partitioned++"}},
		property: "OpenListenerStatsParity",
		wantAny:  []string{"net_partitioned", "net_held"},
	},
	{
		name: "cancel-port-leak",
		dir:  "wiretest",
		edits: []edit{{
			"if pd.blocked && chanClosed(blockedDone) {\n\t\t\tn.releaseClientPortLocked(cliKey, portTag)\n\t\t\tn.mu.Unlock()",
			"if pd.blocked && chanClosed(blockedDone) {\n\t\t\tn.mu.Unlock()",
		}},
		property: "PortReservationAndReuse",
		wantAny:  []string{"addr_in_use"},
	},
	{
		name: "bypass-block-guard",
		dir:  "wiretest",
		edits: []edit{{
			"if !part && !held {",
			"if true || (!part && !held) {",
		}},
		property: "BlockedDialRequiresBlocker",
		wantAny:  []string{"dial_state", "ln_held", "ln_partitioned", "net_held", "net_partitioned"},
	},
	{
		name:     "refuse-skips-blocked-dials",
		dir:      "wiretest",
		edits:    []edit{{"n.blockedDials.refuseLocked(match)", "_ = match"}},
		property: "UnblockThenAllowRefusal",
		wantAny:  []string{"dial_state", "last_err"},
	},
}

type scannedTok struct {
	tok       token.Token
	lit       string
	start     int
	end       int
	synthetic bool
}

func tokenizeGo(filename string, src []byte, stripTrailingAutoSemi bool) []scannedTok {
	fset := token.NewFileSet()
	file := fset.AddFile(filename, fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, 0)
	var toks []scannedTok
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		start := file.Offset(pos)
		synthetic := tok == token.SEMICOLON && lit == "\n"
		end := start
		switch {
		case synthetic:
			lit = ";"
		case lit != "":
			end = start + len(lit)
		default:
			lit = tok.String()
			end = start + len(lit)
		}
		toks = append(toks, scannedTok{
			tok:       tok,
			lit:       lit,
			start:     start,
			end:       end,
			synthetic: synthetic,
		})
	}
	if stripTrailingAutoSemi && len(toks) > 0 && toks[len(toks)-1].synthetic {
		toks = toks[:len(toks)-1]
	}
	return toks
}

func findTokenMatches(srcToks, patToks []scannedTok) [][2]int {
	if len(patToks) == 0 || len(patToks) > len(srcToks) {
		return nil
	}
	var spans [][2]int
	for i := 0; i <= len(srcToks)-len(patToks); i++ {
		matched := true
		for j, pt := range patToks {
			st := srcToks[i+j]
			if st.tok != pt.tok || st.lit != pt.lit {
				matched = false
				break
			}
		}
		if matched {
			last := srcToks[i+len(patToks)-1]
			end := last.end
			if last.synthetic && len(patToks) > 1 {
				end = srcToks[i+len(patToks)-2].end
			}
			spans = append(spans, [2]int{srcToks[i].start, end})
		}
	}
	return spans
}

type importBinding struct {
	alias string
	path  string
}

func defaultStdlibImports() map[string]importBinding {
	return map[string]importBinding{
		"atomic":  {path: "sync/atomic"},
		"bytes":   {path: "bytes"},
		"context": {path: "context"},
		"errors":  {path: "errors"},
		"fmt":     {path: "fmt"},
		"io":      {path: "io"},
		"net":     {path: "net"},
		"os":      {path: "os"},
		"slices":  {path: "slices"},
		"strconv": {path: "strconv"},
		"strings": {path: "strings"},
		"sync":    {path: "sync"},
		"syscall": {path: "syscall"},
		"time":    {path: "time"},
	}
}

func collectPkgImportsAndDecls(pkgDir string, files []struct {
	path string
	src  string
}) (map[string]importBinding, map[string]bool) {
	stdDefaults := defaultStdlibImports()
	knownImports := defaultStdlibImports()
	unaliasedBound := map[string]string{}
	ambiguousAlias := map[string]bool{}
	pkgDecls := map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range files {
		af, err := parser.ParseFile(fset, f.path, f.src, 0)
		if err != nil {
			continue
		}
		for _, imp := range af.Imports {
			name := checkscope.ResolveImportLocalName(pkgDir, imp)
			if name == "" || name == "_" || name == "." {
				continue
			}
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if imp.Name == nil {
				if prev, ok := unaliasedBound[name]; ok && prev != path {
					delete(knownImports, name)
					ambiguousAlias[name] = true
					continue
				}
				unaliasedBound[name] = path
				knownImports[name] = importBinding{path: path}
				continue
			}
			if std, isStd := stdDefaults[name]; isStd && std.path != path {
				continue
			}
			if _, hasUnaliased := unaliasedBound[name]; hasUnaliased {
				continue
			}
			if ambiguousAlias[name] {
				continue
			}
			if prev, exists := knownImports[name]; exists && prev.path != path {
				delete(knownImports, name)
				ambiguousAlias[name] = true
				continue
			}
			knownImports[name] = importBinding{alias: imp.Name.Name, path: path}
		}
		for _, d := range af.Decls {
			switch decl := d.(type) {
			case *ast.FuncDecl:
				if decl.Recv == nil && decl.Name != nil && decl.Name.Name != "_" {
					pkgDecls[decl.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch sp := spec.(type) {
					case *ast.TypeSpec:
						if sp.Name != nil && sp.Name.Name != "_" {
							pkgDecls[sp.Name.Name] = true
						}
					case *ast.ValueSpec:
						for _, id := range sp.Names {
							if id.Name != "_" {
								pkgDecls[id.Name] = true
							}
						}
					}
				}
			}
		}
	}
	return knownImports, pkgDecls
}

func extractRecvTypeParams(recv *ast.FieldList) []string {
	if recv == nil {
		return nil
	}
	var out []string
	for _, field := range recv.List {
		t := field.Type
		for {
			switch w := t.(type) {
			case *ast.StarExpr:
				t = w.X
			case *ast.ParenExpr:
				t = w.X
			default:
				goto unwrapped
			}
		}
	unwrapped:
		switch x := t.(type) {
		case *ast.IndexExpr:
			if id, ok := x.Index.(*ast.Ident); ok && id.Name != "_" {
				out = append(out, id.Name)
			}
		case *ast.IndexListExpr:
			for _, idx := range x.Indices {
				if id, ok := idx.(*ast.Ident); ok && id.Name != "_" {
					out = append(out, id.Name)
				}
			}
		}
	}
	return out
}

func usedPackageRefs(af *ast.File, pkgDecls map[string]bool) map[string]bool {
	used := map[string]bool{}
	scopes := []map[string]bool{}
	push := func() { scopes = append(scopes, map[string]bool{}) }
	pop := func() { scopes = scopes[:len(scopes)-1] }
	declare := func(name string) {
		if name != "" && name != "_" && len(scopes) > 0 {
			scopes[len(scopes)-1][name] = true
		}
	}
	declareFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			for _, id := range field.Names {
				declare(id.Name)
			}
		}
	}
	isShadowed := func(name string) bool {
		if pkgDecls[name] {
			return true
		}
		for i := len(scopes) - 1; i >= 0; i-- {
			if scopes[i][name] {
				return true
			}
		}
		return false
	}

	var visitNode func(ast.Node)
	var visitStmt func(ast.Stmt)
	visitExpr := func(e ast.Expr) {
		if e != nil {
			visitNode(e)
		}
	}
	visitFieldTypes := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, field := range fl.List {
			visitExpr(field.Type)
		}
	}
	visitBlock := func(b *ast.BlockStmt) {
		if b == nil {
			return
		}
		push()
		for _, st := range b.List {
			visitStmt(st)
		}
		pop()
	}
	visitFunc := func(recv *ast.FieldList, ftype *ast.FuncType, body *ast.BlockStmt) {
		push()
		for _, tp := range extractRecvTypeParams(recv) {
			declare(tp)
		}
		if ftype != nil && ftype.TypeParams != nil {
			visitFieldTypes(ftype.TypeParams)
			declareFields(ftype.TypeParams)
		}
		if ftype != nil {
			visitFieldTypes(ftype.Params)
			visitFieldTypes(ftype.Results)
		}
		declareFields(recv)
		if ftype != nil {
			declareFields(ftype.Params)
			declareFields(ftype.Results)
		}
		if body != nil {
			for _, st := range body.List {
				visitStmt(st)
			}
		}
		pop()
	}
	visitTypeSpec := func(sp *ast.TypeSpec, declareInScope bool) {
		if sp.TypeParams != nil {
			push()
			visitFieldTypes(sp.TypeParams)
			declareFields(sp.TypeParams)
			visitExpr(sp.Type)
			pop()
		} else {
			visitExpr(sp.Type)
		}
		if declareInScope && sp.Name != nil {
			declare(sp.Name.Name)
		}
	}
	visitStmt = func(st ast.Stmt) {
		if st == nil {
			return
		}
		switch s := st.(type) {
		case *ast.BlockStmt:
			visitBlock(s)
		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				visitExpr(rhs)
			}
			for _, lhs := range s.Lhs {
				if s.Tok == token.DEFINE {
					if id, ok := lhs.(*ast.Ident); ok {
						declare(id.Name)
						continue
					}
				}
				visitExpr(lhs)
			}
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					switch sp := spec.(type) {
					case *ast.ValueSpec:
						for _, val := range sp.Values {
							visitExpr(val)
						}
						visitExpr(sp.Type)
						for _, id := range sp.Names {
							declare(id.Name)
						}
					case *ast.TypeSpec:
						visitTypeSpec(sp, true)
					}
				}
			}
		case *ast.IfStmt:
			push()
			visitStmt(s.Init)
			visitExpr(s.Cond)
			visitBlock(s.Body)
			visitStmt(s.Else)
			pop()
		case *ast.ForStmt:
			push()
			visitStmt(s.Init)
			visitExpr(s.Cond)
			visitStmt(s.Post)
			visitBlock(s.Body)
			pop()
		case *ast.RangeStmt:
			push()
			visitExpr(s.X)
			if s.Tok == token.DEFINE {
				if id, ok := s.Key.(*ast.Ident); ok {
					declare(id.Name)
				}
				if id, ok := s.Value.(*ast.Ident); ok {
					declare(id.Name)
				}
			} else {
				visitExpr(s.Key)
				visitExpr(s.Value)
			}
			visitBlock(s.Body)
			pop()
		case *ast.SwitchStmt:
			push()
			visitStmt(s.Init)
			visitExpr(s.Tag)
			visitBlock(s.Body)
			pop()
		case *ast.TypeSwitchStmt:
			push()
			visitStmt(s.Init)
			boundIdent := ""
			switch a := s.Assign.(type) {
			case *ast.AssignStmt:
				for _, rhs := range a.Rhs {
					visitExpr(rhs)
				}
				if a.Tok == token.DEFINE && len(a.Lhs) == 1 {
					if id, ok := a.Lhs[0].(*ast.Ident); ok {
						boundIdent = id.Name
					}
				}
			default:
				visitStmt(s.Assign)
			}
			if s.Body != nil {
				for _, item := range s.Body.List {
					cc, ok := item.(*ast.CaseClause)
					if !ok {
						visitStmt(item)
						continue
					}
					for _, e := range cc.List {
						visitExpr(e)
					}
					push()
					if boundIdent != "" {
						declare(boundIdent)
					}
					for _, bodyStmt := range cc.Body {
						visitStmt(bodyStmt)
					}
					pop()
				}
			}
			pop()
		case *ast.CaseClause:
			for _, e := range s.List {
				visitExpr(e)
			}
			push()
			for _, bodyStmt := range s.Body {
				visitStmt(bodyStmt)
			}
			pop()
		case *ast.SelectStmt:
			visitBlock(s.Body)
		case *ast.CommClause:
			push()
			visitStmt(s.Comm)
			for _, bodyStmt := range s.Body {
				visitStmt(bodyStmt)
			}
			pop()
		default:
			visitNode(s)
		}
	}
	visitNode = func(n ast.Node) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(node ast.Node) bool {
			switch x := node.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && !isShadowed(id.Name) {
					used[id.Name] = true
				}
				return true
			case *ast.FuncLit:
				visitFunc(nil, x.Type, x.Body)
				return false
			case *ast.BlockStmt:
				visitBlock(x)
				return false
			case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.CaseClause, *ast.SelectStmt, *ast.CommClause, *ast.AssignStmt, *ast.DeclStmt:
				visitStmt(node.(ast.Stmt))
				return false
			}
			return true
		})
	}

	for _, d := range af.Decls {
		switch decl := d.(type) {
		case *ast.FuncDecl:
			visitFunc(decl.Recv, decl.Type, decl.Body)
		case *ast.GenDecl:
			if decl.Tok == token.IMPORT {
				continue
			}
			for _, spec := range decl.Specs {
				switch sp := spec.(type) {
				case *ast.TypeSpec:
					visitTypeSpec(sp, false)
				case *ast.ValueSpec:
					visitExpr(sp.Type)
					for _, val := range sp.Values {
						visitExpr(val)
					}
				}
			}
		}
	}
	return used
}

func adjustImports(path, src string, knownImports map[string]importBinding, pkgDecls map[string]bool) string {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return src
	}
	if knownImports == nil {
		knownImports = defaultStdlibImports()
	}
	fromDir := filepath.Dir(path)
	used := usedPackageRefs(af, pkgDecls)
	existingByName := map[string]bool{}
	toRemoveSpec := map[*ast.ImportSpec]bool{}
	for _, imp := range af.Imports {
		name := checkscope.ResolveImportLocalName(fromDir, imp)
		if _, err := strconv.Unquote(imp.Path.Value); err != nil {
			continue
		}
		if name == "" || name == "_" || name == "." {
			continue
		}
		existingByName[name] = true
		if !used[name] {
			toRemoveSpec[imp] = true
		}
	}

	var toAdd []importBinding
	for name := range used {
		if existingByName[name] {
			continue
		}
		if b := knownImports[name]; b.path != "" {
			toAdd = append(toAdd, b)
		}
	}
	slices.SortFunc(toAdd, func(a, b importBinding) int {
		if c := strings.Compare(a.path, b.path); c != 0 {
			return c
		}
		return strings.Compare(a.alias, b.alias)
	})

	if len(toAdd) == 0 && len(toRemoveSpec) == 0 {
		return src
	}

	var newDecls []ast.Decl
	var importDecl *ast.GenDecl
	for _, d := range af.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			newDecls = append(newDecls, d)
			continue
		}
		var kept []ast.Spec
		for _, spec := range gd.Specs {
			is := spec.(*ast.ImportSpec)
			if toRemoveSpec[is] {
				continue
			}
			kept = append(kept, is)
		}
		gd.Specs = kept
		if len(kept) > 0 {
			if importDecl == nil {
				importDecl = gd
			}
			newDecls = append(newDecls, gd)
		}
	}

	if len(toAdd) > 0 {
		if importDecl == nil {
			importDecl = &ast.GenDecl{Tok: token.IMPORT, Lparen: 1}
			newDecls = append([]ast.Decl{importDecl}, newDecls...)
		} else if len(importDecl.Specs) > 0 && !importDecl.Lparen.IsValid() {
			importDecl.Lparen = 1
		}
		for _, b := range toAdd {
			spec := &ast.ImportSpec{
				Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(b.path)},
			}
			if b.alias != "" {
				spec.Name = ast.NewIdent(b.alias)
			}
			importDecl.Specs = append(importDecl.Specs, spec)
		}
	}
	if importDecl != nil && len(importDecl.Specs) > 1 {
		importDecl.Lparen = 1
	}
	af.Decls = newDecls

	var buf bytes.Buffer
	if err := format.Node(&buf, fset, af); err != nil {
		return src
	}
	return buf.String()
}

func applyEditsInDir(t *testing.T, pkgDir string, edits []edit) map[string]string {
	t.Helper()
	if len(edits) == 0 {
		t.Fatal("mutation has no edits")
	}
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	type fileContent struct {
		path string
		src  string
		toks []scannedTok
	}
	var files []fileContent
	var rawFiles []struct {
		path string
		src  string
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
			continue
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		p := filepath.Join(pkgDir, name)
		info, statErr := os.Stat(p)
		if statErr != nil || info.IsDir() {
			continue
		}
		matched, matchErr := build.Default.MatchFile(pkgDir, name)
		if matchErr != nil {
			t.Fatalf("match build constraints %s/%s: %v", pkgDir, name, matchErr)
		}
		if !matched {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		src := strings.ReplaceAll(string(b), "\r\n", "\n")
		if af, err := parser.ParseFile(token.NewFileSet(), p, src, parser.PackageClauseOnly); err == nil && af.Name != nil && af.Name.Name == "documentation" {
			continue
		}
		files = append(files, fileContent{
			path: p,
			src:  src,
			toks: tokenizeGo(p, []byte(src), false),
		})
		rawFiles = append(rawFiles, struct {
			path string
			src  string
		}{path: p, src: src})
	}
	knownImports, pkgDecls := collectPkgImportsAndDecls(pkgDir, rawFiles)

	type spanEdit struct {
		start int
		end   int
		after string
	}
	editsByFile := map[int][]spanEdit{}
	for _, change := range edits {
		patToks := tokenizeGo("pattern", []byte(change.before), true)
		if len(patToks) == 0 {
			t.Fatalf("empty token pattern for edit %q", change.before)
		}
		total := 0
		var hitFiles []string
		for fi, f := range files {
			matches := findTokenMatches(f.toks, patToks)
			for _, sp := range matches {
				total++
				editsByFile[fi] = append(editsByFile[fi], spanEdit{start: sp[0], end: sp[1], after: change.after})
				hitFiles = append(hitFiles, f.path)
			}
		}
		if total != 1 {
			t.Fatalf("mutation %q in %s: matched %d sites (%v), want 1", change.before, pkgDir, total, hitFiles)
		}
	}

	mutated := make(map[string]string, len(editsByFile))
	for fi, spans := range editsByFile {
		slices.SortFunc(spans, func(a, b spanEdit) int {
			if a.start != b.start {
				return b.start - a.start
			}
			return b.end - a.end
		})
		for i := 1; i < len(spans); i++ {
			if spans[i].end > spans[i-1].start {
				t.Fatalf("overlapping mutation spans in %s", files[fi].path)
			}
		}
		src := files[fi].src
		for _, sp := range spans {
			src = src[:sp.start] + sp.after + src[sp.end:]
		}
		src = adjustImports(files[fi].path, src, knownImports, pkgDecls)
		mutated[files[fi].path] = src
	}
	return mutated
}

func TestMutationCatalogTargets(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, m := range wire {
		t.Run("wiretest/"+m.name, func(t *testing.T) {
			if _, ok := wireModelByProperty[m.property]; !ok {
				t.Fatalf("no TLA+ model mapping for wiretest property %q", m.property)
			}
			applyEditsInDir(t, filepath.Join(root, "wiretest", filepath.FromSlash(m.dir)), m.edits)
		})
	}
	for _, r := range wireRejects {
		t.Run("wiretest-reject/"+r.name, func(t *testing.T) {
			if r.want == "" {
				t.Fatal("AST reject missing expected error text")
			}
			applyEditsInDir(t, filepath.Join(root, "wiretest", filepath.FromSlash(r.dir)), r.edits)
		})
	}
	for _, m := range netconf {
		t.Run("netconftest/"+m.name, func(t *testing.T) {
			applyEditsInDir(t, filepath.Join(root, "netconftest", filepath.FromSlash(m.dir)), m.edits)
		})
	}
	for _, m := range waitfor {
		t.Run("waitfor/"+m.name, func(t *testing.T) {
			if !slices.Contains(waitforPackages, m.dir) {
				t.Fatalf("waitfor mutant %s targets unlisted package %q", m.name, m.dir)
			}
			applyEditsInDir(t, filepath.Join(root, filepath.FromSlash(m.dir)), m.edits)
		})
	}
	for _, m := range explore {
		t.Run("explore/"+m.name, func(t *testing.T) {
			if _, ok := exploreModelByProperty[m.property]; !ok {
				t.Fatalf("no TLA+ model mapping for explore property %q", m.property)
			}
			applyEditsInDir(t, filepath.Join(root, "wiretest", "explore"), m.edits)
		})
	}
	for _, m := range fizzbeeGoMutations {
		t.Run("fizzbee/"+m.name, func(t *testing.T) {
			if len(m.wantAny) == 0 {
				t.Fatal("FizzBee mutant missing wantAny tokens")
			}
			applyEditsInDir(t, filepath.Join(root, filepath.FromSlash(m.dir)), m.edits)
		})
	}
	t.Run("replay/missing-rollback", func(t *testing.T) {
		applyEditsInDir(t, filepath.Join(root, "netconftest"), []edit{{replayMissingRollbackTarget, ""}})
	})
	for _, group := range []struct {
		skill    string
		controls []fairnessControl
	}{
		{"wiretest-synchronization", schedulerControls},
		{"wiretest-synchronization", faultTeardownControls},
		{"wiretest-synchronization", dialQueueControls},
		{"wiretest-synchronization", gateControls},
		{"waitfor-notification", waitforControls},
		{"explore-lifecycle", exploreWatchdogControls},
	} {
		for _, c := range group.controls {
			t.Run("control/"+c.name, func(t *testing.T) {
				if c.witness == "" {
					t.Fatal("fairness control missing witness")
				}
				modelPath := filepath.Join("..", "skills", group.skill, "model", c.model+".tla")
				b, err := os.ReadFile(modelPath)
				if err != nil {
					t.Fatal(err)
				}
				src := strings.ReplaceAll(string(b), "\r\n", "\n")
				if n := strings.Count(src, c.remove); n != 1 {
					t.Fatalf("stale fairness control %q in %s: found %d occurrences, want 1", c.remove, modelPath, n)
				}
			})
		}
	}
}
