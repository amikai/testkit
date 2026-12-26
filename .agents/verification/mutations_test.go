// These tests are opt-in. Each subtest runs a real checker on a temporary
// copy of the Go package and skill. The fairness control changes only the staged model.
package verification

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type edit struct{ before, after string }

type mutation struct {
	name, file     string
	edits          []edit
	fact, property string
}

var wire = []mutation{
	{"notify-close", "packet.go", []edit{{"close(*ch)", ""}}, "NotifyChanClosesBeforeReplace", "NoStrandedPacketOrReader"},
	{"notify-order", "packet.go", []edit{{"close(*ch)\n\t*ch = make(chan struct{})", "*ch = make(chan struct{})\n\tclose(*ch)"}}, "NotifyChanClosesBeforeReplace", "NoStrandedPacketOrReader"},
	{"half-lock-order", "pipe.go", []edit{{"first.order > second.order", "false"}}, "LockHalvesOrdersByHalfOrder", "NoLockOrderCycle"},
	{"busy-reader", "pipe.go", []edit{{"writeClosedCh = nil\n\t\t\treadable = nil", "readable = nil"}}, "BlockedWaitOmitsPeerCloseAndReadable", "NoSynctestBusySpin"},
	{"busy-writer", "pipe.go", []edit{{"h.writeFree, h.writeWake\n\t\treadClosedCh := h.readClosedCh\n\t\tif h.revBlocked || h.readClosed {", "h.writeFree, h.writeWake\n\t\treadClosedCh := h.readClosedCh\n\t\tif h.blocked {"}}, "BlockedWaitOmitsPeerCloseAndReadable", "NoSynctestBusySpin"},
	{"partition-leak", "pipe.go", []edit{{"!h.blocked && !h.revBlocked && h.readClosed", "!h.blocked && h.readClosed"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation"},
	{"reset-direction", "pipe.go", []edit{{"!h.revBlocked && h.readReset", "!h.blocked && h.readReset"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation"},
	{"refusal-leak", "net.go", []edit{{"if d.blocked {\n\t\t\tblocked", "if false {\n\t\t\tblocked"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation"},
	{"pending-dial-wake", "net.go", []edit{{"notifyChan(&pd.blockWake)", ""}}, "BlockWakesPendingDial", "NoStrandedWaiterAfterHealOrClose"},
	{"accept-wake", "net.go", []edit{{"notifyChan(&ln.acceptWake)", ""}}, "QueuedDialWakesAccept", "NoStrandedWaiterAfterHealOrClose"},
	{"ended-dial", "net.go", []edit{{"if pd.ended() {\n\t\t\t\tcontinue\n\t\t\t}", ""}}, "AcceptSkipsEndedDials", "AcceptClaimsLiveDial"},
	{"orphaned-dial", "net.go", []edit{{"n.syncPendingDialsLocked(n.refusedDials)", ""}}, "RulesReachOrphanedDials", "NoStrandedWaiterAfterHealOrClose"},
	{"context-under-lock", "net.go", []edit{{"if chanClosed(ctxDone) {\n\t\tn.mu.Unlock()", "if ctx.Err() != nil {\n\t\tn.mu.Unlock()"}}, "ContextsCalledOutsideNetMu", "NoLockOrderCycle"},
	{"forgotten-eof", "pipe.go", []edit{{"h.readErr = io.EOF", ""}}, "ObservedPeerSignalsStick", "ObservedSignalPersists"},
	{"one-sided-reset", "pipe.go", []edit{{"c.r.noteReadReset()", ""}}, "ResetCarriedToOtherHalf", "ObservedSignalPersists"},
	{"heal-reverse", "net.go", []edit{{"\t\tst.srvToCli.setBlocked(toCli, toSrv)\n", ""}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose"},
	{"rejoin-wake", "net.go", []edit{{"delete(n.isolated, sel)\n\tn.syncActiveStreamsLocked()\n\tnotifyChan(&n.partWake)", "delete(n.isolated, sel)\n\tn.syncActiveStreamsLocked()"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose"},
	{"heal-wake", "pipe.go", []edit{{"if !v || !rev {\n\t\tnotifyChan(&h.readWake)", "if !v || !rev {"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose"},
	{"late-reset-wake", "pipe.go", []edit{{"notifyChan(&h.writeWake)\n\treturn false", "return false"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose"},
	{"reset-buffer", "pipe.go", []edit{{"h.writeReset = true\n\th.buf = bytes.Buffer{}", "h.writeReset = true"}}, "HalfClosePreservesAndResetDiscards", "HalfCloseAndResetSemantics"},
	{"reset-after-close", "pipe.go", []edit{{"if !c.r.readClosed || !c.w.writeClosed {", "if true {"}}, "ResetAfterCloseIsNoOp", "HalfCloseAndResetSemantics"},
	{"port-leak", "net.go", []edit{{"delete(n.streams, srvConn)\n\tdelete(n.tcpClientPorts, localAP)", "delete(n.streams, srvConn)"}}, "StreamTeardownUnregistersFromNet", "StreamRegistryCleanOnTeardown"},
	{"close-under-lock", "net.go", []edit{{"clear(n.tcpClientPorts)\n\t}", "clear(n.tcpClientPorts)\n\t\tn.wg.Wait()\n\t}"}}, "NetCloseAndSchedulerExitCleanly", "NoSchedulerCloseDeadlock"},
	{"scheduler-spin", "net.go", []edit{{"case <-wake:\n\t\t\t\tcontinue", "default:\n\t\t\t\tcontinue\n\t\t\tcase <-wake:\n\t\t\t\tcontinue"}}, "SchedulerSelectsWithoutDefaultSpin", "NoSchedulerBusySpin"},
	{"lazy-start", "net.go", []edit{{"vn.flushDueLocked(now)\n\tif len(vn.inflight)", "if len(vn.inflight)"}}, "SchedulerFlushesBeforeLazyStart", "LazySchedulerOnlyForDelayedPackets"},
	{"timer-wake", "net.go", []edit{{"notifyChan(&vn.schedWake)", ""}}, "SchedulerWakesOnEmptyOrEarlierHead", "NoMissedTimerPreemption"},
	{"reader-wake", "net.go", []edit{{"notifyChan(&dst.readable)", ""}}, "DeliverNotifiesReadable", "NoStrandedPacketOrReader"},
	{"queue-cap", "net.go", []edit{{"len(dst.queue) >= qCap", "len(dst.queue) > qCap"}}, "DeliverEnforcesQueueCap", "QueueBoundAndDeliveryAccounting"},
	{"release-lazy-start", "net.go", []edit{{"\tn.flushDueLocked(now)\n\tif len(n.inflight)", "\tif len(n.inflight)"}}, "ReleaseFlushesBeforeLazyStart", "LazySchedulerOnlyForDelayedPackets"},
	{"release-timer-wake", "net.go", []edit{{"notifyChan(&n.schedWake)", ""}}, "ReleaseWakesOnEmptyOrEarlierHead", "NoMissedTimerPreemption"},
	{"release-all-retained", "net.go", []edit{{"releasing := n.held\n\tn.held = nil", "releasing := n.held"}}, "ReleaseDrainsHeldPackets", "QueueBoundAndDeliveryAccounting"},
	{"release-retained", "net.go", []edit{{"if len(kept) == 0 {\n\t\t\tn.held = nil", "if len(kept) == 0 {"}}, "ReleaseDrainsHeldPackets", "QueueBoundAndDeliveryAccounting"},
	{"release-untrimmed", "net.go", []edit{{"n.held = kept", ""}}, "ReleaseDrainsHeldPackets", "QueueBoundAndDeliveryAccounting"},
	{"release-all-empty", "net.go", []edit{{"releasing := n.held\n", "releasing := n.held[:0]\n"}}, "ReleaseForwardsHeldPackets", "QueueBoundAndDeliveryAccounting"},
	{"release-empty", "net.go", []edit{{"releasing = append(releasing, hp)", "releasing = append(releasing, hp)[:0]"}}, "ReleaseForwardsHeldPackets", "QueueBoundAndDeliveryAccounting"},
	{"release-partition-drop", "net.go", []edit{{"n.pktStats.Partitioned++\n\t\t\tcontinue", "continue"}}, "HoldReleaseConservesAccounting", "QueueBoundAndDeliveryAccounting"},
}

const ctxGuard = "if se.ctx.Err() != nil {\n\t\ts.mu.Unlock()\n\t\treturn sessionAborted\n\t}\n\trep, effect"
const lockPair = "se.wmu.Lock()\n\tdefer se.wmu.Unlock()\n\ts.mu.Lock()\n\t" + ctxGuard

var netconf = []mutation{
	{"timer-no-rollback", "server.go", []edit{{"s.rollbackConfirmedLocked()", ""}}, "ConfirmTimerCallsRollback", "ConfirmedCommitEventuallyResolves"},
	{"timer-stale", "server.go", []edit{{"s.confirmed == cc && !s.closed", "s.confirmed != nil && !s.closed"}}, "ConfirmTimerChecksIdentity", "TimeoutEffects"},
	{"inverted-locks", "session.go", []edit{{lockPair, "s.mu.Lock()\n\tse.wmu.Lock()\n\tdefer se.wmu.Unlock()\n\t" + ctxGuard}}, "RespondLockOrder", "NoLockOrderCycle"},
	{"stale-lock", "session.go", []edit{{"se.srv.releaseLocksLocked(se.id)", ""}}, "TeardownReleasesLocks", "NoDeadSessionHoldsLock"},
	{"dirty-lock", "ops.go", []edit{{"if ds == Candidate && s.candidate != nil {", "if false {"}}, "LockRejectsDirtyCandidate", "CandidateLockAndRollbackSafety"},
	{"foreign-confirm-lock", "ops.go", []edit{{"cc != nil && cc.sessionID != se.id", "cc != nil && cc.sessionID == se.id"}}, "LockRejectsForeignConfirmedCommit", "RunningLockExcludesForeignConfirmedCommit"},
	{"foreign-lock", "ops.go", []edit{{"held && owner != se.id", "held && owner == se.id"}}, "CommitChecksRunningAndCandidateLocks", "ForeignLockProtectsDatastore"},
	{"cancelled-rpc", "session.go", []edit{{ctxGuard, "rep, effect"}}, "RespondChecksCtxUnderSrvMu", "RPCEffectAtomicity"},
	{"missing-record", "session.go", []edit{{"s.rpcs = append(s.rpcs, rec)", ""}}, "RespondRecordsUnderSrvMu", "RPCEffectAtomicity"},
	{"notification-order", "session.go", []edit{
		{lockPair, "s.mu.Lock()\n\t" + ctxGuard},
		{"se.writeLocked(rep.render(p.env))", "se.write(rep.render(p.env))"},
	}, "RespondLockOrder", "NotificationFramingOrder"},
	{"sync-mutex", "session.go", []edit{
		{"\"strings\"", "\"strings\"\n\t\"sync\""},
		{"wmu chanMutex", "wmu sync.Mutex"},
		{"wmu:       make(chanMutex, 1),", ""},
	}, "WmuIsChannelMutex", "SynctestWmuDurableBlocking"},
	{"release-helper", "session.go", []edit{{"if owner == id {", "if owner != id {"}}, "TeardownReleasesLocks", "NoDeadSessionHoldsLock"},
	{"no-rollback", "session.go", []edit{{"se.srv.rollbackConfirmedLocked()", ""}}, "TeardownRollsBackConfirmed", "ConfirmedCommitSafety"},
	{"rollback-helper", "server.go", []edit{{"s.confirmed = nil\n\ts.running = cc.rollbackRunning", "s.running = cc.rollbackRunning"}}, "TeardownRollsBackConfirmed", "ConfirmedCommitSafety"},
	{"rollback-candidate", "server.go", []edit{{"s.running = cc.rollbackRunning", "s.running = cc.rollbackRunning\n\ts.candidate = nil"}}, "RollbackPreservesCandidate", "TimeoutEffects"},
}

var schedulerControls = []struct{ name, property, action, witness string }{
	{"close-fairness", "CloseEventuallyCompletes", "NetCloseFinishWgWait", `closePC = "wait_wg"`},
	{"packet-fairness", "PacketsEventuallySettle", "SchedulerWakeFromSelect", `schedPC = "wait_timer"`},
	{"reader-fairness", "ReaderEventuallyReturns", "ResumeReader", `readPC = "waiting"`},
}

func TestMutations(t *testing.T) {
	t.Run("wiretest", func(t *testing.T) { sweep(t, "wiretest", "wiretest-synchronization", wire) })
	t.Run("netconftest", func(t *testing.T) { sweep(t, "netconftest", "netconftest-session-protocol", netconf) })
}

// TestReplayDetectsMissingRollback changes only the Go test binary. The
// checker still reads the pinned source, so neither drift nor a changed AST
// fact can explain this failure.
func TestReplayDetectsMissingRollback(t *testing.T) {
	root := filepath.Join("..", "..")
	const source = "netconftest/server.go"
	b, err := os.ReadFile(filepath.Join(root, source))
	if err != nil {
		t.Fatal(err)
	}
	const restore = "s.running = cc.rollbackRunning"
	if strings.Count(string(b), restore) != 1 {
		t.Fatal("stale rollback edit site")
	}

	dir := t.TempDir()
	mutant := filepath.Join(dir, "server.go")
	if err := os.WriteFile(mutant, []byte(strings.Replace(string(b), restore, "", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {source: mutant}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(path, overlay, 0600); err != nil {
		t.Fatal(err)
	}

	out, err := command(t, root, "go", "test", "-overlay", path, "-tags=tlareplay", "-count=1", "-run", "^TestTLAReplay$", "./netconftest")
	if err == nil || !strings.Contains(out, ":copy_inline_cand,") ||
		!strings.Contains(out, ":commit_confirmed,") || !strings.Contains(out, "Go: running=s") ||
		!strings.Contains(out, "TLC: running=init") {
		t.Fatalf("expected a replay mismatch after rollback, got %v\n%s", err, out)
	}
	t.Log("REPLAY MISMATCH netconftest/missing-rollback")
}

func command(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func sweep(t *testing.T, pkg, skill string, cases []mutation) {
	root := filepath.Join("..", "..")
	tmp := t.TempDir()
	skillDir := filepath.Join(".agents", "skills", skill)
	for _, dir := range []string{pkg, filepath.Join("internal", "lock"), skillDir} {
		dst := filepath.Join(tmp, dir)
		if err := os.MkdirAll(dst, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dst, os.DirFS(filepath.Join(root, dir))); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	checker := filepath.Join(tmp, "check")
	if out, err := command(t, tmp, "go", "build", "-o", checker, filepath.Join(skillDir, "scripts", "check.go")); err != nil {
		t.Fatalf("build checker: %v\n%s", err, out)
	}
	// Reuse the same export directory across successful and failing runs.
	// The staged sources should survive, but no TLC state should leak.
	exportDir := t.TempDir()
	runChecker := func(t *testing.T, flags ...string) (string, error) {
		t.Helper()
		args := []string{checker, "--workers=1", "--export-dir", exportDir}
		out, runErr := command(t, tmp, append(args, flags...)...)
		entries, err := os.ReadDir(exportDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() == "states" || strings.HasPrefix(entry.Name(), ".tlc-") {
				t.Errorf("checker left TLC metadata in export directory: %s", entry.Name())
			}
		}
		return out, runErr
	}
	baseline, err := runChecker(t, "--strict-drift")
	if err != nil {
		t.Fatalf("baseline: %v\n%s", err, baseline)
	}
	if pkg == "wiretest" {
		// TLC 1.7.4 does not name the failed temporal formula. Isolate
		// each property in the copy, retaining every safety invariant.
		for _, control := range schedulerControls {
			t.Run(control.name, func(t *testing.T) {
				model := filepath.Join(tmp, skillDir, "model")
				apply(t, filepath.Join(model, "WiretestScheduler.tla"), []edit{{`/\ WF_vars(` + control.action + ")", ""}})
				var others []edit
				for _, c := range schedulerControls {
					if c.property != control.property {
						others = append(others, edit{"PROPERTY " + c.property, ""})
					}
				}
				apply(t, filepath.Join(model, "WiretestScheduler.cfg"), others)
				out, err := runChecker(t, "--strict-drift")
				if err == nil || !strings.Contains(out, "Error: Temporal properties were violated.") ||
					!strings.Contains(out, control.witness) || !strings.Contains(out, "Stuttering") {
					t.Fatalf("expected counterexample for %s, got %v\n%s", control.property, err, out)
				}
				t.Logf("TEMPORAL COUNTEREXAMPLE wiretest/%s: %s", control.name, control.property)
			})
		}
		for _, reject := range []struct {
			name, file string
			edits      []edit
			want       string
		}{
			{"wait-arm", "packet.go", []edit{{"case <-ch4:", ""}}, "extract Go AST facts: waitDeadline must block"},
			{"release-rule", "net.go", []edit{{"delete(n.holds, k)", ""}}, "Release and ReleaseAll must remove covered hold rules"},
			{"release-all-rules", "net.go", []edit{{"clear(n.holds)\n\treleasing := n.held", "releasing := n.held"}}, "Release and ReleaseAll must remove covered hold rules"},
			{"deliver-closed", "net.go", []edit{{"if !ok || dst.closed {", "if !ok {"}}, "extract Go AST facts: deliverLocked must reject missing or closed endpoints"},
		} {
			t.Run(reject.name, func(t *testing.T) {
				path := filepath.Join(tmp, pkg, reject.file)
				apply(t, path, reject.edits)
				if out, err := command(t, tmp, "go", "build", "./"+pkg); err != nil {
					t.Fatalf("invalid mutant: %v\n%s", err, out)
				}
				out, err := runChecker(t)
				if err == nil || !strings.Contains(out, reject.want) {
					t.Fatalf("expected AST rejection %q, got %v\n%.900s", reject.want, err, out)
				}
				t.Logf("AST REJECTED %s/%s", pkg, reject.name)
			})
		}
	}
	for _, m := range cases {
		t.Run(m.name, func(t *testing.T) {
			// Keep cases serial. Restore even on failure so mutations never stack.
			path := filepath.Join(tmp, pkg, m.file)
			apply(t, path, m.edits)
			if out, err := command(t, tmp, "go", "build", "./"+pkg); err != nil {
				t.Fatalf("invalid mutant: %v\n%s", err, out)
			}
			// Drift is expected only on this copy. It cannot count as a kill.
			out, err := runChecker(t)
			fact := regexp.MustCompile("(?m)^  " + m.fact + " += (.+)$")
			before, after := fact.FindString(baseline), fact.FindString(out)
			violations := regexp.MustCompile("(?m)^Error: .+$").FindAllString(out, -1)
			if err == nil {
				t.Fatalf("SURVIVED %s: %s -> %s", m.name, before, after)
			}
			// A nonzero exit or a counterexample from another model is insufficient.
			kind := "Invariant "
			if m.property == "TimeoutEffects" {
				kind = "Action property "
			}
			trace := regexp.MustCompile(`(?m)^Error: ` + kind + m.property + ` is violated\.\r?\nError: The behavior up to this point is:\r?\nState 1:`)
			matched := trace.MatchString(out)
			if m.property == "ConfirmedCommitEventuallyResolves" {
				matched = strings.Contains(out, "FAIL (NetconfTimeout.cfg,") &&
					strings.Contains(out, "Error: Temporal properties were violated.") &&
					strings.Contains(out, "<DispatchReady ") && strings.Contains(out, "Stuttering")
			}
			if before == "" || after == "" || before == after || !matched {
				t.Fatalf("unexpected result: %v, %q -> %q, want %s, errors %v\n%.1100s", err, before, after, m.property, violations, out)
			}
			t.Logf("DETECTED %s/%s: %s -> %s", pkg, m.name, strings.TrimSpace(after), m.property)
		})
	}
}

func apply(t *testing.T, path string, edits []edit) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	for _, change := range edits {
		if n := strings.Count(src, change.before); n != 1 {
			t.Fatalf("stale mutation %q: found %d edit sites, want 1", change.before, n)
		}
		src = strings.Replace(src, change.before, change.after, 1)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(path, b, 0644); err != nil {
			t.Fatal(err)
		}
	})
	if err := os.WriteFile(path, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
}
