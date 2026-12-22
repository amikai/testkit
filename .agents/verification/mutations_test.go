// These tests are opt-in. Each subtest runs a real checker on a temporary
// copy of the Go package. No model, configuration or digest is rewritten.
package verification

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type edit struct{ before, after string }

type mutation struct {
	name, file      string
	edits           []edit
	fact, invariant string
}

var wire = []mutation{
	{"notify-close", "packet.go", []edit{{"close(*ch)", ""}}, "NotifyChanClosesBeforeReplace", "NoStrandedPacketOrReader"},
	{"notify-order", "packet.go", []edit{{"close(*ch)\n\t*ch = make(chan struct{})", "*ch = make(chan struct{})\n\tclose(*ch)"}}, "NotifyChanClosesBeforeReplace", "NoStrandedPacketOrReader"},
	{"half-lock-order", "pipe.go", []edit{{"first.order > second.order", "false"}}, "LockHalvesOrdersByHalfOrder", "NoLockOrderCycle"},
	{"busy-reader", "pipe.go", []edit{{"writeClosedCh = nil\n\t\t\treadable = nil", "readable = nil"}}, "BlockedWaitOmitsPeerCloseAndReadable", "NoSynctestBusySpin"},
	{"partition-leak", "pipe.go", []edit{{"!h.blocked && h.readClosed", "h.readClosed"}}, "PartitionGatesPeerObservations", "PartitionBlackholeIsolation"},
	{"heal-wake", "pipe.go", []edit{{"h.deadBytes = 0\n\t\tnotifyChan(&h.readWake)", "h.deadBytes = 0"}}, "UnblockNotifiesReadAndWriteWake", "NoStrandedWaiterAfterHealOrClose"},
	{"reset-buffer", "pipe.go", []edit{{"h.writeReset = true\n\th.buf = bytes.Buffer{}", "h.writeReset = true"}}, "HalfClosePreservesAndResetDiscards", "HalfCloseAndResetSemantics"},
	{"port-leak", "net.go", []edit{{"delete(n.streams, srvConn)\n\tdelete(n.tcpClientPorts, localAP)", "delete(n.streams, srvConn)"}}, "StreamTeardownUnregistersFromNet", "StreamRegistryCleanOnTeardown"},
	{"close-under-lock", "net.go", []edit{{"clear(n.tcpClientPorts)\n\t}", "clear(n.tcpClientPorts)\n\t\tn.wg.Wait()\n\t}"}}, "NetCloseAndSchedulerExitCleanly", "NoSchedulerCloseDeadlock"},
	{"scheduler-spin", "net.go", []edit{{"case <-wake:\n\t\t\t\tcontinue", "default:\n\t\t\t\tcontinue\n\t\t\tcase <-wake:\n\t\t\t\tcontinue"}}, "SchedulerSelectsWithoutDefaultSpin", "NoSchedulerBusySpin"},
	{"lazy-start", "net.go", []edit{{"vn.flushDueLocked(now)\n\tif len(vn.inflight)", "if len(vn.inflight)"}}, "SchedulerFlushesBeforeLazyStart", "LazySchedulerOnlyForDelayedPackets"},
	{"timer-wake", "net.go", []edit{{"notifyChan(&vn.schedWake)", ""}}, "SchedulerWakesOnEmptyOrEarlierHead", "NoMissedTimerPreemption"},
	{"reader-wake", "net.go", []edit{{"notifyChan(&dst.readable)", ""}}, "DeliverNotifiesReadable", "NoStrandedPacketOrReader"},
	{"queue-cap", "net.go", []edit{{"len(dst.queue) >= qCap", "len(dst.queue) > qCap"}}, "DeliverEnforcesQueueCap", "QueueBoundAndDeliveryAccounting"},
}

const ctxGuard = "if se.ctx.Err() != nil {\n\t\ts.mu.Unlock()\n\t\treturn sessionAborted\n\t}\n\trep, effect"
const lockPair = "se.wmu.Lock()\n\tdefer se.wmu.Unlock()\n\ts.mu.Lock()\n\t" + ctxGuard

var netconf = []mutation{
	{"inverted-locks", "session.go", []edit{{lockPair, "s.mu.Lock()\n\tse.wmu.Lock()\n\tdefer se.wmu.Unlock()\n\t" + ctxGuard}}, "RespondLockOrder", "NoLockOrderCycle"},
	{"stale-lock", "session.go", []edit{{"se.srv.releaseLocksLocked(se.id)", ""}}, "TeardownReleasesLocks", "NoDeadSessionHoldsLock"},
	{"dirty-lock", "ops.go", []edit{{"if ds == Candidate && s.candidate != nil {", "if false {"}}, "LockRejectsDirtyCandidate", "CandidateLockAndRollbackSafety"},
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
}

func TestMutations(t *testing.T) {
	t.Run("wiretest", func(t *testing.T) { sweep(t, "wiretest", "wiretest-synchronization", wire) })
	t.Run("netconftest", func(t *testing.T) { sweep(t, "netconftest", "netconftest-session-protocol", netconf) })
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
	for _, dir := range []string{pkg, skillDir} {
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
	baseline, err := command(t, tmp, checker, "--strict-drift", "--workers=1")
	if err != nil {
		t.Fatalf("baseline: %v\n%s", err, baseline)
	}
	if pkg == "wiretest" {
		for _, reject := range []struct {
			name, file string
			edits      []edit
			want       string
		}{
			{"wait-arm", "packet.go", []edit{{"case <-ch4:", ""}}, "extract Go AST facts: waitDeadline must block"},
			{"deliver-closed", "net.go", []edit{{"if !ok || dst.closed {", "if !ok {"}}, "extract Go AST facts: deliverLocked must reject missing or closed endpoints"},
		} {
			t.Run(reject.name, func(t *testing.T) {
				path := filepath.Join(tmp, pkg, reject.file)
				apply(t, path, reject.edits)
				if out, err := command(t, tmp, "go", "build", "./"+pkg); err != nil {
					t.Fatalf("invalid mutant: %v\n%s", err, out)
				}
				out, err := command(t, tmp, checker, "--workers=1")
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
			out, err := command(t, tmp, checker, "--workers=1")
			fact := regexp.MustCompile("(?m)^  " + m.fact + " += (.+)$")
			before, after := fact.FindString(baseline), fact.FindString(out)
			violations := regexp.MustCompile("(?m)^Error: .+$").FindAllString(out, -1)
			if err == nil {
				t.Fatalf("SURVIVED %s: %s -> %s", m.name, before, after)
			}
			// A nonzero exit or a counterexample from another model is insufficient.
			trace := regexp.MustCompile(`(?m)^Error: Invariant ` + m.invariant + ` is violated\.\r?\nError: The behavior up to this point is:\r?\nState 1:`)
			if before == "" || after == "" || before == after || !trace.MatchString(out) {
				t.Fatalf("unexpected result: %v, %q -> %q, want %s, errors %v\n%.1100s", err, before, after, m.invariant, violations, out)
			}
			t.Logf("DETECTED %s/%s: %s -> %s", pkg, m.name, strings.TrimSpace(after), m.invariant)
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
