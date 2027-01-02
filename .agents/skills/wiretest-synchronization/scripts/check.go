//go:build ignore

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/token"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/amikai/antlion/internal/checkscope"
)

const (
	tlaVersion = "1.7.4"
	tlaURL     = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
	tlaSHA256  = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
)

var coveredScopes = []checkscope.Scope{
	{Dir: "wiretest/internal/core", SHA256: "b882a847610cf543eba0c829f6a67643ca365f6e56e31f6b2390976f374159a0"},
	{Dir: "wiretest/internal/streamctl", Exclude: []string{"registry.go", "streamctl.go"}, SHA256: "60f253934b91ab25ee40b22b9ab0947682791f70cc367a0556c97c9280c70615"},
	{Dir: "wiretest", Exclude: []string{"fault_listener.go", "policy.go", "trace.go", "types.go"}, SHA256: "525e8ec55b8d5de81812314ae2334e66b16fe84611f230c2a552e536dc3c500e"},
}

type extractedFacts struct {
	// Core & Switch synchronization (WiretestSync.tla)
	NotifyChanClosesBeforeReplace        bool
	LockHalvesOrdersByHalfOrder          bool
	CloseTrackerFiresOutsideHalfMu       bool
	PipeHalfNeverLocksNetMu              bool
	BlockedWaitOmitsPeerCloseAndReadable bool
	InflightCloseOmitsPeerClose          bool
	UnblockNotifiesReadAndWriteWake      bool
	HalfClosePreservesAndResetDiscards   bool
	InflightPreservedBeforeEOF           bool
	InflightDeadBytesAccountedOnClose    bool
	ResetAfterCloseIsNoOp                bool
	PartitionGatesPeerObservations       bool
	ObservedPeerSignalsStick             bool
	ResetCarriedToOtherHalf              bool
	BlockWakesPendingDial                bool
	QueuedDialWakesAccept                bool
	AcceptSkipsEndedDials                bool
	RulesReachOrphanedDials              bool
	ContextsCalledOutsideNetMu           bool
	StreamTeardownUnregistersFromNet     bool
	OnAcceptHookCalledOutsideNetMu       bool
	NetCloseClosesAcceptedStream         bool
	CoreWriteTwoPhaseReserved            bool
	CoreBlockingFreezeAndRebase          bool
	CoreAbortLocalKeepsPeerOpen          bool
	CoreReadChecksCancelBeforeReady      bool

	// UDP scheduler & EventHeap (WiretestScheduler.tla)
	DeliverNotifiesReadable                     bool
	SchedulerFlushesBeforeLazyStart             bool
	SchedulerWakesOnEmptyOrEarlierHead          bool
	DeliverEnforcesQueueCap                     bool
	HoldReleaseConservesAccounting              bool
	ReleaseForwardsHeldPackets                  bool
	ReleaseDrainsHeldPackets                    bool
	ReleaseFlushesBeforeLazyStart               bool
	ReleaseWakesOnEmptyOrEarlierHead            bool
	SchedulerSelectsWithoutDefaultSpin          bool
	NetCloseAndSchedulerExitCleanly             bool
	PacketReadFromSnapshotsUnderMuAndFlushesDue bool
	OnPacketHookCalledOutsideNetMu              bool

	// Wrapper teardown (WiretestFaultTeardown.tla, wiretest/fault*.go)
	CloseOnceClosesDoneAndCachesErr           bool
	TeardownSerializesInFlightAndCachesResult bool
	RunTeardownDefersClearAndCloseInFlight    bool
	ResetUnsupportedLeavesFaultConnOpen       bool

	// Dial queue, D14 backlog, D15 host lifecycle (WiretestDialQueue.tla)
	AcceptIteratesPendingInFIFOOrder                     bool
	UnregisterClearsBlockedDialListenerAndRetainsRefused bool
	BlockedTimeoutAttributesNetAndListener               bool
	ResolveCancelsOnNetCloseAndDrainsAfterFunc           bool
	RefuseClearsUnblockedDialsUnderLock                  bool
	HandshakeWaitsOutsideNetMuAndRespectsBlockers        bool
	HandshakeBlockedIgnoresClosedListener                bool
	D14BoundedBacklogAndHandshakeOrder                   bool
	D15HostCrashAndPauseSemantics                        bool

	// Shared endpoint control gate (StreamctlGate.tla, D13)
	GateNeverLocksNetMu             bool
	GateCtrlNotifiesCancelAndWake   bool
	GateAcquireSerializesAndRelease bool
	GatePreTransferOutsideMu        bool
	GateLifecycleHooksOutsideMu     bool
	GateNotifyChanClosesBeforeRepl  bool
	GateAbortedReturnsWithoutSpin   bool
	GateBaseWakeOnStall             bool
	GateClearDropOnReleaseAtomic    bool
}

func (f extractedFacts) renderTLA() string {
	b := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	return fmt.Sprintf(`---- MODULE CodeFacts ----
NotifyChanClosesBeforeReplace == %s
DeliverNotifiesReadable == %s
LockHalvesOrdersByHalfOrder == %s
CloseTrackerFiresOutsideHalfMu == %s
PipeHalfNeverLocksNetMu == %s
BlockedWaitOmitsPeerCloseAndReadable == %s
InflightCloseOmitsPeerClose == %s
UnblockNotifiesReadAndWriteWake == %s
HalfClosePreservesAndResetDiscards == %s
InflightPreservedBeforeEOF == %s
InflightDeadBytesAccountedOnClose == %s
ResetAfterCloseIsNoOp == %s
PartitionGatesPeerObservations == %s
ObservedPeerSignalsStick == %s
ResetCarriedToOtherHalf == %s
BlockWakesPendingDial == %s
QueuedDialWakesAccept == %s
AcceptSkipsEndedDials == %s
RulesReachOrphanedDials == %s
ContextsCalledOutsideNetMu == %s
StreamTeardownUnregistersFromNet == %s
SchedulerFlushesBeforeLazyStart == %s
SchedulerWakesOnEmptyOrEarlierHead == %s
DeliverEnforcesQueueCap == %s
HoldReleaseConservesAccounting == %s
ReleaseForwardsHeldPackets == %s
ReleaseDrainsHeldPackets == %s
ReleaseFlushesBeforeLazyStart == %s
ReleaseWakesOnEmptyOrEarlierHead == %s
SchedulerSelectsWithoutDefaultSpin == %s
NetCloseAndSchedulerExitCleanly == %s
PacketReadFromSnapshotsUnderMuAndFlushesDue == %s
OnPacketHookCalledOutsideNetMu == %s
CloseOnceClosesDoneAndCachesErr == %s
TeardownSerializesInFlightAndCachesResult == %s
RunTeardownDefersClearAndCloseInFlight == %s
ResetUnsupportedLeavesFaultConnOpen == %s
AcceptIteratesPendingInFIFOOrder == %s
UnregisterClearsBlockedDialListenerAndRetainsRefused == %s
BlockedTimeoutAttributesNetAndListener == %s
ResolveCancelsOnNetCloseAndDrainsAfterFunc == %s
RefuseClearsUnblockedDialsUnderLock == %s
HandshakeWaitsOutsideNetMuAndRespectsBlockers == %s
HandshakeBlockedIgnoresClosedListener == %s
OnAcceptHookCalledOutsideNetMu == %s
NetCloseClosesAcceptedStream == %s
CoreWriteTwoPhaseReserved == %s
CoreBlockingFreezeAndRebase == %s
CoreAbortLocalKeepsPeerOpen == %s
CoreReadChecksCancelBeforeReady == %s
D14BoundedBacklogAndHandshakeOrder == %s
D15HostCrashAndPauseSemantics == %s
GateNeverLocksNetMu == %s
GateCtrlNotifiesCancelAndWake == %s
GateAcquireSerializesAndReleases == %s
GatePreTransferOutsideMu == %s
GateLifecycleHooksOutsideMu == %s
GateNotifyChanClosesBeforeReplace == %s
GateAbortedReturnsWithoutSpin == %s
GateBaseWakeOnStall == %s
GateClearDropOnReleaseAtomic == %s
====
`,
		b(f.NotifyChanClosesBeforeReplace),
		b(f.DeliverNotifiesReadable),
		b(f.LockHalvesOrdersByHalfOrder),
		b(f.CloseTrackerFiresOutsideHalfMu),
		b(f.PipeHalfNeverLocksNetMu),
		b(f.BlockedWaitOmitsPeerCloseAndReadable),
		b(f.InflightCloseOmitsPeerClose),
		b(f.UnblockNotifiesReadAndWriteWake),
		b(f.HalfClosePreservesAndResetDiscards),
		b(f.InflightPreservedBeforeEOF),
		b(f.InflightDeadBytesAccountedOnClose),
		b(f.ResetAfterCloseIsNoOp),
		b(f.PartitionGatesPeerObservations),
		b(f.ObservedPeerSignalsStick),
		b(f.ResetCarriedToOtherHalf),
		b(f.BlockWakesPendingDial),
		b(f.QueuedDialWakesAccept),
		b(f.AcceptSkipsEndedDials),
		b(f.RulesReachOrphanedDials),
		b(f.ContextsCalledOutsideNetMu),
		b(f.StreamTeardownUnregistersFromNet),
		b(f.SchedulerFlushesBeforeLazyStart),
		b(f.SchedulerWakesOnEmptyOrEarlierHead),
		b(f.DeliverEnforcesQueueCap),
		b(f.HoldReleaseConservesAccounting),
		b(f.ReleaseForwardsHeldPackets),
		b(f.ReleaseDrainsHeldPackets),
		b(f.ReleaseFlushesBeforeLazyStart),
		b(f.ReleaseWakesOnEmptyOrEarlierHead),
		b(f.SchedulerSelectsWithoutDefaultSpin),
		b(f.NetCloseAndSchedulerExitCleanly),
		b(f.PacketReadFromSnapshotsUnderMuAndFlushesDue),
		b(f.OnPacketHookCalledOutsideNetMu),
		b(f.CloseOnceClosesDoneAndCachesErr),
		b(f.TeardownSerializesInFlightAndCachesResult),
		b(f.RunTeardownDefersClearAndCloseInFlight),
		b(f.ResetUnsupportedLeavesFaultConnOpen),
		b(f.AcceptIteratesPendingInFIFOOrder),
		b(f.UnregisterClearsBlockedDialListenerAndRetainsRefused),
		b(f.BlockedTimeoutAttributesNetAndListener),
		b(f.ResolveCancelsOnNetCloseAndDrainsAfterFunc),
		b(f.RefuseClearsUnblockedDialsUnderLock),
		b(f.HandshakeWaitsOutsideNetMuAndRespectsBlockers),
		b(f.HandshakeBlockedIgnoresClosedListener),
		b(f.OnAcceptHookCalledOutsideNetMu),
		b(f.NetCloseClosesAcceptedStream),
		b(f.CoreWriteTwoPhaseReserved),
		b(f.CoreBlockingFreezeAndRebase),
		b(f.CoreAbortLocalKeepsPeerOpen),
		b(f.CoreReadChecksCancelBeforeReady),
		b(f.D14BoundedBacklogAndHandshakeOrder),
		b(f.D15HostCrashAndPauseSemantics),
		b(f.GateNeverLocksNetMu),
		b(f.GateCtrlNotifiesCancelAndWake),
		b(f.GateAcquireSerializesAndRelease),
		b(f.GatePreTransferOutsideMu),
		b(f.GateLifecycleHooksOutsideMu),
		b(f.GateNotifyChanClosesBeforeRepl),
		b(f.GateAbortedReturnsWithoutSpin),
		b(f.GateBaseWakeOnStall),
		b(f.GateClearDropOnReleaseAtomic),
	)
}

func main() {
	os.Exit(run())
}

func run() int {
	thorough := flag.Bool("thorough", false, "run full-duplex bidirectional multi-actor TLC sweep instead of fast default check")
	strictDrift := flag.Bool("strict-drift", false, "exit non-zero if covered Go scopes drift from pinned SHA-256 digests")
	driftOnly := flag.Bool("drift-only", false, "check covered scope SHA-256 digests and Go AST facts without running TLC")
	exportDir := flag.String("export-dir", "", "optional scratch directory outside the repo to stage TLA+ files")
	workers := flag.Int("workers", min(max(runtime.NumCPU()/2, 1), 4), "number of TLC worker threads")
	modelFilter := flag.String("model", "all", "TLC model to run: all, WiretestSync, WiretestScheduler, WiretestFaultTeardown, WiretestDialQueue, or StreamctlGate")
	flag.Parse()

	if *modelFilter != "all" {
		switch *modelFilter {
		case "WiretestSync", "WiretestScheduler", "WiretestFaultTeardown", "WiretestDialQueue", "StreamctlGate":
		default:
			return failf("unknown --model %q (want all, WiretestSync, WiretestScheduler, WiretestFaultTeardown, WiretestDialQueue, or StreamctlGate)", *modelFilter)
		}
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return failf("resolve paths: runtime.Caller unavailable")
	}
	repoRoot, skillDir, err := checkscope.ResolvePaths(thisFile)
	if err != nil {
		return failf("resolve paths: %v", err)
	}

	driftReport, err := checkscope.CheckDigests(repoRoot, "Confirm WiretestSync.tla, WiretestScheduler.tla, WiretestFaultTeardown.tla, WiretestDialQueue.tla, and StreamctlGate.tla describe every modified path, rerun --thorough,", coveredScopes, nil, *strictDrift || *driftOnly)
	if err != nil {
		return failf("check covered digests: %v", err)
	}

	facts, err := extractCodeFacts(repoRoot)
	if err != nil {
		return failf("extract Go AST facts: %v", err)
	}
	printFacts(facts)

	if *driftOnly {
		ok := true
		if driftReport != "" {
			fmt.Fprintf(os.Stderr, "FAIL (--drift-only):\n%s", driftReport)
			ok = false
		}
		if failed := failedFacts(facts); len(failed) > 0 {
			fmt.Fprintf(os.Stderr, "FAIL (--drift-only): AST facts false: %s\n", strings.Join(failed, ", "))
			ok = false
		}
		if !ok {
			return 1
		}
		return 0
	}

	stageDir := *exportDir
	cleanup := func() {}
	if stageDir == "" {
		tmp, err := os.MkdirTemp("", "antlion-wiretest-tlc-*")
		if err != nil {
			return failf("create temp dir: %v", err)
		}
		stageDir = tmp
		cleanup = func() { _ = os.RemoveAll(tmp) }
	} else {
		absExport, err := filepath.Abs(stageDir)
		if err != nil {
			return failf("resolve export-dir: %v", err)
		}
		rel, relErr := filepath.Rel(repoRoot, absExport)
		if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return failf("--export-dir (%s) must point outside the repository (%s)", absExport, repoRoot)
		}
		if err := os.MkdirAll(absExport, 0o755); err != nil {
			return failf("create export-dir: %v", err)
		}
		stageDir = absExport
	}
	defer cleanup()

	modelDir := filepath.Join(skillDir, "model")
	for _, name := range []string{
		"WiretestSync.tla",
		"WiretestSync.cfg",
		"WiretestThorough.cfg",
		"WiretestChart.cfg",
		"WiretestView.mjs",
		"WiretestScheduler.tla",
		"WiretestScheduler.cfg",
		"WiretestSchedulerThorough.cfg",
		"WiretestSchedulerChart.cfg",
		"WiretestSchedulerView.mjs",
		"WiretestFaultTeardown.tla",
		"WiretestFaultTeardown.cfg",
		"WiretestFaultTeardownThorough.cfg",
		"WiretestFaultTeardownChart.cfg",
		"WiretestFaultTeardownView.mjs",
		"WiretestDialQueue.tla",
		"WiretestDialQueue.cfg",
		"WiretestDialQueueThorough.cfg",
		"WiretestDialQueueChart.cfg",
		"WiretestDialQueueView.mjs",
		"StreamctlGate.tla",
		"StreamctlGate.cfg",
		"StreamctlGateThorough.cfg",
	} {
		src := filepath.Join(modelDir, name)
		data, err := os.ReadFile(src)
		if err != nil {
			return failf("read %s: %v", src, err)
		}
		if err := os.WriteFile(filepath.Join(stageDir, name), data, 0o644); err != nil {
			return failf("write staged %s: %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(stageDir, "CodeFacts.tla"), []byte(facts.renderTLA()), 0o644); err != nil {
		return failf("write CodeFacts.tla: %v", err)
	}

	if *exportDir != "" {
		fmt.Printf("Staged TLA+ model and extracted CodeFacts.tla in %s\n", stageDir)
	}

	jarPath, err := resolveTLA2Tools()
	if err != nil {
		return failf("resolve tla2tools.jar: %v", err)
	}

	syncCfg := "WiretestSync.cfg"
	schedCfg := "WiretestScheduler.cfg"
	faultCfg := "WiretestFaultTeardown.cfg"
	dialCfg := "WiretestDialQueue.cfg"
	gateCfg := "StreamctlGate.cfg"
	if *thorough {
		syncCfg = "WiretestThorough.cfg"
		schedCfg = "WiretestSchedulerThorough.cfg"
		faultCfg = "WiretestFaultTeardownThorough.cfg"
		dialCfg = "WiretestDialQueueThorough.cfg"
		gateCfg = "StreamctlGateThorough.cfg"
	}

	models := []struct {
		name, spec, cfg string
	}{
		{"WiretestSync", "WiretestSync.tla", syncCfg},
		{"WiretestScheduler", "WiretestScheduler.tla", schedCfg},
		{"WiretestFaultTeardown", "WiretestFaultTeardown.tla", faultCfg},
		{"WiretestDialQueue", "WiretestDialQueue.tla", dialCfg},
		{"StreamctlGate", "StreamctlGate.tla", gateCfg},
	}
	allOK := true
	for _, m := range models {
		if *modelFilter != "all" && m.name != *modelFilter {
			continue
		}
		if !runTLCSpec(jarPath, stageDir, *workers, m.spec, m.cfg) {
			allOK = false
		}
	}
	if !allOK {
		return 1
	}
	if *strictDrift && driftReport != "" {
		fmt.Fprintf(os.Stderr, "FAIL (--strict-drift):\n%s", driftReport)
		return 1
	}
	return 0
}

func printFacts(facts extractedFacts) {
	fmt.Printf("Extracted Go AST facts:\n")
	fmt.Printf("  LockHalvesOrdersByHalfOrder                          = %v\n", facts.LockHalvesOrdersByHalfOrder)
	fmt.Printf("  CloseTrackerFiresOutsideHalfMu                       = %v\n", facts.CloseTrackerFiresOutsideHalfMu)
	fmt.Printf("  PipeHalfNeverLocksNetMu                              = %v\n", facts.PipeHalfNeverLocksNetMu)
	fmt.Printf("  BlockedWaitOmitsPeerCloseAndReadable                 = %v\n", facts.BlockedWaitOmitsPeerCloseAndReadable)
	fmt.Printf("  InflightCloseOmitsPeerClose                          = %v\n", facts.InflightCloseOmitsPeerClose)
	fmt.Printf("  UnblockNotifiesReadAndWriteWake                      = %v\n", facts.UnblockNotifiesReadAndWriteWake)
	fmt.Printf("  HalfClosePreservesAndResetDiscards                   = %v\n", facts.HalfClosePreservesAndResetDiscards)
	fmt.Printf("  InflightPreservedBeforeEOF                           = %v\n", facts.InflightPreservedBeforeEOF)
	fmt.Printf("  InflightDeadBytesAccountedOnClose                    = %v\n", facts.InflightDeadBytesAccountedOnClose)
	fmt.Printf("  ResetAfterCloseIsNoOp                                = %v\n", facts.ResetAfterCloseIsNoOp)
	fmt.Printf("  PartitionGatesPeerObservations                       = %v\n", facts.PartitionGatesPeerObservations)
	fmt.Printf("  ObservedPeerSignalsStick                             = %v\n", facts.ObservedPeerSignalsStick)
	fmt.Printf("  ResetCarriedToOtherHalf                              = %v\n", facts.ResetCarriedToOtherHalf)
	fmt.Printf("  BlockWakesPendingDial                                = %v\n", facts.BlockWakesPendingDial)
	fmt.Printf("  QueuedDialWakesAccept                                = %v\n", facts.QueuedDialWakesAccept)
	fmt.Printf("  AcceptSkipsEndedDials                                = %v\n", facts.AcceptSkipsEndedDials)
	fmt.Printf("  RulesReachOrphanedDials                              = %v\n", facts.RulesReachOrphanedDials)
	fmt.Printf("  ContextsCalledOutsideNetMu                           = %v\n", facts.ContextsCalledOutsideNetMu)
	fmt.Printf("  StreamTeardownUnregistersFromNet                     = %v\n", facts.StreamTeardownUnregistersFromNet)
	fmt.Printf("  SchedulerFlushesBeforeLazyStart                      = %v\n", facts.SchedulerFlushesBeforeLazyStart)
	fmt.Printf("  SchedulerWakesOnEmptyOrEarlierHead                   = %v\n", facts.SchedulerWakesOnEmptyOrEarlierHead)
	fmt.Printf("  DeliverEnforcesQueueCap                              = %v\n", facts.DeliverEnforcesQueueCap)
	fmt.Printf("  HoldReleaseConservesAccounting                       = %v\n", facts.HoldReleaseConservesAccounting)
	fmt.Printf("  ReleaseForwardsHeldPackets                           = %v\n", facts.ReleaseForwardsHeldPackets)
	fmt.Printf("  ReleaseDrainsHeldPackets                             = %v\n", facts.ReleaseDrainsHeldPackets)
	fmt.Printf("  ReleaseFlushesBeforeLazyStart                        = %v\n", facts.ReleaseFlushesBeforeLazyStart)
	fmt.Printf("  ReleaseWakesOnEmptyOrEarlierHead                     = %v\n", facts.ReleaseWakesOnEmptyOrEarlierHead)
	fmt.Printf("  DeliverNotifiesReadable                              = %v\n", facts.DeliverNotifiesReadable)
	fmt.Printf("  NotifyChanClosesBeforeReplace                        = %v\n", facts.NotifyChanClosesBeforeReplace)
	fmt.Printf("  SchedulerSelectsWithoutDefaultSpin                   = %v\n", facts.SchedulerSelectsWithoutDefaultSpin)
	fmt.Printf("  NetCloseAndSchedulerExitCleanly                      = %v\n", facts.NetCloseAndSchedulerExitCleanly)
	fmt.Printf("  PacketReadFromSnapshotsUnderMuAndFlushesDue          = %v\n", facts.PacketReadFromSnapshotsUnderMuAndFlushesDue)
	fmt.Printf("  OnPacketHookCalledOutsideNetMu                       = %v\n", facts.OnPacketHookCalledOutsideNetMu)
	fmt.Printf("  CloseOnceClosesDoneAndCachesErr                      = %v\n", facts.CloseOnceClosesDoneAndCachesErr)
	fmt.Printf("  TeardownSerializesInFlightAndCachesResult            = %v\n", facts.TeardownSerializesInFlightAndCachesResult)
	fmt.Printf("  RunTeardownDefersClearAndCloseInFlight               = %v\n", facts.RunTeardownDefersClearAndCloseInFlight)
	fmt.Printf("  ResetUnsupportedLeavesFaultConnOpen                  = %v\n", facts.ResetUnsupportedLeavesFaultConnOpen)
	fmt.Printf("  AcceptIteratesPendingInFIFOOrder                     = %v\n", facts.AcceptIteratesPendingInFIFOOrder)
	fmt.Printf("  UnregisterClearsBlockedDialListenerAndRetainsRefused = %v\n", facts.UnregisterClearsBlockedDialListenerAndRetainsRefused)
	fmt.Printf("  BlockedTimeoutAttributesNetAndListener               = %v\n", facts.BlockedTimeoutAttributesNetAndListener)
	fmt.Printf("  ResolveCancelsOnNetCloseAndDrainsAfterFunc           = %v\n", facts.ResolveCancelsOnNetCloseAndDrainsAfterFunc)
	fmt.Printf("  RefuseClearsUnblockedDialsUnderLock                  = %v\n", facts.RefuseClearsUnblockedDialsUnderLock)
	fmt.Printf("  HandshakeWaitsOutsideNetMuAndRespectsBlockers        = %v\n", facts.HandshakeWaitsOutsideNetMuAndRespectsBlockers)
	fmt.Printf("  HandshakeBlockedIgnoresClosedListener                = %v\n", facts.HandshakeBlockedIgnoresClosedListener)
	fmt.Printf("  OnAcceptHookCalledOutsideNetMu                       = %v\n", facts.OnAcceptHookCalledOutsideNetMu)
	fmt.Printf("  NetCloseClosesAcceptedStream                         = %v\n", facts.NetCloseClosesAcceptedStream)
	fmt.Printf("  CoreWriteTwoPhaseReserved                            = %v\n", facts.CoreWriteTwoPhaseReserved)
	fmt.Printf("  CoreBlockingFreezeAndRebase                          = %v\n", facts.CoreBlockingFreezeAndRebase)
	fmt.Printf("  CoreAbortLocalKeepsPeerOpen                          = %v\n", facts.CoreAbortLocalKeepsPeerOpen)
	fmt.Printf("  CoreReadChecksCancelBeforeReady                      = %v\n", facts.CoreReadChecksCancelBeforeReady)
	fmt.Printf("  D14BoundedBacklogAndHandshakeOrder                   = %v\n", facts.D14BoundedBacklogAndHandshakeOrder)
	fmt.Printf("  D15HostCrashAndPauseSemantics                        = %v\n", facts.D15HostCrashAndPauseSemantics)
	fmt.Printf("  GateNeverLocksNetMu                                  = %v\n", facts.GateNeverLocksNetMu)
	fmt.Printf("  GateCtrlNotifiesCancelAndWake                        = %v\n", facts.GateCtrlNotifiesCancelAndWake)
	fmt.Printf("  GateAcquireSerializesAndReleases                     = %v\n", facts.GateAcquireSerializesAndRelease)
	fmt.Printf("  GatePreTransferOutsideMu                             = %v\n", facts.GatePreTransferOutsideMu)
	fmt.Printf("  GateLifecycleHooksOutsideMu                          = %v\n", facts.GateLifecycleHooksOutsideMu)
	fmt.Printf("  GateNotifyChanClosesBeforeReplace                    = %v\n", facts.GateNotifyChanClosesBeforeRepl)
	fmt.Printf("  GateAbortedReturnsWithoutSpin                        = %v\n", facts.GateAbortedReturnsWithoutSpin)
	fmt.Printf("  GateBaseWakeOnStall                                  = %v\n", facts.GateBaseWakeOnStall)
	fmt.Printf("  GateClearDropOnReleaseAtomic                         = %v\n", facts.GateClearDropOnReleaseAtomic)
}

func failedFacts(f extractedFacts) []string {
	checks := []struct {
		name string
		ok   bool
	}{
		{"NotifyChanClosesBeforeReplace", f.NotifyChanClosesBeforeReplace},
		{"LockHalvesOrdersByHalfOrder", f.LockHalvesOrdersByHalfOrder},
		{"CloseTrackerFiresOutsideHalfMu", f.CloseTrackerFiresOutsideHalfMu},
		{"PipeHalfNeverLocksNetMu", f.PipeHalfNeverLocksNetMu},
		{"BlockedWaitOmitsPeerCloseAndReadable", f.BlockedWaitOmitsPeerCloseAndReadable},
		{"InflightCloseOmitsPeerClose", f.InflightCloseOmitsPeerClose},
		{"UnblockNotifiesReadAndWriteWake", f.UnblockNotifiesReadAndWriteWake},
		{"HalfClosePreservesAndResetDiscards", f.HalfClosePreservesAndResetDiscards},
		{"InflightPreservedBeforeEOF", f.InflightPreservedBeforeEOF},
		{"InflightDeadBytesAccountedOnClose", f.InflightDeadBytesAccountedOnClose},
		{"ResetAfterCloseIsNoOp", f.ResetAfterCloseIsNoOp},
		{"PartitionGatesPeerObservations", f.PartitionGatesPeerObservations},
		{"ObservedPeerSignalsStick", f.ObservedPeerSignalsStick},
		{"ResetCarriedToOtherHalf", f.ResetCarriedToOtherHalf},
		{"BlockWakesPendingDial", f.BlockWakesPendingDial},
		{"QueuedDialWakesAccept", f.QueuedDialWakesAccept},
		{"AcceptSkipsEndedDials", f.AcceptSkipsEndedDials},
		{"RulesReachOrphanedDials", f.RulesReachOrphanedDials},
		{"ContextsCalledOutsideNetMu", f.ContextsCalledOutsideNetMu},
		{"StreamTeardownUnregistersFromNet", f.StreamTeardownUnregistersFromNet},
		{"OnAcceptHookCalledOutsideNetMu", f.OnAcceptHookCalledOutsideNetMu},
		{"NetCloseClosesAcceptedStream", f.NetCloseClosesAcceptedStream},
		{"CoreWriteTwoPhaseReserved", f.CoreWriteTwoPhaseReserved},
		{"CoreBlockingFreezeAndRebase", f.CoreBlockingFreezeAndRebase},
		{"CoreAbortLocalKeepsPeerOpen", f.CoreAbortLocalKeepsPeerOpen},
		{"CoreReadChecksCancelBeforeReady", f.CoreReadChecksCancelBeforeReady},
		{"DeliverNotifiesReadable", f.DeliverNotifiesReadable},
		{"SchedulerFlushesBeforeLazyStart", f.SchedulerFlushesBeforeLazyStart},
		{"SchedulerWakesOnEmptyOrEarlierHead", f.SchedulerWakesOnEmptyOrEarlierHead},
		{"DeliverEnforcesQueueCap", f.DeliverEnforcesQueueCap},
		{"HoldReleaseConservesAccounting", f.HoldReleaseConservesAccounting},
		{"ReleaseForwardsHeldPackets", f.ReleaseForwardsHeldPackets},
		{"ReleaseDrainsHeldPackets", f.ReleaseDrainsHeldPackets},
		{"ReleaseFlushesBeforeLazyStart", f.ReleaseFlushesBeforeLazyStart},
		{"ReleaseWakesOnEmptyOrEarlierHead", f.ReleaseWakesOnEmptyOrEarlierHead},
		{"SchedulerSelectsWithoutDefaultSpin", f.SchedulerSelectsWithoutDefaultSpin},
		{"NetCloseAndSchedulerExitCleanly", f.NetCloseAndSchedulerExitCleanly},
		{"PacketReadFromSnapshotsUnderMuAndFlushesDue", f.PacketReadFromSnapshotsUnderMuAndFlushesDue},
		{"OnPacketHookCalledOutsideNetMu", f.OnPacketHookCalledOutsideNetMu},
		{"CloseOnceClosesDoneAndCachesErr", f.CloseOnceClosesDoneAndCachesErr},
		{"TeardownSerializesInFlightAndCachesResult", f.TeardownSerializesInFlightAndCachesResult},
		{"RunTeardownDefersClearAndCloseInFlight", f.RunTeardownDefersClearAndCloseInFlight},
		{"ResetUnsupportedLeavesFaultConnOpen", f.ResetUnsupportedLeavesFaultConnOpen},
		{"AcceptIteratesPendingInFIFOOrder", f.AcceptIteratesPendingInFIFOOrder},
		{"UnregisterClearsBlockedDialListenerAndRetainsRefused", f.UnregisterClearsBlockedDialListenerAndRetainsRefused},
		{"BlockedTimeoutAttributesNetAndListener", f.BlockedTimeoutAttributesNetAndListener},
		{"ResolveCancelsOnNetCloseAndDrainsAfterFunc", f.ResolveCancelsOnNetCloseAndDrainsAfterFunc},
		{"RefuseClearsUnblockedDialsUnderLock", f.RefuseClearsUnblockedDialsUnderLock},
		{"HandshakeWaitsOutsideNetMuAndRespectsBlockers", f.HandshakeWaitsOutsideNetMuAndRespectsBlockers},
		{"HandshakeBlockedIgnoresClosedListener", f.HandshakeBlockedIgnoresClosedListener},
		{"D14BoundedBacklogAndHandshakeOrder", f.D14BoundedBacklogAndHandshakeOrder},
		{"D15HostCrashAndPauseSemantics", f.D15HostCrashAndPauseSemantics},
		{"GateNeverLocksNetMu", f.GateNeverLocksNetMu},
		{"GateCtrlNotifiesCancelAndWake", f.GateCtrlNotifiesCancelAndWake},
		{"GateAcquireSerializesAndReleases", f.GateAcquireSerializesAndRelease},
		{"GatePreTransferOutsideMu", f.GatePreTransferOutsideMu},
		{"GateLifecycleHooksOutsideMu", f.GateLifecycleHooksOutsideMu},
		{"GateNotifyChanClosesBeforeReplace", f.GateNotifyChanClosesBeforeRepl},
		{"GateAbortedReturnsWithoutSpin", f.GateAbortedReturnsWithoutSpin},
		{"GateBaseWakeOnStall", f.GateBaseWakeOnStall},
		{"GateClearDropOnReleaseAtomic", f.GateClearDropOnReleaseAtomic},
	}
	var out []string
	for _, c := range checks {
		if !c.ok {
			out = append(out, c.name)
		}
	}
	return out
}

func resolveTLA2Tools() (string, error) {
	if env := os.Getenv("TLA2TOOLS_JAR"); env != "" {
		ok, err := verifySHA256(env, tlaSHA256)
		if err != nil {
			return "", fmt.Errorf("verify TLA2TOOLS_JAR (%s): %w", env, err)
		}
		if !ok {
			return "", fmt.Errorf("TLA2TOOLS_JAR (%s) SHA-256 mismatch: want %s", env, tlaSHA256)
		}
		return env, nil
	}

	var targetJar string
	if home, err := os.UserHomeDir(); err == nil {
		dotCacheJar := filepath.Join(home, ".cache", "antlion-tla", "tla2tools-"+tlaVersion+".jar")
		if ok, _ := verifySHA256(dotCacheJar, tlaSHA256); ok {
			return dotCacheJar, nil
		}
		targetJar = dotCacheJar

		miseJar := filepath.Join(home, ".local", "share", "mise", "installs", "http-tla2tools", tlaVersion, "tla2tools.jar")
		if ok, _ := verifySHA256(miseJar, tlaSHA256); ok {
			return miseJar, nil
		}
	}

	cacheBase, err := os.UserCacheDir()
	if err != nil {
		cacheBase = os.TempDir()
	}
	userCacheJar := filepath.Join(cacheBase, "antlion-tla", "tla2tools-"+tlaVersion+".jar")
	if ok, _ := verifySHA256(userCacheJar, tlaSHA256); ok {
		return userCacheJar, nil
	}
	if targetJar == "" {
		targetJar = userCacheJar
	}

	fmt.Printf("Downloading pinned tla2tools.jar v%s...\n", tlaVersion)
	if err := os.MkdirAll(filepath.Dir(targetJar), 0o755); err != nil {
		return "", err
	}
	resp, err := http.Get(tlaURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %s", tlaURL, resp.Status)
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != tlaSHA256 {
		return "", fmt.Errorf("tla2tools.jar SHA-256 mismatch: got %s, want %s", got, tlaSHA256)
	}
	if err := os.WriteFile(targetJar, data, 0o644); err != nil {
		return "", err
	}
	return targetJar, nil
}

func verifySHA256(path, wantHex string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == wantHex, nil
}

func runTLCSpec(jarPath, stageDir string, workers int, specName, cfgName string) bool {
	metaDir := filepath.Join(stageDir, ".tlc-"+strings.TrimSuffix(specName, ".tla"))
	defer func() { _ = os.RemoveAll(metaDir) }()
	javaTmp, err := os.MkdirTemp("", "antlion-tlc-tmp-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL (%s): create java.io.tmpdir: %v\n", cfgName, err)
		return false
	}
	defer func() { _ = os.RemoveAll(javaTmp) }()

	start := time.Now()
	cmd := exec.Command(
		"java",
		"-Djava.io.tmpdir="+javaTmp,
		"-XX:+UseParallelGC",
		"-cp", jarPath,
		"tlc2.TLC",
		"-workers", strconv.Itoa(workers),
		"-metadir", metaDir,
		"-cleanup",
		"-config", cfgName,
		specName,
	)
	cmd.Dir = stageDir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	elapsed := time.Since(start).Round(10 * time.Millisecond)
	return reportTLCResult(cfgName, elapsed, out.String(), runErr)
}

func reportTLCResult(cfgName string, elapsed time.Duration, raw string, runErr error) bool {
	lines := strings.Split(raw, "\n")
	var statsLine string
	var errLines []string
	inTrace := false
	for _, ln := range lines {
		trimmed := strings.TrimRight(ln, "\r")
		if strings.Contains(trimmed, "distinct states found") && strings.Contains(trimmed, "states generated") {
			statsLine = strings.TrimSpace(trimmed)
		}
		if strings.HasPrefix(trimmed, "Error:") {
			errLines = append(errLines, trimmed)
			inTrace = true
			continue
		}
		if inTrace {
			if strings.HasPrefix(trimmed, "Finished computing") || strings.Contains(trimmed, "states generated,") {
				inTrace = false
				continue
			}
			errLines = append(errLines, trimmed)
		}
	}

	if runErr == nil && len(errLines) == 0 {
		fmt.Printf("PASS (%s, %v): %s\n", cfgName, elapsed, statsLine)
		return true
	}

	fmt.Fprintf(os.Stderr, "FAIL (%s, %v): %s\n", cfgName, elapsed, statsLine)
	for _, ln := range errLines {
		fmt.Fprintln(os.Stderr, ln)
	}
	if len(errLines) == 0 || strings.Contains(raw, "Parsing or semantic analysis failed.") {
		fmt.Fprintln(os.Stderr, raw)
	}
	return false
}

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "wiretest-synchronization: "+format+"\n", args...)
	return 2
}

func extractCodeFacts(repoRoot string) (extractedFacts, error) {
	fset := token.NewFileSet()
	corePkg, err := checkscope.ParseMergedScope(fset, repoRoot, coveredScopes[0])
	if err != nil {
		return extractedFacts{}, err
	}
	streamctlPkg, err := checkscope.ParseMergedScope(fset, repoRoot, coveredScopes[1])
	if err != nil {
		return extractedFacts{}, err
	}
	wiretestPkg, err := checkscope.ParseMergedScope(fset, repoRoot, coveredScopes[2])
	if err != nil {
		return extractedFacts{}, err
	}

	if !checkWaitDeadline(corePkg, "WaitDeadline", []string{"stop", "ch1", "ch2", "ch3", "timerC"}) ||
		!checkWaitDeadline(corePkg, "WaitDeadline7", []string{"ch1", "ch2", "ch3", "ch4", "ch5", "ch6", "ch7", "timerC"}) ||
		!checkWaitDeadline(streamctlPkg, "waitDeadline7", []string{"ch1", "ch2", "ch3", "ch4", "ch5", "ch6", "ch7", "timerC"}) ||
		!checkWaitDeadline(wiretestPkg, "waitDeadline", []string{"ch1", "ch2", "ch3", "ch4", "timerC"}) {
		return extractedFacts{}, fmt.Errorf("waitDeadline helpers must block on all wake channels and timerC")
	}

	queueCap, readable, skipsClosed := checkDelivery(corePkg, wiretestPkg)
	if !skipsClosed {
		return extractedFacts{}, fmt.Errorf("deliverLocked must reject missing or closed endpoints before enqueue")
	}

	release := checkReleaseForwarding(findMethod(wiretestPkg, "Net", "Release"))
	releaseAll := checkReleaseForwarding(findMethod(wiretestPkg, "Net", "ReleaseAll"))
	if !release.clearsRules || !releaseAll.clearsRules {
		return extractedFacts{}, fmt.Errorf("Release and ReleaseAll must remove covered hold rules before collecting packets")
	}

	if err := checkWrapLiveControls(wiretestPkg, wiretestPkg); err != nil {
		return extractedFacts{}, err
	}
	onPacketOutsideNetMu, err := checkPacketPolicyOutsideNetMu(wiretestPkg)
	if err != nil {
		return extractedFacts{}, err
	}
	onAcceptOutsideNetMu, err := checkConnHooksOutsideNetMu(wiretestPkg)
	if err != nil {
		return extractedFacts{}, err
	}

	schedule := findMethod(wiretestPkg, "Net", "scheduleReleasedLocked")

	return extractedFacts{
		NotifyChanClosesBeforeReplace: checkNotifyChan(corePkg, "NotifyChan") &&
			checkNotifyChan(streamctlPkg, "notifyChan"),
		LockHalvesOrdersByHalfOrder:          checkLockHalvesOrder(corePkg),
		CloseTrackerFiresOutsideHalfMu:       checkCloseTrackerOutsideHalfMu(corePkg, wiretestPkg),
		PipeHalfNeverLocksNetMu:              checkPipeHalfNeverLocksNetMu(corePkg, wiretestPkg),
		BlockedWaitOmitsPeerCloseAndReadable: checkBlockedWaitOmitsPeerChans(corePkg),
		InflightCloseOmitsPeerClose:          checkInflightCloseOmitsPeerClose(corePkg),
		UnblockNotifiesReadAndWriteWake:      checkUnblockNotifiesWakes(corePkg, wiretestPkg, wiretestPkg),
		HalfClosePreservesAndResetDiscards:   checkHalfCloseAndReset(corePkg),
		InflightPreservedBeforeEOF:           checkInflightPreservedBeforeEOF(corePkg),
		InflightDeadBytesAccountedOnClose:    checkInflightDeadBytesAccountedOnClose(corePkg),
		ResetAfterCloseIsNoOp:                checkResetAfterCloseIsNoOp(corePkg, wiretestPkg),
		PartitionGatesPeerObservations:       checkPartitionGatesPeerObs(corePkg, wiretestPkg),
		ObservedPeerSignalsStick:             checkObservedSignalsStick(corePkg),
		ResetCarriedToOtherHalf:              checkResetCarriedToOtherHalf(corePkg),
		BlockWakesPendingDial:                checkBlockWakesPendingDial(wiretestPkg),
		QueuedDialWakesAccept:                checkQueuedDialWakesAccept(wiretestPkg),
		AcceptSkipsEndedDials:                checkAcceptSkipsEndedDials(wiretestPkg),
		RulesReachOrphanedDials:              checkRulesReachOrphanedDials(wiretestPkg),
		ContextsCalledOutsideNetMu:           checkContextsOutsideNetMu(wiretestPkg),
		StreamTeardownUnregistersFromNet:     checkStreamTeardownRegistry(corePkg, wiretestPkg, wiretestPkg),
		OnAcceptHookCalledOutsideNetMu:       onAcceptOutsideNetMu,
		NetCloseClosesAcceptedStream:         checkNetCloseClosesAcceptedStream(wiretestPkg),
		CoreWriteTwoPhaseReserved:            checkCoreWriteTwoPhaseReserved(corePkg, wiretestPkg),
		CoreBlockingFreezeAndRebase:          checkCoreBlockingFreezeAndRebase(corePkg),
		CoreAbortLocalKeepsPeerOpen:          checkCoreAbortLocalKeepsPeerOpen(corePkg),
		CoreReadChecksCancelBeforeReady:      checkCoreReadChecksCancelBeforeReady(corePkg),

		DeliverNotifiesReadable:                     readable,
		SchedulerFlushesBeforeLazyStart:             checkSchedulerFlushesBeforeLazyStart(corePkg, wiretestPkg),
		SchedulerWakesOnEmptyOrEarlierHead:          checkSchedulerWakesOnEmptyOrEarlierHead(corePkg, wiretestPkg),
		DeliverEnforcesQueueCap:                     queueCap,
		HoldReleaseConservesAccounting:              checkHoldReleaseAccounting(wiretestPkg),
		ReleaseForwardsHeldPackets:                  release.forwards && releaseAll.forwards,
		ReleaseDrainsHeldPackets:                    release.drains && releaseAll.drains,
		ReleaseFlushesBeforeLazyStart:               checkReleasedFlushBeforeLazyStart(schedule),
		ReleaseWakesOnEmptyOrEarlierHead:            checkReleasedWakesOnEmptyOrEarlierHead(schedule),
		SchedulerSelectsWithoutDefaultSpin:          checkSchedulerLoopShape(corePkg, false),
		NetCloseAndSchedulerExitCleanly:             checkNetCloseAndSchedulerExitCleanly(corePkg, wiretestPkg),
		PacketReadFromSnapshotsUnderMuAndFlushesDue: checkPacketReadFromSnapshotsAndFlushes(corePkg, wiretestPkg),
		OnPacketHookCalledOutsideNetMu:              onPacketOutsideNetMu,

		CloseOnceClosesDoneAndCachesErr:           checkCloseOnce(wiretestPkg),
		TeardownSerializesInFlightAndCachesResult: checkTeardownSerializesInFlight(wiretestPkg),
		RunTeardownDefersClearAndCloseInFlight:    checkRunTeardownDefer(wiretestPkg),
		ResetUnsupportedLeavesFaultConnOpen:       checkResetUnsupportedLeavesOpen(wiretestPkg),

		AcceptIteratesPendingInFIFOOrder:                     checkAcceptIteratesPendingFIFO(wiretestPkg),
		UnregisterClearsBlockedDialListenerAndRetainsRefused: checkUnregisterClearsBlockedDialListener(wiretestPkg),
		BlockedTimeoutAttributesNetAndListener:               checkBlockedTimeoutAttribution(wiretestPkg),
		ResolveCancelsOnNetCloseAndDrainsAfterFunc:           checkResolveCancelsOnNetClose(wiretestPkg),
		RefuseClearsUnblockedDialsUnderLock:                  checkRefuseClearsUnblockedDialsUnderLock(wiretestPkg),
		HandshakeWaitsOutsideNetMuAndRespectsBlockers:        checkHandshakeWaitsOutsideNetMuAndRespectsBlockers(wiretestPkg),
		HandshakeBlockedIgnoresClosedListener:                checkHandshakeBlockedIgnoresClosedListener(wiretestPkg),
		D14BoundedBacklogAndHandshakeOrder:                   checkD14BoundedBacklogAndHandshakeOrder(wiretestPkg),
		D15HostCrashAndPauseSemantics:                        checkD15HostCrashAndPauseSemantics(wiretestPkg, wiretestPkg),

		GateNeverLocksNetMu:             checkGateNeverLocksNetMu(streamctlPkg),
		GateCtrlNotifiesCancelAndWake:   checkGateCtrlNotifiesCancelAndWake(streamctlPkg),
		GateAcquireSerializesAndRelease: checkGateAcquireSerializesAndRelease(streamctlPkg),
		GatePreTransferOutsideMu:        checkGatePreTransferOutsideMu(streamctlPkg, wiretestPkg, wiretestPkg),
		GateLifecycleHooksOutsideMu:     checkGateLifecycleHooksOutsideMu(streamctlPkg, wiretestPkg, wiretestPkg),
		GateNotifyChanClosesBeforeRepl:  checkNotifyChan(streamctlPkg, "notifyChan"),
		GateAbortedReturnsWithoutSpin:   checkGateAbortedReturnsWithoutSpin(streamctlPkg, wiretestPkg),
		GateBaseWakeOnStall:             checkGateBaseWakeOnStall(streamctlPkg, wiretestPkg),
		GateClearDropOnReleaseAtomic:    checkGateClearDropOnReleaseAtomic(streamctlPkg),
	}, nil
}

// ---------- AST helpers ----------

func matchesNode(node ast.Node, want string) bool {
	var buf bytes.Buffer
	return format.Node(&buf, token.NewFileSet(), node) == nil && buf.String() == want
}

func nodeString(node ast.Node) string {
	var buf bytes.Buffer
	if format.Node(&buf, token.NewFileSet(), node) != nil {
		return ""
	}
	return buf.String()
}

func hasStmts(b *ast.BlockStmt, want ...string) bool {
	if b == nil {
		return false
	}
	for _, stmt := range b.List {
		if len(want) > 0 && matchesNode(stmt, want[0]) {
			want = want[1:]
		}
	}
	return len(want) == 0
}

func nodeHasKeyValue(node ast.Node, key, val string) bool {
	if node == nil {
		return false
	}
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		if nodeString(kv.Key) == key && nodeString(kv.Value) == val {
			found = true
			return false
		}
		return true
	})
	return found
}

func nodeContainsText(node ast.Node, substr string) bool {
	return node != nil && strings.Contains(nodeString(node), substr)
}

func methodHasText(file *ast.File, recv, method string, substrs ...string) bool {
	fn := findMethod(file, recv, method)
	if fn == nil || fn.Body == nil {
		return false
	}
	s := nodeString(fn.Body)
	for _, sub := range substrs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

func methodHasStmts(file *ast.File, recv, method string, want ...string) bool {
	fn := findMethod(file, recv, method)
	return fn != nil && hasStmts(fn.Body, want...)
}

func findFunc(file *ast.File, name string) *ast.FuncDecl {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Name.Name == name {
			return fn
		}
	}
	return nil
}

func findMethod(file *ast.File, recvName, methodName string) *ast.FuncDecl {
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && recvTypeName(fn.Recv) == recvName && fn.Name.Name == methodName {
			return fn
		}
	}
	return nil
}

func recvTypeName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	t := fl.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if idx, ok := t.(*ast.IndexExpr); ok {
		t = idx.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func findFirstForLoop(fn *ast.FuncDecl) *ast.ForStmt {
	if fn == nil || fn.Body == nil {
		return nil
	}
	for _, stmt := range fn.Body.List {
		if fs, ok := stmt.(*ast.ForStmt); ok {
			return fs
		}
	}
	return nil
}

func isSelectorCall(call *ast.CallExpr, field, method string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != method {
		return false
	}
	switch x := sel.X.(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name == field
	case *ast.Ident:
		return x.Name == field
	}
	return false
}

func isTopLevelSelectorCall(stmt ast.Stmt, field, method string) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	return ok && isSelectorCall(call, field, method)
}

func isDeferSelectorCall(stmt ast.Stmt, field, method string) bool {
	ds, ok := stmt.(*ast.DeferStmt)
	return ok && isSelectorCall(ds.Call, field, method)
}

func isGoMethodStmt(stmt ast.Stmt, method string) bool {
	gs, ok := stmt.(*ast.GoStmt)
	if !ok {
		return false
	}
	sel, ok := gs.Call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == method
}

func isTopLevelMethodCall(stmt ast.Stmt, method string) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == method
}

func blockHasDeferUnlock(b *ast.BlockStmt) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		ds, ok := n.(*ast.DeferStmt)
		if !ok {
			return true
		}
		if sel, ok := ds.Call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Unlock" {
			found = true
			return false
		}
		return true
	})
	return found
}

func nodeCallsSelector(node ast.Node, field, method string) bool {
	if node == nil {
		return false
	}
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isSelectorCall(call, field, method) {
			found = true
			return false
		}
		return true
	})
	return found
}

func nodeCallsMethod(node ast.Node, method string) bool {
	if node == nil {
		return false
	}
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == method {
			found = true
			return false
		}
		return true
	})
	return found
}

func blockCallsMethod(b *ast.BlockStmt, method string) bool {
	return b != nil && nodeCallsMethod(b, method)
}

func stmtCallsMethod(stmt ast.Stmt, method string) bool {
	return nodeCallsMethod(stmt, method)
}

func findFuncCallInStmt(stmt ast.Stmt, funcName string) *ast.CallExpr {
	var found *ast.CallExpr
	ast.Inspect(stmt, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == funcName {
			found = call
			return false
		}
		return true
	})
	return found
}

func exprMentionsIdent(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func exprMentionsSelector(e ast.Expr, selName string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == selName {
			found = true
			return false
		}
		return true
	})
	return found
}

func nodeMentionsSelector(node ast.Node, selName string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == selName {
			found = true
			return false
		}
		return true
	})
	return found
}

func nodeAssignsField(node ast.Node, field string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range as.Lhs {
			if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func nodeCallsIdentOrSelector(node ast.Node, ident, sel string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			if ident != "" && fun.Name == ident {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if sel != "" && fun.Sel.Name == sel {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isRecvIdentStmt(stmt ast.Stmt, ident string) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	u, ok := es.X.(*ast.UnaryExpr)
	if !ok || u.Op != token.ARROW {
		return false
	}
	id, ok := u.X.(*ast.Ident)
	return ok && id.Name == ident
}

func isRecvSelectorStmt(stmt ast.Stmt, recvIdent, field string) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	u, ok := es.X.(*ast.UnaryExpr)
	if !ok || u.Op != token.ARROW {
		return false
	}
	sel, ok := u.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != field {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == recvIdent
}

func isFieldSelectorExpr(e ast.Expr, field string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == field
}

func isRecvFieldExpr(e ast.Expr, recvIdent, field string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != field {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == recvIdent
}

func isNegatedIdent(e ast.Expr, name string) bool {
	u, ok := e.(*ast.UnaryExpr)
	if !ok || u.Op != token.NOT {
		return false
	}
	id, ok := u.X.(*ast.Ident)
	return ok && id.Name == name
}

func isNegatedFieldExpr(e ast.Expr, field string) bool {
	u, ok := e.(*ast.UnaryExpr)
	if !ok || u.Op != token.NOT {
		return false
	}
	sel, ok := u.X.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == field
}

func isBlockedIdentOrField(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name == "blocked"
	case *ast.SelectorExpr:
		return v.Sel.Name == "blocked"
	default:
		return false
	}
}

func isNegatedBlockedCond(e ast.Expr) bool {
	u, ok := e.(*ast.UnaryExpr)
	return ok && u.Op == token.NOT && isBlockedIdentOrField(u.X)
}

func isLenFieldCall(e ast.Expr, field string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "len" {
		return false
	}
	return isFieldSelectorExpr(call.Args[0], field)
}

func isLenFieldGreaterZero(e ast.Expr, field string) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.GTR {
		return false
	}
	lit, ok := bin.Y.(*ast.BasicLit)
	return ok && lit.Kind == token.INT && lit.Value == "0" && isLenFieldCall(bin.X, field)
}

func blockAssignsIdentNil(b *ast.BlockStmt, name string) bool {
	if b == nil {
		return false
	}
	for _, stmt := range b.List {
		as, ok := stmt.(*ast.AssignStmt)
		if !ok {
			continue
		}
		for i, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name != name || i >= len(as.Rhs) {
				continue
			}
			if rhs, ok := as.Rhs[i].(*ast.Ident); ok && rhs.Name == "nil" {
				return true
			}
		}
	}
	return false
}

func stmtAssignsIdent(stmt ast.Stmt, name string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range as.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func stmtAssignsSelectorField(stmt ast.Stmt, field string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, lhs := range as.Lhs {
		if isFieldSelectorExpr(lhs, field) {
			return true
		}
	}
	return false
}

func blockAssignsFieldBool(b *ast.BlockStmt, field string, want bool) bool {
	wantStr := "false"
	if want {
		wantStr = "true"
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range as.Lhs {
			sel, ok := lhs.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != field || i >= len(as.Rhs) {
				continue
			}
			if id, ok := as.Rhs[i].(*ast.Ident); ok && id.Name == wantStr {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func blockAssignsFieldIdent(b *ast.BlockStmt, field, ident string) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range as.Lhs {
			sel, ok := lhs.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != field || i >= len(as.Rhs) {
				continue
			}
			if id, ok := as.Rhs[i].(*ast.Ident); ok && id.Name == ident {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func blockAssignsFieldInt(b *ast.BlockStmt, field string, want int) bool {
	wantStr := strconv.Itoa(want)
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range as.Lhs {
			sel, ok := lhs.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != field || i >= len(as.Rhs) {
				continue
			}
			if lit, ok := as.Rhs[i].(*ast.BasicLit); ok && lit.Kind == token.INT && lit.Value == wantStr {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func blockClearsBufferField(b *ast.BlockStmt, field string) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != field || i >= len(s.Rhs) {
					continue
				}
				if comp, ok := s.Rhs[i].(*ast.CompositeLit); ok && len(comp.Elts) == 0 {
					found = true
					return false
				}
			}
		case *ast.CallExpr:
			if isSelectorCall(s, field, "Reset") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func blockClosesChanField(b *ast.BlockStmt, field string) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "close" {
			return true
		}
		if sel, ok := call.Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == field {
			found = true
			return false
		}
		return true
	})
	return found
}

func blockNotifiesChanField(b *ast.BlockStmt, field string) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		isNotify := false
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			isNotify = fn.Name == "notifyChan" || fn.Name == "NotifyChan"
		case *ast.SelectorExpr:
			isNotify = fn.Sel.Name == "NotifyChan"
		}
		if !isNotify {
			return true
		}
		u, ok := call.Args[0].(*ast.UnaryExpr)
		if !ok || u.Op != token.AND {
			return true
		}
		if sel, ok := u.X.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
			found = true
			return false
		}
		return true
	})
	return found
}

func blockCallsSelectorIntArg(b *ast.BlockStmt, field, method string, want int) bool {
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !isSelectorCall(call, field, method) {
			return true
		}
		if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.INT && lit.Value == strconv.Itoa(want) {
			found = true
			return false
		}
		return true
	})
	return found
}

func muLockedRegion(b *ast.BlockStmt) *ast.BlockStmt {
	if b == nil {
		return nil
	}
	lockIdx := -1
	unlockIdx := -1
	deferUnlock := false
	for i, stmt := range b.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
			continue
		}
		if lockIdx >= 0 && unlockIdx < 0 {
			if isDeferSelectorCall(stmt, "mu", "Unlock") {
				deferUnlock = true
				continue
			}
			if isTopLevelSelectorCall(stmt, "mu", "Unlock") {
				unlockIdx = i
				break
			}
		}
	}
	if lockIdx < 0 {
		return nil
	}
	if unlockIdx > lockIdx {
		return &ast.BlockStmt{List: b.List[lockIdx+1 : unlockIdx]}
	}
	if deferUnlock {
		return &ast.BlockStmt{List: b.List[lockIdx+1:]}
	}
	return nil
}

func callsMethodUnderMu(b *ast.BlockStmt, method string) bool {
	region := muLockedRegion(b)
	return region != nil && blockCallsMethod(region, method)
}

func stmtCallsBuiltinOnField(stmt ast.Stmt, builtinName, field string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 1 {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != builtinName {
			return true
		}
		if sel, ok := call.Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == field {
			found = true
			return false
		}
		return true
	})
	return found
}

func callsDeleteOnFieldUnderMu(b *ast.BlockStmt, field string) bool {
	region := muLockedRegion(b)
	if region == nil {
		return false
	}
	for _, stmt := range region.List {
		if stmtCallsBuiltinOnField(stmt, "delete", field) {
			return true
		}
	}
	return false
}

func callsClearOnFieldUnderMu(b *ast.BlockStmt, field string) bool {
	region := muLockedRegion(b)
	if region == nil {
		return false
	}
	for _, stmt := range region.List {
		if stmtCallsBuiltinOnField(stmt, "clear", field) {
			return true
		}
	}
	return false
}

func blockHasReturn(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	for _, s := range b.List {
		if _, ok := s.(*ast.ReturnStmt); ok {
			return true
		}
	}
	return false
}

func blockReturnsSelector(b *ast.BlockStmt, pkgIdent, selName string) bool {
	if b == nil {
		return false
	}
	for _, s := range b.List {
		ret, ok := s.(*ast.ReturnStmt)
		if !ok {
			continue
		}
		for _, r := range ret.Results {
			sel, ok := r.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != selName {
				continue
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == pkgIdent {
				return true
			}
		}
	}
	return false
}

func blockUnlocksMuAndReturns(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	unlockIdx := -1
	retIdx := -1
	for i, s := range b.List {
		if unlockIdx < 0 && isTopLevelSelectorCall(s, "mu", "Unlock") {
			unlockIdx = i
		}
		if _, ok := s.(*ast.ReturnStmt); ok && retIdx < 0 {
			retIdx = i
		}
	}
	return unlockIdx >= 0 && retIdx > unlockIdx
}

func blockIncSelectorField(b *ast.BlockStmt, field string) bool {
	if b == nil {
		return false
	}
	for _, s := range b.List {
		inc, ok := s.(*ast.IncDecStmt)
		if ok && inc.Tok == token.INC && isFieldSelectorExpr(inc.X, field) {
			return true
		}
	}
	return false
}

func terminates(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	_, ok := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ok
}

func usesNames(node ast.Node, names ...string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && slices.Contains(names, id.Name) {
			found = true
		}
		return !found
	})
	return found
}

// ---------- Core & notify checks ----------

func checkNotifyChan(file *ast.File, name string) bool {
	fn := findFunc(file, name)
	if fn == nil || fn.Body == nil || len(fn.Body.List) != 2 ||
		len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
		return false
	}
	param := fn.Type.Params.List[0].Names[0].Name
	for i, want := range []string{"close(*" + param + ")", "*" + param + " = make(chan struct{})"} {
		if !matchesNode(fn.Body.List[i], want) {
			return false
		}
	}
	return true
}

func checkWaitDeadline(file *ast.File, name string, arms []string) bool {
	fn := findFunc(file, name)
	if fn == nil || fn.Body == nil {
		return false
	}
	var sel *ast.SelectStmt
	for _, stmt := range fn.Body.List {
		if s, ok := stmt.(*ast.SelectStmt); ok {
			sel = s
		}
	}
	if sel == nil || sel.Body == nil || len(sel.Body.List) != len(arms) {
		return false
	}
	for _, arm := range arms {
		found := false
		for _, stmt := range sel.Body.List {
			if cc, ok := stmt.(*ast.CommClause); ok && isRecvIdentStmt(cc.Comm, arm) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func checkLockHalvesOrder(corePipe *ast.File) bool {
	if !checkPairHalfOrders(corePipe) {
		return false
	}
	for _, method := range []string{
		"Close", "AbortPeer", "Disconnect",
		"AbortLocal", "SetWriteBlocked",
		"SetDeadline", "Snapshot",
	} {
		m := findMethod(corePipe, "PipeEnd", method)
		if m == nil || !blockCallsMethod(m.Body, "lockHalves") {
			return false
		}
	}
	fn := findMethod(corePipe, "PipeEnd", "lockHalves")
	if fn == nil || fn.Body == nil {
		return false
	}
	var firstName, secondName string
	assignIdx, swapIdx, lockFirstIdx, lockSecondIdx := -1, -1, -1, -1
	for i, stmt := range fn.Body.List {
		if assignIdx < 0 {
			if as, ok := stmt.(*ast.AssignStmt); ok && len(as.Lhs) == 2 && len(as.Rhs) == 2 {
				l0, ok0 := as.Lhs[0].(*ast.Ident)
				l1, ok1 := as.Lhs[1].(*ast.Ident)
				if ok0 && ok1 && isRecvFieldExpr(as.Rhs[0], "e", "r") && isRecvFieldExpr(as.Rhs[1], "e", "w") {
					firstName, secondName = l0.Name, l1.Name
					assignIdx = i
					continue
				}
			}
		}
		if assignIdx < 0 {
			continue
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && swapIdx < 0 {
			if nodeContainsText(ifs.Cond, firstName+".order > "+secondName+".order") &&
				nodeContainsText(ifs.Body, firstName+", "+secondName+" = "+secondName+", "+firstName) {
				swapIdx = i
			}
		}
		if lockFirstIdx < 0 && matchesNode(stmt, firstName+".mu.Lock()") {
			lockFirstIdx = i
		}
		if lockSecondIdx < 0 && matchesNode(stmt, secondName+".mu.Lock()") {
			lockSecondIdx = i
		}
	}
	return assignIdx >= 0 && swapIdx > assignIdx && lockFirstIdx > swapIdx && lockSecondIdx > lockFirstIdx
}

func checkPairHalfOrders(corePipe *ast.File) bool {
	fn := findFunc(corePipe, "NewPipePair")
	if fn == nil || fn.Body == nil {
		return false
	}
	halfOrders := map[string]int{}
	srvFields := map[string]string{}
	cliFields := map[string]string{}
	for _, stmt := range fn.Body.List {
		as, ok := stmt.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			continue
		}
		lhs, ok := as.Lhs[0].(*ast.Ident)
		if !ok {
			continue
		}
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "newPipeHalf" && len(call.Args) >= 2 {
				if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.INT {
					if v, err := strconv.Atoi(lit.Value); err == nil {
						halfOrders[lhs.Name] = v
					}
				}
			}
		}
		if unary, ok := as.Rhs[0].(*ast.UnaryExpr); ok && unary.Op == token.AND {
			comp, ok := unary.X.(*ast.CompositeLit)
			if !ok {
				continue
			}
			var target map[string]string
			switch lhs.Name {
			case "srv":
				target = srvFields
			case "cli":
				target = cliFields
			default:
				continue
			}
			for _, elt := range comp.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				k, ok1 := kv.Key.(*ast.Ident)
				v, ok2 := kv.Value.(*ast.Ident)
				if ok1 && ok2 {
					target[k.Name] = v.Name
				}
			}
		}
	}
	srvR, ok1 := srvFields["r"]
	srvW, ok2 := srvFields["w"]
	cliR, ok3 := cliFields["r"]
	cliW, ok4 := cliFields["w"]
	if !ok1 || !ok2 || !ok3 || !ok4 || srvR == srvW || cliR != srvW || cliW != srvR {
		return false
	}
	ordA, hasA := halfOrders[srvW]
	ordB, hasB := halfOrders[srvR]
	return hasA && hasB && ordA != ordB
}

func checkPipeHalfNeverLocksNetMu(corePipe, pipeFile *ast.File) bool {
	for _, pair := range []struct {
		file  *ast.File
		types []string
	}{
		{corePipe, []string{"pipeHalf", "PipeEnd"}},
		{pipeFile, []string{"StreamConn"}},
	} {
		for _, decl := range pair.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || !slices.Contains(pair.types, ts.Name.Name) {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				for _, f := range st.Fields.List {
					if exprMentionsIdent(f.Type, "Net") {
						return false
					}
				}
			}
		}
	}
	for _, decl := range corePipe.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		recv := recvTypeName(fn.Recv)
		if recv != "pipeHalf" && recv != "PipeEnd" {
			continue
		}
		if strings.HasSuffix(fn.Name.Name, "Locked") && nodeCallsSelector(fn.Body, "tracker", "fire") {
			return false
		}
		if nodeContainsText(fn.Body, ".net.mu.Lock()") || nodeContainsText(fn.Body, "n.mu.Lock()") {
			return false
		}
	}
	return true
}

func checkCloseTrackerOutsideHalfMu(corePipe, netFile *ast.File) bool {
	for _, name := range []string{"discardReadLocked", "closeReadLocked", "closeWriteImmediateLocked", "resetReadLocked", "resetWriteLocked"} {
		fn := findMethod(corePipe, "pipeHalf", name)
		if fn == nil || nodeCallsSelector(fn.Body, "tracker", "fire") {
			return false
		}
	}
	for _, name := range []string{"Close", "CloseRead", "CloseWriteAt", "AbortPeer", "Disconnect"} {
		fn := findMethod(corePipe, "PipeEnd", name)
		if fn == nil || fn.Body == nil {
			return false
		}
		unlockIdx := -1
		fireIdx := -1
		for i, stmt := range fn.Body.List {
			if isTopLevelSelectorCall(stmt, "mu", "Unlock") {
				unlockIdx = i
			}
			if nodeCallsSelector(stmt, "tracker", "fire") {
				fireIdx = i
			}
		}
		if unlockIdx < 0 || fireIdx <= unlockIdx {
			return false
		}
	}
	return checkNetCloseOutsideMu(findMethod(netFile, "Net", "Close"))
}

func checkNetCloseOutsideMu(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	held, sawLock, sawUnlock := 0, false, false
	for _, stmt := range fn.Body.List {
		if isTopLevelSelectorCall(stmt, "mu", "Lock") {
			held++
			sawLock = true
			continue
		}
		if isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			held = max(0, held-1)
			if held == 0 {
				sawUnlock = true
			}
			continue
		}
		if held > 0 && (nodeCallsSelector(stmt, "srvConn", "Close") || nodeCallsSelector(stmt, "cliConn", "Close")) {
			return false
		}
	}
	return sawLock && sawUnlock
}

func checkBlockedWaitOmitsPeerChans(corePipe *ast.File) bool {
	readFn := findMethod(corePipe, "PipeEnd", "Read")
	acqFn := findMethod(corePipe, "PipeEnd", "AcquireWriter")
	waitFn := findMethod(corePipe, "PipeEnd", "WaitWritable")
	waitHelper := findMethod(corePipe, "pipeHalf", "waitWriteReady")
	if readFn == nil || acqFn == nil || waitFn == nil || waitHelper == nil {
		return false
	}
	readLoop := nodeString(findFirstForLoop(readFn))
	acqLoop := nodeString(findFirstForLoop(acqFn))
	waitLoop := nodeString(findFirstForLoop(waitFn))
	helperBody := nodeString(waitHelper.Body)
	return strings.Contains(readLoop, "var writeClosedCh <-chan struct{}") &&
		strings.Contains(readLoop, "if blocked {") &&
		strings.Contains(readLoop, "readable = nil") &&
		strings.Contains(acqLoop, "h.waitWriteReady(h.writeFree, cancel)") &&
		strings.Contains(waitLoop, "h.waitWriteReady(h.writable, cancel)") &&
		strings.Contains(helperBody, "if h.revBlocked || h.readClosed {") &&
		strings.Contains(helperBody, "readClosedCh = nil")
}

func checkInflightCloseOmitsPeerClose(corePipe *ast.File) bool {
	readLoop := nodeString(findFirstForLoop(findMethod(corePipe, "PipeEnd", "Read")))
	return strings.Contains(readLoop, "var writeClosedCh <-chan struct{}") &&
		strings.Contains(readLoop, "} else if len(h.inflight) == 0 {") &&
		strings.Contains(readLoop, "writeClosedCh = h.writeClosedCh")
}

func checkUnblockNotifiesWakes(corePipe, hostFile, netFile *ast.File) bool {
	if !methodHasText(corePipe, "PipeEnd", "SetWriteBlocked",
		"if !fwd || !rev {",
		"NotifyChan(&w.readWake)",
		"NotifyChan(&w.writeWake)",
		"if !fwd && !rev {",
		"w.deadBytes = 0",
		"NotifyChan(&w.writable)",
	) {
		return false
	}
	if !methodHasText(corePipe, "pipeHalf", "resetReadLocked", "NotifyChan(&h.writeWake)") ||
		!methodHasText(corePipe, "pipeHalf", "resetWriteLocked", "NotifyChan(&h.readWake)") ||
		!methodHasText(corePipe, "pipeHalf", "noteReadReset", "NotifyChan(&h.readWake)") ||
		!methodHasText(corePipe, "pipeHalf", "noteWriteReset", "NotifyChan(&h.writeWake)") {
		return false
	}
	for _, method := range []string{"SetPartition", "Isolate", "Rejoin", "Hold", "Release", "ReleaseAll", "Heal", "HealAll", "setHostPaused"} {
		fn := findMethod(netFile, "Net", method)
		if fn == nil || fn.Body == nil ||
			!callsMethodUnderMu(fn.Body, "syncActiveStreamsLocked") ||
			!blockNotifiesChanField(fn.Body, "partWake") {
			return false
		}
	}
	for _, method := range []string{"Isolate", "Rejoin"} {
		fn := findMethod(hostFile, "Host", method)
		if fn == nil || fn.Body == nil ||
			!callsMethodUnderMu(fn.Body, "syncActiveStreamsLocked") ||
			!blockNotifiesChanField(fn.Body, "partWake") {
			return false
		}
	}
	if !methodHasText(netFile, "Net", "setHostPaused", "n.applyHealResets(healResets)") ||
		!methodHasText(hostFile, "Host", "Rejoin", "h.net.applyHealResets(healResets)") {
		return false
	}
	return methodHasText(netFile, "Net", "dialTCP", "case <-partWake:") &&
		methodHasText(netFile, "Net", "waitHandshakeDelayLocked", "case <-partWake:")
}

func checkHalfCloseAndReset(corePipe *ast.File) bool {
	cw := findMethod(corePipe, "pipeHalf", "closeWriteImmediateLocked")
	if cw == nil || cw.Body == nil || nodeAssignsField(cw.Body, "buf") {
		return false
	}
	guarded := false
	for _, stmt := range cw.Body.List {
		if branch, ok := stmt.(*ast.IfStmt); ok && matchesNode(branch.Cond, "!h.writeClosed") {
			guarded = hasStmts(branch.Body, "h.writeClosed = true",
				"if h.readClosed {\n\th.discardReadLocked()\n}", "h.closeWriteChLocked()")
		}
	}
	if !guarded {
		return false
	}
	if !methodHasText(corePipe, "pipeHalf", "closeReadLocked", "h.readClosed = true", "h.discardReadLocked()", "close(h.readClosedCh)") {
		return false
	}
	if !methodHasText(corePipe, "pipeHalf", "resetReadLocked", "h.readReset = true", "h.discardReadLocked()", "h.readClosed = true", "close(h.readClosedCh)") {
		return false
	}
	if !methodHasText(corePipe, "pipeHalf", "resetWriteLocked", "h.writeReset = true", "h.buf = bytes.Buffer{}", "h.writeClosed = true", "h.closeWriteChLocked()") {
		return false
	}
	localErr := nodeString(findMethod(corePipe, "pipeHalf", "localReadErrLocked").Body)
	closedIdx := strings.Index(localErr, "net.ErrClosed")
	abortIdx := strings.Index(localErr, "h.readLocalAbortErr")
	cancelIdx := strings.Index(localErr, "ErrCanceled")
	dlIdx := strings.Index(localErr, "os.ErrDeadlineExceeded")
	if !(closedIdx > 0 && abortIdx > closedIdx && cancelIdx > abortIdx && dlIdx > cancelIdx) {
		return false
	}
	readBody := nodeString(findMethod(corePipe, "PipeEnd", "Read").Body)
	lIdx := strings.Index(readBody, "h.localReadErrLocked(cancel)")
	rIdx := strings.Index(readBody, "if !blocked && h.writeReset {")
	bIdx := strings.Index(readBody, "if h.buf.Len() > 0 {")
	eIdx := strings.Index(readBody, "io.EOF")
	return lIdx > 0 && rIdx > lIdx && bIdx > rIdx && eIdx > bIdx
}

func checkInflightPreservedBeforeEOF(corePipe *ast.File) bool {
	cw := findMethod(corePipe, "pipeHalf", "closeWriteImmediateLocked")
	if cw == nil || nodeAssignsField(cw.Body, "inflight") || nodeAssignsField(cw.Body, "inflightBytes") {
		return false
	}
	for _, name := range []string{"discardReadLocked", "resetWriteLocked"} {
		fn := findMethod(corePipe, "pipeHalf", name)
		if fn == nil || !blockAssignsFieldIdent(fn.Body, "inflight", "nil") || !blockAssignsFieldInt(fn.Body, "inflightBytes", 0) {
			return false
		}
	}
	readBody := nodeString(findMethod(corePipe, "PipeEnd", "Read").Body)
	flushIdx := strings.Index(readBody, "h.flushDueLocked(time.Now())")
	bufIdx := strings.Index(readBody, "if h.buf.Len() > 0 {")
	infIdx := strings.Index(readBody, "if len(h.inflight) > 0 {")
	eofIdx := strings.Index(readBody, "} else if h.writeClosed {")
	return flushIdx > 0 && bufIdx > flushIdx && infIdx > bufIdx && eofIdx > infIdx
}

func checkInflightDeadBytesAccountedOnClose(corePipe *ast.File) bool {
	fn := findMethod(corePipe, "pipeHalf", "discardReadLocked")
	if fn == nil || fn.Body == nil || len(fn.Body.List) == 0 {
		return false
	}
	guard, ok := fn.Body.List[0].(*ast.IfStmt)
	return ok && matchesNode(guard.Cond, "(h.blocked || h.revBlocked) && !h.writeClosed && !h.finQueued") &&
		hasStmts(guard.Body, "h.deadBytes += h.buf.Len()",
			"for i := range h.inflight {\n\tch := &h.inflight[i]\n\tch.discarded += len(ch.data)\n\tch.data = nil\n}") &&
		hasStmts(fn.Body, "h.buf = bytes.Buffer{}") &&
		methodHasText(corePipe, "PipeEnd", "CommitWrite", "ch.discarded = len(data)") &&
		methodHasText(corePipe, "pipeHalf", "flushDueLocked", "h.deadBytes += ch.discarded", "h.inflightBytes -= ch.discarded")
}

func checkResetAfterCloseIsNoOp(corePipe, pipeFile *ast.File) bool {
	if !methodHasText(corePipe, "PipeEnd", "AbortPeer", "if !e.r.readClosed || !e.w.writeClosed {") {
		return false
	}
	return methodHasText(pipeFile, "StreamConn", "Close",
		"if !snap.Read.Closed || !snap.Write.Closed {",
		"c.end.AbortPeer(syscall.ECONNRESET, false)",
	)
}

func checkPartitionGatesPeerObs(corePipe, netFile *ast.File) bool {
	return methodHasText(corePipe, "pipeHalf", "writeStateErrLocked",
		"if !h.revBlocked && h.readReset {",
		"} else if !h.blocked && !h.revBlocked && h.readClosed {",
		"h.writeErr = syscall.EPIPE",
	) && methodHasText(netFile, "Net", "syncOneStreamLocked",
		"c2sPart := n.isBlockedByPartOrPauseLocked(",
		"s2cPart := n.isBlockedByPartOrPauseLocked(",
		"st.cliConn.setWriteBlocked(c2s, s2c)",
		"st.srvConn.setWriteBlocked(s2c, c2s)",
	) && methodHasText(netFile, "tcpDialQueue", "refuseLocked",
		"if pd.closeErr != nil || pd.blocked || !match(pd) {",
	) && methodHasText(netFile, "Net", "dialTCP",
		"isBlockedByPartOrPauseLocked",
		"isHeldLocked",
	)
}

func checkObservedSignalsStick(corePipe *ast.File) bool {
	return methodHasText(corePipe, "pipeHalf", "writeStateErrLocked", "if h.writeErr != nil {", "return h.writeErr") &&
		methodHasText(corePipe, "PipeEnd", "Read", "if err := h.readErr; err != nil {") &&
		methodHasText(corePipe, "PipeEnd", "Read", "h.readErr = io.EOF")
}

func checkResetCarriedToOtherHalf(corePipe *ast.File) bool {
	return methodHasText(corePipe, "PipeEnd", "Read", "e.w.noteWriteReset(err)") &&
		methodHasText(corePipe, "PipeEnd", "AcquireWriter", "e.r.noteReadReset(err)") &&
		methodHasText(corePipe, "PipeEnd", "WaitWritable", "e.r.noteReadReset(err)") &&
		methodHasText(corePipe, "PipeEnd", "CommitWrite", "e.r.noteReadReset(err)") &&
		methodHasText(corePipe, "PipeEnd", "WriteErr", "e.r.noteReadReset(err)")
}

func checkCoreWriteTwoPhaseReserved(corePipe, pipeFile *ast.File) bool {
	bpOK := false
	if fn := findMethod(corePipe, "pipeHalf", "backpressureUsedLocked"); fn != nil && fn.Body != nil && len(fn.Body.List) == 3 {
		s0 := nodeString(fn.Body.List[0])
		s1 := nodeString(fn.Body.List[1])
		s2 := nodeString(fn.Body.List[2])
		bpOK = s0 == "used := h.buf.Len() + h.deadBytes + h.reservedBytes" &&
			s1 == "if h.blocked {\n\tused += h.inflightBytes\n}" &&
			s2 == "return used"
	}
	loop := findFirstForLoop(findMethod(corePipe, "PipeEnd", "WaitWritable"))
	waitOK := loop != nil && hasStmts(loop.Body,
		"if !h.blocked && (h.bufMax != math.MaxInt || h.readClosed) && len(h.inflight) > 0 {\n\t_ = h.flushDueLocked(time.Now())\n}",
		"used := h.backpressureUsedLocked()",
		"if avail := h.bufMax - used; avail > 0 {\n\treserved = min(wantLen, avail)\n\th.reservedBytes += reserved\n\th.mu.Unlock()\n\treturn reserved, nil\n}",
	)
	commitOK := methodHasText(corePipe, "PipeEnd", "CommitWrite",
		"released := h.reservedBytes",
		"h.reservedBytes = 0",
		"if h.lastDeliverAt.After(deliverAt) {",
	)
	streamOK := methodHasText(pipeFile, "StreamConn", "Write",
		"avail, werr := c.end.WaitWritable(len(rem), snap.CancelCh)",
		"plan := c.planOutbound(now, rem[:avail])",
		"written, cerr := c.end.CommitWrite(rem[:plan.Size], plan.DeliverAt)",
	)
	return bpOK && waitOK && commitOK && streamOK
}

func checkCoreBlockingFreezeAndRebase(corePipe *ast.File) bool {
	return methodHasText(corePipe, "PipeEnd", "SetWriteBlocked",
		"hadOutboundInflight = len(w.inflight) > 0",
		"if !wasBlocked && fwd {",
		"w.freezeInflightLocked(time.Now())",
		"} else if wasBlocked && !fwd {",
		"_, resetAt := w.rebaseInflightLocked(time.Now())",
		"if e.r.peerResetPending {",
		"e.r.peerResetPending = false",
		"e.r.readReset = true",
		"e.r.writerResetErr = e.r.peerResetErr",
		"NotifyChan(&e.r.writeWake)",
		"NotifyChan(&e.r.writable)",
	) && methodHasText(corePipe, "PipeEnd", "CommitWrite",
		"if h.blocked {",
		"ch.pendingBlock = true",
	) && methodHasText(corePipe, "pipeHalf", "flushDueLocked",
		"h.readerResetErr = ch.resetErr",
	) && methodHasText(corePipe, "pipeHalf", "writeStateErrLocked",
		"h.writerResetErr = h.peerResetErr",
	) && methodHasText(corePipe, "pipeHalf", "resetReadLocked",
		"h.writerResetErr = err",
	) && methodHasText(corePipe, "pipeHalf", "resetWriteLocked",
		"h.readerResetErr = err",
	)
}

func checkCoreAbortLocalKeepsPeerOpen(corePipe *ast.File) bool {
	fn := findMethod(corePipe, "PipeEnd", "AbortLocal")
	if fn == nil || fn.Body == nil {
		return false
	}
	s := nodeString(fn.Body)
	abortOK := strings.Contains(s, "if e.r.readConnState != LifeOpen || e.w.writeConnState != LifeOpen {") &&
		strings.Contains(s, "e.r.readLocalAborted = true") &&
		strings.Contains(s, "e.w.writeLocalAborted = true") &&
		strings.Contains(s, "e.w.inflight = nil") &&
		strings.Contains(s, "e.w.finQueued = false") &&
		strings.Contains(s, "e.closeLocalChannelsLocked()") &&
		!strings.Contains(s, "LifeClosed") &&
		!strings.Contains(s, "readClosedCh") &&
		!strings.Contains(s, "writeClosedCh") &&
		!strings.Contains(s, "tracker")
	finOK := methodHasText(corePipe, "PipeEnd", "CloseWriteAt",
		"h.finQueued = true",
	) && nodeHasKeyValue(findMethod(corePipe, "PipeEnd", "CloseWriteAt").Body, "kind", "chunkFin") &&
		!methodHasText(corePipe, "PipeEnd", "CloseWriteAt", "h.writeClosed = true") &&
		methodHasText(corePipe, "pipeHalf", "flushDueLocked",
			"case chunkFin:",
			"h.finQueued = false",
			"h.writeClosed = true",
		) &&
		methodHasText(corePipe, "PipeEnd", "Snapshot",
			"st = LifeAborted",
		) && nodeHasKeyValue(findMethod(corePipe, "PipeEnd", "Snapshot").Body, "AbortErr", "abortErr")
	return abortOK && finOK
}

func checkCoreReadChecksCancelBeforeReady(corePipe *ast.File) bool {
	localErr := nodeString(findMethod(corePipe, "pipeHalf", "localReadErrLocked").Body)
	cancelIdx := strings.Index(localErr, "if chanClosed(cancel) {")
	dlIdx := strings.Index(localErr, "readDeadline")
	readBody := nodeString(findMethod(corePipe, "PipeEnd", "Read").Body)
	checkIdx := strings.Index(readBody, "h.localReadErrLocked(cancel)")
	bufIdx := strings.Index(readBody, "h.buf.Read(p)")
	return cancelIdx > 0 && dlIdx > cancelIdx && checkIdx > 0 && bufIdx > checkIdx
}

// ---------- Layer 1A Switch checks ----------

func checkBlockWakesPendingDial(netFile *ast.File) bool {
	return methodHasText(netFile, "Net", "syncPendingDialsLocked",
		"for _, pd := range n.blockedDials {",
		"if wasBlocked != pd.blocked {",
		"core.NotifyChan(&pd.blockWake)",
	) && methodHasText(netFile, "Net", "dialTCP", "case <-blockWake:") &&
		methodHasText(netFile, "Net", "waitHandshakeDelayLocked", "case <-blockWake:")
}

func checkQueuedDialWakesAccept(netFile *ast.File) bool {
	return methodHasText(netFile, "Net", "dialTCP",
		"ln.pending = append(ln.pending, pd)",
		"core.NotifyChan(&ln.acceptWake)",
	) && methodHasText(netFile, "StreamListener", "Accept",
		"wake := l.acceptWake",
		"l.net.mu.Unlock()",
		"core.WaitDeadline(dl, closedCh, netClosedCh, wake, nil)",
	)
}

func checkAcceptSkipsEndedDials(netFile *ast.File) bool {
	return methodHasText(netFile, "pendingTCPDial", "ended",
		"if pd.closeErr != nil || chanClosed(pd.ctxDone) {",
		"return pd.blocked && chanClosed(pd.blockedDone)",
	) && methodHasText(netFile, "Net", "syncPendingDialsLocked",
		"if pd.ended() {",
	) && methodHasText(netFile, "Net", "dialTCP",
		"if n.closed || ln.closed || pd.ended() || cliCrashed {",
		"ln.pending = append(ln.pending, pd)",
	)
}

func checkRulesReachOrphanedDials(netFile *ast.File) bool {
	return methodHasText(netFile, "Net", "syncActiveStreamsLocked",
		"n.syncPendingDialsLocked()",
	) && methodHasText(netFile, "Net", "syncPendingDialsLocked",
		"for _, pd := range n.blockedDials {",
	) && methodHasText(netFile, "Net", "Close",
		"n.blockedDials.closeLocked(net.ErrClosed)",
		"ln.pending = nil",
	)
}

func checkContextsOutsideNetMu(netFile *ast.File) bool {
	ok := true
	ast.Inspect(netFile, func(node ast.Node) bool {
		spec, isType := node.(*ast.TypeSpec)
		if !isType || spec.Name.Name == "Net" {
			return true
		}
		if st, isStruct := spec.Type.(*ast.StructType); isStruct && len(contextNames(st.Fields)) > 0 {
			ok = false
		}
		return true
	})
	for _, decl := range netFile.Decls {
		fn, isFunc := decl.(*ast.FuncDecl)
		if !isFunc || fn.Body == nil {
			continue
		}
		if names := contextNames(fn.Type.Params); len(names) > 0 {
			w := netMuWalk{names: names, closures: map[string]*ast.FuncLit{}}
			w.block(fn.Body, 0)
			ok = ok && !w.used
		}
	}
	return ok
}

func contextNames(fields *ast.FieldList) []string {
	var names []string
	if fields == nil {
		return names
	}
	for _, field := range fields.List {
		if !matchesNode(field.Type, "context.Context") {
			continue
		}
		if len(field.Names) == 0 {
			names = append(names, "Context")
		}
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
	}
	return names
}

type netMuWalk struct {
	names    []string
	closures map[string]*ast.FuncLit
	used     bool
}

func (w *netMuWalk) note(node ast.Node, held int) {
	if held > 0 && usesNames(node, w.names...) {
		w.used = true
	}
}

func (w *netMuWalk) checkClosureCall(call *ast.CallExpr, held int) bool {
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return false
	}
	lit := w.closures[id.Name]
	if lit == nil || lit.Type.Params == nil {
		return false
	}
	var paramNames []string
	for _, f := range lit.Type.Params.List {
		for _, pn := range f.Names {
			paramNames = append(paramNames, pn.Name)
		}
	}
	if len(paramNames) != len(call.Args) {
		return false
	}
	var bound []string
	for i, arg := range call.Args {
		if aid, isID := arg.(*ast.Ident); isID && slices.Contains(w.names, aid.Name) {
			bound = append(bound, paramNames[i])
		} else {
			w.note(arg, held)
		}
	}
	if len(bound) > 0 {
		sub := netMuWalk{names: bound, closures: w.closures}
		sub.block(lit.Body, held)
		if sub.used {
			w.used = true
		}
	}
	return true
}

func (w *netMuWalk) block(b *ast.BlockStmt, held int) int {
	if b == nil {
		return held
	}
	return w.stmts(b.List, held)
}

func (w *netMuWalk) stmts(list []ast.Stmt, held int) int {
	for _, stmt := range list {
		held = w.stmt(stmt, held)
	}
	return held
}

func (w *netMuWalk) stmt(s ast.Stmt, held int) int {
	switch s := s.(type) {
	case *ast.AssignStmt:
		if len(s.Lhs) == 1 && len(s.Rhs) == 1 {
			if id, ok := s.Lhs[0].(*ast.Ident); ok {
				if lit, ok := s.Rhs[0].(*ast.FuncLit); ok {
					w.closures[id.Name] = lit
					return held
				}
			}
		}
		w.note(s, held)
		return held
	case *ast.ReturnStmt:
		if len(s.Results) == 1 {
			if call, ok := s.Results[0].(*ast.CallExpr); ok && w.checkClosureCall(call, held) {
				return 0
			}
		}
		w.note(s, held)
		return held
	case *ast.ExprStmt:
		if isTopLevelSelectorCall(s, "mu", "Lock") {
			return held + 1
		}
		if isTopLevelSelectorCall(s, "mu", "Unlock") {
			return max(0, held-1)
		}
		w.note(s, held)
		return held
	case *ast.BlockStmt:
		return w.block(s, held)
	case *ast.IfStmt:
		if s.Init != nil {
			held = w.stmt(s.Init, held)
		}
		w.note(s.Cond, held)
		thenEnd := w.block(s.Body, held)
		if terminates(s.Body) {
			thenEnd = 0
		}
		if s.Else == nil {
			return max(thenEnd, held)
		}
		els, isBlock := s.Else.(*ast.BlockStmt)
		elseEnd := w.stmt(s.Else, held)
		if isBlock && terminates(els) {
			elseEnd = 0
		}
		return max(thenEnd, elseEnd)
	case *ast.ForStmt:
		if s.Init != nil {
			held = w.stmt(s.Init, held)
		}
		if s.Cond != nil {
			w.note(s.Cond, held)
		}
		after := w.block(s.Body, held)
		loopHeld := max(after, held)
		if s.Post != nil {
			w.note(s.Post, loopHeld)
		}
		if after > held {
			if s.Cond != nil {
				w.note(s.Cond, after)
			}
			w.block(s.Body, after)
		}
		return loopHeld
	case *ast.RangeStmt:
		w.note(s.X, held)
		after := w.block(s.Body, held)
		if after > held {
			w.block(s.Body, after)
		}
		return max(after, held)
	case *ast.SelectStmt:
		after := 0
		for _, clause := range s.Body.List {
			cc := clause.(*ast.CommClause)
			if cc.Comm != nil {
				w.note(cc.Comm, held)
			}
			end := w.stmts(cc.Body, held)
			if !terminates(&ast.BlockStmt{List: cc.Body}) {
				after = max(after, end)
			}
		}
		return after
	case *ast.SwitchStmt:
		if s.Tag != nil {
			w.note(s.Tag, held)
		}
		after := held
		for _, clause := range s.Body.List {
			cc := clause.(*ast.CaseClause)
			for _, expr := range cc.List {
				w.note(expr, held)
			}
			end := w.stmts(cc.Body, held)
			if !terminates(&ast.BlockStmt{List: cc.Body}) {
				after = max(after, end)
			}
		}
		return after
	default:
		w.note(s, held)
		return held
	}
}

func checkStreamTeardownRegistry(corePipe, pipeFile, netFile *ast.File) bool {
	trackerFn := findFunc(corePipe, "newPairCloseTracker")
	if trackerFn == nil || !blockCallsSelectorIntArg(trackerFn.Body, "rem", "Store", 4) {
		return false
	}
	for _, method := range []string{"closeReadLocked", "closeWriteImmediateLocked", "resetReadLocked", "resetWriteLocked"} {
		fn := findMethod(corePipe, "pipeHalf", method)
		if fn == nil || !nodeCallsSelector(fn.Body, "tracker", "dec") {
			return false
		}
	}
	if !methodHasText(corePipe, "pipeHalf", "flushDueLocked", "case chunkFin:", "h.tracker.dec()") {
		return false
	}
	_ = pipeFile
	return callsDeleteOnFieldUnderMu(findMethod(netFile, "Net", "removeStream").Body, "streams") &&
		callsMethodUnderMu(findMethod(netFile, "Net", "removeStream").Body, "releaseClientPortLocked") &&
		methodHasText(netFile, "Net", "releaseClientPortLocked", "if tag != 0 && n.tcpClientPorts[key] == tag {", "delete(n.tcpClientPorts, key)") &&
		callsClearOnFieldUnderMu(findMethod(netFile, "Net", "Close").Body, "streams") &&
		callsClearOnFieldUnderMu(findMethod(netFile, "Net", "Close").Body, "tcpClientPorts") &&
		blockCallsMethod(findMethod(netFile, "Net", "dialTCP").Body, "removeStream")
}

// ---------- Scheduler & Packet checks ----------

func checkDelivery(coreQueue, netFile *ast.File) (queueCap, readable, skipsClosed bool) {
	tryPushOK := methodHasText(coreQueue, "PacketQueue", "TryPush",
		"if capLimit <= 0 || q.count >= capLimit {",
		"return false",
	)
	fn := findMethod(netFile, "Net", "deliverLocked")
	if fn == nil || fn.Body == nil {
		return false, false, false
	}
	s := nodeString(fn.Body)
	closedIdx := strings.Index(s, "if ep == nil || ep.closed {")
	pushIdx := strings.Index(s, "if !ep.queue.TryPush(msg, qCap) {")
	notifyIdx := strings.Index(s, "core.NotifyChan(&ep.readable)")
	skipsClosed = closedIdx > 0 && pushIdx > closedIdx
	queueCap = tryPushOK && pushIdx > 0
	readable = notifyIdx > pushIdx
	return queueCap, readable, skipsClosed
}

func checkSchedulerFlushesBeforeLazyStart(coreHeap, netFile *ast.File) bool {
	coreOK := methodHasText(coreHeap, "Scheduler", "EnsureStartedLocked",
		"if !s.started {",
		"s.started = true",
		"s.wg.Add(1)",
		"go s.run()",
	)
	send := nodeString(findMethod(netFile, "PacketEndpoint", "sendToOneTarget").Body)
	pushIdx := strings.Index(send, "n.events.Push(")
	flushIdx := strings.Index(send, "n.flushDueLocked(now)")
	startIdx := strings.Index(send, "n.sched.EnsureStartedLocked(")
	return coreOK && pushIdx > 0 && flushIdx > pushIdx && startIdx > flushIdx
}

func checkSchedulerWakesOnEmptyOrEarlierHead(coreHeap, netFile *ast.File) bool {
	heapOK := methodHasText(coreHeap, "EventHeap", "Push",
		"return seq, !hadHead || at.Before(prevHead)",
	)
	schedOK := methodHasText(coreHeap, "Scheduler", "EnsureStartedLocked",
		"if preempted {",
		"NotifyChan(&s.wake)",
	)
	sendOK := methodHasText(netFile, "PacketEndpoint", "sendToOneTarget",
		"_, preempted := n.events.Push(",
		"if dupPre {",
		"preempted = true",
		"n.sched.EnsureStartedLocked(n.events.Len() > 0, preempted)",
	)
	return heapOK && schedOK && sendOK
}

func checkSchedulerLoopShape(coreHeap *ast.File, checkCloseExit bool) bool {
	fn := findMethod(coreHeap, "Scheduler", "run")
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	s := nodeString(fn.Body)
	if checkCloseExit && !strings.Contains(s, "defer s.wg.Done()") {
		return false
	}
	var selects []*ast.SelectStmt
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectStmt); ok {
			selects = append(selects, sel)
		}
		return true
	})
	if len(selects) != 2 {
		return false
	}
	for _, sel := range selects {
		hasWake := false
		hasClosed := false
		for _, clause := range sel.Body.List {
			cc, ok := clause.(*ast.CommClause)
			if !checkCloseExit && (!ok || cc.Comm == nil) {
				return false // reject default branch spin
			}
			if !ok {
				return false
			}
			if isRecvIdentStmt(cc.Comm, "wake") {
				hasWake = true
			}
			if isRecvSelectorStmt(cc.Comm, "s", "closedCh") && strings.Contains(nodeString(cc), "return") {
				hasClosed = true
			}
		}
		if !hasWake || (checkCloseExit && !hasClosed) {
			return false
		}
	}
	return strings.Contains(s, "wake := s.wake") && strings.Contains(s, "s.mu.Unlock()")
}

func checkNetCloseAndSchedulerExitCleanly(coreHeap, netFile *ast.File) bool {
	if !checkSchedulerLoopShape(coreHeap, true) {
		return false
	}
	fn := findMethod(netFile, "Net", "Close")
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	s := nodeString(fn.Body)
	closeIdx := strings.Index(s, "close(n.closedCh)")
	schedCloseIdx := strings.Index(s, "n.sched.CloseLocked()")
	unlockIdx := strings.LastIndex(s, "n.mu.Unlock()")
	waitIdx := strings.LastIndex(s, "n.sched.Wait()")
	return closeIdx > 0 && schedCloseIdx > closeIdx && unlockIdx > schedCloseIdx && waitIdx > unlockIdx
}

func checkPacketReadFromSnapshotsAndFlushes(coreQueue, netFile *ast.File) bool {
	if !methodHasText(coreQueue, "PacketQueue", "Clear", "clear(q.buf)", "q.head = 0", "q.count = 0") {
		return false
	}
	tryReadOK := callsMethodUnderMu(findMethod(netFile, "PacketEndpoint", "TryReadFrom").Body, "flushDueLocked")
	readFrom := nodeString(findMethod(netFile, "PacketEndpoint", "ReadFrom").Body)
	readOK := strings.Contains(readFrom, "e.net.flushDueLocked(time.Now())") &&
		strings.Contains(readFrom, "dl := e.readDeadline") &&
		strings.Contains(readFrom, "readable := e.readable") &&
		strings.Contains(readFrom, "readWake := e.readWake") &&
		strings.Contains(readFrom, "closedCh := e.closedCh") &&
		strings.Contains(readFrom, "netClosedCh := e.net.closedCh") &&
		strings.Contains(readFrom, "e.net.mu.Unlock()") &&
		strings.Contains(readFrom, "core.WaitDeadline(dl, closedCh, netClosedCh, readable, readWake)")
	dlOK := methodHasText(netFile, "PacketEndpoint", "SetDeadline", "e.readDeadline, e.writeDeadline = t, t", "core.NotifyChan(&e.readWake)") &&
		methodHasText(netFile, "PacketEndpoint", "SetReadDeadline", "e.readDeadline = t", "core.NotifyChan(&e.readWake)")
	closeOK := methodHasText(netFile, "PacketEndpoint", "closeLocked", "e.closed = true", "e.queue.Clear()", "close(e.closedCh)") &&
		methodHasText(netFile, "Net", "Close", "n.events.Clear()", "n.held = nil", "ep.closeLocked()")
	return tryReadOK && readOK && dlOK && closeOK
}

type releaseChecks struct {
	clearsRules, forwards, drains bool
}

func checkReleaseForwarding(fn *ast.FuncDecl) releaseChecks {
	if fn == nil || fn.Body == nil {
		return releaseChecks{}
	}
	s := nodeString(fn.Body)
	if fn.Name.Name == "ReleaseAll" {
		return releaseChecks{
			clearsRules: strings.Contains(s, "clear(n.holds)"),
			forwards:    hasStmts(fn.Body, "toRelease := n.held") && strings.Contains(s, "n.scheduleReleasedLocked("),
			drains:      strings.Contains(s, "n.held = nil"),
		}
	}
	appendsHeld := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if stmt, ok := n.(*ast.AssignStmt); ok && matchesNode(stmt, "toRelease = append(toRelease, hp)") {
			appendsHeld = true
			return false
		}
		return true
	})
	return releaseChecks{
		clearsRules: strings.Contains(s, "if sel.covers(lk) {") && strings.Contains(s, "delete(n.holds, lk)"),
		forwards:    appendsHeld && strings.Contains(s, "n.scheduleReleasedLocked("),
		drains:      strings.Contains(s, "n.held = kept"),
	}
}

func checkReleasedFlushBeforeLazyStart(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	s := nodeString(fn.Body)
	pushIdx := strings.Index(s, "n.events.Push(")
	flushIdx := strings.Index(s, "n.flushDueLocked(now)")
	startIdx := strings.Index(s, "n.sched.EnsureStartedLocked(")
	return pushIdx > 0 && flushIdx > pushIdx && startIdx > flushIdx
}

func checkReleasedWakesOnEmptyOrEarlierHead(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	return methodHasTextBody(fn.Body,
		"_, preempted := n.events.Push(",
		"if preempted {",
		"preemptedAny = true",
		"n.sched.EnsureStartedLocked(n.events.Len() > 0, preemptedAny)",
	)
}

func methodHasTextBody(b *ast.BlockStmt, substrs ...string) bool {
	s := nodeString(b)
	for _, sub := range substrs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

func checkHoldReleaseAccounting(netFile *ast.File) bool {
	heal := nodeString(findMethod(netFile, "Net", "Heal").Body)
	healAll := nodeString(findMethod(netFile, "Net", "HealAll").Body)
	if strings.Contains(heal, "holds") || strings.Contains(heal, "held") ||
		strings.Contains(healAll, "holds") || strings.Contains(healAll, "held") {
		return false
	}
	send := nodeString(findMethod(netFile, "PacketEndpoint", "sendToOneTarget").Body)
	partIdx := strings.Index(send, "n.isBlockedByPartOrPauseLocked(")
	holdIdx := strings.Index(send, "n.isHeldLocked(")
	pushIdx := strings.Index(send, "n.events.Push(")
	rel := nodeString(findMethod(netFile, "Net", "scheduleReleasedLocked").Body)
	return partIdx > 0 && holdIdx > partIdx && pushIdx > holdIdx &&
		strings.Contains(rel, "n.isBlockedByPartOrPauseLocked(") &&
		strings.Contains(rel, "n.pktStats.Partitioned++")
}

func checkPacketPolicyOutsideNetMu(netFile *ast.File) (bool, error) {
	if !methodHasText(netFile, "Net", "Close", "n.packetPolicies = nil") {
		return false, fmt.Errorf("Net.Close must clear n.packetPolicies under Net.mu")
	}
	writeToFn := findMethod(netFile, "PacketEndpoint", "writeTo")
	writeTo := nodeString(writeToFn.Body)
	preSnap := strings.Index(writeTo, "policies := n.snapshotPacketPoliciesLocked()")
	preCall := strings.Index(writeTo, "pol.PreFanout(")
	preRelock := strings.Index(writeTo, "targets := n.expandUDPTargetsLocked(")
	if !(preSnap > 0 && preCall > preSnap && preRelock > preCall) {
		return false, fmt.Errorf("writeTo must invoke PreFanout outside Net.mu")
	}
	preUnlocked := strings.Contains(writeTo[preSnap:preCall], "n.mu.Unlock()")
	send := nodeString(findMethod(netFile, "PacketEndpoint", "sendToOneTarget").Body)
	seqIdx := strings.Index(send, "linkSeq := n.pktSeq[lk]")
	postCall := strings.Index(send, "pol.PostFanout(info)")
	relockIdx := strings.Index(send, "defer n.mu.Unlock()")
	recheckClose := -1
	recheckCloseErr := -1
	recheckDL := -1
	recheckDLErr := -1
	sentIdx := -1
	recheckPart := -1
	if relockIdx >= 0 {
		recheckClose = strings.Index(send[relockIdx:], "if e.closed || n.closed {")
		recheckCloseErr = strings.Index(send[relockIdx:], `return e.opErr("write", udpAddrFromAddrPort(tgt.ap), net.ErrClosed)`)
		recheckDL = strings.Index(send[relockIdx:], "if !e.writeDeadline.IsZero() && !now.Before(e.writeDeadline) {")
		recheckDLErr = strings.Index(send[relockIdx:], `return e.opErr("write", udpAddrFromAddrPort(tgt.ap), os.ErrDeadlineExceeded)`)
		sentIdx = strings.Index(send[relockIdx:], "n.pktStats.Sent++")
		recheckPart = strings.Index(send[relockIdx:], "if n.isBlockedByPartOrPauseLocked(e.host, tgt.host, srcAP, tgt.ap) {")
	}
	if !(seqIdx > 0 && postCall > seqIdx && relockIdx > postCall &&
		recheckClose > 0 && recheckCloseErr > recheckClose &&
		recheckDL > recheckCloseErr && recheckDLErr > recheckDL &&
		sentIdx > recheckDLErr && recheckPart > sentIdx) {
		return false, fmt.Errorf("sendToOneTarget must invoke PostFanout outside Net.mu and re-check close, deadline, and partition")
	}
	postUnlocked := strings.Contains(send[seqIdx:postCall], "n.mu.Unlock()")
	return preUnlocked && postUnlocked, nil
}

// ---------- Layer 2 Wrapper checks (wiretest/fault*.go) ----------

func checkWrapLiveControls(wrapConn, wrapPacket *ast.File) error {
	if !methodHasText(wrapConn, "FaultConn", "waitStallUnlock",
		"dl, localWake := f.deadlineLocked(isRead)",
		"closedCh := snap.ClosedCh",
		"dirClosedCh := ds.ClosedCh",
		"gateWake := ds.Wake",
		"f.mu.Unlock()",
		"waitDeadline(dl, closedCh, dirClosedCh, localWake, gateWake)",
	) {
		return fmt.Errorf("wiretest.FaultConn.waitStallUnlock must snapshot deadline and close channels under f.mu before waitDeadline")
	}
	if !methodHasText(wrapConn, "FaultConn", "Fail", "f.gate.Fail(true, err)", "f.gate.Fail(false, err)") ||
		!methodHasText(wrapConn, "FaultConn", "Stall", "f.gate.Stall(true, on)", "f.gate.Stall(false, on)") ||
		!methodHasText(wrapConn, "FaultConn", "DropNext", "f.gate.ArmDrop(true, uint8(action))", "f.gate.ArmDrop(false, uint8(action))") {
		return fmt.Errorf("wiretest.FaultConn Fail/Stall/DropNext must delegate to streamctl.Gate")
	}
	if !methodHasText(wrapConn, "FaultConn", "disconnectDropLocked",
		"needClose = f.gate.MarkDisconnected()",
		"f.disconnectReset = true",
		"useReset = true",
	) {
		return fmt.Errorf("wiretest.FaultConn.disconnectDropLocked must call gate.MarkDisconnected and set disconnectReset/useReset for DropReset")
	}
	if !methodHasText(wrapPacket, "FaultPacketConn", "Close", "f.gate.MarkClosed()", "f.closeUnderlying()") {
		return fmt.Errorf("wiretest.FaultPacketConn.Close must mark gate closed before closeUnderlying")
	}
	return nil
}

func checkCloseOnce(wrapFault *ast.File) bool {
	fn := findMethod(wrapFault, "closeOnce", "do")
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	return hasStmts(fn.Body,
		"c.mu.Lock()",
		"if c.done != nil {\n\tdone := c.done\n\tc.mu.Unlock()\n\t<-done\n\treturn c.err\n}",
		"done := make(chan struct{})",
		"c.done = done",
		"c.mu.Unlock()",
		"defer close(done)",
		"c.err = fn()",
		"return c.err",
	)
}

func checkTeardownSerializesInFlight(wrapConn *ast.File) bool {
	loop := findFirstForLoop(findMethod(wrapConn, "FaultConn", "teardownUnderlying"))
	if loop == nil || loop.Body == nil || blockHasDeferUnlock(loop.Body) {
		return false
	}
	if !hasStmts(loop.Body,
		"f.closeMu.Lock()",
		"if f.closedUnderlying {\n\terr := f.closeErr\n\tf.closeMu.Unlock()\n\treturn true, err\n}",
		"if wait := f.closeInFlight; wait != nil {\n\tf.closeMu.Unlock()\n\t<-wait\n\tcontinue\n}",
		"inFlight := make(chan struct{})",
		"f.closeInFlight = inFlight",
		"f.closeMu.Unlock()",
		"return f.runTeardown(inFlight, useReset, allowFallback, resetFn, hasReset)",
	) {
		return false
	}
	return methodHasText(wrapConn, "FaultConn", "Close", "f.gate.MarkClosed()", "f.teardownUnderlying(useReset, true)") &&
		methodHasText(wrapConn, "FaultConn", "recordTransferred", "f.gate.MarkDisconnected()", "f.teardownUnderlying(useReset, true)") &&
		methodHasText(wrapConn, "FaultConn", "teardownDropUnlock", "needClose, useReset := f.disconnectDropLocked(action)", "f.mu.Unlock()", "f.teardownUnderlying(useReset, true)") &&
		methodHasText(wrapConn, "FaultConn", "finishDropUnlock", "f.teardownDropUnlock(action)") &&
		methodHasText(wrapConn, "FaultConn", "Write", "f.gate.TakeDrop(false)", "f.teardownDropUnlock(act)")
}

func checkRunTeardownDefer(wrapConn *ast.File) bool {
	fn := findMethod(wrapConn, "FaultConn", "runTeardown")
	if fn == nil || fn.Body == nil {
		return false
	}
	for _, stmt := range fn.Body.List {
		ds, ok := stmt.(*ast.DeferStmt)
		if !ok {
			continue
		}
		lit, ok := ds.Call.Fun.(*ast.FuncLit)
		if !ok || lit.Body == nil {
			continue
		}
		return hasStmts(lit.Body,
			"f.closeMu.Lock()",
			"if closed {\n\tf.closedUnderlying = true\n\tf.closeErr = err\n}",
			"f.closeInFlight = nil",
			"close(inFlight)",
			"f.closeMu.Unlock()",
		)
	}
	return false
}

func checkResetUnsupportedLeavesOpen(wrapConn *ast.File) bool {
	rf := findFunc(wrapConn, "resetUnderlyingConn")
	if rf == nil || rf.Body == nil || len(rf.Body.List) != 3 {
		return false
	}
	rs := nodeString(rf.Body)
	lingerUnsupported := false
	ast.Inspect(rf.Body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok || ifs.Init == nil || nodeString(ifs.Init) != "err := lc.SetLinger(0)" {
			return true
		}
		if hasStmts(ifs.Body, "if errors.Is(err, errors.ErrUnsupported) {\n\treturn true, err\n}") {
			lingerUnsupported = true
			return false
		}
		return true
	})
	if !lingerUnsupported ||
		!strings.Contains(rs, "lc.SetLinger(0)") ||
		!strings.Contains(rs, "return false, c.Close()") {
		return false
	}
	return methodHasText(wrapConn, "FaultConn", "teardownUnderlying", "if useReset && !hasReset && !allowFallback {") &&
		methodHasText(wrapConn, "FaultConn", "runTeardown", "if !allowFallback {", "return false, err") &&
		methodHasText(wrapConn, "FaultConn", "Reset", "closed, err := f.teardownUnderlying(true, false)", "if !closed {", "f.gate.MarkClosed()")
}

// ---------- Dial queue, D14, D15 checks ----------

func checkAcceptIteratesPendingFIFO(netFile *ast.File) bool {
	return methodHasText(netFile, "StreamListener", "Accept",
		"claimed = l.pending[0]",
		"l.pending = slices.Delete(l.pending, 0, 1)",
	)
}

func checkUnregisterClearsBlockedDialListener(netFile *ast.File) bool {
	return methodHasText(netFile, "StreamListener", "Close",
		"if !pd.blocked && pd.closeErr == nil {",
		"pd.closeErr = syscall.ECONNREFUSED",
		"pd.ln = nil",
		"backlog = append(backlog, pd.srvConn)",
		"l.pending = nil",
		"sc.abortPeer(syscall.ECONNRESET, false)",
	)
}

func checkBlockedTimeoutAttribution(netFile *ast.File) bool {
	return methodHasText(netFile, "Net", "dialTCP",
		"n.recordTCPBlockedTimeoutLocked(pd)",
	) && methodHasText(netFile, "Net", "recordTCPBlockedTimeoutLocked",
		"if pd.blockedByPart {",
		"n.streamStats.Partitioned++",
		"pd.ln.stats.Partitioned++",
		"n.streamStats.Held++",
		"pd.ln.stats.Held++",
	)
}

func checkResolveCancelsOnNetClose(netFile *ast.File) bool {
	fn := findMethod(netFile, "Net", "resolveDialTargets")
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	s := nodeString(fn.Body)
	if !strings.Contains(s, "stop := context.AfterFunc(closeCtx, func() {") ||
		!strings.Contains(s, "if !stop() {") ||
		!strings.Contains(s, "<-done") ||
		!hasStmts(fn.Body,
			"ips, err := res.LookupNetIP(lookupCtx, lookupNet, host)",
			"n.mu.Lock()",
			"closed := n.closed",
			"n.mu.Unlock()",
			"if closed {\n\treturn nil, net.ErrClosed\n}",
			"return filterTargets(ips), nil",
		) {
		return false
	}
	locked := false
	for _, stmt := range fn.Body.List {
		if isTopLevelSelectorCall(stmt, "mu", "Lock") {
			locked = true
			continue
		}
		if isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			locked = false
			continue
		}
		if locked && nodeCallsMethod(stmt, "LookupNetIP") {
			return false
		}
	}
	return !locked && methodHasText(netFile, "Net", "Close", "n.closeCancel()")
}

func checkRefuseClearsUnblockedDialsUnderLock(netFile *ast.File) bool {
	fn := findMethod(netFile, "Net", "RefuseDials")
	if fn == nil {
		return false
	}
	region := muLockedRegion(fn.Body)
	return region != nil &&
		nodeContainsText(region, "n.refused[sel] = true") &&
		nodeContainsText(region, "n.refusePendingDialsLocked()") &&
		methodHasText(netFile, "Net", "syncActiveStreamsLocked",
			"n.refusePendingDialsLocked()",
		) && methodHasText(netFile, "Net", "refusePendingDialsLocked",
		"n.blockedDials.refuseLocked(match)",
	) && methodHasText(netFile, "Net", "Close",
		"clear(n.refused)",
	)
}

func checkHandshakeWaitsOutsideNetMuAndRespectsBlockers(netFile *ast.File) bool {
	dialFn := findMethod(netFile, "Net", "dialTCP")
	hasDelayGuard := false
	if dialFn != nil && dialFn.Body != nil {
		ast.Inspect(dialFn.Body, func(n ast.Node) bool {
			ifs, ok := n.(*ast.IfStmt)
			if !ok || !matchesNode(ifs.Cond, "delay > 0") {
				return true
			}
			if nodeCallsMethod(ifs.Body, "waitHandshakeDelayLocked") {
				hasDelayGuard = true
				return false
			}
			return true
		})
	}
	return hasDelayGuard && methodHasText(netFile, "Net", "listenOnHost",
		"if pd.ln == nil && !pd.handshaking && pd.srvHost == hid && n.matchesListenerAddrLocked(ln, pd.srvAP) {",
	) && methodHasText(netFile, "Net", "waitHandshakeDelayLocked",
		"pd.handshaking = true",
		"n.blockedDials = append(n.blockedDials, pd)",
		"n.mu.Unlock()",
		"case <-waitTimer:",
		"case <-n.closedCh:",
		"case <-pd.ctxDone:",
		"case <-shareDone:",
		"case <-lnClosed:",
		"case <-partWake:",
		"case <-blockWake:",
		"n.mu.Lock()",
	)
}

func checkHandshakeBlockedIgnoresClosedListener(netFile *ast.File) bool {
	return methodHasText(netFile, "Net", "waitHandshakeDelayLocked",
		"var lnClosed <-chan struct{}",
		"if !pd.blocked && pd.ln != nil {",
		"lnClosed = pd.ln.closedCh",
	)
}

func checkPolicyFactoryOutsideNetMu(netFile *ast.File) bool {
	for _, decl := range netFile.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if callsPolicyFactoryUnderNetMu(fn.Body) {
			return false
		}
	}
	return true
}

func callsPolicyFactoryUnderNetMu(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	var walk func(list []ast.Stmt, held int) (int, bool)
	walk = func(list []ast.Stmt, held int) (int, bool) {
		for _, stmt := range list {
			switch s := stmt.(type) {
			case *ast.ExprStmt:
				if isTopLevelSelectorCall(s, "mu", "Lock") {
					held++
					continue
				}
				if isTopLevelSelectorCall(s, "mu", "Unlock") {
					held = max(0, held-1)
					continue
				}
				if held > 0 && nodeContainsText(s, "policyFactory(") {
					return held, true
				}
			case *ast.BlockStmt:
				var bad bool
				held, bad = walk(s.List, held)
				if bad {
					return held, true
				}
			case *ast.IfStmt:
				if held > 0 && nodeContainsText(s.Cond, "policyFactory(") {
					return held, true
				}
				thenHeld, bad := walk(s.Body.List, held)
				if bad {
					return held, true
				}
				if terminates(s.Body) {
					thenHeld = 0
				}
				if s.Else == nil {
					held = max(held, thenHeld)
					continue
				}
				if eb, ok := s.Else.(*ast.BlockStmt); ok {
					elseHeld, bad := walk(eb.List, held)
					if bad {
						return held, true
					}
					if terminates(eb) {
						elseHeld = 0
					}
					held = max(thenHeld, elseHeld)
				}
			default:
				if held > 0 && nodeContainsText(s, "policyFactory(") {
					return held, true
				}
			}
		}
		return held, false
	}
	_, bad := walk(b.List, 0)
	return bad
}

func checkConnHooksOutsideNetMu(netFile *ast.File) (bool, error) {
	if !methodHasText(netFile, "Net", "Close", "n.connHooks = nil") {
		return false, fmt.Errorf("Net.Close must clear n.connHooks under Net.mu")
	}
	if !checkPolicyFactoryOutsideNetMu(netFile) {
		return false, fmt.Errorf("n.policyFactory must never be invoked while holding Net.mu")
	}
	dial := nodeString(findMethod(netFile, "Net", "dialTCP").Body)
	facSnap := strings.Index(dial, "factory := n.policyFactory")
	hsSnap := strings.Index(dial, "hooks := n.snapshotConnHooksLocked(ln)")
	hsUnlock := -1
	if hsSnap >= 0 {
		if off := strings.Index(dial[hsSnap:], "n.mu.Unlock()"); off >= 0 {
			hsUnlock = hsSnap + off
		}
	}
	facCall := strings.Index(dial, "factory(c2sMeta)")
	hsCall := strings.Index(dial, "runHandshakeHooks(hooks, info)")
	hsRelock := -1
	if hsCall >= 0 {
		if off := strings.Index(dial[hsCall:], "ln.handshaking--"); off >= 0 {
			hsRelock = hsCall + off
		}
	}
	postCheck := -1
	if hsRelock >= 0 {
		if off := strings.Index(dial[hsRelock:], "if n.closed || ln.closed || pd.ended() || cliCrashed {"); off >= 0 {
			postCheck = hsRelock + off
		}
	}
	dialedInc := -1
	if postCheck >= 0 {
		if off := strings.Index(dial[postCheck:], "n.streamStats.Dialed++"); off >= 0 {
			dialedInc = postCheck + off
		}
	}
	if !(facSnap > 0 && hsSnap > facSnap && hsUnlock > hsSnap &&
		facCall > hsUnlock && hsCall > facCall &&
		hsRelock > hsCall && postCheck > hsRelock && dialedInc > postCheck) {
		return false, fmt.Errorf("dialTCP must run StreamPolicyFactory and OnHandshake outside Net.mu before queuing onto ln.pending and increment Dialed after post-handshake check")
	}
	acc := nodeString(findMethod(netFile, "StreamListener", "Accept").Body)
	accSnap := strings.Index(acc, "hooks := l.net.snapshotConnHooksLocked(l)")
	accCall := strings.Index(acc, "runAcceptHooks(hooks, info)")
	accAccepted := strings.Index(acc, "st.accepted = true")
	if !(accSnap > 0 && accCall > accSnap && accAccepted > accCall) {
		return false, fmt.Errorf("StreamListener.Accept must run OnAccept outside Net.mu and set st.accepted after")
	}
	return strings.Contains(acc[accSnap:accCall], "l.net.mu.Unlock()"), nil
}

func checkNetCloseClosesAcceptedStream(netFile *ast.File) bool {
	return methodHasText(netFile, "Net", "Close",
		"streams := n.sortedStreamsLocked()",
		"for _, st := range streams {",
		"_ = st.srvConn.Close()",
		"_ = st.cliConn.Close()",
	)
}

func checkD14BoundedBacklogAndHandshakeOrder(netFile *ast.File) bool {
	dial := nodeString(findMethod(netFile, "Net", "dialTCP").Body)
	capIdx := strings.Index(dial, "if len(ln.pending)+ln.handshaking >= ln.backlog {")
	hsInc := strings.Index(dial, "ln.handshaking++")
	hsCall := strings.Index(dial, "runHandshakeHooks(hooks, info)")
	hsDec := -1
	if hsCall >= 0 {
		if off := strings.Index(dial[hsCall:], "ln.handshaking--"); off >= 0 {
			hsDec = hsCall + off
		}
	}
	enqIdx := strings.Index(dial, "ln.pending = append(ln.pending, pd)")
	lnClose := methodHasText(netFile, "StreamListener", "Close",
		"if !pd.blocked && pd.closeErr == nil {",
		"pd.closeErr = syscall.ECONNREFUSED",
		"sc.abortPeer(syscall.ECONNRESET, false)",
	)
	return capIdx > 0 && hsInc > capIdx && hsCall > hsInc && hsDec > hsCall && enqIdx > hsDec && lnClose
}

func checkD15HostCrashAndPauseSemantics(hostFile, netFile *ast.File) bool {
	hostOK := methodHasText(hostFile, "Host", "Crash", "h.net.crashHost(h.id)") &&
		methodHasText(hostFile, "Host", "Pause", "h.net.setHostPaused(h.id, true)") &&
		methodHasText(hostFile, "Host", "Resume", "h.net.setHostPaused(h.id, false)") &&
		methodHasText(hostFile, "Host", "Isolate", "hs.isolated = true", "h.net.syncActiveStreamsLocked()") &&
		methodHasText(hostFile, "Host", "Rejoin", "hs.isolated = false", "h.net.syncActiveStreamsLocked()", "h.net.applyHealResets(healResets)")
	crash := nodeString(findMethod(netFile, "Net", "crashHost").Body)
	unlockIdx := strings.Index(crash, "n.mu.Unlock()")
	abortIdx := strings.Index(crash, "sc.abortPeer(syscall.ECONNRESET, false)")
	markClosedIdx := strings.Index(crash, "sc.gate.MarkClosed()")
	crashOK := strings.Contains(crash, "hs.paused = false") &&
		strings.Contains(crash, "hs.crashGen++") &&
		strings.Contains(crash, "delete(n.tcpListeners,") &&
		strings.Contains(crash, "delete(n.udpEndpoints,") &&
		strings.Contains(crash, "ep.closeLocked()") &&
		strings.Contains(crash, "if !st.accepted && st.ln != nil && st.ln.host == hid {") &&
		strings.Contains(crash, "if pd.cliHost == hid && pd.closeErr == nil {") &&
		strings.Contains(crash, "pd.closeErr = syscall.ECONNRESET") &&
		strings.Contains(crash, "n.syncActiveStreamsLocked()") &&
		strings.Contains(crash, "n.blockedDials.refuseLocked(") &&
		unlockIdx > 0 && abortIdx > unlockIdx && markClosedIdx > abortIdx &&
		!strings.Contains(crash, "n.refused[")
	dialCrashGenOK := methodHasText(netFile, "Net", "dialTCP",
		"cliCrashGen := n.hostCrashGenLocked(cliHost)",
		"if n.hostCrashGenLocked(cliHost) != cliCrashGen {",
		"cliCrashed := n.hostCrashGenLocked(cliHost) != cliCrashGen",
		"if n.closed || ln.closed || pd.ended() || cliCrashed {",
	)
	pauseOK := methodHasText(netFile, "Net", "setHostPaused",
		"hs.paused = paused",
		"healResets := n.syncActiveStreamsLocked()",
		"core.NotifyChan(&n.partWake)",
		"n.applyHealResets(healResets)",
	)
	return hostOK && crashOK && dialCrashGenOK && pauseOK
}

// ---------- Shared endpoint gate checks (wiretest/internal/streamctl/gate.go) ----------

func checkGateNeverLocksNetMu(gateFile *ast.File) bool {
	for _, decl := range gateFile.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "Gate" {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok || st.Fields == nil {
				continue
			}
			for _, f := range st.Fields.List {
				if exprMentionsIdent(f.Type, "Net") {
					return false
				}
			}
		}
	}
	return !strings.Contains(nodeString(gateFile), "net.mu.Lock")
}

func checkGateCtrlNotifiesCancelAndWake(gateFile *ast.File) bool {
	return methodHasText(gateFile, "dirState", "markClosedLocked", "notifyChan(&d.cancelCh)", "notifyChan(&d.wake)") &&
		methodHasText(gateFile, "Gate", "Fail", "notifyChan(&d.cancelCh)", "notifyChan(&d.wake)") &&
		methodHasText(gateFile, "Gate", "Stall", "notifyChan(&d.cancelCh)", "notifyChan(&d.wake)") &&
		methodHasText(gateFile, "Gate", "ArmDrop", "notifyChan(&d.cancelCh)", "notifyChan(&d.wake)") &&
		methodHasText(gateFile, "Gate", "ClearDropIfToken", "notifyChan(&d.cancelCh)", "notifyChan(&d.wake)") &&
		methodHasText(gateFile, "Gate", "markDisconnectedLocked",
			"notifyChan(&g.read.cancelCh)",
			"notifyChan(&g.read.wake)",
			"notifyChan(&g.write.cancelCh)",
			"notifyChan(&g.write.wake)",
		)
}

func checkGateAcquireSerializesAndRelease(gateFile *ast.File) bool {
	return methodHasText(gateFile, "Gate", "AcquireDir",
		"base = inspect()",
		"g.SyncFromBase(base)",
		"if !d.busy {",
		"d.busy = true",
		"freeCh := d.free",
		"closedCh := g.closedCh",
		"dirClosedCh := d.closedCh",
		"wake := d.wake",
		"g.mu.Unlock()",
		"waitDeadline7(dl, closedCh, dirClosedCh, freeCh, wake, fcWake, fcClosedCh, fcDirClosedCh)",
	) && methodHasText(gateFile, "Gate", "ReleaseDir",
		"d.busy = false",
		"notifyChan(&d.free)",
	)
}

func checkGatePreTransferOutsideMu(gateFile, pipeFile, wrapConn *ast.File) bool {
	m := findMethod(gateFile, "Gate", "PreTransferHook")
	if m == nil || m.Body == nil {
		return false
	}
	if strings.Contains(nodeString(m.Body), "defer ") {
		return false
	}
	return methodHasText(gateFile, "Gate", "PreTransferHook",
		"g.mu.Lock()",
		"fn := g.preTransfer",
		"g.mu.Unlock()",
		"return fn",
	) && methodHasText(pipeFile, "StreamConn", "Read", "c.gate.PreTransferHook()", "pre(true, b, snap)") &&
		methodHasText(pipeFile, "StreamConn", "Write", "c.gate.PreTransferHook()", "pre(false, rem, snap)") &&
		methodHasText(wrapConn, "FaultConn", "Read", "f.gate.PreTransferHook()", "pre(true, b, dirSnap)") &&
		methodHasText(wrapConn, "FaultConn", "Write", "f.gate.PreTransferHook()", "pre(false, p, dirSnap)")
}

func checkGateLifecycleHooksOutsideMu(gateFile, pipeFile, wrapConn *ast.File) bool {
	for _, name := range []string{"MarkClosed", "MarkDisconnected", "SyncFromBase"} {
		s := nodeString(findMethod(gateFile, "Gate", name).Body)
		unlockIdx := strings.Index(s, "g.mu.Unlock()")
		callIdx := strings.Index(s, "onClosed()")
		discIdx := strings.Index(s, "onDisc()")
		if unlockIdx < 0 {
			return false
		}
		if callIdx >= 0 && callIdx <= unlockIdx {
			return false
		}
		if discIdx >= 0 && discIdx <= unlockIdx {
			return false
		}
	}
	dr := nodeString(findMethod(gateFile, "Gate", "DisconnectReset").Body)
	drUnlock := strings.Index(dr, "g.mu.Unlock()")
	drCall := strings.Index(dr, "return fn()")
	if drUnlock < 0 || drCall <= drUnlock {
		return false
	}
	return strings.Contains(nodeString(findFunc(pipeFile, "newAddressedPipePair").Body), "SetDisconnectResetHook(") &&
		strings.Contains(nodeString(findFunc(wrapConn, "newFaultConn").Body), "SetDisconnectResetHook(")
}

func checkGateAbortedReturnsWithoutSpin(gateFile, pipeFile *ast.File) bool {
	inspOK := methodHasText(gateFile, "Gate", "inspectLocked",
		"if gate == GateOpen {",
		"gate = base.Gate",
		"if gate == GateAborted {",
		"abortErr = base.AbortErr",
	)
	errOK := methodHasText(gateFile, "Gate", "dirStateErrLocked",
		"if err := g.stateErrLocked(); err != nil {",
		"if g.dirLocked(isRead).closed {",
		"if base.Gate == GateAborted {",
	)
	acq := nodeString(findMethod(gateFile, "Gate", "AcquireDir").Body)
	firstErr := strings.Index(acq, "if err := g.dirStateErrLocked(isRead, base); err != nil {")
	busyCheck := strings.Index(acq, "if !d.busy {")
	waitCall := strings.Index(acq, "waitDeadline7(")
	secondErr := -1
	if busyCheck > 0 && waitCall > busyCheck {
		if off := strings.LastIndex(acq[:waitCall], "err := g.dirStateErrLocked(isRead, refreshed)"); off > busyCheck {
			secondErr = off
		}
	}
	acqOK := firstErr > 0 && busyCheck > firstErr && secondErr > busyCheck && waitCall > secondErr
	pipeOK := strings.Contains(nodeString(findFunc(pipeFile, "baseSnapFromCore").Body), "case core.LifeAborted:") &&
		strings.Contains(nodeString(findFunc(pipeFile, "baseSnapFromCore").Body), "st = streamctl.GateAborted") &&
		methodHasText(pipeFile, "StreamConn", "Read", "if full.Gate == streamctl.GateAborted {") &&
		methodHasText(pipeFile, "StreamConn", "Write", "if full.Gate == streamctl.GateAborted {") &&
		methodHasText(pipeFile, "StreamConn", "SetLinger", "if c.end.Snapshot().State != core.LifeOpen {") &&
		methodHasText(pipeFile, "StreamConn", "SetKeepAlive", "if c.end.Snapshot().State != core.LifeOpen {") &&
		methodHasText(pipeFile, "StreamConn", "SetKeepAlivePeriod", "if c.end.Snapshot().State != core.LifeOpen {") &&
		methodHasText(pipeFile, "StreamConn", "SetKeepAliveConfig", "if c.end.Snapshot().State != core.LifeOpen {")
	return inspOK && errOK && acqOK && pipeOK
}

func checkGateBaseWakeOnStall(gateFile, pipeFile *ast.File) bool {
	mergeOK := nodeHasKeyValue(findFunc(gateFile, "mergeDirLocked").Body, "BaseWake", "base.Wake")
	readOK := methodHasText(pipeFile, "StreamConn", "Read",
		"core.WaitDeadline(snap.Deadline, snap.ClosedCh, snap.Wake, snap.BaseWake, snap.CancelCh)",
	)
	writeOK := methodHasText(pipeFile, "StreamConn", "Write",
		"core.WaitDeadline(snap.Deadline, snap.ClosedCh, snap.Wake, snap.BaseWake, snap.CancelCh)",
	)
	return mergeOK && readOK && writeOK
}

func checkGateClearDropOnReleaseAtomic(gateFile *ast.File) bool {
	armOK := methodHasText(gateFile, "Gate", "ClearDropOnRelease",
		"if token == 0 {",
		"d.releaseDropToken = 0",
		"} else if d.busy && d.dropToken == token {",
		"d.releaseDropToken = token",
	)
	rel := nodeString(findMethod(gateFile, "Gate", "ReleaseDir").Body)
	tokIdx := strings.Index(rel, "if tok := d.releaseDropToken; tok != 0 {")
	clearIdx := strings.Index(rel, "d.clearDropLocked()")
	busyIdx := strings.Index(rel, "d.busy = false")
	freeIdx := strings.Index(rel, "notifyChan(&d.free)")
	return armOK && tokIdx > 0 && clearIdx > tokIdx && busyIdx > clearIdx && freeIdx > busyIdx
}
