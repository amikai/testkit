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
	"go/parser"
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
)

const (
	tlaVersion = "1.7.4"
	tlaURL     = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
	tlaSHA256  = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
)

type coveredFile struct {
	path   string
	sha256 string
}

var coveredFiles = []coveredFile{
	{path: "wiretest/packet.go", sha256: "01effbb2d3a3c535bd27fcaae98644f080ace0ddedee9ee1821a5ab6bf0a1fdc"},
	{path: "wiretest/pipe.go", sha256: "80d939f3d10405410ce26cad8cab25031ca3d1a37b10a187e53bb59728d3ab6a"},
	{path: "wiretest/fault.go", sha256: "9f385dff7dcdaa69de98665050ced0ea9d72af321d4c654328494c9ab72647c8"},
	{path: "wiretest/net.go", sha256: "7dacbcf93bf4ce756c02714fc642e7f9e625b16991d79345db0bf5ea321eed89"},
}

type extractedFacts struct {
	NotifyChanClosesBeforeReplace               bool
	DeliverNotifiesReadable                     bool
	LockHalvesOrdersByHalfOrder                 bool
	CloseTrackerFiresOutsideHalfMu              bool
	BlockedWaitOmitsPeerCloseAndReadable        bool
	UnblockNotifiesReadAndWriteWake             bool
	HalfClosePreservesAndResetDiscards          bool
	ResetAfterCloseIsNoOp                       bool
	FaultCloseClosesGateChannels                bool
	PartitionGatesPeerObservations              bool
	ObservedPeerSignalsStick                    bool
	ResetCarriedToOtherHalf                     bool
	BlockWakesPendingDial                       bool
	QueuedDialWakesAccept                       bool
	AcceptSkipsEndedDials                       bool
	RulesReachOrphanedDials                     bool
	ContextsCalledOutsideNetMu                  bool
	StreamTeardownUnregistersFromNet            bool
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
BlockedWaitOmitsPeerCloseAndReadable == %s
UnblockNotifiesReadAndWriteWake == %s
HalfClosePreservesAndResetDiscards == %s
ResetAfterCloseIsNoOp == %s
FaultCloseClosesGateChannels == %s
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
====
`,
		b(f.NotifyChanClosesBeforeReplace),
		b(f.DeliverNotifiesReadable),
		b(f.LockHalvesOrdersByHalfOrder),
		b(f.CloseTrackerFiresOutsideHalfMu),
		b(f.BlockedWaitOmitsPeerCloseAndReadable),
		b(f.UnblockNotifiesReadAndWriteWake),
		b(f.HalfClosePreservesAndResetDiscards),
		b(f.ResetAfterCloseIsNoOp),
		b(f.FaultCloseClosesGateChannels),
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
	)
}

func main() {
	os.Exit(run())
}

func run() int {
	thorough := flag.Bool("thorough", false, "run full-duplex bidirectional multi-actor TLC sweep instead of fast default check")
	strictDrift := flag.Bool("strict-drift", false, "exit non-zero if covered Go files or SKILL.md drift from pinned SHA-256 digests")
	exportDir := flag.String("export-dir", "", "optional scratch directory outside the repo to stage TLA+ files")
	workers := flag.Int("workers", min(max(runtime.NumCPU()/2, 1), 4), "number of TLC worker threads")
	flag.Parse()

	repoRoot, skillDir, err := resolvePaths()
	if err != nil {
		return failf("resolve paths: %v", err)
	}

	driftReport, err := checkCoveredDigests(repoRoot, skillDir, *strictDrift)
	if err != nil {
		return failf("check covered digests: %v", err)
	}

	facts, err := extractCodeFacts(repoRoot)
	if err != nil {
		return failf("extract Go AST facts: %v", err)
	}
	fmt.Printf("Extracted Go AST facts:\n")
	fmt.Printf("  LockHalvesOrdersByHalfOrder                   = %v\n", facts.LockHalvesOrdersByHalfOrder)
	fmt.Printf("  CloseTrackerFiresOutsideHalfMu                = %v\n", facts.CloseTrackerFiresOutsideHalfMu)
	fmt.Printf("  BlockedWaitOmitsPeerCloseAndReadable          = %v\n", facts.BlockedWaitOmitsPeerCloseAndReadable)
	fmt.Printf("  UnblockNotifiesReadAndWriteWake               = %v\n", facts.UnblockNotifiesReadAndWriteWake)
	fmt.Printf("  HalfClosePreservesAndResetDiscards            = %v\n", facts.HalfClosePreservesAndResetDiscards)
	fmt.Printf("  ResetAfterCloseIsNoOp                         = %v\n", facts.ResetAfterCloseIsNoOp)
	fmt.Printf("  FaultCloseClosesGateChannels                  = %v\n", facts.FaultCloseClosesGateChannels)
	fmt.Printf("  PartitionGatesPeerObservations                = %v\n", facts.PartitionGatesPeerObservations)
	fmt.Printf("  ObservedPeerSignalsStick                      = %v\n", facts.ObservedPeerSignalsStick)
	fmt.Printf("  ResetCarriedToOtherHalf                       = %v\n", facts.ResetCarriedToOtherHalf)
	fmt.Printf("  BlockWakesPendingDial                         = %v\n", facts.BlockWakesPendingDial)
	fmt.Printf("  QueuedDialWakesAccept                         = %v\n", facts.QueuedDialWakesAccept)
	fmt.Printf("  AcceptSkipsEndedDials                         = %v\n", facts.AcceptSkipsEndedDials)
	fmt.Printf("  RulesReachOrphanedDials                       = %v\n", facts.RulesReachOrphanedDials)
	fmt.Printf("  ContextsCalledOutsideNetMu                    = %v\n", facts.ContextsCalledOutsideNetMu)
	fmt.Printf("  StreamTeardownUnregistersFromNet              = %v\n", facts.StreamTeardownUnregistersFromNet)
	fmt.Printf("  SchedulerFlushesBeforeLazyStart               = %v\n", facts.SchedulerFlushesBeforeLazyStart)
	fmt.Printf("  SchedulerWakesOnEmptyOrEarlierHead            = %v\n", facts.SchedulerWakesOnEmptyOrEarlierHead)
	fmt.Printf("  DeliverEnforcesQueueCap                       = %v\n", facts.DeliverEnforcesQueueCap)
	fmt.Printf("  HoldReleaseConservesAccounting                = %v\n", facts.HoldReleaseConservesAccounting)
	fmt.Printf("  ReleaseForwardsHeldPackets                    = %v\n", facts.ReleaseForwardsHeldPackets)
	fmt.Printf("  ReleaseDrainsHeldPackets                      = %v\n", facts.ReleaseDrainsHeldPackets)
	fmt.Printf("  ReleaseFlushesBeforeLazyStart                 = %v\n", facts.ReleaseFlushesBeforeLazyStart)
	fmt.Printf("  ReleaseWakesOnEmptyOrEarlierHead              = %v\n", facts.ReleaseWakesOnEmptyOrEarlierHead)
	fmt.Printf("  DeliverNotifiesReadable                       = %v\n", facts.DeliverNotifiesReadable)
	fmt.Printf("  NotifyChanClosesBeforeReplace                 = %v\n", facts.NotifyChanClosesBeforeReplace)
	fmt.Printf("  SchedulerSelectsWithoutDefaultSpin            = %v\n", facts.SchedulerSelectsWithoutDefaultSpin)
	fmt.Printf("  NetCloseAndSchedulerExitCleanly               = %v\n", facts.NetCloseAndSchedulerExitCleanly)
	fmt.Printf("  PacketReadFromSnapshotsUnderMuAndFlushesDue   = %v\n", facts.PacketReadFromSnapshotsUnderMuAndFlushesDue)

	stageDir := *exportDir
	cleanup := func() {}
	if stageDir == "" {
		tmp, err := os.MkdirTemp("", "testkit-wiretest-tlc-*")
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
	if *thorough {
		syncCfg = "WiretestThorough.cfg"
		schedCfg = "WiretestSchedulerThorough.cfg"
	}

	syncOK := runTLCSpec(jarPath, stageDir, *workers, "WiretestSync.tla", syncCfg)
	schedOK := runTLCSpec(jarPath, stageDir, *workers, "WiretestScheduler.tla", schedCfg)
	if !syncOK || !schedOK {
		return 1
	}
	if *strictDrift && driftReport != "" {
		fmt.Fprintf(os.Stderr, "FAIL (--strict-drift):\n%s", driftReport)
		return 1
	}
	return 0
}

func resolvePaths() (repoRoot, skillDir string, err error) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return "", "", fmt.Errorf("runtime.Caller unavailable")
	}
	scriptsDir := filepath.Dir(thisFile)
	skillDir = filepath.Dir(scriptsDir)
	repoRoot = filepath.Clean(filepath.Join(skillDir, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(repoRoot, "wiretest", "pipe.go")); err != nil {
		return "", "", fmt.Errorf("expected wiretest/pipe.go under %s: %w", repoRoot, err)
	}
	return repoRoot, skillDir, nil
}

func checkCoveredDigests(repoRoot, skillDir string, strict bool) (string, error) {
	skillPath := filepath.Join(skillDir, "SKILL.md")
	skillRaw, err := os.ReadFile(skillPath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", skillPath, err)
	}
	skillText := string(skillRaw)

	var changed []string
	var skillMissing []string
	current := make([]coveredFile, 0, len(coveredFiles))

	for _, cf := range coveredFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(cf.path)))
		if err != nil {
			return "", fmt.Errorf("read %s: %w", cf.path, err)
		}
		normalized := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
		sum := sha256.Sum256(normalized)
		got := hex.EncodeToString(sum[:])
		current = append(current, coveredFile{path: cf.path, sha256: got})
		if got != cf.sha256 {
			changed = append(changed, fmt.Sprintf("%s (pinned %s, current %s)", cf.path, cf.sha256[:12], got[:12]))
		}
		if !strings.Contains(skillText, cf.sha256) {
			skillMissing = append(skillMissing, fmt.Sprintf("%s (%s)", cf.path, cf.sha256[:12]))
		}
	}

	if len(changed) == 0 && len(skillMissing) == 0 {
		fmt.Printf("Drift check: covered files and SKILL.md match pinned SHA-256 digests.\n")
		return "", nil
	}

	var b strings.Builder
	if len(changed) > 0 {
		fmt.Fprintf(&b, "  Covered Go files changed: %s\n", strings.Join(changed, ", "))
	}
	if len(skillMissing) > 0 {
		fmt.Fprintf(&b, "  SKILL.md missing pinned SHA-256 digest for: %s\n", strings.Join(skillMissing, ", "))
	}
	fmt.Fprintf(&b, "  Confirm WiretestSync.tla and WiretestScheduler.tla describe every modified path, rerun --thorough,\n")
	fmt.Fprintf(&b, "  and update the pinned digests in both scripts/check.go and SKILL.md:\n")
	for _, cf := range current {
		fmt.Fprintf(&b, "    %s: %s\n", cf.path, cf.sha256)
	}
	msg := b.String()
	if !strict {
		fmt.Printf("Drift notice:\n%s", msg)
	}
	return msg, nil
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
		dotCacheJar := filepath.Join(home, ".cache", "testkit-tla", "tla2tools-"+tlaVersion+".jar")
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
	userCacheJar := filepath.Join(cacheBase, "testkit-tla", "tla2tools-"+tlaVersion+".jar")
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

	start := time.Now()
	cmd := exec.Command(
		"java",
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
	if len(errLines) == 0 {
		fmt.Fprintln(os.Stderr, raw)
	}
	return false
}

func extractCodeFacts(repoRoot string) (extractedFacts, error) {
	fset := token.NewFileSet()
	pipeFile, err := parser.ParseFile(fset, filepath.Join(repoRoot, "wiretest", "pipe.go"), nil, 0)
	if err != nil {
		return extractedFacts{}, err
	}
	faultFile, err := parser.ParseFile(fset, filepath.Join(repoRoot, "wiretest", "fault.go"), nil, 0)
	if err != nil {
		return extractedFacts{}, err
	}
	netFile, err := parser.ParseFile(fset, filepath.Join(repoRoot, "wiretest", "net.go"), nil, 0)
	if err != nil {
		return extractedFacts{}, err
	}

	packetFile, err := parser.ParseFile(fset, filepath.Join(repoRoot, "wiretest", "packet.go"), nil, 0)
	if err != nil {
		return extractedFacts{}, err
	}
	if !checkWaitDeadline(packetFile) {
		return extractedFacts{}, fmt.Errorf("waitDeadline must block on all four wake channels and timerC")
	}
	queueCap, readable, skipsClosed := checkDelivery(netFile)
	if !skipsClosed {
		return extractedFacts{}, fmt.Errorf("deliverLocked must reject missing or closed endpoints before enqueue")
	}
	release := checkReleaseForwarding(findMethod(netFile, "Net", "Release"))
	releaseAll := checkReleaseForwarding(findMethod(netFile, "Net", "ReleaseAll"))
	// NetRelease models the selected link as open after the operation.
	// Reject code that cannot establish this premise, even for an empty queue.
	if !release.clearsRules || !releaseAll.clearsRules {
		return extractedFacts{}, fmt.Errorf("Release and ReleaseAll must remove covered hold rules before collecting packets")
	}
	schedule := findMethod(netFile, "Net", "scheduleReleasedLocked")
	return extractedFacts{
		LockHalvesOrdersByHalfOrder:                 checkLockHalvesOrder(pipeFile),
		CloseTrackerFiresOutsideHalfMu:              checkCloseTrackerOutsideHalfMu(pipeFile, netFile),
		BlockedWaitOmitsPeerCloseAndReadable:        checkBlockedWaitOmitsPeerChans(pipeFile),
		UnblockNotifiesReadAndWriteWake:             checkUnblockNotifiesWakes(pipeFile, netFile),
		HalfClosePreservesAndResetDiscards:          checkHalfCloseAndReset(pipeFile),
		ResetAfterCloseIsNoOp:                       checkResetAfterCloseIsNoOp(pipeFile),
		FaultCloseClosesGateChannels:                checkFaultCloseGateChans(faultFile),
		PartitionGatesPeerObservations:              checkPartitionGatesPeerObs(pipeFile, netFile),
		ObservedPeerSignalsStick:                    checkObservedSignalsStick(pipeFile),
		ResetCarriedToOtherHalf:                     checkResetCarriedToOtherHalf(pipeFile),
		BlockWakesPendingDial:                       checkBlockWakesPendingDial(netFile),
		QueuedDialWakesAccept:                       checkQueuedDialWakesAccept(netFile),
		AcceptSkipsEndedDials:                       checkAcceptSkipsEndedDials(netFile),
		RulesReachOrphanedDials:                     checkRulesReachOrphanedDials(netFile),
		ContextsCalledOutsideNetMu:                  checkContextsOutsideNetMu(netFile),
		StreamTeardownUnregistersFromNet:            checkStreamTeardownRegistry(pipeFile, netFile),
		SchedulerFlushesBeforeLazyStart:             checkSchedulerFlushesBeforeLazyStart(netFile),
		SchedulerWakesOnEmptyOrEarlierHead:          checkSchedulerWakesOnEmptyOrEarlierHead(netFile),
		DeliverEnforcesQueueCap:                     queueCap,
		HoldReleaseConservesAccounting:              checkHoldReleaseAccounting(netFile),
		ReleaseForwardsHeldPackets:                  release.forwards && releaseAll.forwards,
		ReleaseDrainsHeldPackets:                    release.drains && releaseAll.drains,
		ReleaseFlushesBeforeLazyStart:               checkReleasedFlushBeforeLazyStart(schedule),
		ReleaseWakesOnEmptyOrEarlierHead:            checkReleasedWakesOnEmptyOrEarlierHead(schedule),
		DeliverNotifiesReadable:                     readable,
		NotifyChanClosesBeforeReplace:               checkNotifyChan(packetFile),
		SchedulerSelectsWithoutDefaultSpin:          checkSchedulerSelectsWithoutDefaultSpin(netFile),
		NetCloseAndSchedulerExitCleanly:             checkNetCloseAndSchedulerExitCleanly(netFile),
		PacketReadFromSnapshotsUnderMuAndFlushesDue: checkPacketReadFromSnapshotsAndFlushes(netFile),
	}, nil
}

func matchesNode(node ast.Node, want string) bool {
	var buf bytes.Buffer
	return format.Node(&buf, token.NewFileSet(), node) == nil && buf.String() == want
}

// hasStmts reports whether every wanted statement appears at the top level of
// b, in order. Other statements may stand between them.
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

func methodHasStmts(file *ast.File, recv, method string, want ...string) bool {
	fn := findMethod(file, recv, method)
	return fn != nil && hasStmts(fn.Body, want...)
}

// Match both top-level statements. A deferred close or closing the new
// channel after replacement cannot wake waiters holding the old channel.
func checkNotifyChan(file *ast.File) bool {
	fn := findMethod(file, "", "notifyChan")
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

// The models assume a blocking select. Reject an unfamiliar wait primitive
// rather than modeling a missing arm as a different lock or wakeup defect.
func checkWaitDeadline(file *ast.File) bool {
	fn := findMethod(file, "", "waitDeadline")
	if fn == nil || fn.Body == nil || len(fn.Body.List) < 2 {
		return false
	}
	sel, ok := fn.Body.List[len(fn.Body.List)-2].(*ast.SelectStmt)
	if !ok || len(sel.Body.List) != 5 {
		return false
	}
	for _, arm := range []string{"ch1", "ch2", "ch3", "ch4", "timerC"} {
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

func checkLockHalvesOrder(pipeFile *ast.File) bool {
	if !checkPairHalfOrders(pipeFile) {
		return false
	}
	resetFn := findMethod(pipeFile, "PipeConn", "Reset")
	setDlFn := findMethod(pipeFile, "PipeConn", "SetDeadline")
	if resetFn == nil || setDlFn == nil || !blockCallsMethod(resetFn.Body, "lockHalves") || !blockCallsMethod(setDlFn.Body, "lockHalves") {
		return false
	}

	fn := findMethod(pipeFile, "PipeConn", "lockHalves")
	if fn == nil || fn.Body == nil {
		return false
	}

	assignIdx := -1
	swapIdx := -1
	lockFirstIdx := -1
	lockSecondIdx := -1

	for i, stmt := range fn.Body.List {
		if assignIdx < 0 && assignsPairFromFields(stmt, "first", "second", "r", "w") {
			assignIdx = i
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && swapIdx < 0 {
			if isOrderGreaterCond(ifs.Cond, "first", "second") && blockSwapsIdents(ifs.Body, "first", "second") {
				swapIdx = i
			}
		}
		if lockFirstIdx < 0 && isChainedCallStmt(stmt, "first", "mu", "Lock") {
			lockFirstIdx = i
		}
		if lockSecondIdx < 0 && isChainedCallStmt(stmt, "second", "mu", "Lock") {
			lockSecondIdx = i
		}
	}

	return assignIdx >= 0 && swapIdx > assignIdx && lockFirstIdx > swapIdx && lockSecondIdx > lockFirstIdx
}

func checkPairHalfOrders(pipeFile *ast.File) bool {
	fn := findFunc(pipeFile, "newAddressedPipePair")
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
		lhsIdent, ok := as.Lhs[0].(*ast.Ident)
		if !ok {
			continue
		}
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "newPipeHalf" && len(call.Args) >= 2 {
				if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.INT {
					if v, err := strconv.Atoi(lit.Value); err == nil {
						halfOrders[lhsIdent.Name] = v
					}
				}
			}
		}
		if unary, ok := as.Rhs[0].(*ast.UnaryExpr); ok && unary.Op == token.AND {
			comp, ok := unary.X.(*ast.CompositeLit)
			if !ok {
				continue
			}
			target := map[string]string(nil)
			switch lhsIdent.Name {
			case "srv":
				target = srvFields
			case "cli":
				target = cliFields
			}
			if target == nil {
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

func checkCloseTrackerOutsideHalfMu(pipeFile, netFile *ast.File) bool {
	closeReadFn := findMethod(pipeFile, "pipeHalf", "closeRead")
	closeWriteFn := findMethod(pipeFile, "pipeHalf", "closeWrite")
	resetFn := findMethod(pipeFile, "PipeConn", "Reset")
	resetReadFn := findMethod(pipeFile, "pipeHalf", "resetReadLocked")
	resetWriteFn := findMethod(pipeFile, "pipeHalf", "resetWriteLocked")
	netCloseFn := findMethod(netFile, "Net", "Close")

	if !checkSingleLockTrackerFire(closeReadFn) || !checkSingleLockTrackerFire(closeWriteFn) {
		return false
	}
	if !checkDualLockTrackerFire(resetFn) {
		return false
	}
	if resetReadFn == nil || resetWriteFn == nil ||
		nodeCallsSelector(resetReadFn.Body, "tracker", "fire") ||
		nodeCallsSelector(resetWriteFn.Body, "tracker", "fire") {
		return false
	}
	return checkNetCloseOutsideMu(netCloseFn)
}

func checkSingleLockTrackerFire(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	lockIdx := -1
	unlockIdx := -1
	fireAfterUnlock := false
	for i, stmt := range fn.Body.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
		if nodeCallsSelector(stmt, "tracker", "fire") {
			if unlockIdx < 0 || i <= unlockIdx {
				return false
			}
			fireAfterUnlock = true
		}
	}
	return lockIdx >= 0 && unlockIdx > lockIdx && fireAfterUnlock
}

func checkDualLockTrackerFire(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	lockHalvesIdx := -1
	unlockCount := 0
	lastUnlockIdx := -1
	fireAfterUnlocks := false

	for i, stmt := range fn.Body.List {
		if lockHalvesIdx < 0 && stmtCallsMethod(stmt, "lockHalves") {
			lockHalvesIdx = i
		}
		if lockHalvesIdx >= 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockCount++
			lastUnlockIdx = i
		}
		if nodeCallsSelector(stmt, "tracker", "fire") {
			if unlockCount < 2 || i <= lastUnlockIdx {
				return false
			}
			fireAfterUnlocks = true
		}
	}
	return lockHalvesIdx >= 0 && unlockCount == 2 && fireAfterUnlocks
}

func checkNetCloseOutsideMu(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	lockIdx := -1
	unlockIdx := -1
	closesSrvAfter := false
	closesCliAfter := false

	for i, stmt := range fn.Body.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
			continue
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
			continue
		}
		if stmtCallsMethod(stmt, "Close") {
			if unlockIdx < 0 || i <= unlockIdx {
				return false
			}
			if nodeCallsSelector(stmt, "srvConn", "Close") {
				closesSrvAfter = true
			}
			if nodeCallsSelector(stmt, "cliConn", "Close") {
				closesCliAfter = true
			}
		}
	}
	return lockIdx >= 0 && unlockIdx > lockIdx && closesSrvAfter && closesCliAfter
}

func checkBlockedWaitOmitsPeerChans(pipeFile *ast.File) bool {
	readFn := findMethod(pipeFile, "pipeHalf", "read")
	acqFn := findMethod(pipeFile, "pipeHalf", "acquireWrite")
	writeFn := findMethod(pipeFile, "pipeHalf", "write")
	// A closed readClosedCh whose signal is still hidden would spin, so writers
	// must ignore it even when only their own direction is blocked.
	const writerCond = "h.revBlocked || h.readClosed"
	return checkWaitLoopNilsChansWhenBlocked(readFn, "blocked", []string{"writeClosedCh", "readable"}, 2, 3) &&
		checkWaitLoopNilsChansWhenBlocked(acqFn, writerCond, []string{"readClosedCh"}, 2, -1) &&
		checkWaitLoopNilsChansWhenBlocked(writeFn, writerCond, []string{"readClosedCh"}, 2, -1)
}

func checkWaitLoopNilsChansWhenBlocked(fn *ast.FuncDecl, cond string, nilVars []string, argIdxA, argIdxB int) bool {
	loop := findFirstForLoop(fn)
	if loop == nil || loop.Body == nil {
		return false
	}
	stmts := loop.Body.List
	nilIfIdx := -1
	unlockIdx := -1
	waitIdx := -1
	var waitCall *ast.CallExpr

	for i, stmt := range stmts {
		if ifs, ok := stmt.(*ast.IfStmt); ok && matchesNode(ifs.Cond, cond) {
			allNilled := true
			for _, v := range nilVars {
				if !blockAssignsIdentNil(ifs.Body, v) {
					allNilled = false
					break
				}
			}
			if allNilled {
				nilIfIdx = i
			}
		}
		if isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
		if call := findFuncCallInStmt(stmt, "waitDeadline"); call != nil {
			waitIdx = i
			waitCall = call
		}
	}
	if nilIfIdx < 0 || unlockIdx < nilIfIdx || waitIdx <= unlockIdx || waitCall == nil || len(waitCall.Args) < 5 {
		return false
	}
	for i := nilIfIdx + 1; i < waitIdx; i++ {
		for _, v := range nilVars {
			if stmtAssignsIdent(stmts[i], v) {
				return false
			}
		}
	}
	if id, ok := waitCall.Args[argIdxA].(*ast.Ident); !ok || id.Name != nilVars[0] {
		return false
	}
	if argIdxB >= 0 {
		if id, ok := waitCall.Args[argIdxB].(*ast.Ident); !ok || id.Name != nilVars[1] {
			return false
		}
	}
	return true
}

func checkUnblockNotifiesWakes(pipeFile, netFile *ast.File) bool {
	const wakeBoth = "{\n\tnotifyChan(&h.readWake)\n\tnotifyChan(&h.writeWake)\n}"
	if !methodHasStmts(pipeFile, "pipeHalf", "setBlocked",
		"h.blocked, h.revBlocked = v, rev",
		"if !v || !rev "+wakeBoth,
		"if !v && !rev {\n\th.deadBytes = 0\n}") ||
		!checkStreamDirections(netFile) {
		return false
	}
	// A heal must reach a dial before and in the queue, and Accept.
	dial := findMethod(netFile, "Net", "dialTCP")
	if dial == nil ||
		!loopWaitsOn(dialBlockedLoop(dial), "wake", "wake := n.partWake") ||
		!loopWaitsOn(dialOfferLoop(dial), "partWake", "blockWake, partWake := pd.blockWake, n.partWake") ||
		!loopWaitsOn(acceptLoop(netFile), "partWake", "partWake := n.partWake") {
		return false
	}
	// A Reset after CloseRead closes no channel, and an RST that one half
	// returned reaches the other half only through its wake channel.
	resetRead := findMethod(pipeFile, "pipeHalf", "resetReadLocked")
	if resetRead == nil || !hasStmts(resetRead.Body, "notifyChan(&h.writeWake)") ||
		!checkNoteReset(pipeFile, "noteReadReset", "readErr", "readWake") ||
		!checkNoteReset(pipeFile, "noteWriteReset", "writeErr", "writeWake") {
		return false
	}

	part := findMethod(netFile, "Net", "SetPartition")
	if part == nil || part.Body == nil || !callsMethodUnderMu(part.Body, "syncActiveStreamsLocked") {
		return false
	}
	wakesPart := false
	for _, stmt := range part.Body.List {
		if ifs, ok := stmt.(*ast.IfStmt); ok && isNegatedIdent(ifs.Cond, "blocked") && blockNotifiesChanField(ifs.Body, "partWake") {
			wakesPart = true
		}
	}
	if !wakesPart {
		return false
	}

	iso := findMethod(netFile, "Net", "Isolate")
	if iso == nil || iso.Body == nil || !callsMethodUnderMu(iso.Body, "syncActiveStreamsLocked") {
		return false
	}

	for _, method := range []string{"Rejoin", "Release", "ReleaseAll", "Heal", "HealAll"} {
		fn := findMethod(netFile, "Net", method)
		if fn == nil || fn.Body == nil ||
			!callsMethodUnderMu(fn.Body, "syncActiveStreamsLocked") ||
			!blockNotifiesChanField(fn.Body, "partWake") {
			return false
		}
	}
	return true
}

// A wake on only one half leaves the reverse direction blocked after healing.
// Check the endpoint order as well as the two setBlocked calls.
func checkStreamDirections(file *ast.File) bool {
	hold := findMethod(file, "Net", "Hold")
	sync := findMethod(file, "Net", "syncActiveStreamsLocked")
	if hold == nil || hold.Body == nil || !callsMethodUnderMu(hold.Body, "syncActiveStreamsLocked") ||
		sync == nil || sync.Body == nil {
		return false
	}
	for _, stmt := range sync.Body.List {
		loop, ok := stmt.(*ast.RangeStmt)
		if !ok || !isRecvFieldExpr(loop.X, "n", "streams") || loop.Value == nil || !matchesNode(loop.Value, "st") {
			continue
		}
		var forward, reverse bool
		for _, update := range loop.Body.List {
			forward = forward || matchesNode(update, "st.cliToSrv.setBlocked(toSrv, toCli)")
			reverse = reverse || matchesNode(update, "st.srvToCli.setBlocked(toCli, toSrv)")
		}
		return forward && reverse && hasStmts(loop.Body,
			"toSrv := n.isBlockedLocked(st.cliAP, st.srvAP)",
			"toCli := n.isBlockedLocked(st.srvAP, st.cliAP)")
	}
	return false
}

func checkHalfCloseAndReset(pipeFile *ast.File) bool {
	closeWriteFn := findMethod(pipeFile, "pipeHalf", "closeWrite")
	closeReadFn := findMethod(pipeFile, "pipeHalf", "closeRead")
	resetReadFn := findMethod(pipeFile, "pipeHalf", "resetReadLocked")
	resetWriteFn := findMethod(pipeFile, "pipeHalf", "resetWriteLocked")
	localErrFn := findMethod(pipeFile, "pipeHalf", "localReadErrLocked")
	readFn := findMethod(pipeFile, "pipeHalf", "read")

	if closeWriteFn == nil || closeWriteFn.Body == nil ||
		blockClearsBufferField(closeWriteFn.Body, "buf") ||
		!blockAssignsFieldBool(closeWriteFn.Body, "writeClosed", true) ||
		!blockClosesChanField(closeWriteFn.Body, "writeClosedCh") {
		return false
	}
	if closeReadFn == nil || closeReadFn.Body == nil ||
		!blockClearsBufferField(closeReadFn.Body, "buf") ||
		!blockAssignsFieldBool(closeReadFn.Body, "readClosed", true) ||
		!blockClosesChanField(closeReadFn.Body, "readClosedCh") {
		return false
	}
	if resetReadFn == nil || resetReadFn.Body == nil ||
		!blockAssignsFieldBool(resetReadFn.Body, "readReset", true) ||
		!blockClearsBufferField(resetReadFn.Body, "buf") ||
		!blockAssignsFieldBool(resetReadFn.Body, "readClosed", true) ||
		!blockClosesChanField(resetReadFn.Body, "readClosedCh") {
		return false
	}
	if resetWriteFn == nil || resetWriteFn.Body == nil ||
		!blockAssignsFieldBool(resetWriteFn.Body, "writeReset", true) ||
		!blockClearsBufferField(resetWriteFn.Body, "buf") ||
		!blockAssignsFieldBool(resetWriteFn.Body, "writeClosed", true) ||
		!blockClosesChanField(resetWriteFn.Body, "writeClosedCh") {
		return false
	}
	if !checkLocalReadErrPrecedence(localErrFn) {
		return false
	}
	return checkReadLoopPrecedence(readFn)
}

func checkResetAfterCloseIsNoOp(pipeFile *ast.File) bool {
	// Reset after a full local close must not discard what the peer can drain.
	return methodHasStmts(pipeFile, "PipeConn", "Reset",
		"if !c.r.readClosed || !c.w.writeClosed {\n\tf1 := c.r.resetReadLocked()\n\tf2 := c.w.resetWriteLocked()\n\tfire = f1 || f2\n}")
}

func checkLocalReadErrPrecedence(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	closedIdx := -1
	deadlineIdx := -1
	for i, stmt := range fn.Body.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok || !blockHasReturn(ifs.Body) {
			continue
		}
		if closedIdx < 0 && exprMentionsSelector(ifs.Cond, "readClosed") && blockReturnsSelector(ifs.Body, "net", "ErrClosed") {
			closedIdx = i
		}
		if deadlineIdx < 0 && exprMentionsSelector(ifs.Cond, "readDeadline") && blockReturnsSelector(ifs.Body, "os", "ErrDeadlineExceeded") {
			deadlineIdx = i
		}
	}
	return closedIdx >= 0 && deadlineIdx > closedIdx
}

func checkReadLoopPrecedence(fn *ast.FuncDecl) bool {
	loop := findFirstForLoop(fn)
	if loop == nil || loop.Body == nil {
		return false
	}
	localErrIdx := -1
	unblockedIfIdx := -1
	var unblockedBody *ast.BlockStmt

	for i, stmt := range loop.Body.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		if localErrIdx < 0 && nodeCallsMethod(ifs, "localReadErrLocked") && blockHasReturn(ifs.Body) {
			localErrIdx = i
		}
		if unblockedIfIdx < 0 && isNegatedBlockedCond(ifs.Cond) {
			unblockedIfIdx = i
			unblockedBody = ifs.Body
		}
	}
	if localErrIdx < 0 || unblockedIfIdx <= localErrIdx || unblockedBody == nil {
		return false
	}

	resetIdx := -1
	bufIdx := -1
	eofIdx := -1
	for i, stmt := range unblockedBody.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok || !blockHasReturn(ifs.Body) {
			continue
		}
		if resetIdx < 0 && exprMentionsSelector(ifs.Cond, "writeReset") && blockReturnsSelector(ifs.Body, "syscall", "ECONNRESET") {
			resetIdx = i
		}
		if bufIdx < 0 && nodeCallsSelector(ifs.Cond, "buf", "Len") && nodeCallsSelector(ifs.Body, "buf", "Read") {
			bufIdx = i
		}
		if eofIdx < 0 && exprMentionsSelector(ifs.Cond, "writeClosed") && blockReturnsSelector(ifs.Body, "io", "EOF") {
			eofIdx = i
		}
	}
	return resetIdx >= 0 && bufIdx > resetIdx && eofIdx > bufIdx
}

func checkFaultCloseGateChans(faultFile *ast.File) bool {
	closeLockedFn := findMethod(faultFile, "faultGate", "closeLocked")
	closeReadFn := findMethod(faultFile, "faultGate", "closeReadLocked")
	closeWriteFn := findMethod(faultFile, "faultGate", "closeWriteLocked")
	discFn := findMethod(faultFile, "faultGate", "disconnectLocked")
	acqFn := findMethod(faultFile, "faultGate", "acquireDir")
	waitFn := findMethod(faultFile, "faultGate", "waitUntil")

	if closeLockedFn == nil || closeLockedFn.Body == nil ||
		!blockClosesChanField(closeLockedFn.Body, "closedCh") ||
		!blockAssignsFieldIdent(closeLockedFn.Body, "state", "gateClosed") ||
		!blockCallsMethod(closeLockedFn.Body, "closeReadLocked") ||
		!blockCallsMethod(closeLockedFn.Body, "closeWriteLocked") {
		return false
	}
	if closeReadFn == nil || closeReadFn.Body == nil ||
		!blockAssignsFieldBool(closeReadFn.Body, "readClosed", true) ||
		!blockClosesChanField(closeReadFn.Body, "readClosedCh") {
		return false
	}
	if closeWriteFn == nil || closeWriteFn.Body == nil ||
		!blockAssignsFieldBool(closeWriteFn.Body, "writeClosed", true) ||
		!blockClosesChanField(closeWriteFn.Body, "writeClosedCh") {
		return false
	}
	if discFn == nil || discFn.Body == nil ||
		!blockAssignsFieldIdent(discFn.Body, "state", "gateDisconnected") ||
		!blockClosesChanField(discFn.Body, "closedCh") {
		return false
	}
	for _, pair := range [][2]string{
		{"FaultPacketConn", "Close"},
		{"FaultConn", "Close"},
		{"FaultConn", "Reset"},
	} {
		fn := findMethod(faultFile, pair[0], pair[1])
		if fn == nil || fn.Body == nil || !callsMethodUnderMu(fn.Body, "closeLocked") {
			return false
		}
	}
	return faultLoopPassesClosedChans(acqFn) && faultLoopPassesClosedChans(waitFn)
}

func faultLoopPassesClosedChans(fn *ast.FuncDecl) bool {
	loop := findFirstForLoop(fn)
	if loop == nil || loop.Body == nil {
		return false
	}
	var call *ast.CallExpr
	ast.Inspect(loop.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "waitDeadline" {
				call = c
				return false
			}
		}
		return true
	})
	if call == nil || len(call.Args) < 5 {
		return false
	}
	id1, ok1 := call.Args[1].(*ast.Ident)
	id2, ok2 := call.Args[2].(*ast.Ident)
	return ok1 && ok2 && id1.Name == "closedCh" && id2.Name == "dirClosedCh"
}

func checkPartitionGatesPeerObs(pipeFile, netFile *ast.File) bool {
	if !checkReadLoopPrecedence(findMethod(pipeFile, "pipeHalf", "read")) {
		return false
	}
	writeErrFn := findMethod(pipeFile, "pipeHalf", "writeErrLocked")
	if writeErrFn == nil || writeErrFn.Body == nil {
		return false
	}
	// An RST needs only the peer's direction, and a plain close needs both.
	if !hasStmts(writeErrFn.Body,
		"if h.writeClosed {\n\treturn net.ErrClosed\n}",
		"if !h.revBlocked && h.readReset {\n\th.writeErr = syscall.ECONNRESET\n} else if !h.blocked && !h.revBlocked && h.readClosed {\n\th.writeErr = io.ErrClosedPipe\n}",
		"if !h.writeDeadline.IsZero() && !time.Now().Before(h.writeDeadline) {\n\treturn os.ErrDeadlineExceeded\n}") {
		return false
	}

	dialFn := findMethod(netFile, "Net", "dialTCP")
	if dialFn == nil || dialFn.Body == nil || !hasStmts(dialFn.Body,
		"toSrv := n.isBlockedLocked(localAP, remoteAP)",
		"toCli := n.isBlockedLocked(remoteAP, localAP)",
		"st.cliToSrv.setBlocked(toSrv, toCli)",
		"st.srvToCli.setBlocked(toCli, toSrv)") {
		return false
	}
	// A dial that ended on a blocked path must not enter the queue.
	if dialBlockedLoop(dialFn) == nil || !hasStmts(dialBlockedLoop(dialFn), "if pd.ended() {\n\tbreak\n}") ||
		!endedBlockedDialReturns(dialFn) {
		return false
	}
	// While the path is blocked, a queued dial must not see a closed listener,
	// and Accept must not claim the dial.
	if offer := dialOfferLoop(dialFn); offer == nil || !hasStmts(offer,
		"lnClosed, shareDone := ln.pipe.closed, blockedDone",
		"if pd.blocked {\n\tlnClosed = nil\n} else {\n\tshareDone = nil\n}",
		"n.mu.Unlock()",
		"n.mu.Lock()") {
		return false
	}
	if !methodHasStmts(netFile, "tcpDialQueue", "refuseLocked",
		"for _, d := range q {\n\tif d.ended() {\n\t\tcontinue\n\t}\n\tif d.blocked {\n\t\tblocked = append(blocked, d)\n\t} else {\n\t\td.closeErr = syscall.ECONNREFUSED\n\t}\n}",
		"return blocked") {
		return false
	}
	if claim := acceptClaimBlock(netFile); claim == nil || !hasStmts(claim,
		"pd.claimed = true", "close(pd.accepted)", "n.mu.Unlock()", "return pd.srvConn, nil") {
		return false
	}

	setPartFn := findMethod(netFile, "Net", "SetPartition")
	isoFn := findMethod(netFile, "Net", "Isolate")
	rejoinFn := findMethod(netFile, "Net", "Rejoin")
	return setPartFn != nil && blockCallsMethod(setPartFn.Body, "syncActiveStreamsLocked") &&
		isoFn != nil && blockCallsMethod(isoFn.Body, "syncActiveStreamsLocked") &&
		rejoinFn != nil && blockCallsMethod(rejoinFn.Body, "syncActiveStreamsLocked")
}

func checkNoteReset(pipeFile *ast.File, method, errField, wake string) bool {
	return methodHasStmts(pipeFile, "pipeHalf", method,
		"h.mu.Lock()",
		"if h."+errField+" != syscall.ECONNRESET {\n\th."+errField+" = syscall.ECONNRESET\n\tnotifyChan(&h."+wake+")\n}",
		"h.mu.Unlock()")
}

// checkObservedSignalsStick matches the code that remembers a returned peer
// signal and returns it again behind a partition.
func checkObservedSignalsStick(pipeFile *ast.File) bool {
	if !methodHasStmts(pipeFile, "pipeHalf", "writeErrLocked", "if h.writeErr != nil {\n\treturn h.writeErr\n}") {
		return false
	}
	loop := findFirstForLoop(findMethod(pipeFile, "pipeHalf", "read"))
	if loop == nil {
		return false
	}
	for _, stmt := range loop.Body.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok || !isNegatedBlockedCond(ifs.Cond) {
			continue
		}
		return ifs.Else != nil &&
			matchesNode(ifs.Else, "if err := h.readErr; err != nil {\n\th.mu.Unlock()\n\treturn 0, err\n}") &&
			hasStmts(ifs.Body,
				"if h.writeReset {\n\th.readErr = syscall.ECONNRESET\n\th.mu.Unlock()\n\treturn 0, syscall.ECONNRESET\n}",
				"if h.writeClosed {\n\th.readErr = io.EOF\n\th.mu.Unlock()\n\treturn 0, io.EOF\n}")
	}
	return false
}

// checkResetCarriedToOtherHalf matches the code that carries an observed
// ECONNRESET from Read or Write to the other half of the endpoint.
func checkResetCarriedToOtherHalf(pipeFile *ast.File) bool {
	return methodHasStmts(pipeFile, "PipeConn", "Read",
		"n, err := c.r.read(b)", "if err == syscall.ECONNRESET {\n\tc.w.noteWriteReset()\n}") &&
		methodHasStmts(pipeFile, "PipeConn", "Write",
			"n, err := c.w.write(p)", "if err == syscall.ECONNRESET {\n\tc.r.noteReadReset()\n}") &&
		checkNoteReset(pipeFile, "noteReadReset", "readErr", "readWake") &&
		checkNoteReset(pipeFile, "noteWriteReset", "writeErr", "writeWake")
}

// dialBlockedLoop returns the body of the dialTCP loop that waits for the path
// to open before the dial reaches a listener.
func dialBlockedLoop(dialFn *ast.FuncDecl) *ast.BlockStmt {
	for _, stmt := range dialFn.Body.List {
		if fs, ok := stmt.(*ast.ForStmt); ok && fs.Cond != nil && nodeCallsMethod(fs.Cond, "isBlockedLocked") {
			return fs.Body
		}
	}
	return nil
}

func endedBlockedDialReturns(dialFn *ast.FuncDecl) bool {
	for _, stmt := range dialFn.Body.List {
		if ifs, ok := stmt.(*ast.IfStmt); ok && matchesNode(ifs.Cond, "pd.ended()") {
			return terminates(ifs.Body)
		}
	}
	return false
}

// dialOfferLoop returns the body of the dialTCP loop that waits for Accept.
func dialOfferLoop(dialFn *ast.FuncDecl) *ast.BlockStmt {
	for _, stmt := range dialFn.Body.List {
		if fs, ok := stmt.(*ast.ForStmt); ok && fs.Cond != nil && matchesNode(fs.Cond, "!pd.claimed && !pd.ended()") {
			return fs.Body
		}
	}
	return nil
}

// acceptLoop returns the body of the acceptFromNet loop, which must take Net.mu
// first and release it before it waits.
func acceptLoop(netFile *ast.File) *ast.BlockStmt {
	loop := findFirstForLoop(findMethod(netFile, "StreamListener", "acceptFromNet"))
	if loop == nil || !hasStmts(loop.Body,
		"n.mu.Lock()",
		"if n.closed || l.isClosed() {\n\tn.mu.Unlock()\n\treturn nil, net.ErrClosed\n}",
		"n.mu.Unlock()") {
		return nil
	}
	return loop.Body
}

func acceptPendingLoop(netFile *ast.File) *ast.BlockStmt {
	loop := acceptLoop(netFile)
	if loop == nil {
		return nil
	}
	for _, stmt := range loop.List {
		if rs, ok := stmt.(*ast.RangeStmt); ok && isRecvFieldExpr(rs.X, "l", "pending") {
			return rs.Body
		}
	}
	return nil
}

// acceptClaimBlock returns the block that claims a queued dial, which must run
// only while both directions of the path are open.
func acceptClaimBlock(netFile *ast.File) *ast.BlockStmt {
	pending := acceptPendingLoop(netFile)
	if pending == nil {
		return nil
	}
	for _, stmt := range pending.List {
		if ifs, ok := stmt.(*ast.IfStmt); ok &&
			matchesNode(ifs.Cond, "!n.isBlockedLocked(pd.cliAP, pd.srvAP) && !n.isBlockedLocked(pd.srvAP, pd.cliAP)") {
			return ifs.Body
		}
	}
	return nil
}

// loopWaitsOn reports whether body reads the snapshots under Net.mu and then
// waits on the channel wake in a select.
func loopWaitsOn(body *ast.BlockStmt, wake string, snapshots ...string) bool {
	if !hasStmts(body, append(snapshots, "n.mu.Unlock()")...) {
		return false
	}
	for _, stmt := range body.List {
		sel, ok := stmt.(*ast.SelectStmt)
		if !ok {
			continue
		}
		for _, arm := range sel.Body.List {
			if cc, ok := arm.(*ast.CommClause); ok && isRecvIdentStmt(cc.Comm, wake) {
				return true
			}
		}
	}
	return false
}

// dialSyncLoop returns the body of the loop that applies the rules to a queue.
func dialSyncLoop(netFile *ast.File) *ast.BlockStmt {
	fn := findMethod(netFile, "Net", "syncPendingDialsLocked")
	if fn == nil {
		return nil
	}
	for _, stmt := range fn.Body.List {
		if rs, ok := stmt.(*ast.RangeStmt); ok && matchesNode(rs.X, "dials") {
			return rs.Body
		}
	}
	return nil
}

func checkBlockWakesPendingDial(netFile *ast.File) bool {
	dial := findMethod(netFile, "Net", "dialTCP")
	return dial != nil &&
		methodHasStmts(netFile, "Net", "syncActiveStreamsLocked",
			"for _, ln := range n.tcpListeners {\n\tn.syncPendingDialsLocked(ln.pending)\n}") &&
		hasStmts(dialSyncLoop(netFile),
			"part := n.isPartitionedLocked(pd.cliAP, pd.srvAP) || n.isPartitionedLocked(pd.srvAP, pd.cliAP)",
			"held := n.isHeldLocked(pd.cliAP, pd.srvAP) || n.isHeldLocked(pd.srvAP, pd.cliAP)",
			"if (part || held) && !pd.blocked {\n\tnotifyChan(&pd.blockWake)\n}",
			"pd.blocked = part || held") &&
		loopWaitsOn(dialOfferLoop(dial), "blockWake", "blockWake, partWake := pd.blockWake, n.partWake")
}

func checkQueuedDialWakesAccept(netFile *ast.File) bool {
	return methodHasStmts(netFile, "Net", "dialTCP",
		"ln.pending = append(ln.pending, pd)", "notifyChan(&ln.acceptWake)") &&
		loopWaitsOn(acceptLoop(netFile), "acceptWake", "acceptWake := l.acceptWake")
}

func checkAcceptSkipsEndedDials(netFile *ast.File) bool {
	pending := acceptPendingLoop(netFile)
	return pending != nil && len(pending.List) > 0 &&
		matchesNode(pending.List[0], "if pd.ended() {\n\tcontinue\n}") &&
		methodHasStmts(netFile, "pendingTCPDial", "ended",
			"return d.closeErr != nil || chanClosed(d.ctxDone) || d.blocked && chanClosed(d.blockedDone)") &&
		hasStmts(dialSyncLoop(netFile), "if pd.ended() {\n\tcontinue\n}")
}

// checkRulesReachOrphanedDials matches the queue of Net that keeps a blocked
// dial after its listener closed, until a rule opens the path or Net closes.
func checkRulesReachOrphanedDials(netFile *ast.File) bool {
	dial := findMethod(netFile, "Net", "dialTCP")
	if dial == nil || !checkDialOfferSelect(dialOfferLoop(dial)) ||
		!methodHasStmts(netFile, "Net", "dialTCP",
			"ln.pending.removeLocked(pd)", "n.refusedDials.removeLocked(pd)") ||
		!checkNetCloseClosesRefusedDials(netFile) {
		return false
	}
	return methodHasStmts(netFile, "Net", "unregisterListenerLocked",
		"n.refusedDials = append(n.refusedDials, ln.pending.refuseLocked()...)", "ln.pending = nil") &&
		methodHasStmts(netFile, "Net", "syncActiveStreamsLocked",
			"n.syncPendingDialsLocked(n.refusedDials)", "n.refusedDials = n.refusedDials.refuseLocked()")
}

func checkDialOfferSelect(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	for _, stmt := range body.List {
		sel, ok := stmt.(*ast.SelectStmt)
		if !ok || sel.Body == nil {
			continue
		}
		want := map[string]bool{
			"<-pd.accepted": false,
			"<-blockWake":   false,
			"<-partWake":    false,
			"<-lnClosed":    false,
			"<-n.closedCh":  false,
			"<-ctxDone":     false,
			"<-shareDone":   false,
		}
		for _, arm := range sel.Body.List {
			cc, ok := arm.(*ast.CommClause)
			if !ok || cc.Comm == nil {
				return false
			}
			for key := range want {
				if matchesNode(cc.Comm, key) {
					want[key] = true
				}
			}
		}
		for _, found := range want {
			if !found {
				return false
			}
		}
		return true
	}
	return false
}

func checkNetCloseClosesRefusedDials(netFile *ast.File) bool {
	lockedRegion, _, _ := netCloseLockedRegion(findMethod(netFile, "Net", "Close"))
	if lockedRegion == nil {
		return false
	}
	for _, stmt := range lockedRegion.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if ok && matchesNode(ifs.Cond, "!n.closed") {
			return hasStmts(ifs.Body,
				"n.refusedDials.closeLocked(net.ErrClosed)",
				"close(n.closedCh)")
		}
	}
	return false
}

// checkContextsOutsideNetMu reports whether net.go leaves every caller Context
// alone while a mutex is held, because a Context can call back into Net. Only
// Net may store a Context, its own closeCtx, since other goroutines reach the
// remaining structs under the lock.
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
			w := netMuWalk{names: names}
			w.block(fn.Body, 0)
			ok = ok && !w.used
		}
	}
	return ok
}

func contextNames(fields *ast.FieldList) []string {
	var names []string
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

// netMuWalk follows mu.Lock/Unlock depth through the statements of one function
// and records whether any of names appears while a lock may be held.
type netMuWalk struct {
	names []string
	used  bool
}

func (w *netMuWalk) note(node ast.Node, held int) {
	if held > 0 && usesNames(node, w.names...) {
		w.used = true
	}
}

func (w *netMuWalk) block(b *ast.BlockStmt, held int) int {
	return w.stmts(b.List, held)
}

func (w *netMuWalk) stmts(list []ast.Stmt, held int) int {
	for _, stmt := range list {
		held = w.stmt(stmt, held)
	}
	return held
}

// stmt returns the upper-bound lock depth that may be held after s.
func (w *netMuWalk) stmt(s ast.Stmt, held int) int {
	switch s := s.(type) {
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
		return w.clauses(s.Body, held, false)
	case *ast.SwitchStmt:
		if s.Tag != nil {
			w.note(s.Tag, held)
		}
		return w.clauses(s.Body, held, true)
	default:
		w.note(s, held)
		return held
	}
}

func (w *netMuWalk) clauses(body *ast.BlockStmt, held int, canSkip bool) int {
	after := 0
	if canSkip {
		after = held
	}
	for _, clause := range body.List {
		var list []ast.Stmt
		switch c := clause.(type) {
		case *ast.CommClause:
			if c.Comm != nil {
				w.note(c.Comm, held)
			}
			list = c.Body
		case *ast.CaseClause:
			for _, expr := range c.List {
				w.note(expr, held)
			}
			list = c.Body
		}
		end := w.stmts(list, held)
		if !terminates(&ast.BlockStmt{List: list}) {
			after = max(after, end)
		}
	}
	return after
}

func terminates(b *ast.BlockStmt) bool {
	if len(b.List) == 0 {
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

func checkStreamTeardownRegistry(pipeFile, netFile *ast.File) bool {
	trackerFn := findFunc(pipeFile, "newPairCloseTracker")
	if trackerFn == nil || trackerFn.Body == nil || !blockCallsSelectorIntArg(trackerFn.Body, "rem", "Store", 4) {
		return false
	}
	for _, method := range []string{"closeRead", "closeWrite", "resetReadLocked", "resetWriteLocked"} {
		fn := findMethod(pipeFile, "pipeHalf", method)
		if fn == nil || fn.Body == nil || !nodeCallsSelector(fn.Body, "tracker", "dec") {
			return false
		}
	}

	rmFn := findMethod(netFile, "Net", "removeStream")
	if rmFn == nil || rmFn.Body == nil ||
		!callsDeleteOnFieldUnderMu(rmFn.Body, "streams") ||
		!callsDeleteOnFieldUnderMu(rmFn.Body, "tcpClientPorts") {
		return false
	}

	netCloseFn := findMethod(netFile, "Net", "Close")
	if netCloseFn == nil || netCloseFn.Body == nil ||
		!callsClearOnFieldUnderMu(netCloseFn.Body, "streams") ||
		!callsClearOnFieldUnderMu(netCloseFn.Body, "tcpClientPorts") {
		return false
	}

	dialFn := findMethod(netFile, "Net", "dialTCP")
	return dialFn != nil && dialFn.Body != nil && blockCallsMethod(dialFn.Body, "removeStream")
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

func assignsPairFromFields(stmt ast.Stmt, lhsA, lhsB, fieldA, fieldB string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 2 || len(as.Rhs) != 2 {
		return false
	}
	id0, ok0 := as.Lhs[0].(*ast.Ident)
	id1, ok1 := as.Lhs[1].(*ast.Ident)
	sel0, ok2 := as.Rhs[0].(*ast.SelectorExpr)
	sel1, ok3 := as.Rhs[1].(*ast.SelectorExpr)
	if !ok0 || !ok1 || !ok2 || !ok3 || id0.Name != lhsA || id1.Name != lhsB {
		return false
	}
	return (sel0.Sel.Name == fieldA && sel1.Sel.Name == fieldB) ||
		(sel0.Sel.Name == fieldB && sel1.Sel.Name == fieldA)
}

func isOrderGreaterCond(cond ast.Expr, firstIdent, secondIdent string) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	lSel, okL := bin.X.(*ast.SelectorExpr)
	rSel, okR := bin.Y.(*ast.SelectorExpr)
	if !okL || !okR || lSel.Sel.Name != "order" || rSel.Sel.Name != "order" {
		return false
	}
	lID, okLI := lSel.X.(*ast.Ident)
	rID, okRI := rSel.X.(*ast.Ident)
	if !okLI || !okRI {
		return false
	}
	switch bin.Op {
	case token.GTR:
		return lID.Name == firstIdent && rID.Name == secondIdent
	case token.LSS:
		return lID.Name == secondIdent && rID.Name == firstIdent
	default:
		return false
	}
}

func blockSwapsIdents(b *ast.BlockStmt, a, c string) bool {
	if b == nil {
		return false
	}
	for _, stmt := range b.List {
		as, ok := stmt.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 2 || len(as.Rhs) != 2 {
			continue
		}
		l0, ok0 := as.Lhs[0].(*ast.Ident)
		l1, ok1 := as.Lhs[1].(*ast.Ident)
		r0, ok2 := as.Rhs[0].(*ast.Ident)
		r1, ok3 := as.Rhs[1].(*ast.Ident)
		if !ok0 || !ok1 || !ok2 || !ok3 {
			continue
		}
		if (l0.Name == a && l1.Name == c && r0.Name == c && r1.Name == a) ||
			(l0.Name == c && l1.Name == a && r0.Name == a && r1.Name == c) {
			return true
		}
	}
	return false
}

func isChainedCallStmt(stmt ast.Stmt, baseIdent, field, method string) bool {
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != method {
		return false
	}
	inner, ok := sel.X.(*ast.SelectorExpr)
	if !ok || inner.Sel.Name != field {
		return false
	}
	id, ok := inner.X.(*ast.Ident)
	return ok && id.Name == baseIdent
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
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "notifyChan" {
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

func blockCallsSelectorBoolArg(b *ast.BlockStmt, field, method string, want bool) bool {
	wantStr := "false"
	if want {
		wantStr = "true"
	}
	found := false
	ast.Inspect(b, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !isSelectorCall(call, field, method) {
			return true
		}
		if id, ok := call.Args[0].(*ast.Ident); ok && id.Name == wantStr {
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

func callsMethodUnderMu(b *ast.BlockStmt, method string) bool {
	lockIdx := -1
	unlockIdx := -1
	callIdx := -1
	for i, stmt := range b.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
		}
		if lockIdx >= 0 && callIdx < 0 && stmtCallsMethod(stmt, method) {
			callIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
	}
	return lockIdx >= 0 && callIdx > lockIdx && unlockIdx > callIdx
}

func callsDeleteOnFieldUnderMu(b *ast.BlockStmt, field string) bool {
	lockIdx := -1
	unlockIdx := -1
	delIdx := -1
	for i, stmt := range b.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && stmtCallsBuiltinOnField(stmt, "delete", field) {
			delIdx = i
		}
	}
	return lockIdx >= 0 && delIdx > lockIdx && unlockIdx > delIdx
}

func callsClearOnFieldUnderMu(b *ast.BlockStmt, field string) bool {
	lockIdx := -1
	unlockIdx := -1
	clrIdx := -1
	for i, stmt := range b.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && stmtCallsBuiltinOnField(stmt, "clear", field) {
			clrIdx = i
		}
	}
	return lockIdx >= 0 && clrIdx > lockIdx && unlockIdx > clrIdx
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

func checkSchedulerFlushesBeforeLazyStart(netFile *ast.File) bool {
	writeToFn := findMethod(netFile, "PacketEndpoint", "writeTo")
	flushFn := findMethod(netFile, "Net", "flushDueLocked")
	if writeToFn == nil || writeToFn.Body == nil || blockHasDeferUnlock(writeToFn.Body) {
		return false
	}
	if flushFn == nil || flushFn.Body == nil || !nodeCallsSelector(flushFn.Body, "heap", "Pop") || !blockCallsMethod(flushFn.Body, "deliverLocked") {
		return false
	}

	lockIdx := -1
	firstPushIdx := -1
	lastPushIdx := -1
	flushIdx := -1
	lazyIfIdx := -1
	unlockIdx := -1

	for i, stmt := range writeToFn.Body.List {
		if stmtHasHeapPushField(stmt, "inflight") {
			if firstPushIdx < 0 {
				firstPushIdx = i
			}
			lastPushIdx = i
		}
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
			continue
		}
		if lockIdx >= 0 && flushIdx < 0 && isTopLevelMethodCall(stmt, "flushDueLocked") {
			flushIdx = i
			continue
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && lazyIfIdx < 0 && isLenFieldGreaterZero(ifs.Cond, "inflight") {
			if checkLazySchedulerStartOnly(ifs.Body) {
				lazyIfIdx = i
			}
			continue
		}
		if lazyIfIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
	}

	return lockIdx >= 0 &&
		firstPushIdx > lockIdx &&
		lastPushIdx >= firstPushIdx &&
		flushIdx > lastPushIdx &&
		lazyIfIdx > flushIdx &&
		unlockIdx > lazyIfIdx
}

func checkReleasedFlushBeforeLazyStart(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	pushIdx := -1
	flushIdx := -1
	lazyIfIdx := -1
	for i, stmt := range fn.Body.List {
		if stmtHasHeapPushField(stmt, "inflight") {
			pushIdx = i
		}
		if pushIdx >= 0 && flushIdx < 0 && isTopLevelMethodCall(stmt, "flushDueLocked") {
			flushIdx = i
			continue
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && flushIdx >= 0 && lazyIfIdx < 0 && isLenFieldGreaterZero(ifs.Cond, "inflight") {
			if checkLazySchedulerStartOnly(ifs.Body) {
				lazyIfIdx = i
			}
		}
	}
	return pushIdx >= 0 && flushIdx > pushIdx && lazyIfIdx > flushIdx
}

func checkLazySchedulerStartOnly(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	for _, stmt := range b.List {
		innerIf, ok := stmt.(*ast.IfStmt)
		if !ok || !isNegatedFieldExpr(innerIf.Cond, "schedStarted") || innerIf.Body == nil {
			continue
		}
		startedIdx := -1
		wgAddIdx := -1
		goIdx := -1
		for i, s := range innerIf.Body.List {
			if startedIdx < 0 && stmtAssignsFieldBool(s, "schedStarted", true) {
				startedIdx = i
			}
			if wgAddIdx < 0 && stmtCallsSelectorIntArg(s, "wg", "Add", 1) {
				wgAddIdx = i
			}
			if goIdx < 0 && isGoMethodStmt(s, "runScheduler") {
				goIdx = i
			}
		}
		return startedIdx >= 0 && wgAddIdx >= 0 && goIdx > wgAddIdx
	}
	return false
}

func checkSchedulerWakesOnEmptyOrEarlierHead(netFile *ast.File) bool {
	writeToFn := findMethod(netFile, "PacketEndpoint", "writeTo")
	if writeToFn == nil || writeToFn.Body == nil || blockHasDeferUnlock(writeToFn.Body) {
		return false
	}
	lockIdx := -1
	hadHeadIdx := -1
	prevHeadIfIdx := -1
	firstPushIdx := -1
	lastPushIdx := -1
	wakeIfIdx := -1
	unlockIdx := -1

	for i, stmt := range writeToFn.Body.List {
		if stmtHasHeapPushField(stmt, "inflight") {
			if firstPushIdx < 0 {
				firstPushIdx = i
			}
			lastPushIdx = i
		}
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
			continue
		}
		if lockIdx >= 0 && hadHeadIdx < 0 && assignsIdentLenFieldGreaterZero(stmt, "hadHead", "inflight") {
			hadHeadIdx = i
			continue
		}
		if hadHeadIdx >= 0 && prevHeadIfIdx < 0 && isPrevHeadCaptureIf(stmt) {
			prevHeadIfIdx = i
			continue
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && prevHeadIfIdx >= 0 && wakeIfIdx < 0 && isLenFieldGreaterZero(ifs.Cond, "inflight") {
			if checkLazySchedulerWakeOnly(ifs.Body) {
				wakeIfIdx = i
			}
			continue
		}
		if wakeIfIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
	}

	return lockIdx >= 0 &&
		hadHeadIdx > lockIdx &&
		prevHeadIfIdx > hadHeadIdx &&
		firstPushIdx > prevHeadIfIdx &&
		lastPushIdx >= firstPushIdx &&
		wakeIfIdx > lastPushIdx &&
		unlockIdx > wakeIfIdx
}

func checkReleasedWakesOnEmptyOrEarlierHead(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	hadHeadIdx := -1
	prevHeadIfIdx := -1
	pushIdx := -1
	wakeIfIdx := -1
	for i, stmt := range fn.Body.List {
		if hadHeadIdx < 0 && assignsIdentLenFieldGreaterZero(stmt, "hadHead", "inflight") {
			hadHeadIdx = i
			continue
		}
		if hadHeadIdx >= 0 && prevHeadIfIdx < 0 && isPrevHeadCaptureIf(stmt) {
			prevHeadIfIdx = i
			continue
		}
		if stmtHasHeapPushField(stmt, "inflight") {
			pushIdx = i
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && pushIdx >= 0 && wakeIfIdx < 0 && isLenFieldGreaterZero(ifs.Cond, "inflight") {
			if checkLazySchedulerWakeOnly(ifs.Body) {
				wakeIfIdx = i
			}
		}
	}
	return hadHeadIdx >= 0 && prevHeadIfIdx > hadHeadIdx && pushIdx > prevHeadIfIdx && wakeIfIdx > pushIdx
}

func checkLazySchedulerWakeOnly(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	for _, stmt := range b.List {
		innerIf, ok := stmt.(*ast.IfStmt)
		if !ok || !isNegatedFieldExpr(innerIf.Cond, "schedStarted") {
			continue
		}
		elseIf, ok := innerIf.Else.(*ast.IfStmt)
		if !ok || elseIf.Body == nil || !isNotHadHeadOrDeliverAtBefore(elseIf.Cond) {
			return false
		}
		return blockNotifiesChanField(elseIf.Body, "schedWake")
	}
	return false
}

func checkDelivery(netFile *ast.File) (queueCap, readable, skipsClosed bool) {
	fn := findMethod(netFile, "Net", "deliverLocked")
	if fn == nil || fn.Body == nil {
		return false, false, false
	}
	closedIfIdx := -1
	capIfIdx := -1
	appendIdx := -1
	notifyIdx := -1
	for i, stmt := range fn.Body.List {
		if ifs, ok := stmt.(*ast.IfStmt); ok {
			if closedIfIdx < 0 && ifs.Else == nil && isNotOkOrDstClosed(ifs.Cond) && blockHasReturn(ifs.Body) {
				closedIfIdx = i
				continue
			}
			if closedIfIdx >= 0 && capIfIdx < 0 && ifs.Else == nil && isLenFieldGeqIdent(ifs.Cond, "queue", "qCap") && blockHasReturn(ifs.Body) {
				capIfIdx = i
				continue
			}
		}
		if appendIdx < 0 && stmtAppendsField(stmt, "queue") {
			appendIdx = i
		}
		if appendIdx >= 0 && notifyIdx < 0 && stmtNotifiesChanField(stmt, "readable") {
			notifyIdx = i
		}
	}
	return capIfIdx >= 0 && appendIdx > capIfIdx, appendIdx >= 0 && notifyIdx > appendIdx, closedIfIdx >= 0 && appendIdx > closedIfIdx
}

func checkSchedulerSelectsWithoutDefaultSpin(netFile *ast.File) bool {
	return checkSchedulerLoopShape(netFile, false)
}

func checkSchedulerSelectsCloseExit(netFile *ast.File) bool {
	return checkSchedulerLoopShape(netFile, true)
}

func checkSchedulerLoopShape(netFile *ast.File, checkCloseExit bool) bool {
	fn := findMethod(netFile, "Net", "runScheduler")
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	deferDoneIdx := -1
	forIdx := -1
	var loop *ast.ForStmt
	for i, stmt := range fn.Body.List {
		if deferDoneIdx < 0 && isDeferSelectorCall(stmt, "wg", "Done") {
			deferDoneIdx = i
		}
		if fs, ok := stmt.(*ast.ForStmt); ok && forIdx < 0 {
			forIdx = i
			loop = fs
		}
	}
	if loop == nil || loop.Body == nil {
		return false
	}
	if checkCloseExit && (deferDoneIdx < 0 || forIdx <= deferDoneIdx) {
		return false
	}

	lockIdx := -1
	closedIfIdx := -1
	flushIdx := -1
	emptyIfIdx := -1
	wakeSnapIdx := -1
	closeSnapIdx := -1
	unlockIdx := -1
	timerIdx := -1
	selectIdx := -1

	for i, stmt := range loop.Body.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
			continue
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && lockIdx >= 0 && closedIfIdx < 0 {
			if isFieldSelectorExpr(ifs.Cond, "closed") && blockUnlocksMuAndReturns(ifs.Body) {
				closedIfIdx = i
			}
			continue
		}
		if lockIdx >= 0 && flushIdx < 0 && isTopLevelMethodCall(stmt, "flushDueLocked") {
			flushIdx = i
			continue
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && flushIdx >= 0 && emptyIfIdx < 0 && isLenFieldEqZero(ifs.Cond, "inflight") {
			if checkIdleSchedulerBranch(ifs.Body, checkCloseExit) {
				emptyIfIdx = i
			}
			continue
		}
		if emptyIfIdx >= 0 {
			if wakeSnapIdx < 0 && assignsIdentFromField(stmt, "wake", "schedWake") {
				wakeSnapIdx = i
			}
			if closeSnapIdx < 0 && assignsIdentFromField(stmt, "closedCh", "closedCh") {
				closeSnapIdx = i
			}
			if unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
				unlockIdx = i
			}
			if timerIdx < 0 && assignsIdentPkgCall(stmt, "timer", "time", "NewTimer") {
				timerIdx = i
			}
			if sel, ok := stmt.(*ast.SelectStmt); ok && selectIdx < 0 {
				if checkTimerSchedulerSelect(sel, checkCloseExit) {
					selectIdx = i
				}
			}
		}
	}

	if checkCloseExit && (closedIfIdx <= lockIdx || flushIdx <= closedIfIdx || closeSnapIdx <= emptyIfIdx || unlockIdx <= closeSnapIdx) {
		return false
	}
	return lockIdx >= 0 &&
		flushIdx > lockIdx &&
		emptyIfIdx > flushIdx &&
		wakeSnapIdx > emptyIfIdx &&
		unlockIdx > wakeSnapIdx &&
		timerIdx > emptyIfIdx &&
		selectIdx > unlockIdx &&
		selectIdx > timerIdx
}

func checkIdleSchedulerBranch(b *ast.BlockStmt, checkCloseExit bool) bool {
	if b == nil {
		return false
	}
	wakeIdx := -1
	closeIdx := -1
	unlockIdx := -1
	selectIdx := -1
	for i, stmt := range b.List {
		if wakeIdx < 0 && assignsIdentFromField(stmt, "wake", "schedWake") {
			wakeIdx = i
		}
		if closeIdx < 0 && assignsIdentFromField(stmt, "closedCh", "closedCh") {
			closeIdx = i
		}
		if unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
		if sel, ok := stmt.(*ast.SelectStmt); ok && selectIdx < 0 {
			if checkIdleSchedulerSelect(sel, checkCloseExit) {
				selectIdx = i
			}
		}
	}
	if checkCloseExit && (closeIdx < 0 || unlockIdx <= closeIdx) {
		return false
	}
	return wakeIdx >= 0 && unlockIdx > wakeIdx && selectIdx > unlockIdx
}

func checkIdleSchedulerSelect(sel *ast.SelectStmt, checkCloseExit bool) bool {
	if sel == nil || sel.Body == nil || len(sel.Body.List) == 0 {
		return false
	}
	hasWake := false
	hasCloseReturn := false
	for _, s := range sel.Body.List {
		cc, ok := s.(*ast.CommClause)
		if !ok {
			return false
		}
		if !checkCloseExit && cc.Comm == nil {
			return false
		}
		if cc.Comm != nil && isRecvIdentStmt(cc.Comm, "wake") {
			hasWake = true
		}
		if cc.Comm != nil && isRecvIdentStmt(cc.Comm, "closedCh") && stmtSliceHasReturn(cc.Body) {
			hasCloseReturn = true
		}
	}
	if checkCloseExit {
		return hasCloseReturn
	}
	return hasWake
}

func checkTimerSchedulerSelect(sel *ast.SelectStmt, checkCloseExit bool) bool {
	if sel == nil || sel.Body == nil || len(sel.Body.List) == 0 {
		return false
	}
	hasTimer := false
	hasWakeStop := false
	hasCloseStopReturn := false
	for _, s := range sel.Body.List {
		cc, ok := s.(*ast.CommClause)
		if !ok {
			return false
		}
		if !checkCloseExit && cc.Comm == nil {
			return false
		}
		if cc.Comm != nil && isRecvSelectorStmt(cc.Comm, "timer", "C") {
			hasTimer = true
		}
		if cc.Comm != nil && isRecvIdentStmt(cc.Comm, "wake") && stmtSliceCallsSelector(cc.Body, "timer", "Stop") {
			hasWakeStop = true
		}
		if cc.Comm != nil && isRecvIdentStmt(cc.Comm, "closedCh") && stmtSliceCallsStopBeforeReturn(cc.Body, "timer") {
			hasCloseStopReturn = true
		}
	}
	if checkCloseExit {
		return hasCloseStopReturn
	}
	return hasTimer && hasWakeStop
}

func netCloseLockedRegion(closeFn *ast.FuncDecl) (*ast.BlockStmt, int, int) {
	if closeFn == nil || closeFn.Body == nil || blockHasDeferUnlock(closeFn.Body) {
		return nil, -1, -1
	}
	lockIdx := -1
	unlockIdx := -1
	for i, stmt := range closeFn.Body.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
			continue
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
			break
		}
	}
	if lockIdx < 0 || unlockIdx <= lockIdx {
		return nil, -1, -1
	}
	return &ast.BlockStmt{List: closeFn.Body.List[lockIdx+1 : unlockIdx]}, lockIdx, unlockIdx
}

func checkNetCloseAndSchedulerExitCleanly(netFile *ast.File) bool {
	if !checkSchedulerSelectsCloseExit(netFile) {
		return false
	}
	closeFn := findMethod(netFile, "Net", "Close")
	lockedRegion, _, unlockIdx := netCloseLockedRegion(closeFn)
	if lockedRegion == nil {
		return false
	}

	wgWaitIdx := -1
	for i := unlockIdx + 1; i < len(closeFn.Body.List); i++ {
		if isTopLevelSelectorCall(closeFn.Body.List[i], "wg", "Wait") {
			wgWaitIdx = i
		}
	}
	if wgWaitIdx <= unlockIdx {
		return false
	}
	for i := 0; i <= unlockIdx; i++ {
		if nodeCallsSelector(closeFn.Body.List[i], "wg", "Wait") {
			return false
		}
	}

	return blockAssignsFieldBool(lockedRegion, "closed", true) &&
		blockClosesChanField(lockedRegion, "closedCh")
}

func checkPacketReadFromSnapshotsAndFlushes(netFile *ast.File) bool {
	readFromFn := findMethod(netFile, "PacketEndpoint", "ReadFrom")
	tryReadFn := findMethod(netFile, "PacketEndpoint", "TryReadFrom")
	setDlFn := findMethod(netFile, "PacketEndpoint", "SetDeadline")
	setReadDlFn := findMethod(netFile, "PacketEndpoint", "SetReadDeadline")
	epCloseFn := findMethod(netFile, "PacketEndpoint", "Close")
	epCloseLockedFn := findMethod(netFile, "PacketEndpoint", "closeLocked")
	netCloseFn := findMethod(netFile, "Net", "Close")
	if readFromFn == nil || readFromFn.Body == nil || blockHasDeferUnlock(readFromFn.Body) {
		return false
	}
	if tryReadFn == nil || tryReadFn.Body == nil || !callsMethodUnderMu(tryReadFn.Body, "flushDueLocked") {
		return false
	}
	if !checkSetReadDeadlineNotifiesUnderMu(setDlFn) || !checkSetReadDeadlineNotifiesUnderMu(setReadDlFn) {
		return false
	}
	if epCloseFn == nil || epCloseFn.Body == nil || blockHasDeferUnlock(epCloseFn.Body) || !callsMethodUnderMu(epCloseFn.Body, "closeLocked") {
		return false
	}
	if epCloseLockedFn == nil || epCloseLockedFn.Body == nil ||
		!blockAssignsFieldBool(epCloseLockedFn.Body, "closed", true) ||
		!blockAssignsFieldIdent(epCloseLockedFn.Body, "queue", "nil") ||
		!blockClosesChanField(epCloseLockedFn.Body, "closedCh") ||
		!stmtCallsBuiltinOnField(epCloseLockedFn.Body, "delete", "udpEndpoints") {
		return false
	}
	netLocked, _, _ := netCloseLockedRegion(netCloseFn)
	if netLocked == nil ||
		!blockAssignsFieldIdent(netLocked, "inflight", "nil") ||
		!blockAssignsFieldIdent(netLocked, "held", "nil") ||
		!nodeMentionsSelector(netLocked, "udpEndpoints") ||
		!blockCallsMethod(netLocked, "closeLocked") {
		return false
	}

	loop := findFirstForLoop(readFromFn)
	if loop == nil || loop.Body == nil || blockHasDeferUnlock(loop.Body) {
		return false
	}

	lockIdx := -1
	closedIfIdx := -1
	dlIfIdx := -1
	flushIdx := -1
	queueIfIdx := -1
	snapDlIdx := -1
	snapReadableIdx := -1
	snapWakeIdx := -1
	snapClosedIdx := -1
	snapNetClosedIdx := -1
	unlockIdx := -1
	waitIdx := -1
	var waitCall *ast.CallExpr

	for i, stmt := range loop.Body.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
			continue
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && lockIdx >= 0 {
			if closedIfIdx < 0 && isOrOfClosedFields(ifs.Cond) && blockUnlocksMuAndReturns(ifs.Body) {
				closedIfIdx = i
				continue
			}
			if closedIfIdx >= 0 && dlIfIdx < 0 && exprMentionsSelector(ifs.Cond, "readDeadline") && blockUnlocksMuAndReturns(ifs.Body) {
				dlIfIdx = i
				continue
			}
			if flushIdx >= 0 && queueIfIdx < 0 && isLenFieldGreaterZero(ifs.Cond, "queue") && blockUnlocksMuAndReturns(ifs.Body) {
				queueIfIdx = i
				continue
			}
		}
		if dlIfIdx >= 0 && flushIdx < 0 && isTopLevelMethodCall(stmt, "flushDueLocked") {
			flushIdx = i
			continue
		}
		if queueIfIdx >= 0 {
			if snapDlIdx < 0 && assignsIdentFromReceiverField(stmt, "dl", "e", "readDeadline") {
				snapDlIdx = i
			}
			if snapReadableIdx < 0 && assignsIdentFromReceiverField(stmt, "readable", "e", "readable") {
				snapReadableIdx = i
			}
			if snapWakeIdx < 0 && assignsIdentFromReceiverField(stmt, "wake", "e", "readWake") {
				snapWakeIdx = i
			}
			if snapClosedIdx < 0 && assignsIdentFromReceiverField(stmt, "closedCh", "e", "closedCh") {
				snapClosedIdx = i
			}
			if snapNetClosedIdx < 0 && assignsIdentFromReceiverField(stmt, "netClosed", "vn", "closedCh") {
				snapNetClosedIdx = i
			}
			if unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
				unlockIdx = i
			}
			if call := findFuncCallInStmt(stmt, "waitDeadline"); call != nil && waitIdx < 0 {
				waitIdx = i
				waitCall = call
			}
		}
	}

	if lockIdx < 0 || closedIfIdx <= lockIdx || dlIfIdx <= closedIfIdx || flushIdx <= dlIfIdx || queueIfIdx <= flushIdx {
		return false
	}
	for _, sIdx := range []int{snapDlIdx, snapReadableIdx, snapWakeIdx, snapClosedIdx, snapNetClosedIdx} {
		if sIdx <= queueIfIdx || unlockIdx <= sIdx {
			return false
		}
	}
	if waitIdx <= unlockIdx || waitCall == nil || len(waitCall.Args) != 5 {
		return false
	}
	wantArgs := []string{"dl", "closedCh", "netClosed", "readable", "wake"}
	for idx, want := range wantArgs {
		id, ok := waitCall.Args[idx].(*ast.Ident)
		if !ok || id.Name != want {
			return false
		}
	}
	for i := unlockIdx; i < waitIdx; i++ {
		for _, v := range wantArgs {
			if stmtAssignsIdent(loop.Body.List[i], v) {
				return false
			}
		}
	}
	return true
}

func checkSetReadDeadlineNotifiesUnderMu(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Body == nil || blockHasDeferUnlock(fn.Body) {
		return false
	}
	lockIdx := -1
	assignIdx := -1
	notifyIdx := -1
	unlockIdx := -1
	for i, stmt := range fn.Body.List {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
		}
		if lockIdx >= 0 && assignIdx < 0 && stmtAssignsSelectorField(stmt, "readDeadline") {
			assignIdx = i
		}
		if assignIdx >= 0 && notifyIdx < 0 && stmtNotifiesChanField(stmt, "readWake") {
			notifyIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
	}
	return lockIdx >= 0 && assignIdx > lockIdx && notifyIdx > assignIdx && unlockIdx > notifyIdx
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

func isFieldSelectorExpr(e ast.Expr, field string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == field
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

func isLenFieldEqZero(e ast.Expr, field string) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return false
	}
	lit, ok := bin.Y.(*ast.BasicLit)
	return ok && lit.Kind == token.INT && lit.Value == "0" && isLenFieldCall(bin.X, field)
}

func isLenFieldGeqIdent(e ast.Expr, field, ident string) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.GEQ {
		return false
	}
	id, ok := bin.Y.(*ast.Ident)
	return ok && id.Name == ident && isLenFieldCall(bin.X, field)
}

func assignsIdentLenFieldGreaterZero(stmt ast.Stmt, lhsIdent, field string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	id, ok := as.Lhs[0].(*ast.Ident)
	return ok && id.Name == lhsIdent && isLenFieldGreaterZero(as.Rhs[0], field)
}

func isPrevHeadCaptureIf(stmt ast.Stmt) bool {
	ifs, ok := stmt.(*ast.IfStmt)
	if !ok || ifs.Body == nil {
		return false
	}
	condID, ok := ifs.Cond.(*ast.Ident)
	if !ok || condID.Name != "hadHead" {
		return false
	}
	for _, s := range ifs.Body.List {
		as, ok := s.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			continue
		}
		lhs, ok := as.Lhs[0].(*ast.Ident)
		sel, okS := as.Rhs[0].(*ast.SelectorExpr)
		if ok && okS && lhs.Name == "prevHead" && sel.Sel.Name == "deliverAt" {
			return true
		}
	}
	return false
}

func stmtHasHeapPushField(stmt ast.Stmt, field string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 || !isSelectorCall(call, "heap", "Push") {
			return true
		}
		arg := call.Args[0]
		for {
			p, ok := arg.(*ast.ParenExpr)
			if !ok {
				break
			}
			arg = p.X
		}
		if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND && isFieldSelectorExpr(u.X, field) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isNotOkOrDstClosed(e ast.Expr) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.LOR {
		return false
	}
	return (isNegatedIdent(bin.X, "ok") && isRecvFieldExpr(bin.Y, "dst", "closed")) ||
		(isRecvFieldExpr(bin.X, "dst", "closed") && isNegatedIdent(bin.Y, "ok"))
}

func isNotHadHeadOrDeliverAtBefore(e ast.Expr) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.LOR {
		return false
	}
	return (isNegatedIdent(bin.X, "hadHead") && isDeliverAtBeforePrevHead(bin.Y)) ||
		(isDeliverAtBeforePrevHead(bin.X) && isNegatedIdent(bin.Y, "hadHead"))
}

func isDeliverAtBeforePrevHead(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	arg, ok := call.Args[0].(*ast.Ident)
	if !ok || arg.Name != "prevHead" {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Before" {
		return false
	}
	inner, ok := sel.X.(*ast.SelectorExpr)
	return ok && inner.Sel.Name == "deliverAt"
}

func stmtAssignsFieldBool(stmt ast.Stmt, field string, want bool) bool {
	return blockAssignsFieldBool(&ast.BlockStmt{List: []ast.Stmt{stmt}}, field, want)
}

func stmtCallsSelectorIntArg(stmt ast.Stmt, field, method string, want int) bool {
	return blockCallsSelectorIntArg(&ast.BlockStmt{List: []ast.Stmt{stmt}}, field, method, want)
}

func stmtNotifiesChanField(stmt ast.Stmt, field string) bool {
	return blockNotifiesChanField(&ast.BlockStmt{List: []ast.Stmt{stmt}}, field)
}

func stmtAppendsField(stmt ast.Stmt, field string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 || !isFieldSelectorExpr(as.Lhs[0], field) {
		return false
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) < 2 {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && id.Name == "append" && isFieldSelectorExpr(call.Args[0], field)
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

func assignsIdentFromField(stmt ast.Stmt, lhsIdent, field string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	id, ok := as.Lhs[0].(*ast.Ident)
	return ok && id.Name == lhsIdent && isFieldSelectorExpr(as.Rhs[0], field)
}

func assignsIdentFromReceiverField(stmt ast.Stmt, lhsIdent, recvIdent, field string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	id, ok := as.Lhs[0].(*ast.Ident)
	if !ok || id.Name != lhsIdent {
		return false
	}
	sel, ok := as.Rhs[0].(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != field {
		return false
	}
	recv, ok := sel.X.(*ast.Ident)
	return ok && recv.Name == recvIdent
}

func assignsIdentPkgCall(stmt ast.Stmt, lhsIdent, pkgIdent, funcName string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	id, ok := as.Lhs[0].(*ast.Ident)
	if !ok || id.Name != lhsIdent {
		return false
	}
	call, ok := as.Rhs[0].(*ast.CallExpr)
	return ok && isSelectorCall(call, pkgIdent, funcName)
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

func stmtSliceHasReturn(stmts []ast.Stmt) bool {
	for _, s := range stmts {
		if _, ok := s.(*ast.ReturnStmt); ok {
			return true
		}
	}
	return false
}

func stmtSliceCallsSelector(stmts []ast.Stmt, recvIdent, method string) bool {
	for _, s := range stmts {
		if isTopLevelSelectorCall(s, recvIdent, method) {
			return true
		}
	}
	return false
}

func stmtSliceCallsStopBeforeReturn(stmts []ast.Stmt, timerIdent string) bool {
	stopIdx := -1
	retIdx := -1
	for i, s := range stmts {
		if stopIdx < 0 && isTopLevelSelectorCall(s, timerIdent, "Stop") {
			stopIdx = i
		}
		if _, ok := s.(*ast.ReturnStmt); ok && retIdx < 0 {
			retIdx = i
		}
	}
	return stopIdx >= 0 && retIdx > stopIdx
}

func isOrOfClosedFields(e ast.Expr) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.LOR {
		return false
	}
	return (isRecvFieldExpr(bin.X, "e", "closed") && isRecvFieldExpr(bin.Y, "vn", "closed")) ||
		(isRecvFieldExpr(bin.X, "vn", "closed") && isRecvFieldExpr(bin.Y, "e", "closed"))
}

func isRecvFieldExpr(e ast.Expr, recvIdent, field string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != field {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == recvIdent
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

// NetRelease removes the hold rule, forwards the batch exactly once and
// drops the released packets from the buffer. Check those steps independently.
type releaseChecks struct {
	clearsRules, forwards, drains bool
}

func checkReleaseForwarding(fn *ast.FuncDecl) releaseChecks {
	if fn == nil || fn.Body == nil || !callsMethodUnderMu(fn.Body, "scheduleReleasedLocked") {
		return releaseChecks{}
	}
	all := fn.Name.Name == "ReleaseAll"
	var checks releaseChecks
	locked, collected := false, false
	for _, stmt := range fn.Body.List {
		if isTopLevelSelectorCall(stmt, "mu", "Lock") {
			locked = true
			continue
		}
		if !locked {
			continue
		}
		if isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			break
		}
		if stmtCallsMethod(stmt, "scheduleReleasedLocked") {
			checks.forwards = collected && matchesNode(stmt, "released := n.scheduleReleasedLocked(time.Now(), releasing)")
			return checks
		}
		if all {
			switch {
			case matchesNode(stmt, "clear(n.holds)"):
				checks.clearsRules = true
			case stmtAssignsIdent(stmt, "releasing"):
				if !checks.clearsRules {
					return releaseChecks{}
				}
				collected = !checks.drains && assignsIdentFromReceiverField(stmt, "releasing", "n", "held")
			case stmtAssignsSelectorField(stmt, "held"):
				checks.drains = matchesNode(stmt, "n.held = nil")
			}
			continue
		}
		if loop, ok := stmt.(*ast.RangeStmt); ok && isRecvFieldExpr(loop.X, "n", "holds") {
			checks.clearsRules = deletesCoveredHolds(loop)
		}
		if guard, ok := stmt.(*ast.IfStmt); ok && isLenFieldGreaterZero(guard.Cond, "held") {
			if !checks.clearsRules {
				return releaseChecks{}
			}
			collected, checks.drains = checkHeldCompaction(guard.Body)
		} else if stmtAssignsIdent(stmt, "releasing") {
			collected = false
		}
	}
	return releaseChecks{}
}

func deletesCoveredHolds(loop *ast.RangeStmt) bool {
	if loop.Key == nil || !matchesNode(loop.Key, "k") || len(loop.Body.List) != 1 {
		return false
	}
	cond, ok := loop.Body.List[0].(*ast.IfStmt)
	return ok && matchesNode(cond.Cond, "lk.covers(k)") && cond.Else == nil &&
		len(cond.Body.List) == 1 && matchesNode(cond.Body.List[0], "delete(n.holds, k)")
}

func checkHeldCompaction(body *ast.BlockStmt) (forwards, drains bool) {
	// The kept slice aliases n.held. Replacing the slice header is required
	// even if all packets matched and the resulting length is zero.
	if len(body.List) != 4 || !matchesNode(body.List[0], "kept := n.held[:0]") {
		return false, false
	}
	loop, ok := body.List[1].(*ast.RangeStmt)
	if !ok || !isRecvFieldExpr(loop.X, "n", "held") || loop.Value == nil ||
		!matchesNode(loop.Value, "hp") || len(loop.Body.List) != 1 {
		return false, false
	}
	choose, ok := loop.Body.List[0].(*ast.IfStmt)
	if !ok || !matchesNode(choose.Cond, "lk.covers(hp.link) && !n.isHeldLocked(hp.link.from, hp.link.to)") {
		return false, false
	}
	forwards = len(choose.Body.List) == 1 && matchesNode(choose.Body.List[0], "releasing = append(releasing, hp)")
	keep, ok := choose.Else.(*ast.BlockStmt)
	if !ok || len(keep.List) != 1 || !matchesNode(keep.List[0], "kept = append(kept, hp)") ||
		!matchesNode(body.List[2], "clear(n.held[len(kept):])") {
		return forwards, false
	}
	trim, ok := body.List[3].(*ast.IfStmt)
	if !ok || !matchesNode(trim.Cond, "len(kept) == 0") || len(trim.Body.List) != 1 ||
		!matchesNode(trim.Body.List[0], "n.held = nil") {
		return forwards, false
	}
	retain, ok := trim.Else.(*ast.BlockStmt)
	return forwards, ok && len(retain.List) == 1 && matchesNode(retain.List[0], "n.held = kept")
}

func checkHoldReleaseAccounting(netFile *ast.File) bool {
	writeToFn := findMethod(netFile, "PacketEndpoint", "writeTo")
	holdPktFn := findMethod(netFile, "Net", "holdPacketLocked")
	schedRelFn := findMethod(netFile, "Net", "scheduleReleasedLocked")
	healFn := findMethod(netFile, "Net", "Heal")
	healAllFn := findMethod(netFile, "Net", "HealAll")
	if writeToFn == nil || writeToFn.Body == nil ||
		holdPktFn == nil || holdPktFn.Body == nil ||
		schedRelFn == nil || schedRelFn.Body == nil ||
		healFn == nil || healFn.Body == nil ||
		healAllFn == nil || healAllFn.Body == nil {
		return false
	}
	if nodeMentionsSelector(healFn.Body, "holds") || nodeMentionsSelector(healFn.Body, "held") ||
		nodeMentionsSelector(healAllFn.Body, "holds") || nodeMentionsSelector(healAllFn.Body, "held") {
		return false
	}
	if !stmtAppendsFieldBlock(holdPktFn.Body, "held") || !blockIncSelectorField(holdPktFn.Body, "Held") {
		return false
	}

	partIfIdx := -1
	heldIfIdx := -1
	pushIdx := -1
	for i, stmt := range writeToFn.Body.List {
		if ifs, ok := stmt.(*ast.IfStmt); ok {
			if partIfIdx < 0 && nodeCallsMethod(ifs.Cond, "isPartitionedLocked") &&
				blockIncSelectorField(ifs.Body, "Partitioned") && blockUnlocksMuAndReturns(ifs.Body) {
				partIfIdx = i
				continue
			}
			if heldIfIdx < 0 && nodeCallsMethod(ifs.Cond, "isHeldLocked") &&
				blockCallsMethod(ifs.Body, "holdPacketLocked") && blockUnlocksMuAndReturns(ifs.Body) {
				heldIfIdx = i
				continue
			}
		}
		if pushIdx < 0 && stmtHasHeapPushField(stmt, "inflight") {
			pushIdx = i
		}
	}
	if !(partIfIdx >= 0 && heldIfIdx > partIfIdx && pushIdx > heldIfIdx) {
		return false
	}

	for _, stmt := range schedRelFn.Body.List {
		rs, ok := stmt.(*ast.RangeStmt)
		if !ok || rs.Body == nil {
			continue
		}
		relPartOK := false
		relPushOK := false
		for _, ls := range rs.Body.List {
			if ifs, ok := ls.(*ast.IfStmt); ok && ifs.Else == nil && nodeCallsMethod(ifs.Cond, "isPartitionedLocked") {
				if blockHasDirectTopLevelIncFieldAndContinue(ifs.Body, "Partitioned") {
					relPartOK = true
				}
			}
			if relPartOK && stmtHasHeapPushField(ls, "inflight") {
				relPushOK = true
			}
		}
		if relPartOK && relPushOK {
			return true
		}
	}
	return false
}

func stmtAppendsFieldBlock(b *ast.BlockStmt, field string) bool {
	if b == nil {
		return false
	}
	for _, s := range b.List {
		if stmtAppendsField(s, field) {
			return true
		}
	}
	return false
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

func blockHasDirectTopLevelIncFieldAndContinue(b *ast.BlockStmt, field string) bool {
	if b == nil {
		return false
	}
	incIdx := -1
	contIdx := -1
	for i, s := range b.List {
		if inc, ok := s.(*ast.IncDecStmt); ok && inc.Tok == token.INC && isFieldSelectorExpr(inc.X, field) && incIdx < 0 {
			incIdx = i
		}
		if bs, ok := s.(*ast.BranchStmt); ok && bs.Tok == token.CONTINUE && contIdx < 0 {
			contIdx = i
		}
	}
	return incIdx >= 0 && contIdx > incIdx
}

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "wiretest-synchronization: "+format+"\n", args...)
	return 2
}
