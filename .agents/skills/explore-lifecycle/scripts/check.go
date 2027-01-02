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
	{
		Dir:     "wiretest/explore",
		Include: []string{"watchdog.go", "iter.go", "t.go", "explore.go"},
		SHA256:  "92191e1ddd9b85d0eb2b6f93d5ec179d8aa8291751a35d4202357edb82d12f65",
	},
}

type extractedFacts struct {
	// ExploreWatchdog facts
	ArmIncrementsGenAndInFlight               bool
	StopTimerReleasesOnlyOnStop               bool
	CheckGuardsGenActiveFiredIter             bool
	StopWaitsForInFlightZero                  bool
	MarkFinishedAndRecordStallMutEx           bool
	ExecuteChecksStallAfterDone               bool
	GraceTimeoutMarksUnrecoveredWhenCbPending bool
	HostStateChecksRetiredUnderGuardMu        bool
	WatchdogMuIsLeafLock                      bool

	// ExploreUnwind facts
	ScenarioPanicCapturedBeforeCleanups     bool
	BareGoexitCheckedWhenNotFailedOrSkipped bool
	ContractPanicStoredBeforePanic          bool
	CollectIterResultFailureBeatsSkip       bool
	RunCleanupsResumesOnPanicOrGoexit       bool
}

func (f extractedFacts) renderTLA() string {
	b := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	return fmt.Sprintf(`---- MODULE CodeFacts ----
ArmIncrementsGenAndInFlight == %s
StopTimerReleasesOnlyOnStop == %s
CheckGuardsGenActiveFiredIter == %s
StopWaitsForInFlightZero == %s
MarkFinishedAndRecordStallMutEx == %s
ExecuteChecksStallAfterDone == %s
GraceTimeoutMarksUnrecoveredWhenCbPending == %s
HostStateChecksRetiredUnderGuardMu == %s
WatchdogMuIsLeafLock == %s
ScenarioPanicCapturedBeforeCleanups == %s
BareGoexitCheckedWhenNotFailedOrSkipped == %s
ContractPanicStoredBeforePanic == %s
CollectIterResultFailureBeatsSkip == %s
RunCleanupsResumesOnPanicOrGoexit == %s
====
`,
		b(f.ArmIncrementsGenAndInFlight),
		b(f.StopTimerReleasesOnlyOnStop),
		b(f.CheckGuardsGenActiveFiredIter),
		b(f.StopWaitsForInFlightZero),
		b(f.MarkFinishedAndRecordStallMutEx),
		b(f.ExecuteChecksStallAfterDone),
		b(f.GraceTimeoutMarksUnrecoveredWhenCbPending),
		b(f.HostStateChecksRetiredUnderGuardMu),
		b(f.WatchdogMuIsLeafLock),
		b(f.ScenarioPanicCapturedBeforeCleanups),
		b(f.BareGoexitCheckedWhenNotFailedOrSkipped),
		b(f.ContractPanicStoredBeforePanic),
		b(f.CollectIterResultFailureBeatsSkip),
		b(f.RunCleanupsResumesOnPanicOrGoexit),
	)
}

func main() {
	os.Exit(run())
}

func run() int {
	thorough := flag.Bool("thorough", false, "run thorough model bounds instead of fast default checks")
	strictDrift := flag.Bool("strict-drift", false, "exit non-zero if covered Go scopes drift from pinned SHA-256 digests")
	driftOnly := flag.Bool("drift-only", false, "check covered scope SHA-256 digests and Go AST extraction without running TLC")
	exportDir := flag.String("export-dir", "", "optional scratch directory outside the repo to stage TLA+ files")
	modelFilter := flag.String("model", "", "optional model subset: ExploreWatchdog (watchdog) or ExploreUnwind (unwind)")
	workers := flag.Int("workers", min(max(runtime.NumCPU()/2, 1), 4), "number of TLC worker threads")
	flag.Parse()

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return failf("resolve paths: runtime.Caller unavailable")
	}
	repoRoot, skillDir, err := checkscope.ResolvePaths(thisFile)
	if err != nil {
		return failf("resolve paths: %v", err)
	}

	driftReport, err := checkscope.CheckDigests(
		repoRoot,
		"Confirm ExploreWatchdog.tla and ExploreUnwind.tla describe every modified path, rerun --thorough,",
		coveredScopes,
		nil,
		*strictDrift || *driftOnly,
	)
	if err != nil {
		return failf("check covered digests: %v", err)
	}

	facts, notes, err := extractCodeFacts(repoRoot)
	if err != nil {
		return failf("extract Go AST facts: %v", err)
	}

	fmt.Printf("Extracted Go AST facts (wiretest/explore):\n")
	fmt.Printf("  ArmIncrementsGenAndInFlight               = %v\n", facts.ArmIncrementsGenAndInFlight)
	fmt.Printf("  StopTimerReleasesOnlyOnStop               = %v\n", facts.StopTimerReleasesOnlyOnStop)
	fmt.Printf("  CheckGuardsGenActiveFiredIter             = %v\n", facts.CheckGuardsGenActiveFiredIter)
	fmt.Printf("  StopWaitsForInFlightZero                  = %v\n", facts.StopWaitsForInFlightZero)
	fmt.Printf("  MarkFinishedAndRecordStallMutEx           = %v\n", facts.MarkFinishedAndRecordStallMutEx)
	fmt.Printf("  ExecuteChecksStallAfterDone               = %v\n", facts.ExecuteChecksStallAfterDone)
	fmt.Printf("  GraceTimeoutMarksUnrecoveredWhenCbPending = %v\n", facts.GraceTimeoutMarksUnrecoveredWhenCbPending)
	fmt.Printf("  HostStateChecksRetiredUnderGuardMu        = %v\n", facts.HostStateChecksRetiredUnderGuardMu)
	fmt.Printf("  WatchdogMuIsLeafLock                      = %v\n", facts.WatchdogMuIsLeafLock)
	fmt.Printf("  ScenarioPanicCapturedBeforeCleanups       = %v\n", facts.ScenarioPanicCapturedBeforeCleanups)
	fmt.Printf("  BareGoexitCheckedWhenNotFailedOrSkipped   = %v\n", facts.BareGoexitCheckedWhenNotFailedOrSkipped)
	fmt.Printf("  ContractPanicStoredBeforePanic            = %v\n", facts.ContractPanicStoredBeforePanic)
	fmt.Printf("  CollectIterResultFailureBeatsSkip         = %v\n", facts.CollectIterResultFailureBeatsSkip)
	fmt.Printf("  RunCleanupsResumesOnPanicOrGoexit         = %v\n", facts.RunCleanupsResumesOnPanicOrGoexit)
	for _, n := range notes {
		fmt.Printf("  AST detail: %s\n", n)
	}

	if *driftOnly {
		if driftReport != "" {
			fmt.Fprintf(os.Stderr, "FAIL (--drift-only):\n%s", driftReport)
			return 1
		}
		if failed := failedFacts(facts); len(failed) > 0 {
			fmt.Fprintf(os.Stderr, "FAIL (--drift-only): AST facts false: %s\n", strings.Join(failed, ", "))
			return 1
		}
		return 0
	}

	stageDir := *exportDir
	cleanup := func() {}
	if stageDir == "" {
		tmp, err := os.MkdirTemp("", "antlion-explore-tlc-*")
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
		"ExploreWatchdog.tla",
		"ExploreWatchdog.cfg",
		"ExploreWatchdogThorough.cfg",
		"ExploreWatchdogChart.cfg",
		"ExploreWatchdogView.mjs",
		"ExploreUnwind.tla",
		"ExploreUnwind.cfg",
		"ExploreUnwindThorough.cfg",
		"ExploreUnwindChart.cfg",
		"ExploreUnwindView.mjs",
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
		fmt.Printf("Staged TLA+ models and extracted CodeFacts.tla in %s\n", stageDir)
	}

	jarPath, err := resolveTLA2Tools()
	if err != nil {
		return failf("resolve tla2tools.jar: %v", err)
	}

	type runSpec struct {
		key  string
		spec string
		cfg  string
	}
	runs := []runSpec{
		{key: "watchdog", spec: "ExploreWatchdog.tla", cfg: "ExploreWatchdog.cfg"},
		{key: "unwind", spec: "ExploreUnwind.tla", cfg: "ExploreUnwind.cfg"},
	}
	if *thorough {
		runs[0].cfg = "ExploreWatchdogThorough.cfg"
		runs[1].cfg = "ExploreUnwindThorough.cfg"
	}

	filter := strings.ToLower(strings.TrimSpace(*modelFilter))
	switch filter {
	case "", "watchdog", "unwind":
	case "explorewatchdog":
		filter = "watchdog"
	case "exploreunwind":
		filter = "unwind"
	default:
		return failf("invalid --model %q (want ExploreWatchdog, ExploreUnwind, watchdog, unwind, or empty)", *modelFilter)
	}

	allOK := true
	for _, r := range runs {
		if filter != "" && r.key != filter {
			continue
		}
		if err := runTLC(jarPath, stageDir, r.spec, r.cfg, *workers); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL (%s): %v\n", r.spec, err)
			allOK = false
		}
	}

	if driftReport != "" {
		fmt.Fprintf(os.Stderr, "%s", driftReport)
		if *strictDrift {
			return 1
		}
	}
	if !allOK {
		return 1
	}
	return 0
}

func failedFacts(f extractedFacts) []string {
	var failed []string
	check := func(name string, v bool) {
		if !v {
			failed = append(failed, name)
		}
	}
	check("ArmIncrementsGenAndInFlight", f.ArmIncrementsGenAndInFlight)
	check("StopTimerReleasesOnlyOnStop", f.StopTimerReleasesOnlyOnStop)
	check("CheckGuardsGenActiveFiredIter", f.CheckGuardsGenActiveFiredIter)
	check("StopWaitsForInFlightZero", f.StopWaitsForInFlightZero)
	check("MarkFinishedAndRecordStallMutEx", f.MarkFinishedAndRecordStallMutEx)
	check("ExecuteChecksStallAfterDone", f.ExecuteChecksStallAfterDone)
	check("GraceTimeoutMarksUnrecoveredWhenCbPending", f.GraceTimeoutMarksUnrecoveredWhenCbPending)
	check("HostStateChecksRetiredUnderGuardMu", f.HostStateChecksRetiredUnderGuardMu)
	check("WatchdogMuIsLeafLock", f.WatchdogMuIsLeafLock)
	check("ScenarioPanicCapturedBeforeCleanups", f.ScenarioPanicCapturedBeforeCleanups)
	check("BareGoexitCheckedWhenNotFailedOrSkipped", f.BareGoexitCheckedWhenNotFailedOrSkipped)
	check("ContractPanicStoredBeforePanic", f.ContractPanicStoredBeforePanic)
	check("CollectIterResultFailureBeatsSkip", f.CollectIterResultFailureBeatsSkip)
	check("RunCleanupsResumesOnPanicOrGoexit", f.RunCleanupsResumesOnPanicOrGoexit)
	return failed
}

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	return 1
}

// ---------------------------------------------------------------------------
// TLC runner and jar resolution
// ---------------------------------------------------------------------------

func runTLC(jarPath, stageDir, specFile, cfgFile string, workers int) error {
	metaDir, err := os.MkdirTemp("", "antlion-explore-tlc-meta-*")
	if err != nil {
		return fmt.Errorf("create TLC metadir: %w", err)
	}
	defer func() { _ = os.RemoveAll(metaDir) }()

	javaTmp, err := os.MkdirTemp("", "antlion-explore-java-tmp-*")
	if err != nil {
		return fmt.Errorf("create java.io.tmpdir: %w", err)
	}
	defer func() { _ = os.RemoveAll(javaTmp) }()

	args := []string{
		"-XX:+UseParallelGC",
		"-Djava.io.tmpdir=" + javaTmp,
		"-cp", jarPath,
		"tlc2.TLC",
		"-workers", fmt.Sprintf("%d", workers),
		"-metadir", metaDir,
		"-config", cfgFile,
		specFile,
	}
	fmt.Printf("\n=== Running TLC: %s (%s) ===\n", specFile, cfgFile)
	cmd := exec.Command("java", args...)
	cmd.Dir = stageDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func resolveTLA2Tools() (string, error) {
	if env := strings.TrimSpace(os.Getenv("TLA2TOOLS_JAR")); env != "" {
		if !filepath.IsAbs(env) {
			return "", fmt.Errorf("TLA2TOOLS_JAR must be an absolute path: %s", env)
		}
		if err := verifyFileSHA256(env, tlaSHA256); err != nil {
			return "", fmt.Errorf("TLA2TOOLS_JAR checksum mismatch: %w", err)
		}
		return env, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	cacheDir := filepath.Join(home, ".cache", "antlion-tla")
	jarPath := filepath.Join(cacheDir, fmt.Sprintf("tla2tools-%s.jar", tlaVersion))
	if verifyFileSHA256(jarPath, tlaSHA256) == nil {
		return jarPath, nil
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", err
	}
	fmt.Printf("Downloading pinned tla2tools.jar v%s...\n", tlaVersion)
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(tlaURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %s", tlaURL, resp.Status)
	}
	tmp, err := os.CreateTemp(cacheDir, "tla2tools-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := io.Copy(tmp, resp.Body); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := verifyFileSHA256(tmpPath, tlaSHA256); err != nil {
		return "", fmt.Errorf("downloaded jar checksum mismatch: %w", err)
	}
	if err := os.Rename(tmpPath, jarPath); err != nil {
		return "", err
	}
	return jarPath, nil
}

func verifyFileSHA256(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("%s sha256=%s, want %s", path, got, want)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Go AST Fact Extraction
// ---------------------------------------------------------------------------

func extractCodeFacts(repoRoot string) (extractedFacts, []string, error) {
	dir := filepath.Join(repoRoot, "wiretest", "explore")
	fset := token.NewFileSet()
	parse := func(name string) (*ast.File, error) {
		full := filepath.Join(dir, name)
		af, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", full, err)
		}
		return af, nil
	}
	watchdogFile, err := parse("watchdog.go")
	if err != nil {
		return extractedFacts{}, nil, err
	}
	iterFile, err := parse("iter.go")
	if err != nil {
		return extractedFacts{}, nil, err
	}
	tFile, err := parse("t.go")
	if err != nil {
		return extractedFacts{}, nil, err
	}
	exploreFile, err := parse("explore.go")
	if err != nil {
		return extractedFacts{}, nil, err
	}
	_ = exploreFile

	var facts extractedFacts
	var notes []string
	record := func(name string, ok bool, detail string) bool {
		if !ok && detail != "" {
			notes = append(notes, fmt.Sprintf("%s: %s", name, detail))
		}
		return ok
	}

	ok, detail := checkArmIncrementsGenAndInFlight(watchdogFile)
	facts.ArmIncrementsGenAndInFlight = record("ArmIncrementsGenAndInFlight", ok, detail)

	ok, detail = checkStopTimerReleasesOnlyOnStop(watchdogFile)
	facts.StopTimerReleasesOnlyOnStop = record("StopTimerReleasesOnlyOnStop", ok, detail)

	ok, detail = checkCheckGuardsGenActiveFiredIter(watchdogFile)
	facts.CheckGuardsGenActiveFiredIter = record("CheckGuardsGenActiveFiredIter", ok, detail)

	ok, detail = checkStopWaitsForInFlightZero(watchdogFile)
	facts.StopWaitsForInFlightZero = record("StopWaitsForInFlightZero", ok, detail)

	ok, detail = checkMarkFinishedAndRecordStallMutEx(iterFile)
	facts.MarkFinishedAndRecordStallMutEx = record("MarkFinishedAndRecordStallMutEx", ok, detail)

	ok, detail = checkExecuteChecksStallAfterDone(iterFile)
	facts.ExecuteChecksStallAfterDone = record("ExecuteChecksStallAfterDone", ok, detail)

	ok, detail = checkGraceTimeoutMarksUnrecoveredWhenCbPending(iterFile, watchdogFile)
	facts.GraceTimeoutMarksUnrecoveredWhenCbPending = record("GraceTimeoutMarksUnrecoveredWhenCbPending", ok, detail)

	ok, detail = checkHostStateChecksRetiredUnderGuardMu(iterFile, tFile)
	facts.HostStateChecksRetiredUnderGuardMu = record("HostStateChecksRetiredUnderGuardMu", ok, detail)

	ok, detail = checkWatchdogMuIsLeafLock(watchdogFile)
	facts.WatchdogMuIsLeafLock = record("WatchdogMuIsLeafLock", ok, detail)

	ok, detail = checkScenarioPanicCapturedBeforeCleanups(iterFile)
	facts.ScenarioPanicCapturedBeforeCleanups = record("ScenarioPanicCapturedBeforeCleanups", ok, detail)

	ok, detail = checkBareGoexitCheckedWhenNotFailedOrSkipped(iterFile)
	facts.BareGoexitCheckedWhenNotFailedOrSkipped = record("BareGoexitCheckedWhenNotFailedOrSkipped", ok, detail)

	ok, detail = checkContractPanicStoredBeforePanic(iterFile, tFile)
	facts.ContractPanicStoredBeforePanic = record("ContractPanicStoredBeforePanic", ok, detail)

	ok, detail = checkCollectIterResultFailureBeatsSkip(iterFile)
	facts.CollectIterResultFailureBeatsSkip = record("CollectIterResultFailureBeatsSkip", ok, detail)

	ok, detail = checkRunCleanupsResumesOnPanicOrGoexit(iterFile)
	facts.RunCleanupsResumesOnPanicOrGoexit = record("RunCleanupsResumesOnPanicOrGoexit", ok, detail)

	return facts, notes, nil
}

// Fact 1: ArmIncrementsGenAndInFlight
func checkArmIncrementsGenAndInFlight(f *ast.File) (bool, string) {
	fn := findMethod(f, "watchdog", "arm")
	if fn == nil {
		return false, "watchdog.arm not found"
	}
	r := recvName(fn)
	secs := findMuCriticalSections(fn.Body.List, r+".mu")
	if len(secs) == 0 {
		return false, "watchdog.arm missing w.mu critical section"
	}
	var stoppedOld, incGen, setActive, clearFired, setIter, incInFlight, setTimer bool
	for _, st := range secs[0] {
		s := syntax(st)
		switch {
		case s == r+".stopTimerLocked()":
			stoppedOld = true
		case s == r+".gen++":
			incGen = true
		case s == r+".active = true":
			setActive = true
		case s == r+".fired = false":
			clearFired = true
		case strings.HasPrefix(s, r+".iter = "):
			setIter = true
		case s == r+".inFlight++":
			incInFlight = true
		case strings.HasPrefix(s, r+".timer = time.AfterFunc(") && strings.Contains(s, r+".check("):
			setTimer = true
		}
	}
	if !stoppedOld || !incGen || !setActive || !clearFired || !setIter || !incInFlight || !setTimer {
		return false, fmt.Sprintf("arm missing required steps under w.mu (stop=%v gen=%v active=%v fired=%v iter=%v inFlight=%v timer=%v)",
			stoppedOld, incGen, setActive, clearFired, setIter, incInFlight, setTimer)
	}
	return true, ""
}

// Fact 2: StopTimerReleasesOnlyOnStop
func checkStopTimerReleasesOnlyOnStop(f *ast.File) (bool, string) {
	fn := findMethod(f, "watchdog", "stopTimerLocked")
	if fn == nil {
		return false, "watchdog.stopTimerLocked not found"
	}
	r := recvName(fn)
	var clearsTimer, releasesInStop, releasesOutsideStop bool
	for _, st := range fn.Body.List {
		s := syntax(st)
		if s == r+".timer = nil" {
			clearsTimer = true
		}
		if ifs, ok := st.(*ast.IfStmt); ok {
			if strings.HasSuffix(syntax(ifs.Cond), ".Stop()") && stmtsContainExact(ifs.Body.List, r+".releaseInFlightLocked()") {
				releasesInStop = true
				continue
			}
		}
		if stmtContainsExact(st, r+".releaseInFlightLocked()") {
			releasesOutsideStop = true
		}
	}
	if !clearsTimer || !releasesInStop || releasesOutsideStop {
		return false, fmt.Sprintf("stopTimerLocked must clear timer and release inFlight only on t.Stop() (clear=%v inStop=%v outside=%v)",
			clearsTimer, releasesInStop, releasesOutsideStop)
	}
	return true, ""
}

// Fact 3: CheckGuardsGenActiveFiredIter
func checkCheckGuardsGenActiveFiredIter(f *ast.File) (bool, string) {
	fn := findMethod(f, "watchdog", "check")
	if fn == nil {
		return false, "watchdog.check not found"
	}
	r := recvName(fn)
	secs := findMuCriticalSections(fn.Body.List, r+".mu")
	if len(secs) == 0 {
		return false, "watchdog.check missing w.mu critical section"
	}
	var hasStaleGuard, setsFired, clearsTimer bool
	for _, st := range secs[0] {
		s := syntax(st)
		if ifs, ok := st.(*ast.IfStmt); ok {
			cond := syntax(ifs.Cond)
			if strings.Contains(cond, r+".gen !=") &&
				strings.Contains(cond, "!"+r+".active") &&
				strings.Contains(cond, r+".fired") &&
				strings.Contains(cond, r+".iter !=") {
				if stmtsContainExact(ifs.Body.List, r+".releaseInFlightLocked()") &&
					stmtsContainExact(ifs.Body.List, r+".mu.Unlock()") &&
					blockHasReturn(ifs.Body) {
					hasStaleGuard = true
				}
			}
		}
		if s == r+".fired = true" {
			setsFired = true
		}
		if s == r+".timer = nil" {
			clearsTimer = true
		}
	}
	// Verify deferred releaseInFlightLocked() under w.mu after unlocking.
	hasDeferredRelease := false
	for _, st := range fn.Body.List {
		ds, ok := st.(*ast.DeferStmt)
		if !ok {
			continue
		}
		s := syntax(ds)
		if strings.Contains(s, r+".mu.Lock()") &&
			strings.Contains(s, r+".releaseInFlightLocked()") &&
			strings.Contains(s, r+".mu.Unlock()") {
			hasDeferredRelease = true
		}
	}
	if !hasStaleGuard || !setsFired || !clearsTimer || !hasDeferredRelease {
		return false, fmt.Sprintf("watchdog.check missing stale guard or fire release (stale=%v fired=%v clearTimer=%v deferRelease=%v)",
			hasStaleGuard, setsFired, clearsTimer, hasDeferredRelease)
	}
	return true, ""
}

// Fact 4: StopWaitsForInFlightZero
func checkStopWaitsForInFlightZero(f *ast.File) (bool, string) {
	stopFn := findMethod(f, "watchdog", "stop")
	relFn := findMethod(f, "watchdog", "releaseInFlightLocked")
	if stopFn == nil || relFn == nil {
		return false, "watchdog.stop or watchdog.releaseInFlightLocked not found"
	}
	rs := recvName(stopFn)
	rr := recvName(relFn)

	secs := findMuCriticalSections(stopFn.Body.List, rs+".mu")
	if len(secs) == 0 {
		return false, "watchdog.stop missing w.mu critical section"
	}
	var incGen, clearActive, stopTimer, checksZero, usesIdleCh bool
	for _, st := range secs[0] {
		s := syntax(st)
		switch {
		case s == rs+".gen++":
			incGen = true
		case s == rs+".active = false":
			clearActive = true
		case s == rs+".stopTimerLocked()":
			stopTimer = true
		case strings.Contains(s, rs+".inFlight == 0") && stmtHasReturn(st):
			checksZero = true
		case strings.Contains(s, rs+".idleCh"):
			usesIdleCh = true
		}
	}
	waitsCh := false
	for _, st := range stopFn.Body.List {
		if syntax(st) == "<-ch" {
			waitsCh = true
		}
	}

	var decInFlight, closesIdleCh bool
	for _, st := range relFn.Body.List {
		s := syntax(st)
		if s == rr+".inFlight--" {
			decInFlight = true
		}
		if ifs, ok := st.(*ast.IfStmt); ok {
			cond := syntax(ifs.Cond)
			if strings.Contains(cond, rr+".inFlight == 0") && strings.Contains(cond, rr+".idleCh != nil") {
				if stmtsContainExact(ifs.Body.List, "close("+rr+".idleCh)") &&
					stmtsContainExact(ifs.Body.List, rr+".idleCh = nil") {
					closesIdleCh = true
				}
			}
		}
	}
	if !incGen || !clearActive || !stopTimer || !checksZero || !usesIdleCh || !waitsCh || !decInFlight || !closesIdleCh {
		return false, fmt.Sprintf("stop/releaseInFlightLocked missing wait/close protocol (gen=%v active=%v stopTimer=%v zero=%v idle=%v wait=%v dec=%v close=%v)",
			incGen, clearActive, stopTimer, checksZero, usesIdleCh, waitsCh, decInFlight, closesIdleCh)
	}
	return true, ""
}

// Fact 5: MarkFinishedAndRecordStallMutEx
func checkMarkFinishedAndRecordStallMutEx(f *ast.File) (bool, string) {
	mf := findMethod(f, "iterState", "markFinished")
	rs := findMethod(f, "iterState", "recordStall")
	if mf == nil || rs == nil {
		return false, "iterState.markFinished or recordStall not found"
	}
	rm := recvName(mf)
	rr := recvName(rs)

	mfSecs := findMuCriticalSections(mf.Body.List, rm+".mu")
	mfOK := false
	if len(mfSecs) > 0 {
		for _, st := range mfSecs[0] {
			if ifs, ok := st.(*ast.IfStmt); ok && syntax(ifs.Cond) == rm+".stallCbDone == nil" {
				if stmtsContainExact(ifs.Body.List, rm+".finished = true") {
					mfOK = true
				}
			}
		}
	}

	rsSecs := findMuCriticalSections(rs.Body.List, rr+".mu")
	var rsChecksBoth, rsSetsCbDone bool
	if len(rsSecs) > 0 {
		for _, st := range rsSecs[0] {
			if ifs, ok := st.(*ast.IfStmt); ok {
				cond := syntax(ifs.Cond)
				if strings.Contains(cond, rr+".finished") && strings.Contains(cond, rr+".stallCbDone != nil") && blockHasReturn(ifs.Body) {
					rsChecksBoth = true
				}
			}
			if strings.HasPrefix(syntax(st), rr+".stallCbDone = ") {
				rsSetsCbDone = true
			}
		}
	}
	if !mfOK || !rsChecksBoth || !rsSetsCbDone {
		return false, fmt.Sprintf("markFinished/recordStall mutual exclusion missing (markFinished=%v recordGuard=%v setCbDone=%v)",
			mfOK, rsChecksBoth, rsSetsCbDone)
	}
	return true, ""
}

// Fact 6: ExecuteChecksStallAfterDone
func checkExecuteChecksStallAfterDone(f *ast.File) (bool, string) {
	fn := findFunc(f, "executeIteration")
	if fn == nil {
		return false, "executeIteration not found"
	}
	src := syntax(fn)
	hasSelect := strings.Contains(src, "case <-doneCh:") && strings.Contains(src, "case ev := <-iter.stallCh:")
	callIdx := strings.Index(src, "cbDone, stallFail := iter.stallCallbackDone()")
	ifIdx := strings.Index(src, "if cbDone != nil")
	hasFallback := callIdx >= 0 && ifIdx > callIdx
	if !hasSelect || !hasFallback {
		return false, fmt.Sprintf("executeIteration missing done/stall select or post-select stallCallbackDone check (select=%v fallback=%v)",
			hasSelect, hasFallback)
	}
	return true, ""
}

// Fact 7: GraceTimeoutMarksUnrecoveredWhenCbPending
// Honest check: returns true only if executeIteration marks unrecoveredStall when
// graceExpired is true even if doneClosed is true, OR watchdog.check holds inFlight
// across the spawned OnStall goroutine until cbDone closes.
func checkGraceTimeoutMarksUnrecoveredWhenCbPending(iterFile, watchdogFile *ast.File) (bool, string) {
	// Option A: executeIteration's unrecoveredStall return checks graceExpired
	// (or cbDone still open) in addition to !doneClosed.
	fn := findFunc(iterFile, "executeIteration")
	if fn != nil {
		foundFixedGuard := false
		ast.Inspect(fn, func(n ast.Node) bool {
			ifs, ok := n.(*ast.IfStmt)
			if !ok {
				return true
			}
			body := syntax(ifs.Body)
			if !strings.Contains(body, "unrecoveredStall: true") {
				return true
			}
			cond := syntax(ifs.Cond)
			if strings.Contains(cond, "graceExpired") || strings.Contains(cond, "!cbFinished") || strings.Contains(cond, "cbPending") {
				foundFixedGuard = true
				return false
			}
			return true
		})
		if foundFixedGuard {
			return true, ""
		}
	}

	// Option B: watchdog.check releases inFlight inside the spawned OnStall goroutine.
	chk := findMethod(watchdogFile, "watchdog", "check")
	if chk != nil {
		r := recvName(chk)
		releasedInOnStall := false
		ast.Inspect(chk, func(n ast.Node) bool {
			gs, ok := n.(*ast.GoStmt)
			if !ok {
				return true
			}
			s := syntax(gs)
			if strings.Contains(s, "close(cbDone)") && strings.Contains(s, r+".releaseInFlightLocked()") {
				releasedInOnStall = true
				return false
			}
			return true
		})
		if releasedInOnStall {
			return true, ""
		}
	}

	return false, "iter.go executeIteration returns unrecoveredStall=false when doneClosed && graceExpired (OnStall still running), and watchdog.check releases inFlight before OnStall finishes"
}

// Fact 8: HostStateChecksRetiredUnderGuardMu
func checkHostStateChecksRetiredUnderGuardMu(iterFile, tFile *ast.File) (bool, string) {
	// 1. finishHostState locks g.mu -> s.mu, sets s.hostRetired = true, drains state.
	fh := findMethod(iterFile, "iterState", "finishHostState")
	if fh == nil {
		return false, "iterState.finishHostState not found"
	}
	rs := recvName(fh)
	fhSrc := syntax(fh)
	lockGIdx := strings.Index(fhSrc, "g.mu.Lock()")
	lockSIdx := strings.Index(fhSrc, rs+".mu.Lock()")
	setRetiredIdx := strings.Index(fhSrc, rs+".hostRetired = true")
	if lockGIdx < 0 || lockSIdx < lockGIdx || setRetiredIdx < lockSIdx {
		return false, "finishHostState must lock g.mu before s.mu and set hostRetired = true"
	}

	// 2. TempDir, Setenv, Chdir must lock x.hostGuard.mu -> x.iter.mu and check hostRetired before OS calls.
	for _, mname := range []string{"TempDir", "Setenv", "Chdir"} {
		m := findMethod(tFile, "T", mname)
		if m == nil {
			return false, fmt.Sprintf("T.%s not found", mname)
		}
		src := syntax(m)
		gLock := strings.Index(src, ".hostGuard.mu.Lock()")
		iLock := strings.Index(src, ".iter.mu.Lock()")
		retRead := strings.Index(src, ".iter.hostRetired")
		if gLock < 0 || iLock < gLock || retRead < iLock {
			return false, fmt.Sprintf("T.%s must acquire hostGuard.mu -> iter.mu and check hostRetired", mname)
		}
		if !strings.Contains(src, "if retired {") {
			return false, fmt.Sprintf("T.%s missing retired guard check", mname)
		}
	}

	// 3. ensureArtifactDir checks hostRetired under g.mu -> iter.mu, and ArtifactDir checks retired.
	ea := findMethod(tFile, "hostStateGuard", "ensureArtifactDir")
	ad := findMethod(tFile, "T", "ArtifactDir")
	if ea == nil || ad == nil {
		return false, "hostStateGuard.ensureArtifactDir or T.ArtifactDir not found"
	}
	eaSrc := syntax(ea)
	if !strings.Contains(eaSrc, ".mu.Lock()") || !strings.Contains(eaSrc, "iter.hostRetired") || !strings.Contains(eaSrc, "if checkRetired && isRetired") {
		return false, "ensureArtifactDir missing hostRetired check under g.mu -> iter.mu"
	}
	adSrc := syntax(ad)
	if !strings.Contains(adSrc, "ensureArtifactDir(x.iter, true)") || !strings.Contains(adSrc, "if retired {") {
		return false, "T.ArtifactDir must call ensureArtifactDir(x.iter, true) and abort if retired"
	}
	return true, ""
}

// Fact 9: WatchdogMuIsLeafLock
func checkWatchdogMuIsLeafLock(f *ast.File) (bool, string) {
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || fn.Body == nil {
			continue
		}
		if recvBaseType(fn.Recv) != "watchdog" {
			continue
		}
		r := recvName(fn)
		for _, sec := range findMuCriticalSections(fn.Body.List, r+".mu") {
			for _, st := range sec {
				s := syntax(st)
				for _, forbidden := range []string{".recordStall(", ".currentBubbleTag(", ".finishHostState(", "iter.mu.Lock(", "hostGuard.mu.Lock("} {
					if strings.Contains(s, forbidden) {
						return false, fmt.Sprintf("watchdog.%s calls %s while holding w.mu", fn.Name.Name, forbidden)
					}
				}
			}
		}
	}
	return true, ""
}

// Fact 10: ScenarioPanicCapturedBeforeCleanups
// Honest check: returns true only if runBody captures/recovers a panic from
// runScenario(fn, x) BEFORE iter.runCleanups() runs.
func checkScenarioPanicCapturedBeforeCleanups(iterFile *ast.File) (bool, string) {
	fn := findFunc(iterFile, "executeIteration")
	if fn == nil {
		return false, "executeIteration not found"
	}
	// Find the FuncLit that calls runScenario(fn, x) directly.
	var scenarioLit *ast.FuncLit
	ast.Inspect(fn, func(n ast.Node) bool {
		if scenarioLit != nil {
			return false
		}
		lit, ok := n.(*ast.FuncLit)
		if !ok || lit.Body == nil {
			return true
		}
		for _, st := range lit.Body.List {
			if strings.HasPrefix(syntax(st), "runScenario(") {
				scenarioLit = lit
				return false
			}
		}
		return true
	})
	if scenarioLit == nil {
		return false, "inner closure calling runScenario not found in executeIteration"
	}
	// Check whether recover() is deferred AFTER defer iter.runCleanups() (so it runs BEFORE cleanups in LIFO order)
	// or inside a nested helper wrapping runScenario.
	cleanupDeferIdx := -1
	recoverDeferAfterCleanup := false
	for i, st := range scenarioLit.Body.List {
		s := syntax(st)
		if strings.Contains(s, "defer iter.runCleanups()") {
			cleanupDeferIdx = i
			continue
		}
		if cleanupDeferIdx >= 0 && strings.HasPrefix(s, "defer ") && strings.Contains(s, "recover()") {
			recoverDeferAfterCleanup = true
		}
	}
	// Also check if runScenario itself is wrapped in a recover() inside runScenario().
	rsFn := findFunc(iterFile, "runScenario")
	runScenarioRecovers := rsFn != nil && strings.Contains(syntax(rsFn), "recover()")
	if recoverDeferAfterCleanup || runScenarioRecovers {
		return true, ""
	}
	return false, "iter.go runBody runs defer iter.runCleanups() inside the inner func before outer recover(), so a Cleanup calling x.SkipNow()/x.Fatalf()/runtime.Goexit() cancels the active scenario panic"
}

// Fact 11: BareGoexitCheckedWhenNotFailedOrSkipped
func checkBareGoexitCheckedWhenNotFailedOrSkipped(iterFile *ast.File) (bool, string) {
	fn := findFunc(iterFile, "executeIteration")
	if fn == nil {
		return false, "executeIteration not found"
	}
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		cond := syntax(ifs.Cond)
		if strings.Contains(cond, "!finished") &&
			strings.Contains(cond, "!iter.failed.Load()") &&
			strings.Contains(cond, "!iter.skipped.Load()") &&
			strings.Contains(syntax(ifs.Body), "iter.recordFailure(") {
			found = true
			return false
		}
		return true
	})
	if !found {
		return false, "runBody outer defer missing !finished && !iter.failed.Load() && !iter.skipped.Load() bare-Goexit failure check"
	}
	return true, ""
}

// Fact 12: ContractPanicStoredBeforePanic
func checkContractPanicStoredBeforePanic(iterFile, tFile *ast.File) (bool, string) {
	dc := findMethod(iterFile, "iterState", "decideChooser")
	rw := findMethod(tFile, "T", "recordWatermark")
	ex := findFunc(iterFile, "executeIteration")
	if dc == nil || rw == nil || ex == nil {
		return false, "decideChooser, recordWatermark, or executeIteration not found"
	}
	checkCASBeforePanic := func(src string) bool {
		casIdx := strings.Index(src, "contractPanic.CompareAndSwap(nil,")
		panicIdx := strings.Index(src, "panic(apiContractPanic{")
		return casIdx >= 0 && panicIdx > casIdx
	}
	if !checkCASBeforePanic(syntax(dc)) {
		return false, "decideChooser must CompareAndSwap contractPanic before panic(apiContractPanic)"
	}
	if !checkCASBeforePanic(syntax(rw)) {
		return false, "recordWatermark must CompareAndSwap contractPanic before panic(apiContractPanic)"
	}
	exSrc := syntax(ex)
	if !strings.Contains(exSrc, "iter.contractPanic.Load()") || !strings.Contains(exSrc, "panic(*msg)") {
		return false, "executeIteration must check iter.contractPanic.Load() and re-panic"
	}
	return true, ""
}

// Fact 13: CollectIterResultFailureBeatsSkip
func checkCollectIterResultFailureBeatsSkip(iterFile *ast.File) (bool, string) {
	fn := findFunc(iterFile, "collectIterResult")
	if fn == nil {
		return false, "collectIterResult not found"
	}
	if !strings.Contains(syntax(fn), "skipped:         iter.skipped.Load() && !iter.failed.Load()") &&
		!strings.Contains(syntax(fn), "iter.skipped.Load() && !iter.failed.Load()") {
		return false, "collectIterResult must compute skipped as iter.skipped.Load() && !iter.failed.Load()"
	}
	return true, ""
}

// Fact 14: RunCleanupsResumesOnPanicOrGoexit
func checkRunCleanupsResumesOnPanicOrGoexit(iterFile *ast.File) (bool, string) {
	fn := findMethod(iterFile, "iterState", "runCleanups")
	if fn == nil {
		return false, "iterState.runCleanups not found"
	}
	r := recvName(fn)
	hasDeferResume := false
	for _, st := range fn.Body.List {
		ds, ok := st.(*ast.DeferStmt)
		if !ok {
			continue
		}
		s := syntax(ds)
		if strings.Contains(s, "len("+r+".cleanups) > 0") && strings.Contains(s, r+".runCleanups()") {
			hasDeferResume = true
		}
	}
	if !hasDeferResume {
		return false, "iterState.runCleanups missing deferred recursive continuation for remaining cleanups"
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// Generic AST Helpers
// ---------------------------------------------------------------------------

func syntax(node ast.Node) string {
	var buf bytes.Buffer
	if node == nil || format.Node(&buf, token.NewFileSet(), node) != nil {
		return ""
	}
	return buf.String()
}

func findFunc(file *ast.File, name string) *ast.FuncDecl {
	if file == nil {
		return nil
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && fn.Recv == nil && fn.Name.Name == name {
			return fn
		}
	}
	return nil
}

func findMethod(file *ast.File, recvType, name string) *ast.FuncDecl {
	if file == nil {
		return nil
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name || fn.Recv == nil || len(fn.Recv.List) == 0 {
			continue
		}
		if recvBaseType(fn.Recv) == recvType {
			return fn
		}
	}
	return nil
}

func recvBaseType(fl *ast.FieldList) string {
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

func recvName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 || len(fn.Recv.List[0].Names) == 0 {
		return ""
	}
	return fn.Recv.List[0].Names[0].Name
}

func findMuCriticalSections(stmts []ast.Stmt, muExpr string) [][]ast.Stmt {
	var out [][]ast.Stmt
	lockCall := muExpr + ".Lock()"
	unlockCall := muExpr + ".Unlock()"
	deferUnlock := "defer " + unlockCall

	for i := 0; i < len(stmts); i++ {
		if syntax(stmts[i]) == lockCall {
			if i+1 < len(stmts) && syntax(stmts[i+1]) == deferUnlock {
				out = append(out, stmts[i+2:])
				return out
			}
			end := -1
			for j := i + 1; j < len(stmts); j++ {
				if syntax(stmts[j]) == unlockCall {
					end = j
					break
				}
			}
			if end > i {
				out = append(out, stmts[i+1:end])
				i = end
				continue
			}
		}
		switch s := stmts[i].(type) {
		case *ast.ForStmt:
			if s.Body != nil {
				out = append(out, findMuCriticalSections(s.Body.List, muExpr)...)
			}
		case *ast.RangeStmt:
			if s.Body != nil {
				out = append(out, findMuCriticalSections(s.Body.List, muExpr)...)
			}
		case *ast.IfStmt:
			if s.Body != nil {
				out = append(out, findMuCriticalSections(s.Body.List, muExpr)...)
			}
			if eb, ok := s.Else.(*ast.BlockStmt); ok {
				out = append(out, findMuCriticalSections(eb.List, muExpr)...)
			} else if ei, ok := s.Else.(*ast.IfStmt); ok {
				out = append(out, findMuCriticalSections([]ast.Stmt{ei}, muExpr)...)
			}
		}
	}
	return out
}

func stmtContainsExact(st ast.Stmt, target string) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		if found {
			return false
		}
		if s, ok := n.(ast.Stmt); ok && syntax(s) == target {
			found = true
			return false
		}
		return true
	})
	return found
}

func stmtsContainExact(stmts []ast.Stmt, target string) bool {
	for _, st := range stmts {
		if stmtContainsExact(st, target) {
			return true
		}
	}
	return false
}

func stmtHasReturn(st ast.Stmt) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		if found {
			return false
		}
		if _, ok := n.(*ast.ReturnStmt); ok {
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
	for _, st := range b.List {
		if stmtHasReturn(st) {
			return true
		}
	}
	return false
}
