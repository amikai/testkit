//go:build ignore

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	{path: "wiretest/pipe.go", sha256: "18024f0934a93e439ac219224391f15197fa0b97919bfb440ad94f76cf03ae31"},
	{path: "wiretest/fault.go", sha256: "4fc6f0d028f9a61616fd6b302574c51d575be5b725f1ab0e4d6c00a06acac71e"},
	{path: "wiretest/net.go", sha256: "7687ce7da8b02d4a21aa21008bc705d442ed267fa7e82d39c19ae0bb5fe24320"},
}

type extractedFacts struct {
	LockHalvesOrdersByHalfOrder          bool
	CloseTrackerFiresOutsideHalfMu       bool
	BlockedWaitOmitsPeerCloseAndReadable bool
	UnblockNotifiesReadAndWriteWake      bool
	HalfClosePreservesAndResetDiscards   bool
	FaultCloseClosesGateChannels         bool
	PartitionGatesPeerObservations       bool
	StreamTeardownUnregistersFromNet     bool
}

func (f extractedFacts) renderTLA() string {
	b := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	return fmt.Sprintf(`---- MODULE CodeFacts ----
LockHalvesOrdersByHalfOrder == %s
CloseTrackerFiresOutsideHalfMu == %s
BlockedWaitOmitsPeerCloseAndReadable == %s
UnblockNotifiesReadAndWriteWake == %s
HalfClosePreservesAndResetDiscards == %s
FaultCloseClosesGateChannels == %s
PartitionGatesPeerObservations == %s
StreamTeardownUnregistersFromNet == %s
====
`,
		b(f.LockHalvesOrdersByHalfOrder),
		b(f.CloseTrackerFiresOutsideHalfMu),
		b(f.BlockedWaitOmitsPeerCloseAndReadable),
		b(f.UnblockNotifiesReadAndWriteWake),
		b(f.HalfClosePreservesAndResetDiscards),
		b(f.FaultCloseClosesGateChannels),
		b(f.PartitionGatesPeerObservations),
		b(f.StreamTeardownUnregistersFromNet),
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
	fmt.Printf("  LockHalvesOrdersByHalfOrder          = %v\n", facts.LockHalvesOrdersByHalfOrder)
	fmt.Printf("  CloseTrackerFiresOutsideHalfMu       = %v\n", facts.CloseTrackerFiresOutsideHalfMu)
	fmt.Printf("  BlockedWaitOmitsPeerCloseAndReadable = %v\n", facts.BlockedWaitOmitsPeerCloseAndReadable)
	fmt.Printf("  UnblockNotifiesReadAndWriteWake      = %v\n", facts.UnblockNotifiesReadAndWriteWake)
	fmt.Printf("  HalfClosePreservesAndResetDiscards   = %v\n", facts.HalfClosePreservesAndResetDiscards)
	fmt.Printf("  FaultCloseClosesGateChannels         = %v\n", facts.FaultCloseClosesGateChannels)
	fmt.Printf("  PartitionGatesPeerObservations       = %v\n", facts.PartitionGatesPeerObservations)
	fmt.Printf("  StreamTeardownUnregistersFromNet     = %v\n", facts.StreamTeardownUnregistersFromNet)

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

	cfgName := "WiretestSync.cfg"
	if *thorough {
		cfgName = "WiretestThorough.cfg"
	}

	start := time.Now()
	cmd := exec.Command(
		"java",
		"-XX:+UseParallelGC",
		"-cp", jarPath,
		"tlc2.TLC",
		"-workers", strconv.Itoa(*workers),
		"-cleanup",
		"-config", cfgName,
		"WiretestSync.tla",
	)
	cmd.Dir = stageDir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	elapsed := time.Since(start).Round(10 * time.Millisecond)

	if !reportTLCResult(cfgName, elapsed, out.String(), runErr) {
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
	fmt.Fprintf(&b, "  Confirm WiretestSync.tla describes every modified path, rerun --thorough,\n")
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

	return extractedFacts{
		LockHalvesOrdersByHalfOrder:          checkLockHalvesOrder(pipeFile),
		CloseTrackerFiresOutsideHalfMu:       checkCloseTrackerOutsideHalfMu(pipeFile, netFile),
		BlockedWaitOmitsPeerCloseAndReadable: checkBlockedWaitOmitsPeerChans(pipeFile),
		UnblockNotifiesReadAndWriteWake:      checkUnblockNotifiesWakes(pipeFile, netFile),
		HalfClosePreservesAndResetDiscards:   checkHalfCloseAndReset(pipeFile),
		FaultCloseClosesGateChannels:         checkFaultCloseGateChans(faultFile),
		PartitionGatesPeerObservations:       checkPartitionGatesPeerObs(pipeFile, netFile),
		StreamTeardownUnregistersFromNet:     checkStreamTeardownRegistry(pipeFile, netFile),
	}, nil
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
	return checkWaitLoopNilsChansWhenBlocked(readFn, []string{"writeClosedCh", "readable"}, 2, 3) &&
		checkWaitLoopNilsChansWhenBlocked(acqFn, []string{"readClosedCh"}, 2, -1) &&
		checkWaitLoopNilsChansWhenBlocked(writeFn, []string{"readClosedCh"}, 2, -1)
}

func checkWaitLoopNilsChansWhenBlocked(fn *ast.FuncDecl, nilVars []string, argIdxA, argIdxB int) bool {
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
		if ifs, ok := stmt.(*ast.IfStmt); ok && isBlockedIdentOrField(ifs.Cond) {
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
	setBlockedFn := findMethod(pipeFile, "pipeHalf", "setBlocked")
	if setBlockedFn == nil || setBlockedFn.Body == nil {
		return false
	}
	var unblockOK bool
	for _, stmt := range setBlockedFn.Body.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok || !isNegatedIdent(ifs.Cond, "v") {
			continue
		}
		if blockAssignsFieldInt(ifs.Body, "deadBytes", 0) &&
			blockNotifiesChanField(ifs.Body, "readWake") &&
			blockNotifiesChanField(ifs.Body, "writeWake") {
			unblockOK = true
		}
	}
	if !unblockOK {
		return false
	}

	for _, method := range []string{"SetPartition", "Isolate"} {
		fn := findMethod(netFile, "Net", method)
		if fn == nil || fn.Body == nil || !blockCallsMethod(fn.Body, "syncActiveStreamsLocked") {
			return false
		}
		wakesPart := false
		for _, stmt := range fn.Body.List {
			if ifs, ok := stmt.(*ast.IfStmt); ok && isNegatedIdent(ifs.Cond, "blocked") && blockNotifiesChanField(ifs.Body, "partWake") {
				wakesPart = true
			}
		}
		if !wakesPart {
			return false
		}
	}

	healFn := findMethod(netFile, "Net", "HealAll")
	if healFn == nil || healFn.Body == nil {
		return false
	}
	return blockCallsSelectorBoolArg(healFn.Body, "cliToSrv", "setBlocked", false) &&
		blockCallsSelectorBoolArg(healFn.Body, "srvToCli", "setBlocked", false) &&
		blockNotifiesChanField(healFn.Body, "partWake")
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
	var writeClosedUngated, peerReadClosedGated, writeDlUngated bool
	for _, stmt := range writeErrFn.Body.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		if exprMentionsSelector(ifs.Cond, "writeClosed") && !exprMentionsSelector(ifs.Cond, "blocked") && blockHasReturn(ifs.Body) {
			writeClosedUngated = true
		}
		if exprMentionsSelector(ifs.Cond, "readClosed") && condRequiresNegatedField(ifs.Cond, "blocked") {
			peerReadClosedGated = true
		}
		if exprMentionsSelector(ifs.Cond, "writeDeadline") && !exprMentionsSelector(ifs.Cond, "blocked") && blockHasReturn(ifs.Body) {
			writeDlUngated = true
		}
	}
	if !writeClosedUngated || !peerReadClosedGated || !writeDlUngated {
		return false
	}

	dialFn := findMethod(netFile, "Net", "dialTCP")
	if dialFn == nil || dialFn.Body == nil {
		return false
	}
	var hasBlockedForLoop, syncsCliToSrv, syncsSrvToCli bool
	for _, stmt := range dialFn.Body.List {
		if fs, ok := stmt.(*ast.ForStmt); ok && fs.Cond != nil && nodeCallsMethod(fs.Cond, "isBlockedLocked") {
			hasBlockedForLoop = true
		}
		if nodeCallsSelector(stmt, "cliToSrv", "setBlocked") {
			syncsCliToSrv = true
		}
		if nodeCallsSelector(stmt, "srvToCli", "setBlocked") {
			syncsSrvToCli = true
		}
	}
	if !hasBlockedForLoop || !syncsCliToSrv || !syncsSrvToCli {
		return false
	}

	setPartFn := findMethod(netFile, "Net", "SetPartition")
	isoFn := findMethod(netFile, "Net", "Isolate")
	return setPartFn != nil && blockCallsMethod(setPartFn.Body, "syncActiveStreamsLocked") &&
		isoFn != nil && blockCallsMethod(isoFn.Body, "syncActiveStreamsLocked")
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

func condRequiresNegatedField(e ast.Expr, field string) bool {
	bin, ok := e.(*ast.BinaryExpr)
	if !ok || bin.Op != token.LAND {
		return false
	}
	return isNegatedFieldExpr(bin.X, field) || isNegatedFieldExpr(bin.Y, field)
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

func blockAssignsFieldInt(b *ast.BlockStmt, field string, want int) bool {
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
			if lit, ok := as.Rhs[i].(*ast.BasicLit); ok && lit.Kind == token.INT && lit.Value == strconv.Itoa(want) {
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

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "wiretest-synchronization: "+format+"\n", args...)
	return 2
}
