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
	{path: "netconftest/server.go", sha256: "9092112db3288f8204706af0db72b9d3f72a3833a1111e8b2ae949ca6b5bde28"},
	{path: "netconftest/session.go", sha256: "d000beedc88e9f1061186a4e572f5e74b074816901ab6778aaa5b10ecedc9471"},
	{path: "netconftest/ops.go", sha256: "33b91821857d14453019d1a815b723c0133976063ce5cd289d7dccc646d5e122"},
}

type extractedFacts struct {
	WmuIsChannelMutex                    bool
	RespondLockOrder                     string
	RespondChecksCtxUnderSrvMu           bool
	ParseErrLocksWmuAndChecksCtx         bool
	UnlockCandidateClearsDirty           bool
	LockRejectsDirtyCandidate            bool
	LockRejectsForeignConfirmedCommit    bool
	CommitChecksRunningAndCandidateLocks bool
	CancelCommitChecksLocks              bool
	TeardownRollsBackConfirmed           bool
	RespondRecordsUnderSrvMu             bool
	TeardownReleasesLocks                bool
	ConfirmTimerCallsRollback            bool
	ConfirmTimerChecksIdentity           bool
	RollbackPreservesCandidate           bool
}

func (f extractedFacts) renderTLA() string {
	b := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	return fmt.Sprintf(`---- MODULE CodeFacts ----
WmuIsChannelMutex == %s
RespondLockOrder == %q
RespondChecksCtxUnderSrvMu == %s
ParseErrLocksWmuAndChecksCtx == %s
UnlockCandidateClearsDirty == %s
LockRejectsDirtyCandidate == %s
LockRejectsForeignConfirmedCommit == %s
CommitChecksRunningAndCandidateLocks == %s
CancelCommitChecksLocks == %s
TeardownRollsBackConfirmed == %s
RespondRecordsUnderSrvMu == %s
TeardownReleasesLocks == %s
ConfirmTimerCallsRollback == %s
ConfirmTimerChecksIdentity == %s
RollbackPreservesCandidate == %s
====
`,
		b(f.WmuIsChannelMutex),
		f.RespondLockOrder,
		b(f.RespondChecksCtxUnderSrvMu),
		b(f.ParseErrLocksWmuAndChecksCtx),
		b(f.UnlockCandidateClearsDirty),
		b(f.LockRejectsDirtyCandidate),
		b(f.LockRejectsForeignConfirmedCommit),
		b(f.CommitChecksRunningAndCandidateLocks),
		b(f.CancelCommitChecksLocks),
		b(f.TeardownRollsBackConfirmed),
		b(f.RespondRecordsUnderSrvMu),
		b(f.TeardownReleasesLocks),
		b(f.ConfirmTimerCallsRollback),
		b(f.ConfirmTimerChecksIdentity),
		b(f.RollbackPreservesCandidate),
	)
}

func main() {
	os.Exit(run())
}

func run() int {
	thorough := flag.Bool("thorough", false, "run MaxRPCs=3 6.92M-state sweep instead of fast MaxRPCs=2 check")
	replay := flag.Bool("replay", false, "emit sequential RPC expectations instead of the concurrent safety sweep")
	strictDrift := flag.Bool("strict-drift", false, "exit non-zero if covered Go files or SKILL.md drift from pinned SHA-256 digests")
	exportDir := flag.String("export-dir", "", "optional scratch directory outside the repo to stage TLA+ files")
	workers := flag.Int("workers", min(max(runtime.NumCPU()/2, 1), 4), "number of TLC worker threads")
	flag.Parse()
	if *replay && *thorough {
		return failf("--replay and --thorough select different models")
	}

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
	fmt.Printf("  WmuIsChannelMutex                    = %v\n", facts.WmuIsChannelMutex)
	fmt.Printf("  RespondLockOrder                     = %q\n", facts.RespondLockOrder)
	fmt.Printf("  RespondChecksCtxUnderSrvMu           = %v\n", facts.RespondChecksCtxUnderSrvMu)
	fmt.Printf("  ParseErrLocksWmuAndChecksCtx         = %v\n", facts.ParseErrLocksWmuAndChecksCtx)
	fmt.Printf("  UnlockCandidateClearsDirty           = %v\n", facts.UnlockCandidateClearsDirty)
	fmt.Printf("  LockRejectsDirtyCandidate            = %v\n", facts.LockRejectsDirtyCandidate)
	fmt.Printf("  LockRejectsForeignConfirmedCommit    = %v\n", facts.LockRejectsForeignConfirmedCommit)
	fmt.Printf("  CommitChecksRunningAndCandidateLocks = %v\n", facts.CommitChecksRunningAndCandidateLocks)
	fmt.Printf("  CancelCommitChecksLocks              = %v\n", facts.CancelCommitChecksLocks)
	fmt.Printf("  TeardownRollsBackConfirmed           = %v\n", facts.TeardownRollsBackConfirmed)
	fmt.Printf("  RespondRecordsUnderSrvMu             = %v\n", facts.RespondRecordsUnderSrvMu)
	fmt.Printf("  TeardownReleasesLocks                = %v\n", facts.TeardownReleasesLocks)
	fmt.Printf("  ConfirmTimerCallsRollback            = %v\n", facts.ConfirmTimerCallsRollback)
	fmt.Printf("  ConfirmTimerChecksIdentity           = %v\n", facts.ConfirmTimerChecksIdentity)
	fmt.Printf("  RollbackPreservesCandidate           = %v\n", facts.RollbackPreservesCandidate)

	stageDir := *exportDir
	cleanup := func() {}
	if stageDir == "" {
		tmp, err := os.MkdirTemp("", "testkit-netconf-tlc-*")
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
		"NetconfSessionProtocol.tla",
		"NetconfSessionProtocol.cfg",
		"NetconfThorough.cfg",
		"NetconfTimeout.tla",
		"NetconfTimeout.cfg",
		"NetconfReplay.tla",
		"NetconfReplay.cfg",
		"NetconfChart.cfg",
		"NetconfView.mjs",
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

	modelName, cfgName := "NetconfSessionProtocol.tla", "NetconfSessionProtocol.cfg"
	if *replay {
		modelName, cfgName = "NetconfReplay.tla", "NetconfReplay.cfg"
	} else if *thorough {
		cfgName = "NetconfThorough.cfg"
	}

	out, ok := runModel(stageDir, jarPath, modelName, cfgName, *workers)
	if !ok {
		return 1
	}
	// The timer uses a separate state graph without symmetry reduction.
	if !*replay {
		if _, ok := runModel(stageDir, jarPath, "NetconfTimeout.tla", "NetconfTimeout.cfg", *workers); !ok {
			return 1
		}
	}
	if *strictDrift && driftReport != "" {
		fmt.Fprintf(os.Stderr, "FAIL (--strict-drift):\n%s", driftReport)
		return 1
	}
	if *replay {
		for line := range strings.Lines(out) {
			if row, ok := strings.CutPrefix(strings.TrimSpace(line), `"REPLAY `); ok {
				fmt.Println("REPLAY", strings.TrimSuffix(row, `"`))
			}
		}
	}
	return 0
}

func runModel(stageDir, jarPath, modelName, cfgName string, workers int) (string, bool) {
	// An export directory may be reused. Only remove metadata we created.
	metaDir, err := os.MkdirTemp(stageDir, ".tlc-"+strings.TrimSuffix(modelName, ".tla")+"-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create TLC metadata directory for %s: %v\n", modelName, err)
		return "", false
	}
	defer os.RemoveAll(metaDir)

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
		modelName,
	)
	cmd.Dir = stageDir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	elapsed := time.Since(start).Round(10 * time.Millisecond)

	raw := out.String()
	return raw, reportTLCResult(cfgName, elapsed, raw, runErr)
}

func resolvePaths() (repoRoot, skillDir string, err error) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return "", "", fmt.Errorf("runtime.Caller unavailable")
	}
	scriptsDir := filepath.Dir(thisFile)
	skillDir = filepath.Dir(scriptsDir)
	repoRoot = filepath.Clean(filepath.Join(skillDir, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(repoRoot, "netconftest", "session.go")); err != nil {
		return "", "", fmt.Errorf("expected netconftest/session.go under %s: %w", repoRoot, err)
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
	fmt.Fprintf(&b, "  Confirm NetconfSessionProtocol.tla describes every modified path, rerun --thorough,\n")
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
	home, err := os.UserHomeDir()
	if err == nil {
		miseJar := filepath.Join(home, ".local", "share", "mise", "installs", "http-tla2tools", tlaVersion, "tla2tools.jar")
		if ok, _ := verifySHA256(miseJar, tlaSHA256); ok {
			return miseJar, nil
		}
	}
	cacheBase, err := os.UserCacheDir()
	if err != nil {
		cacheBase = os.TempDir()
	}
	cachedJar := filepath.Join(cacheBase, "testkit-tla", "tla2tools-"+tlaVersion+".jar")
	if ok, _ := verifySHA256(cachedJar, tlaSHA256); ok {
		return cachedJar, nil
	}
	fmt.Printf("Downloading pinned tla2tools.jar v%s...\n", tlaVersion)
	if err := os.MkdirAll(filepath.Dir(cachedJar), 0o755); err != nil {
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
	if err := os.WriteFile(cachedJar, data, 0o644); err != nil {
		return "", err
	}
	return cachedJar, nil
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
	sessFile, err := parser.ParseFile(fset, filepath.Join(repoRoot, "netconftest", "session.go"), nil, 0)
	if err != nil {
		return extractedFacts{}, err
	}
	opsFile, err := parser.ParseFile(fset, filepath.Join(repoRoot, "netconftest", "ops.go"), nil, 0)
	if err != nil {
		return extractedFacts{}, err
	}

	serverFile, err := parser.ParseFile(fset, filepath.Join(repoRoot, "netconftest", "server.go"), nil, 0)
	if err != nil {
		return extractedFacts{}, err
	}

	var facts extractedFacts
	facts.WmuIsChannelMutex = checkWmuChannelMutex(sessFile)
	facts.RespondLockOrder, facts.RespondChecksCtxUnderSrvMu, facts.RespondRecordsUnderSrvMu = checkRespondMethod(sessFile)
	facts.ParseErrLocksWmuAndChecksCtx = checkHandleParseError(sessFile)
	facts.UnlockCandidateClearsDirty = checkUnlockLocked(sessFile)
	rollback, preservesCandidate := checkRollbackHelper(serverFile)
	facts.TeardownRollsBackConfirmed = rollback && checkTeardownConfirmed(sessFile)
	callsRollback, checksIdentity := checkConfirmTimer(serverFile)
	facts.ConfirmTimerCallsRollback = rollback && callsRollback
	facts.ConfirmTimerChecksIdentity = checksIdentity
	facts.RollbackPreservesCandidate = preservesCandidate
	facts.TeardownReleasesLocks = checkTeardownLocks(sessFile)
	facts.LockRejectsDirtyCandidate, facts.LockRejectsForeignConfirmedCommit, facts.CommitChecksRunningAndCandidateLocks, facts.CancelCommitChecksLocks = checkBuiltinOps(opsFile)
	if !checkForeignLockGuard(opsFile) {
		facts.CommitChecksRunningAndCandidateLocks = false
		facts.CancelCommitChecksLocks = false
	}
	return facts, nil
}

// Match small AST fragments without relying on source layout or comments.
// These are deliberately conservative checks of the current implementation.
func syntax(node ast.Node) string {
	var buf bytes.Buffer
	if node == nil || format.Node(&buf, token.NewFileSet(), node) != nil {
		return ""
	}
	return buf.String()
}

func body(file *ast.File, recv, name string) []ast.Stmt {
	fn := findMethod(file, recv, name)
	if fn == nil || fn.Body == nil {
		return nil
	}
	return fn.Body.List
}

func checkWmuChannelMutex(file *ast.File) bool {
	lock, unlock := body(file, "chanMutex", "Lock"), body(file, "chanMutex", "Unlock")
	if len(lock) != 1 || syntax(lock[0]) != "m <- struct{}{}" || len(unlock) != 1 || syntax(unlock[0]) != "<-m" {
		return false
	}
	var channel, field, initialized bool
	for _, decl := range file.Decls {
		d, ok := decl.(*ast.GenDecl)
		if !ok || d.Tok != token.TYPE {
			continue
		}
		for _, spec := range d.Specs {
			ts := spec.(*ast.TypeSpec)
			switch ts.Name.Name {
			case "chanMutex":
				channel = syntax(ts.Type) == "chan struct{}"
			case "session":
				if st, ok := ts.Type.(*ast.StructType); ok {
					for _, f := range st.Fields.List {
						for _, name := range f.Names {
							if name.Name == "wmu" {
								field = syntax(f.Type) == "chanMutex"
							}
						}
					}
				}
			}
		}
	}
	for _, stmt := range body(file, "Server", "runSession") {
		ast.Inspect(stmt, func(node ast.Node) bool {
			lit, ok := node.(*ast.CompositeLit)
			if ok && syntax(lit.Type) == "session" {
				for _, elem := range lit.Elts {
					if kv, ok := elem.(*ast.KeyValueExpr); ok && syntax(kv.Key) == "wmu" {
						initialized = syntax(kv.Value) == "make(chanMutex, 1)"
					}
				}
			}
			return true
		})
	}
	return channel && field && initialized
}

func checkRespondMethod(file *ast.File) (lockOrder string, checksCtx, records bool) {
	fn := findMethod(file, "session", "respond")
	if fn == nil || fn.Body == nil {
		return "write_only", false, false
	}

	wmuLockIdx := -1
	wmuDeferUnlock := false
	wmuUnlockIdx := -1
	srvMuLockIdx := -1
	srvMuUnlockIdx := -1
	writeIdx := -1
	effectIdx, recordIdx := -1, -1

	for i, stmt := range fn.Body.List {
		if isDeferSelectorCall(stmt, "wmu", "Unlock") {
			wmuDeferUnlock = true
		}
		if wmuLockIdx < 0 && isTopLevelSelectorCall(stmt, "wmu", "Lock") {
			wmuLockIdx = i
		}
		if stmtCallsSelector(stmt, "wmu", "Unlock") {
			wmuUnlockIdx = i
		}
		if srvMuLockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			srvMuLockIdx = i
		}
		if srvMuLockIdx >= 0 && srvMuUnlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			srvMuUnlockIdx = i
		}
		if syntax(stmt) == "s.recordLocked(rec)" && recordIdx < 0 {
			recordIdx = i
		}
		if effectIdx < 0 && stmtCallsMethod(stmt, "builtinLocked") {
			effectIdx = i
		}
		if writeIdx < 0 && (stmtCallsMethod(stmt, "writeLocked") || stmtCallsMethod(stmt, "write")) {
			writeIdx = i
		}
	}

	if srvMuLockIdx >= 0 {
		upper := len(fn.Body.List)
		if effectIdx >= 0 && effectIdx < upper {
			upper = effectIdx
		}
		if srvMuUnlockIdx >= 0 && srvMuUnlockIdx < upper {
			upper = srvMuUnlockIdx
		}
		for i := srvMuLockIdx + 1; i < upper; i++ {
			if ifChecksCtxAndReturns(fn.Body.List[i]) {
				checksCtx = true
				break
			}
		}
	}

	wmuCoversWrite := wmuLockIdx >= 0 && writeIdx > wmuLockIdx && (wmuDeferUnlock || wmuUnlockIdx > writeIdx)
	switch {
	case wmuLockIdx >= 0 && srvMuLockIdx > wmuLockIdx && srvMuUnlockIdx > srvMuLockIdx && writeIdx > srvMuUnlockIdx && wmuCoversWrite:
		lockOrder = "outer"
	case srvMuLockIdx >= 0 && wmuLockIdx > srvMuLockIdx && (srvMuUnlockIdx < 0 || wmuLockIdx < srvMuUnlockIdx):
		lockOrder = "inverted"
	default:
		lockOrder = "write_only"
	}
	record := body(file, "Server", "recordLocked")
	records = srvMuLockIdx >= 0 && srvMuLockIdx < effectIdx && effectIdx < recordIdx && recordIdx < srvMuUnlockIdx &&
		len(record) > 0 && syntax(record[0]) == "s.rpcs = append(s.rpcs, rec)" &&
		checkAbortWithRecordsUnderSrvMu(file)
	return lockOrder, checksCtx, records
}

func checkAbortWithRecordsUnderSrvMu(file *ast.File) bool {
	stmts := body(file, "session", "abortWith")
	lockIdx, unlockIdx, recordIdx := -1, -1, -1
	for i, stmt := range stmts {
		if lockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			lockIdx = i
		}
		if lockIdx >= 0 && unlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			unlockIdx = i
		}
		if ifs, ok := stmt.(*ast.IfStmt); ok && syntax(ifs.Cond) == "alive" && len(ifs.Body.List) == 1 && syntax(ifs.Body.List[0]) == "s.recordLocked(rec)" {
			recordIdx = i
		}
	}
	return lockIdx >= 0 && lockIdx < recordIdx && recordIdx < unlockIdx
}

func checkHandleParseError(file *ast.File) bool {
	fn := findMethod(file, "session", "handleParseError")
	if fn == nil || fn.Body == nil {
		return false
	}
	wmuLockIdx := -1
	wmuDeferUnlock := false
	wmuUnlockIdx := -1
	srvMuLockIdx := -1
	srvMuUnlockIdx := -1
	writeIdx := -1
	checksCtx := false

	for i, stmt := range fn.Body.List {
		if isDeferSelectorCall(stmt, "wmu", "Unlock") {
			wmuDeferUnlock = true
		}
		if wmuLockIdx < 0 && isTopLevelSelectorCall(stmt, "wmu", "Lock") {
			wmuLockIdx = i
		}
		if stmtCallsSelector(stmt, "wmu", "Unlock") {
			wmuUnlockIdx = i
		}
		if srvMuLockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Lock") {
			srvMuLockIdx = i
		}
		if srvMuLockIdx >= 0 && srvMuUnlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			srvMuUnlockIdx = i
		}
		if writeIdx < 0 && stmtCallsMethod(stmt, "writeLocked") {
			writeIdx = i
		}
	}
	if srvMuLockIdx >= 0 && srvMuUnlockIdx > srvMuLockIdx {
		for i := srvMuLockIdx + 1; i < srvMuUnlockIdx; i++ {
			if ifChecksCtxAndReturns(fn.Body.List[i]) {
				checksCtx = true
				break
			}
		}
	}
	wmuCoversWrite := wmuLockIdx >= 0 && writeIdx > wmuLockIdx && (wmuDeferUnlock || wmuUnlockIdx > writeIdx)
	return wmuCoversWrite && wmuLockIdx < srvMuLockIdx && checksCtx && writeIdx > srvMuUnlockIdx
}

func checkUnlockLocked(file *ast.File) bool {
	fn := findMethod(file, "Server", "unlockLocked")
	if fn == nil || fn.Body == nil {
		return false
	}
	clearsCandidate := false
	for _, stmt := range fn.Body.List {
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		if exprMentionsIdent(ifs.Cond, "Candidate") && blockAssignsFieldNil(ifs.Body, "candidate") {
			clearsCandidate = true
		}
	}
	return clearsCandidate
}

func checkTeardownLocks(file *ast.File) bool {
	release := body(file, "Server", "releaseLocksLocked")
	unlock := body(file, "Server", "unlockLocked")
	if len(release) != 1 || len(unlock) == 0 || syntax(unlock[0]) != "delete(s.locks, ds)" {
		return false
	}
	loop, ok := release[0].(*ast.RangeStmt)
	if !ok || syntax(loop.Key) != "ds" || syntax(loop.Value) != "owner" || syntax(loop.X) != "s.locks" || len(loop.Body.List) != 1 {
		return false
	}
	guard, ok := loop.Body.List[0].(*ast.IfStmt)
	if !ok || syntax(guard.Cond) != "owner == id" || len(guard.Body.List) != 1 || syntax(guard.Body.List[0]) != "s.unlockLocked(ds)" {
		return false
	}
	for _, stmt := range body(file, "session", "teardownLocked") {
		if syntax(stmt) == "se.srv.releaseLocksLocked(se.id)" {
			return true
		}
	}
	return false
}

// The timer can receive t.C and then wait for the server lock while a
// follow-up commit replaces cc. Check both the call and its identity guard.
func checkConfirmTimer(server *ast.File) (callsRollback, checksIdentity bool) {
	for _, stmt := range body(server, "Server", "startConfirmTimerLocked") {
		expr, ok := stmt.(*ast.ExprStmt)
		if !ok {
			continue
		}
		call, ok := expr.X.(*ast.CallExpr)
		if !ok || syntax(call.Fun) != "s.wg.Go" || len(call.Args) != 1 {
			continue
		}
		fn, ok := call.Args[0].(*ast.FuncLit)
		if !ok || len(fn.Body.List) != 3 || syntax(fn.Body.List[0]) != "t := time.NewTimer(timeout)" {
			continue
		}
		sel, ok := fn.Body.List[2].(*ast.SelectStmt)
		if !ok {
			continue
		}
		for _, arm := range sel.Body.List {
			cc := arm.(*ast.CommClause)
			if syntax(cc.Comm) != "<-t.C" || len(cc.Body) != 3 || syntax(cc.Body[0]) != "s.mu.Lock()" || syntax(cc.Body[2]) != "s.mu.Unlock()" {
				continue
			}
			guard, ok := cc.Body[1].(*ast.IfStmt)
			if !ok {
				continue
			}
			return len(guard.Body.List) == 1 && syntax(guard.Body.List[0]) == "s.rollbackConfirmedLocked()",
				syntax(guard.Cond) == "s.confirmed == cc && !s.closed"
		}
	}
	return false, false
}

func checkRollbackHelper(server *ast.File) (restores, preservesCandidate bool) {
	rollback := body(server, "Server", "rollbackConfirmedLocked")
	if len(rollback) == 0 || syntax(rollback[0]) != "cc := s.confirmed" {
		return false, false
	}
	cleared, restored, touchesCandidate := false, false, false
	for _, stmt := range rollback {
		if stmtMutatesField(stmt, "candidate") || stmtCallsMethod(stmt, "setConfigLocked") || stmtCallsMethod(stmt, "unlockLocked") {
			touchesCandidate = true
		}
		switch syntax(stmt) {
		case "s.confirmed = nil":
			cleared = true
		case "s.running = cc.rollbackRunning":
			restored = true
		}
	}
	return cleared && restored, cleared && restored && !touchesCandidate
}

func checkTeardownConfirmed(file *ast.File) bool {
	for _, stmt := range body(file, "session", "teardownLocked") {
		guard, ok := stmt.(*ast.IfStmt)
		if !ok || syntax(guard.Init) != "cc := se.srv.confirmed" || syntax(guard.Cond) != "cc != nil && cc.sessionID == se.id" || len(guard.Body.List) != 1 {
			continue
		}
		persist, ok := guard.Body.List[0].(*ast.IfStmt)
		if !ok || syntax(persist.Cond) != "cc.hasPersist" || len(persist.Body.List) != 1 || syntax(persist.Body.List[0]) != "cc.sessionID = 0" {
			return false
		}
		ephemeral, ok := persist.Else.(*ast.BlockStmt)
		return ok && len(ephemeral.List) == 1 && syntax(ephemeral.List[0]) == "se.srv.rollbackConfirmedLocked()"
	}
	return false
}

func checkForeignLockGuard(file *ast.File) bool {
	stmts := body(file, "session", "notLockedByOtherLocked")
	if len(stmts) != 2 || syntax(stmts[1]) != "return nil" {
		return false
	}
	guard, ok := stmts[0].(*ast.IfStmt)
	return ok && syntax(guard.Init) == "owner, held := se.srv.locks[ds]" && syntax(guard.Cond) == "held && owner != se.id" &&
		len(guard.Body.List) == 1 && strings.HasPrefix(syntax(guard.Body.List[0]), "return &RPCError{")
}

func checkBuiltinOps(file *ast.File) (lockRejectsDirty, lockRejectsForeignConfirm, commitChecksBoth, cancelChecksBoth bool) {
	fn := findMethod(file, "session", "builtinLocked")
	if fn == nil || fn.Body == nil {
		return false, false, false, false
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		cc, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}
		for _, expr := range cc.List {
			lit, ok := expr.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			switch lit.Value {
			case `"lock"`:
				lockRejectsDirty, lockRejectsForeignConfirm = checkLockCase(cc.Body)
			case `"commit"`:
				commitChecksBoth = checkCommitCase(cc.Body)
			case `"cancel-commit"`:
				cancelChecksBoth = checkCommitCase(cc.Body)
			}
		}
		return true
	})
	return lockRejectsDirty, lockRejectsForeignConfirm, commitChecksBoth, cancelChecksBoth
}

// checkLockCase reports which guards return before the lock is granted.
func checkLockCase(stmts []ast.Stmt) (rejectsDirty, rejectsForeignConfirm bool) {
	for _, stmt := range stmts {
		if stmtAssignsMapField(stmt, "locks") {
			return rejectsDirty, rejectsForeignConfirm
		}
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok || !blockHasReturn(ifs.Body) {
			continue
		}
		if exprMentionsIdent(ifs.Cond, "Candidate") && exprMentionsSelector(ifs.Cond, "candidate") {
			rejectsDirty = true
		}
		if ifs.Init != nil && exprMentionsSelector(ifs.Init, "confirmed") &&
			exprMentionsIdent(ifs.Cond, "Running") && exprComparesOwnerNotSelf(ifs.Cond) {
			rejectsForeignConfirm = true
		}
	}
	return false, false
}

// exprComparesOwnerNotSelf reports whether e contains cc.sessionID != se.id.
func exprComparesOwnerNotSelf(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if b, ok := n.(*ast.BinaryExpr); ok && b.Op == token.NEQ &&
			exprMentionsSelector(b.X, "sessionID") && exprMentionsSelector(b.Y, "id") {
			found = true
		}
		return !found
	})
	return found
}

func checkCommitCase(stmts []ast.Stmt) bool {
	var checkedRunning, checkedCandidate bool
	for _, stmt := range stmts {
		if stmtMutatesField(stmt, "running") {
			break
		}
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok || !blockHasReturn(ifs.Body) {
			continue
		}
		checkNode := ast.Node(ifs.Cond)
		if ifs.Init != nil {
			checkNode = ifs
		}
		if nodeCallsWithIdentArg(checkNode, "notLockedByOtherLocked", "Running") {
			checkedRunning = true
		}
		if nodeCallsWithIdentArg(checkNode, "notLockedByOtherLocked", "Candidate") {
			checkedCandidate = true
		}
	}
	return checkedRunning && checkedCandidate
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

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(v.X)
	default:
		return ""
	}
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

func stmtCallsSelector(stmt ast.Stmt, field, method string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isSelectorCall(call, field, method) {
			found = true
			return false
		}
		return true
	})
	return found
}

func stmtCallsMethod(stmt ast.Stmt, method string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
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

func ifChecksCtxAndReturns(stmt ast.Stmt) bool {
	ifs, ok := stmt.(*ast.IfStmt)
	if !ok || !blockHasReturn(ifs.Body) {
		return false
	}
	hasCtxErr := false
	ast.Inspect(ifs.Cond, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isSelectorCall(call, "ctx", "Err") {
			hasCtxErr = true
			return false
		}
		return true
	})
	return hasCtxErr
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

func exprMentionsSelector(e ast.Node, selName string) bool {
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

func blockAssignsFieldNil(b *ast.BlockStmt, field string) bool {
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
			if id, ok := as.Rhs[i].(*ast.Ident); ok && id.Name == "nil" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func stmtAssignsMapField(stmt ast.Stmt, field string) bool {
	as, ok := stmt.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, lhs := range as.Lhs {
		idx, ok := lhs.(*ast.IndexExpr)
		if !ok {
			continue
		}
		if sel, ok := idx.X.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
			return true
		}
	}
	return false
}

func stmtMutatesField(stmt ast.Stmt, field string) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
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

func nodeCallsWithIdentArg(node ast.Node, method, argIdent string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != method {
			return true
		}
		for _, arg := range call.Args {
			if id, ok := arg.(*ast.Ident); ok && id.Name == argIdent {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "netconftest-session-protocol: "+format+"\n", args...)
	return 2
}
