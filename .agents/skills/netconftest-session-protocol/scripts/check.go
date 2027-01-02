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
	{Dir: "netconftest", Exclude: []string{"framing.go", "message.go"}, SHA256: "77761a9c25ce3e8aec6a3e66fa3bddcbb04892244d77013128ee98266fb57157"},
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
	strictDrift := flag.Bool("strict-drift", false, "exit non-zero if covered Go scopes drift from pinned SHA-256 digests")
	driftOnly := flag.Bool("drift-only", false, "check covered scope SHA-256 digests and Go AST facts without running TLC")
	exportDir := flag.String("export-dir", "", "optional scratch directory outside the repo to stage TLA+ files")
	workers := flag.Int("workers", min(max(runtime.NumCPU()/2, 1), 4), "number of TLC worker threads")
	flag.Parse()
	if *replay && *thorough {
		return failf("--replay and --thorough select different models")
	}

	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		return failf("resolve paths: runtime.Caller unavailable")
	}
	repoRoot, skillDir, err := checkscope.ResolvePaths(thisFile)
	if err != nil {
		return failf("resolve paths: %v", err)
	}

	driftReport, err := checkscope.CheckDigests(repoRoot, "Confirm NetconfSessionProtocol.tla describes every modified path, rerun --thorough,", coveredScopes, nil, *strictDrift || *driftOnly)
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

	if *driftOnly {
		ok := true
		if driftReport != "" {
			fmt.Fprintf(os.Stderr, "FAIL (--drift-only):\n%s", driftReport)
			ok = false
		}
		if failed := failedFacts(facts); len(failed) > 0 {
			fmt.Fprintf(os.Stderr, "FAIL (--drift-only): AST facts failed: %s\n", strings.Join(failed, ", "))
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
		tmp, err := os.MkdirTemp("", "antlion-netconf-tlc-*")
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
	javaTmp, err := os.MkdirTemp("", "antlion-tlc-tmp-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create java.io.tmpdir for %s: %v\n", modelName, err)
		return "", false
	}
	defer os.RemoveAll(javaTmp)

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

func failedFacts(f extractedFacts) []string {
	var out []string
	if !f.WmuIsChannelMutex {
		out = append(out, "WmuIsChannelMutex")
	}
	if f.RespondLockOrder != "outer" {
		out = append(out, fmt.Sprintf("RespondLockOrder=%q (want \"outer\")", f.RespondLockOrder))
	}
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"RespondChecksCtxUnderSrvMu", f.RespondChecksCtxUnderSrvMu},
		{"ParseErrLocksWmuAndChecksCtx", f.ParseErrLocksWmuAndChecksCtx},
		{"UnlockCandidateClearsDirty", f.UnlockCandidateClearsDirty},
		{"LockRejectsDirtyCandidate", f.LockRejectsDirtyCandidate},
		{"LockRejectsForeignConfirmedCommit", f.LockRejectsForeignConfirmedCommit},
		{"CommitChecksRunningAndCandidateLocks", f.CommitChecksRunningAndCandidateLocks},
		{"CancelCommitChecksLocks", f.CancelCommitChecksLocks},
		{"TeardownRollsBackConfirmed", f.TeardownRollsBackConfirmed},
		{"RespondRecordsUnderSrvMu", f.RespondRecordsUnderSrvMu},
		{"TeardownReleasesLocks", f.TeardownReleasesLocks},
		{"ConfirmTimerCallsRollback", f.ConfirmTimerCallsRollback},
		{"ConfirmTimerChecksIdentity", f.ConfirmTimerChecksIdentity},
		{"RollbackPreservesCandidate", f.RollbackPreservesCandidate},
	} {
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
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(tlaURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %s", tlaURL, resp.Status)
	}
	f, err := os.CreateTemp(filepath.Dir(targetJar), ".download-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != tlaSHA256 {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("tla2tools.jar SHA-256 mismatch: got %s, want %s", got, tlaSHA256)
	}
	if err := os.Rename(tmpPath, targetJar); err != nil {
		_ = os.Remove(tmpPath)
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
	pkgFile, err := checkscope.ParseMergedScope(fset, repoRoot, coveredScopes[0])
	if err != nil {
		return extractedFacts{}, err
	}

	var facts extractedFacts
	facts.WmuIsChannelMutex = checkWmuChannelMutex(pkgFile)
	facts.RespondLockOrder, facts.RespondChecksCtxUnderSrvMu, facts.RespondRecordsUnderSrvMu = checkRespondMethod(pkgFile)
	facts.ParseErrLocksWmuAndChecksCtx = checkHandleParseError(pkgFile)
	facts.UnlockCandidateClearsDirty = checkUnlockLocked(pkgFile)
	rollback, preservesCandidate := checkRollbackHelper(pkgFile)
	facts.TeardownRollsBackConfirmed = rollback && checkTeardownConfirmed(pkgFile)
	callsRollback, checksIdentity := checkConfirmTimer(pkgFile)
	facts.ConfirmTimerCallsRollback = rollback && callsRollback
	facts.ConfirmTimerChecksIdentity = checksIdentity
	facts.RollbackPreservesCandidate = preservesCandidate
	facts.TeardownReleasesLocks = checkTeardownLocks(pkgFile)
	facts.LockRejectsDirtyCandidate, facts.LockRejectsForeignConfirmedCommit, facts.CommitChecksRunningAndCandidateLocks, facts.CancelCommitChecksLocks = checkBuiltinOps(pkgFile)
	if !checkForeignLockGuard(pkgFile) || !checkWritableGuards(pkgFile) {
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
	lockAlias := ""
	for _, imp := range file.Imports {
		path, err := strconv.Unquote(imp.Path.Value)
		if err != nil || path != "github.com/amikai/antlion/internal/lock" {
			continue
		}
		if imp.Name == nil {
			lockAlias = "lock"
		} else if imp.Name.Name != "_" && imp.Name.Name != "." {
			lockAlias = imp.Name.Name
		}
	}
	if lockAlias == "" {
		return false
	}
	wantType := lockAlias + ".ChanMutex"
	wantInit := lockAlias + ".NewChanMutex()"
	var field, initialized bool
	for _, decl := range file.Decls {
		d, ok := decl.(*ast.GenDecl)
		if !ok || d.Tok != token.TYPE {
			continue
		}
		for _, spec := range d.Specs {
			ts := spec.(*ast.TypeSpec)
			if ts.Name.Name != "session" {
				continue
			}
			if st, ok := ts.Type.(*ast.StructType); ok {
				for _, f := range st.Fields.List {
					for _, name := range f.Names {
						if name.Name == "wmu" {
							field = syntax(f.Type) == wantType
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
						initialized = syntax(kv.Value) == wantInit
					}
				}
			}
			return true
		})
	}
	return field && initialized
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

func checkWritableGuards(file *ast.File) bool {
	if !writableLockedChecksForeignLock(file) {
		return false
	}
	if !datastoreWritersGuardTargets(body(file, "session", "editConfigLocked")) {
		return false
	}

	var copyGuarded, deleteGuarded, discardGuarded bool
	if fn := findMethod(file, "session", "builtinLocked"); fn != nil && fn.Body != nil {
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
				case `"copy-config"`:
					copyGuarded = datastoreWritersGuardTargets(cc.Body)
				case `"delete-config"`:
					deleteGuarded = datastoreWritersGuardTargets(cc.Body)
				case `"discard-changes"`:
					discardGuarded = discardChangesChecksCandidateLock(cc.Body)
				}
			}
			return true
		})
	}
	return copyGuarded && deleteGuarded && discardGuarded
}

func writableLockedChecksForeignLock(file *ast.File) bool {
	hasForeignCheck := false
	returnedDS := false
	for _, stmt := range body(file, "session", "writableLocked") {
		if ifChecksCallErrAndReturns(stmt, "se.notLockedByOtherLocked(ds)") {
			hasForeignCheck = true
			continue
		}
		if rs, ok := stmt.(*ast.ReturnStmt); ok && len(rs.Results) > 0 && syntax(rs.Results[0]) == "ds" {
			if !hasForeignCheck {
				return false
			}
			returnedDS = true
		}
	}
	return hasForeignCheck && returnedDS
}

func datastoreWritersGuardTargets(stmts []ast.Stmt) bool {
	pendingTarget, pendingErr := "", ""
	guardedTargets := map[string]bool{}
	sawWrite := false
	for _, stmt := range stmts {
		for _, field := range []string{"running", "candidate", "startup"} {
			if stmtMutatesField(stmt, field) {
				return false
			}
		}
		invalidWrite := false
		ast.Inspect(stmt, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "setConfigLocked" {
				return true
			}
			if len(call.Args) != 2 {
				invalidWrite = true
				return false
			}
			argID, ok := call.Args[0].(*ast.Ident)
			if !ok || !guardedTargets[argID.Name] {
				invalidWrite = true
				return false
			}
			sawWrite = true
			return true
		})
		if invalidWrite {
			return false
		}

		if as, ok := stmt.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					delete(guardedTargets, id.Name)
					if id.Name == pendingTarget || id.Name == pendingErr {
						pendingTarget, pendingErr = "", ""
					}
				}
			}
			if len(as.Lhs) == 2 && len(as.Rhs) == 1 {
				dsID, ok1 := as.Lhs[0].(*ast.Ident)
				errID, ok2 := as.Lhs[1].(*ast.Ident)
				call, ok3 := as.Rhs[0].(*ast.CallExpr)
				if ok1 && ok2 && ok3 && dsID.Name != "_" && errID.Name != "_" &&
					dsID.Name != errID.Name && isSelectorCall(call, "se", "writableLocked") {
					pendingTarget, pendingErr = dsID.Name, errID.Name
				}
			}
			continue
		}

		if ifs, ok := stmt.(*ast.IfStmt); ok && pendingErr != "" {
			if ifs.Init == nil && ifs.Else == nil &&
				syntax(ifs.Cond) == pendingErr+" != nil" && blockHasReturn(ifs.Body) {
				guardedTargets[pendingTarget] = true
				pendingTarget, pendingErr = "", ""
			}
		}
	}
	return sawWrite
}

func discardChangesChecksCandidateLock(stmts []ast.Stmt) bool {
	checkedCandidate := false
	sawReset := false
	for _, stmt := range stmts {
		if stmtMutatesField(stmt, "running") || stmtMutatesField(stmt, "startup") || stmtCallsMethod(stmt, "setConfigLocked") {
			return false
		}
		if stmtMutatesField(stmt, "candidate") {
			if !checkedCandidate {
				return false
			}
			sawReset = true
			continue
		}
		if ifChecksCallErrAndReturns(stmt, "se.notLockedByOtherLocked(Candidate)") {
			checkedCandidate = true
		}
	}
	return sawReset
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
		if stmtMutatesField(stmt, "running") || stmtCallsMethod(stmt, "commitLocked") || stmtCallsMethod(stmt, "cancelCommitLocked") {
			break
		}
		if ifChecksCallErrAndReturns(stmt, "se.notLockedByOtherLocked(Running)") {
			checkedRunning = true
		}
		if ifChecksCallErrAndReturns(stmt, "se.notLockedByOtherLocked(Candidate)") {
			checkedCandidate = true
		}
	}
	return checkedRunning && checkedCandidate
}

func ifChecksCallErrAndReturns(stmt ast.Stmt, wantCall string) bool {
	ifs, ok := stmt.(*ast.IfStmt)
	if !ok || ifs.Init == nil || ifs.Else != nil || !blockHasReturn(ifs.Body) {
		return false
	}
	as, ok := ifs.Init.(*ast.AssignStmt)
	if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
		return false
	}
	errID, ok := as.Lhs[0].(*ast.Ident)
	if !ok || errID.Name == "_" {
		return false
	}
	return syntax(as.Rhs[0]) == wantCall && syntax(ifs.Cond) == errID.Name+" != nil"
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

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "netconftest-session-protocol: "+format+"\n", args...)
	return 2
}
