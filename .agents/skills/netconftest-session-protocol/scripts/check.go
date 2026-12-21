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
	{path: "netconftest/server.go", sha256: "7c13c098b9a1c159eca6ede7612503c275f49898b011e5cbd2a117d670e27433"},
	{path: "netconftest/session.go", sha256: "624cd53c7e68728f275c1cc06bbe43cda6b45466312888fc69b488cf1dcb7b6b"},
	{path: "netconftest/ops.go", sha256: "b5523dbfdabd32b09568679fff3b5f89c35d14bbdc645761475bb24324eed3bd"},
}

type extractedFacts struct {
	WmuIsChannelMutex                    bool
	RespondLockOrder                     string
	RespondChecksCtxUnderSrvMu           bool
	ParseErrLocksWmuAndChecksCtx         bool
	UnlockCandidateClearsDirty           bool
	LockRejectsDirtyCandidate            bool
	CommitChecksRunningAndCandidateLocks bool
	CancelCommitChecksLocks              bool
	TeardownRollsBackConfirmed           bool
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
CommitChecksRunningAndCandidateLocks == %s
CancelCommitChecksLocks == %s
TeardownRollsBackConfirmed == %s
====
`,
		b(f.WmuIsChannelMutex),
		f.RespondLockOrder,
		b(f.RespondChecksCtxUnderSrvMu),
		b(f.ParseErrLocksWmuAndChecksCtx),
		b(f.UnlockCandidateClearsDirty),
		b(f.LockRejectsDirtyCandidate),
		b(f.CommitChecksRunningAndCandidateLocks),
		b(f.CancelCommitChecksLocks),
		b(f.TeardownRollsBackConfirmed),
	)
}

func main() {
	os.Exit(run())
}

func run() int {
	thorough := flag.Bool("thorough", false, "run MaxRPCs=3 6.95M-state sweep instead of fast MaxRPCs=2 check")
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
	fmt.Printf("  WmuIsChannelMutex                    = %v\n", facts.WmuIsChannelMutex)
	fmt.Printf("  RespondLockOrder                     = %q\n", facts.RespondLockOrder)
	fmt.Printf("  RespondChecksCtxUnderSrvMu           = %v\n", facts.RespondChecksCtxUnderSrvMu)
	fmt.Printf("  ParseErrLocksWmuAndChecksCtx         = %v\n", facts.ParseErrLocksWmuAndChecksCtx)
	fmt.Printf("  UnlockCandidateClearsDirty           = %v\n", facts.UnlockCandidateClearsDirty)
	fmt.Printf("  LockRejectsDirtyCandidate            = %v\n", facts.LockRejectsDirtyCandidate)
	fmt.Printf("  CommitChecksRunningAndCandidateLocks = %v\n", facts.CommitChecksRunningAndCandidateLocks)
	fmt.Printf("  CancelCommitChecksLocks              = %v\n", facts.CancelCommitChecksLocks)
	fmt.Printf("  TeardownRollsBackConfirmed           = %v\n", facts.TeardownRollsBackConfirmed)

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

	cfgName := "NetconfSessionProtocol.cfg"
	if *thorough {
		cfgName = "NetconfThorough.cfg"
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
		"NetconfSessionProtocol.tla",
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

	var facts extractedFacts
	facts.WmuIsChannelMutex = checkWmuChannelMutex(sessFile)
	facts.RespondLockOrder, facts.RespondChecksCtxUnderSrvMu = checkRespondMethod(sessFile)
	facts.ParseErrLocksWmuAndChecksCtx = checkHandleParseError(sessFile)
	facts.UnlockCandidateClearsDirty = checkUnlockLocked(sessFile)
	facts.TeardownRollsBackConfirmed = checkTeardownConfirmed(sessFile)
	facts.LockRejectsDirtyCandidate, facts.CommitChecksRunningAndCandidateLocks, facts.CancelCommitChecksLocks = checkBuiltinOps(opsFile)
	return facts, nil
}

func checkWmuChannelMutex(file *ast.File) bool {
	var wmuType string
	var chanLockHasSend bool
	var chanLockUsesSyncMu bool

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name.Name != "session" {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, field := range st.Fields.List {
					for _, name := range field.Names {
						if name.Name == "wmu" {
							wmuType = exprString(field.Type)
						}
					}
				}
			}
		case *ast.FuncDecl:
			if recvTypeName(d.Recv) == "chanMutex" && d.Name.Name == "Lock" && d.Body != nil {
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if _, ok := n.(*ast.SendStmt); ok {
						chanLockHasSend = true
					}
					if call, ok := n.(*ast.CallExpr); ok {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Lock" {
							chanLockUsesSyncMu = true
						}
					}
					return true
				})
			}
		}
	}
	return wmuType == "chanMutex" && chanLockHasSend && !chanLockUsesSyncMu
}

func checkRespondMethod(file *ast.File) (lockOrder string, checksCtx bool) {
	fn := findMethod(file, "session", "respond")
	if fn == nil || fn.Body == nil {
		return "write_only", false
	}

	wmuLockIdx := -1
	wmuDeferUnlock := false
	wmuUnlockIdx := -1
	srvMuLockIdx := -1
	srvMuUnlockIdx := -1
	writeIdx := -1
	effectIdx := -1

	for i, stmt := range fn.Body.List {
		if isDeferSelectorCall(stmt, "wmu", "Unlock") {
			wmuDeferUnlock = true
		}
		if wmuLockIdx < 0 && stmtCallsSelector(stmt, "wmu", "Lock") {
			wmuLockIdx = i
		}
		if stmtCallsSelector(stmt, "wmu", "Unlock") {
			wmuUnlockIdx = i
		}
		if srvMuLockIdx < 0 && stmtCallsSelector(stmt, "mu", "Lock") {
			srvMuLockIdx = i
		}
		if srvMuLockIdx >= 0 && srvMuUnlockIdx < 0 && isTopLevelSelectorCall(stmt, "mu", "Unlock") {
			srvMuUnlockIdx = i
		}
		if effectIdx < 0 && (stmtCallsMethod(stmt, "builtinLocked") || stmtCallsMethod(stmt, "recordLocked")) {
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
	return lockOrder, checksCtx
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
		if wmuLockIdx < 0 && stmtCallsSelector(stmt, "wmu", "Lock") {
			wmuLockIdx = i
		}
		if stmtCallsSelector(stmt, "wmu", "Unlock") {
			wmuUnlockIdx = i
		}
		if srvMuLockIdx < 0 && stmtCallsSelector(stmt, "mu", "Lock") {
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

func checkTeardownConfirmed(file *ast.File) bool {
	fn := findMethod(file, "session", "teardownLocked")
	if fn == nil || fn.Body == nil {
		return false
	}
	var checksConfirmed, checksPersist, callsRollback bool
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.SelectorExpr:
			if v.Sel.Name == "confirmed" {
				checksConfirmed = true
			}
			if v.Sel.Name == "hasPersist" {
				checksPersist = true
			}
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "rollbackConfirmedLocked" {
				callsRollback = true
			}
		}
		return true
	})
	return checksConfirmed && checksPersist && callsRollback
}

func checkBuiltinOps(file *ast.File) (lockRejectsDirty, commitChecksBoth, cancelChecksBoth bool) {
	fn := findMethod(file, "session", "builtinLocked")
	if fn == nil || fn.Body == nil {
		return false, false, false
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
				lockRejectsDirty = checkLockCase(cc.Body)
			case `"commit"`:
				commitChecksBoth = checkCommitCase(cc.Body)
			case `"cancel-commit"`:
				cancelChecksBoth = checkCommitCase(cc.Body)
			}
		}
		return true
	})
	return lockRejectsDirty, commitChecksBoth, cancelChecksBoth
}

func checkLockCase(stmts []ast.Stmt) bool {
	for _, stmt := range stmts {
		if stmtAssignsMapField(stmt, "locks") {
			return false
		}
		ifs, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		if exprMentionsIdent(ifs.Cond, "Candidate") && exprMentionsSelector(ifs.Cond, "candidate") && blockHasReturn(ifs.Body) {
			return true
		}
	}
	return false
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
