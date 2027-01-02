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
	{Dir: "dnstest", SHA256: "71f301fa427489d73da46bd2c417d07d376f653d57e5d41dd879cab65254fbe7"},
	{Dir: "modbustest", SHA256: "4eec9237c330b6fdbd9c8ccae1678ee93ae9abaf0ee9cac38c0b8617879b97ce"},
	{Dir: "netconftest", SHA256: "2f04079af2e63aa6cc646753d7de63da71890da11db2e3885b8fc02badc8204e"},
	{Dir: "ntptest", SHA256: "e7ee800b3ceed7f0975e1011ceb3b9b83cb03e409b0132caa1902686427eb7ad"},
	{Dir: "radiustest", SHA256: "c7a10d9e5075ecc53b0e3f90752ad1e5481eb9d0fc6354e1a09fdec202b83dee"},
	{Dir: "restconftest", SHA256: "738886e136c7a742349196edaea773443fad963fc1f2d279531e8811e42786e8"},
	{Dir: "smtptest", SHA256: "38cc1f0e2c55f7a465576881cb7b483cca3d08a40f376b3ae019641b839d2b3c"},
	{Dir: "snmptest", SHA256: "152eb828c4fea02cad8adef274871d46ea5685e8f85221fe2862056c3bb07fdd"},
	{Dir: "sshtest", SHA256: "033a4ca3fafe427b5f15c39a04f35f29dd818d60cd04285f3ac93772f086e33e"},
	{Dir: "syslogtest", SHA256: "2b28a557e33d89c704b86f21a858c4262e69045b9661c160452766219cb31aff"},
	{Dir: "tacacstest", SHA256: "61061d585117c2b090eb4843c0ec3fa5f1bf3c65c952aec896355b78ed4858ef"},
}

type waitStyle int

const (
	styleAfterSelect waitStyle = iota
	styleBeforeLock
)

type recordSite struct {
	recv             string // receiver type ("Server", "Agent", "TrapReceiver")
	method           string // method on server that locks mu and broadcasts
	coreCall         string // optional method name called on receiver.core (e.g. "recordQuery", "commit")
	coreMutateMethod string // optional method on coreRecv that actually mutates the slice (defaults to coreCall)
	alreadyLocked    bool   // true for netconftest.Server.recordLocked
	lockedCallers    []struct{ recv, method string }
}

type serverSpec struct {
	name        string
	pkg         string
	recv        string
	waitMethod  string
	predParam   string // "pred" or "match"
	resetMethod string
	coreRecv    string
	coreReset   string
	genField    string // field path relative to receiver (e.g. "core.reqGen", "rpcGen")
	sliceField  string // field path relative to receiver (e.g. "core.queries", "rpcs")
	coreSlice   string
	coreGen     string // gen field name on coreRecv (when coreReset != "")
	recordSites []recordSite
	inlineServe bool
	outOfOrder  bool
	waitStyle   waitStyle
}

var servers = []serverSpec{
	{
		name:        "dnstest.Server",
		pkg:         "dnstest",
		recv:        "Server",
		waitMethod:  "WaitForQuery",
		predParam:   "pred",
		resetMethod: "ResetQueries",
		coreRecv:    "serverCore",
		coreReset:   "resetQueries",
		genField:    "core.reqGen",
		sliceField:  "core.queries",
		coreSlice:   "queries",
		coreGen:     "reqGen",
		recordSites: []recordSite{
			{recv: "Server", method: "finishQuery", coreCall: "recordQuery"},
		},
		outOfOrder: true,
		waitStyle:  styleAfterSelect,
	},
	{
		name:        "modbustest.Server",
		pkg:         "modbustest",
		recv:        "Server",
		waitMethod:  "WaitForRequest",
		predParam:   "pred",
		resetMethod: "ResetRequests",
		coreRecv:    "serverCore",
		coreReset:   "resetRequests",
		genField:    "core.reqGen",
		sliceField:  "core.requests",
		coreSlice:   "requests",
		coreGen:     "reqGen",
		recordSites: []recordSite{
			{recv: "Server", method: "handleConn", coreCall: "commit", coreMutateMethod: "recordCommitted"},
		},
		outOfOrder: true,
		waitStyle:  styleAfterSelect,
	},
	{
		name:        "netconftest.Server",
		pkg:         "netconftest",
		recv:        "Server",
		waitMethod:  "WaitForRPC",
		predParam:   "match",
		resetMethod: "ResetRPCs",
		genField:    "rpcGen",
		sliceField:  "rpcs",
		recordSites: []recordSite{
			{
				recv:          "Server",
				method:        "recordLocked",
				alreadyLocked: true,
				lockedCallers: []struct{ recv, method string }{
					{recv: "session", method: "respond"},
					{recv: "session", method: "abortWith"},
				},
			},
		},
		inlineServe: true,
		outOfOrder:  false,
		waitStyle:   styleAfterSelect,
	},
	{
		name:        "ntptest.Server",
		pkg:         "ntptest",
		recv:        "Server",
		waitMethod:  "WaitForRequest",
		predParam:   "pred",
		resetMethod: "ResetRequests",
		coreRecv:    "serverCore",
		coreReset:   "resetRequests",
		genField:    "core.reqGen",
		sliceField:  "core.requests",
		coreSlice:   "requests",
		coreGen:     "reqGen",
		recordSites: []recordSite{
			{recv: "Server", method: "recordRequest", coreCall: "recordRequest"},
		},
		outOfOrder: true,
		waitStyle:  styleAfterSelect,
	},
	{
		name:        "radiustest.Server",
		pkg:         "radiustest",
		recv:        "Server",
		waitMethod:  "WaitForRequest",
		predParam:   "pred",
		resetMethod: "ResetRequests",
		coreRecv:    "serverCore",
		coreReset:   "resetRequests",
		genField:    "core.reqGen",
		sliceField:  "core.requests",
		coreSlice:   "requests",
		coreGen:     "reqGen",
		recordSites: []recordSite{
			{recv: "Server", method: "recordRequest", coreCall: "recordRequest"},
		},
		outOfOrder: true,
		waitStyle:  styleAfterSelect,
	},
	{
		name:        "restconftest.Server",
		pkg:         "restconftest",
		recv:        "Server",
		waitMethod:  "WaitForRequest",
		predParam:   "pred",
		resetMethod: "ResetRequests",
		genField:    "reqGen",
		sliceField:  "requests",
		recordSites: []recordSite{
			{recv: "Server", method: "recordOversized"},
			{recv: "Server", method: "recordExchange"},
		},
		outOfOrder: false,
		waitStyle:  styleAfterSelect,
	},
	{
		name:        "smtptest.Server",
		pkg:         "smtptest",
		recv:        "Server",
		waitMethod:  "WaitFor",
		predParam:   "match",
		resetMethod: "Reset",
		genField:    "gen",
		sliceField:  "msgs",
		recordSites: []recordSite{
			{recv: "Server", method: "record"},
		},
		outOfOrder: false,
		waitStyle:  styleAfterSelect,
	},
	{
		name:        "snmptest.Agent",
		pkg:         "snmptest",
		recv:        "Agent",
		waitMethod:  "WaitForRequest",
		predParam:   "pred",
		resetMethod: "ResetRequests",
		coreRecv:    "agentCore",
		coreReset:   "resetRequests",
		genField:    "core.reqGen",
		sliceField:  "core.requests",
		coreSlice:   "requests",
		coreGen:     "reqGen",
		recordSites: []recordSite{
			{recv: "Agent", method: "handleDatagram", coreCall: "accept", coreMutateMethod: "recordRequest"},
		},
		outOfOrder: false,
		waitStyle:  styleBeforeLock,
	},
	{
		name:        "snmptest.TrapReceiver",
		pkg:         "snmptest",
		recv:        "TrapReceiver",
		waitMethod:  "WaitFor",
		predParam:   "pred",
		resetMethod: "Reset",
		coreRecv:    "trapCore",
		coreReset:   "reset",
		genField:    "core.gen",
		sliceField:  "core.traps",
		coreSlice:   "traps",
		coreGen:     "gen",
		recordSites: []recordSite{
			{recv: "TrapReceiver", method: "recordTrap", coreCall: "recordTrap"},
		},
		outOfOrder: false,
		waitStyle:  styleBeforeLock,
	},
	{
		name:        "sshtest.Server",
		pkg:         "sshtest",
		recv:        "Server",
		waitMethod:  "WaitForCommand",
		predParam:   "match",
		resetMethod: "ResetCommands",
		genField:    "commandGen",
		sliceField:  "commands",
		recordSites: []recordSite{
			{recv: "Server", method: "record"},
		},
		inlineServe: true,
		outOfOrder:  false,
		waitStyle:   styleAfterSelect,
	},
	{
		name:        "syslogtest.Server",
		pkg:         "syslogtest",
		recv:        "Server",
		waitMethod:  "WaitFor",
		predParam:   "match",
		resetMethod: "Reset",
		coreRecv:    "serverCore",
		coreReset:   "reset",
		genField:    "core.gen",
		sliceField:  "core.msgs",
		coreSlice:   "msgs",
		coreGen:     "gen",
		recordSites: []recordSite{
			{recv: "Server", method: "record", coreCall: "record"},
		},
		outOfOrder: false,
		waitStyle:  styleAfterSelect,
	},
	{
		name:        "tacacstest.Server",
		pkg:         "tacacstest",
		recv:        "Server",
		waitMethod:  "WaitForRequest",
		predParam:   "pred",
		resetMethod: "ResetRequests",
		genField:    "reqGen",
		sliceField:  "requests",
		recordSites: []recordSite{
			{recv: "Server", method: "recordRequest"},
		},
		outOfOrder: true,
		waitStyle:  styleAfterSelect,
	},
}

type extractedFacts struct {
	BroadcastClosesBeforeReplace    bool
	RecordBroadcastsUnderMu         bool
	ResetIncrementsGenAndBroadcasts bool
	CloseAndFailServeBroadcast      bool
	WaitForSnapshotsChanUnderMu     bool
	WaitForResetsCursorOnGenChange  bool
	WaitForRescansAfterCtxDone      bool
	OutOfOrderServersTrackSeenSeq   bool
}

func (f extractedFacts) renderTLA() string {
	b := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	return fmt.Sprintf(`---- MODULE CodeFacts ----
BroadcastClosesBeforeReplace == %s
RecordBroadcastsUnderMu == %s
ResetIncrementsGenAndBroadcasts == %s
CloseAndFailServeBroadcast == %s
WaitForSnapshotsChanUnderMu == %s
WaitForResetsCursorOnGenChange == %s
WaitForRescansAfterCtxDone == %s
OutOfOrderServersTrackSeenSeq == %s
====
`,
		b(f.BroadcastClosesBeforeReplace),
		b(f.RecordBroadcastsUnderMu),
		b(f.ResetIncrementsGenAndBroadcasts),
		b(f.CloseAndFailServeBroadcast),
		b(f.WaitForSnapshotsChanUnderMu),
		b(f.WaitForResetsCursorOnGenChange),
		b(f.WaitForRescansAfterCtxDone),
		b(f.OutOfOrderServersTrackSeenSeq),
	)
}

func main() {
	os.Exit(run())
}

func run() int {
	thorough := flag.Bool("thorough", false, "run MaxRecords=3, MaxResets=2 thorough sweep instead of fast default check")
	strictDrift := flag.Bool("strict-drift", false, "exit non-zero if covered Go scopes drift from pinned SHA-256 digests")
	driftOnly := flag.Bool("drift-only", false, "check covered scope SHA-256 digests and Go AST facts without running TLC")
	exportDir := flag.String("export-dir", "", "optional scratch directory outside the repo to stage TLA+ files")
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

	driftReport, err := checkscope.CheckDigests(repoRoot, "Confirm WaitForNotification.tla describes every modified path, rerun --thorough,", coveredScopes, coveredRecvFilters(), *strictDrift || *driftOnly)
	if err != nil {
		return failf("check covered digests: %v", err)
	}

	facts, notes, err := extractCodeFacts(repoRoot)
	if err != nil {
		return failf("extract Go AST facts: %v", err)
	}
	fmt.Printf("Extracted Go AST facts (12 servers across 11 packages):\n")
	fmt.Printf("  BroadcastClosesBeforeReplace    = %v\n", facts.BroadcastClosesBeforeReplace)
	fmt.Printf("  RecordBroadcastsUnderMu         = %v\n", facts.RecordBroadcastsUnderMu)
	fmt.Printf("  ResetIncrementsGenAndBroadcasts = %v\n", facts.ResetIncrementsGenAndBroadcasts)
	fmt.Printf("  CloseAndFailServeBroadcast      = %v\n", facts.CloseAndFailServeBroadcast)
	fmt.Printf("  WaitForSnapshotsChanUnderMu     = %v\n", facts.WaitForSnapshotsChanUnderMu)
	fmt.Printf("  WaitForResetsCursorOnGenChange  = %v\n", facts.WaitForResetsCursorOnGenChange)
	fmt.Printf("  WaitForRescansAfterCtxDone      = %v\n", facts.WaitForRescansAfterCtxDone)
	fmt.Printf("  OutOfOrderServersTrackSeenSeq   = %v\n", facts.OutOfOrderServersTrackSeenSeq)
	for _, n := range notes {
		fmt.Printf("  AST detail: %s\n", n)
	}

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
		tmp, err := os.MkdirTemp("", "antlion-waitfor-tlc-*")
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
		"WaitForNotification.tla",
		"WaitForNotification.cfg",
		"WaitForNotificationThorough.cfg",
		"WaitForNotificationChart.cfg",
		"WaitForNotificationView.mjs",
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

	cfgName := "WaitForNotification.cfg"
	if *thorough {
		cfgName = "WaitForNotificationThorough.cfg"
	}

	if _, ok := runModel(stageDir, jarPath, "WaitForNotification.tla", cfgName, *workers); !ok {
		return 1
	}
	if *strictDrift && driftReport != "" {
		fmt.Fprintf(os.Stderr, "FAIL (--strict-drift):\n%s", driftReport)
		return 1
	}
	return 0
}

func runModel(stageDir, jarPath, modelName, cfgName string, workers int) (string, bool) {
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
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"BroadcastClosesBeforeReplace", f.BroadcastClosesBeforeReplace},
		{"RecordBroadcastsUnderMu", f.RecordBroadcastsUnderMu},
		{"ResetIncrementsGenAndBroadcasts", f.ResetIncrementsGenAndBroadcasts},
		{"CloseAndFailServeBroadcast", f.CloseAndFailServeBroadcast},
		{"WaitForSnapshotsChanUnderMu", f.WaitForSnapshotsChanUnderMu},
		{"WaitForResetsCursorOnGenChange", f.WaitForResetsCursorOnGenChange},
		{"WaitForRescansAfterCtxDone", f.WaitForRescansAfterCtxDone},
		{"OutOfOrderServersTrackSeenSeq", f.OutOfOrderServersTrackSeenSeq},
	} {
		if !c.ok {
			out = append(out, c.name)
		}
	}
	return out
}

func coveredRecvFilters() map[string]map[string]bool {
	filters := make(map[string]map[string]bool)
	for _, sp := range servers {
		set := filters[sp.pkg]
		if set == nil {
			set = make(map[string]bool)
			filters[sp.pkg] = set
		}
		set[sp.recv] = true
		if sp.coreRecv != "" {
			set[sp.coreRecv] = true
		}
		for _, rs := range sp.recordSites {
			set[rs.recv] = true
			for _, lc := range rs.lockedCallers {
				if lc.recv != "" {
					set[lc.recv] = true
				}
			}
		}
	}
	return filters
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

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	return 1
}

// ---------------------------------------------------------------------------
// Go AST Fact Extraction across all 12 servers
// ---------------------------------------------------------------------------

func extractCodeFacts(repoRoot string) (extractedFacts, []string, error) {
	fset := token.NewFileSet()
	parsedPkg := make(map[string]*ast.File, len(coveredScopes))
	for _, sc := range coveredScopes {
		af, err := checkscope.ParseMergedPackage(fset, repoRoot, sc.Dir)
		if err != nil {
			return extractedFacts{}, nil, err
		}
		parsedPkg[sc.Dir] = af
	}

	facts := extractedFacts{
		BroadcastClosesBeforeReplace:    true,
		RecordBroadcastsUnderMu:         true,
		ResetIncrementsGenAndBroadcasts: true,
		CloseAndFailServeBroadcast:      true,
		WaitForSnapshotsChanUnderMu:     true,
		WaitForResetsCursorOnGenChange:  true,
		WaitForRescansAfterCtxDone:      true,
		OutOfOrderServersTrackSeenSeq:   true,
	}
	var notes []string
	failFact := func(target *bool, srv, factName, detail string) {
		*target = false
		notes = append(notes, fmt.Sprintf("%s failed %s: %s", srv, factName, detail))
	}

	for _, sp := range servers {
		pkgAST := parsedPkg[sp.pkg]

		if ok, reason := checkBroadcastAndWaitChan(pkgAST, sp); !ok {
			failFact(&facts.BroadcastClosesBeforeReplace, sp.name, "BroadcastClosesBeforeReplace", reason)
		}
		if ok, reason := checkRecordBroadcasts(pkgAST, sp); !ok {
			failFact(&facts.RecordBroadcastsUnderMu, sp.name, "RecordBroadcastsUnderMu", reason)
		}
		if ok, reason := checkReset(pkgAST, pkgAST, sp); !ok {
			failFact(&facts.ResetIncrementsGenAndBroadcasts, sp.name, "ResetIncrementsGenAndBroadcasts", reason)
		}
		if ok, reason := checkCloseAndFailServe(pkgAST, sp); !ok {
			failFact(&facts.CloseAndFailServeBroadcast, sp.name, "CloseAndFailServeBroadcast", reason)
		}
		if ok, reason := checkWaitForChanUnderMu(pkgAST, sp); !ok {
			failFact(&facts.WaitForSnapshotsChanUnderMu, sp.name, "WaitForSnapshotsChanUnderMu", reason)
		}
		if ok, reason := checkWaitForGenReset(pkgAST, sp); !ok {
			failFact(&facts.WaitForResetsCursorOnGenChange, sp.name, "WaitForResetsCursorOnGenChange", reason)
		}
		if ok, reason := checkWaitForCtxRescan(pkgAST, sp); !ok {
			failFact(&facts.WaitForRescansAfterCtxDone, sp.name, "WaitForRescansAfterCtxDone", reason)
		}
		if ok, reason := checkOutOfOrderTracking(pkgAST, pkgAST, sp); !ok {
			failFact(&facts.OutOfOrderServersTrackSeenSeq, sp.name, "OutOfOrderServersTrackSeenSeq", reason)
		}
	}

	return facts, notes, nil
}

// ---------------------------------------------------------------------------
// Fact 1: BroadcastClosesBeforeReplace
// ---------------------------------------------------------------------------

func checkBroadcastAndWaitChan(file *ast.File, sp serverSpec) (bool, string) {
	bFn := findMethod(file, sp.recv, "broadcastLocked")
	if bFn == nil || bFn.Body == nil {
		return false, "missing broadcastLocked"
	}
	r := recvName(bFn)
	if r == "" {
		return false, "unnamed receiver in broadcastLocked"
	}
	notifyExpr := r + ".notify"
	closeCall := "close(" + notifyExpr + ")"
	makeAssign := notifyExpr + " = make(chan struct{})"
	notNilCond := notifyExpr + " != nil"

	stmts := bFn.Body.List
	broadcastOK := false
	if len(stmts) == 1 {
		// Form A: if r.notify != nil { close(r.notify); r.notify = make(chan struct{}) }
		if ifs, ok := stmts[0].(*ast.IfStmt); ok && syntax(ifs.Cond) == notNilCond && ifs.Else == nil {
			closeIdx, makeIdx := -1, -1
			for i, st := range ifs.Body.List {
				s := syntax(st)
				if s == closeCall && closeIdx < 0 {
					closeIdx = i
				}
				if s == makeAssign && makeIdx < 0 {
					makeIdx = i
				}
			}
			broadcastOK = closeIdx >= 0 && makeIdx > closeIdx
		}
	} else if len(stmts) == 2 {
		// Form B: if r.notify != nil { close(r.notify) }; r.notify = make(chan struct{})
		if ifs, ok := stmts[0].(*ast.IfStmt); ok && syntax(ifs.Cond) == notNilCond && ifs.Else == nil {
			hasClose := len(ifs.Body.List) == 1 && syntax(ifs.Body.List[0]) == closeCall
			broadcastOK = hasClose && syntax(stmts[1]) == makeAssign
		}
	}
	if !broadcastOK {
		return false, "broadcastLocked must close notify strictly before replacing it with make(chan struct{})"
	}

	wFn := findMethod(file, sp.recv, "waitChanLocked")
	if wFn == nil || wFn.Body == nil {
		return false, "missing waitChanLocked"
	}
	wr := recvName(wFn)
	wNotify := wr + ".notify"
	wMake := wNotify + " = make(chan struct{})"
	wNilCond := wNotify + " == nil"
	if len(wFn.Body.List) != 2 {
		return false, "unexpected waitChanLocked structure"
	}
	ifs, ok := wFn.Body.List[0].(*ast.IfStmt)
	if !ok || syntax(ifs.Cond) != wNilCond || len(ifs.Body.List) != 1 || syntax(ifs.Body.List[0]) != wMake {
		return false, "waitChanLocked must initialize nil notify channel"
	}
	if syntax(wFn.Body.List[1]) != "return "+wNotify {
		return false, "waitChanLocked must return notify channel"
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// Fact 2: RecordBroadcastsUnderMu
// ---------------------------------------------------------------------------

func checkRecordBroadcasts(pkgAF *ast.File, sp serverSpec) (bool, string) {
	for _, site := range sp.recordSites {
		if pkgAF == nil {
			return false, "missing parsed package " + sp.pkg
		}
		fn := findMethod(pkgAF, site.recv, site.method)
		if fn == nil || fn.Body == nil {
			return false, fmt.Sprintf("missing (%s).%s", site.recv, site.method)
		}
		r := recvName(fn)
		if r == "" {
			return false, fmt.Sprintf("unnamed receiver in %s", site.method)
		}
		bcast := r + ".broadcastLocked()"

		if site.alreadyLocked {
			// Verify the locked helper itself mutates the slice and calls broadcastLocked.
			sliceExpr := r + "." + sp.sliceField
			mutIdx, bcastIdx := -1, -1
			for i, st := range fn.Body.List {
				if mutIdx < 0 && stmtMutatesSlice(st, sliceExpr) {
					mutIdx = i
				}
				if bcastIdx < 0 && syntax(st) == bcast {
					bcastIdx = i
				}
			}
			if mutIdx < 0 || bcastIdx <= mutIdx {
				return false, fmt.Sprintf("%s must append to %s before calling %s", site.method, sliceExpr, bcast)
			}
			// Verify every listed caller invokes it under Server.mu.
			for _, caller := range site.lockedCallers {
				cfn := findMethod(pkgAF, caller.recv, caller.method)
				if cfn == nil || cfn.Body == nil {
					return false, fmt.Sprintf("missing caller (%s).%s", caller.recv, caller.method)
				}
				sections := findMuCriticalSections(cfn.Body.List, "s.mu")
				found := false
				for _, sec := range sections {
					if stmtsContainCall(sec, "recordLocked") {
						found = true
						break
					}
				}
				if !found {
					return false, fmt.Sprintf("caller %s does not call %s under s.mu", caller.method, site.method)
				}
			}
			continue
		}

		sections := findMuCriticalSections(fn.Body.List, r+".mu")
		if len(sections) == 0 {
			return false, fmt.Sprintf("%s has no %s.mu critical section", site.method, r)
		}

		matchedSection := false
		for _, sec := range sections {
			if site.coreCall != "" {
				callName := r + ".core." + site.coreCall
				if !stmtsContainExprPrefix(sec, callName+"(") {
					continue
				}
				if sectionRecordsAndBroadcasts(sec, r, func(st ast.Stmt) bool {
					return stmtContainsExprPrefix(st, callName+"(")
				}, bcast) {
					matchedSection = true
					break
				}
			} else {
				sliceExpr := r + "." + sp.sliceField
				if !stmtsMutateSlice(sec, sliceExpr) {
					continue
				}
				if sectionRecordsAndBroadcasts(sec, r, func(st ast.Stmt) bool {
					return stmtMutatesSlice(st, sliceExpr)
				}, bcast) {
					matchedSection = true
					break
				}
			}
		}
		if !matchedSection {
			return false, fmt.Sprintf("%s does not record and call %s in the same %s.mu critical section", site.method, bcast, r)
		}

		// Also verify the core helper actually appends/inserts to the core slice.
		if site.coreCall != "" {
			mutateMethod := site.coreMutateMethod
			if mutateMethod == "" {
				mutateMethod = site.coreCall
			}
			if site.coreMutateMethod != "" && site.coreMutateMethod != site.coreCall {
				// Verify coreCall invokes coreMutateMethod.
				entryFn := findMethod(pkgAF, sp.coreRecv, site.coreCall)
				if entryFn == nil || entryFn.Body == nil || !stmtsContainCall(entryFn.Body.List, mutateMethod) {
					return false, fmt.Sprintf("(%s).%s does not call %s", sp.coreRecv, site.coreCall, mutateMethod)
				}
			}
			mutFn := findMethod(pkgAF, sp.coreRecv, mutateMethod)
			if mutFn == nil || mutFn.Body == nil {
				return false, fmt.Sprintf("missing (%s).%s", sp.coreRecv, mutateMethod)
			}
			cr := recvName(mutFn)
			if !stmtsMutateSlice(mutFn.Body.List, cr+"."+sp.coreSlice) {
				return false, fmt.Sprintf("(%s).%s does not mutate %s.%s", sp.coreRecv, mutateMethod, cr, sp.coreSlice)
			}
		}
	}
	return true, ""
}

// sectionRecordsAndBroadcasts checks that inside a mu critical section, the
// record action and broadcastLocked() execute together under the same !closed
// condition (either both top-level after an early `if r.closed` return, both
// inside `if !r.closed { ... }`, or top-level record(now, !r.closed, ...) followed
// by `if !r.closed { r.broadcastLocked() }`).
func sectionRecordsAndBroadcasts(sec []ast.Stmt, r string, isRecord func(ast.Stmt) bool, bcast string) bool {
	// Case 1: both at top level of critical section, with broadcast after record.
	recIdx, bcastIdx := -1, -1
	for i, st := range sec {
		if recIdx < 0 && isRecord(st) {
			recIdx = i
		}
		if bcastIdx < 0 && syntax(st) == bcast {
			bcastIdx = i
		}
	}
	if recIdx >= 0 && bcastIdx > recIdx {
		return true
	}

	// Case 2: both inside the same `if !r.closed { ... }` block.
	notClosed := "!" + r + ".closed"
	for _, st := range sec {
		ifs, ok := st.(*ast.IfStmt)
		if !ok || syntax(ifs.Cond) != notClosed || ifs.Else != nil {
			continue
		}
		subRec, subBcast := -1, -1
		for i, inner := range ifs.Body.List {
			if subRec < 0 && isRecord(inner) {
				subRec = i
			}
			if subBcast < 0 && syntax(inner) == bcast {
				subBcast = i
			}
		}
		if subRec >= 0 && subBcast > subRec {
			return true
		}
	}

	// Case 3 (snmptest.TrapReceiver.recordTrap): top-level record call followed by `if !r.closed { r.broadcastLocked() }`.
	if recIdx >= 0 {
		for i := recIdx + 1; i < len(sec); i++ {
			if ifs, ok := sec[i].(*ast.IfStmt); ok && syntax(ifs.Cond) == notClosed && ifs.Else == nil {
				if len(ifs.Body.List) == 1 && syntax(ifs.Body.List[0]) == bcast {
					return true
				}
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Fact 3: ResetIncrementsGenAndBroadcasts
// ---------------------------------------------------------------------------

func checkReset(srvFile, coreFile *ast.File, sp serverSpec) (bool, string) {
	fn := findMethod(srvFile, sp.recv, sp.resetMethod)
	if fn == nil || fn.Body == nil {
		return false, "missing " + sp.resetMethod
	}
	r := recvName(fn)
	sections := findMuCriticalSections(fn.Body.List, r+".mu")
	if len(sections) != 1 {
		return false, fmt.Sprintf("%s must have one %s.mu critical section", sp.resetMethod, r)
	}
	sec := sections[0]
	bcast := r + ".broadcastLocked()"

	if sp.coreReset != "" {
		callStr := r + ".core." + sp.coreReset + "()"
		resetIdx, bcastIdx := -1, -1
		for i, st := range sec {
			if syntax(st) == callStr {
				resetIdx = i
			}
			if syntax(st) == bcast {
				bcastIdx = i
			}
		}
		if resetIdx < 0 || bcastIdx <= resetIdx {
			return false, fmt.Sprintf("%s must call %s before %s under mu", sp.resetMethod, callStr, bcast)
		}
		cfn := findMethod(coreFile, sp.coreRecv, sp.coreReset)
		if cfn == nil || cfn.Body == nil {
			return false, fmt.Sprintf("missing (%s).%s", sp.coreRecv, sp.coreReset)
		}
		cr := recvName(cfn)
		clearsSlice, incGen := false, false
		for _, st := range cfn.Body.List {
			s := syntax(st)
			if s == cr+"."+sp.coreSlice+" = nil" {
				clearsSlice = true
			}
			if s == cr+"."+sp.coreGen+"++" {
				incGen = true
			}
		}
		if !clearsSlice || !incGen {
			return false, fmt.Sprintf("(%s).%s must clear %s and increment %s", sp.coreRecv, sp.coreReset, sp.coreSlice, sp.coreGen)
		}
		return true, ""
	}

	sliceNil := r + "." + sp.sliceField + " = nil"
	genInc := r + "." + sp.genField + "++"
	clearsSlice, incGen, hasBcast := false, false, false
	for _, st := range sec {
		switch syntax(st) {
		case sliceNil:
			clearsSlice = true
		case genInc:
			incGen = true
		case bcast:
			hasBcast = true
		}
	}
	if !clearsSlice || !incGen || !hasBcast {
		return false, fmt.Sprintf("%s must clear %s, increment %s, and call %s under mu", sp.resetMethod, sp.sliceField, sp.genField, bcast)
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// Fact 4: CloseAndFailServeBroadcast
// ---------------------------------------------------------------------------

func checkCloseAndFailServe(srvFile *ast.File, sp serverSpec) (bool, string) {
	closeFn := findMethod(srvFile, sp.recv, "Close")
	if closeFn == nil || closeFn.Body == nil {
		return false, "missing Close"
	}
	r := recvName(closeFn)
	sections := findMuCriticalSections(closeFn.Body.List, r+".mu")
	if len(sections) == 0 {
		return false, "Close has no mu critical section"
	}
	sec := sections[0]
	closedIdx, bcastIdx := -1, -1
	for i, st := range sec {
		switch syntax(st) {
		case r + ".closed = true":
			closedIdx = i
		case r + ".broadcastLocked()":
			bcastIdx = i
		}
	}
	if closedIdx < 0 || bcastIdx <= closedIdx {
		return false, "Close must set closed = true and call broadcastLocked() under mu"
	}

	if !sp.inlineServe {
		failFn := findMethod(srvFile, sp.recv, "failServe")
		if failFn == nil || failFn.Body == nil {
			return false, "missing failServe"
		}
		fr := recvName(failFn)
		fSecs := findMuCriticalSections(failFn.Body.List, fr+".mu")
		if len(fSecs) != 1 {
			return false, "failServe must have one mu critical section"
		}
		found := false
		for _, st := range fSecs[0] {
			ifs, ok := st.(*ast.IfStmt)
			if !ok {
				continue
			}
			wantCond := "!" + fr + ".closed && " + fr + ".serveErr == nil"
			if syntax(ifs.Cond) != wantCond {
				continue
			}
			setIdx, bcIdx := -1, -1
			for i, inner := range ifs.Body.List {
				switch syntax(inner) {
				case fr + ".serveErr = err":
					setIdx = i
				case fr + ".broadcastLocked()":
					bcIdx = i
				}
			}
			if setIdx >= 0 && bcIdx > setIdx {
				found = true
				break
			}
		}
		if !found {
			return false, "failServe must set serveErr = err and call broadcastLocked() under mu"
		}
		return true, ""
	}

	// Inline serve error handling (netconftest, sshtest).
	serveFn := findMethod(srvFile, sp.recv, "serve")
	if serveFn == nil || serveFn.Body == nil {
		return false, "missing serve"
	}
	sr := recvName(serveFn)
	sSecs := findMuCriticalSections(serveFn.Body.List, sr+".mu")
	found := false
	for _, sSec := range sSecs {
		for _, st := range sSec {
			ifs, ok := st.(*ast.IfStmt)
			if !ok {
				continue
			}
			if !strings.Contains(syntax(ifs.Cond), sr+".serveErr == nil") {
				continue
			}
			setIdx, bcIdx := -1, -1
			for i, inner := range ifs.Body.List {
				switch syntax(inner) {
				case sr + ".serveErr = err":
					setIdx = i
				case sr + ".broadcastLocked()":
					bcIdx = i
				}
			}
			if setIdx >= 0 && bcIdx > setIdx {
				found = true
				break
			}
		}
	}
	if !found {
		return false, "serve must set serveErr = err and call broadcastLocked() under mu"
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// Fact 5: WaitForSnapshotsChanUnderMu
// ---------------------------------------------------------------------------

func findWaitForLoop(srvFile *ast.File, sp serverSpec) (fn *ast.FuncDecl, r string, loop *ast.ForStmt, errMsg string) {
	fn = findMethod(srvFile, sp.recv, sp.waitMethod)
	if fn == nil || fn.Body == nil {
		return nil, "", nil, "missing " + sp.waitMethod
	}
	r = recvName(fn)
	for _, st := range fn.Body.List {
		if fl, ok := st.(*ast.ForStmt); ok && fl.Init == nil && fl.Cond == nil && fl.Post == nil {
			return fn, r, fl, ""
		}
	}
	return nil, "", nil, sp.waitMethod + " missing outer for loop"
}

func findLoopMuBounds(stmts []ast.Stmt, r string) (lockIdx, unlockIdx int) {
	lockIdx, unlockIdx = -1, -1
	lockStr := r + ".mu.Lock()"
	unlockStr := r + ".mu.Unlock()"
	for i, st := range stmts {
		s := syntax(st)
		if lockIdx < 0 && s == lockStr {
			lockIdx = i
		} else if lockIdx >= 0 && unlockIdx < 0 && s == unlockStr {
			unlockIdx = i
		}
	}
	return lockIdx, unlockIdx
}

func checkWaitForChanUnderMu(srvFile *ast.File, sp serverSpec) (bool, string) {
	_, r, loop, errMsg := findWaitForLoop(srvFile, sp)
	if errMsg != "" {
		return false, errMsg
	}
	stmts := loop.Body.List
	lockIdx, unlockIdx := findLoopMuBounds(stmts, r)
	if lockIdx < 0 || unlockIdx <= lockIdx {
		return false, "WaitFor loop missing mu.Lock()/mu.Unlock() critical section"
	}

	wantClosed := "closed := " + r + ".closed"
	wantServeErr := "serveErr := " + r + ".serveErr"
	wantCh := "ch := " + r + ".waitChanLocked()"
	hasClosed, hasServeErr, hasCh := false, false, false
	for i := lockIdx + 1; i < unlockIdx; i++ {
		switch syntax(stmts[i]) {
		case wantClosed:
			hasClosed = true
		case wantServeErr:
			hasServeErr = true
		case wantCh:
			hasCh = true
		}
	}
	if !hasClosed || !hasServeErr || !hasCh {
		return false, "WaitFor must snapshot closed, serveErr, and ch := waitChanLocked() under mu"
	}

	// Verify select after unlock waits on <-ch.
	hasSelectCh := false
	for i := unlockIdx + 1; i < len(stmts); i++ {
		sel, ok := stmts[i].(*ast.SelectStmt)
		if !ok {
			continue
		}
		for _, cl := range sel.Body.List {
			cc := cl.(*ast.CommClause)
			if syntax(cc.Comm) == "<-ch" {
				hasSelectCh = true
			}
		}
	}
	if !hasSelectCh {
		return false, "WaitFor select must wait on <-ch"
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// Fact 6: WaitForResetsCursorOnGenChange
// ---------------------------------------------------------------------------

func checkWaitForGenReset(srvFile *ast.File, sp serverSpec) (bool, string) {
	_, r, loop, errMsg := findWaitForLoop(srvFile, sp)
	if errMsg != "" {
		return false, errMsg
	}
	stmts := loop.Body.List
	lockIdx, unlockIdx := findLoopMuBounds(stmts, r)
	if lockIdx < 0 || unlockIdx <= lockIdx {
		return false, "WaitFor loop missing mu critical section"
	}

	genExpr := r + "." + sp.genField
	sliceExpr := r + "." + sp.sliceField
	genCheckIdx := -1
	scanIdx := -1

	for i := lockIdx + 1; i < unlockIdx; i++ {
		st := stmts[i]
		if genCheckIdx < 0 {
			if ifs, ok := st.(*ast.IfStmt); ok && isValidGenResetIf(ifs, genExpr, sp.outOfOrder) {
				genCheckIdx = i
			}
		}
		if scanIdx < 0 && stmtReadsExpr(st, sliceExpr) {
			scanIdx = i
		}
	}
	if genCheckIdx < 0 {
		return false, fmt.Sprintf("WaitFor missing gen change check on %s with cursor reset under mu", genExpr)
	}
	if scanIdx < 0 || genCheckIdx >= scanIdx {
		return false, "WaitFor must check gen and reset cursor before scanning records"
	}
	return true, ""
}

func isValidGenResetIf(ifs *ast.IfStmt, genExpr string, outOfOrder bool) bool {
	wantCond := genExpr + " != gen"
	wantUpdate := "gen = " + genExpr

	checkMismatchBody := func(body []ast.Stmt) bool {
		updatedGen := false
		resetCursor := false
		for _, st := range body {
			s := syntax(st)
			if s == wantUpdate {
				updatedGen = true
			}
			if outOfOrder {
				if s == "clear(seen)" || s == "seen = nil" || s == "seen = make(map[int]struct{})" {
					resetCursor = true
				}
			} else {
				if s == "next = 0" || s == "scannedIdx = 0" {
					resetCursor = true
				}
			}
		}
		return updatedGen && resetCursor
	}

	// Form A: if !haveGen { gen = <genExpr>; haveGen = true } else if <genExpr> != gen { gen = <genExpr>; reset }
	if syntax(ifs.Cond) == "!haveGen" {
		initGen, setHave := false, false
		for _, st := range ifs.Body.List {
			switch syntax(st) {
			case wantUpdate:
				initGen = true
			case "haveGen = true":
				setHave = true
			}
		}
		if !initGen || !setHave {
			return false
		}
		elseIf, ok := ifs.Else.(*ast.IfStmt)
		if !ok || syntax(elseIf.Cond) != wantCond || elseIf.Else != nil {
			return false
		}
		return checkMismatchBody(elseIf.Body.List)
	}

	// Form B (sshtest): if s.commandGen != gen { gen = s.commandGen; next = 0 }
	if syntax(ifs.Cond) == wantCond && ifs.Else == nil {
		return checkMismatchBody(ifs.Body.List)
	}
	return false
}

// ---------------------------------------------------------------------------
// Fact 7: WaitForRescansAfterCtxDone
// ---------------------------------------------------------------------------

func checkWaitForCtxRescan(srvFile *ast.File, sp serverSpec) (bool, string) {
	_, r, loop, errMsg := findWaitForLoop(srvFile, sp)
	if errMsg != "" {
		return false, errMsg
	}
	stmts := loop.Body.List
	lockIdx, unlockIdx := findLoopMuBounds(stmts, r)
	if lockIdx < 0 || unlockIdx <= lockIdx {
		return false, "WaitFor loop missing mu critical section"
	}

	ctxReadIdx := -1
	batchLoopIdx := -1
	ctxErrCheckIdx := -1
	closedCheckIdx := -1
	serveErrCheckIdx := -1
	selectIdx := -1
	var selectStmt *ast.SelectStmt

	for i, st := range stmts {
		s := syntax(st)
		if i < lockIdx && s == "ctxErr := ctx.Err()" {
			ctxReadIdx = i
		}
		if i > unlockIdx {
			// Ensure ctx.Err() is never queried directly between unlock and select.
			if _, isSel := st.(*ast.SelectStmt); !isSel && selectIdx < 0 && stmtContainsExprPrefix(st, "ctx.Err()") {
				return false, "WaitFor must not call ctx.Err() directly after mu.Unlock() before select"
			}
			if batchLoopIdx < 0 {
				if rs, ok := st.(*ast.RangeStmt); ok && syntax(rs.X) == "batch" && stmtCallsIdent(rs.Body, sp.predParam) {
					batchLoopIdx = i
				}
			}
			if ifs, ok := st.(*ast.IfStmt); ok {
				cond := syntax(ifs.Cond)
				hasRet := blockHasReturn(ifs.Body)
				if cond == "ctxErr != nil" && hasRet && ctxErrCheckIdx < 0 {
					ctxErrCheckIdx = i
				}
				if cond == "closed" && hasRet && closedCheckIdx < 0 {
					closedCheckIdx = i
				}
				if cond == "serveErr != nil" && hasRet && serveErrCheckIdx < 0 {
					serveErrCheckIdx = i
				}
			}
			if sel, ok := st.(*ast.SelectStmt); ok && selectIdx < 0 {
				selectIdx = i
				selectStmt = sel
			}
		}
	}

	if batchLoopIdx < 0 {
		return false, "WaitFor missing batch predicate evaluation loop after mu.Unlock()"
	}
	if ctxErrCheckIdx < 0 || closedCheckIdx < 0 || serveErrCheckIdx < 0 || selectStmt == nil {
		return false, "WaitFor missing terminal error checks or select statement"
	}
	if !(batchLoopIdx < ctxErrCheckIdx && batchLoopIdx < closedCheckIdx && batchLoopIdx < serveErrCheckIdx) {
		return false, "WaitFor must evaluate batch predicates before checking ctxErr, closed, or serveErr"
	}
	if !(ctxErrCheckIdx < selectIdx && closedCheckIdx < selectIdx && serveErrCheckIdx < selectIdx) {
		return false, "WaitFor must check terminal errors before parking in select"
	}

	// Inspect case <-ctx.Done(): in select.
	var ctxArm *ast.CommClause
	for _, cl := range selectStmt.Body.List {
		cc := cl.(*ast.CommClause)
		if syntax(cc.Comm) == "<-ctx.Done()" {
			ctxArm = cc
			break
		}
	}
	if ctxArm == nil {
		return false, "WaitFor select missing case <-ctx.Done():"
	}
	for _, st := range ctxArm.Body {
		if stmtHasReturn(st) {
			return false, "WaitFor case <-ctx.Done(): must not return directly without rescanning under mu"
		}
	}

	switch sp.waitStyle {
	case styleBeforeLock:
		if ctxReadIdx < 0 || ctxReadIdx >= lockIdx {
			return false, "WaitFor (before_lock style) must read ctxErr := ctx.Err() before mu.Lock()"
		}
	case styleAfterSelect:
		setsCtxErr := false
		for _, st := range ctxArm.Body {
			if syntax(st) == "ctxErr = ctx.Err()" {
				setsCtxErr = true
			}
		}
		if !setsCtxErr {
			return false, "WaitFor (after_select style) must record ctxErr = ctx.Err() in case <-ctx.Done(): and loop to rescan"
		}
	}
	return true, ""
}

// ---------------------------------------------------------------------------
// Fact 8: OutOfOrderServersTrackSeenSeq
// ---------------------------------------------------------------------------

func checkOutOfOrderTracking(srvFile, coreFile *ast.File, sp serverSpec) (bool, string) {
	if !sp.outOfOrder {
		// Verify append-only servers never call slices.Insert on their record slice.
		if fileInsertsIntoSlice(srvFile, sp.sliceField) {
			return false, fmt.Sprintf("append-only server uses slices.Insert on %s while WaitFor uses slice cursor", sp.sliceField)
		}
		if coreFile != nil && sp.coreSlice != "" && fileInsertsIntoSlice(coreFile, sp.coreSlice) {
			return false, fmt.Sprintf("append-only server core uses slices.Insert on %s while WaitFor uses slice cursor", sp.coreSlice)
		}
		return true, ""
	}

	fn, r, loop, errMsg := findWaitForLoop(srvFile, sp)
	if errMsg != "" {
		return false, errMsg
	}

	// Verify `seen` map[int]struct{} is declared before the for loop.
	declaresSeen := false
	for _, st := range fn.Body.List {
		if st == loop {
			break
		}
		s := syntax(st)
		if s == "var seen map[int]struct{}" || s == "seen := make(map[int]struct{})" {
			declaresSeen = true
			break
		}
	}
	if !declaresSeen {
		return false, "out-of-order WaitFor must declare seen map[int]struct{}"
	}

	stmts := loop.Body.List
	lockIdx, unlockIdx := findLoopMuBounds(stmts, r)
	if lockIdx < 0 || unlockIdx <= lockIdx {
		return false, "out-of-order WaitFor missing mu critical section"
	}

	wantSlice := r + "." + sp.sliceField
	tracksSeenSeq := false
	for i := lockIdx + 1; i < unlockIdx; i++ {
		rs, ok := stmts[i].(*ast.RangeStmt)
		if !ok || syntax(rs.X) != wantSlice {
			continue
		}
		elem := syntax(rs.Value)
		if elem == "" || elem == "_" {
			continue
		}
		seqKey := fmt.Sprintf("seen[%s.Seq]", elem)
		skipsSeen, marksSeen, appendsBatch := false, false, false
		for _, inner := range rs.Body.List {
			s := syntax(inner)
			if ifs, ok := inner.(*ast.IfStmt); ok && ifs.Init != nil {
				if syntax(ifs.Init) == "_, ok := "+seqKey && syntax(ifs.Cond) == "ok" &&
					len(ifs.Body.List) == 1 && syntax(ifs.Body.List[0]) == "continue" {
					skipsSeen = true
				}
			}
			if s == seqKey+" = struct{}{}" {
				marksSeen = true
			}
			if strings.HasPrefix(s, "batch = append(batch, ") {
				appendsBatch = true
			}
		}
		if skipsSeen && marksSeen && appendsBatch {
			tracksSeenSeq = true
			break
		}
	}
	if !tracksSeenSeq {
		return false, fmt.Sprintf("out-of-order WaitFor must scan full %s and track visited entries by seen[elem.Seq]", wantSlice)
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

func findMethod(file *ast.File, recvType, name string) *ast.FuncDecl {
	if file == nil {
		return nil
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name || fn.Recv == nil || len(fn.Recv.List) == 0 {
			continue
		}
		t := fn.Recv.List[0].Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		if ident, ok := t.(*ast.Ident); ok && ident.Name == recvType {
			return fn
		}
	}
	return nil
}

func recvName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Recv == nil || len(fn.Recv.List) == 0 || len(fn.Recv.List[0].Names) == 0 {
		return ""
	}
	return fn.Recv.List[0].Names[0].Name
}

// findMuCriticalSections returns every slice of statements executed while
// `<muExpr>.Lock()` is held (handling both `defer <muExpr>.Unlock()` and
// explicit `<muExpr>.Unlock()`), recursing into loops and blocks.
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
		// Recurse into nested statement blocks.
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

func stmtMutatesSlice(st ast.Stmt, sliceExpr string) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		if found {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		if syntax(as.Lhs[0]) != sliceExpr {
			return true
		}
		rhs := syntax(as.Rhs[0])
		if strings.HasPrefix(rhs, "append("+sliceExpr+",") || strings.HasPrefix(rhs, "slices.Insert("+sliceExpr+",") {
			found = true
			return false
		}
		return true
	})
	return found
}

func stmtsMutateSlice(stmts []ast.Stmt, sliceExpr string) bool {
	for _, st := range stmts {
		if stmtMutatesSlice(st, sliceExpr) {
			return true
		}
	}
	return false
}

func fileInsertsIntoSlice(file *ast.File, fieldSuffix string) bool {
	if file == nil {
		return false
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		lhs := syntax(as.Lhs[0])
		if !strings.HasSuffix(lhs, "."+fieldSuffix) {
			return true
		}
		if strings.HasPrefix(syntax(as.Rhs[0]), "slices.Insert(") {
			found = true
			return false
		}
		return true
	})
	return found
}

func stmtContainsExprPrefix(st ast.Stmt, prefix string) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if strings.HasPrefix(syntax(call), prefix) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func stmtsContainExprPrefix(stmts []ast.Stmt, prefix string) bool {
	for _, st := range stmts {
		if stmtContainsExprPrefix(st, prefix) {
			return true
		}
	}
	return false
}

func stmtsContainCall(stmts []ast.Stmt, methodName string) bool {
	found := false
	for _, st := range stmts {
		ast.Inspect(st, func(n ast.Node) bool {
			if found {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == methodName {
				found = true
				return false
			}
			return true
		})
	}
	return found
}

func stmtReadsExpr(st ast.Stmt, expr string) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		if found {
			return false
		}
		if sel, ok := n.(*ast.SelectorExpr); ok && syntax(sel) == expr {
			found = true
			return false
		}
		return true
	})
	return found
}

func stmtCallsIdent(node ast.Node, ident string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == ident {
				found = true
				return false
			}
		}
		return true
	})
	return found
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
