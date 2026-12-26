//go:build ignore

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	fizzbeeVersion    = "v0.6.1"
	fizzbeeMBTVersion = "v0.2.0"
	mbtServerAddr     = "127.0.0.1:50051"
	mbtServerPort     = 50051
)

type coveredFile struct {
	path   string
	sha256 string
}

var coveredFiles = []coveredFile{
	{path: "wiretest/net.go", sha256: "89285c76b44597295295749ac9e8c2bb7ca71f6b48632b300494fdb4e7255acd"},
}

type archiveSpec struct {
	platform string
	sha256   string
}

var fizzbeeArchives = map[string]archiveSpec{
	"linux/amd64":  {platform: "linux_x86", sha256: "10b5993d3050da0b9af640b5fd58654e597eaafd827b2eaff912647e651249e1"},
	"linux/arm64":  {platform: "linux_arm", sha256: "4c6c95a99c8eef5d1fd32ed50667f5c7379ccb56f0b32b91582c14efece8c5e6"},
	"darwin/amd64": {platform: "macos_x86", sha256: "47bc709a9bdf21acc8425a4f6d9c0fedf909fa8791f4ff6595bea838bb829934"},
	"darwin/arm64": {platform: "macos_arm", sha256: "d1823dfee85a8dffd4508cefd0588be7dddeb6244fc99099473f87881f36be71"},
}

var fizzbeeMBTArchives = map[string]archiveSpec{
	"linux/amd64":  {platform: "linux_x86", sha256: "14228be2ea9773178fc2cf6d6cddc4eb9728d2d6e4fd08c990210f8814169dba"},
	"linux/arm64":  {platform: "linux_arm", sha256: "7c6eea80e6e8e0a47adabbb85e7d104a71e2df902556afff4a2a80973ac41333"},
	"darwin/amd64": {platform: "macos_x86", sha256: "bec7335e238eb44150fdd6d80793b5364d2f0190915f0ed95549f0c90e3a085b"},
	"darwin/arm64": {platform: "macos_arm", sha256: "ae9296700d3b22aa67510cb5d3fe9e4f2b2cc2ecaa688cf14168cb5721888102"},
}

func main() {
	os.Exit(run())
}

func run() int {
	thorough := flag.Bool("thorough", false, "run larger MBT sweep (1000 sequential, 200 parallel, 35 actions)")
	strictDrift := flag.Bool("strict-drift", false, "exit non-zero if covered Go files or SKILL.md drift from pinned SHA-256 digests")
	modelOnly := flag.Bool("model-only", false, "run FizzBee model check (and optional scaffold check) without Go MBT execution")
	checkScaffold := flag.Bool("check-scaffold", false, "verify generated Go MBT interfaces and test runner match committed mbt/ files")
	exportDir := flag.String("export-dir", "", "optional scratch directory outside the repo to stage FizzBee model and state graph")
	statesDir := flag.String("states-dir", "", "existing FizzBee state-graph directory to pass to fizzbee-mbt-server (skips fizz model check)")
	overlayPath := flag.String("overlay", "", "optional Go -overlay JSON file passed to go test")
	maxSeqRuns := flag.Int("max-seq-runs", -1, "override number of sequential MBT runs (default 200, thorough 1000)")
	maxParallelRuns := flag.Int("max-parallel-runs", -1, "override number of parallel MBT runs (default 50, thorough 200)")
	maxActions := flag.Int("max-actions", -1, "override actions per MBT trace (default 25, thorough 35)")
	seqSeed := flag.Int64("seq-seed", 0, "optional sequential replay seed (non-zero replays a single trace)")
	parallelSeed := flag.Int64("parallel-seed", 0, "optional parallel seed")
	flag.Parse()

	if *statesDir != "" && *modelOnly {
		return failf("--states-dir and --model-only are mutually exclusive")
	}
	if *statesDir != "" && *exportDir != "" {
		return failf("--states-dir and --export-dir are mutually exclusive")
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	repoRoot, skillDir, err := resolvePaths()
	if err != nil {
		return failf("resolve paths: %v", err)
	}

	driftReport, err := checkCoveredDigests(repoRoot, skillDir, *strictDrift)
	if err != nil {
		return failf("check covered digests: %v", err)
	}

	var fizzBin string
	if *statesDir == "" || *checkScaffold {
		fizzBin, err = resolveFizzBinary()
		if err != nil {
			return failf("resolve fizz %s: %v", fizzbeeVersion, err)
		}
	}

	var outDir string
	if *statesDir != "" {
		absStates, err := filepath.Abs(*statesDir)
		if err != nil {
			return failf("resolve states dir: %v", err)
		}
		st, err := os.Stat(absStates)
		if err != nil {
			return failf("stat states dir %s: %v", absStates, err)
		}
		if !st.IsDir() {
			return failf("--states-dir (%s) is not a directory", absStates)
		}
		outDir = absStates
	} else {
		stageDir, cleanup, err := prepareStageDir(repoRoot, *exportDir)
		if err != nil {
			return failf("prepare stage dir: %v", err)
		}
		defer cleanup()

		specSrc := filepath.Join(skillDir, "model", "WiretestNetDial.fizz")
		specData, err := os.ReadFile(specSrc)
		if err != nil {
			return failf("read %s: %v", specSrc, err)
		}
		stagedSpec := filepath.Join(stageDir, "WiretestNetDial.fizz")
		if err := os.WriteFile(stagedSpec, specData, 0o644); err != nil {
			return failf("write staged spec: %v", err)
		}
		outDir = filepath.Join(stageDir, "out")
		if err := os.RemoveAll(outDir); err != nil {
			return failf("clean out dir: %v", err)
		}
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return failf("create out dir: %v", err)
		}

		if err := runFizzModelCheck(ctx, fizzBin, stagedSpec, outDir); err != nil {
			return failf("%v", err)
		}
	}

	if *checkScaffold {
		if err := verifyScaffold(ctx, fizzBin, skillDir); err != nil {
			return failf("scaffold check: %v", err)
		}
		fmt.Printf("PASS (scaffold): committed mbt/ files match fizz %s mbt-scaffold output.\n", fizzbeeVersion)
	}

	if !*modelOnly {
		serverBin, runnerBin, err := resolveMBTBinaries()
		if err != nil {
			return failf("resolve fizzbee-mbt %s: %v", fizzbeeMBTVersion, err)
		}

		seqRuns := 200
		parRuns := 50
		actions := 25
		if *thorough {
			seqRuns = 1000
			parRuns = 200
			actions = 35
		}
		if *maxSeqRuns >= 0 {
			seqRuns = *maxSeqRuns
		}
		if *maxParallelRuns >= 0 {
			parRuns = *maxParallelRuns
		}
		if *maxActions >= 0 {
			actions = *maxActions
		}

		var absOverlay string
		if *overlayPath != "" {
			absOverlay, err = filepath.Abs(*overlayPath)
			if err != nil {
				return failf("resolve overlay path: %v", err)
			}
			if _, err := os.Stat(absOverlay); err != nil {
				return failf("stat overlay %s: %v", absOverlay, err)
			}
		}

		if err := runMBTSuite(ctx, skillDir, serverBin, runnerBin, outDir, absOverlay, seqRuns, parRuns, actions, *seqSeed, *parallelSeed); err != nil {
			return failf("%v", err)
		}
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
		return "", "", errors.New("runtime.Caller unavailable")
	}
	scriptsDir := filepath.Dir(thisFile)
	skillDir = filepath.Dir(scriptsDir)
	repoRoot = filepath.Clean(filepath.Join(skillDir, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(repoRoot, "wiretest", "net.go")); err != nil {
		return "", "", fmt.Errorf("expected wiretest/net.go under %s: %w", repoRoot, err)
	}
	return repoRoot, skillDir, nil
}

func prepareStageDir(repoRoot, exportDir string) (string, func(), error) {
	if exportDir == "" {
		tmp, err := os.MkdirTemp("", "testkit-wiretest-fizzbee-*")
		if err != nil {
			return "", nil, err
		}
		return tmp, func() { _ = os.RemoveAll(tmp) }, nil
	}
	absExport, err := filepath.Abs(exportDir)
	if err != nil {
		return "", nil, err
	}
	rel, relErr := filepath.Rel(repoRoot, absExport)
	if relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", nil, fmt.Errorf("--export-dir (%s) must point outside the repository (%s)", absExport, repoRoot)
	}
	if err := os.MkdirAll(absExport, 0o755); err != nil {
		return "", nil, err
	}
	return absExport, func() {}, nil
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
	fmt.Fprintf(&b, "  Confirm model/WiretestNetDial.fizz and mbt/ describe every modified path, rerun --thorough,\n")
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

func cacheDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".cache", "testkit-fizzbee")
	}
	if base, err := os.UserCacheDir(); err == nil {
		return filepath.Join(base, "testkit-fizzbee")
	}
	return filepath.Join(os.TempDir(), "testkit-fizzbee")
}

func resolveFizzBinary() (string, error) {
	key := runtime.GOOS + "/" + runtime.GOARCH
	spec, ok := fizzbeeArchives[key]
	if !ok {
		return "", fmt.Errorf("unsupported platform %s for fizzbee %s", key, fizzbeeVersion)
	}
	archiveName := fmt.Sprintf("fizzbee-%s-%s.tar.gz", fizzbeeVersion, spec.platform)
	url := fmt.Sprintf("https://github.com/fizzbee-io/fizzbee/releases/download/%s/%s", fizzbeeVersion, archiveName)
	extractDir := filepath.Join(cacheDir(), fmt.Sprintf("fizzbee-%s-%s-%s", fizzbeeVersion, spec.platform, spec.sha256[:12]))
	relBin := filepath.Join(fmt.Sprintf("fizzbee-%s-%s", fizzbeeVersion, spec.platform), "fizz")
	bins, err := ensureArchiveBinaries("FIZZBEE_ARCHIVE", url, archiveName, spec.sha256, extractDir, []string{relBin})
	if err != nil {
		return "", err
	}
	return bins[0], nil
}

func resolveMBTBinaries() (serverBin, runnerBin string, err error) {
	key := runtime.GOOS + "/" + runtime.GOARCH
	spec, ok := fizzbeeMBTArchives[key]
	if !ok {
		return "", "", fmt.Errorf("unsupported platform %s for fizzbee-mbt %s", key, fizzbeeMBTVersion)
	}
	verNoV := strings.TrimPrefix(fizzbeeMBTVersion, "v")
	archiveName := fmt.Sprintf("fizzbee-mbt-%s-%s.tar.gz", verNoV, spec.platform)
	url := fmt.Sprintf("https://github.com/fizzbee-io/fizzbee-mbt-releases/releases/download/%s/%s", fizzbeeMBTVersion, archiveName)
	extractDir := filepath.Join(cacheDir(), fmt.Sprintf("fizzbee-mbt-%s-%s-%s", fizzbeeMBTVersion, spec.platform, spec.sha256[:12]))
	dirPrefix := fmt.Sprintf("fizzbee-mbt-%s-%s", verNoV, spec.platform)
	relServer := filepath.Join(dirPrefix, "fizzbee-mbt-server")
	relRunner := filepath.Join(dirPrefix, "fizzbee-mbt-runner")
	bins, err := ensureArchiveBinaries("FIZZBEE_MBT_ARCHIVE", url, archiveName, spec.sha256, extractDir, []string{relServer, relRunner})
	if err != nil {
		return "", "", err
	}
	return bins[0], bins[1], nil
}

func binariesPresent(extractDir string, relBins []string) bool {
	for _, rel := range relBins {
		if st, err := os.Stat(filepath.Join(extractDir, rel)); err != nil || st.IsDir() {
			return false
		}
	}
	return true
}

func ensureArchiveBinaries(envKey, url, archiveName, wantSHA256, extractDir string, relBins []string) ([]string, error) {
	var archivePath string
	fromEnv := false
	if envPath := os.Getenv(envKey); envPath != "" {
		ok, got, err := verifySHA256(envPath, wantSHA256)
		if err != nil {
			return nil, fmt.Errorf("verify %s (%s): %w", envKey, envPath, err)
		}
		if !ok {
			return nil, fmt.Errorf("%s (%s) SHA-256 mismatch: got %s, want %s", envKey, envPath, got, wantSHA256)
		}
		archivePath = envPath
		fromEnv = true
	} else {
		archivePath = filepath.Join(cacheDir(), archiveName)
	}

	archiveOK := fromEnv
	if !archiveOK {
		ok, _, err := verifySHA256(archivePath, wantSHA256)
		archiveOK = err == nil && ok
	}
	if !archiveOK || !binariesPresent(extractDir, relBins) {
		unlock, err := acquireFileLock("cache.lock")
		if err != nil {
			return nil, fmt.Errorf("acquire cache lock: %w", err)
		}
		defer unlock()

		if !fromEnv {
			ok, _, err := verifySHA256(archivePath, wantSHA256)
			if err != nil || !ok {
				if err := downloadVerified(url, archivePath, wantSHA256); err != nil {
					return nil, err
				}
				_ = os.RemoveAll(extractDir)
			}
		}
		if !binariesPresent(extractDir, relBins) {
			if err := extractTarGzSafe(archivePath, extractDir); err != nil {
				return nil, fmt.Errorf("extract %s: %w", archivePath, err)
			}
		}
	}
	resolved := make([]string, 0, len(relBins))
	for _, rel := range relBins {
		p := filepath.Join(extractDir, rel)
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			return nil, fmt.Errorf("expected binary %s missing after extracting %s", rel, archivePath)
		}
		resolved = append(resolved, p)
	}
	return resolved, nil
}

func downloadVerified(url, dstPath, wantSHA256 string) error {
	fmt.Printf("Downloading %s...\n", url)
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %s", url, resp.Status)
	}

	f, err := os.CreateTemp(filepath.Dir(dstPath), ".download-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA256 {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", url, got, wantSHA256)
	}
	return os.Rename(tmpPath, dstPath)
}

func verifySHA256(path, wantHex string) (bool, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, "", err
	}
	got := hex.EncodeToString(h.Sum(nil))
	return got == wantHex, got, nil
}

func extractTarGzSafe(archivePath, destDir string) error {
	if err := os.MkdirAll(filepath.Dir(destDir), 0o755); err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(filepath.Dir(destDir), ".extract-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	absDest, err := filepath.Abs(tmpDir)
	if err != nil {
		return err
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	type pendingSymlink struct {
		name       string
		targetPath string
		linkname   string
	}
	var symlinks []pendingSymlink

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		cleanName := filepath.Clean(hdr.Name)
		if cleanName == "." || cleanName == "" {
			continue
		}
		if filepath.IsAbs(cleanName) || strings.HasPrefix(cleanName, ".."+string(filepath.Separator)) || cleanName == ".." {
			return fmt.Errorf("unsafe tar entry path: %q", hdr.Name)
		}
		targetPath := filepath.Join(absDest, cleanName)
		relCheck, err := filepath.Rel(absDest, targetPath)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
			return fmt.Errorf("tar entry escapes root: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, os.FileMode(hdr.Mode)&0o777|0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
				return err
			}
			outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			if _, err := io.Copy(outFile, tr); err != nil {
				_ = outFile.Close()
				return err
			}
			if err := outFile.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) {
				return fmt.Errorf("unsafe absolute symlink in tar: %q -> %q", hdr.Name, hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(targetPath), hdr.Linkname))
			relLink, err := filepath.Rel(absDest, resolved)
			if err != nil || relLink == ".." || strings.HasPrefix(relLink, ".."+string(filepath.Separator)) {
				return fmt.Errorf("symlink escapes extraction root: %q -> %q", hdr.Name, hdr.Linkname)
			}
			symlinks = append(symlinks, pendingSymlink{
				name:       hdr.Name,
				targetPath: targetPath,
				linkname:   hdr.Linkname,
			})
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		default:
			return fmt.Errorf("unsupported tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}

	realDest, err := filepath.EvalSymlinks(absDest)
	if err != nil {
		return err
	}
	for _, sl := range symlinks {
		parent := filepath.Dir(sl.targetPath)
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return err
		}
		realParent, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return err
		}
		relParent, err := filepath.Rel(realDest, realParent)
		if err != nil || relParent == ".." || strings.HasPrefix(relParent, ".."+string(filepath.Separator)) {
			return fmt.Errorf("symlink parent escapes extraction root: %q", sl.name)
		}
		resolved := filepath.Clean(filepath.Join(realParent, sl.linkname))
		relLink, err := filepath.Rel(realDest, resolved)
		if err != nil || relLink == ".." || strings.HasPrefix(relLink, ".."+string(filepath.Separator)) {
			return fmt.Errorf("symlink escapes extraction root: %q -> %q", sl.name, sl.linkname)
		}
		if err := os.Symlink(sl.linkname, filepath.Join(realParent, filepath.Base(sl.targetPath))); err != nil {
			return err
		}
	}

	_ = os.RemoveAll(destDir)
	return os.Rename(tmpDir, destDir)
}

func runFizzModelCheck(ctx context.Context, fizzBin, stagedSpec, outDir string) error {
	start := time.Now()
	cmd := exec.CommandContext(ctx, fizzBin, "--no-symmetry-reduction", "--output-dir", outDir, stagedSpec)
	cmd.Dir = filepath.Dir(stagedSpec)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	elapsed := time.Since(start).Round(10 * time.Millisecond)

	raw := out.String()
	passed := runErr == nil && strings.Contains(raw, "PASSED: Model checker completed successfully")
	var summary string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Valid Nodes:") {
			summary = trimmed
		}
	}
	if !passed {
		return fmt.Errorf("fizz model check failed (%v):\n%s", elapsed, raw)
	}
	fmt.Printf("PASS (fizz %s, %v): %s\n", fizzbeeVersion, elapsed, summary)
	return nil
}

func verifyScaffold(ctx context.Context, fizzBin, skillDir string) error {
	tmpRoot, err := os.MkdirTemp("", "testkit-fizzbee-scaffold-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpRoot) }()

	modelDir := filepath.Join(tmpRoot, "model")
	mbtOutDir := filepath.Join(tmpRoot, "mbt")
	if err := os.MkdirAll(modelDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(mbtOutDir, 0o755); err != nil {
		return err
	}
	specData, err := os.ReadFile(filepath.Join(skillDir, "model", "WiretestNetDial.fizz"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(modelDir, "WiretestNetDial.fizz"), specData, 0o644); err != nil {
		return err
	}

	cmd := exec.CommandContext(
		ctx,
		fizzBin,
		"mbt-scaffold",
		"--lang", "go",
		"--go-package", "wiretestmbt",
		"--out-dir", ".",
		filepath.Join("..", "model", "WiretestNetDial.fizz"),
	)
	cmd.Dir = mbtOutDir
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("fizz mbt-scaffold failed: %v\n%s", err, out.String())
	}

	for _, name := range []string{"wiretest_net_dial_interfaces.go", "wiretest_net_dial_test.go"} {
		genRaw, err := os.ReadFile(filepath.Join(mbtOutDir, name))
		if err != nil {
			return fmt.Errorf("read generated %s: %w", name, err)
		}
		genFmt, err := format.Source(genRaw)
		if err != nil {
			return fmt.Errorf("gofmt generated %s: %w", name, err)
		}
		wantPath := filepath.Join(skillDir, "mbt", name)
		wantRaw, err := os.ReadFile(wantPath)
		if err != nil {
			return fmt.Errorf("read committed %s: %w", wantPath, err)
		}
		wantFmt, err := format.Source(wantRaw)
		if err != nil {
			return fmt.Errorf("gofmt committed %s: %w", wantPath, err)
		}
		if !bytes.Equal(genFmt, wantFmt) {
			return fmt.Errorf("committed mbt/%s drifted from fizz mbt-scaffold output; regenerate with fizz mbt-scaffold and gofmt", name)
		}
	}
	return nil
}

func checkPortAvailable() error {
	for _, addr := range []string{
		fmt.Sprintf("localhost:%d", mbtServerPort),
		mbtServerAddr,
		fmt.Sprintf("[::1]:%d", mbtServerPort),
	} {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return fmt.Errorf("port %d is already accepting connections on %s (required by fizzbee-mbt-server)", mbtServerPort, addr)
		}
	}
	ln, err := net.Listen("tcp", mbtServerAddr)
	if err != nil {
		return fmt.Errorf("port %s is already in use (required by fizzbee-mbt-server): %w", mbtServerAddr, err)
	}
	_ = ln.Close()
	if ln6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", mbtServerPort)); err == nil {
		_ = ln6.Close()
	} else if errors.Is(err, syscall.EADDRINUSE) {
		return fmt.Errorf("port [::1]:%d is already in use (required by fizzbee-mbt-server): %w", mbtServerPort, err)
	}
	return nil
}

func readLogTail(path string, maxBytes int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(raw) > maxBytes {
		raw = raw[len(raw)-maxBytes:]
	}
	return strings.TrimSpace(string(raw))
}

func acquireFileLock(name string) (func(), error) {
	dir := cacheDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func runMBTSuite(ctx context.Context, skillDir, serverBin, runnerBin, outDir, absOverlay string, seqRuns, parRuns, actions int, seqSeed, parSeed int64) error {
	unlock, err := acquireFileLock("mbt-server.lock")
	if err != nil {
		return fmt.Errorf("acquire MBT server lock: %w", err)
	}
	defer unlock()

	if err := checkPortAvailable(); err != nil {
		return err
	}

	srvLogFile, err := os.CreateTemp("", "testkit-fizzbee-mbt-server-*.log")
	if err != nil {
		return fmt.Errorf("create server log file: %w", err)
	}
	srvLogPath := srvLogFile.Name()
	defer func() {
		_ = srvLogFile.Close()
		_ = os.Remove(srvLogPath)
	}()

	srvCmd := exec.Command(serverBin, "--states_file", outDir, "--port", strconv.Itoa(mbtServerPort))
	srvCmd.Stdout = srvLogFile
	srvCmd.Stderr = srvLogFile
	if err := srvCmd.Start(); err != nil {
		return fmt.Errorf("start fizzbee-mbt-server: %w", err)
	}

	srvExitCh := make(chan error, 1)
	go func() {
		srvExitCh <- srvCmd.Wait()
	}()
	serverStopped := false
	stopOnce := func() {
		if serverStopped {
			return
		}
		serverStopped = true
		stopServer(srvCmd, srvExitCh)
		_ = srvLogFile.Close()
	}
	defer stopOnce()

	if err := waitForServer(ctx, mbtServerAddr, srvExitCh, 15*time.Second); err != nil {
		stopOnce()
		return fmt.Errorf("fizzbee-mbt-server did not become ready: %w\nserver output:\n%s", err, readLogTail(srvLogPath, 8192))
	}

	args := []string{"test", "-race", "-vet=all", "-count=1"}
	if absOverlay != "" {
		args = append(args, "-overlay", absOverlay)
	}
	args = append(
		args,
		"-v", ".",
		"-fizzbee-mbt-bin", runnerBin,
		"-max-seq-runs", strconv.Itoa(seqRuns),
		"-max-parallel-runs", strconv.Itoa(parRuns),
		"-max-actions", strconv.Itoa(actions),
	)
	if seqSeed != 0 {
		args = append(args, "-seq-seed", strconv.FormatInt(seqSeed, 10))
	}
	if parSeed != 0 {
		args = append(args, "-parallel-seed", strconv.FormatInt(parSeed, 10))
	}

	start := time.Now()
	testCmd := exec.CommandContext(ctx, "go", args...)
	testCmd.Dir = filepath.Join(skillDir, "mbt")
	testCmd.Stdout = os.Stdout
	testCmd.Stderr = os.Stderr
	testCmd.Cancel = func() error {
		if err := testCmd.Process.Signal(syscall.SIGTERM); err != nil {
			return testCmd.Process.Kill()
		}
		return nil
	}
	testCmd.WaitDelay = 3 * time.Second
	runErr := testCmd.Run()
	elapsed := time.Since(start).Round(10 * time.Millisecond)
	if runErr != nil {
		stopOnce()
		if tail := readLogTail(srvLogPath, 4096); tail != "" {
			return fmt.Errorf("Go MBT suite failed (%v): %w\nfizzbee-mbt-server log tail:\n%s", elapsed, runErr, tail)
		}
		return fmt.Errorf("Go MBT suite failed (%v): %w", elapsed, runErr)
	}
	fmt.Printf("PASS (fizzbee-mbt %s, %v): seq=%d parallel=%d actions=%d\n", fizzbeeMBTVersion, elapsed, seqRuns, parRuns, actions)
	return nil
}

func waitForServer(ctx context.Context, addr string, exitCh <-chan error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-exitCh:
			if err == nil {
				return errors.New("server exited prematurely with status 0")
			}
			return fmt.Errorf("server exited prematurely: %w", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s", addr)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func stopServer(cmd *exec.Cmd, exitCh <-chan error) {
	if cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exitCh:
		return
	case <-time.After(3 * time.Second):
	}
	_ = cmd.Process.Kill()
	<-exitCh
}

func failf(format string, args ...any) int {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	return 1
}
