package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const deadlockTag = "testkit_deadlock"

var goTestValueFlags = map[string]bool{
	"C":                    true,
	"asmflags":             true,
	"bench":                true,
	"benchtime":            true,
	"blockprofile":         true,
	"blockprofilerate":     true,
	"buildmode":            true,
	"compiler":             true,
	"count":                true,
	"covermode":            true,
	"coverpkg":             true,
	"coverprofile":         true,
	"cpu":                  true,
	"cpuprofile":           true,
	"exec":                 true,
	"fuzz":                 true,
	"fuzzminimizetime":     true,
	"fuzztime":             true,
	"gccgoflags":           true,
	"gcflags":              true,
	"installsuffix":        true,
	"ldflags":              true,
	"list":                 true,
	"memprofile":           true,
	"memprofilerate":       true,
	"mod":                  true,
	"modfile":              true,
	"mutexprofile":         true,
	"mutexprofilefraction": true,
	"o":                    true,
	"outputdir":            true,
	"overlay":              true,
	"p":                    true,
	"parallel":             true,
	"pgo":                  true,
	"pkgdir":               true,
	"run":                  true,
	"shuffle":              true,
	"skip":                 true,
	"tags":                 true,
	"timeout":              true,
	"toolexec":             true,
	"trace":                true,
	"vet":                  true,
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	module, goTestArgs, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "deadlocktest: %v\n", err)
		return 2
	}

	mergedArgs, err := mergeDeadlockTag(goTestArgs)
	if err != nil {
		fmt.Fprintf(stderr, "deadlocktest: %v\n", err)
		return 2
	}

	repoRoot, err := resolveRepoRoot()
	if err != nil {
		fmt.Fprintf(stderr, "deadlocktest: %v\n", err)
		return 1
	}

	tmpDir, err := os.MkdirTemp("", "testkit-deadlock-*")
	if err != nil {
		fmt.Fprintf(stderr, "deadlocktest: create temp dir: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	if realTmp, err := filepath.EvalSymlinks(tmpDir); err == nil {
		tmpDir = realTmp
	}

	overlayPath, err := writeOverlay(tmpDir, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "deadlocktest: %v\n", err)
		return 1
	}

	cmdDir := repoRoot
	goWork := "off"
	if module == "root" {
		workFile, err := initGoWork(ctx, tmpDir, repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "deadlocktest: %v\n", err)
			return 1
		}
		goWork = workFile
	} else {
		cmdDir = filepath.Join(repoRoot, "test")
	}

	cmdArgs := make([]string, 0, 2+len(mergedArgs))
	cmdArgs = append(cmdArgs, "test", "-overlay="+overlayPath)
	cmdArgs = append(cmdArgs, mergedArgs...)

	cmd := exec.CommandContext(ctx, "go", cmdArgs...)
	cmd.Dir = cmdDir
	cmd.Env = setEnv(setEnv(os.Environ(), "PWD", cmdDir), "GOWORK", goWork)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Cancel = func() error {
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitCodeFromError(exitErr)
		}
		fmt.Fprintf(stderr, "deadlocktest: run go test: %v\n", err)
		return 1
	}
	return 0
}

func exitCodeFromError(exitErr *exec.ExitError) int {
	if code := exitErr.ExitCode(); code >= 0 {
		return code
	}
	if ws, ok := exitErr.Sys().(interface {
		Signaled() bool
		Signal() syscall.Signal
	}); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 1
}

func parseArgs(args []string) (string, []string, error) {
	module := "root"
	i := 0
loop:
	for i < len(args) {
		arg := args[i]
		switch {
		case arg == "--":
			i++
			break loop
		case arg == "-module" || arg == "--module":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("flag %s requires a value", arg)
			}
			module = args[i+1]
			i += 2
		case strings.HasPrefix(arg, "-module="):
			module = strings.TrimPrefix(arg, "-module=")
			i++
		case strings.HasPrefix(arg, "--module="):
			module = strings.TrimPrefix(arg, "--module=")
			i++
		default:
			break loop
		}
	}
	if module != "root" && module != "test" {
		return "", nil, fmt.Errorf("invalid -module %q: want \"root\" or \"test\"", module)
	}
	rest := args[i:]
	if len(rest) == 0 {
		rest = []string{"./..."}
	}
	return module, rest, nil
}

func mergeDeadlockTag(args []string) ([]string, error) {
	out := make([]string, len(args))
	copy(out, args)
	found := false
	inPkgList := false
	seenPkgList := false
	for i := 0; i < len(out); i++ {
		arg := out[i]
		if arg == "--" || arg == "-args" || arg == "--args" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			if !seenPkgList {
				inPkgList = true
				seenPkgList = true
				continue
			}
			if inPkgList {
				continue
			}
			// A positional argument after flags following the package list
			// belongs to the test binary, matching cmd/go's testflag parser.
			break
		}
		inPkgList = false

		name, hasValue := parseFlagToken(arg)
		switch name {
		case "overlay", "modfile", "C":
			return nil, fmt.Errorf("flag -%s is managed by deadlocktest", name)
		case "tags":
			if hasValue {
				eq := strings.IndexByte(arg, '=')
				out[i] = arg[:eq+1] + addDeadlockTag(arg[eq+1:])
				found = true
			} else if i+1 < len(out) {
				out[i+1] = addDeadlockTag(out[i+1])
				found = true
				i++
			} else {
				return nil, fmt.Errorf("flag %s requires a value", arg)
			}
		default:
			if !hasValue && takesFlagValue(name) && i+1 < len(out) {
				i++
			}
		}
	}
	if !found {
		return append([]string{"-tags=" + deadlockTag}, out...), nil
	}
	return out, nil
}

func parseFlagToken(arg string) (name string, hasValue bool) {
	s := strings.TrimPrefix(arg, "-")
	s = strings.TrimPrefix(s, "-")
	if eq := strings.IndexByte(s, '='); eq >= 0 {
		return s[:eq], true
	}
	return s, false
}

func takesFlagValue(name string) bool {
	if goTestValueFlags[name] {
		return true
	}
	if trimmed, ok := strings.CutPrefix(name, "test."); ok {
		return goTestValueFlags[trimmed]
	}
	return false
}

func addDeadlockTag(raw string) string {
	tags := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	for _, tag := range tags {
		if tag == deadlockTag {
			return strings.Join(tags, ",")
		}
	}
	return strings.Join(append([]string{deadlockTag}, tags...), ",")
}

func resolveRepoRoot() (string, error) {
	if cwd, err := os.Getwd(); err == nil {
		if root, ok := findRepoRootFrom(cwd); ok {
			return canonicalRepoRoot(root)
		}
		if realCwd, err := filepath.EvalSymlinks(cwd); err == nil && realCwd != cwd {
			if root, ok := findRepoRootFrom(realCwd); ok {
				return canonicalRepoRoot(root)
			}
		}
	}

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("locate deadlocktest source path")
	}
	return canonicalRepoRoot(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func findRepoRootFrom(start string) (string, bool) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", false
	}
	for {
		if hasRepoMarkers(dir) {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func hasRepoMarkers(dir string) bool {
	for _, rel := range []string{"go.mod", filepath.Join("test", "go.mod")} {
		info, err := os.Stat(filepath.Join(dir, rel))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func canonicalRepoRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("abs repo root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("eval symlinks for repo root: %w", err)
	}
	for _, rel := range []string{"go.mod", filepath.Join("test", "go.mod")} {
		info, err := os.Stat(filepath.Join(realRoot, rel))
		if err != nil {
			return "", fmt.Errorf("expected %s under %s: %w", rel, realRoot, err)
		}
		if info.IsDir() {
			return "", fmt.Errorf("expected %s under %s to be a file", rel, realRoot)
		}
	}
	return realRoot, nil
}

func writeOverlay(tmpDir, repoRoot string) (string, error) {
	guardPath := filepath.Join(repoRoot, "internal", "lock", "lock_deadlock_guard.go")
	if _, err := os.Stat(guardPath); err != nil {
		return "", fmt.Errorf("locate lock guard file: %w", err)
	}
	overlaySource := filepath.Join(repoRoot, "test", "cmd", "deadlocktest", "overlay", "lock_deadlock.go")
	if _, err := os.Stat(overlaySource); err != nil {
		return "", fmt.Errorf("locate lock overlay source: %w", err)
	}
	overlay := struct {
		Replace map[string]string `json:"Replace"`
	}{
		Replace: map[string]string{
			guardPath: overlaySource,
		},
	}
	data, err := json.Marshal(overlay)
	if err != nil {
		return "", fmt.Errorf("marshal overlay json: %w", err)
	}
	overlayPath := filepath.Join(tmpDir, "overlay.json")
	if err := os.WriteFile(overlayPath, data, 0o600); err != nil {
		return "", fmt.Errorf("write overlay json: %w", err)
	}
	return overlayPath, nil
}

func initGoWork(ctx context.Context, tmpDir, repoRoot string) (string, error) {
	cmd := exec.CommandContext(ctx, "go", "work", "init", repoRoot, filepath.Join(repoRoot, "test"))
	cmd.Dir = tmpDir
	cmd.Env = setEnv(setEnv(os.Environ(), "PWD", tmpDir), "GOWORK", "off")
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go work init: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	return filepath.Join(tmpDir, "go.work"), nil
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+value)
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}
