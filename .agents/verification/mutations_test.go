//go:build mutation

package verification

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestMutations(t *testing.T) {
	t.Run("wiretest", func(t *testing.T) { sweep(t, "wiretest", "wiretest-synchronization", wire) })
	t.Run("netconftest", func(t *testing.T) { sweep(t, "netconftest", "netconftest-session-protocol", netconf) })
	t.Run("waitfor", func(t *testing.T) { sweep(t, "waitfor", "waitfor-notification", waitfor) })
	t.Run("explore", func(t *testing.T) { sweep(t, "explore", "explore-lifecycle", explore) })
}

// TestFizzBeeMBTDetectsMutations runs serially (no t.Parallel) because
// fizzbee-mbt-server binds fixed localhost port 50051.
func TestFizzBeeMBTDetectsMutations(t *testing.T) {
	root := filepath.Join("..", "..")
	absRoot, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	checker := filepath.Join(t.TempDir(), "check")
	if out, err := command(t, root,
		"go", "build", "-o", checker,
		filepath.Join(".agents", "skills", "wiretest-fizzbee-mbt", "scripts", "check.go"),
	); err != nil {
		t.Fatalf("build checker: %v\n%s", err, out)
	}

	exportDir := t.TempDir()
	if out, err := command(t, root,
		checker,
		"--model-only",
		"--strict-drift",
		"--check-scaffold",
		"--export-dir", exportDir,
	); err != nil {
		t.Fatalf("model check: %v\n%s", err, out)
	}
	statesDir := filepath.Join(exportDir, "out")

	if out, err := command(t, root,
		checker,
		"--states-dir", statesDir,
		"--strict-drift",
		"--max-seq-runs", "50",
		"--max-parallel-runs", "0",
		"--max-actions", "25",
	); err != nil {
		t.Fatalf("baseline: %v\n%s", err, out)
	}

	for _, m := range fizzbeeGoMutations {
		t.Run(m.name, func(t *testing.T) {
			mutatedFiles := applyEditsInDir(t, filepath.Join(absRoot, filepath.FromSlash(m.dir)), m.edits)
			replacements := make(map[string]string, len(mutatedFiles))
			tmpDir := t.TempDir()
			for absSource, src := range mutatedFiles {
				mutant := filepath.Join(tmpDir, filepath.Base(absSource))
				if err := os.WriteFile(mutant, []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
				replacements[absSource] = mutant
			}
			overlayPath := writeOverlay(t, replacements)

			out, err := command(t, root,
				checker,
				"--states-dir", statesDir,
				"--overlay", overlayPath,
				"--max-seq-runs", "600",
				"--max-parallel-runs", "0",
				"--max-actions", "25",
			)
			matched := false
			for _, want := range m.wantAny {
				if strings.Contains(out, want) {
					matched = true
					break
				}
			}
			if err == nil || !strings.Contains(out, "Validation failed:") || !matched {
				t.Fatalf("expected MBT mismatch for %s (want one of %v), got %v\n%s", m.name, m.wantAny, err, out)
			}
			t.Logf("MBT MISMATCH wiretest/%s", m.name)
		})
	}
}

func TestFizzBeeModelDetectsInvariantViolation(t *testing.T) {
	tmp := copySkillSandbox(t, "wiretest", "wiretest-fizzbee-mbt")
	skillDir := filepath.Join(".agents", "skills", "wiretest-fizzbee-mbt")
	modelPath := filepath.Join(tmp, skillDir, "model", "WiretestNetDial.fizz")
	const healBefore = "    atomic action HealAll:\n" +
		"        if self.part_c2s or self.part_s2c or self.isolated_cli:\n" +
		"            self.part_c2s = False\n" +
		"            self.part_s2c = False\n" +
		"            self.isolated_cli = False\n" +
		"            self.maybe_unblock_dial()"
	const healAfter = "    atomic action HealAll:\n" +
		"        if self.part_c2s or self.part_s2c or self.isolated_cli:\n" +
		"            self.part_c2s = False\n" +
		"            self.part_s2c = False\n" +
		"            self.isolated_cli = False"
	apply(t, modelPath, []edit{{healBefore, healAfter}})

	out, err := command(t, tmp,
		"go", "run", filepath.Join(skillDir, "scripts", "check.go"),
		"--model-only",
	)
	if err == nil || !strings.Contains(out, "FAILED: Model checker failed") || !strings.Contains(out, fizzbeeModelMutationProperty) {
		t.Fatalf("expected FizzBee model invariant violation, got %v\n%s", err, out)
	}
	t.Logf("MODEL VIOLATION wiretest/%s", fizzbeeModelMutationName)
}

func TestReplayDetectsMissingRollback(t *testing.T) {
	root := filepath.Join("..", "..")
	absRoot, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	mutatedFiles := applyEditsInDir(t, filepath.Join(absRoot, "netconftest"), []edit{{replayMissingRollbackTarget, ""}})
	replacements := make(map[string]string, len(mutatedFiles))
	tmpDir := t.TempDir()
	for absSource, src := range mutatedFiles {
		mutant := filepath.Join(tmpDir, filepath.Base(absSource))
		if err := os.WriteFile(mutant, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
		replacements[absSource] = mutant
	}
	path := writeOverlay(t, replacements)

	out, err := command(t, root, "go", "test", "-overlay", path, "-tags=tlareplay", "-count=1", "-run", "^TestTLAReplay$", "./netconftest")
	if err == nil || !strings.Contains(out, ":copy_inline_cand,") ||
		!strings.Contains(out, ":commit_confirmed,") || !strings.Contains(out, "Go: running=s") ||
		!strings.Contains(out, "TLC: running=init") {
		t.Fatalf("expected a replay mismatch after rollback, got %v\n%s", err, out)
	}
	t.Log("REPLAY MISMATCH netconftest/missing-rollback")
}

func writeOverlay(t *testing.T, replacements map[string]string) string {
	t.Helper()
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": replacements})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "overlay.json")
	if err := os.WriteFile(path, overlay, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func copySkillSandbox(t *testing.T, pkg, skill string) string {
	t.Helper()
	root := filepath.Join("..", "..")
	tmp := t.TempDir()
	skillDir := filepath.Join(".agents", "skills", skill)
	dirs := []string{"internal", skillDir}
	if pkg == "waitfor" {
		dirs = append(dirs, waitforPackages...)
	} else if pkg == "explore" {
		dirs = append(dirs, "wiretest")
	} else {
		dirs = append(dirs, pkg)
	}
	for _, dir := range dirs {
		dst := filepath.Join(tmp, dir)
		if err := os.MkdirAll(dst, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dst, os.DirFS(filepath.Join(root, dir))); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0644); err != nil {
			t.Fatal(err)
		}
	}
	return tmp
}

func command(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), args[0], args[1:]...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func cloneSandbox(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	return dst
}

func sweep(t *testing.T, pkg, skill string, cases []mutation) {
	tmp := copySkillSandbox(t, pkg, skill)
	skillDir := filepath.Join(".agents", "skills", skill)
	checker := filepath.Join(t.TempDir(), "check")
	if out, err := command(t, tmp, "go", "build", "-o", checker, filepath.Join(skillDir, "scripts", "check.go")); err != nil {
		t.Fatalf("build checker: %v\n%s", err, out)
	}
	runChecker := func(t *testing.T, dir string, flags ...string) (string, error) {
		t.Helper()
		exportDir := t.TempDir()
		args := []string{checker, "--workers=1", "--export-dir", exportDir}
		out, runErr := command(t, dir, append(args, flags...)...)
		entries, err := os.ReadDir(exportDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() == "states" || strings.HasPrefix(entry.Name(), ".tlc-") {
				t.Errorf("checker left TLC metadata in export directory: %s", entry.Name())
			}
		}
		return out, runErr
	}
	baseline, err := runChecker(t, tmp, "--strict-drift")
	if err != nil {
		t.Fatalf("baseline: %v\n%s", err, baseline)
	}
	runControls := func(controls []fairnessControl) {
		for _, control := range controls {
			t.Run(control.name, func(t *testing.T) {
				t.Parallel()
				subTmp := cloneSandbox(t, tmp)
				model := filepath.Join(subTmp, skillDir, "model")
				apply(t, filepath.Join(model, control.model+".tla"), []edit{{control.remove, ""}})
				var others []edit
				for _, c := range controls {
					if c.model == control.model && c.property != control.property {
						others = append(others, edit{"PROPERTY " + c.property, ""})
					}
				}
				if len(others) > 0 {
					apply(t, filepath.Join(model, control.model+".cfg"), others)
				}
				flags := []string{"--strict-drift"}
				if pkg == "wiretest" || pkg == "explore" {
					flags = append(flags, "--model="+control.model)
				}
				out, err := runChecker(t, subTmp, flags...)
				if err == nil || !strings.Contains(out, "Error: Temporal properties were violated.") ||
					!strings.Contains(out, control.witness) || !strings.Contains(out, "Stuttering") {
					t.Fatalf("expected counterexample for %s, got %v\n%s", control.property, err, out)
				}
				t.Logf("TEMPORAL COUNTEREXAMPLE %s/%s: %s", pkg, control.name, control.property)
			})
		}
	}
	if pkg == "wiretest" {
		// TLC 1.7.4 does not name the failed temporal formula. Isolate
		// each property in the copy, retaining every safety invariant.
		runControls(schedulerControls)
		runControls(faultTeardownControls)
		runControls(dialQueueControls)
		runControls(gateControls)
		for _, reject := range wireRejects {
			t.Run(reject.name, func(t *testing.T) {
				t.Parallel()
				subTmp := cloneSandbox(t, tmp)
				targetDir := filepath.Join(subTmp, pkg, filepath.FromSlash(reject.dir))
				for path, mutated := range applyEditsInDir(t, targetDir, reject.edits) {
					writeWithRestore(t, path, mutated)
				}
				if out, err := command(t, subTmp, "go", "build", "./"+pkg+"/..."); err != nil {
					t.Fatalf("invalid mutant: %v\n%s", err, out)
				}
				out, err := runChecker(t, subTmp)
				if err == nil || !strings.Contains(out, reject.want) {
					t.Fatalf("expected AST rejection %q, got %v\n%.900s", reject.want, err, out)
				}
				t.Logf("AST REJECTED %s/%s", pkg, reject.name)
			})
		}
	}
	if pkg == "waitfor" {
		runControls(waitforControls)
	}
	if pkg == "explore" {
		runControls(exploreWatchdogControls)
	}
	for _, m := range cases {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			subTmp := cloneSandbox(t, tmp)
			targetPkg := pkg
			targetDir := filepath.Join(subTmp, pkg, filepath.FromSlash(m.dir))
			if pkg == "waitfor" {
				targetPkg = m.dir
				targetDir = filepath.Join(subTmp, filepath.FromSlash(m.dir))
			} else if pkg == "explore" {
				targetPkg = "wiretest/explore"
				targetDir = filepath.Join(subTmp, "wiretest", "explore")
			}
			for path, mutated := range applyEditsInDir(t, targetDir, m.edits) {
				writeWithRestore(t, path, mutated)
			}
			buildTarget := "./" + targetPkg
			if pkg == "wiretest" {
				buildTarget = "./wiretest/..."
			}
			if out, err := command(t, subTmp, "go", "build", buildTarget); err != nil {
				t.Fatalf("invalid mutant: %v\n%s", err, out)
			}
			var checkFlags []string
			if pkg == "wiretest" {
				model, ok := wireModelByProperty[m.property]
				if !ok {
					t.Fatalf("no TLA+ model mapping for wiretest property %q", m.property)
				}
				checkFlags = append(checkFlags, "--model="+model)
			}
			if pkg == "explore" {
				model, ok := exploreModelByProperty[m.property]
				if !ok {
					t.Fatalf("no TLA+ model mapping for explore property %q", m.property)
				}
				checkFlags = append(checkFlags, "--model="+model)
				if m.name == "cleanups-no-defer-resume" {
					// MaxCleanups=1 leaves 0 remaining cleanups after a single cleanup aborts.
					checkFlags = append(checkFlags, "--thorough")
				}
			}
			if pkg == "netconftest" && m.name == "cancel-commit-unlocked" {
				// MaxRPCs=2 cannot fit commit_confirmed, a foreign lock, and cancel_commit.
				checkFlags = append(checkFlags, "--thorough")
			}
			out, err := runChecker(t, subTmp, checkFlags...)
			factLine := regexp.MustCompile(`(?m)^  (\w+) += (.+)$`)
			parseFacts := func(s string) map[string]string {
				res := map[string]string{}
				for _, match := range factLine.FindAllStringSubmatch(s, -1) {
					res[match[1]] = match[2]
				}
				return res
			}
			beforeFacts := parseFacts(baseline)
			afterFacts := parseFacts(out)
			var gotChanged []string
			for name, bv := range beforeFacts {
				if av, ok := afterFacts[name]; !ok || av != bv {
					gotChanged = append(gotChanged, name)
				}
			}
			slices.Sort(gotChanged)
			wantChanged := append([]string{m.fact}, m.extraFacts...)
			slices.Sort(wantChanged)
			before, after := beforeFacts[m.fact], afterFacts[m.fact]
			violations := regexp.MustCompile("(?m)^Error: .+$").FindAllString(out, -1)
			if err == nil {
				t.Fatalf("SURVIVED %s: %s=%s -> %s", m.name, m.fact, before, after)
			}
			kind := "Invariant "
			if m.property == "TimeoutEffects" {
				kind = "Action property "
			}
			trace := regexp.MustCompile(`(?m)^Error: ` + kind + m.property + ` (?:is violated\.\r?\nError: The behavior up to this point is:\r?\nState 1:|is violated by the initial state:)`)
			matched := trace.MatchString(out)
			if m.property == "ConfirmedCommitEventuallyResolves" {
				matched = strings.Contains(out, "FAIL (NetconfTimeout.cfg,") &&
					strings.Contains(out, "Error: Temporal properties were violated.") &&
					strings.Contains(out, "<DispatchReady ") && strings.Contains(out, "Stuttering")
			}
			if before == "" || after == "" || !slices.Equal(gotChanged, wantChanged) || !matched {
				t.Fatalf("unexpected result: %v, changed facts %v (want %v), %s=%q -> %q, want %s, errors %v\n%.1100s",
					err, gotChanged, wantChanged, m.fact, before, after, m.property, violations, out)
			}
			t.Logf("DETECTED %s/%s: %s=%s -> %s", pkg, m.name, m.fact, after, m.property)
		})
	}
}

func writeWithRestore(t *testing.T, path, mutated string) {
	t.Helper()
	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(path, orig, 0644); err != nil {
			t.Fatal(err)
		}
	})
	if err := os.WriteFile(path, []byte(mutated), 0644); err != nil {
		t.Fatal(err)
	}
}

func apply(t *testing.T, path string, edits []edit) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	for _, change := range edits {
		if n := strings.Count(src, change.before); n != 1 {
			t.Fatalf("stale mutation %q: found %d edit sites, want 1", change.before, n)
		}
		src = strings.Replace(src, change.before, change.after, 1)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(path, b, 0644); err != nil {
			t.Fatal(err)
		}
	})
	if err := os.WriteFile(path, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
}
