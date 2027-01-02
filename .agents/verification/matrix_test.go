package verification

import (
	"bytes"
	"go/ast"
	"go/build"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func matrixRows(t *testing.T, doc, heading string, columns int) map[string][]string {
	t.Helper()
	_, section, ok := strings.Cut(doc, "## "+heading+"\n")
	if !ok {
		t.Fatalf("missing matrix for %s", heading)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	rows := map[string][]string{}
	for line := range strings.Lines(section) {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| Invariant ") || strings.HasPrefix(line, "| Property ") {
			continue
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "| "), " | ")
		if len(cells) != columns || rows[cells[0]] != nil {
			t.Fatalf("%s: malformed or duplicate matrix row %q", heading, line)
		}
		rows[cells[0]] = cells
	}
	if len(rows) == 0 {
		t.Fatalf("empty matrix for %s", heading)
	}
	return rows
}

func TestVerificationMatrix(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(data), "\r\n", "\n")
	}
	doc := read("README.md")
	testBuildCtx := build.Default
	testBuildCtx.BuildTags = append(slices.Clone(testBuildCtx.BuildTags), "tlareplay", "mutation")
	loadedTests := map[string]map[string]bool{}
	loadTests := func(pkg string) map[string]bool {
		if tests := loadedTests[pkg]; tests != nil {
			return tests
		}
		tests := map[string]bool{}
		pkgDir := filepath.Join("..", "..", filepath.FromSlash(pkg))
		entries, err := os.ReadDir(pkgDir)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, "_test.go") {
				continue
			}
			full := filepath.Join(pkgDir, name)
			info, statErr := os.Stat(full)
			if statErr != nil || info.IsDir() {
				continue
			}
			matched, matchErr := testBuildCtx.MatchFile(pkgDir, name)
			if matchErr != nil {
				t.Fatalf("match build constraints %s/%s: %v", pkg, name, matchErr)
			}
			if !matched {
				continue
			}
			af, parseErr := parser.ParseFile(fset, full, nil, 0)
			if parseErr != nil {
				t.Fatalf("parse %s/%s: %v", pkg, name, parseErr)
			}
			if af.Name.Name == "documentation" {
				continue
			}
			for _, d := range af.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if ok && fn.Recv == nil && fn.Name != nil && strings.HasPrefix(fn.Name.Name, "Test") {
					tests[fn.Name.Name] = true
				}
			}
		}
		loadedTests[pkg] = tests
		return tests
	}
	factDecl := regexp.MustCompile(`(?m)^(\w+) == `)
	documented := map[string]bool{}
	documentedFacts := map[string]bool{}
	declaredFacts := map[string]map[string]bool{}
	directives := regexp.MustCompile(`(?m)^(?:SPECIFICATION|INVARIANT|PROPERTY) +\w+$`)
	for _, model := range []struct {
		name, thorough, skill string
		cases                 []mutation
	}{
		{"WiretestSync", "WiretestThorough", "wiretest-synchronization", wire},
		{"WiretestScheduler", "WiretestSchedulerThorough", "wiretest-synchronization", wire},
		{"WiretestFaultTeardown", "WiretestFaultTeardownThorough", "wiretest-synchronization", wire},
		{"WiretestDialQueue", "WiretestDialQueueThorough", "wiretest-synchronization", wire},
		{"StreamctlGate", "StreamctlGateThorough", "wiretest-synchronization", wire},
		{"NetconfSessionProtocol", "NetconfThorough", "netconftest-session-protocol", netconf},
		{"NetconfTimeout", "", "netconftest-session-protocol", netconf},
		{"WaitForNotification", "WaitForNotificationThorough", "waitfor-notification", waitfor},
		{"ExploreWatchdog", "ExploreWatchdogThorough", "explore-lifecycle", explore},
		{"ExploreUnwind", "ExploreUnwindThorough", "explore-lifecycle", explore},
	} {
		dir := filepath.Join("..", "skills", model.skill, "model")
		pkg, _, _ := strings.Cut(model.skill, "-")
		if declaredFacts[model.skill] == nil {
			checker := read(filepath.Join("..", "skills", model.skill, "scripts", "check.go"))
			_, block, ok := strings.Cut(checker, "---- MODULE CodeFacts ----\n")
			if !ok {
				t.Fatalf("%s missing CodeFacts template", model.skill)
			}
			block, _, ok = strings.Cut(block, "\n====")
			if !ok {
				t.Fatalf("%s missing CodeFacts end delimiter", model.skill)
			}
			facts := map[string]bool{}
			for _, match := range factDecl.FindAllStringSubmatch(block, -1) {
				facts[match[1]] = true
			}
			declaredFacts[model.skill] = facts
		}
		checkTests := func(name, list string) {
			t.Helper()
			for _, test := range strings.Split(list, ", ") {
				testPkg := pkg
				testName := test
				if p, tn, ok := strings.Cut(test, "."); ok {
					testPkg, testName = p, tn
				}
				if !loadTests(testPkg)[testName] {
					t.Errorf("%s.%s refers to unknown test %s", model.name, name, test)
				}
			}
		}
		checkProgress := func(heading string, controls []fairnessControl) []string {
			t.Helper()
			var props []string
			progress := matrixRows(t, doc, heading, 4)
			if len(progress) != len(controls) {
				t.Errorf("%s has %d rows for %d controls", heading, len(progress), len(controls))
			}
			for _, control := range controls {
				props = append(props, "PROPERTY "+control.property)
				row := progress[control.property]
				if row == nil {
					t.Errorf("%s missing %s", heading, control.property)
					continue
				}
				if row[2] != control.name {
					t.Errorf("%s control = %q, want %q", control.property, row[2], control.name)
				}
				checkTests(control.property, row[3])
			}
			return props
		}
		rows := matrixRows(t, doc, model.name, 5)
		var want []string
		kind := "INVARIANT "
		switch model.name {
		case "WiretestScheduler":
			want = append(want, "SPECIFICATION SchedulerSpec")
			want = append(want, checkProgress("Scheduler liveness", schedulerControls)...)
		case "WiretestFaultTeardown":
			want = append(want, "SPECIFICATION FaultTeardownSpec")
			want = append(want, checkProgress("Fault teardown liveness", faultTeardownControls)...)
		case "WiretestDialQueue":
			want = append(want, "SPECIFICATION DialQueueSpec")
			want = append(want, checkProgress("Dial queue liveness", dialQueueControls)...)
		case "StreamctlGate":
			want = append(want, "SPECIFICATION GateSpec")
			want = append(want, checkProgress("Streamctl gate liveness", gateControls)...)
		case "NetconfTimeout":
			want = append(want, "SPECIFICATION TimeoutSpec", "INVARIANT ConfirmedCommitSafety", "INVARIANT RunningLockExcludesForeignConfirmedCommit", "INVARIANT CandidateLockAndRollbackSafety")
			kind = "PROPERTY "
		case "WaitForNotification":
			want = append(want, "SPECIFICATION WaitForSpec")
			want = append(want, checkProgress("WaitFor liveness", waitforControls)...)
		case "ExploreWatchdog":
			want = append(want, "SPECIFICATION WatchdogSpec")
			want = append(want, checkProgress("Explore watchdog liveness", exploreWatchdogControls)...)
		}
		for name := range rows {
			want = append(want, kind+name)
		}
		slices.Sort(want)
		for _, cfg := range []string{model.name, model.thorough} {
			if cfg == "" {
				continue
			}
			got := directives.FindAllString(read(filepath.Join(dir, cfg+".cfg")), -1)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%s directives differ\n got %q\nwant %q", cfg, got, want)
			}
		}
		for name, cells := range rows {
			var rowFacts []string
			if cells[2] != "-" {
				rowFacts = strings.Split(cells[2], ", ")
				for _, fact := range rowFacts {
					if !declaredFacts[model.skill][fact] {
						t.Errorf("%s.%s refers to unknown AST fact %s", model.name, name, fact)
					}
					documentedFacts[model.skill+"/"+fact] = true
				}
			}
			checkTests(name, cells[4])
			if cells[3] != "-" {
				for _, id := range strings.Split(cells[3], ", ") {
					documented[pkg+"/"+id] = true
					found := slices.ContainsFunc(model.cases, func(m mutation) bool {
						if m.name != id || m.property != name || !slices.Contains(rowFacts, m.fact) {
							return false
						}
						for _, ef := range m.extraFacts {
							if !declaredFacts[model.skill][ef] {
								t.Errorf("%s.%s mutant %q refers to unknown extraFact %s", model.name, name, m.name, ef)
							}
						}
						return true
					})
					if !found {
						t.Errorf("%s.%s has no matching mutant and fact for %q", model.name, name, id)
					}
				}
			}
		}
	}
	for skill, facts := range declaredFacts {
		for fact := range facts {
			if !documentedFacts[skill+"/"+fact] {
				t.Errorf("undocumented AST fact %s/%s", skill, fact)
			}
		}
	}
	for _, suite := range []struct {
		pkg   string
		cases []mutation
	}{
		{"wiretest", wire},
		{"netconftest", netconf},
		{"waitfor", waitfor},
		{"explore", explore},
	} {
		for _, m := range suite.cases {
			if !documented[suite.pkg+"/"+m.name] {
				t.Errorf("undocumented mutant %s/%s", suite.pkg, m.name)
			}
		}
	}

	fizzSpec := read(filepath.Join("..", "skills", "wiretest-fizzbee-mbt", "model", "WiretestNetDial.fizz"))
	assertionDecl := regexp.MustCompile(`(?m)^always assertion (\w+):`)
	var wantAssertions []string
	for _, match := range assertionDecl.FindAllStringSubmatch(fizzSpec, -1) {
		wantAssertions = append(wantAssertions, match[1])
	}
	slices.Sort(wantAssertions)

	fizzRows := matrixRows(t, doc, "WiretestNetDial", 4)
	gotAssertions := make([]string, 0, len(fizzRows))
	for name := range fizzRows {
		gotAssertions = append(gotAssertions, name)
	}
	slices.Sort(gotAssertions)
	if !slices.Equal(gotAssertions, wantAssertions) {
		t.Errorf("WiretestNetDial assertions differ\n got %q\nwant %q", gotAssertions, wantAssertions)
	}

	fizzMBTRows := matrixRows(t, doc, "WiretestNetDial MBT", 4)
	fizzSkill := read(filepath.Join("..", "skills", "wiretest-fizzbee-mbt", "SKILL.md"))
	for name := range fizzMBTRows {
		if !strings.Contains(fizzSkill, "**"+name+".**") {
			t.Errorf("WiretestNetDial MBT property %s is not documented in wiretest-fizzbee-mbt/SKILL.md", name)
		}
	}

	wireTests := loadTests("wiretest")
	knownFizzMutations := map[string]string{
		fizzbeeModelMutationName: fizzbeeModelMutationProperty,
	}
	for _, m := range fizzbeeGoMutations {
		if m.property == "" {
			t.Errorf("FizzBee mutant %q missing property binding", m.name)
		}
		knownFizzMutations[m.name] = m.property
	}
	documentedFizzMutations := map[string]bool{}
	for _, section := range []struct {
		heading string
		rows    map[string][]string
	}{
		{"WiretestNetDial", fizzRows},
		{"WiretestNetDial MBT", fizzMBTRows},
	} {
		for name, cells := range section.rows {
			if cells[2] != "-" {
				for _, id := range strings.Split(cells[2], ", ") {
					wantProp, ok := knownFizzMutations[id]
					if !ok {
						t.Errorf("%s.%s refers to unknown FizzBee mutant %q", section.heading, name, id)
					} else if wantProp != name {
						t.Errorf("%s.%s binds FizzBee mutant %q, want property %q", section.heading, name, id, wantProp)
					}
					documentedFizzMutations[id] = true
				}
			}
			for _, test := range strings.Split(cells[3], ", ") {
				if !wireTests[test] {
					t.Errorf("%s.%s refers to unknown test %s", section.heading, name, test)
				}
			}
		}
	}
	for id := range knownFizzMutations {
		if !documentedFizzMutations[id] {
			t.Errorf("undocumented FizzBee mutant wiretest/%s", id)
		}
	}
}

func TestSkillWiringAndDrift(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	skillsDir := filepath.Join(repoRoot, ".agents", "skills")
	entries, err := os.ReadDir(skillsDir)
	if err != nil {
		t.Fatal(err)
	}
	matrixSrcBytes, err := os.ReadFile("matrix_test.go")
	if err != nil {
		t.Fatal(err)
	}
	mainWorkflowBytes, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	matrixSrc := string(matrixSrcBytes)
	mainWorkflow := string(mainWorkflowBytes)

	var formalSkills []string
	for _, ent := range entries {
		if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		name := ent.Name()
		skillMD := filepath.Join(skillsDir, name, "SKILL.md")
		checkGo := filepath.Join(skillsDir, name, "scripts", "check.go")
		if _, err := os.Stat(skillMD); err != nil {
			continue
		}
		checkBytes, err := os.ReadFile(checkGo)
		if err != nil {
			continue
		}
		formalSkills = append(formalSkills, name)

		if !strings.Contains(matrixSrc, `"`+name+`"`) {
			t.Errorf("formal verification skill %s is missing from .agents/verification/matrix_test.go", name)
		}
		relCheck := "./.agents/skills/" + name + "/scripts/check.go"
		requireScaffold := strings.Contains(string(checkBytes), `"check-scaffold"`)
		if !workflowHasActiveSkillCheck(mainWorkflow, relCheck, requireScaffold) {
			t.Errorf("formal verification skill %s is not actively invoked with required thorough flags in .github/workflows/main.yml (want %s)", name, relCheck)
		}
	}
	if len(formalSkills) < 4 {
		t.Fatalf("discovered %d formal verification skills, want at least 4", len(formalSkills))
	}

	for _, skill := range formalSkills {
		t.Run(skill, func(t *testing.T) {
			t.Parallel()
			script := filepath.Join(".agents", "skills", skill, "scripts", "check.go")
			cmd := exec.CommandContext(t.Context(), "go", "run", script, "--drift-only")
			cmd.Dir = repoRoot
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s failed --drift-only; load .agents/skills/%s/SKILL.md and run go run ./.agents/skills/%s/scripts/check.go --thorough:\n%s",
					skill, skill, skill, out)
			}
		})
	}
}

func TestASTDigestInvarianceAndSensitivity(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	sandbox := t.TempDir()
	for _, rel := range []string{
		"internal",
		"netconftest",
		filepath.Join(".agents", "skills", "netconftest-session-protocol"),
	} {
		dst := filepath.Join(sandbox, rel)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dst, os.DirFS(filepath.Join(repoRoot, rel))); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sandbox, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	checker := filepath.Join(t.TempDir(), "netconf-check")
	buildCmd := exec.CommandContext(t.Context(), "go", "build", "-o", checker,
		filepath.Join(".agents", "skills", "netconftest-session-protocol", "scripts", "check.go"))
	buildCmd.Dir = sandbox
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build checker: %v\n%s", err, out)
	}
	runDrift := func() (string, error) {
		cmd := exec.CommandContext(t.Context(), checker, "--drift-only")
		cmd.Dir = sandbox
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	pkgDir := filepath.Join(sandbox, "netconftest")
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	var targetPath string
	var targetAST *ast.File
	fset := token.NewFileSet()
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") ||
			name == "framing.go" || name == "message.go" {
			continue
		}
		full := filepath.Join(pkgDir, name)
		af, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		funcCount := 0
		for _, d := range af.Decls {
			if _, ok := d.(*ast.FuncDecl); ok {
				funcCount++
			}
		}
		if funcCount >= 2 {
			targetPath = full
			targetAST = af
			break
		}
	}
	if targetPath == "" {
		t.Fatal("found no covered netconftest file with >= 2 functions")
	}
	origBytes, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatal(err)
	}

	commented := "// Package-level doc comment edit.\n" + string(origBytes) + "\n// Trailing comment edit.\n"
	if err := os.WriteFile(targetPath, []byte(commented), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runDrift(); err != nil {
		t.Fatalf("comment-only edit triggered drift: %v\n%s", err, out)
	}

	var movedFunc *ast.FuncDecl
	var keptDecls []ast.Decl
	var importDecls []ast.Decl
	for i := len(targetAST.Decls) - 1; i >= 0; i-- {
		if fn, ok := targetAST.Decls[i].(*ast.FuncDecl); ok && movedFunc == nil {
			movedFunc = fn
			continue
		}
		keptDecls = append(keptDecls, targetAST.Decls[i])
	}
	slices.Reverse(keptDecls)
	for _, d := range targetAST.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			importDecls = append(importDecls, gd)
		}
	}
	trimmedAST := &ast.File{Name: targetAST.Name, Decls: keptDecls}
	splitAST := &ast.File{Name: ast.NewIdent(targetAST.Name.Name), Decls: append(importDecls, movedFunc)}

	var trimmedBuf, splitBuf bytes.Buffer
	if err := format.Node(&trimmedBuf, fset, trimmedAST); err != nil {
		t.Fatal(err)
	}
	if err := format.Node(&splitBuf, fset, splitAST); err != nil {
		t.Fatal(err)
	}
	splitPath := filepath.Join(pkgDir, "zz_split_invariance.go")
	if err := os.WriteFile(targetPath, trimmedBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(splitPath, splitBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runDrift(); err != nil {
		t.Fatalf("intra-package file split triggered drift: %v\n%s", err, out)
	}

	renamedPath := filepath.Join(pkgDir, "zz_split_renamed.go")
	if err := os.Rename(splitPath, renamedPath); err != nil {
		t.Fatal(err)
	}
	if out, err := runDrift(); err != nil {
		t.Fatalf("ordinary file rename triggered drift: %v\n%s", err, out)
	}

	windowsPath := filepath.Join(pkgDir, "zz_split_windows.go")
	if err := os.Rename(renamedPath, windowsPath); err != nil {
		t.Fatal(err)
	}
	if out, err := runDrift(); err == nil {
		t.Fatalf("expected _windows.go rename to fail --drift-only, got pass:\n%s", out)
	}

	underscorePath := filepath.Join(pkgDir, "_zz_split_renamed.go")
	if err := os.Rename(windowsPath, underscorePath); err != nil {
		t.Fatal(err)
	}
	if out, err := runDrift(); err == nil {
		t.Fatalf("expected underscore-prefixed rename to fail --drift-only, got pass:\n%s", out)
	}

	dotPath := filepath.Join(pkgDir, ".zz_split_renamed.go")
	if err := os.Rename(underscorePath, dotPath); err != nil {
		t.Fatal(err)
	}
	if out, err := runDrift(); err == nil {
		t.Fatalf("expected dot-prefixed rename to fail --drift-only, got pass:\n%s", out)
	}
	_ = os.Remove(dotPath)

	codeChange := splitBuf.String() + "\nvar unexpectedDriftSentinel = 1\n"
	if err := os.WriteFile(renamedPath, []byte(codeChange), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runDrift(); err == nil {
		t.Fatalf("expected code change to fail --drift-only, got pass:\n%s", out)
	}
}

func isDisabledYAMLIf(line string) bool {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "if:") {
		return false
	}
	val := strings.TrimSpace(stripShellComment(strings.TrimPrefix(t, "if:")))
	val = strings.Trim(val, `"'`)
	compact := strings.ToLower(strings.ReplaceAll(val, " ", ""))
	return compact == "false" || compact == "${{false}}"
}

func isYAMLContinueOnErrorTrue(line string) bool {
	t := strings.TrimSpace(line)
	if !strings.HasPrefix(t, "continue-on-error:") {
		return false
	}
	val := strings.TrimSpace(stripShellComment(strings.TrimPrefix(t, "continue-on-error:")))
	val = strings.Trim(val, `"'`)
	compact := strings.ToLower(strings.ReplaceAll(val, " ", ""))
	return compact == "true" || compact == "${{true}}"
}

func workflowHasActiveSkillCheck(yaml, relCheck string, requireScaffold bool) bool {
	lines := strings.Split(strings.ReplaceAll(yaml, "\r\n", "\n"), "\n")
	indentOf := func(s string) int {
		return len(s) - len(strings.TrimLeft(s, " "))
	}
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed != "steps:" {
			continue
		}
		stepsInd := indentOf(lines[i])
		jobDisabled := false
		for k := i - 1; k >= 0; k-- {
			prev := lines[k]
			pt := strings.TrimSpace(prev)
			if pt == "" || strings.HasPrefix(pt, "#") {
				continue
			}
			pInd := indentOf(prev)
			if pInd < stepsInd {
				break
			}
			if pInd == stepsInd && (isDisabledYAMLIf(pt) || isYAMLContinueOnErrorTrue(pt)) {
				jobDisabled = true
				break
			}
		}
		var steps [][]string
		j := i + 1
		for j < len(lines) {
			cur := lines[j]
			ct := strings.TrimSpace(cur)
			if ct == "" || strings.HasPrefix(ct, "#") {
				j++
				continue
			}
			ind := indentOf(cur)
			if ind < stepsInd {
				break
			}
			if ind == stepsInd && !strings.HasPrefix(ct, "- ") {
				if isDisabledYAMLIf(ct) || isYAMLContinueOnErrorTrue(ct) {
					jobDisabled = true
				}
				j++
				continue
			}
			if !strings.HasPrefix(ct, "- ") {
				j++
				continue
			}
			stepInd := ind
			var stepLines []string
			stepLines = append(stepLines, strings.Repeat(" ", stepInd+2)+strings.TrimPrefix(ct, "- "))
			j++
			for j < len(lines) {
				nc := lines[j]
				nt := strings.TrimSpace(nc)
				if nt == "" || strings.HasPrefix(nt, "#") {
					stepLines = append(stepLines, nc)
					j++
					continue
				}
				nInd := indentOf(nc)
				if nInd < stepInd || (nInd == stepInd && strings.HasPrefix(nt, "- ")) || (nInd <= stepsInd && !strings.HasPrefix(nt, "- ")) {
					break
				}
				stepLines = append(stepLines, nc)
				j++
			}
			steps = append(steps, stepLines)
		}
		if jobDisabled {
			continue
		}
		for _, stepLines := range steps {
			if stepRunsSkillCheck(stepLines, relCheck, requireScaffold) {
				return true
			}
		}
	}
	return false
}

func stepRunsSkillCheck(stepLines []string, relCheck string, requireScaffold bool) bool {
	indentOf := func(s string) int {
		return len(s) - len(strings.TrimLeft(s, " "))
	}
	var runCmds []string
	for i := 0; i < len(stepLines); i++ {
		t := strings.TrimSpace(stepLines[i])
		if isDisabledYAMLIf(t) || isYAMLContinueOnErrorTrue(t) {
			return false
		}
		if !strings.HasPrefix(t, "run:") {
			continue
		}
		runInd := indentOf(stepLines[i])
		rest := strings.TrimSpace(strings.TrimPrefix(t, "run:"))
		switch rest {
		case "|", "|-", "|+", ">", ">-", ">+":
			folded := strings.HasPrefix(rest, ">")
			var block []string
			for i+1 < len(stepLines) {
				next := stepLines[i+1]
				nt := strings.TrimSpace(next)
				if nt == "" {
					if folded {
						block = append(block, "")
					}
					i++
					continue
				}
				if indentOf(next) <= runInd {
					break
				}
				block = append(block, nt)
				i++
			}
			if folded {
				var cur []string
				for _, b := range block {
					if b == "" {
						if len(cur) > 0 {
							runCmds = append(runCmds, strings.Join(cur, " "))
							cur = nil
						}
						continue
					}
					cur = append(cur, b)
				}
				if len(cur) > 0 {
					runCmds = append(runCmds, strings.Join(cur, " "))
				}
			} else {
				runCmds = append(runCmds, block...)
			}
		default:
			if rest != "" {
				runCmds = append(runCmds, stripShellComment(rest))
			}
		}
	}
	return shellInvokesSkillCheck(runCmds, relCheck, requireScaffold)
}

func stripShellComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func extractHeredocDelim(line string) (delim string, stripTabs bool) {
	var quote byte
	escaped := false
	for i := 0; i+1 < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '<' && line[i+1] == '<' {
			if i+2 < len(line) && line[i+2] == '<' {
				i += 2
				continue
			}
			j := i + 2
			if j < len(line) && line[j] == '-' {
				stripTabs = true
				j++
			}
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			var b strings.Builder
			var q byte
			for j < len(line) {
				ch := line[j]
				if q != 0 {
					if ch == q {
						q = 0
					} else {
						b.WriteByte(ch)
					}
					j++
					continue
				}
				if ch == '\'' || ch == '"' {
					q = ch
					j++
					continue
				}
				if ch == '\\' && j+1 < len(line) {
					j++
					b.WriteByte(line[j])
					j++
					continue
				}
				if ch == ' ' || ch == '\t' || ch == ';' || ch == '&' || ch == '|' || ch == '>' || ch == '<' {
					break
				}
				b.WriteByte(ch)
				j++
			}
			return b.String(), stripTabs
		}
	}
	return "", false
}

func disablesShellErrexit(fields []string) bool {
	if len(fields) < 2 || fields[0] != "set" {
		return false
	}
	for i := 1; i < len(fields); i++ {
		arg := fields[i]
		if arg == "+o" && i+1 < len(fields) && fields[i+1] == "errexit" {
			return true
		}
		if strings.HasPrefix(arg, "+") && len(arg) > 1 && arg != "+o" && strings.ContainsRune(arg[1:], 'e') {
			return true
		}
	}
	return false
}

func hasUnquotedShellChainOrSubshell(line string) bool {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '|', '&', '(', ')', '{', '}', '`':
			return true
		}
	}
	return false
}

func splitUnquotedSemicolons(line string) []string {
	var out []string
	var quote byte
	escaped := false
	start := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ';' {
			out = append(out, strings.TrimSpace(line[start:i]))
			start = i + 1
		}
	}
	out = append(out, strings.TrimSpace(line[start:]))
	return out
}

func splitEnforcingShellCommands(lines []string) ([]string, bool) {
	var noHeredocs []string
	for i := 0; i < len(lines); i++ {
		clean := stripShellComment(lines[i])
		if clean == "" {
			continue
		}
		noHeredocs = append(noHeredocs, clean)
		if delim, stripTabs := extractHeredocDelim(clean); delim != "" {
			for i+1 < len(lines) {
				i++
				cand := lines[i]
				if stripTabs {
					cand = strings.TrimLeft(cand, "\t")
				}
				if strings.TrimSpace(cand) == delim {
					break
				}
			}
		}
	}

	var joined []string
	var cur strings.Builder
	for _, line := range noHeredocs {
		if trimmed, ok := strings.CutSuffix(line, "\\"); ok {
			cur.WriteString(trimmed)
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(line)
		joined = append(joined, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		joined = append(joined, cur.String())
	}

	var cmds []string
	blockDepth := 0
	for _, line := range joined {
		for _, stmt := range splitUnquotedSemicolons(line) {
			if stmt == "" {
				continue
			}
			fields := shellFields(stmt)
			if len(fields) == 0 {
				continue
			}
			if disablesShellErrexit(fields) {
				return nil, false
			}
			first := fields[0]
			switch first {
			case "if", "while", "until", "for", "case", "select":
				blockDepth++
				continue
			case "fi", "done", "esac":
				if blockDepth > 0 {
					blockDepth--
				}
				continue
			case "then", "else", "elif", "do", "in":
				continue
			}
			if strings.HasPrefix(stmt, "{") || strings.HasPrefix(stmt, "(") ||
				strings.HasSuffix(stmt, "{") || strings.Contains(first, "()") {
				blockDepth++
				if strings.HasSuffix(stmt, "}") || strings.HasSuffix(stmt, ")") {
					blockDepth--
				}
				continue
			}
			if first == "}" || first == ")" || strings.HasPrefix(first, "}") || strings.HasPrefix(first, ")") {
				if blockDepth > 0 {
					blockDepth--
				}
				continue
			}
			if blockDepth > 0 {
				continue
			}
			if first == "exit" || first == "return" {
				return cmds, true
			}
			if first == "!" || hasUnquotedShellChainOrSubshell(stmt) {
				continue
			}
			cmds = append(cmds, stmt)
		}
	}
	return cmds, true
}

func shellFields(cmd string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	escaped := false
	inTok := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			inTok = true
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			inTok = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			inTok = true
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			inTok = true
		case ' ', '\t':
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteByte(c)
			inTok = true
		}
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}

func parseBoolCheckerFlag(rawVal string, hasEq bool) (bool, bool) {
	if !hasEq {
		return true, true
	}
	b, err := strconv.ParseBool(rawVal)
	if err != nil {
		return false, false
	}
	return b, true
}

func shellInvokesSkillCheck(lines []string, relCheck string, requireScaffold bool) bool {
	cmds, ok := splitEnforcingShellCommands(lines)
	if !ok {
		return false
	}
	for _, cmd := range cmds {
		toks := shellFields(cmd)
		for len(toks) > 0 && strings.Contains(toks[0], "=") && !strings.HasPrefix(toks[0], "-") {
			toks = toks[1:]
		}
		if len(toks) < 3 || toks[0] != "go" || toks[1] != "run" {
			continue
		}
		if toks[2] != relCheck {
			continue
		}
		var hasThorough, hasStrict, hasScaffold bool
		validFlags := true
		args := toks[3:]
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if !strings.HasPrefix(arg, "-") || arg == "-" || arg == "--" {
				validFlags = false
				break
			}
			trimmed := strings.TrimLeft(arg, "-")
			if len(arg)-len(trimmed) > 2 || trimmed == "" {
				validFlags = false
				break
			}
			name, eqVal, hasEq := strings.Cut(trimmed, "=")
			switch name {
			case "thorough":
				v, ok := parseBoolCheckerFlag(eqVal, hasEq)
				if !ok {
					validFlags = false
				}
				hasThorough = v
			case "strict-drift":
				v, ok := parseBoolCheckerFlag(eqVal, hasEq)
				if !ok {
					validFlags = false
				}
				hasStrict = v
			case "check-scaffold":
				v, ok := parseBoolCheckerFlag(eqVal, hasEq)
				if !ok {
					validFlags = false
				}
				hasScaffold = v
			case "workers":
				val := eqVal
				if !hasEq {
					if i+1 >= len(args) {
						validFlags = false
						break
					}
					i++
					val = args[i]
				}
				if n, err := strconv.Atoi(val); err != nil || n < 1 {
					validFlags = false
				}
			case "model":
				val := eqVal
				if !hasEq {
					if i+1 >= len(args) {
						validFlags = false
						break
					}
					i++
					val = args[i]
				}
				if val != "all" {
					validFlags = false
				}
			default:
				validFlags = false
			}
			if !validFlags {
				break
			}
		}
		if validFlags && hasThorough && hasStrict && (!requireScaffold || hasScaffold) {
			return true
		}
	}
	return false
}

func TestWorkflowHasActiveSkillCheck(t *testing.T) {
	mainBytes, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "main.yml"))
	if err != nil {
		t.Fatal(err)
	}
	const wantSync = "./.agents/skills/wiretest-synchronization/scripts/check.go"
	if !workflowHasActiveSkillCheck(string(mainBytes), wantSync, false) {
		t.Fatalf("expected main.yml to actively invoke %s", wantSync)
	}
	const wantFizz = "./.agents/skills/wiretest-fizzbee-mbt/scripts/check.go"
	if !workflowHasActiveSkillCheck(string(mainBytes), wantFizz, true) {
		t.Fatalf("expected main.yml to actively invoke %s with --check-scaffold", wantFizz)
	}
	const foo = "./.agents/skills/foo/scripts/check.go"
	cases := []struct {
		name     string
		yaml     string
		scaffold bool
		want     bool
	}{
		{"active_block", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          go run " + foo + " --thorough --strict-drift\n", false, true},
		{"active_folded", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: >-\n          go run " + foo + "\n          --thorough --strict-drift\n", false, true},
		{"active_scaffold", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift --check-scaffold\n", true, true},
		{"missing_required_scaffold", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift\n", true, false},
		{"drift_only_early_exit", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift --drift-only\n", false, false},
		{"model_only_early_exit", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift --check-scaffold --model-only\n", true, false},
		{"replay_override", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift --replay\n", false, false},
		{"single_model_filter", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift --model=WiretestSync\n", false, false},
		{"thorough_false_override", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift --thorough=false\n", false, false},
		{"or_true_swallows_failure", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift || true\n", false, false},
		{"and_then_or_true_swallows_failure", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift && echo ok || true\n", false, false},
		{"false_and_short_circuit", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          false && go run " + foo + " --thorough --strict-drift\n          true\n", false, false},
		{"set_plus_e_swallows_failure", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          set +e\n          go run " + foo + " --thorough --strict-drift\n", false, false},
		{"set_plus_ex_swallows_failure", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          set +ex\n          go run " + foo + " --thorough --strict-drift\n", false, false},
		{"set_plus_o_errexit_swallows_failure", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          set +o errexit\n          go run " + foo + " --thorough --strict-drift\n", false, false},
		{"step_continue_on_error_true", "jobs:\n  m:\n    steps:\n      - name: Check\n        continue-on-error: true\n        run: go run " + foo + " --thorough --strict-drift\n", false, false},
		{"job_continue_on_error_true", "jobs:\n  m:\n    continue-on-error: true\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift\n", false, false},
		{"job_level_if_false", "jobs:\n  m:\n    if: false\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift\n", false, false},
		{"job_if_false_after_steps", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough --strict-drift\n    if: false\n", false, false},
		{"multiline_if_false_block", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          if false; then\n            go run " + foo + " --thorough --strict-drift\n          fi\n", false, false},
		{"brace_group_or_true", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          {\n            go run " + foo + " --thorough --strict-drift\n          } || true\n", false, false},
		{"uncalled_shell_function", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          noop() {\n            go run " + foo + " --thorough --strict-drift\n          }\n", false, false},
		{"heredoc_text_only", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          cat <<'EOF'\n          go run " + foo + " --thorough --strict-drift\n          EOF\n", false, false},
		{"early_exit_before_check", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          exit 0\n          go run " + foo + " --thorough --strict-drift\n", false, false},
		{"commented_out", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: |\n          # go run " + foo + " --thorough --strict-drift\n", false, false},
		{"echo_only", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: echo go run " + foo + " --thorough --strict-drift\n", false, false},
		{"if_false", "jobs:\n  m:\n    steps:\n      - name: Check\n        if: false\n        run: go run " + foo + " --thorough --strict-drift\n", false, false},
		{"if_expr_false", "jobs:\n  m:\n    steps:\n      - name: Check\n        if: ${{ false }}\n        run: go run " + foo + " --thorough --strict-drift\n", false, false},
		{"missing_strict_drift", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough\n", false, false},
		{"missing_thorough", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --strict-drift\n", false, false},
		{"trailing_comment_hides_flag", "jobs:\n  m:\n    steps:\n      - name: Check\n        run: go run " + foo + " --thorough # --strict-drift\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := workflowHasActiveSkillCheck(tc.yaml, foo, tc.scaffold); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestApplyEditsCommentResilience(t *testing.T) {
	synthDir := t.TempDir()
	synthFile := filepath.Join(synthDir, "wait.go")
	const synthSrc = `package sample

import "context"

func wait(ctx context.Context, ch <-chan struct{}) error {
	var ctxErr error
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		// First comment that can change freely.
		/* Block comment between statements. */
		ctxErr = ctx.Err()
	}
	return ctxErr
}
`
	if err := os.WriteFile(synthFile, []byte(synthSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	gotSynth := applyEditsInDir(t, synthDir, []edit{{
		"case <-ctx.Done():\n\t\tctxErr = ctx.Err()",
		"case <-ctx.Done():\n\t\treturn ctx.Err()",
	}})
	if len(gotSynth) != 1 || !strings.Contains(gotSynth[synthFile], "return ctx.Err()") {
		t.Fatalf("unexpected synthetic mutation result: %v", gotSynth)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "tacacstest")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(dst, os.DirFS(filepath.Join(repoRoot, "tacacstest"))); err != nil {
		t.Fatal(err)
	}
	idx := slices.IndexFunc(waitfor, func(m mutation) bool { return m.name == "ctx-direct-return-tacacs" })
	if idx < 0 {
		t.Fatal("missing ctx-direct-return-tacacs mutant")
	}
	patToks := tokenizeGo("pattern", []byte(waitfor[idx].edits[0].before), true)
	entries, err := os.ReadDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	injected := false
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") ||
			!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		p := filepath.Join(dst, name)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		toks := tokenizeGo(p, raw, false)
		spans := findTokenMatches(toks, patToks)
		if len(spans) != 1 {
			continue
		}
		var insertAt int
		for _, tk := range toks {
			if tk.start > spans[0][0] && tk.end < spans[0][1] {
				insertAt = tk.start
				break
			}
		}
		if insertAt == 0 {
			t.Fatal("found no interior token position in matched span")
		}
		withComments := string(raw[:insertAt]) + "\n// Injected line comment.\n/* Injected block comment. */\n" + string(raw[insertAt:])
		if err := os.WriteFile(p, []byte(withComments), 0o600); err != nil {
			t.Fatal(err)
		}
		injected = true
		break
	}
	if !injected {
		t.Fatal("failed to locate ctx-direct-return-tacacs token span in tacacstest")
	}
	if got := applyEditsInDir(t, dst, waitfor[idx].edits); len(got) != 1 {
		t.Fatalf("expected 1 modified file after comment injection, got %d", len(got))
	}
}

func TestApplyEditsMultiFileSplitAndImportAdjust(t *testing.T) {
	t.Run("synthetic_split_and_funclit_param_type", func(t *testing.T) {
		modDir := t.TempDir()
		write := func(rel, content string) {
			t.Helper()
			full := filepath.Join(modDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("go.mod", "module example.com/m\n\ngo 1.26\n")
		write("lock/lock.go", "package lock\n\ntype ChanMutex chan struct{}\nfunc NewChanMutex() ChanMutex { return make(ChanMutex, 1) }\n")
		write("core/core.go", "package core\n\ntype Event[T any] struct{ V T }\nfunc Notify(ch *chan struct{}) {}\n")
		write("pkg/type_only.go", `package pkg

import "example.com/m/lock"

type session struct {
	wmu lock.ChanMutex
}
`)
		write("pkg/ctor.go", `package pkg

import "example.com/m/lock"

func newSession() *session {
	return &session{
		wmu: lock.NewChanMutex(),
	}
}
`)
		write("pkg/funclit_split.go", `package pkg

import (
	"time"

	"example.com/m/core"
)

func flushDue(now time.Time) func(core.Event[int]) time.Time {
	fn := func(ev core.Event[int]) time.Time {
		_ = ev
		return now
	}
	return fn
}

func deliver(ch *chan struct{}) {
	core.Notify(ch)
}
`)
		pkgDir := filepath.Join(modDir, "pkg")
		mutated := applyEditsInDir(t, pkgDir, []edit{
			{"wmu lock.ChanMutex", "wmu sync.Mutex"},
			{"wmu: lock.NewChanMutex(),", ""},
			{"core.Notify(ch)", ""},
		})
		if len(mutated) != 3 {
			t.Fatalf("expected 3 modified files, got %d (%v)", len(mutated), mutated)
		}
		for p, content := range mutated {
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.CommandContext(t.Context(), "go", "build", "./...")
		cmd.Dir = modDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("synthetic split build failed: %v\n%s", err, out)
		}
	})

	t.Run("netconftest_dynamic_session_split", func(t *testing.T) {
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		sandbox := t.TempDir()
		for _, rel := range []string{"internal", "netconftest"} {
			dst := filepath.Join(sandbox, rel)
			if err := os.MkdirAll(dst, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.CopyFS(dst, os.DirFS(filepath.Join(repoRoot, rel))); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"go.mod", "go.sum"} {
			data, err := os.ReadFile(filepath.Join(repoRoot, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sandbox, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		netconfDir := filepath.Join(sandbox, "netconftest")
		entries, err := os.ReadDir(netconfDir)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		var ownerPath string
		var ownerAST *ast.File
		var movedSpec *ast.TypeSpec
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") ||
				!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			p := filepath.Join(netconfDir, name)
			af, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			var keptDecls []ast.Decl
			for _, d := range af.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.TYPE {
					keptDecls = append(keptDecls, d)
					continue
				}
				var keptSpecs []ast.Spec
				for _, sp := range gd.Specs {
					ts := sp.(*ast.TypeSpec)
					if ts.Name.Name == "session" {
						movedSpec = ts
						continue
					}
					keptSpecs = append(keptSpecs, sp)
				}
				if len(keptSpecs) > 0 {
					gd.Specs = keptSpecs
					keptDecls = append(keptDecls, gd)
				}
			}
			if movedSpec != nil {
				af.Decls = keptDecls
				ownerPath = p
				ownerAST = af
				break
			}
		}
		if movedSpec == nil {
			t.Fatal("type session not found in netconftest package")
		}
		var trimmed bytes.Buffer
		if err := format.Node(&trimmed, fset, ownerAST); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ownerPath, trimmed.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		splitAST := &ast.File{
			Name: ast.NewIdent("netconftest"),
			Decls: []ast.Decl{
				&ast.GenDecl{
					Tok: token.IMPORT,
					Specs: []ast.Spec{
						&ast.ImportSpec{Path: &ast.BasicLit{Kind: token.STRING, Value: `"context"`}},
						&ast.ImportSpec{Path: &ast.BasicLit{Kind: token.STRING, Value: `"github.com/amikai/antlion/internal/lock"`}},
					},
				},
				&ast.GenDecl{
					Tok:   token.TYPE,
					Specs: []ast.Spec{movedSpec},
				},
			},
		}
		var splitBuf bytes.Buffer
		if err := format.Node(&splitBuf, fset, splitAST); err != nil {
			t.Fatal(err)
		}
		splitPath := filepath.Join(netconfDir, "zz_session_type.go")
		if err := os.WriteFile(splitPath, splitBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		idx := slices.IndexFunc(netconf, func(m mutation) bool { return m.name == "sync-mutex" })
		if idx < 0 {
			t.Fatal("missing sync-mutex mutant")
		}
		mutated := applyEditsInDir(t, netconfDir, netconf[idx].edits)
		if len(mutated) != 2 {
			t.Fatalf("expected 2 modified files after splitting type session, got %d (%v)", len(mutated), mutated)
		}
		for p, content := range mutated {
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		buildCmd := exec.CommandContext(t.Context(), "go", "build", "./netconftest")
		buildCmd.Dir = sandbox
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("mutated split netconftest failed to build: %v\n%s", err, out)
		}
	})

	t.Run("wiretest_deliver_funclit_split", func(t *testing.T) {
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatal(err)
		}
		sandbox := t.TempDir()
		for _, rel := range []string{"internal", "wiretest"} {
			dst := filepath.Join(sandbox, rel)
			if err := os.MkdirAll(dst, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.CopyFS(dst, os.DirFS(filepath.Join(repoRoot, rel))); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"go.mod", "go.sum"} {
			data, err := os.ReadFile(filepath.Join(repoRoot, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sandbox, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		wireDir := filepath.Join(sandbox, "wiretest")
		entries, err := os.ReadDir(wireDir)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		var extracted []ast.Decl
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") ||
				!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			p := filepath.Join(wireDir, name)
			af, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			var kept []ast.Decl
			changed := false
			for _, d := range af.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if ok && (fn.Name.Name == "flushDueLocked" || fn.Name.Name == "deliverLocked") {
					extracted = append(extracted, fn)
					changed = true
					continue
				}
				kept = append(kept, d)
			}
			if changed {
				af.Decls = kept
				var buf bytes.Buffer
				if err := format.Node(&buf, fset, af); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(adjustImports(p, buf.String(), nil, nil)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		if len(extracted) != 2 {
			t.Fatalf("extracted %d functions, want 2 (flushDueLocked and deliverLocked)", len(extracted))
		}
		splitDecls := []ast.Decl{
			&ast.GenDecl{
				Tok: token.IMPORT,
				Specs: []ast.Spec{
					&ast.ImportSpec{Path: &ast.BasicLit{Kind: token.STRING, Value: `"time"`}},
					&ast.ImportSpec{Path: &ast.BasicLit{Kind: token.STRING, Value: `"github.com/amikai/antlion/wiretest/internal/core"`}},
				},
			},
		}
		splitDecls = append(splitDecls, extracted...)
		var splitBuf bytes.Buffer
		if err := format.Node(&splitBuf, fset, &ast.File{Name: ast.NewIdent("wiretest"), Decls: splitDecls}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wireDir, "zz_deliver_split.go"), splitBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}

		idx := slices.IndexFunc(wire, func(m mutation) bool { return m.name == "reader-wake" })
		if idx < 0 {
			t.Fatal("missing reader-wake mutant")
		}
		for p, content := range applyEditsInDir(t, wireDir, wire[idx].edits) {
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		buildCmd := exec.CommandContext(t.Context(), "go", "build", "./wiretest/...")
		buildCmd.Dir = sandbox
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("reader-wake after flushDueLocked+deliverLocked split failed to build: %v\n%s", err, out)
		}
	})

	t.Run("scoping_and_import_edge_cases", func(t *testing.T) {
		write := func(t *testing.T, root, rel, content string) {
			t.Helper()
			full := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		buildAll := func(t *testing.T, dir string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), "go", "build", "./...")
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("go build failed: %v\n%s", err, out)
			}
		}

		modDir := t.TempDir()
		write(t, modDir, "go.mod", "module example.com/m\n\ngo 1.26\n")
		write(t, modDir, "transport/transport.go", "package transport\n\nconst Name = \"tcp\"\n")
		write(t, modDir, "go-lock/lock.go", "package lock\n\ntype ChanMutex chan struct{}\n")
		write(t, modDir, "myerrors/myerrors.go", "package myerrors\n\nfunc Other() {}\n")
		write(t, modDir, "pkg/gen.go", "//go:build ignore\n\npackage main\n\nvar sync = true\nfunc main() { _ = sync }\n")
		write(t, modDir, "pkg/inactive_windows.go", "//go:build windows\n\npackage pkg\n\nvar errors = 1\nfunc dup() int { return 99 }\n")
		write(t, modDir, "pkg/other.go", `package pkg

import (
	T "example.com/m/transport"
	errors "example.com/m/myerrors"
)

var DefaultTransport = T.Name

func UseCustomErrors() { errors.Other() }
`)
		write(t, modDir, "pkg/server.go", `package pkg

import (
	_ "errors"
	"sync"
	s "sync"

	"example.com/m/go-lock"
)

type Runner interface {
	Run()
}

type Server[T Runner] struct {
	mu   lock.ChanMutex
	raw  sync.Mutex
	wg   s.WaitGroup
	flag bool
}

func (srv *Server[T]) Exec(x T) error {
	if srv.flag {
		T.Run(x)
	}
	return nil
}

func dup() int { return 99 }
`)
		buildAll(t, modDir)
		pkgDir := filepath.Join(modDir, "pkg")
		edits := []edit{
			{"raw  sync.Mutex", "raw  int"},
			{"return nil", `return errors.New("boom")`},
			{"return 99", "return 100"},
		}
		for p, src := range applyEditsInDir(t, pkgDir, edits) {
			if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		buildAll(t, modDir)
	})
}
