package verification

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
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

// Check all configurations without launching Java on the pull request path.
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
	testNames := regexp.MustCompile(`(?m)^func (Test\w+)\(`)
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
		{"NetconfSessionProtocol", "NetconfThorough", "netconftest-session-protocol", netconf},
		{"NetconfTimeout", "", "netconftest-session-protocol", netconf},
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
		tests := map[string]bool{}
		files, err := filepath.Glob(filepath.Join("..", "..", pkg, "*_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			for _, match := range testNames.FindAllStringSubmatch(read(file), -1) {
				tests[match[1]] = true
			}
		}
		checkTests := func(name, list string) {
			t.Helper()
			for _, test := range strings.Split(list, ", ") {
				if !tests[test] {
					t.Errorf("%s.%s refers to unknown test %s", model.name, name, test)
				}
			}
		}
		rows := matrixRows(t, doc, model.name, 5)
		var want []string
		kind := "INVARIANT "
		switch model.name {
		case "WiretestScheduler":
			want = append(want, "SPECIFICATION SchedulerSpec")
			progress := matrixRows(t, doc, "Scheduler liveness", 4)
			if len(progress) != len(schedulerControls) {
				t.Errorf("Scheduler liveness has %d rows for %d controls", len(progress), len(schedulerControls))
			}
			for _, control := range schedulerControls {
				want = append(want, "PROPERTY "+control.property)
				row := progress[control.property]
				if row == nil {
					t.Errorf("Scheduler liveness missing %s", control.property)
					continue
				}
				if row[2] != control.name {
					t.Errorf("%s control = %q, want %q", control.property, row[2], control.name)
				}
				checkTests(control.property, row[3])
			}
		case "NetconfTimeout":
			// These two invariants share the session model's documented rows.
			want = append(want, "SPECIFICATION TimeoutSpec", "INVARIANT ConfirmedCommitSafety", "INVARIANT RunningLockExcludesForeignConfirmedCommit", "INVARIANT CandidateLockAndRollbackSafety")
			kind = "PROPERTY "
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
			rowFacts := strings.Split(cells[2], ", ")
			for _, fact := range rowFacts {
				if !declaredFacts[model.skill][fact] {
					t.Errorf("%s.%s refers to unknown AST fact %s", model.name, name, fact)
				}
				documentedFacts[model.skill+"/"+fact] = true
			}
			checkTests(name, cells[4])
			for _, id := range strings.Split(cells[3], ", ") {
				documented[pkg+"/"+id] = true
				found := slices.ContainsFunc(model.cases, func(m mutation) bool {
					return m.name == id && m.property == name && slices.Contains(rowFacts, m.fact)
				})
				if !found {
					t.Errorf("%s.%s has no matching mutant and fact for %q", model.name, name, id)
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
	} {
		for _, m := range suite.cases {
			if !documented[suite.pkg+"/"+m.name] {
				t.Errorf("undocumented mutant %s/%s", suite.pkg, m.name)
			}
		}
	}
}
