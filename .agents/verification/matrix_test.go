package verification

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Check both configurations without launching Java on the pull request path.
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
	invariant := regexp.MustCompile(`(?m)^INVARIANT +(\w+)`)
	for _, model := range []struct {
		name, thorough, skill string
		cases                 []mutation
	}{
		{"WiretestSync", "WiretestThorough", "wiretest-synchronization", wire},
		{"WiretestScheduler", "WiretestSchedulerThorough", "wiretest-synchronization", wire},
		{"NetconfSessionProtocol", "NetconfThorough", "netconftest-session-protocol", netconf},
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
		_, section, ok := strings.Cut(doc, "## "+model.name+"\n")
		if !ok {
			t.Fatalf("missing matrix for %s", model.name)
		}
		section, _, _ = strings.Cut(section, "\n## ")
		rows := map[string][]string{}
		for line := range strings.Lines(section) {
			if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| Invariant ") {
				continue
			}
			cells := strings.Split(strings.TrimSpace(line), " | ")
			if len(cells) != 5 {
				t.Fatalf("malformed matrix row %q", line)
			}
			name := strings.TrimPrefix(cells[0], "| ")
			if rows[name] != nil {
				t.Fatalf("duplicate row for %s", name)
			}
			rows[name] = cells
		}
		for _, cfg := range []string{model.name, model.thorough} {
			properties := invariant.FindAllStringSubmatch(read(filepath.Join(dir, cfg+".cfg")), -1)
			if len(properties) == 0 || len(properties) != len(rows) {
				t.Errorf("%s has %d invariants but %d documented rows", cfg, len(properties), len(rows))
			}
			for _, property := range properties {
				if rows[property[1]] == nil {
					t.Errorf("%s missing %s", model.name, property[1])
				}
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
			for _, test := range strings.Split(strings.TrimSuffix(cells[4], " |"), ", ") {
				if !tests[test] {
					t.Errorf("%s.%s refers to unknown test %s", model.name, name, test)
				}
			}
			for _, id := range strings.Split(cells[3], ", ") {
				documented[pkg+"/"+id] = true
				found := slices.ContainsFunc(model.cases, func(m mutation) bool {
					return m.name == id && m.invariant == name && slices.Contains(rowFacts, m.fact)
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
