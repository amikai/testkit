package lock_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNoDirectSyncMutexInRootModule(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate root go.mod: %v", err)
	}

	scanned, violations, err := findDirectSyncMutex(root)
	if err != nil {
		t.Fatalf("scan root module: %v", err)
	}
	if scanned == 0 {
		t.Fatal("scanned 0 Go files in root module; check root path")
	}
	for _, v := range violations {
		t.Errorf("%s: use github.com/amikai/testkit/internal/lock (lock.Mutex / lock.RWMutex) instead", v)
	}
}

func TestFindDirectSyncMutexDetectsViolations(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"pkg/bad.go": `package pkg
import (
	"sync"
	s "sync"
)
type Bad struct {
	a sync.Mutex
	b s.RWMutex
}
`,
		"pkg/good_test.go": `package pkg
import "sync"
var _ sync.Mutex
`,
		"internal/lock/allowed.go": `package lock
import "sync"
type Mutex = sync.Mutex
`,
		"pkg/comment.go": `package pkg
// sync.Mutex in a comment is allowed.
var X int
`,
	}
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	scanned, violations, err := findDirectSyncMutex(dir)
	if err != nil {
		t.Fatalf("findDirectSyncMutex: %v", err)
	}
	if scanned != 2 {
		t.Fatalf("scanned = %d; want 2 (pkg/bad.go and pkg/comment.go)", scanned)
	}
	if len(violations) != 2 {
		t.Fatalf("violations = %v; want 2", violations)
	}
	wantSubstrs := []string{
		"pkg/bad.go:7: direct sync.Mutex reference",
		"pkg/bad.go:8: direct s.RWMutex reference",
	}
	for i, want := range wantSubstrs {
		if !strings.Contains(filepath.ToSlash(violations[i]), want) {
			t.Errorf("violation[%d] = %q; want substring %q", i, violations[i], want)
		}
	}
}

func findDirectSyncMutex(root string) (int, []string, error) {
	fset := token.NewFileSet()
	var (
		scanned    int
		violations []string
	)

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if rel != "." && (strings.HasPrefix(name, ".") || rel == "test" || rel == filepath.Join("internal", "lock")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		scanned++
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}

		syncIdents := make(map[string]bool)
		dotSync := false
		for _, imp := range file.Imports {
			importPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil || importPath != "sync" {
				continue
			}
			if imp.Name == nil {
				syncIdents["sync"] = true
			} else if imp.Name.Name == "." {
				dotSync = true
			} else if imp.Name.Name != "_" {
				syncIdents[imp.Name.Name] = true
			}
		}
		if len(syncIdents) == 0 && !dotSync {
			return nil
		}

		ast.Inspect(file, func(n ast.Node) bool {
			switch expr := n.(type) {
			case *ast.SelectorExpr:
				id, ok := expr.X.(*ast.Ident)
				if ok && syncIdents[id.Name] && (expr.Sel.Name == "Mutex" || expr.Sel.Name == "RWMutex") {
					pos := fset.Position(expr.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: direct %s.%s reference", rel, pos.Line, id.Name, expr.Sel.Name))
				}
			case *ast.Ident:
				if dotSync && (expr.Name == "Mutex" || expr.Name == "RWMutex") {
					pos := fset.Position(expr.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: direct sync.%s reference", rel, pos.Line, expr.Name))
				}
			}
			return true
		})
		return nil
	})
	return scanned, violations, err
}
