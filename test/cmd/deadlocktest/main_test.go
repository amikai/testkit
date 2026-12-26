package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseArgs(t *testing.T) {
	cases := []struct {
		name     string
		in       []string
		wantMod  string
		wantArgs []string
		wantErr  bool
	}{
		{
			name:     "default",
			in:       nil,
			wantMod:  "root",
			wantArgs: []string{"./..."},
		},
		{
			name:     "separator forwards args",
			in:       []string{"--", "-count=1", "./internal/lock"},
			wantMod:  "root",
			wantArgs: []string{"-count=1", "./internal/lock"},
		},
		{
			name:     "module test with separator",
			in:       []string{"-module=test", "--", "-count=1", "./wire"},
			wantMod:  "test",
			wantArgs: []string{"-count=1", "./wire"},
		},
		{
			name:     "module test space form without separator",
			in:       []string{"-module", "test", "-count=1", "./wire"},
			wantMod:  "test",
			wantArgs: []string{"-count=1", "./wire"},
		},
		{
			name:     "double dash module equals",
			in:       []string{"--module=test", "./wire"},
			wantMod:  "test",
			wantArgs: []string{"./wire"},
		},
		{
			name:    "invalid module",
			in:      []string{"-module=other"},
			wantErr: true,
		},
		{
			name:    "missing module value",
			in:      []string{"-module"},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mod, args, err := parseArgs(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseArgs(%q) succeeded (%q, %q); want error", tc.in, mod, args)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseArgs(%q) error = %v", tc.in, err)
			}
			if mod != tc.wantMod || !reflect.DeepEqual(args, tc.wantArgs) {
				t.Fatalf("parseArgs(%q) = (%q, %q); want (%q, %q)", tc.in, mod, args, tc.wantMod, tc.wantArgs)
			}
		})
	}
}

func TestMergeDeadlockTag(t *testing.T) {
	cases := []struct {
		name    string
		in      []string
		want    []string
		wantErr string
	}{
		{
			name: "adds tag when absent",
			in:   []string{"-count=1", "./..."},
			want: []string{"-tags=testkit_deadlock", "-count=1", "./..."},
		},
		{
			name: "merges equals form",
			in:   []string{"-tags=tlareplay", "./netconftest"},
			want: []string{"-tags=testkit_deadlock,tlareplay", "./netconftest"},
		},
		{
			name: "merges double dash equals form",
			in:   []string{"--tags=tlareplay", "./netconftest"},
			want: []string{"--tags=testkit_deadlock,tlareplay", "./netconftest"},
		},
		{
			name: "merges space form",
			in:   []string{"-tags", "tlareplay,foo", "./netconftest"},
			want: []string{"-tags", "testkit_deadlock,tlareplay,foo", "./netconftest"},
		},
		{
			name: "steps past value flags before tags",
			in:   []string{"-run", "TestFoo", "-count", "1", "-tags", "tlareplay", "./netconftest"},
			want: []string{"-run", "TestFoo", "-count", "1", "-tags", "testkit_deadlock,tlareplay", "./netconftest"},
		},
		{
			name: "steps past test-prefixed value flags",
			in:   []string{"-test.timeout", "30s", "-tags=tlareplay", "./netconftest"},
			want: []string{"-test.timeout", "30s", "-tags=testkit_deadlock,tlareplay", "./netconftest"},
		},
		{
			name: "preserves existing testkit_deadlock tag",
			in:   []string{"-tags=testkit_deadlock,tlareplay", "./netconftest"},
			want: []string{"-tags=testkit_deadlock,tlareplay", "./netconftest"},
		},
		{
			name: "preserves unrelated deadlock tag alongside testkit_deadlock",
			in:   []string{"-tags=deadlock", "./internal/lock"},
			want: []string{"-tags=testkit_deadlock,deadlock", "./internal/lock"},
		},
		{
			name: "merges tags after package argument",
			in:   []string{"./internal/lock", "-tags=tlareplay"},
			want: []string{"./internal/lock", "-tags=testkit_deadlock,tlareplay"},
		},
		{
			name: "merges tags after multiple package arguments and flags",
			in:   []string{"./internal/lock", "./netconftest", "-v", "-tags", "tlareplay"},
			want: []string{"./internal/lock", "./netconftest", "-v", "-tags", "testkit_deadlock,tlareplay"},
		},
		{
			name: "stops at positional binary arg after post-package flags",
			in:   []string{"./internal/lock", "-v", "extra", "-tags=ignored"},
			want: []string{"-tags=testkit_deadlock", "./internal/lock", "-v", "extra", "-tags=ignored"},
		},
		{
			name: "stops before binary args separator",
			in:   []string{"./internal/lock", "--", "-tags=ignored"},
			want: []string{"-tags=testkit_deadlock", "./internal/lock", "--", "-tags=ignored"},
		},
		{
			name: "stops at -args",
			in:   []string{"-v", "-args", "-overlay=ignored", "-tags=ignored"},
			want: []string{"-tags=testkit_deadlock", "-v", "-args", "-overlay=ignored", "-tags=ignored"},
		},
		{
			name:    "rejects -overlay equals",
			in:      []string{"-overlay=/tmp/other.json", "./internal/lock"},
			wantErr: "-overlay",
		},
		{
			name:    "rejects -overlay after package argument",
			in:      []string{"./internal/lock", "-overlay=/tmp/other.json"},
			wantErr: "-overlay",
		},
		{
			name:    "rejects --overlay space",
			in:      []string{"-count", "1", "--overlay", "/tmp/other.json", "./internal/lock"},
			wantErr: "-overlay",
		},
		{
			name:    "rejects -modfile equals",
			in:      []string{"-modfile=other.mod", "./internal/lock"},
			wantErr: "-modfile",
		},
		{
			name:    "rejects --modfile space",
			in:      []string{"--modfile", "other.mod", "./internal/lock"},
			wantErr: "-modfile",
		},
		{
			name:    "rejects -C",
			in:      []string{"-C", "test", "./internal/lock"},
			wantErr: "-C",
		},
		{
			name:    "rejects -C after package argument",
			in:      []string{"./internal/lock", "-C=test"},
			wantErr: "-C",
		},
		{
			name:    "rejects missing -tags value",
			in:      []string{"-tags"},
			wantErr: "requires a value",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mergeDeadlockTag(tc.in)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("mergeDeadlockTag(%q) succeeded (%q); want error containing %q", tc.in, got, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("mergeDeadlockTag(%q) error = %q; want substring %q", tc.in, err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("mergeDeadlockTag(%q) error = %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("mergeDeadlockTag(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSetEnv(t *testing.T) {
	base := []string{"FOO=1", "GOWORK=/old/go.work", "PWD=/old/pwd", "GOWORK=/dup/go.work"}
	got := setEnv(setEnv(base, "PWD", "/new/pwd"), "GOWORK", "/new/go.work")
	want := []string{"FOO=1", "GOWORK=/new/go.work", "PWD=/new/pwd"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("setEnv = %q; want %q", got, want)
	}

	appended := setEnv([]string{"FOO=1"}, "GOWORK", "off")
	wantAppended := []string{"FOO=1", "GOWORK=off"}
	if !reflect.DeepEqual(appended, wantAppended) {
		t.Fatalf("setEnv append = %q; want %q", appended, wantAppended)
	}
}

func TestDeadlockRunnerInternalLock(t *testing.T) {
	var buf bytes.Buffer
	code := run(t.Context(), []string{"--", "-count=1", "./internal/lock"}, nil, &buf, &buf)
	if code != 0 {
		t.Fatalf("deadlocktest ./internal/lock exited %d; want 0\n%s", code, buf.String())
	}
}

func TestDeadlockRunnerTagsAfterPackageStaysEnabled(t *testing.T) {
	var buf bytes.Buffer
	code := run(t.Context(), []string{"--", "./internal/lock", "-count=1", "-tags=deadlock", "-run", "^TestDeadlockEnabled$"}, nil, &buf, &buf)
	if code != 0 {
		t.Fatalf("deadlocktest ./internal/lock -tags=deadlock exited %d; want 0\n%s", code, buf.String())
	}
}

func TestDeadlockRunnerIgnoresAmbientGoWorkAndSymlinkedPWD(t *testing.T) {
	repoRoot, err := resolveRepoRoot()
	if err != nil {
		t.Fatal(err)
	}

	linkParent := t.TempDir()
	symlinkRoot := filepath.Join(linkParent, "repo-link")
	if err := os.Symlink(repoRoot, symlinkRoot); err != nil {
		t.Fatalf("symlink repo root: %v", err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	symlinkTestDir := filepath.Join(symlinkRoot, "test")
	if err := os.Chdir(symlinkTestDir); err != nil {
		t.Fatalf("chdir symlinked test dir: %v", err)
	}
	t.Setenv("PWD", symlinkTestDir)
	t.Setenv("GOWORK", filepath.Join(linkParent, "nonexistent.work"))

	var buf bytes.Buffer
	code := run(t.Context(), []string{"--", "-count=1", "-run", "^TestDeadlockEnabled$", "./internal/lock"}, nil, &buf, &buf)
	if code != 0 {
		t.Fatalf("deadlocktest under symlinked PWD and invalid ambient GOWORK exited %d; want 0\n%s", code, buf.String())
	}

	buf.Reset()
	code = run(t.Context(), []string{"-module=test", "--", "-count=1", "-run", "^TestParseArgs$", "./cmd/deadlocktest"}, nil, &buf, &buf)
	if code != 0 {
		t.Fatalf("deadlocktest -module=test under symlinked PWD and invalid ambient GOWORK exited %d; want 0\n%s", code, buf.String())
	}
}

func TestBareTagsTestkitDeadlockFailsClosed(t *testing.T) {
	repoRoot, err := resolveRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "test", "-tags=testkit_deadlock", "./internal/lock")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("bare go test -tags=testkit_deadlock succeeded; want compile failure\n%s", out)
	}
	if !strings.Contains(string(out), "useGoCTestRunCmdDeadlocktestInsteadOfBareTagsTestkitDeadlock") {
		t.Fatalf("expected guard identifier in compile error, got:\n%s", out)
	}
}

func TestDownstreamTagsDeadlockUsesSyncMutex(t *testing.T) {
	repoRoot, err := resolveRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "test", "-tags=deadlock", "-count=1", "./internal/lock")
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go test -tags=deadlock ./internal/lock failed: %v\n%s", err, out)
	}
}
