package clitest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCIEnabled(t *testing.T) {
	cases := map[string]bool{
		"":      false,
		"0":     false,
		"false": false,
		"FALSE": false,
		"False": false,
		"1":     true,
		"true":  true,
		"TRUE":  true,
		"yes":   true,
	}
	for v, want := range cases {
		t.Run(v, func(t *testing.T) {
			t.Setenv("CI", v)
			assert.Equal(t, want, CIEnabled())
		})
	}
}

func TestEnv(t *testing.T) {
	t.Setenv("CLITEST_DROP_ME", "1")
	t.Setenv("CLITEST_KEEP_ME", "2")
	env := Env(func(k string) bool { return k == "CLITEST_DROP_ME" }, "CLITEST_EXTRA=3")
	assert.NotContains(t, env, "CLITEST_DROP_ME=1")
	assert.Contains(t, env, "CLITEST_KEEP_ME=2")
	assert.Contains(t, env, "CLITEST_EXTRA=3")
}

func TestLookPathSbinFallback(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("POSIX sbin fallback does not apply on " + runtime.GOOS)
	}

	t.Setenv("PATH", t.TempDir())

	sbin1 := t.TempDir()
	sbin2 := t.TempDir()

	execPath := filepath.Join(sbin2, "mytool")
	require.NoError(t, os.WriteFile(execPath, []byte("#!/bin/sh\n"), 0o755))

	nonExecPath := filepath.Join(sbin1, "nonexec")
	require.NoError(t, os.WriteFile(nonExecPath, []byte("not executable\n"), 0o644))

	shadowNonExec := filepath.Join(sbin1, "mytool")
	require.NoError(t, os.WriteFile(shadowNonExec, []byte("not executable\n"), 0o644))

	dirTool := filepath.Join(sbin1, "dirtool")
	require.NoError(t, os.Mkdir(dirTool, 0o755))

	subDir := filepath.Join(sbin1, "sub")
	require.NoError(t, os.Mkdir(subDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(subDir, "tool"), []byte("#!/bin/sh\n"), 0o755))

	got, err := lookPath("mytool", []string{sbin1, sbin2})
	require.NoError(t, err)
	assert.Equal(t, execPath, got)

	_, err = lookPath("nonexec", []string{sbin1, sbin2})
	assert.Error(t, err)

	_, err = lookPath("dirtool", []string{sbin1, sbin2})
	assert.Error(t, err)

	_, err = lookPath("sub/tool", []string{sbin1, sbin2})
	assert.Error(t, err)
}

func TestCmdExec(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("sh -c test requires a POSIX shell")
	}

	res := Cmd{}.Exec(t, "sh", "-c", "printf ok")
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, "ok", res.Output)
	assert.Greater(t, res.Elapsed, time.Duration(0))

	res = Cmd{}.Exec(t, "sh", "-c", "printf fail; exit 42")
	assert.Equal(t, 42, res.ExitCode)
	assert.Equal(t, "fail", res.Output)
	assert.Greater(t, res.Elapsed, time.Duration(0))
}
