package clitest

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func CIEnabled() bool {
	v := strings.ToLower(os.Getenv("CI"))
	return v != "" && v != "false" && v != "0"
}

func SkipOrFailInCI(t testing.TB, format string, args ...any) {
	t.Helper()
	if CIEnabled() {
		t.Fatalf(format+" (required when CI is set)", args...)
	}
	t.Skipf(format, args...)
}

var defaultSbinDirs = []string{"/usr/sbin", "/sbin", "/usr/local/sbin"}

func lookPath(name string, sbinDirs []string) (string, error) {
	p, err := exec.LookPath(name)
	if err == nil {
		return p, nil
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" || name == "" || strings.ContainsRune(name, '/') {
		return "", err
	}
	for _, dir := range sbinDirs {
		candidate := filepath.Join(dir, name)
		info, statErr := os.Stat(candidate)
		if statErr == nil && !info.IsDir() && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", err
}

func LookPath(t testing.TB, name string) string {
	t.Helper()
	p, err := lookPath(name, defaultSbinDirs)
	if err != nil {
		SkipOrFailInCI(t, "%s not available", name)
	}
	return p
}

func WriteFile(t testing.TB, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

func WriteCAFile(t testing.TB, cert *x509.Certificate) string {
	t.Helper()
	return WriteFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func Env(drop func(key string) bool, extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if drop != nil && drop(k) {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

type Cmd struct {
	Timeout time.Duration
	Env     []string
	Stdin   io.Reader
}

func (c Cmd) Output(t testing.TB, name string, args ...string) ([]byte, error) {
	t.Helper()
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = c.Env
	cmd.Stdin = c.Stdin
	return cmd.CombinedOutput()
}

type ExecResult struct {
	Output   string
	ExitCode int
	Elapsed  time.Duration
}

func (c Cmd) Exec(t testing.TB, name string, args ...string) ExecResult {
	t.Helper()
	start := time.Now()
	out, err := c.Output(t, name, args...)
	elapsed := time.Since(start)
	if err == nil {
		return ExecResult{Output: string(out), ExitCode: 0, Elapsed: elapsed}
	}
	var ee *exec.ExitError
	require.ErrorAs(t, err, &ee, "%s failed:\n%s", filepath.Base(name), out)
	require.True(t, ee.Exited(), "%s terminated abnormally (%v):\n%s", filepath.Base(name), err, out)
	return ExecResult{Output: string(out), ExitCode: ee.ExitCode(), Elapsed: elapsed}
}

func (c Cmd) Run(t testing.TB, name string, args ...string) {
	t.Helper()
	out, err := c.Output(t, name, args...)
	require.NoError(t, err, "%s failed:\n%s", filepath.Base(name), out)
}
