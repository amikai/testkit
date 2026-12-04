// Package clitest holds the helpers shared by tests that drive an external
// client binary.
package clitest

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// CIEnabled reports whether CI is set to anything but "", "false", or "0",
// compared case-insensitively.
func CIEnabled() bool {
	v := strings.ToLower(os.Getenv("CI"))
	return v != "" && v != "false" && v != "0"
}

// Unavailable skips the test locally but fails it when CI is enabled, so a CI
// image that loses a client cannot turn its interop test into a silent skip.
// Use it only for clients the CI runner is expected to provide.
func Unavailable(t testing.TB, format string, args ...any) {
	t.Helper()
	if CIEnabled() {
		t.Fatalf(format+" (required when CI is set)", args...)
	}
	t.Skipf(format, args...)
}

// LookPath returns the path of the named binary, or reports it Unavailable.
func LookPath(t testing.TB, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		Unavailable(t, "%s not available", name)
	}
	return p
}

// WriteFile writes data to a mode 0600 file called name in a fresh temporary
// directory and returns its path.
func WriteFile(t testing.TB, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, data, 0o600))
	return p
}

// WriteCAFile writes cert as a PEM trust file, so a client can verify a
// server presenting it.
func WriteCAFile(t testing.TB, cert *x509.Certificate) string {
	t.Helper()
	return WriteFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

// Output runs name with env (the test's environment when nil) and stdin, and
// returns its combined output. The command is killed after timeout.
func Output(t testing.TB, timeout time.Duration, env []string, stdin io.Reader, name string, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	return cmd.CombinedOutput()
}
