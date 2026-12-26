//go:build testkit_deadlock

package lock_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/internal/lock"
)

const helperEnv = "TESTKIT_DEADLOCK_HELPER"

func TestDeadlockEnabled(t *testing.T) {
	if !lock.Enabled {
		t.Fatal("lock.Enabled = false in deadlock build; want true")
	}
}

func TestDeadlockDetectsABBAPotentialCycle(t *testing.T) {
	runDeadlockHelper(t, "TestDeadlockHelperABBA", "abba", "POTENTIAL DEADLOCK: Inconsistent locking.")
}

func TestDeadlockHelperABBA(t *testing.T) {
	if os.Getenv(helperEnv) != "abba" {
		return
	}
	var a, b lock.Mutex
	a.Lock()
	b.Lock()
	b.Unlock()
	a.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		b.Lock()
		a.Lock()
		a.Unlock()
		b.Unlock()
	}()
	<-done
}

func TestDeadlockDetectsRecursiveLock(t *testing.T) {
	runDeadlockHelper(t, "TestDeadlockHelperRecursive", "recursive", "POTENTIAL DEADLOCK: Recursive locking:")
}

func TestDeadlockHelperRecursive(t *testing.T) {
	if os.Getenv(helperEnv) != "recursive" {
		return
	}
	var a lock.Mutex
	a.Lock()
	defer a.Unlock()
	a.Lock()
}

func runDeadlockHelper(t *testing.T, testName, mode, wantSubstr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+testName+"$")
	cmd.Env = append(os.Environ(), helperEnv+"="+mode)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("helper %s exited 0; want deadlock detection exit 2\n%s", testName, out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("helper %s exit = %v; want exit status 2\n%s", testName, err, out)
	}
	if !strings.Contains(string(out), wantSubstr) {
		t.Fatalf("helper %s output missing %q:\n%s", testName, wantSubstr, out)
	}
}

func TestDeadlockSynctestCompatible(t *testing.T) {
	for i := range 3 {
		synctest.Test(t, func(t *testing.T) {
			var mu lock.Mutex
			var rw lock.RWMutex
			start := time.Now()
			done := make(chan struct{})

			go func() {
				defer close(done)
				time.Sleep(50 * time.Millisecond)
				mu.Lock()
				rw.RLock()
				rw.RUnlock()
				mu.Unlock()
			}()

			synctest.Wait()
			<-done
			if got := time.Since(start); got != 50*time.Millisecond {
				t.Fatalf("bubble %d elapsed = %v; want 50ms", i, got)
			}

			mu.Lock()
			rw.Lock()
			rw.Unlock()
			mu.Unlock()
		})
	}
}
