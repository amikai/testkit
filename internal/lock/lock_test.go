//go:build !testkit_deadlock

package lock_test

import (
	"testing"

	"github.com/amikai/testkit/internal/lock"
)

func TestLockDefaultDisabled(t *testing.T) {
	if lock.Enabled {
		t.Fatal("lock.Enabled = true in default build; want false")
	}

	var mu lock.Mutex
	n := 0
	mu.Lock()
	n++
	mu.Unlock()

	var rw lock.RWMutex
	rw.Lock()
	n++
	rw.Unlock()
	rw.RLock()
	got := n
	rw.RUnlock()
	if got != 2 {
		t.Fatalf("n = %d, want 2", got)
	}
}
