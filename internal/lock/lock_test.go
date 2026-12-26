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
	mu.Lock()
	mu.Unlock()

	var rw lock.RWMutex
	rw.RLock()
	rw.RUnlock()
	rw.Lock()
	rw.Unlock()
}
