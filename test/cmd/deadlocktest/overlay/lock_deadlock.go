//go:build testkit_deadlock

package lock

import deadlock "github.com/sasha-s/go-deadlock"

const Enabled = true

func init() {
	// Disable wait-timeout timers and timer pooling so testing/synctest
	// bubbles never see cross-bubble timers or background callbacks,
	// while keeping AB-BA lock-order cycle and recursive-lock detection active.
	deadlock.Opts.DeadlockTimeout = 0
	deadlock.Opts.TimerPool = deadlock.TimerPoolDisabled
}

type Mutex = deadlock.Mutex

type RWMutex = deadlock.RWMutex
