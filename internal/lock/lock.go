//go:build !testkit_deadlock

package lock

import "sync"

const Enabled = false

type Mutex = sync.Mutex

type RWMutex = sync.RWMutex
