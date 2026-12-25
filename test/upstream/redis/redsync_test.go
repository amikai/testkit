package redis_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/go-redsync/redsync/v4"
	redsyncredis "github.com/go-redsync/redsync/v4/redis"
	"github.com/go-redsync/redsync/v4/redis/goredis/v9"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Redsync implements the lock "as described in" the Redis documentation, where
// a client that fails to acquire it unlocks all instances. A comment in Redsync
// (default branch) says why: "otherwise nodes that were already acquired stay locked until
// they expire". With WithFailFast, a slow node must not stay locked either.
//
// Node 1 is slow and free, nodes 2 and 3 belong to Alice. Bob fails, and Alice
// unlocks. Nobody holds the lock now, so Carol must get it, even though node 3
// is down: two of three nodes are enough.
func TestRedsyncFailFastReleasesSlowNode(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-redsync/redsync v4.18.2, https://github.com/go-redsync/redsync/issues/278: with WithFailFast, a failed TryLock leaves its key on a slow node, which blocks everybody until it expires")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		for _, node := range redisNodes {
			go new(lockServer).serve(vnet.MustListen("tcp", node+":6379"))
		}
		slowNode := &net.IPAddr{IP: net.ParseIP(redisNodes[0])}
		alice := newMutex(t, vnet, "10.0.1.1")
		bob := newMutex(t, vnet, "10.0.1.2")
		carol := newMutex(t, vnet, "10.0.1.3")

		lockAndUnlock(t, bob) // opens Bob's connections

		vnet.Isolate(slowNode) // node 1 misses Alice's lock
		require.NoError(t, alice.TryLock())
		time.Sleep(time.Second)
		vnet.Rejoin(slowNode)
		require.Error(t, bob.TryLock())
		time.Sleep(time.Second)
		_, err := alice.Unlock()
		require.NoError(t, err)
		time.Sleep(time.Second)

		vnet.Isolate(&net.IPAddr{IP: net.ParseIP(redisNodes[2])})
		assert.NoError(t, carol.TryLock(), "nobody holds the lock")
		time.Sleep(time.Minute) // go-redis gives up dialing the nodes that were down
	})
}

func lockAndUnlock(t *testing.T, mutex *redsync.Mutex) {
	require.NoError(t, mutex.TryLock())
	time.Sleep(time.Second)
	_, err := mutex.Unlock()
	require.NoError(t, err)
	time.Sleep(time.Second)
}

var redisNodes = []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}

func newMutex(t *testing.T, vnet *wiretest.Net, host string) *redsync.Mutex {
	var pools []redsyncredis.Pool
	for i, node := range redisNodes {
		delay := time.Millisecond
		if i == 0 {
			delay = 50 * time.Millisecond // node 1 is slow
		}
		vnet.SetLinkStreamConfig(&net.IPAddr{IP: net.ParseIP(host)}, &net.IPAddr{IP: net.ParseIP(node)},
			wiretest.StreamConfig{MinDelay: delay, MaxDelay: delay})
		client := redis.NewClient(&redis.Options{
			Addr:            node + ":6379",
			Protocol:        2,
			DisableIdentity: true,
			Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
				time.Sleep(2 * delay) // the TCP handshake, which wiretest does not delay
				return vnet.DialFromContext(ctx, network, host+":0", addr)
			},
		})
		t.Cleanup(func() { _ = client.Close() })
		pools = append(pools, goredis.NewPool(client))
	}
	return redsync.New(pools...).NewMutex("lock", redsync.WithFailFast(true), redsync.WithExpiry(time.Minute))
}

// lockServer is a Redis server with one key. It knows the two commands that
// Lock and Unlock send: SET NX and the script that deletes the key if it has
// the given value. It does not expire the key, as the test ends before that.
type lockServer struct {
	mu    sync.Mutex
	value string
}

func (s *lockServer) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			br := bufio.NewReader(c)
			for {
				args, err := readCommand(br)
				if err != nil {
					return
				}
				if _, err := fmt.Fprint(c, s.do(args)); err != nil {
					return
				}
			}
		}()
	}
}

func (s *lockServer) do(args []string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch strings.ToLower(args[0]) {
	case "set":
		if s.value != "" {
			return "$-1\r\n"
		}
		s.value = args[2]
		return "+OK\r\n"
	case "evalsha", "eval":
		switch s.value {
		case "":
			return ":-1\r\n"
		case args[len(args)-1]:
			s.value = ""
			return ":1\r\n"
		}
		return ":0\r\n"
	}
	return "-ERR unknown command\r\n"
}
