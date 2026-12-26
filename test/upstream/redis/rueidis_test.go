package redis_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/redis/rueidis"
	"github.com/redis/rueidis/rueidislock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rueidisAddr = "10.0.1.1:6379"

// serveRueidis runs a Redis 7 server that answers the connection setup of
// rueidis and leaves every other command to handle, which returns the reply.
// Connections are numbered from 1.
func serveRueidis(ln net.Listener, handle func(conn net.Conn, id int, cmd []string) string) {
	for id := 1; ; id++ {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			br := bufio.NewReader(conn)
			for {
				cmd, err := readCommand(br)
				if err != nil {
					return
				}
				var reply string
				switch cmd[0] {
				case "HELLO":
					reply = "%2\r\n+version\r\n+7.2.0\r\n+proto\r\n:3\r\n"
					if cmd[1] == "2" {
						reply = "*4\r\n+version\r\n+7.2.0\r\n+proto\r\n:2\r\n"
					}
				case "CLIENT":
					reply = "+OK\r\n"
				case "PING":
					reply = "+PONG\r\n"
				default:
					reply = handle(conn, id, cmd)
				}
				if _, err := io.WriteString(conn, reply); err != nil {
					return
				}
			}
		}()
	}
}

// rueidisOption returns options for a client on host with one connection for
// pipelined commands.
func rueidisOption(vnet *wiretest.Net, host string) rueidis.ClientOption {
	return rueidis.ClientOption{
		InitAddress:       []string{rueidisAddr},
		ForceSingleClient: true,
		PipelineMultiplex: -1,
		DialCtxFn: func(ctx context.Context, addr string, d *net.Dialer, _ *tls.Config) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, d.Timeout)
			defer cancel()
			return vnet.DialFromContext(ctx, "tcp", host+":0", addr)
		},
	}
}

// testRueidisLifetime sends an INCR half a second before the connection reaches
// its ConnLifetime. The server takes serverTime to carry it out.
func testRueidisLifetime(t *testing.T, serverTime time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		var counter atomic.Int64
		go serveRueidis(vnet.MustListen("tcp", rueidisAddr), func(_ net.Conn, _ int, cmd []string) string {
			if cmd[0] != "INCR" {
				return "-ERR unknown command\r\n"
			}
			n := counter.Add(1)
			time.Sleep(serverTime)
			return fmt.Sprintf(":%d\r\n", n)
		})

		opt := rueidisOption(vnet, "10.0.0.1")
		opt.ConnLifetime = 10 * time.Second
		opt.DisableRetry = true
		client, err := rueidis.NewClient(opt)
		require.NoError(t, err)
		defer client.Close()

		time.Sleep(opt.ConnLifetime - 500*time.Millisecond)
		// A context that can be cancelled, like that of an HTTP request, makes
		// rueidis pipeline the command.
		err = client.Do(t.Context(), client.B().Incr().Key("hits").Build()).Error()
		time.Sleep(serverTime) // let the server finish
		assert.EqualValues(t, 1, counter.Load(), "times the server ran one INCR (the client got error: %v)", err)
	})
}

func TestRueidisLifetimeFastReply(t *testing.T) {
	testRueidisLifetime(t, time.Second)
}

// The README says that "read-only commands are automatically retried on
// failures" and that write commands are only retried when marked Retryable:
// "Make sure you only use this feature with idempotent operations". When a
// connection reaches ConnLifetime, rueidis gives the commands in flight one
// second and then sends them again on a new connection, INCR included and even
// with DisableRetry. The first INCR has already been carried out.
func TestRueidisLifetimeSlowReply(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in redis/rueidis v1.0.81, https://github.com/redis/rueidis/issues/1109: a write in flight when ConnLifetime expires runs twice")
	}
	testRueidisLifetime(t, 2*time.Second)
}

// testRueidisReceive drops the first subscribed connection after a second and
// expects Receive to subscribe again and get the message published there.
func testRueidisReceive(t *testing.T, resp2 bool) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		push := ">"
		if resp2 {
			push = "*"
		}
		var subscribed atomic.Bool
		go serveRueidis(vnet.MustListen("tcp", rueidisAddr), func(conn net.Conn, _ int, cmd []string) string {
			if cmd[0] != "SUBSCRIBE" {
				return "+OK\r\n"
			}
			reply := push + "3\r\n+subscribe\r\n+news\r\n:1\r\n"
			if !subscribed.Swap(true) {
				time.AfterFunc(time.Second, func() { conn.Close() })
				return reply
			}
			return reply + push + "3\r\n+message\r\n+news\r\n+hello\r\n"
		})

		opt := rueidisOption(vnet, "10.0.0.1")
		opt.AlwaysRESP2 = resp2
		opt.DisableCache = true
		client, err := rueidis.NewClient(opt)
		require.NoError(t, err)
		defer client.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		var got string
		err = client.Receive(ctx, client.B().Subscribe().Channel("news").Build(), func(m rueidis.PubSubMessage) {
			got = m.Message
			cancel()
		})
		assert.Equal(t, "hello", got, "Receive did not subscribe again within 5 minutes: %v", err)
		assert.NoError(t, client.Do(t.Context(), client.B().Set().Key("k").Value("v").Build()).Error())
	})
}

func TestRueidisReceiveReconnectRESP3(t *testing.T) {
	testRueidisReceive(t, false)
}

// Receive documents that it returns only on an unsubscribe, on Close, when the
// context is done, or when the subscribe command failed, and the README says
// that it "may automatically reconnect and resubscribe". With RESP2, rueidis
// subscribes on a second connection. When only that one is lost, as when Redis
// drops a slow subscriber, Receive keeps trying on the dead connection for as
// long as the connection for the other commands lives.
func TestRueidisReceiveReconnectRESP2(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in redis/rueidis v1.0.81, https://github.com/redis/rueidis/issues/1110: with RESP2, Receive never recovers when the subscriber connection is lost")
	}
	testRueidisReceive(t, true)
}

// rueidisLocks carries out the scripts of rueidislock on keys that expire.
type rueidisLocks struct {
	mu     sync.Mutex
	owner  map[string]string
	expiry map[string]time.Time
}

func newRueidisLocks() *rueidisLocks {
	return &rueidisLocks{owner: map[string]string{}, expiry: map[string]time.Time{}}
}

func (l *rueidisLocks) handle(_ net.Conn, _ int, cmd []string) string {
	if cmd[0] != "EVAL" {
		return "-NOSCRIPT No matching script\r\n"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	script, key, val := cmd[1], cmd[3], cmd[4]
	ms, _ := strconv.ParseInt(cmd[5], 10, 64)
	if !time.Now().Before(l.expiry[key]) {
		delete(l.owner, key)
	}
	owner, held := l.owner[key]
	switch {
	case strings.Contains(script, `"NX"`): // acquire
		if held {
			return "_\r\n"
		}
		l.owner[key], l.expiry[key] = val, time.UnixMilli(ms)
		return "+OK\r\n"
	case owner != val:
		return ":0\r\n"
	case strings.Contains(script, "PEXPIREAT"): // extend
		l.expiry[key] = time.UnixMilli(ms)
	default: // release
		delete(l.owner, key)
	}
	return ":1\r\n"
}

func newRueidisLocker(t *testing.T, opt rueidis.ClientOption) rueidislock.Locker {
	locker, err := rueidislock.NewLocker(rueidislock.LockerOption{ClientOption: opt, KeyMajority: 1})
	require.NoError(t, err)
	return locker
}

// The README of rueidislock says that the returned ctx "will be canceled
// automatically and immediately once the KeyMajority is not held anymore", for
// example when "Redis are down", and that KeyValidity (5s here) is the "lock
// validity period before it expires". When the holder loses the network, its
// key expires after 5s and another client gets the lock, but the holder's ctx
// lives on until 7.5s: extending the key waits for the validity it asks for,
// not for the one it still has.
func TestRueidisLockOneHolder(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in redis/rueidis v1.0.81, https://github.com/redis/rueidis/issues/1108: a rueidislock holder cut off from Redis keeps its lock after another client got it")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		go serveRueidis(vnet.MustListen("tcp", rueidisAddr), newRueidisLocks().handle)

		// Without client-side caching a waiting locker polls, so the server
		// does not have to send invalidations.
		opt1, opt2 := rueidisOption(vnet, "10.0.0.1"), rueidisOption(vnet, "10.0.0.2")
		opt1.DisableCache, opt2.DisableCache = true, true
		locker1, locker2 := newRueidisLocker(t, opt1), newRueidisLocker(t, opt2)
		defer locker1.Close()
		defer locker2.Close()

		held1, release1, err := locker1.WithContext(t.Context(), "job")
		require.NoError(t, err)
		defer release1()
		time.Sleep(time.Second)
		vnet.Isolate(&net.IPAddr{IP: net.IPv4(10, 0, 0, 1)})

		_, release2, err := locker2.WithContext(t.Context(), "job")
		require.NoError(t, err)
		defer release2()
		// Let a timer of the first locker that is due at this instant run.
		time.Sleep(100 * time.Millisecond)
		assert.Error(t, held1.Err(), "both lockers hold the lock")
	})
}

// testRueidisLockWait asks for a free lock while Redis restarts, which takes
// outage.
func testRueidisLockWait(t *testing.T, outage time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		locks := newRueidisLocks()
		var conns []net.Conn
		handle := func(conn net.Conn, id int, cmd []string) string {
			locks.mu.Lock()
			conns = append(conns, conn)
			locks.mu.Unlock()
			return locks.handle(conn, id, cmd)
		}
		ln := vnet.MustListen("tcp", rueidisAddr)
		go serveRueidis(ln, handle)
		locker := newRueidisLocker(t, rueidisOption(vnet, "10.0.0.1"))
		defer locker.Close()

		_, release, err := locker.WithContext(t.Context(), "warmup")
		require.NoError(t, err)
		release()
		if outage > 0 {
			ln.Close()
			locks.mu.Lock()
			for _, conn := range conns {
				conn.Close()
			}
			locks.mu.Unlock()
			time.AfterFunc(outage, func() {
				go serveRueidis(vnet.MustListen("tcp", rueidisAddr), handle)
			})
			time.Sleep(100 * time.Millisecond)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		_, release, err = locker.WithContext(ctx, "job")
		if assert.NoError(t, err, "WithContext did not get a free lock within 5 minutes") {
			release()
			return
		}
		// The locker itself is fine.
		_, release, err = locker.TryWithContext(t.Context(), "job")
		require.NoError(t, err)
		release()
	})
}

func TestRueidisLockWaitHealthy(t *testing.T) {
	testRueidisLockWait(t, 0)
}

// Locker documents that WithContext "acquires a distributed redis lock by name
// by waiting for it", and the README of rueidislock that after an unsuccessful
// attempt "it will wait for client-side caching notifications to retry again".
// Neither says what happens after a network error. The lock is free then, so no
// notification comes, and WithContext waits forever.
func TestRueidisLockWaitDuringRestart(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in redis/rueidis v1.0.81, https://github.com/redis/rueidis/issues/1111: rueidislock WithContext called during a short Redis outage waits forever for a free lock")
	}
	testRueidisLockWait(t, time.Second)
}
