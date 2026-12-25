package zookeeper_test

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/go-zookeeper/zk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Lock creates its node first and then lists the others. When the connection
// drops in between, Lock returns an error while the session, and with it the
// node, lives on. The next Lock must not wait for that node.
func TestGoZookeeperLockRetry(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-zookeeper/zk v1.0.4, not reported yet: a Lock that fails leaves its node behind, so the next Lock waits forever")
	}
	synctest.Test(t, func(t *testing.T) {
		server := &server{nodes: map[string]bool{"/lock": true}}
		conn := connect(t, server)
		lock := zk.NewLock(conn, "/lock", zk.WorldACL(zk.PermAll))

		server.drop = opGetChildren2
		require.ErrorIs(t, lock.Lock(), zk.ErrConnectionClosed)

		locked := make(chan error, 1)
		go func() { locked <- lock.Lock() }()
		select {
		case err := <-locked:
			require.NoError(t, err)
			assert.NoError(t, lock.Unlock())
		case <-time.After(time.Minute):
			t.Error("Lock still waits after a minute, although nobody else uses the lock")
		}
	})
}

// "If this instance already has the lock then ErrDeadlock is returned." An
// instance whose node is gone, as it is after a session expired, does not have
// the lock.
func TestGoZookeeperUnlockWithoutNode(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-zookeeper/zk v1.0.4, not reported yet: a Lock whose node is gone can neither be unlocked nor locked again")
	}
	synctest.Test(t, func(t *testing.T) {
		server := &server{nodes: map[string]bool{"/lock": true}}
		conn := connect(t, server)
		lock := zk.NewLock(conn, "/lock", zk.WorldACL(zk.PermAll))

		require.NoError(t, lock.Lock())
		server.nodes = map[string]bool{"/lock": true}
		_ = lock.Unlock() // may report that the node was gone
		assert.NoError(t, lock.Lock())
	})
}

// "On reconnect we need to check if a node with a GUID generated on create
// exists." That must also work for a node directly below the root.
func TestGoZookeeperProtectedCreateInRoot(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in go-zookeeper/zk v1.0.4, not reported yet: CreateProtectedEphemeralSequential cannot find its node after a reconnect when the parent is /")
	}
	synctest.Test(t, func(t *testing.T) {
		server := &server{nodes: map[string]bool{}}
		conn := connect(t, server)

		server.drop = opCreate
		created, err := conn.CreateProtectedEphemeralSequential("/node-", nil, zk.WorldACL(zk.PermAll))
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{created: true}, server.nodes)
	})
}

func connect(t *testing.T, server *server) *zk.Conn {
	t.Helper()
	ln := wiretest.NewPipeListener()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			server.serve(c)
		}
	}()
	// With a single server, zk fails the requests made while it reconnects.
	conn, _, err := zk.Connect([]string{"192.0.2.1:2181", "192.0.2.2:2181"}, 4*time.Second,
		zk.WithLogger(quiet{}),
		zk.WithDialer(func(network, address string, _ time.Duration) (net.Conn, error) {
			return ln.DialContext(t.Context(), network, address)
		}))
	require.NoError(t, err)
	t.Cleanup(func() {
		conn.Close()
		ln.Close()
	})
	return conn
}

type quiet struct{}

func (quiet) Printf(string, ...any) {}

const (
	opCreate       = 1
	opDelete       = 2
	opGetData      = 4
	opGetChildren2 = 12

	errNoNode = -101
	statSize  = 68
)

// server is a ZooKeeper ensemble with one session that survives reconnects. It
// serves one connection at a time and never fires a watch.
type server struct {
	nodes map[string]bool
	seq   int
	drop  int32 // carry out the next request of this type, but close the connection instead of answering
}

func (s *server) serve(c net.Conn) {
	defer c.Close()
	if _, err := readPacket(c); err != nil {
		return
	}
	hello := binary.BigEndian.AppendUint32(nil, 0)     // protocol version
	hello = binary.BigEndian.AppendUint32(hello, 4000) // session timeout in ms
	hello = binary.BigEndian.AppendUint64(hello, 1)    // session ID
	hello = appendString(hello, string(make([]byte, 16)))
	c.Write(appendString(nil, string(hello)))

	for {
		request, err := readPacket(c)
		if err != nil {
			return
		}
		op := int32(binary.BigEndian.Uint32(request[4:]))
		code, body := s.handle(op, request[8:])
		if s.drop != 0 && s.drop == op {
			s.drop = 0
			return
		}
		reply := append([]byte(nil), request[:4]...)
		reply = binary.BigEndian.AppendUint64(reply, 1) // zxid
		reply = binary.BigEndian.AppendUint32(reply, uint32(code))
		c.Write(appendString(nil, string(append(reply, body...))))
	}
}

func (s *server) handle(op int32, request []byte) (code int32, body []byte) {
	var node string
	if len(request) >= 4 {
		node = string(request[4:][:binary.BigEndian.Uint32(request)])
	}
	switch op {
	case opCreate: // always sequential here
		node = fmt.Sprintf("%s%010d", node, s.seq)
		s.seq++
		s.nodes[node] = true
		return 0, appendString(nil, node)
	case opDelete:
		if !s.nodes[node] {
			return errNoNode, nil
		}
		delete(s.nodes, node)
		return 0, nil
	case opGetData:
		if !s.nodes[node] {
			return errNoNode, nil
		}
		return 0, make([]byte, 4+statSize)
	case opGetChildren2:
		var children []string
		for n := range s.nodes {
			if path.Dir(n) == node {
				children = append(children, path.Base(n))
			}
		}
		body = binary.BigEndian.AppendUint32(nil, uint32(len(children)))
		for _, child := range children {
			body = appendString(body, child)
		}
		return 0, append(body, make([]byte, statSize)...)
	}
	return 0, nil
}

func readPacket(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint32(size[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}
