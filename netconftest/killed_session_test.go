package netconftest_test

import (
	"bufio"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
)

// pauseableConn lets a test pause server-side Reads to model an in-flight
// client packet that arrives just after kill-session has already returned <ok/>.
type pauseableConn struct {
	net.Conn
	mu     sync.Mutex
	paused chan struct{}
}

func (c *pauseableConn) PauseReads() {
	c.mu.Lock()
	if c.paused == nil {
		c.paused = make(chan struct{})
	}
	c.mu.Unlock()
}

func (c *pauseableConn) ResumeReads() {
	c.mu.Lock()
	ch := c.paused
	c.paused = nil
	c.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (c *pauseableConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	ch := c.paused
	c.mu.Unlock()
	if ch != nil {
		<-ch
	}
	return c.Conn.Read(p)
}

type captureFirstListener struct {
	net.Listener
	mu    sync.Mutex
	first *pauseableConn
	ready chan *pauseableConn
}

func (l *captureFirstListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.first == nil {
		pc := &pauseableConn{Conn: raw}
		l.first = pc
		l.ready <- pc
		return pc, nil
	}
	return raw, nil
}

func newPauseableServer(t *testing.T) (*netconftest.Server, chan *pauseableConn) {
	t.Helper()
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan *pauseableConn, 1)
	srv := netconftest.NewUnstartedServer()
	srv.Listener = &captureFirstListener{Listener: rawLn, ready: ready}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, ready
}

// TestSessionKilledBeforeHelloIsNeverServed kills a session whose client
// hello and a pipelined RPC are still in flight, and checks that it never
// appears in Server.Sessions and that its RPC never reaches the handler.
func TestSessionKilledBeforeHelloIsNeverServed(t *testing.T) {
	srv, ready := newPauseableServer(t)
	var handlerRanAfterKill atomic.Bool
	var killCompleted atomic.Bool
	handlerDone := make(chan struct{}, 1)

	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "edit-config" {
			if killCompleted.Load() {
				handlerRanAfterKill.Store(true)
			}
			srv.SetConfig(netconftest.Running, otherCfg)
			r.ReplyOK()
			select {
			case handlerDone <- struct{}{}:
			default:
			}
		}
	})

	connA, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	chA, reqsA, err := connA.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqsA)
	if ok, err := chA.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); !ok || err != nil {
		t.Fatalf("subsystem: %v, %v", ok, err)
	}
	pc := <-ready
	rA := bufio.NewReader(chA)
	var helloBuf []byte
	for !stringsContainsEOM(helloBuf) {
		b, err := rA.ReadByte()
		if err != nil {
			t.Fatalf("read server hello: %v", err)
		}
		helloBuf = append(helloBuf, b)
	}

	// Arm Read pause, then send a dummy channel request whose reply proves the
	// server's SSH mux exited its prior Conn.Read and is now blocked on pc.paused.
	pc.PauseReads()
	defer pc.ResumeReads()
	_, _ = chA.SendRequest("noop", true, nil)

	// Send client hello + RPC into the TCP buffer (in flight while server Read is paused).
	if _, err := chA.Write([]byte(`<hello xmlns="` + baseNS + `"><capabilities><capability>` + netconftest.CapBase10 + `</capability></capabilities></hello>]]>]]>` +
		`<rpc xmlns="` + baseNS + `" message-id="dead-1"><edit-config><target><running/></target><config/></edit-config></rpc>]]>]]>`)); err != nil {
		t.Fatal(err)
	}

	b := open(t, srv)
	b.rpc(`<kill-session><session-id>1</session-id></kill-session>`).ok(t)
	killCompleted.Store(true)

	pc.ResumeReads()

	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
	}
	srv.Close()

	var foundKilledSession bool
	for _, s := range srv.Sessions() {
		if s.ID == 1 {
			foundKilledSession = true
		}
	}
	t.Logf("Sessions() = %+v", srv.Sessions())
	t.Logf("handlerRanAfterKill = %v, Running = %q", handlerRanAfterKill.Load(), srv.Config(netconftest.Running))
	if foundKilledSession {
		t.Errorf("killed pre-hello session 1 was appended to Server.Sessions()")
	}
	if handlerRanAfterKill.Load() {
		t.Errorf("RPCHandler ran on already-killed session 1 AFTER kill-session returned <ok/> (Running=%q)", srv.Config(netconftest.Running))
	}
}

// TestKilledSessionDoesNotServeBufferedRPC checks that an RPC arriving after
// kill-session returned <ok/> does not reach the handler.
func TestKilledSessionDoesNotServeBufferedRPC(t *testing.T) {
	srv, ready := newPauseableServer(t)
	var handlerRanAfterKill atomic.Bool
	var killCompleted atomic.Bool
	handlerDone := make(chan struct{}, 1)

	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "edit-config" {
			if killCompleted.Load() {
				handlerRanAfterKill.Store(true)
			}
			srv.SetConfig(netconftest.Running, otherCfg)
			r.ReplyOK()
			select {
			case handlerDone <- struct{}{}:
			default:
			}
		}
	})

	a := open(t, srv)
	pc := <-ready
	// Ensure hello is fully processed and conn1's SSH mux is back in Read.
	a.rpc(`<get/>`).data(t)

	srv.SetRPCHandler(func(r *netconftest.Request) {
		switch r.Operation {
		case "get":
		case "edit-config":
			if killCompleted.Load() {
				handlerRanAfterKill.Store(true)
			}
			srv.SetConfig(netconftest.Running, otherCfg)
			r.ReplyOK()
			select {
			case handlerDone <- struct{}{}:
			default:
			}
		}
	})

	// Pause reads, send a harmless <get/> to advance the mux out of its current
	// Read into the paused Read, wait for that <get/> reply, then send <edit-config/>.
	pc.PauseReads()
	a.rpc(`<get/>`).data(t) // unblocks prior Conn.Read; mux's next Conn.Read now blocks on pc.paused!

	a.send(`<rpc xmlns="` + baseNS + `" message-id="dead-edit"><edit-config><target><running/></target><config/></edit-config></rpc>`)

	b := open(t, srv)
	b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
	killCompleted.Store(true)

	pc.ResumeReads()

	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
	}
	srv.Close()

	t.Logf("handlerRanAfterKill = %v, Running = %q, RPCs = %d", handlerRanAfterKill.Load(), srv.Config(netconftest.Running), len(srv.RPCs()))
	if handlerRanAfterKill.Load() {
		t.Errorf("RPCHandler ran on already-killed session AFTER kill-session returned <ok/> (Running=%q)", srv.Config(netconftest.Running))
	}
}

func TestDuplicateParameterCheckedAfterSupport(t *testing.T) {
	t.Run("unsupported_operation_is_operation-not-supported", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc(`<reboot><source/><source/></reboot>`)
		if len(r.Errors) != 1 || r.Errors[0].Tag != "operation-not-supported" {
			t.Errorf("<reboot><source/><source/></reboot> got %s, want operation-not-supported", r.raw)
		}
	})

	t.Run("create-subscription_without_capability_is_operation-not-supported", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer()
		srv.Capabilities = []string{netconftest.CapBase11}
		srv.Start()
		defer srv.Close()
		c := open(t, srv)
		r := c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stream>a</stream><stream>b</stream></create-subscription>`)
		if len(r.Errors) != 1 || r.Errors[0].Tag != "operation-not-supported" {
			t.Errorf("duplicate stream without CapNotification got %s, want operation-not-supported", r.raw)
		}
	})

	t.Run("interleave_gate_answers_before_duplicate_check", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer()
		srv.Capabilities = []string{netconftest.CapBase11, netconftest.CapNotification}
		srv.Start()
		defer srv.Close()
		c := open(t, srv)
		c.rpc(subscribe).ok(t)
		r := c.rpc(`<copy-config><target><running/></target><target><candidate/></target><source><running/></source></copy-config>`)
		if len(r.Errors) != 1 || r.Errors[0].Tag != "resource-denied" {
			t.Errorf("duplicate target without :interleave got %s, want resource-denied (RPCs=%d)", r.raw, len(srv.RPCs()))
		}
	})

	t.Run("duplicate_parameter_reaches_handler_and_is_recorded", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		var handlerSaw bool
		srv.SetRPCHandler(func(r *netconftest.Request) {
			handlerSaw = true
			r.ReplyOK()
		})
		c := open(t, srv)
		r := c.rpc(`<copy-config><target><running/></target><target><candidate/></target><source><running/></source></copy-config>`)
		if !handlerSaw || len(srv.RPCs()) != 1 {
			t.Errorf("handlerSaw=%v, len(RPCs)=%d, reply=%s", handlerSaw, len(srv.RPCs()), r.raw)
		}
	})
}

func TestCreateSubscriptionCapabilityCheckedFirst(t *testing.T) {
	srv := netconftest.NewUnstartedServer()
	srv.Capabilities = []string{netconftest.CapBase11}
	srv.Start()
	defer srv.Close()
	c := open(t, srv)
	r := c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stream><bogus/>NETCONF</stream></create-subscription>`)
	if len(r.Errors) != 1 || r.Errors[0].Tag != "operation-not-supported" {
		t.Errorf("create-subscription without CapNotification got %s, want operation-not-supported", r.raw)
	}
}

func TestCreateSubscriptionExplicitEmptyStream(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	r := c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stream/></create-subscription>`)
	if len(r.Errors) != 1 || r.Errors[0].Tag != "invalid-value" {
		t.Errorf("create-subscription with empty <stream/> got %s (Notify=%d), want invalid-value", r.raw, srv.Notify(`<e xmlns="urn:x"/>`))
	}
}

func TestEditConfigURLNotSupported(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	r := c.rpc(`<edit-config><target><running/></target><url>file:///tmp/cfg.xml</url></edit-config>`)
	if len(r.Errors) != 1 || r.Errors[0].Tag != "operation-not-supported" {
		t.Errorf("edit-config with <url> got %s, want operation-not-supported", r.raw)
	}
}

func stringsContainsEOM(b []byte) bool {
	const eom = "]]>]]>"
	return len(b) >= len(eom) && string(b[len(b)-len(eom):]) == eom
}
