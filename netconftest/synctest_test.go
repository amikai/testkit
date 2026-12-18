package netconftest_test

import (
	"bufio"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/wiretest"
)

func TestSynctestPipeListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := netconftest.NewUnstartedServer()
		srv.Listener = ln
		srv.Start()
		defer srv.Close()
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetRPCHandler(func(r *netconftest.Request) { r.Delay = time.Hour })

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		c := dialConn(t, srv, conn)
		c.hello(bothBases...)

		start := time.Now()
		got := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)
		if got != runningCfg {
			t.Errorf("get-config = %q", got)
		}
		if d := time.Since(start); d != time.Hour {
			t.Errorf("virtual delay = %v, want 1h", d)
		}
		_ = conn.Close()
	})
}

func newPipeServer(t *testing.T) (*netconftest.Server, func() *client) {
	ln := wiretest.NewPipeListener()
	srv := netconftest.NewUnstartedServer()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, func() *client {
		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		c := dialConn(t, srv, conn)
		c.hello(bothBases...)
		return c
	}
}

func TestSynctestDisconnectReleasesDelayedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		a, b := dial(), dial()
		a.rpc(`<lock><target><running/></target></lock>`).ok(t)
		entered := make(chan struct{})
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if r.Operation == "get" {
				r.Delay = time.Hour
				close(entered)
			}
		})
		a.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		<-entered
		_ = a.conn.Close()
		synctest.Wait()
		b.rpc(`<lock><target><running/></target></lock>`).ok(t)
	})
}

func TestSynctestCloseStopsPendingCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)
		c := dial()
		entered, release := make(chan struct{}), make(chan struct{})
		srv.SetRPCHandler(func(*netconftest.Request) {
			close(entered)
			<-release
		})
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc>`)
		<-entered
		done := make(chan struct{})
		go func() { srv.Close(); close(done) }()
		synctest.Wait()
		close(release)
		<-done
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Errorf("commit ran after Close: running = %q", got)
		}
		if got := srv.RPCs(); len(got) != 0 {
			t.Errorf("RPC recorded after Close: %+v", got)
		}
	})
}

func TestHalfCloseStillReceivesDelayedReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := netconftest.NewUnstartedServer()
		srv.Listener = ln
		srv.Start()
		defer srv.Close()
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if r.Operation == "get" {
				r.Delay = time.Second
			}
		})

		rawConn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		sc, chans, reqs, err := ssh.NewClientConn(rawConn, srv.Addr, srv.ClientConfig("admin", "admin"))
		if err != nil {
			t.Fatal(err)
		}
		clientConn := ssh.NewClient(sc, chans, reqs)
		defer clientConn.Close()

		ch, chReqs, err := clientConn.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		exitStatus := make(chan uint32, 1)
		go func() {
			for r := range chReqs {
				if r.Type == "exit-status" && len(r.Payload) == 4 {
					exitStatus <- uint32(r.Payload[0])<<24 | uint32(r.Payload[1])<<16 | uint32(r.Payload[2])<<8 | uint32(r.Payload[3])
				}
			}
		}()
		if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); err != nil || !ok {
			t.Fatalf("subsystem: ok=%v err=%v", ok, err)
		}
		r := bufio.NewReader(ch)
		c := &client{t: t, conn: clientConn, w: ch, r: r, nextID: 1}
		c.hello(netconftest.CapBase10)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="half"><get/></rpc>`)
		if err := ch.CloseWrite(); err != nil {
			t.Fatal(err)
		}

		reply := parseReply(t, c.recv())
		if got := reply.data(t); got != runningCfg {
			t.Errorf("data = %q, want %q", got, runningCfg)
		}
		c.expectClosed()
		if st := <-exitStatus; st != 0 {
			t.Errorf("exit-status = %d, want 0", st)
		}
	})
}

func TestSynctestOutboundFaultDelayWithConcurrentNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
			Delay:     5 * time.Millisecond,
			Direction: wiretest.DirOutbound,
		})
		srv := netconftest.NewUnstartedServer()
		srv.Listener = fln
		srv.Start()
		defer srv.Close()
		srv.SetConfig(netconftest.Running, runningCfg)

		rawConn, err := fln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		c := dialConn(t, srv, rawConn)
		c.hello(netconftest.CapBase11)
		c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/>`).ok(t)

		// Queue notifications while simultaneously issuing an RPC so
		// deliverNotifications and session.respond contend on wmu across virtual
		// outbound write delays without freezing the synctest clock.
		if got := srv.Notify(`<ev xmlns="urn:example"/>`); got != 1 {
			t.Fatalf("Notify = %d, want 1", got)
		}
		c.send(`<rpc xmlns="` + baseNS + `" message-id="c1"><get-config><source><running/></source></get-config></rpc>`)

		sawNotif, sawReply := false, false
		for range 2 {
			frame := c.recv()
			if frame[1] == 'n' {
				sawNotif = true
			} else if parseReply(t, frame).data(t) == runningCfg {
				sawReply = true
			}
		}
		if !sawNotif || !sawReply {
			t.Fatalf("sawNotif=%v sawReply=%v, want both true", sawNotif, sawReply)
		}
	})
}
