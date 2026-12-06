package netconftest_test

import (
	"testing"
	"testing/synctest"
	"time"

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
