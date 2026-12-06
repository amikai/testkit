package netconftest_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/amikai/testkit/netconftest"
)

func TestCloseSessionTearsDownBeforeRecorded(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	a, b := open(t, srv), open(t, srv)

	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)

	// The echoed attribute exceeds the 2 MiB SSH window, so the reply write
	// blocks after close-session is recorded.
	pad := strings.Repeat("a", 3<<20)
	a.send(`<rpc xmlns="` + baseNS + `" message-id="bye" pad="` + pad + `"><close-session/></rpc>`)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := srv.WaitRPC(ctx, func(r netconftest.RPC) bool { return r.Operation == "close-session" }); err != nil {
		t.Fatalf("WaitRPC(close-session): %v", err)
	}

	if got := srv.Config(netconftest.Candidate); got != runningCfg {
		t.Errorf("after WaitRPC(close-session): Config(Candidate) = %q, want running %q", got, runningCfg)
	}
	if r := b.rpc(`<lock><target><candidate/></target></lock>`); r.OK == nil {
		t.Errorf("after WaitRPC(close-session): b lock(candidate) = %s, want <ok/>", r.raw)
	}
	if r := b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`); len(r.Errors) == 0 {
		t.Errorf("after WaitRPC(close-session): b kill-session(a) = %s, want invalid-value error", r.raw)
	}
}

func TestSendRawTearsDownBeforeRecorded(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	a, b := open(t, srv), open(t, srv)

	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)

	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "get" {
			r.SendRaw(make([]byte, 3<<20))
		}
	})
	a.send(`<rpc xmlns="` + baseNS + `" message-id="raw"><get/></rpc>`)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := srv.WaitRPC(ctx, func(r netconftest.RPC) bool { return r.MessageID == "raw" }); err != nil {
		t.Fatalf("WaitRPC(raw): %v", err)
	}

	if got := srv.Config(netconftest.Candidate); got != runningCfg {
		t.Errorf("after WaitRPC(SendRaw): Config(Candidate) = %q, want running %q", got, runningCfg)
	}
	if r := b.rpc(`<lock><target><candidate/></target></lock>`); r.OK == nil {
		t.Errorf("after WaitRPC(SendRaw): b lock(candidate) = %s, want <ok/>", r.raw)
	}
	if r := b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`); len(r.Errors) == 0 {
		t.Errorf("after WaitRPC(SendRaw): b kill-session(a) = %s, want invalid-value error", r.raw)
	}
}

func TestSimpleParametersRejectChildElements(t *testing.T) {
	t.Run("kill-session session-id", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		a, b := open(t, srv), open(t, srv)
		r := b.rpc(`<kill-session><session-id><bogus/>` + a.serverHello.SessionID + `</session-id></kill-session>`)
		if len(r.Errors) == 0 {
			t.Errorf("kill-session accepted nested element in <session-id>: %s", r.raw)
		}
	})

	t.Run("create-subscription stream", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stream><bogus/>NETCONF</stream></create-subscription>`)
		if len(r.Errors) == 0 {
			t.Errorf("create-subscription accepted nested element in <stream>: %s", r.raw)
		}
	})

	t.Run("client hello capability", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := dial(t, srv)
		c.recv()
		c.send(`<hello xmlns="` + baseNS + `"><capabilities><capability><bogus/>` + netconftest.CapBase10 + `</capability></capabilities></hello>`)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		if msg, err := c.recvErr(); err == nil {
			t.Errorf("hello accepted nested element in <capability> and answered: %s", msg)
		}
	})
}

func TestURLIsUnsupportedNotSameDatastore(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	r := c.rpc(`<copy-config><target><url>file:///b</url></target><source><url>file:///a</url></source></copy-config>`)
	if len(r.Errors) != 1 || r.Errors[0].Tag != "operation-not-supported" {
		t.Errorf("copy-config with two distinct URLs = %s, want operation-not-supported", r.raw)
	}
}

func TestAbortEndsSessionDespiteStalledNotification(t *testing.T) {
	for _, fault := range []string{"disconnect", "panic"} {
		t.Run(fault, func(t *testing.T) {
			srv := netconftest.NewServer()
			t.Cleanup(srv.Close)
			a, b := open(t, srv), open(t, srv)
			a.rpc(`<lock><target><running/></target></lock>`).ok(t)
			a.rpc(subscribe).ok(t)
			started := make(chan struct{})
			srv.SetRPCHandler(func(r *netconftest.Request) {
				if r.Operation != "get" {
					return
				}
				defer close(started)
				if fault == "panic" {
					panic("test")
				}
				r.Disconnect()
			})
			if got := srv.Notify(`<n xmlns="urn:example">` + strings.Repeat("x", 3<<20) + `</n>`); got != 1 {
				t.Fatalf("Notify = %d, want 1", got)
			}
			if _, err := a.r.Peek(1); err != nil {
				t.Fatal(err)
			}
			a.send(`<rpc xmlns="` + baseNS + `" message-id="fault"><get/></rpc>`)
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("handler did not receive RPC")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			if _, err := srv.WaitRPC(ctx, func(r netconftest.RPC) bool { return r.MessageID == "fault" }); err != nil {
				t.Errorf("fault RPC was not recorded while subscriber was backpressured: %v", err)
			}
			b.rpc(`<lock><target><running/></target></lock>`).ok(t)
		})
	}
}

func TestKillSessionIDWithChildIsRejected(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	a, b := open(t, srv), open(t, srv)
	id := a.serverHello.SessionID
	r := b.rpc(`<kill-session><session-id>` + id + `<unexpected/></session-id></kill-session>`)
	if r.OK != nil {
		_, err := a.recvErr()
		if errors.Is(err, io.EOF) {
			t.Fatalf("nested element inside session-id killed session %s, want rpc-error and session left open", id)
		}
		t.Fatalf("nested element inside session-id got <ok/>, client read err = %v", err)
	}
	if len(r.Errors) != 1 || (r.Errors[0].Tag != "bad-element" && r.Errors[0].Tag != "invalid-value") {
		t.Fatalf("want bad-element or invalid-value, got %s", r.raw)
	}
	a.rpc(`<get/>`).data(t)
}
