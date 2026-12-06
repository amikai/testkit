package netconftest_test

import (
	"bufio"
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
)

func TestDisconnectClosesChannelDespiteStalledNotification(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	transport := open(t, srv)
	ch, requests, err := transport.conn.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := ssh.Marshal(struct{ Name string }{"netconf"})
	if ok, err := ch.SendRequest("subsystem", true, payload); err != nil || !ok {
		t.Fatalf("start netconf subsystem: ok=%v err=%v", ok, err)
	}
	stalled := &client{t: t, conn: transport.conn, r: bufio.NewReader(ch), w: ch, nextID: 101}
	stalled.hello(bothBases...)
	stalled.rpc(subscribe).ok(t)
	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "get" {
			r.Disconnect()
		}
	})
	if got := srv.Notify(`<n xmlns="urn:example">` + strings.Repeat("x", 3<<20) + `</n>`); got != 1 {
		t.Fatalf("Notify = %d, want 1", got)
	}
	if _, err := stalled.r.Peek(1); err != nil {
		t.Fatal(err)
	}
	stalled.send(`<rpc xmlns="` + baseNS + `" message-id="fault"><get/></rpc>`)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := srv.WaitRPC(ctx, func(r netconftest.RPC) bool { return r.MessageID == "fault" }); err != nil {
		t.Fatal(err)
	}
	// The SSH channel's request stream closes independently of reading its
	// buffered channel data, so this assertion cannot relieve backpressure.
	select {
	case _, open := <-requests:
		if open {
			t.Fatal("unexpected SSH channel request")
		}
	case <-time.After(time.Second):
		t.Fatal("fault recorded but SSH channel remains open while notification is backpressured")
	}
	transport.rpc(`<lock><target><running/></target></lock>`).ok(t)
}

func TestElementNamesFollowEncodingXML(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config><target><running/></target><source><config><élan/></config></source></copy-config>`).ok(t)
	c.send("<rpc xmlns=\"" + baseNS + "\" message-id=\"fifth\"><get><filter><a‌/></filter></get></rpc>")
	parseReply(t, c.recv()).err(t, "malformed-message")
}
