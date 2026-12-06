package netconftest_test

import (
	"bufio"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/wiretest"
)

// TestParseErrorReplyFollowsQueuedNotification proves end-to-end (using only
// the public API) that a notification queued before a parse-error rpc-reply is
// written can be delivered AFTER that rpc-reply, violating Server.Notify's
// documented ordering guarantee.
func TestParseErrorReplyFollowsQueuedNotification(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.rpc(subscribe).ok(t)

	// Queue two large notifications plus a third notification n3, all before
	// the RPC is even sent. n1 blocks deliverNotifications inside se.wmu;
	// after handleMessage waits on se.wmu and loses once to n2, Go's mutex
	// enters starvation mode and hands se.wmu directly to handleMessage when
	// n2 finishes, letting handleMessage write its parse-error rpc-reply
	// ahead of n3.
	big1 := `<n1 xmlns="urn:example">` + strings.Repeat("x", 3<<20) + `</n1>`
	big2 := `<n2 xmlns="urn:example">` + strings.Repeat("y", 3<<20) + `</n2>`
	if got := srv.Notify(big1); got != 1 {
		t.Fatalf("Notify(n1) = %d, want 1", got)
	}
	if _, err := c.r.Peek(1); err != nil {
		t.Fatal(err)
	}
	if got := srv.Notify(big2); got != 1 {
		t.Fatalf("Notify(n2) = %d, want 1", got)
	}
	if got := srv.Notify(`<n3 xmlns="urn:example"/>`); got != 1 {
		t.Fatalf("Notify(n3) = %d, want 1", got)
	}

	// Send an RPC that triggers handleMessage's parse-error reply path
	// (missing operation element).
	c.send(`<rpc xmlns="` + baseNS + `" message-id="parse-err"></rpc>`)
	time.Sleep(50 * time.Millisecond)

	first := c.recv()
	if !strings.Contains(first, "<n1 ") {
		t.Fatalf("first message = %.80s, want n1", first)
	}
	second := c.recv()
	third := c.recv()
	fourth := c.recv()
	if !strings.Contains(second, "<n2 ") || !strings.Contains(third, "<n3 ") {
		t.Errorf("out-of-order delivery: second=%.80s third=%.120s fourth=%.120s; want n2 then n3 before parse-error rpc-reply",
			second, third, fourth)
	}
}

// TestHalfCloseStillReceivesDelayedReply verifies that a client that only
// half-closes its SSH channel write side still receives its in-flight reply.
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

// TestReplayRangeEdges verifies create-subscription replay parameter checks.
func TestReplayRangeEdges(t *testing.T) {
	const ns = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	cases := []struct {
		name      string
		params    string
		wantTag   string
		wantLocal string // non-empty if bad-element QName checked
	}{
		{"invalid_startTime_syntax", `<startTime>not-a-date</startTime>`, "invalid-value", "startTime"},
		{"invalid_stopTime_syntax", `<startTime>2020-01-01T00:00:00Z</startTime><stopTime>not-a-date</stopTime>`, "invalid-value", "stopTime"},
		{"startTime_missing_tz", `<startTime>2020-01-01T00:00:00</startTime>`, "invalid-value", "startTime"},
		{"startTime_future", `<startTime>9999-01-01T00:00:00Z</startTime>`, "bad-element", "startTime"},
		{"stopTime_before_startTime_tz", `<startTime>2020-01-01T00:00:00Z</startTime><stopTime>2020-01-01T00:00:00+02:00</stopTime>`, "bad-element", "stopTime"},
		{"valid_replay_past_to_future", `<startTime>2020-01-01T00:00:00Z</startTime><stopTime>9999-01-01T00:00:00Z</stopTime>`, "operation-failed", ""},
		{"stopTime_equal_to_startTime", `<startTime>2020-01-01T00:00:00Z</startTime><stopTime>2020-01-01T00:00:00Z</stopTime>`, "bad-element", "stopTime"},
		{"valid_replay_with_xml_whitespace", `<startTime>  2020-01-01T00:00:00.123456Z  </startTime>`, "operation-failed", ""},
		{"startTime_non_xml_whitespace", "<startTime>\u00a02020-01-01T00:00:00Z</startTime>", "invalid-value", "startTime"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			r := c.rpc(`<create-subscription xmlns="` + ns + `">` + tc.params + `</create-subscription>`)
			r.err(t, tc.wantTag)
			if tc.wantLocal != "" {
				q := badElementQName(t, r.raw)
				if q.Space != ns || q.Local != tc.wantLocal {
					t.Errorf("bad-element QName = %+v, want {%s}%s", q, ns, tc.wantLocal)
				}
			}
		})
	}
}
