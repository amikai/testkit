package netconftest_test

import (
	"encoding/xml"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/wiretest"
)

const subscribe = `<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/>`

func TestNotifyDoesNotWaitForStalledSubscriber(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	stalled, live := open(t, srv), open(t, srv)
	stalled.rpc(subscribe).ok(t)
	live.rpc(subscribe).ok(t)

	// Far more than the SSH channel window, which the stalled client never
	// drains.
	big := `<x xmlns="urn:example">` + strings.Repeat("a", 256<<10) + `</x>`
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 40 {
			if n := srv.Notify(big); n != 2 {
				t.Errorf("Notify queued for %d sessions, want 2", n)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Notify blocked on a subscriber that stopped reading")
	}
	for i := range 40 {
		if _, err := live.recvErr(); err != nil {
			t.Fatalf("live subscriber notification %d: %v", i, err)
		}
	}
}

func TestNoNotificationAfterCloseSessionReply(t *testing.T) {
	for range 200 {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		c.rpc(subscribe).ok(t)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						srv.Notify(`<x xmlns="urn:example"/>`)
					}
				}
			})
		}
		c.send(`<rpc xmlns="` + baseNS + `" message-id="bye"><close-session/></rpc>`)
		for {
			msg, err := c.recvErr()
			if err != nil {
				t.Fatalf("close-session reply never arrived: %v", err)
			}
			if strings.HasPrefix(msg, "<rpc-reply") {
				break
			}
		}
		if msg, err := c.recvErr(); err == nil {
			t.Fatalf("message after the close-session reply: %s", msg)
		}
		close(stop)
		wg.Wait()
		srv.Close()
	}
}

func TestHandlerMayCallClose(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	closed := make(chan struct{})
	srv.SetRPCHandler(func(*netconftest.Request) {
		srv.Close()
		close(closed)
	})
	c := open(t, srv)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close called from a handler did not return")
	}
	c.expectClosed()
}

func TestSynctestDisconnectDuringBlockedHandlerReleasesLocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		a, b := dial(), dial()
		a.rpc(`<lock><target><running/></target></lock>`).ok(t)
		entered, release := make(chan struct{}), make(chan struct{})
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if r.Operation == "get" {
				close(entered)
				<-release
			}
		})
		a.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		<-entered
		_ = a.conn.Close()
		synctest.Wait()
		b.rpc(`<lock><target><running/></target></lock>`).ok(t)
		close(release)
	})
}

func TestSynctestKillDuringBlockedHandler(t *testing.T) {
	for _, choice := range []string{"builtin", "reply"} {
		t.Run(choice, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, dial := newPipeServer(t)
				srv.SetConfig(netconftest.Running, runningCfg)
				srv.SetConfig(netconftest.Candidate, otherCfg)
				a, b := dial(), dial()
				a.rpc(`<lock><target><running/></target></lock>`).ok(t)
				entered, release := make(chan struct{}), make(chan struct{})
				srv.SetRPCHandler(func(r *netconftest.Request) {
					if r.Operation != "commit" {
						return
					}
					close(entered)
					<-release
					if choice == "reply" {
						r.ReplyOK()
					}
				})
				a.send(`<rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc>`)
				<-entered
				b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
				b.rpc(`<lock><target><running/></target></lock>`).ok(t)
				close(release)
				synctest.Wait()
				if got := srv.Config(netconftest.Running); got != runningCfg {
					t.Errorf("killed session's commit ran: running = %q", got)
				}
				for _, r := range srv.RPCs() {
					if r.Operation == "commit" {
						t.Errorf("killed session's commit was recorded")
					}
				}
			})
		})
	}
}

// TestAppliedRPCIsAlwaysRecorded interrupts a commit while its session is
// stuck behind SSH backpressure and checks that state and history agree.
func TestAppliedRPCIsAlwaysRecorded(t *testing.T) {
	for _, interrupt := range []string{"close", "kill-session", "disconnect"} {
		t.Run(interrupt, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			a, b := open(t, srv), open(t, srv)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)
			a.rpc(subscribe).ok(t)
			srv.Notify(`<n xmlns="urn:example">` + strings.Repeat("x", 4<<20) + `</n>`)
			if _, err := a.r.Peek(1); err != nil {
				t.Fatal(err)
			}
			a.send(`<rpc xmlns="` + baseNS + `" message-id="commit"><commit/></rpc>`)
			time.Sleep(50 * time.Millisecond)
			switch interrupt {
			case "close":
				srv.Close()
			case "kill-session":
				b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
			case "disconnect":
				_ = a.conn.Close()
			}
			srv.Close()
			applied := srv.Config(netconftest.Running) == otherCfg
			recorded := false
			for _, r := range srv.RPCs() {
				recorded = recorded || r.MessageID == "commit"
			}
			if applied != recorded {
				t.Errorf("commit applied = %v but recorded = %v", applied, recorded)
			}
		})
	}
}

func TestBase10SessionNeverGetsMalformedMessage(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	c.rpc(`<get/><commit/>`).err(t, "unknown-element")
	c.send(`<rpc xmlns="` + baseNS + `" message-id="2"><get></rpc>`)
	c.expectClosed()
}

func TestCopyConfigOntoItself(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config><target><candidate/></target><source><candidate/></source></copy-config>`).err(t, "invalid-value")
	c.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
}

func TestParametersMatchByNamespace(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config xmlns:f="urn:foreign"><f:target><candidate/></f:target><source><running/></source></copy-config>`).
		err(t, "missing-element")
	c.rpc(`<copy-config xmlns:f="urn:foreign"><target><f:candidate/></target><source><running/></source></copy-config>`).
		err(t, "invalid-value")
	if got := srv.Config(netconftest.Candidate); got != "" {
		t.Errorf("candidate changed by a foreign-namespace request: %q", got)
	}
}

func TestCreateSubscriptionReplayParameters(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	const ns = `xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"`
	c.rpc(`<create-subscription `+ns+`><stopTime>2030-01-01T00:00:00Z</stopTime></create-subscription>`).err(t, "missing-element")
	c.rpc(`<create-subscription `+ns+`><startTime>2020-01-01T00:00:00Z</startTime></create-subscription>`).err(t, "operation-failed")
	if n := srv.Notify(`<x xmlns="urn:example"/>`); n != 0 {
		t.Errorf("rejected subscription still receives notifications (%d)", n)
	}
}

func TestKillSessionAcceptsUnsignedIntLexicalForms(t *testing.T) {
	for _, form := range []string{"\n  %s\n", "+%s"} {
		srv := netconftest.NewTestServer(t)
		a, b := open(t, srv), open(t, srv)
		id := strings.Replace(form, "%s", a.serverHello.SessionID, 1)
		b.rpc(`<kill-session><session-id>` + id + `</session-id></kill-session>`).ok(t)
		a.expectClosed()
	}
}

func TestBase10EscapesDelimiterInAttributes(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, `<a xmlns="urn:x" b="]]>]]>"/>`)
	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	got := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)
	if got != `<a xmlns="urn:x" b="]]&gt;]]&gt;"/>` {
		t.Errorf("get-config = %q", got)
	}
}

func TestBase10ReportsUnframableComment(t *testing.T) {
	rec := &recordingTB{TB: t}
	srv := netconftest.NewTestServer(rec)
	srv.SetConfig(netconftest.Running, `<!-- ]]>]]> --><a xmlns="urn:x"/>`)
	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get-config><source><running/></source></get-config></rpc>`)
	c.expectClosed()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.errors) != 1 {
		t.Errorf("reported errors = %q, want one", rec.errors)
	}
}

func TestCloseUnstartedClosesListener(t *testing.T) {
	ln := wiretest.NewPipeListener()
	srv := netconftest.NewUnstartedServer()
	srv.Listener = ln
	srv.Close()
	if _, err := ln.Accept(); err == nil {
		t.Error("listener still accepts after Close")
	}
}

func TestLeadingBOMAndWhiteSpaceAreAccepted(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	for _, prefix := range []string{"\xef\xbb\xbf", "\n", "\r\n  "} {
		c.send(prefix + `<?xml version="1.0" encoding="UTF-8"?><rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		parseReply(t, c.recv()).data(t)
	}
}

func TestCommitRespectsRunningLock(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	a, b := open(t, srv), open(t, srv)
	a.rpc(`<lock><target><running/></target></lock>`).ok(t)
	b.rpc(`<commit/>`).err(t, "in-use")
	if got := srv.Config(netconftest.Running); got != "" {
		t.Errorf("running = %q", got)
	}
}

func TestKillSessionReleasesLocksOfBusySession(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "get" {
			close(entered)
			<-release
		}
	})
	a, b := open(t, srv), open(t, srv)
	a.rpc(`<lock><target><running/></target></lock>`).ok(t)
	a.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	<-entered
	b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
	b.rpc(`<lock><target><running/></target></lock>`).ok(t)
}

func TestFaultsAreRecorded(t *testing.T) {
	for _, fault := range []string{"disconnect", "raw"} {
		srv := netconftest.NewTestServer(t)
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if fault == "disconnect" {
				r.Disconnect()
			} else {
				r.SendRaw([]byte("garbage"))
			}
		})
		c := open(t, srv)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="f"><get/></rpc>`)
		waitFor(t, func() bool { return len(srv.RPCs()) == 1 })
		if got := srv.RPCs()[0].MessageID; got != "f" {
			t.Errorf("%s: recorded message-id %q", fault, got)
		}
	}
}

func TestDeleteConfigRejectsCandidate(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	c := open(t, srv)
	c.rpc(`<delete-config><target><candidate/></target></delete-config>`).err(t, "invalid-value")
	if got := srv.Config(netconftest.Candidate); got != otherCfg {
		t.Errorf("candidate = %q, want it unchanged", got)
	}
}

func TestCommitRejectsConfirmedCommitParameters(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	c := open(t, srv)
	for _, param := range []string{"<confirmed/>", "<confirm-timeout>60</confirm-timeout>", "<persist>x</persist>", "<persist-id>x</persist-id>"} {
		c.rpc(`<commit>`+param+`</commit>`).err(t, "unknown-element")
	}
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Errorf("running = %q, want it unchanged", got)
	}
}

func TestValidateInlineConfig(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.rpc(`<validate><source><config>` + otherCfg + `</config></source></validate>`).ok(t)
}

func TestExitStatusOnlyForCleanEnd(t *testing.T) {
	for _, tc := range []struct {
		op   string
		want bool
	}{
		{"<close-session/>", true},
		{"<get/>", false},
	} {
		srv := netconftest.NewTestServer(t)
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if r.Operation == "get" {
				r.Disconnect()
			}
		})
		conn, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("admin", "admin"))
		if err != nil {
			t.Fatal(err)
		}
		ch, reqs, err := conn.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); !ok || err != nil {
			t.Fatalf("subsystem request: %v, %v", ok, err)
		}
		gotExit := make(chan bool, 1)
		go func() {
			got := false
			for r := range reqs {
				got = got || r.Type == "exit-status"
			}
			gotExit <- got
		}()
		hello := `<hello xmlns="` + baseNS + `"><capabilities><capability>` + netconftest.CapBase10 + `</capability></capabilities></hello>]]>]]>`
		if _, err := ch.Write([]byte(hello + `<rpc xmlns="` + baseNS + `" message-id="1">` + tc.op + `</rpc>]]>]]>`)); err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(ch)
		_ = ch.Close()
		if got := <-gotExit; got != tc.want {
			t.Errorf("%s: exit-status sent = %v, want %v", tc.op, got, tc.want)
		}
		_ = conn.Close()
	}
}

func TestSynctestHandlerGoexitEndsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		c := dial()
		c.rpc(`<lock><target><running/></target></lock>`).ok(t)
		exited := make(chan struct{})
		srv.SetRPCHandler(func(*netconftest.Request) {
			defer close(exited)
			runtime.Goexit()
		})
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		<-exited
		result := make(chan error, 1)
		go func() { _, err := c.recvErr(); result <- err }()
		synctest.Wait()
		select {
		case err := <-result:
			if !errors.Is(err, io.EOF) {
				t.Errorf("recv returned %v, want EOF", err)
			}
		default:
			t.Error("client still waiting for reply or EOF after handler exited")
		}
	})
}

func TestSynctestUnframableNotificationIsDroppedAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		peer := dial()
		c := newClient(t, peer.conn)
		c.hello(netconftest.CapBase10)
		c.rpc(subscribe).ok(t)
		if n := srv.Notify(`<!-- ]]>]]> --><event xmlns="urn:example"/>`); n != 1 {
			t.Fatalf("unframable event queued for %d sessions", n)
		}
		synctest.Wait()
		if n := srv.Notify(`<event xmlns="urn:example"/>`); n != 1 {
			t.Fatalf("valid event queued for %d sessions", n)
		}
		result := make(chan string, 1)
		go func() {
			msg, err := c.recvErr()
			if err != nil {
				msg = err.Error()
			}
			result <- msg
		}()
		synctest.Wait()
		select {
		case msg := <-result:
			if !strings.Contains(msg, `<event xmlns="urn:example"/>`) {
				t.Errorf("message = %q, want valid notification", msg)
			}
		default:
			t.Error("Notify counted the active subscriber, but its valid notification was never delivered")
		}
	})
}

func TestInlineConfigScopeComesFromBaseSource(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config xmlns:f="urn:foreign"><target><candidate/></target>` +
		`<f:source xmlns:p="urn:wrong"><f:config/></f:source>` +
		`<source xmlns:p="urn:right"><config><p:sample/></config></source></copy-config>`).ok(t)
	got := c.rpc(`<get-config><source><candidate/></source></get-config>`).data(t)
	var doc struct{ XMLName xml.Name }
	if err := xml.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.XMLName.Space != "urn:right" {
		t.Errorf("stored namespace = %q, want urn:right (data: %s)", doc.XMLName.Space, got)
	}
}

func TestEmptyMessageIDIsValid(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.send(`<rpc xmlns="` + baseNS + `" message-id=""><get/></rpc>`)
	parseReply(t, c.recv()).data(t)
}

func TestLateHandlerPanicAfterCloseIsIgnored(t *testing.T) {
	release := make(chan struct{})
	startingPanic := make(chan struct{})
	t.Run("server", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		entered := make(chan struct{})
		srv.SetRPCHandler(func(*netconftest.Request) {
			close(entered)
			<-release
			close(startingPanic)
			panic("late handler failure")
		})
		c := open(t, srv)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		<-entered
		srv.Close()
	})
	close(release)
	<-startingPanic
	time.Sleep(100 * time.Millisecond)
}

func TestSameDatastoreCopyCheckedBeforeLocks(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	a, b := open(t, srv), open(t, srv)
	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	b.rpc(`<copy-config><target><candidate/></target><source><candidate/></source></copy-config>`).err(t, "invalid-value")
}

type gatedListener struct {
	net.Listener
	entered, proceed chan struct{}
}

func (l *gatedListener) Close() error {
	close(l.entered)
	<-l.proceed
	return l.Listener.Close()
}

func TestConcurrentCloseWaitsForFirst(t *testing.T) {
	ln := &gatedListener{Listener: wiretest.NewPipeListener(), entered: make(chan struct{}), proceed: make(chan struct{})}
	srv := netconftest.NewUnstartedServer()
	srv.Listener = ln
	first, second := make(chan struct{}), make(chan struct{})
	go func() { srv.Close(); close(first) }()
	<-ln.entered
	defer func() { close(ln.proceed); <-first; <-second }()
	go func() { srv.Close(); close(second) }()
	select {
	case <-second:
		t.Error("second Server.Close returned before Listener.Close completed")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestHelloMustBeOneDocument(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := dial(t, srv)
	c.recv()
	c.send(`<hello xmlns="` + baseNS + `"><capabilities><capability>` + netconftest.CapBase10 + `</capability></capabilities></hello><extra/>`)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	c.expectClosed()
}

type writeFaultConn struct {
	net.Conn
	fail atomic.Bool
}

func (c *writeFaultConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		return 0, errors.New("injected write error")
	}
	return c.Conn.Write(p)
}

type firstConnFaultListener struct {
	net.Listener
	first chan *writeFaultConn
}

func (l *firstConnFaultListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.first == nil {
		return c, nil
	}
	f := &writeFaultConn{Conn: c}
	l.first <- f
	l.first = nil
	return f, nil
}

func TestSynctestTransportWriteErrorReleasesLocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipe := wiretest.NewPipeListener()
		first := make(chan *writeFaultConn, 1)
		s := netconftest.NewUnstartedServer()
		s.Listener = &firstConnFaultListener{Listener: pipe, first: first}
		s.Start()
		t.Cleanup(s.Close)
		dialPeer := func() *client {
			raw, err := pipe.DialContext(t.Context(), "tcp", s.Addr)
			if err != nil {
				t.Fatal(err)
			}
			c := dialConn(t, s, raw)
			c.hello(bothBases...)
			return c
		}
		a, b := dialPeer(), dialPeer()
		a.rpc(`<lock><target><running/></target></lock>`).ok(t)
		a.rpc(subscribe).ok(t)
		(<-first).fail.Store(true)
		s.Notify(`<event xmlns="urn:sample"/>`)
		synctest.Wait()
		s.Notify(`<event xmlns="urn:sample"/>`)
		synctest.Wait()
		if n := s.Notify(`<event xmlns="urn:sample"/>`); n != 0 {
			t.Errorf("failed connection still accepting notifications: %d recipients", n)
		}
		b.rpc(`<lock><target><running/></target></lock>`).ok(t)
	})
}

func TestHelloBaseCapabilityParametersIgnored(t *testing.T) {
	s := netconftest.NewUnstartedServer()
	s.Capabilities = []string{netconftest.CapBase11}
	s.Start()
	t.Cleanup(s.Close)
	c := dial(t, s)
	c.recv()
	c.send(`<hello xmlns="` + baseNS + `"><capabilities><capability>` + netconftest.CapBase11 + `?extension=1</capability></capabilities></hello>`)
	c.chunked = true
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	parseReply(t, c.recv()).data(t)
}

func TestHelloMatchesByExpandedName(t *testing.T) {
	for _, tt := range []struct {
		name, hello string
		accept      bool
	}{
		{"no capabilities", `<hello xmlns="` + baseNS + `"/>`, false},
		{"foreign container", `<hello xmlns="` + baseNS + `" xmlns:f="urn:foreign"><f:capabilities><capability>` + netconftest.CapBase10 + `</capability></f:capabilities></hello>`, false},
		{"foreign capability", `<hello xmlns="` + baseNS + `" xmlns:f="urn:foreign"><capabilities><f:capability>` + netconftest.CapBase10 + `</f:capability></capabilities></hello>`, false},
		{"prefixed hello with foreign sibling", `<n:hello xmlns:n="` + baseNS + `" xmlns:f="urn:foreign"><n:capabilities><n:capability>` + netconftest.CapBase10 + `</n:capability></n:capabilities><f:session-id>7</f:session-id></n:hello>`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := netconftest.NewTestServer(t)
			c := dial(t, s)
			c.recv()
			c.send(tt.hello)
			c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
			msg, err := c.recvErr()
			if tt.accept {
				if err != nil {
					t.Fatal(err)
				}
				parseReply(t, msg).data(t)
			} else if !errors.Is(err, io.EOF) {
				t.Errorf("invalid hello accepted: got %q, %v", msg, err)
			}
		})
	}
}

func TestNoInterleaveRefusesRPCsWhileSubscribed(t *testing.T) {
	s := netconftest.NewUnstartedServer()
	s.Capabilities = []string{netconftest.CapBase10, netconftest.CapNotification}
	s.Start()
	t.Cleanup(s.Close)
	c := dial(t, s)
	c.hello(netconftest.CapBase10)
	c.rpc(subscribe).ok(t)
	c.rpc(`<get/>`).err(t, "resource-denied")
	c.rpc(`<close-session/>`).ok(t)
}

func TestRPCRejectsSubtleMalformedXML(t *testing.T) {
	for _, x := range []struct{ name, decl, body string }{
		{"prefixed local name starts with digit", "", `<copy-config><target><running/></target><source><config xmlns:p="urn:sample"><p:1bad/></config></source></copy-config>`},
		{"no space between attributes", "", `<copy-config><target><running/></target><source><config><ok a="a"b="b"/></config></source></copy-config>`},
		{"form feed in XML declaration", "<?xml version=\"1.0\"\fstandalone=\"yes\"?>", `<get/>`},
		{"non UTF-8 byte in comment", "", "<get><!--\xff--></get>"},
	} {
		t.Run(x.name, func(t *testing.T) {
			srv, dial := newPipeServer(t)
			c := dial()
			c.send(x.decl + `<rpc xmlns="` + baseNS + `" message-id="bad">` + x.body + `</rpc>`)
			r := parseReply(t, c.recv())
			if len(r.Errors) != 1 || r.Errors[0].Tag != "malformed-message" {
				t.Errorf("accepted malformed XML with reply %s; running = %q", r.raw, srv.Config(netconftest.Running))
			}
		})
	}
}

func TestQualifiedMessageIDIsNotMessageID(t *testing.T) {
	_, dial := newPipeServer(t)
	c := dial()
	c.send(`<rpc xmlns="` + baseNS + `" xmlns:nc="` + baseNS + `" nc:message-id="qualified"><get/></rpc>`)
	parseReply(t, c.recv()).err(t, "missing-attribute")
}

func TestQualifiedAttributeDoesNotOverrideMessageID(t *testing.T) {
	srv, dial := newPipeServer(t)
	c := dial()
	c.send(`<rpc xmlns="` + baseNS + `" xmlns:nc="` + baseNS + `" message-id="correct" nc:message-id="other"><get/></rpc>`)
	parseReply(t, c.recv()).data(t)
	if got := srv.RPCs()[0].MessageID; got != "correct" {
		t.Errorf("RPC.MessageID = %q, want %q", got, "correct")
	}
}

type closingPanic struct{ srv *netconftest.Server }

func (e closingPanic) Error() string {
	e.srv.Close()
	return "handler failure"
}

func TestPanicValueFormattingMayCallClose(t *testing.T) {
	srv := netconftest.NewServer()
	srv.SetRPCHandler(func(*netconftest.Request) { panic(closingPanic{srv}) })
	c := open(t, srv)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	done := make(chan struct{})
	go func() { c.expectClosed(); srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("formatting a handler panic that calls Close deadlocked")
	}
}

type goexitOnFormat struct{}

func (goexitOnFormat) Error() string {
	runtime.Goexit()
	return ""
}

func TestSynctestPanicValueFormattingMayGoexit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		a, b := dial(), dial()
		a.rpc(`<lock><target><running/></target></lock>`).ok(t)
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if r.Operation == "get" {
				panic(goexitOnFormat{})
			}
		})
		a.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		synctest.Wait()
		b.rpc(`<lock><target><running/></target></lock>`).ok(t)
	})
}

func TestRPCRejectsInvalidNamesAndReferences(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	for _, cfg := range []string{
		"<p:\u00b7value xmlns:p=\"urn:sample\"/>",
		`<a xmlns="urn:x">&#xD800;</a>`,
		`<a xmlns="urn:x"><?p!?></a>`,
		`<a xmlns="urn:x"><?p:target x?></a>`,
		`<a xmlns="urn:x"><?foo=bar?></a>`,
	} {
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><copy-config><target><running/></target><source><config>` + cfg + `</config></source></copy-config></rpc>`)
		parseReply(t, c.recv()).err(t, "malformed-message")
	}
	if got := srv.Config(netconftest.Running); got != "" {
		t.Errorf("running = %q", got)
	}
}

func TestDuplicateParameterIsRejected(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := open(t, srv)
	c.rpc(`<copy-config><target><running/></target><target/><source><config>`+otherCfg+`</config></source></copy-config>`).
		err(t, "bad-element")
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Errorf("running = %q", got)
	}
}

func TestStartAcceptsParameterizedBase(t *testing.T) {
	srv := netconftest.NewUnstartedServer()
	srv.Capabilities = []string{netconftest.CapBase11 + "?extension=1"}
	srv.Start()
	defer srv.Close()
	c := dial(t, srv)
	c.hello(netconftest.CapBase11)
	c.chunked = true // the test client compares URIs exactly
	c.rpc(`<get/>`).data(t)
}

func TestInterleaveRefusalIsRecorded(t *testing.T) {
	srv := netconftest.NewUnstartedServer()
	srv.Capabilities = []string{netconftest.CapBase11, netconftest.CapNotification}
	srv.Start()
	defer srv.Close()
	c := open(t, srv)
	c.rpc(subscribe).ok(t)
	c.rpc(`<get/>`).err(t, "resource-denied")
	var ops []string
	for _, r := range srv.RPCs() {
		ops = append(ops, r.Operation)
	}
	if strings.Join(ops, ",") != "create-subscription,get" {
		t.Errorf("recorded operations = %q", ops)
	}
}

func TestGetJoinsContentWithoutCDATAEnd(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, "]]")
	srv.SetState(">")
	c := open(t, srv)
	got := c.rpc(`<get/>`).data(t)
	if got != "]]&gt;" {
		t.Errorf("get data = %q", got)
	}
}

func TestNothingFollowsSendRaw(t *testing.T) {
	for range 20 {
		srv := netconftest.NewTestServer(t)
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if r.Operation == "get" {
				r.SendRaw([]byte("RAW_PAYLOAD"))
			}
		})
		c := open(t, srv)
		c.rpc(subscribe).ok(t)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					srv.Notify(`<x xmlns="urn:example"/>`)
				}
			}
		})
		c.send(`<rpc xmlns="` + baseNS + `" message-id="r"><get/></rpc>`)
		all, _ := io.ReadAll(c.r)
		close(stop)
		wg.Wait()
		if !strings.HasSuffix(string(all), "RAW_PAYLOAD") {
			t.Fatalf("bytes after SendRaw: %q", all[max(0, len(all)-200):])
		}
		srv.Close()
	}
}

func TestKillSessionTwiceRejectsSecond(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	a, b := open(t, srv), open(t, srv)
	kill := `<rpc xmlns="` + baseNS + `" message-id="k"><kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session></rpc>`
	b.send(kill)
	b.send(kill)
	parseReply(t, b.recv()).ok(t)
	parseReply(t, b.recv()).err(t, "invalid-value")
}

func TestKillSessionParameterRules(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	a, b := open(t, srv), open(t, srv)
	b.rpc(`<kill-session/>`).err(t, "missing-element")
	b.rpc("<kill-session><session-id>\u00a0"+a.serverHello.SessionID+"</session-id></kill-session>").err(t, "invalid-value")
}

func TestHandlerNotificationPrecedesReply(t *testing.T) {
	for range 20 {
		srv := netconftest.NewTestServer(t)
		srv.SetRPCHandler(func(r *netconftest.Request) {
			if r.Operation == "get" {
				srv.Notify(`<n xmlns="urn:example"/>`)
			}
		})
		c := open(t, srv)
		c.rpc(subscribe).ok(t)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="g"><get/></rpc>`)
		if first := c.recv(); !strings.HasPrefix(first, "<notification") {
			t.Fatalf("first message after a handler's Notify = %.80s", first)
		}
		parseReply(t, c.recv()).data(t)
		srv.Close()
	}
}
