package netconftest_test

import (
	"bufio"
	"context"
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
	srv := netconftest.NewServer(t)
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
	for range 20 {
		srv := netconftest.NewServer(t)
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

// TestAppliedRPCIsAlwaysRecorded interrupts a commit while its session is
// stuck behind SSH backpressure and checks that state and history agree.
func TestAppliedRPCIsAlwaysRecorded(t *testing.T) {
	for _, interrupt := range []string{"close", "kill-session", "disconnect"} {
		t.Run(interrupt, func(t *testing.T) {
			srv := netconftest.NewServer(t)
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
	srv := netconftest.NewServer(t)
	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	c.rpc(`<get/><commit/>`).err(t, "unknown-element")
	c.send(`<rpc xmlns="` + baseNS + `" message-id="2"><get></rpc>`)
	c.expectClosed()
}

func TestCopyConfigOntoItself(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config><target><candidate/></target><source><candidate/></source></copy-config>`).err(t, "invalid-value")
	c.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
}

func TestParametersMatchByNamespace(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config xmlns:f="urn:foreign"><f:target><candidate/></f:target><source><running/></source></copy-config>`).
		err(t, "unknown-namespace")
	c.rpc(`<copy-config xmlns:f="urn:foreign"><target><f:candidate/></target><source><running/></source></copy-config>`).
		err(t, "invalid-value")
	if got := srv.Config(netconftest.Candidate); got != "" {
		t.Errorf("candidate changed by a foreign-namespace request: %q", got)
	}
}

func TestCreateSubscriptionReplayParameters(t *testing.T) {
	srv := netconftest.NewServer(t)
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
		srv := netconftest.NewServer(t)
		a, b := open(t, srv), open(t, srv)
		id := strings.Replace(form, "%s", a.serverHello.SessionID, 1)
		b.rpc(`<kill-session><session-id>` + id + `</session-id></kill-session>`).ok(t)
		a.expectClosed()
	}
}

func TestBase10ReportsUnframableComment(t *testing.T) {
	rec := &recordingTB{TB: t}
	srv := netconftest.NewServer(rec)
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
	srv := netconftest.NewUnstartedServer(t)
	srv.Listener = ln
	srv.Close()
	if _, err := ln.Accept(); err == nil {
		t.Error("listener still accepts after Close")
	}
}

func TestLeadingBOMAndWhiteSpaceAreAccepted(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	for _, prefix := range []string{"\xef\xbb\xbf", "\n", "\r\n  "} {
		c.send(prefix + `<?xml version="1.0" encoding="UTF-8"?><rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		parseReply(t, c.recv()).data(t)
	}
}

func TestCommitRespectsRunningLock(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	a, b := open(t, srv), open(t, srv)
	a.rpc(`<lock><target><running/></target></lock>`).ok(t)
	b.rpc(`<commit/>`).err(t, "in-use")
	if got := srv.Config(netconftest.Running); got != "" {
		t.Errorf("running = %q", got)
	}
}

func TestFaultsAreRecorded(t *testing.T) {
	for _, fault := range []string{"disconnect", "raw"} {
		srv := netconftest.NewServer(t)
		srv.SetOnRPC(func(r *netconftest.Request) {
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
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	c := open(t, srv)
	c.rpc(`<delete-config><target><candidate/></target></delete-config>`).err(t, "invalid-value")
	if got := srv.Config(netconftest.Candidate); got != otherCfg {
		t.Errorf("candidate = %q, want it unchanged", got)
	}
}

func TestValidateInlineConfig(t *testing.T) {
	srv := netconftest.NewServer(t)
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
		srv := netconftest.NewServer(t)
		srv.SetOnRPC(func(r *netconftest.Request) {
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
		srv, dial := newStandalonePipeServer(t)
		c := dial()
		c.rpc(`<lock><target><running/></target></lock>`).ok(t)
		exited := make(chan struct{})
		srv.SetOnRPC(func(*netconftest.Request) {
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
		srv, dial := newStandalonePipeServer(t)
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
	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = append(netconftest.DefaultCapabilities(), "urn:foreign?module=foreign")
	srv.Start()
	c := open(t, srv)
	c.rpc(`<copy-config xmlns:f="urn:foreign"><target><candidate/></target>` +
		`<f:extension xmlns:p="urn:wrong"><source><config/></source></f:extension>` +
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
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	c.send(`<rpc xmlns="` + baseNS + `" message-id=""><get/></rpc>`)
	parseReply(t, c.recv()).data(t)
}

func TestSameDatastoreCopyCheckedBeforeLocks(t *testing.T) {
	srv := netconftest.NewServer(t)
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
	srv := netconftest.NewUnstartedServer(t)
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
	srv := netconftest.NewServer(t)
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
		s := netconftest.NewUnstartedServer(t)
		s.Listener = &firstConnFaultListener{Listener: pipe, first: first}
		s.Start()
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
	s := netconftest.NewUnstartedServer(t)
	s.Capabilities = []string{netconftest.CapBase11}
	s.Start()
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
			s := netconftest.NewServer(t)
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
	s := netconftest.NewUnstartedServer(t)
	s.Capabilities = []string{netconftest.CapBase10, netconftest.CapNotification}
	s.Start()
	c := dial(t, s)
	c.hello(netconftest.CapBase10)
	c.rpc(subscribe).ok(t)
	c.rpc(`<get/>`).err(t, "resource-denied")
	c.rpc(`<close-session/>`).ok(t)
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

func TestStartAcceptsParameterizedBase(t *testing.T) {
	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = []string{netconftest.CapBase11 + "?extension=1"}
	srv.Start()
	defer srv.Close()
	c := dial(t, srv)
	c.hello(netconftest.CapBase11)
	c.chunked = true // the test client compares URIs exactly
	c.rpc(`<get/>`).data(t)
}

func TestInterleaveRefusalIsRecorded(t *testing.T) {
	srv := netconftest.NewUnstartedServer(t)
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

func TestNothingFollowsSendRaw(t *testing.T) {
	for range 20 {
		srv := netconftest.NewServer(t)
		srv.SetOnRPC(func(r *netconftest.Request) {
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
	srv := netconftest.NewServer(t)
	a, b := open(t, srv), open(t, srv)
	kill := `<rpc xmlns="` + baseNS + `" message-id="k"><kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session></rpc>`
	b.send(kill)
	b.send(kill)
	parseReply(t, b.recv()).ok(t)
	parseReply(t, b.recv()).err(t, "invalid-value")
}

func TestKillSessionParameterRules(t *testing.T) {
	srv := netconftest.NewServer(t)
	a, b := open(t, srv), open(t, srv)
	b.rpc(`<kill-session/>`).err(t, "missing-element")
	b.rpc("<kill-session><session-id>\u00a0"+a.serverHello.SessionID+"</session-id></kill-session>").err(t, "invalid-value")
}

func TestDisconnectClosesChannelDespiteStalledNotification(t *testing.T) {
	srv := netconftest.NewServer(t)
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
	srv.SetOnRPC(func(r *netconftest.Request) {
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
	if _, err := srv.WaitForRPC(ctx, func(r netconftest.RPC) bool { return r.MessageID == "fault" }); err != nil {
		t.Fatal(err)
	}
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

func TestCloseSessionTearsDownBeforeRecorded(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	a, b := open(t, srv), open(t, srv)

	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)

	pad := strings.Repeat("a", 3<<20)
	a.send(`<rpc xmlns="` + baseNS + `" message-id="bye" pad="` + pad + `"><close-session/></rpc>`)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := srv.WaitForRPC(ctx, func(r netconftest.RPC) bool { return r.Operation == "close-session" }); err != nil {
		t.Fatalf("WaitForRPC(close-session): %v", err)
	}

	if got := srv.Config(netconftest.Candidate); got != runningCfg {
		t.Errorf("after WaitForRPC(close-session): Config(Candidate) = %q, want running %q", got, runningCfg)
	}
	if r := b.rpc(`<lock><target><candidate/></target></lock>`); r.OK == nil {
		t.Errorf("after WaitForRPC(close-session): b lock(candidate) = %s, want <ok/>", r.raw)
	}
	if r := b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`); len(r.Errors) == 0 {
		t.Errorf("after WaitForRPC(close-session): b kill-session(a) = %s, want invalid-value error", r.raw)
	}
}

func TestSendRawTearsDownBeforeRecorded(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	a, b := open(t, srv), open(t, srv)

	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)

	srv.SetOnRPC(func(r *netconftest.Request) {
		if r.Operation == "get" {
			r.SendRaw(make([]byte, 3<<20))
		}
	})
	a.send(`<rpc xmlns="` + baseNS + `" message-id="raw"><get/></rpc>`)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := srv.WaitForRPC(ctx, func(r netconftest.RPC) bool { return r.MessageID == "raw" }); err != nil {
		t.Fatalf("WaitForRPC(raw): %v", err)
	}

	if got := srv.Config(netconftest.Candidate); got != runningCfg {
		t.Errorf("after WaitForRPC(SendRaw): Config(Candidate) = %q, want running %q", got, runningCfg)
	}
	if r := b.rpc(`<lock><target><candidate/></target></lock>`); r.OK == nil {
		t.Errorf("after WaitForRPC(SendRaw): b lock(candidate) = %s, want <ok/>", r.raw)
	}
	if r := b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`); len(r.Errors) == 0 {
		t.Errorf("after WaitForRPC(SendRaw): b kill-session(a) = %s, want invalid-value error", r.raw)
	}
}

func TestURLIsUnsupportedNotSameDatastore(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	r := c.rpc(`<copy-config><target><url>file:///b</url></target><source><url>file:///a</url></source></copy-config>`)
	if len(r.Errors) != 1 || r.Errors[0].Tag != "operation-not-supported" {
		t.Errorf("copy-config with two distinct URLs = %s, want operation-not-supported", r.raw)
	}
}

func TestAbortEndsSessionDespiteStalledNotification(t *testing.T) {
	for _, fault := range []string{"disconnect", "panic"} {
		t.Run(fault, func(t *testing.T) {
			srv := netconftest.NewUnstartedServer(nil)
			t.Cleanup(srv.Close)
			srv.Start()
			a, b := open(t, srv), open(t, srv)
			a.rpc(`<lock><target><running/></target></lock>`).ok(t)
			a.rpc(subscribe).ok(t)
			started := make(chan struct{})
			srv.SetOnRPC(func(r *netconftest.Request) {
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
			if _, err := srv.WaitForRPC(ctx, func(r netconftest.RPC) bool { return r.MessageID == "fault" }); err != nil {
				t.Errorf("fault RPC was not recorded while subscriber was backpressured: %v", err)
			}
			b.rpc(`<lock><target><running/></target></lock>`).ok(t)
		})
	}
}

type customAddrListener struct {
	net.Listener
	addr net.Addr
}

func (l customAddrListener) Addr() net.Addr { return l.addr }

func TestUnspecifiedIPv6ListenerRewritesToIPv6Loopback(t *testing.T) {
	ln := wiretest.NewPipeListener()
	srv := netconftest.NewUnstartedServer(t)
	srv.Listener = customAddrListener{
		Listener: ln,
		addr:     &net.TCPAddr{IP: net.IPv6unspecified, Port: 8300},
	}
	srv.Start()
	defer srv.Close()
	if srv.Addr != "[::1]:8300" {
		t.Fatalf("srv.Addr = %q, want [::1]:8300", srv.Addr)
	}
}

func TestReplyErrorValidationAndProtocolEdgeCases(t *testing.T) {
	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = append(netconftest.DefaultCapabilities(), "urn:f?module=decoy")
	srv.Start()

	badHello := dial(t, srv)
	_ = badHello.recv()
	badHello.send(`<hello xmlns="urn:wrong:ns"><capabilities><capability>` + netconftest.CapBase10 + `</capability></capabilities></hello>`)
	badHello.expectClosed()

	c := open(t, srv)

	c.send("<rpc xmlns=\"" + baseNS + "\" message-id=\"ws\"> \t\r\n <get/> \t\r\n </rpc> \t\r\n")
	parseReply(t, c.recv()).data(t)

	c.rpc(`<unknown-notif-op xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/>`).err(t, "operation-not-supported")
	if got := srv.Notify(`<ev xmlns="urn:example"/>`); got != 0 {
		t.Fatalf("Notify after rejected notifNS op = %d, want 0", got)
	}

	c.rpc(`<validate><source><nonexistent/></source></validate>`).err(t, "invalid-value")

	for _, badID := range []string{"0", "4294967296"} {
		rep := c.rpc(`<kill-session><session-id>` + badID + `</session-id></kill-session>`)
		rep.err(t, "invalid-value")
		if len(rep.Errors) == 0 || !strings.Contains(rep.Errors[0].Message, "valid session-id") {
			t.Fatalf("kill-session(%s) message = %+v, want valid session-id error", badID, rep.Errors)
		}
	}

	copyXML := `<nc:rpc xmlns:nc="` + baseNS + `" xmlns="urn:default-cfg" xmlns:inh="urn:inherited" message-id="ns1">` +
		`<nc:copy-config>` +
		`<f:decoy xmlns:f="urn:f" xmlns:leak="urn:leak"><nc:source><nc:config/></nc:source></f:decoy>` +
		`<nc:target><nc:candidate/></nc:target>` +
		`<nc:source><nc:config><a xmlns:inh="urn:own" k="1"><child/></a><b/></nc:config></nc:source>` +
		`</nc:copy-config></nc:rpc>`
	c.send(copyXML)
	parseReply(t, c.recv()).ok(t)
	gotCand := srv.Config(netconftest.Candidate)
	if strings.Contains(gotCand, "urn:leak") {
		t.Fatalf("decoy foreign <source><config/> leaked namespace into candidate: %s", gotCand)
	}
	wantCand := `<a xmlns="urn:default-cfg" xmlns:nc="` + baseNS + `" xmlns:inh="urn:own" k="1"><child/></a>` +
		`<b xmlns="urn:default-cfg" xmlns:inh="urn:inherited" xmlns:nc="` + baseNS + `"/>`
	if gotCand != wantCand {
		t.Fatalf("candidate = %s, want %s", gotCand, wantCand)
	}

	for _, badErr := range []netconftest.RPCError{
		{Type: netconftest.ErrorTypeApplication},
		{Tag: netconftest.ErrorTagOperationFailed},
		{Type: netconftest.ErrorTypeApplication, Tag: netconftest.ErrorTagOperationFailed, Info: "<unclosed>"},
	} {
		panicked := make(chan bool, 1)
		srv.SetOnRPC(func(r *netconftest.Request) {
			defer func() {
				panicked <- (recover() != nil)
				r.ReplyOK()
			}()
			r.ReplyError(badErr)
		})
		c.rpc(`<get/>`).ok(t)
		if !<-panicked {
			t.Fatalf("ReplyError(%+v) did not panic", badErr)
		}
	}
}

func TestUnknownParametersAreRefused(t *testing.T) {
	const notif = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	c := open(t, srv)
	for _, tc := range []struct {
		name, op, tag string
		bad           xml.Name
	}{
		{"commit_misspelled", `<commit><confirmd/></commit>`, "unknown-element", xml.Name{Space: baseNS, Local: "confirmd"}},
		{"commit_unqualified", `<nc:commit xmlns:nc="` + baseNS + `" xmlns=""><confirmed/></nc:commit>`, "unknown-namespace", xml.Name{Local: "confirmed"}},
		{"commit_foreign", `<commit><confirmed xmlns="urn:foreign"/></commit>`, "unknown-namespace", xml.Name{Space: "urn:foreign", Local: "confirmed"}},
		{"commit_base_capability_urn", `<commit><confirmd xmlns="urn:ietf:params:netconf:base:1.0"/></commit>`, "unknown-namespace", xml.Name{Space: "urn:ietf:params:netconf:base:1.0", Local: "confirmd"}},
		{"commit_confirmed_capability_urn", `<commit><timeout xmlns="urn:ietf:params:netconf:capability:confirmed-commit:1.1">60</timeout></commit>`, "unknown-namespace", xml.Name{Space: "urn:ietf:params:netconf:capability:confirmed-commit:1.1", Local: "timeout"}},
		{"commit_other_operation_parameter", `<commit><target><running/></target></commit>`, "unknown-element", xml.Name{Space: baseNS, Local: "target"}},
		{"cancel_commit_other_operation_parameter", `<cancel-commit><session-id>1</session-id></cancel-commit>`, "unknown-element", xml.Name{Space: baseNS, Local: "session-id"}},
		{"discard_changes", `<discard-changes><target><candidate/></target></discard-changes>`, "unknown-element", xml.Name{Space: baseNS, Local: "target"}},
		{"edit_config", `<edit-config><target><candidate/></target><default-op>none</default-op><config/></edit-config>`, "unknown-element", xml.Name{Space: baseNS, Local: "default-op"}},
		{"close_session", `<close-session><force/></close-session>`, "unknown-element", xml.Name{Space: baseNS, Local: "force"}},
		{"with_defaults_not_advertised", `<get><with-defaults xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">trim</with-defaults></get>`, "unknown-namespace", xml.Name{Space: "urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults", Local: "with-defaults"}},
		{"create_subscription", `<create-subscription xmlns="` + notif + `"><startTim>2030-01-01T00:00:00Z</startTim></create-subscription>`, "unknown-element", xml.Name{Space: notif, Local: "startTim"}},
		{"create_subscription_base_namespace", `<create-subscription xmlns="` + notif + `"><stream xmlns="` + baseNS + `">NETCONF</stream></create-subscription>`, "unknown-namespace", xml.Name{Space: baseNS, Local: "stream"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(srv.RPCs())
			r := c.rpc(tc.op)
			r.err(t, tc.tag)
			if got := badElementQName(t, r.raw); got != tc.bad {
				t.Errorf("bad-element = %v, want %v", got, tc.bad)
			}
			if want := "<bad-namespace>" + tc.bad.Space + "</bad-namespace>"; strings.Contains(r.raw, want) != (tc.tag == "unknown-namespace") {
				t.Errorf("error-info for %s = %s", tc.tag, r.raw)
			}
			if got := srv.Config(netconftest.Running); got != runningCfg {
				t.Fatalf("refused operation changed running to %q", got)
			}
			if got := len(srv.RPCs()); got != before+1 {
				t.Errorf("recorded %d RPCs, want 1", got-before)
			}
		})
	}
	if n := srv.Notify(`<x xmlns="urn:example"/>`); n != 0 {
		t.Errorf("refused create-subscription subscribed %d sessions", n)
	}
}

func TestKnownParametersAndExtensionsAreAccepted(t *testing.T) {
	const withDefaults = `<with-defaults xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">report-all</with-defaults>`
	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = append(netconftest.DefaultCapabilities(),
		"urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit",
		"urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults?module=ietf-netconf-with-defaults&revision=2011-06-01",
		// A device also lists the base protocol's own YANG module.
		baseNS+"?module=ietf-netconf&revision=2011-06-01",
		"urn:vendor:commit?module=vendor-commit")
	srv.Start()
	c := open(t, srv)
	c.rpc(`<get><filter type="subtree"><anything xmlns="urn:x"/></filter>` + withDefaults + `</get>`).data(t)
	c.rpc(`<get-config><source><running/></source><filter type="subtree"/>` + withDefaults + `</get-config>`).data(t)
	c.rpc(`<edit-config><target><candidate/></target><default-operation>merge</default-operation><test-option>set</test-option>` +
		`<error-option>stop-on-error</error-option><config><confirmd xmlns=""/></config></edit-config>`).ok(t)
	c.rpc(`<commit><comment xmlns="urn:vendor:commit">x</comment></commit>`).ok(t)
	c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stream>NETCONF</stream><filter xmlns="` + baseNS + `" type="subtree"/></create-subscription>`).ok(t)

	c.rpc(`<lock><target><running/></target>`+withDefaults+`</lock>`).err(t, "unknown-namespace")
	c.rpc(`<get><with-default xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">report-all</with-default></get>`).err(t, "unknown-namespace")
	c.rpc(`<get><with-defaults xmlns="urn:ietf:params:netconf:capability:with-defaults:1.0">report-all</with-defaults></get>`).err(t, "unknown-namespace")
	c.rpc(`<lock><target><running/></target><with-defaults xmlns="urn:ietf:params:netconf:capability:with-defaults:1.0">report-all</with-defaults></lock>`).err(t, "unknown-namespace")
	c.rpc(`<commit><confirmed xmlns="urn:vendor:commit"/></commit>`).err(t, "unknown-namespace")
	c.rpc(`<commit><confirmed xmlns=""/></commit>`).err(t, "unknown-namespace")
}

// A client may send a newline after its last end-of-message delimiter and
// then close its side. That is a clean end, reported with exit-status 0.
func TestTrailingWhiteSpaceBeforeEOFIsCleanEnd(t *testing.T) {
	for _, tc := range []struct {
		name, tail string
		want       bool
	}{
		{"nothing", "", true},
		{"white space", "\r\n \t\n", true},
		{"cut message", "\n<rpc", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewServer(t)
			conn, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("admin", "admin"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			ch, reqs, err := conn.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); !ok || err != nil {
				t.Fatalf("subsystem request: %v, %v", ok, err)
			}
			hello := `<hello xmlns="` + baseNS + `"><capabilities><capability>` + netconftest.CapBase10 + `</capability></capabilities></hello>]]>]]>`
			if _, err := io.WriteString(ch, hello+`<rpc xmlns="`+baseNS+`" message-id="1"><get/></rpc>]]>]]>`+tc.tail); err != nil {
				t.Fatal(err)
			}
			if err := ch.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = io.Copy(io.Discard, ch) }()
			got := false
			for r := range reqs {
				got = got || r.Type == "exit-status"
			}
			if got != tc.want {
				t.Errorf("exit-status sent = %v, want %v", got, tc.want)
			}
		})
	}
}
