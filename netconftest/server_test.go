package netconftest_test

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/antlion/netconftest"
)

const (
	runningCfg = `<interfaces xmlns="urn:example:if"><interface><name>eth0</name></interface></interfaces>`
	otherCfg   = `<system xmlns="urn:example:sys"><hostname>r1</hostname></system>`
)

func TestHelloNegotiatesChunkedFraming(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := dial(t, srv)
	c.hello(bothBases...)

	if got := c.serverHello.Capabilities; !slices.Equal(got, netconftest.DefaultCapabilities()) {
		t.Errorf("server capabilities = %q", got)
	}
	if c.serverHello.SessionID != "1" {
		t.Errorf("session-id = %q, want 1", c.serverHello.SessionID)
	}
	if !c.chunked {
		t.Fatal("client did not switch to chunked framing")
	}
	got := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)
	if got != runningCfg {
		t.Errorf("get-config = %q, want %q", got, runningCfg)
	}

	sessions := srv.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("Sessions() = %+v", sessions)
	}
	s := sessions[0]
	if s.ID != 1 || s.User != "admin" || !s.Chunked || !slices.Equal(s.Capabilities, bothBases) || s.RemoteAddr == "" {
		t.Errorf("session = %+v", s)
	}
}

func TestBase10UsesEndOfMessageFraming(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	if c.chunked {
		t.Fatal("chunked framing negotiated without client base:1.1")
	}
	if got := c.rpc(`<get-config><source><running/></source></get-config>`).data(t); got != runningCfg {
		t.Errorf("get-config = %q", got)
	}
	if srv.Sessions()[0].Chunked {
		t.Error("Session.Chunked = true")
	}
}

func TestBase11OnlyServerRejectsBase10Client(t *testing.T) {
	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = []string{netconftest.CapBase11}
	srv.Start()
	defer srv.Close()

	c := dial(t, srv)
	c.hello(netconftest.CapBase10)
	c.expectClosed()
	if n := len(srv.Sessions()); n != 0 {
		t.Errorf("Sessions() has %d entries, want 0", n)
	}
}

func TestClientHelloWithSessionIDIsRejected(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := dial(t, srv)
	c.recv()
	c.send(`<hello xmlns="` + baseNS + `"><capabilities><capability>` + netconftest.CapBase10 +
		`</capability></capabilities><session-id>4</session-id></hello>`)
	c.expectClosed()
}

func TestReplyEchoesRPCAttributes(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := open(t, srv)

	c.send(`<nc:rpc xmlns:nc="` + baseNS + `" xmlns:ex="urn:example" message-id="7" ex:user-id="fred">` +
		`<nc:get-config><nc:source><nc:running/></nc:source></nc:get-config></nc:rpc>`)
	raw := c.recv()
	r := parseReply(t, raw)
	if r.attr("message-id") != "7" || r.attr("user-id") != "fred" {
		t.Errorf("reply attributes = %+v in %s", r.Attrs, raw)
	}
	if !strings.HasPrefix(raw, "<nc:rpc-reply ") || !strings.Contains(raw, `<data xmlns="`+baseNS+`">`) {
		t.Errorf("prefixed reply = %s", raw)
	}
	if got := r.data(t); got != runningCfg {
		t.Errorf("data = %q", got)
	}
}

func TestUnprefixedReplyChildrenInheritBaseNamespace(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="3"><lock><target><running/></target></lock></rpc>`)
	if got, want := c.recv(), `<rpc-reply xmlns="`+baseNS+`" message-id="3"><ok/></rpc-reply>`; got != want {
		t.Errorf("reply = %s, want %s", got, want)
	}
	c.send(`<rpc xmlns="` + baseNS + `" message-id="4"><lock><target><running/></target></lock></rpc>`)
	if got := c.recv(); !strings.Contains(got, `message-id="4"><rpc-error><error-type>protocol</error-type>`) {
		t.Errorf("error reply = %s", got)
	}
}

func TestMalformedRequests(t *testing.T) {
	cases := []struct {
		name, msg, tag string
	}{
		{"missing message-id", `<rpc xmlns="` + baseNS + `"><get/></rpc>`, "missing-attribute"},
		{"bad XML", `<rpc xmlns="` + baseNS + `" message-id="1"><get></rpc>`, "malformed-message"},
		{"wrong root", `<foo xmlns="` + baseNS + `"/>`, "malformed-message"},
		{"no operation", `<rpc xmlns="` + baseNS + `" message-id="1"></rpc>`, "missing-element"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewServer(t)
			c := open(t, srv)
			c.send(tc.msg)
			parseReply(t, c.recv()).err(t, tc.tag)

			c.rpc(`<get/>`).data(t)
			if n := len(srv.RPCs()); n != 1 {
				t.Errorf("recorded %d RPCs, want only the valid one", n)
			}
		})
	}
}

func TestUnknownOperation(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	c.rpc(`<get-schema xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"><identifier>x</identifier></get-schema>`).
		err(t, "operation-not-supported")
	c.rpc(`<reboot/>`).err(t, "operation-not-supported")
}

func TestRPCMustBeOneCompleteOperation(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	c := open(t, srv)
	for _, tc := range []struct{ msg, tag string }{
		{`<rpc xmlns="` + baseNS + `" message-id="1"><commit/><close-session/></rpc>`, "unknown-element"},
		{`<rpc xmlns="` + baseNS + `" message-id="1"><commit/><extra/></broken>`, "malformed-message"},
		{`<rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc><broken>`, "malformed-message"},
		{`<rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc><?xml version="1.0"?>`, "malformed-message"},
		{`<!DOCTYPE rpc><rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc>`, "malformed-message"},
		{`<rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc><![CDATA[ ]]>`, "malformed-message"},
		{`<rpc xmlns="` + baseNS + `" message-id="1">&#32;<commit/></rpc>`, "malformed-message"},
		{"<rpc xmlns=\"" + baseNS + "\" message-id=\"1\">\u00a0<commit/></rpc>", "malformed-message"},
		{`<rpc xmlns="` + baseNS + `" message-id="1" message-id="2"><commit/></rpc>`, "malformed-message"},
		{`<rpc xmlns="` + baseNS + `" message-id="1"><copy-config><target><candidate/></target><source><config><u:a/></config></source></copy-config></rpc>`, "malformed-message"},
	} {
		c.send(tc.msg)
		parseReply(t, c.recv()).err(t, tc.tag)
	}
	if got := srv.Config(netconftest.Running); got != "" {
		t.Errorf("an invalid request committed: running = %q", got)
	}
	if n := len(srv.RPCs()); n != 0 {
		t.Errorf("recorded %d invalid RPCs", n)
	}
}

func TestGetReturnsRunningAndState(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetState(otherCfg)
	c := open(t, srv)
	if got := c.rpc(`<get/>`).data(t); got != runningCfg+otherCfg {
		t.Errorf("get = %q", got)
	}
}

func TestCandidateTracksRunningUntilModified(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := open(t, srv)

	getCandidate := `<get-config><source><candidate/></source></get-config>`
	if got := c.rpc(getCandidate).data(t); got != runningCfg {
		t.Fatalf("fresh candidate = %q, want running", got)
	}

	c.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
	if got := c.rpc(getCandidate).data(t); got != otherCfg {
		t.Fatalf("candidate after copy-config = %q", got)
	}
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Fatalf("running changed before commit: %q", got)
	}

	c.rpc(`<discard-changes/>`).ok(t)
	if got := c.rpc(getCandidate).data(t); got != runningCfg {
		t.Fatalf("candidate after discard-changes = %q", got)
	}

	srv.SetConfig(netconftest.Candidate, otherCfg)
	c.rpc(`<commit/>`).ok(t)
	if got := srv.Config(netconftest.Running); got != otherCfg {
		t.Fatalf("running after commit = %q", got)
	}
}

func TestCopyConfigBetweenDatastores(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := open(t, srv)
	c.rpc(`<copy-config><target><startup/></target><source><running/></source></copy-config>`).ok(t)
	if got := srv.Config(netconftest.Startup); got != runningCfg {
		t.Errorf("startup = %q", got)
	}
	c.rpc(`<copy-config><target><startup/></target><source><url>file:///x.xml</url></source></copy-config>`).
		err(t, "operation-not-supported")
	c.rpc(`<copy-config><target><nope/></target><source><running/></source></copy-config>`).
		err(t, "invalid-value")
	c.rpc(`<copy-config><source><running/></source></copy-config>`).err(t, "missing-element")
}

func TestCopyConfigRunningToCandidateClearsDirty(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	a, b := open(t, srv), open(t, srv)

	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
	a.rpc(`<lock><target><candidate/></target></lock>`).err(t, "lock-denied")

	// Copying running to candidate clears dirty state like discard-changes.
	a.rpc(`<copy-config><target><candidate/></target><source><running/></source></copy-config>`).ok(t)
	if got := srv.Config(netconftest.Candidate); got != runningCfg {
		t.Fatalf("candidate after copy-config running->candidate = %q, want %q", got, runningCfg)
	}
	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)

	// Foreign candidate lock still blocks copy-config from running to candidate.
	b.rpc(`<copy-config><target><candidate/></target><source><running/></source></copy-config>`).err(t, "in-use")

	// Invalid non-empty <running> source is still rejected.
	a.rpc(`<copy-config><target><candidate/></target><source><running><extra/></running></source></copy-config>`).err(t, "invalid-value")

	// Unlock and verify clean candidate still tracks subsequent running updates.
	a.rpc(`<unlock><target><candidate/></target></unlock>`).ok(t)
	srv.SetConfig(netconftest.Running, otherCfg)
	if got := srv.Config(netconftest.Candidate); got != otherCfg {
		t.Fatalf("clean candidate did not track running update: got %q, want %q", got, otherCfg)
	}
}

func TestXMLDeclarationTargetCaseRejected(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	for _, decl := range []string{
		`<?XML version="1.0" encoding="UTF-8"?>`,
		`<?Xml version="1.0"?>`,
	} {
		c.send(decl + `<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		parseReply(t, c.recv()).err(t, "malformed-message")
	}
	if n := len(srv.RPCs()); n != 0 {
		t.Fatalf("recorded %d invalid RPCs with non-lowercase XML declaration", n)
	}

	h := dial(t, srv)
	_ = h.recv() // server hello
	h.send(`<?XML version="1.0"?><hello xmlns="` + baseNS + `"><capabilities><capability>` + netconftest.CapBase11 + `</capability></capabilities></hello>`)
	h.expectClosed()
}

func TestDeleteConfig(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Startup, runningCfg)
	c := open(t, srv)
	c.rpc(`<delete-config><target><running/></target></delete-config>`).err(t, "operation-not-supported")
	c.rpc(`<delete-config><target><startup/></target></delete-config>`).ok(t)
	if got := srv.Config(netconftest.Startup); got != "" {
		t.Errorf("startup after delete-config = %q", got)
	}
}

func TestEditConfigChecksTargetOnly(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := open(t, srv)
	c.rpc(`<edit-config><target><running/></target><config>` + otherCfg + `</config></edit-config>`).ok(t)
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Errorf("built-in edit-config changed running to %q", got)
	}
	c.rpc(`<edit-config><target><startup/></target><config/></edit-config>`).err(t, "invalid-value")
	c.rpc(`<edit-config><target><running/></target></edit-config>`).err(t, "missing-element")

	rpcs := srv.RPCs()
	last := rpcs[len(rpcs)-3]
	if last.Operation != "edit-config" || last.Namespace != baseNS || !strings.Contains(string(last.Body), otherCfg) {
		t.Errorf("recorded RPC = %+v", last)
	}
}

func TestCapabilitiesGateDatastoresAndOperations(t *testing.T) {
	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = []string{netconftest.CapBase11}
	srv.Start()
	defer srv.Close()

	c := open(t, srv)
	c.rpc(`<get-config><source><candidate/></source></get-config>`).err(t, "invalid-value")
	c.rpc(`<get-config><source><startup/></source></get-config>`).err(t, "invalid-value")
	c.rpc(`<edit-config><target><running/></target><config/></edit-config>`).err(t, "invalid-value")
	c.rpc(`<commit/>`).err(t, "operation-not-supported")
	c.rpc(`<validate><source><running/></source></validate>`).err(t, "operation-not-supported")
	c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/>`).
		err(t, "operation-not-supported")
}

func TestCapabilityParametersAreIgnored(t *testing.T) {
	start := func(t *testing.T, caps ...string) *client {
		srv := netconftest.NewUnstartedServer(t)
		srv.Capabilities = append([]string{netconftest.CapBase11}, caps...)
		srv.Start()
		return open(t, srv)
	}
	t.Run("parameterized", func(t *testing.T) {
		caps := netconftest.DefaultCapabilities()[2:]
		for i := range caps {
			caps[i] += "?x=1"
		}
		c := start(t, caps...)
		for _, ds := range []string{"running", "candidate", "startup"} {
			c.rpc(`<copy-config><target><` + ds + `/></target><source><config/></source></copy-config>`).ok(t)
		}
		c.rpc(`<validate><source><candidate/></source></validate>`).ok(t)
		c.rpc(`<commit><confirmed/><persist>p</persist></commit>`).ok(t)
		c.rpc(`<cancel-commit><persist-id>p</persist-id></cancel-commit>`).ok(t)
		c.rpc(subscribe).ok(t)
		c.rpc(`<get/>`).data(t) // needs :interleave
	})
	t.Run("interleave", func(t *testing.T) {
		c := start(t, netconftest.CapNotification, netconftest.CapInterleave+"?x=1")
		c.rpc(subscribe).ok(t)
		c.rpc(`<get/>`).data(t)
	})
	t.Run("confirmed_commit_1_0", func(t *testing.T) {
		c := start(t, netconftest.CapCandidate, netconftest.CapConfirmedCommit10+"?x=1")
		c.rpc(`<commit><confirmed/></commit>`).ok(t)
	})
	t.Run("validate_1_0", func(t *testing.T) {
		c := start(t, "urn:ietf:params:netconf:capability:validate:1.0")
		c.rpc(`<validate><source><running/></source></validate>`).ok(t)
	})
	t.Run("longer_uri_is_another_capability", func(t *testing.T) {
		c := start(t, netconftest.CapValidate+"1")
		c.rpc(`<validate><source><running/></source></validate>`).err(t, "operation-not-supported")
	})
}

func TestStartPanicsWithoutBaseCapability(t *testing.T) {
	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = []string{netconftest.CapCandidate}
	defer func() {
		if recover() == nil {
			t.Fatal("Start did not panic")
		}
	}()
	srv.Start()
}

func TestLocks(t *testing.T) {
	srv := netconftest.NewServer(t)
	a := open(t, srv)
	b := open(t, srv)
	aID := a.serverHello.SessionID

	a.rpc(`<lock><target><running/></target></lock>`).ok(t)

	e := b.rpc(`<lock><target><running/></target></lock>`).err(t, "lock-denied")
	if !strings.Contains(e.Info.Inner, "<session-id>"+aID+"</session-id>") {
		t.Errorf("lock-denied error-info = %q, want holder %s", e.Info.Inner, aID)
	}
	b.rpc(`<edit-config><target><running/></target><config/></edit-config>`).err(t, "in-use")
	b.rpc(`<unlock><target><running/></target></unlock>`).err(t, "operation-failed")
	a.rpc(`<lock><target><running/></target></lock>`).err(t, "lock-denied")
	a.rpc(`<edit-config><target><running/></target><config/></edit-config>`).ok(t)

	a.rpc(`<close-session/>`).ok(t)
	a.expectClosed()
	waitFor(t, func() bool {
		r := b.rpc(`<lock><target><running/></target></lock>`)
		return r.OK != nil
	})
}

func TestCandidateLockRules(t *testing.T) {
	srv := netconftest.NewServer(t)
	a := open(t, srv)
	b := open(t, srv)

	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
	b.rpc(`<discard-changes/>`).err(t, "in-use")
	b.rpc(`<commit/>`).err(t, "in-use")
	if got := srv.Config(netconftest.Running); got != "" {
		t.Errorf("another session committed the locked candidate: running = %q", got)
	}
	a.rpc(`<unlock><target><candidate/></target></unlock>`).ok(t)

	srv.SetConfig(netconftest.Candidate, otherCfg)
	e := a.rpc(`<lock><target><candidate/></target></lock>`).err(t, "lock-denied")
	if e.Info.Inner != "<session-id>0</session-id>" {
		t.Errorf("modified-candidate lock-denied info = %q", e.Info.Inner)
	}
	if e.Message != "candidate has uncommitted changes" {
		t.Errorf("modified-candidate lock-denied message = %q", e.Message)
	}
	a.rpc(`<discard-changes/>`).ok(t)
	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
}

func TestReleasingCandidateLockDiscardsChanges(t *testing.T) {
	for _, release := range []string{"unlock", "close-session", "kill-session"} {
		t.Run(release, func(t *testing.T) {
			srv := netconftest.NewServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			a, b := open(t, srv), open(t, srv)
			a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
			a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
			switch release {
			case "unlock":
				a.rpc(`<unlock><target><candidate/></target></unlock>`).ok(t)
			case "close-session":
				a.rpc(`<close-session/>`).ok(t)
				a.expectClosed()
			case "kill-session":
				b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
				a.expectClosed()
			}
			waitFor(t, func() bool { return srv.Config(netconftest.Candidate) == runningCfg })
			b.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
		})
	}
}

func TestCopyConfigKeepsInScopeNamespaces(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config><target><running/></target><source><config xmlns:m="urn:model"><m:system><m:name>r1</m:name></m:system></config></source></copy-config>`).ok(t)
	got := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)
	want := `<m:system xmlns="` + baseNS + `" xmlns:m="urn:model"><m:name>r1</m:name></m:system>`
	if got != want {
		t.Errorf("get-config = %s, want %s", got, want)
	}

	c.send(`<nc:rpc xmlns:nc="` + baseNS + `" xmlns:if="urn:if" message-id="2"><nc:copy-config><nc:target><nc:startup/></nc:target>` +
		`<nc:source><nc:config><if:interfaces/></nc:config></nc:source></nc:copy-config></nc:rpc>`)
	parseReply(t, c.recv()).ok(t)
	if got, want := srv.Config(netconftest.Startup), `<if:interfaces xmlns="" xmlns:if="urn:if" xmlns:nc="`+baseNS+`"/>`; got != want {
		t.Errorf("startup = %s, want %s", got, want)
	}
}

func TestKillSessionAbortsPendingWork(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	entered := make(chan struct{})
	srv.SetOnRPC(func(r *netconftest.Request) {
		if r.Operation == "commit" {
			r.Delay = time.Hour
			close(entered)
		}
	})
	a := open(t, srv)
	b := open(t, srv)

	a.send(`<rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc>`)
	<-entered
	b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
	a.expectClosed()
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Errorf("killed session's commit ran: running = %q", got)
	}
	if ops := srv.RPCs(); len(ops) != 1 || ops[0].Operation != "kill-session" {
		t.Errorf("RPCs() = %+v, want only kill-session", ops)
	}
}

func TestWaitForRPCReturnsAfterStateApplied(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetOnRPC(func(r *netconftest.Request) {
		if r.Operation == "edit-config" {
			srv.SetConfig(netconftest.Running, otherCfg)
			r.ReplyOK()
		}
	})
	c := open(t, srv)
	for i := range 50 {
		c.send(`<rpc xmlns="` + baseNS + `" message-id="e` + strconv.Itoa(i) + `"><edit-config><target><running/></target><config/></edit-config></rpc>`)
		if _, err := srv.WaitForRPC(t.Context(), func(r netconftest.RPC) bool { return r.MessageID == "e"+strconv.Itoa(i) }); err != nil {
			t.Fatal(err)
		}
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("Config after WaitForRPC = %q", got)
		}
		srv.SetConfig(netconftest.Running, "")
		c.recv()
	}

	c.send(`<rpc xmlns="` + baseNS + `" message-id="s"><create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/></rpc>`)
	if _, err := srv.WaitForRPC(t.Context(), func(r netconftest.RPC) bool { return r.MessageID == "s" }); err != nil {
		t.Fatal(err)
	}
	if n := srv.Notify(`<x xmlns="urn:example"/>`); n != 1 {
		t.Fatalf("Notify right after WaitForRPC(create-subscription) reached %d sessions", n)
	}
}

func TestNotificationNeverPrecedesSubscriptionReply(t *testing.T) {
	for range 20 {
		srv := netconftest.NewServer(t)
		c := open(t, srv)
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
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/></rpc>`)
		first := c.recv()
		close(stop)
		wg.Wait()
		if !strings.HasPrefix(first, "<rpc-reply") {
			t.Fatalf("first message after create-subscription = %s", first)
		}
		srv.Close()
	}
}

func TestServerLiteral(t *testing.T) {
	srv := &netconftest.Server{}
	srv.Start()
	defer srv.Close()
	c := open(t, srv)
	c.rpc(`<get/>`).data(t)
	if _, err := srv.WaitForRPC(t.Context(), func(r netconftest.RPC) bool { return r.Operation == "get" }); err != nil {
		t.Fatal(err)
	}
}

func TestKillSessionReleasesLocks(t *testing.T) {
	srv := netconftest.NewServer(t)
	a := open(t, srv)
	b := open(t, srv)
	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)

	b.rpc(`<kill-session><session-id>`+b.serverHello.SessionID+`</session-id></kill-session>`).err(t, "invalid-value")
	b.rpc(`<kill-session><session-id>99</session-id></kill-session>`).err(t, "invalid-value")
	b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
	b.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	a.expectClosed()
}

func TestNotifications(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	open(t, srv)

	if n := srv.Notify(`<x/>`); n != 0 {
		t.Fatalf("Notify before subscription reached %d sessions", n)
	}
	sub := `<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/>`
	c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><startTime>2020-01-01T00:00:00Z</startTime></create-subscription>`).
		err(t, "operation-failed")
	c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stopTime>2020-01-01T00:00:00Z</stopTime></create-subscription>`).
		err(t, "missing-element")
	c.rpc(sub).ok(t)
	c.rpc(sub).err(t, "operation-failed")
	c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stream>other</stream></create-subscription>`).
		err(t, "invalid-value")

	if n := srv.Notify(`<link-up xmlns="urn:example"><if>eth0</if></link-up>`); n != 1 {
		t.Fatalf("Notify reached %d sessions, want 1", n)
	}
	msg := c.recv()
	if !strings.HasPrefix(msg, `<notification xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><eventTime>`) ||
		!strings.HasSuffix(msg, `<link-up xmlns="urn:example"><if>eth0</if></link-up></notification>`) {
		t.Errorf("notification = %s", msg)
	}

	// Interleave: RPCs still work on a subscribed session.
	c.rpc(`<get/>`).data(t)
}

func TestRPCHandler(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetOnRPC(func(r *netconftest.Request) {
		switch r.Operation {
		case "get-config":
			if strings.Contains(string(r.Body), "<candidate/>") {
				r.ReplyData(otherCfg)
			}
		case "edit-config":
			srv.SetConfig(netconftest.Running, otherCfg)
			r.ReplyOK()
		case "lock":
			r.ReplyError(netconftest.RPCError{
				Type:    netconftest.ErrorTypeApplication,
				Tag:     netconftest.ErrorTagResourceDenied,
				AppTag:  "busy",
				Path:    "/a/b",
				Message: "try <later> & again",
				Info:    `<retry-after xmlns="urn:example">5</retry-after>`,
			})
		case "get-software":
			r.Reply(`<software xmlns="urn:example">1.2.3</software>`)
		}
	})
	c := open(t, srv)

	if got := c.rpc(`<get-config><source><running/></source></get-config>`).data(t); got != runningCfg {
		t.Errorf("fallthrough get-config = %q", got)
	}
	if got := c.rpc(`<get-config><source><candidate/></source></get-config>`).data(t); got != otherCfg {
		t.Errorf("handled get-config = %q", got)
	}
	c.rpc(`<edit-config><target><running/></target><config/></edit-config>`).ok(t)
	if got := srv.Config(netconftest.Running); got != otherCfg {
		t.Errorf("running = %q", got)
	}

	e := c.rpc(`<lock><target><running/></target></lock>`).err(t, "resource-denied")
	want := rpcErrorDoc{Type: "application", Tag: "resource-denied", Severity: "error", AppTag: "busy", Path: "/a/b", Message: "try <later> & again"}
	gotNoInfo := e
	gotNoInfo.Info.Inner = ""
	if gotNoInfo != want || e.Info.Inner != `<retry-after xmlns="urn:example">5</retry-after>` {
		t.Errorf("rpc-error = %+v", e)
	}

	r := c.rpc(`<get-software xmlns="urn:example"/>`)
	if !strings.Contains(r.raw, `<software xmlns="urn:example">1.2.3</software>`) {
		t.Errorf("custom reply = %s", r.raw)
	}
}

func TestRPCHandlerFaults(t *testing.T) {
	t.Run("Disconnect", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		srv.SetOnRPC(func(r *netconftest.Request) { r.Disconnect() })
		c := open(t, srv)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		c.expectClosed()
	})
	t.Run("SendRaw", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		srv.SetOnRPC(func(r *netconftest.Request) { r.SendRaw([]byte("\n#999\nshort")) })
		c := open(t, srv)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		got, err := io.ReadAll(c.r)
		if err != nil || string(got) != "\n#999\nshort" {
			t.Fatalf("raw bytes = %q, %v", got, err)
		}
	})
	t.Run("Delay", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		srv.SetOnRPC(func(r *netconftest.Request) { r.Delay = 50 * time.Millisecond })
		c := open(t, srv)
		start := time.Now()
		c.rpc(`<get/>`).data(t)
		if d := time.Since(start); d < 50*time.Millisecond {
			t.Errorf("reply after %v, want >= 50ms", d)
		}
	})
	t.Run("CloseInterruptsDelay", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		entered := make(chan struct{})
		srv.SetOnRPC(func(r *netconftest.Request) {
			r.Delay = time.Hour
			close(entered)
		})
		c := open(t, srv)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		<-entered
		done := make(chan struct{})
		go func() { srv.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close blocked on a delayed reply")
		}
	})
}

// recordingTB captures Errorf so a test can assert that the server reports a
// handler panic instead of crashing.
type recordingTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

func TestHandlerPanicIsReported(t *testing.T) {
	rec := &recordingTB{TB: t}
	srv := netconftest.NewServer(rec)
	srv.SetOnRPC(func(*netconftest.Request) { panic("boom") })
	c := open(t, srv)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	c.expectClosed()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "panic in RPC handler") {
		t.Errorf("reported errors = %q", rec.errors)
	}
}

func TestPasswordAuthentication(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetUser("alice", "s3cret")

	if _, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("alice", "wrong")); err == nil {
		t.Fatal("wrong password accepted")
	}
	c := dialConfig(t, srv, srv.ClientConfig("alice", "s3cret"))
	c.hello(bothBases...)
	c.rpc(`<get/>`).data(t)
	if got := srv.Sessions()[0].User; got != "alice" {
		t.Errorf("session user = %q", got)
	}

	other := &ssh.ClientConfig{User: "bob", HostKeyCallback: ssh.InsecureIgnoreHostKey()}
	if _, err := ssh.Dial("tcp", srv.Addr, other); err == nil {
		t.Fatal("unauthenticated client accepted while users are registered")
	}
}

func TestWaitForRPC(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	go func() {
		time.Sleep(10 * time.Millisecond)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="9"><commit/></rpc>`)
	}()
	r, err := srv.WaitForRPC(t.Context(), func(r netconftest.RPC) bool { return r.Operation == "commit" })
	if err != nil {
		t.Fatal(err)
	}
	if r.MessageID != "9" || r.SessionID != 1 || r.Seq != 1 || !strings.Contains(string(r.Message), `message-id="9"`) {
		t.Errorf("RPC = %+v", r)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := srv.WaitForRPC(ctx, func(netconftest.RPC) bool { return false }); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("WaitForRPC after deadline = %v", err)
	}
	srv.Close()
	if _, err := srv.WaitForRPC(t.Context(), func(netconftest.RPC) bool { return false }); !errors.Is(err, net.ErrClosed) {
		t.Errorf("WaitForRPC after Close = %v", err)
	}
}

func TestNonNetconfRequestsRefused(t *testing.T) {
	srv := netconftest.NewServer(t)
	conn, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sess, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Error("sftp subsystem accepted")
	}
	if _, _, err := conn.OpenChannel("direct-tcpip", nil); err == nil {
		t.Error("direct-tcpip channel accepted")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestElementNamesFollowEncodingXML(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	c.rpc(`<copy-config><target><running/></target><source><config><élan/></config></source></copy-config>`).ok(t)
	c.send("<rpc xmlns=\"" + baseNS + "\" message-id=\"fifth\"><get><filter><a\u200c/></filter></get></rpc>")
	parseReply(t, c.recv()).err(t, "malformed-message")
}

func TestBadElementQNameNamespaces(t *testing.T) {
	const xmlNS = "http://www.w3.org/XML/1998/namespace"
	const notifNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	for _, tc := range []struct {
		name, op, tag string
		want          xml.Name
	}{
		{"second_operation_no_namespace", `<get/><outside xmlns=""/>`, "unknown-element", xml.Name{Local: "outside"}},
		{"second_operation_xml_namespace", `<get/><xml:outside/>`, "unknown-element", xml.Name{Space: xmlNS, Local: "outside"}},
		{"missing_notification_parameter", `<create-subscription xmlns="` + notifNS + `"><stopTime>2025-01-01T00:00:00Z</stopTime></create-subscription>`, "missing-element", xml.Name{Space: notifNS, Local: "startTime"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewServer(t)
			c := open(t, srv)
			r := c.rpc(tc.op)
			r.err(t, tc.tag)
			if tc.want.Space == xmlNS {
				if !strings.Contains(r.raw, "xml:outside</") || strings.Contains(r.raw, `xmlns:x="`+xmlNS+`"`) {
					t.Errorf("reserved XML namespace requires the implicit xml prefix, reply = %s", r.raw)
				}
				return
			}
			if got := badElementQName(t, r.raw); got != tc.want {
				t.Errorf("bad-element expanded QName = %v, want %v, reply = %s", got, tc.want, r.raw)
			}
		})
	}
}

func TestReplyEchoesRawAttributes(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	const attrs = ` xmlns:nc="` + baseNS + `" nc:message-id="qualified" other='a>b' message-id='a&quot;b&amp;lt;'`
	c.send(`<nc:rpc` + attrs + `><nc:get/></nc:rpc>`)
	raw := c.recv()
	parseReply(t, raw).data(t)
	if !strings.HasPrefix(raw, `<nc:rpc-reply`+attrs+`>`) {
		t.Errorf("attributes changed in reply: %q", raw)
	}
	if got, want := srv.RPCs()[0].MessageID, `a"b&lt;`; got != want {
		t.Errorf("MessageID = %q, want %q", got, want)
	}
}

func TestProtocolErrorDetails(t *testing.T) {
	t.Run("missing_operation_error_info", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		c := open(t, srv)
		got := c.rpc("").err(t, "missing-element")
		if got.Type != "protocol" || got.Info.Inner != "<bad-element>rpc</bad-element>" {
			t.Errorf("unexpected rpc-error: %+v", got)
		}
		c.rpc(`<get/>`).data(t)
	})
	t.Run("support_before_unknown", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer(t)
		srv.Capabilities = []string{netconftest.CapBase11}
		srv.Start()
		c := open(t, srv)
		c.rpc(`<commit><bogus/></commit>`).err(t, "operation-not-supported")
	})
}

func TestHelloRejectsRepeatedCapabilities(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := dial(t, srv)
	c.recv()
	caps := `<capabilities><capability>` + netconftest.CapBase10 + `</capability></capabilities>`
	c.send(`<hello xmlns="` + baseNS + `">` + caps + caps + `</hello>`)
	if err := c.sendErr(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("send: %v", err)
	}
	raw, err := c.recvErr()
	if !errors.Is(err, io.EOF) || len(srv.Sessions()) != 0 {
		t.Errorf("reply = %q, err = %v, sessions = %+v; want EOF and no session for invalid hello", raw, err, srv.Sessions())
	}
}

func TestUnknownElementIdentifiesExpandedName(t *testing.T) {
	srv := netconftest.NewServer(t)
	c := open(t, srv)
	got := c.rpc(`<get/><ext:bogus xmlns:ext="urn:example:extra"/>`)
	got.err(t, "unknown-element")
	name := badElementQName(t, got.raw)
	if name.Space != "urn:example:extra" || name.Local != "bogus" {
		t.Errorf("bad-element QName = %v; want {urn:example:extra}bogus: %s", name, got.raw)
	}
}

func badElementQName(t *testing.T, raw string) xml.Name {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(raw))
	var scopes []map[string]string
	for {
		token, err := d.Token()
		if err != nil {
			t.Fatalf("missing bad-element: %v", err)
		}
		switch ele := token.(type) {
		case xml.StartElement:
			local := map[string]string{}
			for _, a := range ele.Attr {
				if a.Name.Space == "xmlns" {
					local[a.Name.Local] = a.Value
				}
				if a.Name.Space == "" && a.Name.Local == "xmlns" {
					local[""] = a.Value
				}
			}
			scopes = append(scopes, local)
			if ele.Name.Local != "bad-element" || ele.Name.Space != baseNS {
				continue
			}
			var value string
			if err := d.DecodeElement(&value, &ele); err != nil {
				t.Fatal(err)
			}
			name := strings.TrimSpace(value)
			prefix, uri := "", ""
			if p, n, ok := strings.Cut(name, ":"); ok {
				prefix, name = p, n
			}
			for i := len(scopes) - 1; i >= 0; i-- {
				if v, ok := scopes[i][prefix]; ok {
					uri = v
					break
				}
			}
			return xml.Name{Space: uri, Local: name}
		case xml.EndElement:
			scopes = scopes[:len(scopes)-1]
		}
	}
}

func TestConfirmedCommitCapabilities(t *testing.T) {
	t.Run("without_confirmed_commit_capability", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer(t)
		srv.Capabilities = []string{netconftest.CapBase11, netconftest.CapCandidate}
		srv.Start()

		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)
		c := open(t, srv)

		c.rpc(`<commit><confirmed/></commit>`).err(t, "operation-not-supported")
		c.rpc(`<commit><confirmed/><confirm-timeout>30</confirm-timeout></commit>`).err(t, "operation-not-supported")
		c.rpc(`<commit><confirmed/><persist>p1</persist></commit>`).err(t, "operation-not-supported")
		c.rpc(`<commit><persist-id>p1</persist-id></commit>`).err(t, "operation-not-supported")
		c.rpc(`<cancel-commit/>`).err(t, "operation-not-supported")
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("running changed on unsupported confirmed commit: %q", got)
		}

		c.rpc(`<commit/>`).ok(t)
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("plain commit running = %q, want %q", got, otherCfg)
		}
	})

	t.Run("confirmed_commit_1_0_only", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer(t)
		srv.Capabilities = []string{
			netconftest.CapBase11,
			netconftest.CapCandidate,
			netconftest.CapConfirmedCommit10,
		}
		srv.Start()

		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)
		c := open(t, srv)

		c.rpc(`<commit><confirmed/><persist>p1</persist></commit>`).err(t, "operation-not-supported")
		c.rpc(`<commit><persist-id>p1</persist-id></commit>`).err(t, "operation-not-supported")
		c.rpc(`<cancel-commit/>`).err(t, "operation-not-supported")
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("running changed after rejected 1.1 parameters: %q", got)
		}

		c.rpc(`<commit><confirmed/><confirm-timeout>120</confirm-timeout></commit>`).ok(t)
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("confirmed commit 1.0 running = %q, want %q", got, otherCfg)
		}
		c.rpc(`<commit/>`).ok(t)
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("confirming commit 1.0 running = %q, want %q", got, otherCfg)
		}
	})

	t.Run("without_candidate_capability", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer(t)
		srv.Capabilities = []string{netconftest.CapBase11, netconftest.CapConfirmedCommit}
		srv.Start()

		c := open(t, srv)
		c.rpc(`<commit><confirmed/></commit>`).err(t, "operation-not-supported")
		c.rpc(`<cancel-commit/>`).err(t, "operation-not-supported")
	})
}

func TestConfirmedCommitParameterValidation(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	c := open(t, srv)

	for _, tc := range []struct {
		name string
		op   string
		tag  string
	}{
		{"non_empty_confirmed", `<commit><confirmed>true</confirmed></commit>`, "invalid-value"},
		{"timeout_without_confirmed", `<commit><confirm-timeout>60</confirm-timeout></commit>`, "invalid-value"},
		{"timeout_zero", `<commit><confirmed/><confirm-timeout>0</confirm-timeout></commit>`, "invalid-value"},
		{"timeout_negative", `<commit><confirmed/><confirm-timeout>-5</confirm-timeout></commit>`, "invalid-value"},
		{"timeout_bare_plus", `<commit><confirmed/><confirm-timeout>+</confirm-timeout></commit>`, "invalid-value"},
		{"timeout_overflow_uint32", `<commit><confirmed/><confirm-timeout>4294967296</confirm-timeout></commit>`, "invalid-value"},
		{"persist_without_confirmed", `<commit><persist>tok</persist></commit>`, "invalid-value"},
		{"persist_whitespace_only", `<commit><confirmed/><persist>   </persist></commit>`, "invalid-value"},
		{"persist_id_whitespace_only", `<commit><persist-id>  </persist-id></commit>`, "invalid-value"},
		{"persist_id_without_active_confirmed", `<commit><persist-id>tok</persist-id></commit>`, "invalid-value"},
		{"duplicate_confirmed", `<commit><confirmed/><confirmed/></commit>`, "unknown-element"},
		{"duplicate_timeout", `<commit><confirmed/><confirm-timeout>10</confirm-timeout><confirm-timeout>20</confirm-timeout></commit>`, "unknown-element"},
		{"duplicate_persist", `<commit><confirmed/><persist>a</persist><persist>b</persist></commit>`, "unknown-element"},
		{"duplicate_persist_id", `<commit><persist-id>a</persist-id><persist-id>b</persist-id></commit>`, "unknown-element"},
		{"cancel_when_inactive", `<cancel-commit/>`, "operation-failed"},
		{"cancel_persist_id_when_inactive", `<cancel-commit><persist-id>tok</persist-id></cancel-commit>`, "invalid-value"},
		{"cancel_empty_persist_id", `<cancel-commit><persist-id> </persist-id></cancel-commit>`, "invalid-value"},
		{"cancel_duplicate_persist_id", `<cancel-commit><persist-id>a</persist-id><persist-id>b</persist-id></cancel-commit>`, "unknown-element"},
		{"cancel_unexpected_confirmed", `<cancel-commit><confirmed/></cancel-commit>`, "unknown-element"},
		{"cancel_unexpected_timeout", `<cancel-commit><confirm-timeout>10</confirm-timeout></cancel-commit>`, "unknown-element"},
		{"cancel_unexpected_persist", `<cancel-commit><persist>a</persist></cancel-commit>`, "unknown-element"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.rpc(tc.op).err(t, tc.tag)
			if got := srv.Config(netconftest.Running); got != runningCfg {
				t.Fatalf("invalid %s mutated running to %q", tc.name, got)
			}
		})
	}

	// xs:unsignedInt collapses surrounding XML whitespace and allows '+'.
	c.rpc(`<commit><confirmed/><confirm-timeout> +120 </confirm-timeout></commit>`).ok(t)
	if got := srv.Config(netconftest.Running); got != otherCfg {
		t.Fatalf("valid confirmed commit running = %q, want %q", got, otherCfg)
	}
	c.rpc(`<cancel-commit/>`).ok(t)
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Fatalf("running after cancel-commit = %q, want %q", got, runningCfg)
	}
}

func TestConfirmedCommitCancelAndLocks(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	a := open(t, srv)
	b := open(t, srv)
	aID := a.serverHello.SessionID

	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
	a.rpc(`<commit><confirmed/></commit>`).ok(t)
	if got := srv.Config(netconftest.Running); got != otherCfg {
		t.Fatalf("running after confirmed commit = %q, want %q", got, otherCfg)
	}

	// Non-persistent confirmed commit rejects commits and cancels from other sessions.
	e := b.rpc(`<commit/>`).err(t, "in-use")
	if !strings.Contains(e.Info.Inner, "<session-id>"+aID+"</session-id>") {
		t.Errorf("foreign commit error-info = %q, want session %s", e.Info.Inner, aID)
	}
	b.rpc(`<commit><persist-id>x</persist-id></commit>`).err(t, "invalid-value")
	e = b.rpc(`<cancel-commit/>`).err(t, "in-use")
	if !strings.Contains(e.Info.Inner, "<session-id>"+aID+"</session-id>") {
		t.Errorf("foreign cancel-commit error-info = %q, want session %s", e.Info.Inner, aID)
	}
	b.rpc(`<cancel-commit><persist-id>x</persist-id></cancel-commit>`).err(t, "invalid-value")

	a.rpc(`<cancel-commit/>`).ok(t)
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Fatalf("running after owner cancel-commit = %q, want %q", got, runningCfg)
	}
	if got := srv.Config(netconftest.Candidate); got != runningCfg {
		t.Fatalf("candidate after cancel-commit = %q, want %q", got, runningCfg)
	}
	a.rpc(`<cancel-commit/>`).err(t, "operation-failed")

	// Foreign locks on running or candidate block persistent confirm/cancel.
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
	a.rpc(`<commit><confirmed/><persist>p-lock</persist></commit>`).ok(t)
	a.rpc(`<lock><target><running/></target></lock>`).ok(t)

	b.rpc(`<cancel-commit><persist-id>p-lock</persist-id></cancel-commit>`).err(t, "in-use")
	b.rpc(`<commit><persist-id>p-lock</persist-id></commit>`).err(t, "in-use")
	if got := srv.Config(netconftest.Running); got != otherCfg {
		t.Fatalf("foreign cancel-commit bypassed running lock: %q", got)
	}

	a.rpc(`<unlock><target><running/></target></unlock>`).ok(t)
	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	b.rpc(`<cancel-commit><persist-id>p-lock</persist-id></cancel-commit>`).err(t, "in-use")
	a.rpc(`<unlock><target><candidate/></target></unlock>`).ok(t)

	b.rpc(`<cancel-commit><persist-id>p-lock</persist-id></cancel-commit>`).ok(t)
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Fatalf("running after unlocked persistent cancel-commit = %q, want %q", got, runningCfg)
	}

	// RFC 6241 §8.4.4.1: cancel-commit reverts running without discarding
	// uncommitted edits staged in a locked candidate by the canceling session.
	const stagedCfg = `<system xmlns="urn:example:sys"><hostname>staged</hostname></system>`
	a.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
	a.rpc(`<commit><confirmed/></commit>`).ok(t)
	a.rpc(`<copy-config><target><candidate/></target><source><config>` + stagedCfg + `</config></source></copy-config>`).ok(t)
	a.rpc(`<cancel-commit/>`).ok(t)
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Fatalf("running after cancel-commit with locked candidate = %q, want %q", got, runningCfg)
	}
	if got := srv.Config(netconftest.Candidate); got != stagedCfg {
		t.Fatalf("cancel-commit discarded locked candidate edits: got %q, want %q", got, stagedCfg)
	}
	a.rpc(`<unlock><target><candidate/></target></unlock>`).ok(t)
	if got := srv.Config(netconftest.Candidate); got != runningCfg {
		t.Fatalf("candidate after unlock = %q, want %q", got, runningCfg)
	}
}

// RFC 6241 §7.5: running cannot be locked while another session has an ongoing
// confirmed commit. The issuing session may lock it.
func TestLockRunningDuringConfirmedCommit(t *testing.T) {
	const (
		lockRunning = `<lock><target><running/></target></lock>`
		unlock      = `<unlock><target><running/></target></unlock>`
	)
	denied := func(t *testing.T, c *client, owner string) {
		t.Helper()
		e := c.rpc(lockRunning).err(t, "lock-denied")
		if want := "<session-id>" + owner + "</session-id>"; e.Info.Inner != want {
			t.Errorf("lock-denied info = %q, want %q", e.Info.Inner, want)
		}
	}

	t.Run("ephemeral", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		a, b := open(t, srv), open(t, srv)
		a.rpc(`<commit><confirmed/></commit>`).ok(t)
		denied(t, b, a.serverHello.SessionID)
		b.rpc(`<lock><target><candidate/></target></lock>`).ok(t)
		b.rpc(`<unlock><target><candidate/></target></unlock>`).ok(t)
		a.rpc(lockRunning).ok(t)
		a.rpc(unlock).ok(t)
		// The rejected lock must not block the confirming commit.
		a.rpc(`<commit/>`).ok(t)
		b.rpc(lockRunning).ok(t)
	})

	t.Run("persistent", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		a, b := open(t, srv), open(t, srv)
		a.rpc(`<commit><confirmed/><persist>p</persist></commit>`).ok(t)
		denied(t, b, a.serverHello.SessionID)
		a.rpc(`<close-session/>`).ok(t)
		a.expectClosed()
		denied(t, b, "0")
		b.rpc(`<commit><persist-id>p</persist-id></commit>`).ok(t)
		b.rpc(lockRunning).ok(t)
	})
}

func TestConfirmedCommitFollowUpPersistTransitions(t *testing.T) {
	const thirdCfg = `<system xmlns="urn:example:sys"><hostname>r2</hostname></system>`

	t.Run("preserve_existing_persist", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		a := open(t, srv)
		a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
		a.rpc(`<commit><confirmed/><persist>p-keep</persist></commit>`).ok(t)
		a.rpc(`<close-session/>`).ok(t)
		a.expectClosed()

		// Follow-up from a second session with persist-id and no new <persist> preserves p-keep.
		b := open(t, srv)
		b.rpc(`<copy-config><target><candidate/></target><source><config>` + thirdCfg + `</config></source></copy-config>`).ok(t)
		b.rpc(`<commit><confirmed/><persist-id>p-keep</persist-id></commit>`).ok(t)
		b.rpc(`<close-session/>`).ok(t)
		b.expectClosed()

		waitFor(t, func() bool { return len(srv.Sessions()) == 2 })
		if got := srv.Config(netconftest.Running); got != thirdCfg {
			t.Fatalf("running after follow-up without new persist = %q, want %q", got, thirdCfg)
		}

		c := open(t, srv)
		c.rpc(`<cancel-commit><persist-id>p-keep</persist-id></cancel-commit>`).ok(t)
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("running after cancel-commit = %q, want pre-initial %q", got, runningCfg)
		}
	})

	t.Run("rotate_to_new_persist", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		a := open(t, srv)
		a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
		a.rpc(`<commit><confirmed/><persist>p-old</persist></commit>`).ok(t)
		a.rpc(`<close-session/>`).ok(t)
		a.expectClosed()

		b := open(t, srv)
		b.rpc(`<copy-config><target><candidate/></target><source><config>` + thirdCfg + `</config></source></copy-config>`).ok(t)
		b.rpc(`<commit><confirmed/><persist>p-new</persist><persist-id>p-old</persist-id></commit>`).ok(t)
		b.rpc(`<close-session/>`).ok(t)
		b.expectClosed()

		c := open(t, srv)
		c.rpc(`<commit><persist-id>p-old</persist-id></commit>`).err(t, "invalid-value")
		c.rpc(`<cancel-commit><persist-id>p-old</persist-id></cancel-commit>`).err(t, "invalid-value")
		c.rpc(`<commit><persist-id>p-new</persist-id></commit>`).ok(t)
		if got := srv.Config(netconftest.Running); got != thirdCfg {
			t.Fatalf("running after rotated persist confirm = %q, want %q", got, thirdCfg)
		}
	})

	t.Run("upgrade_ephemeral_to_persistent", func(t *testing.T) {
		srv := netconftest.NewServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		a := open(t, srv)
		a.rpc(`<copy-config><target><candidate/></target><source><config>` + otherCfg + `</config></source></copy-config>`).ok(t)
		a.rpc(`<commit><confirmed/></commit>`).ok(t)

		// Same session upgrades the ongoing ephemeral commit to persistent via follow-up <persist>.
		a.rpc(`<copy-config><target><candidate/></target><source><config>` + thirdCfg + `</config></source></copy-config>`).ok(t)
		a.rpc(`<commit><confirmed/><persist>p-up</persist></commit>`).ok(t)
		a.rpc(`<close-session/>`).ok(t)
		a.expectClosed()

		b := open(t, srv)
		if got := srv.Config(netconftest.Running); got != thirdCfg {
			t.Fatalf("upgraded persistent commit rolled back on owner close-session: %q", got)
		}
		b.rpc(`<cancel-commit><persist-id>p-up</persist-id></cancel-commit>`).ok(t)
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("running after canceling upgraded persistent commit = %q, want pre-initial %q", got, runningCfg)
		}
	})
}

func TestResetRPCsWakesWaitForRPCAndPreservesMonotonicSeq(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		a, b := dial(), dial()

		a.rpc(`<get/>`).data(t)
		a.rpc(`<lock><target><running/></target></lock>`).ok(t)
		if got := srv.RPCs(); len(got) != 2 || got[0].Seq != 1 || got[1].Seq != 2 {
			t.Fatalf("initial RPCs() = %+v, want 2 entries with Seq 1..2", got)
		}

		// Start WaitForRPC after scanning 2 existing non-matching RPCs (next == 2)
		// and wait until it durably blocks on waitChanLocked.
		resCh := make(chan netconftest.RPC, 1)
		errCh := make(chan error, 1)
		go func() {
			r, err := srv.WaitForRPC(t.Context(), func(r netconftest.RPC) bool {
				return r.Operation == "validate"
			})
			if err != nil {
				errCh <- err
				return
			}
			resCh <- r
		}()
		synctest.Wait()

		srv.ResetRPCs()
		synctest.Wait()
		if got := srv.RPCs(); len(got) != 0 {
			t.Fatalf("RPCs() after ResetRPCs() = %+v, want empty", got)
		}
		// ResetRPCs must leave datastores, Sessions(), and active locks intact.
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("Config(Running) after ResetRPCs() = %q, want %q", got, runningCfg)
		}
		if got := srv.Sessions(); len(got) != 2 {
			t.Fatalf("Sessions() after ResetRPCs() = %d, want 2", len(got))
		}
		b.rpc(`<lock><target><running/></target></lock>`).err(t, "lock-denied")

		a.rpc(`<validate><source><running/></source></validate>`).ok(t)
		synctest.Wait()
		select {
		case err := <-errCh:
			t.Fatalf("WaitForRPC failed across ResetRPCs: %v", err)
		case r := <-resCh:
			if r.Seq != 4 || r.Operation != "validate" {
				t.Fatalf("WaitForRPC returned %+v, want Seq=4 Operation=validate", r)
			}
		default:
			t.Fatal("WaitForRPC did not complete after matching post-reset RPC")
		}

		after := srv.RPCs()
		if len(after) != 2 || after[0].Seq != 3 || after[1].Seq != 4 {
			t.Fatalf("RPCs() after post-reset operations = %+v, want Seq 3..4", after)
		}
	})
}
