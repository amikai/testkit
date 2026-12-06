package netconftest

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"testing/synctest"
)

// Finding 1a: After Server.Close sets s.closed = true (before s.cancel runs),
// runHandler checks only se.ctx.Err() != nil and reports a late handler panic
// via reportError, even though abortWith sees !se.aliveLocked() and discards
// the RPC.
func TestCloseWindowDiscardsHandlerPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := &rpcLogCapture{TB: t}
		ctx, cancel := context.WithCancel(t.Context())
		inClose := make(chan struct{})
		allowCancel := make(chan struct{})
		closeDone := make(chan struct{})
		srv := &Server{
			t: logs, caps: []string{CapBase10}, live: make(map[uint32]*session),
			started: true, Listener: closeOnlyListener{},
			cancel: func() {
				close(inClose)
				<-allowCancel
				cancel()
			},
		}
		se := &session{srv: srv, id: 1, ctx: ctx, cancel: cancel}
		returned, interrupted := se.runHandler(func(*Request) {
			go func() {
				srv.Close()
				close(closeDone)
			}()
			<-inClose
			panic("late panic after Close set s.closed")
		}, &Request{})
		close(allowCancel)
		<-closeDone
		if !interrupted || returned || len(logs.messages) > 0 {
			t.Errorf("expected panic after s.closed=true to be discarded (interrupted=true, logs=[]), got returned=%v interrupted=%v logs=%v",
				returned, interrupted, logs.messages)
		}
	})
}

type captureChannel struct {
	endBetweenMessagesChannel
	readCount  int
	afterHello func(p []byte) (int, error)
	written    *bytes.Buffer
}

func (c *captureChannel) Read(p []byte) (int, error) {
	c.readCount++
	if c.readCount == 1 {
		return copy(p, `<hello xmlns="`+baseNS+`"><capabilities><capability>`+CapBase11+`</capability></capabilities></hello>`+eom), nil
	}
	if c.readCount == 2 {
		return c.afterHello(p)
	}
	return 0, io.EOF
}

func (c *captureChannel) Write(p []byte) (int, error) {
	return c.written.Write(p)
}

// Finding 1b: After Server.Close sets s.closed = true (before s.cancel runs),
// runSession checks only se.ctx.Err() != nil, so a buffered malformed message
// is parsed, logged, and answered with a malformed-message rpc-reply.
func TestCloseWindowDoesNotAnswerBufferedMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := &rpcLogCapture{TB: t}
		ctx, cancel := context.WithCancel(t.Context())
		inClose := make(chan struct{})
		allowCancel := make(chan struct{})
		closeDone := make(chan struct{})
		var written bytes.Buffer
		srv := &Server{
			t: logs, caps: []string{CapBase11}, live: make(map[uint32]*session),
			started: true, Listener: closeOnlyListener{},
			cancel: func() {
				close(inClose)
				<-allowCancel
				cancel()
			},
		}
		ch := &captureChannel{
			afterHello: func(p []byte) (int, error) {
				go func() {
					srv.Close()
					close(closeDone)
				}()
				<-inClose
				return copy(p, "\n#12\n<invalid-xml\n##\n"), nil
			},
			written: &written,
		}
		srv.runSession(ctx, cancel, ch, "test", "local")
		close(allowCancel)
		<-closeDone
		if len(logs.messages) > 0 || strings.Contains(written.String(), "malformed-message") {
			t.Errorf("closed server should not parse/log/reply to buffered malformed RPC: logs=%v written=%q",
				logs.messages, written.String())
		}
	})
}

// Finding 2: datastoreRef.check rejects valid XML comments and processing
// instructions inside empty datastore selector elements such as <running>.
func TestDatastoreSelectorMayHoldCommentsAndPIs(t *testing.T) {
	srv := &Server{caps: DefaultCapabilities(), locks: make(map[Datastore]uint32)}
	se := &session{srv: srv, id: 1}
	for _, tc := range []struct{ name, selector string }{
		{"comment", `<running><!-- comment --></running>`},
		{"processing instruction", `<running><?pi x?></running>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `<rpc xmlns="` + baseNS + `" message-id="1"><get-config><source>` + tc.selector + `</source></get-config></rpc>`
			p, err := parseRPC([]byte(raw))
			if err != nil {
				t.Fatalf("parseRPC: %v", err)
			}
			rep, _ := se.builtinLocked(p)
			if rep.kind != replyData {
				t.Errorf("valid %s inside <running> was rejected with %s", tc.name, rep.render(p.env))
			}
		})
	}
}

// Finding 3: edit-config checks p.params.URL != nil before validating target
// shape with Target.check("target"), unlike copy-config, delete-config, and
// validate.
func TestEditConfigTargetShapeCheckedBeforeURL(t *testing.T) {
	srv := &Server{caps: DefaultCapabilities(), locks: make(map[Datastore]uint32)}
	se := &session{srv: srv, id: 1}
	for _, tc := range []struct{ name, target string }{
		{"non-empty running", `<target><running>unexpected</running></target>`},
		{"two datastore selectors", `<target><running/><candidate/></target>`},
		{"mixed content in target", `<target>unexpected<running/></target>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `<rpc xmlns="` + baseNS + `" message-id="1"><edit-config>` + tc.target + `<url>file:///x</url></edit-config></rpc>`
			p, err := parseRPC([]byte(raw))
			if err != nil {
				t.Fatalf("parseRPC: %v", err)
			}
			rep, _ := se.builtinLocked(p)
			if len(rep.errors) != 1 || rep.errors[0].Tag != ErrorTagBadElement {
				t.Errorf("%s with <url>: got %s, want bad-element", tc.name, rep.render(p.env))
			}
		})
	}
}
