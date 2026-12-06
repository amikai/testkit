package netconftest

import (
	"bytes"
	"context"
	"io"
	"testing"
	"testing/synctest"
)

func TestClosedServerDoesNotLogFramingError(t *testing.T) {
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
				return copy(p, "\n#4\n<"), io.EOF
			},
			written: &written,
		}
		clean := srv.runSession(ctx, cancel, ch, "test", "local")
		close(allowCancel)
		<-closeDone
		if clean || len(logs.messages) != 0 {
			t.Errorf("framing error after Close: clean=%v, logs=%v; want aborted and no log", clean, logs.messages)
		}
	})
}

type logNotice struct {
	testing.TB
	logged chan struct{}
}

func (b logNotice) Logf(string, ...any) { close(b.logged) }

func TestParseErrorWaitingToWriteIsDiscardedOnTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logged := make(chan struct{})
		var written bytes.Buffer
		s := &Server{t: logNotice{TB: t, logged: logged}}
		ctx, cancel := context.WithCancel(t.Context())
		fr := newFramer(nil, &written)
		fr.chunked = true
		se := &session{srv: s, id: 1, ctx: ctx, cancel: cancel, fr: fr}
		se.wmu.Lock()
		done := make(chan sessionState, 1)
		go func() { done <- se.handleMessage([]byte(`<invalid-xml`)) }()
		<-logged
		s.mu.Lock()
		se.teardownLocked()
		s.mu.Unlock()
		se.wmu.Unlock()
		got := <-done
		if got != sessionAborted || written.Len() != 0 {
			t.Errorf("teardown before parse-error write: state=%v reply=%q; want aborted and no reply", got, written.String())
		}
	})
}

func TestClosedSessionDoesNotAdmitHandlerWithLiveContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &Server{closed: true}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		se := &session{srv: srv, ctx: ctx, cancel: cancel}
		started := make(chan struct{}, 1)
		se.runHandler(func(*Request) { started <- struct{}{} }, &Request{})
		synctest.Wait()
		select {
		case <-started:
			t.Error("handler ran with closed flag already set")
		default:
		}
	})
}

func TestClosedSessionSuppressesParseErrors(t *testing.T) {
	logs := &rpcLogCapture{TB: t}
	srv := &Server{t: logs, closed: true}
	var written bytes.Buffer
	fr := newFramer(nil, &written)
	fr.chunked = true
	se := &session{srv: srv, ctx: t.Context(), fr: fr}
	if state := se.handleMessage([]byte(`<invalid-xml`)); state != sessionAborted || len(logs.messages) > 0 || written.Len() > 0 {
		t.Errorf("parse-error dispatch on dead session: state=%v logs=%v reply=%q", state, logs.messages, written.String())
	}
}
