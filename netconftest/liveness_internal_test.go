package netconftest

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"golang.org/x/crypto/ssh"
)

// Emulate a context cancellation ordered immediately after the first Err
// lookup has observed a live context, before the caller uses that result.
type cancelAfterFirstErr struct {
	context.Context
	cancel func()
	once   sync.Once
}

func (c *cancelAfterFirstErr) Err() error {
	err := c.Context.Err()
	c.once.Do(c.cancel)
	return err
}

func TestHandlerDoesNotStartAfterSessionTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &Server{}
		ctx, cancel := context.WithCancel(t.Context())
		se := &session{srv: srv, cancel: cancel}
		se.ctx = &cancelAfterFirstErr{Context: ctx, cancel: func() {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			se.teardownLocked()
		}}
		started := make(chan error, 1)
		se.runHandler(func(*Request) { started <- ctx.Err() }, &Request{})
		synctest.Wait()
		select {
		case err := <-started:
			t.Errorf("handler started after teardown with context error %v", err)
		default:
		}
	})
}

// The callback runs when runSession reads the first post-hello message.
type endBetweenMessagesChannel struct {
	ssh.Channel
	readCount  int
	afterHello func(p []byte) (int, error)
}

func (c *endBetweenMessagesChannel) Read(p []byte) (int, error) {
	c.readCount++
	if c.readCount == 1 {
		return copy(p, `<hello xmlns="`+baseNS+`"><capabilities><capability>`+CapBase10+`</capability></capabilities></hello>`+eom), nil
	}
	return c.afterHello(p)
}

func (*endBetweenMessagesChannel) Write(p []byte) (int, error) { return len(p), nil }

type rpcLogCapture struct {
	testing.TB
	messages []string
}

func (c *rpcLogCapture) Logf(format string, args ...any) {
	c.messages = append(c.messages, fmt.Sprintf(format, args...))
}

func TestCancelWhileReadingEOFIsNotClean(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &Server{caps: []string{CapBase10}, live: make(map[uint32]*session)}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ch := &endBetweenMessagesChannel{afterHello: func(p []byte) (int, error) {
			cancel()
			return 0, io.EOF
		}}
		if clean := srv.runSession(ctx, cancel, ch, "test", "local"); clean {
			t.Error("canceled session reported clean EOF")
		}
	})
}

func TestCancelWhileReadingBufferedRPCStopsBeforeParsing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs := &rpcLogCapture{TB: t}
		srv := &Server{t: logs, caps: []string{CapBase10}, live: make(map[uint32]*session)}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ch := &endBetweenMessagesChannel{afterHello: func(p []byte) (int, error) {
			cancel()
			return copy(p, `<invalid-xml`+eom), nil
		}}
		srv.runSession(ctx, cancel, ch, "test", "local")
		if len(logs.messages) > 0 {
			t.Errorf("server parsed a post-cancellation RPC: %v", logs.messages)
		}
	})
}

func TestDeadSessionDoesNotAllocateSequence(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	srv := &Server{}
	se := &session{srv: srv, ctx: ctx}
	se.handleMessage([]byte(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`))
	if srv.rpcSeq != 0 {
		t.Errorf("dead session allocated RPC sequence %d", srv.rpcSeq)
	}
}

func TestHandlerDoesNotStartWithCanceledContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		se := &session{srv: &Server{}, ctx: ctx}
		started := make(chan struct{}, 1)
		se.runHandler(func(*Request) { started <- struct{}{} }, &Request{})
		synctest.Wait()
		select {
		case <-started:
			t.Error("handler started for an already canceled session")
		default:
		}
	})
}

func (c *rpcLogCapture) Errorf(format string, args ...any) {
	c.messages = append(c.messages, fmt.Sprintf(format, args...))
}

type waitBeforeDone struct{ context.Context }

func (c waitBeforeDone) Done() <-chan struct{} {
	// Model the handler finishing while the session goroutine is descheduled
	// immediately before evaluating the select arms in runHandler.
	synctest.Wait()
	return c.Context.Done()
}

func TestLateHandlerPanicIsDiscardedAfterTeardown(t *testing.T) {
	for range 20 {
		synctest.Test(t, func(t *testing.T) {
			logs := &rpcLogCapture{TB: t}
			srv := &Server{t: logs}
			ctx, cancel := context.WithCancel(t.Context())
			se := &session{srv: srv, ctx: waitBeforeDone{ctx}, cancel: cancel}
			se.runHandler(func(*Request) {
				srv.mu.Lock()
				se.teardownLocked()
				srv.mu.Unlock()
				panic("handler panic after teardown")
			}, &Request{})
			if len(logs.messages) > 0 {
				t.Errorf("panic after teardown should be discarded, got %v", logs.messages)
			}
		})
	}
}

type closeOnlyListener struct{ net.Listener }

func (closeOnlyListener) Close() error { return nil }

func TestEOFWhileServerIsClosedIsNotClean(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		inClose := make(chan struct{})
		allowCancel := make(chan struct{})
		closeDone := make(chan struct{})
		srv := &Server{
			caps: []string{CapBase10}, live: make(map[uint32]*session),
			started: true, Listener: closeOnlyListener{},
			cancel: func() {
				// Model Close being descheduled between setting s.closed
				// and invoking the root context cancel function.
				close(inClose)
				<-allowCancel
				cancel()
			},
		}
		ch := &endBetweenMessagesChannel{afterHello: func(p []byte) (int, error) {
			go func() {
				srv.Close()
				close(closeDone)
			}()
			<-inClose
			return 0, io.EOF
		}}
		clean := srv.runSession(ctx, cancel, ch, "test", "local")
		close(allowCancel)
		<-closeDone
		if clean {
			t.Error("already-closed server reported an in-flight EOF as clean")
		}
	})
}
