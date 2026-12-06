package netconftest

import (
	"bytes"
	"context"
	"io"
	"testing"
	"testing/synctest"
)

type preHelloChannel struct {
	endBetweenMessagesChannel
	onRead  func(p []byte) (int, error)
	written *bytes.Buffer
}

func (c *preHelloChannel) Read(p []byte) (int, error)  { return c.onRead(p) }
func (c *preHelloChannel) Write(p []byte) (int, error) { return c.written.Write(p) }

func TestPreHelloShutdownDoesNotLogProtocolError(t *testing.T) {
	t.Run("close_during_partial_hello", func(t *testing.T) {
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
			ch := &preHelloChannel{
				onRead: func(p []byte) (int, error) {
					go func() {
						srv.Close()
						close(closeDone)
					}()
					<-inClose
					return copy(p, "<hello"), io.EOF
				},
				written: &written,
			}
			clean := srv.runSession(ctx, cancel, ch, "test", "local")
			close(allowCancel)
			<-closeDone
			if clean || len(logs.messages) != 0 {
				t.Errorf("pre-hello frame cut short by Close: clean=%v, logs=%v; want aborted and no log", clean, logs.messages)
			}
		})
	})

	t.Run("kill_session_before_hello", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			logs := &rpcLogCapture{TB: t}
			ctx, cancel := context.WithCancel(t.Context())
			var written bytes.Buffer
			srv := &Server{
				t: logs, caps: []string{CapBase11}, live: make(map[uint32]*session),
				started: true, Listener: closeOnlyListener{},
			}
			ch := &preHelloChannel{
				onRead: func(p []byte) (int, error) {
					cancel()
					return 0, io.EOF
				},
				written: &written,
			}
			clean := srv.runSession(ctx, cancel, ch, "test", "local")
			if clean || len(logs.messages) != 0 {
				t.Errorf("pre-hello kill-session: clean=%v, logs=%v; want aborted and no log", clean, logs.messages)
			}
		})
	})

	t.Run("kill_session_with_buffered_invalid_hello", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			logs := &rpcLogCapture{TB: t}
			ctx, cancel := context.WithCancel(t.Context())
			var written bytes.Buffer
			srv := &Server{
				t: logs, caps: []string{CapBase11}, live: make(map[uint32]*session),
				started: true, Listener: closeOnlyListener{},
			}
			ch := &preHelloChannel{
				onRead: func(p []byte) (int, error) {
					cancel()
					return copy(p, "<not-valid-xml"+eom), nil
				},
				written: &written,
			}
			clean := srv.runSession(ctx, cancel, ch, "test", "local")
			if clean || len(logs.messages) != 0 {
				t.Errorf("pre-hello buffered invalid hello after kill: clean=%v, logs=%v; want aborted and no log", clean, logs.messages)
			}
		})
	})
}
