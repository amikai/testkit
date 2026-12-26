package smtptest

import (
	"context"
	"testing"
	"testing/synctest"
)

func TestWaitForPrefersMessageOverCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewUnstartedServer(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var got Message
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			got, err = srv.WaitFor(ctx, func(m Message) bool { return m.Seq == 1 })
		}()
		synctest.Wait()

		// Canceling first commits the parked select to ctx. The message is
		// stored before WaitFor can take the lock again.
		srv.mu.Lock()
		cancel()
		srv.msgs = append(srv.msgs, Message{Seq: 1})
		srv.broadcastLocked()
		srv.mu.Unlock()

		<-done
		if err != nil || got.Seq != 1 {
			t.Fatalf("WaitFor = (%+v, %v), want the captured message", got, err)
		}
	})
}
