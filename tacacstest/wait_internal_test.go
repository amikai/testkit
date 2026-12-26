package tacacstest

import (
	"context"
	"testing"
	"testing/synctest"
)

func TestWaitForRequestPrefersRecordOverCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewUnstartedServer(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var got RecordedRequest
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			got, err = srv.WaitForRequest(ctx, func(r RecordedRequest) bool { return r.Seq == 1 })
		}()
		synctest.Wait()

		// Canceling first commits the parked select to ctx. The request is
		// stored before WaitForRequest can take the lock again.
		srv.mu.Lock()
		cancel()
		srv.requests = append(srv.requests, RecordedRequest{Seq: 1})
		srv.broadcastLocked()
		srv.mu.Unlock()

		<-done
		if err != nil || got.Seq != 1 {
			t.Fatalf("WaitForRequest = (%+v, %v), want the recorded request", got, err)
		}
	})
}
