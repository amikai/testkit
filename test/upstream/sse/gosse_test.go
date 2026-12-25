package sse_test

import (
	"context"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tmaxmax/go-sse"
)

// MaxElapsedTime is "How much time can retries be attempted. For example, if
// this is 5 seconds, after 5 seconds the client will stop retrying." The hour
// in which the connection worked is not time spent on retries.
func TestGoSSERetryAfterLongConnection(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in tmaxmax/go-sse v0.12.0, https://github.com/tmaxmax/go-sse/issues/68: MaxElapsedTime counts the time while connected, so a long-lived connection is never retried")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:80")
		go func() {
			conn := sendEvent(ln)
			time.Sleep(time.Hour)
			conn.Close()
			sendEvent(ln)
		}()

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://10.0.0.1/", nil)
		require.NoError(t, err)
		client := sse.Client{HTTPClient: httpClient(vnet), Backoff: sse.Backoff{MaxElapsedTime: 5 * time.Minute}}
		conn := client.NewConnection(req)
		events := 0
		conn.SubscribeToAll(func(sse.Event) {
			if events++; events == 2 {
				cancel() // reconnected
			}
		})
		assert.ErrorIs(t, conn.Connect(), context.Canceled)
		assert.Equal(t, 2, events, "events received, one per connection")
	})
}
