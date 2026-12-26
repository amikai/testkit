package restconf_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/launchdarkly/eventsource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tmaxmax/go-sse"

	"github.com/amikai/testkit/restconftest"
)

func TestGoSSEAndEventsourceInteropViaFlush(t *testing.T) {
	t.Parallel()

	channels := map[string]chan string{
		"/restconf/streams/alarms":      make(chan string, 4),
		"/restconf/streams/eventsource": make(chan string, 4),
	}
	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch, ok := channels[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", restconftest.MediaTypeEventStream)
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		fl.Flush()
		for {
			select {
			case payload := <-ch:
				_, _ = w.Write([]byte("data: " + payload + "\n\n"))
				fl.Flush()
			case <-r.Context().Done():
				return
			}
		}
	}))
	srv.SetToken("sse-token")

	t.Run("go-sse", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/restconf/streams/alarms", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer sse-token")

		sseClient := sse.Client{HTTPClient: srv.Client()}
		conn := sseClient.NewConnection(req)
		gotCh := make(chan sse.Event, 2)
		conn.SubscribeToAll(func(ev sse.Event) { gotCh <- ev })

		done := make(chan error, 1)
		go func() { done <- conn.Connect() }()

		_, err = srv.WaitForRequest(t.Context(), func(r restconftest.RecordedRequest) bool {
			return r.Path == "/restconf/streams/alarms" && r.StatusCode == http.StatusOK
		})
		require.NoError(t, err)

		channels["/restconf/streams/alarms"] <- `{"ietf-restconf:notification":{"example:alarm":{"id":"fan-1","state":"degraded"}}}`
		channels["/restconf/streams/alarms"] <- `{"ietf-restconf:notification":{"example:alarm":{"id":"fan-1","state":"ok"}}}`

		for _, want := range []string{"degraded", "ok"} {
			select {
			case ev := <-gotCh:
				var doc struct {
					Notification struct {
						Alarm struct {
							State string `json:"state"`
						} `json:"example:alarm"`
					} `json:"ietf-restconf:notification"`
				}
				require.NoError(t, json.Unmarshal([]byte(ev.Data), &doc))
				assert.Equal(t, want, doc.Notification.Alarm.State)
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for SSE event %q", want)
			}
		}

		cancel()
		select {
		case err := <-done:
			assert.ErrorIs(t, err, context.Canceled)
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for SSE connection close")
		}
	})

	t.Run("eventsource", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/restconf/streams/eventsource", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer sse-token")

		stream, err := eventsource.SubscribeWithRequestAndOptions(req, eventsource.StreamOptionHTTPClient(srv.Client()))
		require.NoError(t, err)
		defer stream.Close()

		_, err = srv.WaitForRequest(t.Context(), func(r restconftest.RecordedRequest) bool {
			return r.Path == "/restconf/streams/eventsource" && r.StatusCode == http.StatusOK
		})
		require.NoError(t, err)

		channels["/restconf/streams/eventsource"] <- `{"example:link":"up"}`
		select {
		case ev := <-stream.Events:
			assert.JSONEq(t, `{"example:link":"up"}`, ev.Data())
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for eventsource event")
		}
	})
}
