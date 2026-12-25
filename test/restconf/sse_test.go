package restconf_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/launchdarkly/eventsource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tmaxmax/go-sse"

	"github.com/amikai/testkit/restconftest"
)

func TestGoSSERestconfDiscoveryLiveAndDisconnect(t *testing.T) {
	srv := restconftest.NewTLSServer(t)
	srv.SetToken("sse-token")
	srv.AddStream("alarms", "Hardware alarms")

	client := srv.Client()

	discReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/restconf/data/ietf-restconf-monitoring:restconf-state/streams", nil)
	require.NoError(t, err)
	discReq.Header.Set("Authorization", "Bearer sse-token")
	discReq.Header.Set("Accept", restconftest.MediaTypeJSON)

	discResp, err := client.Do(discReq)
	require.NoError(t, err)
	discBody, err := io.ReadAll(discResp.Body)
	require.NoError(t, discResp.Body.Close())
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, discResp.StatusCode, "body=%s", discBody)

	var disc struct {
		Streams struct {
			Stream []struct {
				Name   string `json:"name"`
				Access []struct {
					Encoding string `json:"encoding"`
					Location string `json:"location"`
				} `json:"access"`
			} `json:"stream"`
		} `json:"ietf-restconf-monitoring:streams"`
	}
	require.NoError(t, json.Unmarshal(discBody, &disc))

	var alarmURL string
	for _, st := range disc.Streams.Stream {
		if st.Name != "alarms" {
			continue
		}
		for _, acc := range st.Access {
			if acc.Encoding == "json" {
				alarmURL = acc.Location
			}
		}
	}
	require.NotEmpty(t, alarmURL, "alarms json stream location missing from discovery: %s", discBody)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, alarmURL, nil)
	require.NoError(t, err)
	sseReq.Header.Set("Authorization", "Bearer sse-token")

	sseClient := sse.Client{HTTPClient: client}
	conn := sseClient.NewConnection(sseReq)

	eventsCh := make(chan sse.Event, 4)
	conn.SubscribeToAll(func(ev sse.Event) {
		eventsCh <- ev
	})

	connDone := make(chan error, 1)
	go func() {
		connDone <- conn.Connect()
	}()

	require.Eventually(t, func() bool {
		return srv.StreamSubscribers("alarms") == 1
	}, 3*time.Second, 10*time.Millisecond)

	assert.Equal(t, 1, srv.NotifyStream("alarms", []byte(`{"example:alarm":{"id":"fan-1","state":"degraded"}}`)))
	assert.Equal(t, 1, srv.NotifyStream("alarms", []byte(`{"example:alarm":{"id":"fan-1","state":"ok"}}`)))

	for i, wantState := range []string{"degraded", "ok"} {
		select {
		case ev := <-eventsCh:
			var notif struct {
				Notification struct {
					EventTime string `json:"eventTime"`
					Alarm     struct {
						ID    string `json:"id"`
						State string `json:"state"`
					} `json:"example:alarm"`
				} `json:"ietf-restconf:notification"`
			}
			require.NoError(t, json.Unmarshal([]byte(ev.Data), &notif), "event %d data=%q", i, ev.Data)
			assert.NotEmpty(t, notif.Notification.EventTime)
			assert.Equal(t, "fan-1", notif.Notification.Alarm.ID)
			assert.Equal(t, wantState, notif.Notification.Alarm.State)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for SSE notification %d", i)
		}
	}

	cancel()
	select {
	case err := <-connDone:
		assert.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("go-sse Connect did not return after cancel")
	}

	require.Eventually(t, func() bool {
		return srv.StreamSubscribers("alarms") == 0
	}, 3*time.Second, 10*time.Millisecond)
}

func TestGoSSERestconfReplayAndFilter(t *testing.T) {
	srv := restconftest.NewTLSServer(t)

	startTS := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	srv.Notify([]byte(`{"example:alarm":{"id":"a1","severity":"minor"}}`))
	srv.Notify([]byte(`{"example:alarm":{"id":"a2","severity":"critical"}}`))
	stopTS := time.Now().UTC().Add(time.Millisecond).Format(time.RFC3339Nano)
	time.Sleep(5 * time.Millisecond)
	srv.Notify([]byte(`{"example:alarm":{"id":"a3","severity":"critical"}}`))

	t.Run("json_replay_with_filter", func(t *testing.T) {
		q := url.Values{
			"start-time": {startTS},
			"stop-time":  {stopTS},
			"filter":     {"critical"},
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			srv.URL+"/restconf/streams/NETCONF/json?"+q.Encode(), nil)
		require.NoError(t, err)

		sseClient := sse.Client{
			HTTPClient: srv.Client(),
			Backoff:    sse.Backoff{MaxRetries: -1},
		}
		conn := sseClient.NewConnection(req)

		var (
			mu     sync.Mutex
			events []string
		)
		conn.SubscribeToAll(func(ev sse.Event) {
			mu.Lock()
			events = append(events, ev.Data)
			mu.Unlock()
		})

		assert.ErrorIs(t, conn.Connect(), io.EOF)
		require.Len(t, events, 1)
		assert.Contains(t, events[0], `"id":"a2"`)
		assert.Contains(t, events[0], `"ietf-restconf:notification"`)
	})

	t.Run("xml_replay", func(t *testing.T) {
		q := url.Values{
			"start-time": {startTS},
			"stop-time":  {stopTS},
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			srv.URL+"/restconf/streams/NETCONF/xml?"+q.Encode(), nil)
		require.NoError(t, err)

		sseClient := sse.Client{
			HTTPClient: srv.Client(),
			Backoff:    sse.Backoff{MaxRetries: -1},
		}
		conn := sseClient.NewConnection(req)

		var (
			mu     sync.Mutex
			events []string
		)
		conn.SubscribeToAll(func(ev sse.Event) {
			mu.Lock()
			events = append(events, ev.Data)
			mu.Unlock()
		})

		assert.ErrorIs(t, conn.Connect(), io.EOF)
		require.Len(t, events, 2)
		assert.Contains(t, events[0], `urn:ietf:params:xml:ns:netconf:notification:1.0`)
		assert.Contains(t, events[0], `a1`)
		assert.Contains(t, events[1], `a2`)
	})
}

func TestEventsourceRestconfReplayLiveAndClose(t *testing.T) {
	srv := restconftest.NewTLSServer(t)

	startTS := time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
	srv.Notify([]byte(`{"example:event":{"seq":1,"kind":"replayed"}}`))

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		srv.URL+"/restconf/streams/NETCONF/json?start-time="+url.QueryEscape(startTS), nil)
	require.NoError(t, err)

	stream, err := eventsource.SubscribeWithRequestAndOptions(req,
		eventsource.StreamOptionHTTPClient(srv.Client()),
		eventsource.StreamOptionReadTimeout(5*time.Second),
	)
	require.NoError(t, err)
	t.Cleanup(stream.Close)

	select {
	case ev := <-stream.Events:
		assert.True(t, strings.Contains(ev.Data(), `"replayed"`), "data=%s", ev.Data())
	case err := <-stream.Errors:
		t.Fatalf("unexpected eventsource error: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for replayed notification")
	}

	require.Eventually(t, func() bool {
		return srv.StreamSubscribers("NETCONF") == 1
	}, 3*time.Second, 10*time.Millisecond)

	assert.Equal(t, 1, srv.Notify([]byte(`{"example:event":{"seq":2,"kind":"live"}}`)))

	select {
	case ev := <-stream.Events:
		assert.True(t, strings.Contains(ev.Data(), `"live"`), "data=%s", ev.Data())
	case err := <-stream.Errors:
		t.Fatalf("unexpected eventsource error: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for live notification")
	}

	stream.Close()
	require.Eventually(t, func() bool {
		return srv.StreamSubscribers("NETCONF") == 0
	}, 3*time.Second, 10*time.Millisecond)
}
