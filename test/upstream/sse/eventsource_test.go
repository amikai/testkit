package sse_test

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/launchdarkly/eventsource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// "If the stream does not receive new data within this length of time, it will
// restart the connection." The docs do not say whether that covers a reconnect
// that is not answered yet. The harm is that one server that accepts and then
// says nothing, as an overloaded one does, stops the stream for good. An
// http.Transport with a ResponseHeaderTimeout avoids it, but nothing tells the
// caller to set one.
func TestEventsourceReadTimeoutDuringReconnect(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream problem in launchdarkly/eventsource v1.14.3, https://github.com/launchdarkly/eventsource/issues/87: the read timeout does not cover a reconnect, so one silent connection stops the stream forever")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:80")
		go func() {
			sendEvent(ln).Close() // the first connection breaks after one event
			silent, err := ln.Accept()
			if err != nil {
				return
			}
			defer silent.Close()
			sendEvent(ln) // the server has recovered
		}()

		stream, err := eventsource.SubscribeWithURL("http://10.0.0.1/",
			eventsource.StreamOptionHTTPClient(httpClient(vnet)),
			eventsource.StreamOptionReadTimeout(time.Minute),
			eventsource.StreamOptionErrorHandler(func(error) eventsource.StreamErrorHandlerResult {
				return eventsource.StreamErrorHandlerResult{}
			}))
		require.NoError(t, err)
		defer stream.Close()

		<-stream.Events
		select {
		case <-stream.Events:
		case <-time.After(24 * time.Hour):
			t.Error("no event for a day, although the server has recovered")
		}
	})
}

// "The stream constructor will not return until a connection has been made, or
// until the specified timeout expires."
func TestEventsourceFirstConnectionTimeout(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in launchdarkly/eventsource v1.14.3, https://github.com/launchdarkly/eventsource/issues/88: StreamOptionCanRetryFirstConnection does not end an attempt that hangs, so subscribing blocks forever")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:80")
		go func() { _, _ = ln.Accept() }() // accepts, and never answers

		returned := make(chan error, 1)
		go func() {
			_, err := eventsource.SubscribeWithURL("http://10.0.0.1/",
				eventsource.StreamOptionHTTPClient(httpClient(vnet)),
				eventsource.StreamOptionCanRetryFirstConnection(10*time.Second))
			returned <- err
		}()
		select {
		case err := <-returned:
			assert.Error(t, err)
		case <-time.After(24 * time.Hour):
			t.Error("still subscribing after a day, with a timeout of 10 seconds")
		}
	})
}

func httpClient(vnet *wiretest.Net) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: vnet.DialContext, DisableKeepAlives: true}}
}

// sendEvent accepts a connection, starts an event stream on it, and sends one
// event. The connection stays open.
func sendEvent(ln net.Listener) net.Conn {
	conn, err := ln.Accept()
	if err != nil {
		return nil
	}
	_, _ = conn.Read(make([]byte, 4096)) // the request
	fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: hello\n\n")
	return conn
}
