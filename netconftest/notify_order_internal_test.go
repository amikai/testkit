package netconftest

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// TestHandleMessageDrainsQueuedNotifications proves deterministically that
// handleMessage's parse-error reply path writes its rpc-reply without draining
// notifications already queued in se.notifQ.
func TestHandleMessageDrainsQueuedNotifications(t *testing.T) {
	var written bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := &Server{
		caps: DefaultCapabilities(),
		live: make(map[uint32]*session),
	}
	fr := newFramer(nil, &written)
	fr.chunked = true
	se := &session{
		srv:        srv,
		id:         1,
		ctx:        ctx,
		cancel:     cancel,
		fr:         fr,
		subscribed: true,
		notifWake:  make(chan struct{}, 1),
	}

	srv.mu.Lock()
	queued := se.queueNotificationLocked(notification(time.Now(), `<event xmlns="urn:example"/>`))
	srv.mu.Unlock()
	if !queued {
		t.Fatal("notification was not queued")
	}

	// Trigger handleMessage's parse-error path (missing operation element).
	state := se.handleMessage([]byte(`<rpc xmlns="` + baseNS + `" message-id="1"></rpc>`))
	if state != sessionOpen {
		t.Fatalf("handleMessage state = %v, want sessionOpen", state)
	}

	out := written.String()
	notifIdx := strings.Index(out, "<notification")
	replyIdx := strings.Index(out, "<rpc-reply")
	if notifIdx < 0 || replyIdx < 0 || notifIdx > replyIdx {
		t.Errorf("queued notification was not written before parse-error rpc-reply (notifIdx=%d, replyIdx=%d, notifQ=%d)\nwire: %q",
			notifIdx, replyIdx, len(se.notifQ), out)
	}
}
