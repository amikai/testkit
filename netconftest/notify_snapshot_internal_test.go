package netconftest

import (
	"bytes"
	"context"
	"testing"
)

type snapshotWriter struct {
	wire         bytes.Buffer
	onFirstWrite func()
}

func (w *snapshotWriter) Write(p []byte) (int, error) {
	if w.wire.Len() == 0 {
		w.onFirstWrite()
	}
	return w.wire.Write(p)
}

func TestNotifyQueuedAfterReplySnapshotFollowsReply(t *testing.T) {
	for _, tc := range []struct{ name, rpc string }{
		{"normal_reply", `<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`},
		{"parse_error_reply", `<rpc xmlns="` + baseNS + `" message-id="1"/>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewUnstartedServer()
			srv.caps = DefaultCapabilities()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			w := &snapshotWriter{}
			se := &session{srv: srv, id: 1, ctx: ctx, cancel: cancel, fr: newFramer(nil, w), subscribed: true, notifWake: make(chan struct{}, 1)}
			srv.live = map[uint32]*session{se.id: se}
			w.onFirstWrite = func() {
				if got := srv.Notify(`<late xmlns="urn:example"/>`); got != 1 {
					t.Fatalf("late Notify queued for %d sessions", got)
				}
			}
			if got := srv.Notify(`<early xmlns="urn:example"/>`); got != 1 {
				t.Fatalf("early Notify queued for %d sessions", got)
			}
			if got := se.handleMessage([]byte(tc.rpc)); got != sessionOpen {
				t.Fatalf("session state = %v, want open", got)
			}
			early := bytes.Index(w.wire.Bytes(), []byte("<early "))
			reply := bytes.Index(w.wire.Bytes(), []byte("<rpc-reply "))
			if early < 0 || reply < early || bytes.Contains(w.wire.Bytes(), []byte("<late ")) {
				t.Fatalf("wire = %s, want early then reply only", w.wire.String())
			}
			if len(se.notifQ) != 1 || !bytes.Contains(se.notifQ[0], []byte("<late ")) {
				t.Fatalf("queue = %q, want late", se.notifQ)
			}
		})
	}
}
