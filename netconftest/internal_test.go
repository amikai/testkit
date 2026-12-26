package netconftest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/crypto/ssh"
)

type failingChannel struct {
	ssh.Channel
	closed bool
}

func (*failingChannel) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func (ch *failingChannel) Close() error {
	ch.closed = true
	return nil
}

func TestFailedNotificationWriteEndsSession(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch := &failingChannel{}
	se := &session{
		srv: &Server{}, ch: ch, fr: newFramer(ch, ch), ctx: ctx, cancel: cancel,
		wmu: make(chanMutex, 1), subscribed: true, notifWake: make(chan struct{}, 1),
	}
	if !se.queueNotificationLocked([]byte(`<event/>`)) {
		t.Fatal("notification not queued")
	}
	se.deliverNotifications()
	if !ch.closed || ctx.Err() == nil || se.queueNotificationLocked([]byte(`<event/>`)) {
		t.Errorf("after a failed write: channel closed = %v, ctx = %v; want closed and cancelled", ch.closed, ctx.Err())
	}
}

type connMeta struct{ ssh.ConnMetadata }

func (connMeta) User() string { return "admin" }

func TestPasswordAcceptedWithoutUsers(t *testing.T) {
	s := NewUnstartedServer(t)
	s.Start()
	defer s.Close()
	if _, err := s.sshConfig().PasswordCallback(connMeta{}, []byte("anything")); err != nil {
		t.Errorf("password rejected with no users registered: %v", err)
	}
	s.SetUser("admin", "right")
	if _, err := s.sshConfig().PasswordCallback(connMeta{}, []byte("wrong")); err == nil {
		t.Error("wrong password accepted once a user is registered")
	}
}

type repeatByteReader byte

func (b repeatByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

type failAfterErrReader struct{ err error }

func (f failAfterErrReader) Read([]byte) (int, error) { return 0, f.err }

type exactByteStream struct {
	ch       byte
	rem      int
	afterErr error
}

func (s *exactByteStream) Read(p []byte) (int, error) {
	if s.rem <= 0 {
		return 0, s.afterErr
	}
	n := len(p)
	if s.rem > 1 && n > s.rem-1 {
		n = s.rem - 1
	} else if s.rem == 1 {
		n = 1
	}
	for i := range n {
		p[i] = s.ch
	}
	s.rem -= n
	return n, nil
}

func TestReadEOMLimit(t *testing.T) {
	exact := io.MultiReader(io.LimitReader(repeatByteReader('a'), maxMessageSize), strings.NewReader(eom))
	got, err := readEOM(bufio.NewReader(exact))
	if err != nil || len(got) != maxMessageSize {
		t.Fatalf("exact maxMessageSize EOM: len=%d err=%v, want (%d, nil)", len(got), err, maxMessageSize)
	}

	overWithEOM := io.MultiReader(io.LimitReader(repeatByteReader('a'), maxMessageSize+1), strings.NewReader(eom))
	if _, err := readEOM(bufio.NewReader(overWithEOM)); !errors.Is(err, errMessageTooLarge) {
		t.Errorf("message of maxMessageSize+1 bytes with EOM: err = %v", err)
	}

	sentinel := errors.New("read past EOM cap")
	unterminated := &exactByteStream{ch: 'a', rem: maxMessageSize + len(eom) + 1, afterErr: sentinel}
	if _, err := readEOM(bufio.NewReader(unterminated)); !errors.Is(err, errMessageTooLarge) {
		t.Errorf("unterminated oversized EOM stream: err = %v, want errMessageTooLarge", err)
	}

	hdr := fmt.Sprintf("\n#%d\n", maxMessageSize)
	exactChunk := io.MultiReader(strings.NewReader(hdr), io.LimitReader(repeatByteReader('b'), maxMessageSize), strings.NewReader("\n##\n"))
	gotChunk, err := readChunked(bufio.NewReader(exactChunk))
	if err != nil || len(gotChunk) != maxMessageSize {
		t.Fatalf("exact maxMessageSize chunked: len=%d err=%v, want (%d, nil)", len(gotChunk), err, maxMessageSize)
	}

	for _, prefix := range []string{"\n#1/", "\n#12345678901"} {
		r := io.MultiReader(strings.NewReader(prefix), failAfterErrReader{err: sentinel})
		if _, err := readChunked(bufio.NewReader(iotest.OneByteReader(r))); !errors.Is(err, errBadChunk) {
			t.Errorf("readChunked(%q) err = %v, want errBadChunk without reading sentinel", prefix, err)
		}
	}

	ok := append(bytes.Repeat([]byte("a"), 16), eom...)
	if _, err := readEOM(bufio.NewReader(bytes.NewReader(ok))); err != nil {
		t.Errorf("small message: %v", err)
	}
}

// A timer can fire and then wait for the server lock while a follow-up commit
// replaces its confirmed commit. It must leave the renewed commit alone. This
// uses real time because synctest does not advance past a mutex wait.
func TestConfirmTimerIgnoresSupersededCommit(t *testing.T) {
	s := NewUnstartedServer(t)
	s.ctx, s.cancel = context.WithCancel(t.Context())
	defer s.wg.Wait()
	defer s.cancel()

	s.mu.Lock()
	s.running = "new"
	s.startConfirmTimerLocked(&confirmedCommit{rollbackRunning: "old"}, time.Millisecond)
	time.Sleep(100 * time.Millisecond) // let the timer fire and wait for s.mu
	s.stopConfirmedLocked()
	renewed := &confirmedCommit{rollbackRunning: "old"}
	s.startConfirmTimerLocked(renewed, time.Hour)
	s.mu.Unlock()

	time.Sleep(100 * time.Millisecond) // let the superseded callback run
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmed != renewed || s.running != "new" {
		t.Fatalf("superseded timer changed the renewed commit: pending=%v running=%q", s.confirmed == renewed, s.running)
	}
}

func TestRPCErrorIsError(t *testing.T) {
	err := fmt.Errorf("commit: %w", RPCError{Type: "protocol", Tag: "in-use", Message: "locked by session 4"})
	got, ok := errors.AsType[RPCError](err)
	if !ok || got.Tag != "in-use" {
		t.Fatalf("AsType = %+v, %v", got, ok)
	}
	if want := "commit: netconftest: rpc-error in-use: locked by session 4"; err.Error() != want {
		t.Errorf("Error() = %q, want %q", err, want)
	}
}

type sinkChannel struct {
	ssh.Channel
	writes int
}

func (ch *sinkChannel) Write(p []byte) (int, error) {
	ch.writes++
	return len(p), nil
}

func TestDeliverNotificationsClearsPoppedSliceSlots(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	ch := &sinkChannel{}
	se := &session{
		srv: &Server{}, ch: ch, fr: newFramer(ch, ch), ctx: ctx, cancel: cancel,
		wmu: make(chanMutex, 1), subscribed: true, notifWake: make(chan struct{}, 1),
	}
	backing := make([][]byte, 2, 4)
	backing[0] = []byte(`<ev1 xmlns="urn:test"/>`)
	backing[1] = []byte(`<ev2 xmlns="urn:test"/>`)
	se.notifQ = backing
	se.notifWake <- struct{}{}

	done := make(chan struct{})
	go func() {
		se.deliverNotifications()
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		se.srv.mu.Lock()
		empty := se.notifQ == nil
		se.srv.mu.Unlock()
		if empty {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done

	if ch.writes != 2 {
		t.Fatalf("writes = %d, want 2", ch.writes)
	}
	if backing[0] != nil || backing[1] != nil {
		t.Fatalf("popped backing slots retained references: [%v, %v]", backing[0] != nil, backing[1] != nil)
	}
	if se.notifQ != nil {
		t.Fatal("drained notifQ was not reset to nil")
	}
}

// Namespace lookups must not scan every open element: a 280 KB message with
// 40000 levels once blocked Close for seconds.
func TestDeepNestingIsLinear(t *testing.T) {
	const n = 20000
	nested := strings.Repeat("<a>", n) + strings.Repeat("</a>", n)
	flat := strings.Repeat("<a></a>", n)
	rpc := func(filter string) []byte {
		// No default namespace is declared, so no level answers the lookup.
		return []byte(`<nc:rpc xmlns:nc="` + baseNS + `" message-id="1"><nc:copy-config><nc:x>` + filter +
			`</nc:x><nc:source/></nc:copy-config></nc:rpc>`)
	}
	path := []xml.Name{{Space: baseNS, Local: "rpc"}, {Space: baseNS, Local: "copy-config"}, {Space: baseNS, Local: "source"}}
	for name, parse := range map[string]func([]byte){
		"validateDocument": func(doc []byte) {
			if err := validateDocument(doc); err != nil {
				t.Fatal(err)
			}
		},
		"namespaceScope": func(doc []byte) {
			if namespaceScope(doc, path...) == nil {
				t.Fatal("source element not found")
			}
		},
	} {
		// The fastest of three runs, so a busy machine does not decide.
		fastest := func(doc []byte) time.Duration {
			best := time.Duration(math.MaxInt64)
			for range 3 {
				start := time.Now()
				parse(doc)
				best = min(best, time.Since(start))
			}
			return best
		}
		deep, wide := fastest(rpc(nested)), fastest(rpc(flat))
		if deep > 20*wide {
			t.Errorf("%s: %d nested elements took %v, %d siblings %v", name, n, deep, n, wide)
		}
	}
}

// The match callback stores the wanted RPC and cancels ctx, so both are ready
// when WaitForRPC waits. The select then picks at random, hence the repeats.
func TestWaitForRPCPrefersRecordedRPCOverCanceledContext(t *testing.T) {
	for i := range 100 {
		srv := NewUnstartedServer(t)
		record := func(op string) {
			srv.mu.Lock()
			srv.recordLocked(RPC{Operation: op})
			srv.mu.Unlock()
		}
		record("first")
		ctx, cancel := context.WithCancel(t.Context())
		got, err := srv.WaitForRPC(ctx, func(r RPC) bool {
			if r.Operation == "first" {
				record("second")
				cancel()
				return false
			}
			return true
		})
		if err != nil || got.Operation != "second" {
			t.Fatalf("attempt %d: WaitForRPC = %q, %v; want the recorded RPC", i, got.Operation, err)
		}
	}
}
