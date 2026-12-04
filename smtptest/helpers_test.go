package smtptest_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/smtptest"
)

type wire struct {
	t    testing.TB
	conn net.Conn
	tp   *textproto.Conn
}

func newWire(t testing.TB, conn net.Conn) *wire {
	t.Helper()
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return &wire{t: t, conn: conn, tp: textproto.NewConn(conn)}
}

func dialWire(t testing.TB, srv *smtptest.Server) *wire {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	return newWire(t, conn)
}

func greet(t testing.TB, srv *smtptest.Server) *wire {
	t.Helper()
	w := dialWire(t, srv)
	w.expect(220)
	w.cmd("EHLO client.test", 250)
	return w
}

func (w *wire) startTLS(cfg *tls.Config) {
	w.t.Helper()
	tc := tls.Client(w.conn, cfg)
	if err := tc.HandshakeContext(w.t.Context()); err != nil {
		w.t.Fatalf("TLS handshake: %v", err)
	}
	w.conn = tc
	w.tp = textproto.NewConn(tc)
}

func (w *wire) send(raw string) {
	w.t.Helper()
	if _, err := w.conn.Write([]byte(raw)); err != nil {
		w.t.Fatalf("write %q: %v", raw, err)
	}
}

func (w *wire) read() (int, string) {
	w.t.Helper()
	code, msg, err := w.tp.ReadResponse(0)
	if err != nil {
		w.t.Fatalf("read response: %v", err)
	}
	return code, msg
}

func (w *wire) expect(want int) string {
	w.t.Helper()
	code, msg := w.read()
	if code != want {
		w.t.Fatalf("reply = %d %q, want %d", code, msg, want)
	}
	return msg
}

func (w *wire) cmd(line string, want int) string {
	w.t.Helper()
	w.send(line + "\r\n")
	return w.expect(want)
}

func (w *wire) expectClosed() {
	w.t.Helper()
	line, err := w.tp.ReadLine()
	if err == nil {
		w.t.Fatalf("read %q, want closed connection", line)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		w.t.Fatalf("connection still open: %v", err)
	}
}

func (w *wire) sendMessage(from, to, body string, want int) {
	w.t.Helper()
	w.cmd("MAIL FROM:<"+from+">", 250)
	w.cmd("RCPT TO:<"+to+">", 250)
	w.cmd("DATA", 354)
	w.send(body)
	w.expect(want)
}

func waitCtx(t testing.TB) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func hasLine(msg, line string) bool {
	for l := range strings.SplitSeq(msg, "\n") {
		if l == line {
			return true
		}
	}
	return false
}

type fakeTB struct {
	testing.TB
	mu       sync.Mutex
	errors   []string
	logs     []string
	failed   bool
	cleanups []func()
}

func newFakeTB(t *testing.T) *fakeTB {
	f := &fakeTB{TB: t}
	t.Cleanup(f.runCleanups)
	return f
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Logf(format string, args ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func (f *fakeTB) Errorf(format string, args ...any) {
	f.mu.Lock()
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
	f.failed = true
	f.mu.Unlock()
}

func (f *fakeTB) Fail() {
	f.mu.Lock()
	f.failed = true
	f.mu.Unlock()
}

func (f *fakeTB) Failed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed
}

func (f *fakeTB) Cleanup(fn func()) {
	f.mu.Lock()
	f.cleanups = append(f.cleanups, fn)
	f.mu.Unlock()
}

func (f *fakeTB) runCleanups() {
	for {
		f.mu.Lock()
		if len(f.cleanups) == 0 {
			f.mu.Unlock()
			return
		}
		fn := f.cleanups[len(f.cleanups)-1]
		f.cleanups = f.cleanups[:len(f.cleanups)-1]
		f.mu.Unlock()
		fn()
	}
}

func (f *fakeTB) logged() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.logs...)
}

func (f *fakeTB) hasError(substr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.errors {
		if strings.Contains(e, substr) {
			return true
		}
	}
	return false
}
