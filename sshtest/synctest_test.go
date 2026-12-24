package sshtest_test

import (
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/sshtest"
	"github.com/amikai/testkit/wiretest"
)

func TestDelay(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetOutput("show a", "A")
		srv.SetOnCommand(func(e *sshtest.Exchange) { e.Delay = time.Hour })
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		sh := openShell(t, dial())
		sh.want("device#")
		start := time.Now()
		sh.send("show a\n")

		cmd := waitForLine(t, srv, "show a")
		if d := time.Since(start); d != 0 || !cmd.ReceivedAt.Equal(start) {
			t.Errorf("recorded after %v with ReceivedAt %v, want at once", d, cmd.ReceivedAt)
		}
		sh.want("show a\r\n")
		time.Sleep(time.Hour - 1)
		sh.want("")
		time.Sleep(time.Nanosecond)
		sh.want("A\r\ndevice#")
	})
}

func TestChunkDelays(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetOnCommand(func(e *sshtest.Exchange) {
			e.Delay = time.Second
			e.SendChunks(
				sshtest.Chunk{Data: "a"},
				sshtest.Chunk{Delay: time.Minute, Data: "b"},
				sshtest.Chunk{Delay: time.Hour, Data: "c"},
			)
		})
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		sh := openShell(t, dial())
		sh.send("x\n")
		sh.want("device#x\r\n")
		for _, step := range []struct {
			wait time.Duration
			want string
		}{{time.Second, "a"}, {time.Minute, "b"}, {time.Hour, "c"}} {
			time.Sleep(step.wait - 1)
			sh.want("")
			time.Sleep(time.Nanosecond)
			sh.want(step.want)
		}
	})
}

func TestCloseInterruptsDelays(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook func(*sshtest.Exchange)
		want string
	}{
		{"delay", func(e *sshtest.Exchange) { e.Delay = time.Hour }, "device#x\r\n"},
		{"chunk", func(e *sshtest.Exchange) {
			e.SendChunks(sshtest.Chunk{Data: "a"}, sshtest.Chunk{Delay: time.Hour, Data: "b"})
		}, "device#x\r\na"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, func(srv *sshtest.Server) { srv.SetOnCommand(tc.hook) },
				func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
					sh := openShell(t, dial())
					sh.send("x\n")
					sh.want(tc.want)
					start := time.Now()
					srv.Close()
					if d := time.Since(start); d != 0 {
						t.Errorf("Close took %v of virtual time", d)
					}
					sh.want("")
				})
		})
	}
}

func TestCloseStopsRecording(t *testing.T) {
	bubble(t, nil, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		var hooked []string
		release := make(chan struct{})
		srv.SetOnCommand(func(e *sshtest.Exchange) {
			hooked = append(hooked, e.Line)
			<-release
		})
		openShell(t, dial()).send("first\nsecond\n")
		synctest.Wait()
		closed := make(chan struct{})
		go func() { srv.Close(); close(closed) }()
		synctest.Wait()
		close(release)
		<-closed
		if !slices.Equal(hooked, []string{"first"}) {
			t.Errorf("hooked lines = %q, want only first", hooked)
		}
		if got := srv.Commands(); len(got) != 0 {
			t.Errorf("recorded after Close: %+v", got)
		}
	})
}

func TestConcurrentClose(t *testing.T) {
	bubble(t, nil, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		entered, release := make(chan struct{}), make(chan struct{})
		srv.SetOnCommand(func(*sshtest.Exchange) { close(entered); <-release })
		openShell(t, dial()).send("x\n")
		<-entered
		var returned atomic.Int32
		for range 3 {
			go func() { srv.Close(); returned.Add(1) }()
		}
		synctest.Wait()
		if n := returned.Load(); n != 0 {
			t.Errorf("%d Close calls returned while a hook was running", n)
		}
		close(release)
		synctest.Wait()
		if n := returned.Load(); n != 3 {
			t.Errorf("%d of 3 Close calls returned", n)
		}
	})
}

func TestLinesReceivedBeforeDisconnectAreRecorded(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		want  []string
	}{
		{"no delay", 0, []string{"first", "reload"}},
		{"interrupted delay ends the session", time.Hour, []string{"first"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, nil, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
				release := make(chan struct{})
				srv.SetOnCommand(func(e *sshtest.Exchange) {
					if e.Line == "first" {
						e.Delay = tc.delay
						<-release
					}
				})
				conn := dial()
				openShell(t, conn).send("first\nreload\npartial")
				synctest.Wait()
				_ = conn.Close()
				synctest.Wait()
				close(release)
				// A delay that outlived the client would end now and go on to
				// the next line.
				time.Sleep(2 * time.Hour)
				if got := lines(srv); !slices.Equal(got, tc.want) {
					t.Errorf("recorded lines = %q, want %q", got, tc.want)
				}
			})
		})
	}
}

// halfDeadConn is a connection whose peer is gone for writing while bytes it
// sent earlier can still be read, as after a TCP reset.
type halfDeadConn struct {
	net.Conn
	dead *atomic.Bool
}

func (c halfDeadConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return 0, errors.New("broken pipe")
	}
	return c.Conn.Write(p)
}

type halfDeadListener struct {
	*wiretest.PipeListener
	dead atomic.Bool
}

func (l *halfDeadListener) Accept() (net.Conn, error) {
	c, err := l.PipeListener.Accept()
	if err != nil {
		return nil, err
	}
	return halfDeadConn{c, &l.dead}, nil
}

// The input is large enough that the server has to send SSH window updates
// while it reads, and those fail together with the echo.
func TestWriteErrorsDoNotEndTheSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := &halfDeadListener{PipeListener: wiretest.NewPipeListener()}
		srv := sshtest.NewUnstartedServer(t)
		srv.Listener = ln
		srv.Start()
		defer srv.Close()
		release := make(chan struct{})
		srv.SetOnCommand(func(e *sshtest.Exchange) {
			if e.Seq == 1 {
				<-release
			}
		})
		raw, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		sh := openShell(t, handshake(t, srv, raw))
		sh.send(strings.Repeat(strings.Repeat("x", 99)+"\n", 5000))
		synctest.Wait()
		ln.dead.Store(true)
		close(release)
		synctest.Wait()
		if got := len(srv.Commands()); got != 5000 {
			t.Errorf("recorded %d lines, want 5000", got)
		}
	})
}

func TestHalfClosedClientGetsDelayedReply(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetOnCommand(func(e *sshtest.Exchange) { e.Delay = time.Minute })
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		got, err := play(t, dial(), "x\n")
		if want := "device#x\r\n% Unknown command\r\ndevice#"; got != want || err != nil {
			t.Errorf("transcript = %q, %v; want %q", got, err, want)
		}
	})
}

func TestWiretestNet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()
		srv := sshtest.NewUnstartedServer(t)
		srv.Listener = n.MustListen("tcp", "10.0.0.1:22")
		srv.SetOutput("show a", "A")
		srv.Start()
		defer srv.Close()

		raw, err := n.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		got, err := play(t, handshake(t, srv, raw), "show a\n")
		if want := "device#show a\r\nA\r\ndevice#"; got != want || err != nil {
			t.Errorf("transcript = %q, %v; want %q", got, err, want)
		}
	})
}
