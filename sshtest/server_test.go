package sshtest_test

import (
	"context"
	"errors"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/sshtest"
)

func TestDefaultServer(t *testing.T) {
	srv := sshtest.NewServer(t)
	srv.SetOutput("show version", "Version 17.9")

	got, err := play(t, dialTCP(t, srv), "show version\nshow foo\n")
	if err != nil {
		t.Errorf("shell ended with %v, want exit status 0", err)
	}
	const want = "device#show version\r\nVersion 17.9\r\n" +
		"device#show foo\r\n% Unknown command\r\n" +
		"device#"
	if got != want {
		t.Errorf("transcript = %q, want %q", got, want)
	}
}

func TestShellTranscripts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*sshtest.Server)
		input string
		want  string
	}{
		{"LF", nil, "show a\nshow b\n", "device#show a\r\nA\r\ndevice#show b\r\nB\r\ndevice#"},
		{"CR", nil, "show a\rshow b\r", "device#show a\r\nA\r\ndevice#show b\r\nB\r\ndevice#"},
		{"CRLF", nil, "show a\r\nshow b\r\n", "device#show a\r\nA\r\ndevice#show b\r\nB\r\ndevice#"},
		{"empty lines", nil, "\n\r\r\n", "device#\r\ndevice#\r\ndevice#\r\ndevice#"},
		{"partial line is echoed only", nil, "show a", "device#show a"},
		{"no line editing", nil, "show x\x7fa\n", "device#show x\x7fa\r\n% Unknown command\r\ndevice#"},
		{"exact match", nil, "show a \n", "device#show a \r\n% Unknown command\r\ndevice#"},
		{
			"no echo", func(s *sshtest.Server) { s.SetEcho(false) },
			"show a\r\n\n", "device#\r\nA\r\ndevice#\r\ndevice#",
		},
		{
			"newlines", func(s *sshtest.Server) { s.SetOutput("show a", "1\n2\r\n\n3\n") },
			"show a\n", "device#show a\r\n1\r\n2\r\n\r\n3\r\ndevice#",
		},
		{
			"known command without output", func(s *sshtest.Server) { s.SetOutput("show a", "") },
			"show a\n", "device#show a\r\ndevice#",
		},
		{
			"banner", func(s *sshtest.Server) { s.Banner = "Welcome\nto r1" },
			"", "Welcome\r\nto r1\r\ndevice#",
		},
		{
			"unknown output", func(s *sshtest.Server) { s.UnknownOutput = "what?\nno" },
			"x\n", "device#x\r\nwhat?\r\nno\r\ndevice#",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, func(srv *sshtest.Server) {
				srv.SetOutput("show a", "A")
				srv.SetOutput("show b", "B")
				if tc.setup != nil {
					tc.setup(srv)
				}
			}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
				got, err := play(t, dial(), tc.input)
				if got != tc.want || err != nil {
					t.Errorf("transcript = %q, %v; want %q", got, err, tc.want)
				}
			})
		})
	}
}

func TestEchoFollowsTyping(t *testing.T) {
	bubble(t, nil, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		sh := openShell(t, dial())
		sh.want("device#")
		sh.send("sh")
		sh.want("sh")
		sh.send("ow")
		sh.want("ow")
		sh.send("\n")
		sh.want("\r\n% Unknown command\r\ndevice#")
	})
}

func TestCRLFSplitOverTwoWrites(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) { srv.SetModes(routerModes()) },
		func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
			sh := openShell(t, dial())
			sh.want("r1>")
			sh.send("show x\r")
			sh.want("show x\r\n% Unknown command\r\nr1>")
			sh.send("\n")
			sh.want("")

			// The LF of "enable" must not answer the password prompt, and the
			// LF of the password must not be an empty line in the new mode.
			sh.send("enable\r")
			sh.want("enable\r\nPassword: ")
			sh.send("\n")
			sh.want("")
			sh.send("s3cret\r")
			sh.want("\r\nr1#")
			sh.send("\n")
			sh.want("")
			sh.send("\n")
			sh.want("\r\nr1#")
		})
}

func TestModesAndPasswords(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{
			"up and down", "enable\ns3cret\nconfigure terminal\nend\ndisable\n",
			"r1>enable\r\nPassword: \r\nr1#configure terminal\r\nr1(config)#end\r\nr1#disable\r\nr1>",
		},
		{
			"CRLF pipelined", "enable\r\ns3cret\r\n",
			"r1>enable\r\nPassword: \r\nr1#",
		},
		{
			"one attempt", "enable\nwrong\ns3cret\n",
			"r1>enable\r\nPassword: \r\n% Bad secrets\r\nr1>s3cret\r\n% Unknown command\r\nr1>",
		},
		{
			"empty password is wrong", "enable\n\n",
			"r1>enable\r\nPassword: \r\n% Bad secrets\r\nr1>",
		},
		{
			"line starts a mode only where Next lists it", "end\n",
			"r1>end\r\n% Unknown command\r\nr1>",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bubble(t, func(srv *sshtest.Server) { srv.SetModes(routerModes()) },
				func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
					got, err := play(t, dial(), tc.input)
					if got != tc.want || err != nil {
						t.Errorf("transcript = %q, %v; want %q", got, err, tc.want)
					}
				})
		})
	}
}

func TestPasswordIsNotRecordedOrHooked(t *testing.T) {
	var hooked []string
	bubble(t, func(srv *sshtest.Server) {
		srv.SetModes(routerModes())
		srv.SetOnCommand(func(e *sshtest.Exchange) { hooked = append(hooked, e.Line) })
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		if got, _ := play(t, dial(), "enable\nwrong\nenable\ns3cret\nshow x\n"); strings.Contains(got, "s3cret") || strings.Contains(got, "wrong") {
			t.Errorf("password echoed: %q", got)
		}
		want := []string{"enable", "enable", "show x"}
		if got := lines(srv); !slices.Equal(got, want) {
			t.Errorf("recorded lines = %q, want %q", got, want)
		}
		if !slices.Equal(hooked, want) {
			t.Errorf("hooked lines = %q, want %q", hooked, want)
		}
	})
}

func TestModeWithOutput(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetModes(routerModes())
		srv.SetOutput("enable", "Be careful")
		srv.SetOutput("end", "Leaving")
		srv.SetOnCommand(func(e *sshtest.Exchange) {
			if e.Line == "jump" {
				e.Output, e.NextMode = "", "config"
			}
		})
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		got, _ := play(t, dial(), "enable\nno\njump\nend\n")
		const want = "r1>enable\r\nBe careful\r\nPassword: \r\n% Bad secrets\r\n" +
			"r1>jump\r\nr1(config)#end\r\nLeaving\r\nr1#"
		if got != want {
			t.Errorf("transcript = %q, want %q", got, want)
		}
	})
}

func TestSetModesCopiesBeforeStart(t *testing.T) {
	modes := routerModes()
	bubble(t, func(srv *sshtest.Server) { srv.SetModes(modes) },
		func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
			delete(modes[0].Next, "enable")
			modes[0].Prompt, modes[1].Password = "changed>", "changed"
			got, _ := play(t, dial(), "enable\ns3cret\n")
			if want := "r1>enable\r\nPassword: \r\nr1#"; got != want {
				t.Errorf("transcript = %q, want %q", got, want)
			}
		})
}

func TestExec(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetModes(routerModes())
		srv.SetOutput("show version", "Version\n17.9")
		srv.SetOnCommand(func(e *sshtest.Exchange) {
			switch e.Line {
			case "fail":
				e.Output, e.ExitStatus, e.NextMode = "failed", 3, "nowhere"
			case "raw":
				e.SendRaw([]byte("a\nb"))
				e.ExitStatus = 4
			}
		})
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		conn := dial()
		for _, tc := range []struct {
			line, want string
			status     int
		}{
			{"show version", "Version\r\n17.9", 0},
			{"enable", "% Unknown command", 0},
			{"fail", "failed", 3},
			{"raw", "a\nb", 4},
		} {
			sess, err := conn.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			out, err := sess.Output(tc.line)
			status := 0
			if exit, ok := errors.AsType[*ssh.ExitError](err); ok {
				status = exit.ExitStatus()
			} else if err != nil {
				t.Errorf("%s: %v", tc.line, err)
			}
			if string(out) != tc.want || status != tc.status {
				t.Errorf("%s = %q, status %d; want %q, status %d", tc.line, out, status, tc.want, tc.status)
			}
		}
		if c := srv.Commands()[0]; !c.Exec || c.Mode != "" {
			t.Errorf("exec command = %+v, want Exec true and an empty Mode", c)
		}
	})
}

func TestExecDropStaysOpen(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetOnCommand(func(e *sshtest.Exchange) { e.Drop() })
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		conn := dial()
		sess, err := conn.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var out screen
		sess.Stdout = &out
		if err := sess.Start("show version"); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- sess.Wait() }()
		time.Sleep(24 * time.Hour)
		select {
		case err := <-done:
			t.Fatalf("session ended by itself: %v", err)
		default:
		}
		_ = conn.Close()
		<-done
		if got := out.take(); got != "" {
			t.Errorf("server sent %q after Drop", got)
		}
	})
}

func TestHookReplies(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetOutput("show a", "A")
		srv.SetOnCommand(func(e *sshtest.Exchange) {
			raw := []byte("raw\n#")
			switch e.Line {
			case "show a":
				e.Output += "+hook"
			case "drop":
				e.SendRaw(raw)
				e.Drop()
			case "raw":
				e.Drop()
				e.SendRaw(raw)
				copy(raw, "xxxx")
			case "chunks":
				chunks := []sshtest.Chunk{{Data: "one\n"}, {Data: "two"}}
				e.SendRaw(raw)
				e.SendChunks(chunks...)
				chunks[1].Data = "changed"
			}
		})
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		sh := openShell(t, dial())
		sh.want("device#")
		sh.send("show a\n")
		sh.want("show a\r\nA+hook\r\ndevice#")
		sh.send("drop\n")
		sh.want("drop\r\n")
		sh.send("raw\n")
		sh.want("raw\r\nraw\n#")
		sh.send("chunks\n")
		sh.want("chunks\r\none\ntwo")
		sh.send("show a\n")
		sh.want("show a\r\nA+hook\r\ndevice#")
	})
}

func TestDropKeepsTheModeChange(t *testing.T) {
	stay := false
	bubble(t, func(srv *sshtest.Server) {
		srv.SetModes(routerModes())
		srv.SetOnCommand(func(e *sshtest.Exchange) {
			if e.Line != "enable" {
				return
			}
			e.Drop()
			if stay {
				e.NextMode = ""
			}
		})
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		sh := openShell(t, dial())
		sh.want("r1>")
		sh.send("enable\n")
		sh.want("enable\r\n")
		sh.send("s3cret\n") // taken as the password
		sh.want("\r\nr1#")
		sh.send("disable\n")
		sh.want("disable\r\nr1>")

		stay = true
		sh.send("enable\n")
		sh.want("enable\r\n")
		sh.send("show x\n")
		sh.want("show x\r\n% Unknown command\r\nr1>")
	})
}

func TestCloseConn(t *testing.T) {
	hook := func(e *sshtest.Exchange) {
		e.CloseConn = true
		switch e.Line {
		case "partial":
			e.SendRaw([]byte("half a li"))
		case "drop":
			e.Drop()
		}
	}
	for _, tc := range []struct{ line, shell, exec string }{
		{"full", "device#full\r\n% Unknown command\r\ndevice#", "% Unknown command"},
		{"partial", "device#partial\r\nhalf a li", "half a li"},
		{"drop", "device#drop\r\n", ""},
	} {
		t.Run(tc.line, func(t *testing.T) {
			bubble(t, func(srv *sshtest.Server) { srv.SetOnCommand(hook) },
				func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
					conn := dial()
					got, err := play(t, conn, tc.line+"\nnot reached\n")
					if _, ok := errors.AsType[*ssh.ExitMissingError](err); !ok || got != tc.shell {
						t.Errorf("shell = %q, %v; want %q, ExitMissingError", got, err, tc.shell)
					}
					if _, err := conn.NewSession(); err == nil {
						t.Error("connection still works after CloseConn")
					}
					if got := lines(srv); !slices.Equal(got, []string{tc.line}) {
						t.Errorf("recorded lines = %q, want only %q", got, tc.line)
					}

					sess, err := dial().NewSession()
					if err != nil {
						t.Fatal(err)
					}
					out, err := sess.Output(tc.line)
					if _, ok := errors.AsType[*ssh.ExitMissingError](err); !ok || string(out) != tc.exec {
						t.Errorf("exec = %q, %v; want %q, ExitMissingError", out, err, tc.exec)
					}
				})
		})
	}

	t.Run("tcp", func(t *testing.T) {
		srv := sshtest.NewServer(t)
		srv.SetOnCommand(hook)
		sess, err := dialTCP(t, srv).NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Run("partial"); err == nil {
			t.Error("exec over a cut connection returned no error")
		}
	})
}

func TestSetModesAfterStart(t *testing.T) {
	rec := &recordingTB{TB: t}
	srv := sshtest.NewServer(rec)
	conn := dialTCP(t, srv)
	modes := routerModes()
	srv.SetModes(modes)
	modes[0].Prompt = "changed>"
	modes[0].Next["enable"] = "config"
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		if e.Line == "go" {
			e.Output, e.NextMode = "", "nowhere"
		}
	})
	got, err := play(t, conn, "enable\ns3cret\ngo\n")
	if want := "r1>enable\r\nPassword: \r\nr1#go\r\nr1#"; got != want || err != nil {
		t.Errorf("transcript = %q, %v; want %q", got, err, want)
	}
	if errs := rec.reported(); len(errs) != 1 || !strings.Contains(errs[0], `"nowhere"`) {
		t.Errorf("reported %q, want one error naming the mode", errs)
	}

	defer func() {
		if msg, _ := recover().(string); !strings.Contains(msg, "duplicate mode") {
			t.Errorf("panic = %q, want duplicate mode", msg)
		}
		if got, err := play(t, conn, "disable\n"); err != nil || !strings.HasPrefix(got, "r1>") {
			t.Errorf("after rejected modes: %q, %v; want the old modes", got, err)
		}
	}()
	srv.SetModes([]sshtest.Mode{{Name: "a", Prompt: ">"}, {Name: "a", Prompt: "#"}})
}

func TestSetModesKeepsOpenShells(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) { srv.SetModes(routerModes()) },
		func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
			conn := dial()
			before := openShell(t, conn)
			before.want("r1>")
			srv.SetModes([]sshtest.Mode{{Name: "only", Prompt: "new#"}})

			before.send("enable\ns3cret\n")
			before.want("enable\r\nPassword: \r\nr1#")
			openShell(t, conn).want("new#")
		})
}

// pausingListener accepts connections whose next write after arm reaches the
// client but does not return until resume is closed.
type pausingListener struct {
	net.Listener
	armed  atomic.Bool
	resume chan struct{}
}

func (l *pausingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	return &pausingConn{Conn: c, l: l}, err
}

type pausingConn struct {
	net.Conn
	l *pausingListener
}

func (c *pausingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.l.armed.CompareAndSwap(true, false) {
		<-c.l.resume
	}
	return n, err
}

func TestSetModesRightAfterShellReply(t *testing.T) {
	ln := &pausingListener{}
	bubble(t, func(srv *sshtest.Server) {
		ln.Listener, srv.Listener = srv.Listener, ln
		ln.resume = make(chan struct{})
		srv.SetModes(routerModes())
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		sess, err := dial().NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var out screen
		sess.Stdout = &out
		synctest.Wait()
		ln.armed.Store(true)
		if err := sess.Shell(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if ln.armed.Load() {
			t.Fatal("the server did not write a reply")
		}
		srv.SetModes([]sshtest.Mode{{Name: "only", Prompt: "new#"}})
		close(ln.resume)
		synctest.Wait()
		if got := out.take(); got != "r1>" {
			t.Errorf("open shell printed %q, want the old prompt %q", got, "r1>")
		}
	})
}

func TestUnknownNextModeIsReported(t *testing.T) {
	rec := &recordingTB{TB: t}
	srv := sshtest.NewServer(rec)
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		if e.Line == "go" {
			e.Output, e.NextMode = "", "nowhere"
		}
	})
	got, err := play(t, dialTCP(t, srv), "go\nx\n")
	if want := "device#go\r\ndevice#x\r\n% Unknown command\r\ndevice#"; got != want || err != nil {
		t.Errorf("transcript = %q, %v; want %q", got, err, want)
	}
	if errs := rec.reported(); len(errs) != 1 || !strings.Contains(errs[0], `"nowhere"`) {
		t.Errorf("reported %q, want one error naming the mode", errs)
	}
}

func TestHookPanicAndGoexitEndTheSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fail   func()
		report string
	}{
		{"panic", func() { panic("boom") }, "boom"},
		{"goexit", runtime.Goexit, "Goexit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingTB{TB: t}
			srv := sshtest.NewServer(rec)
			srv.SetOnCommand(func(e *sshtest.Exchange) {
				if e.Line == "bad" {
					tc.fail()
				}
			})
			conn := dialTCP(t, srv)
			got, err := play(t, conn, "bad\nnot reached\n")
			if _, ok := errors.AsType[*ssh.ExitMissingError](err); !ok || got != "device#bad\r\n" {
				t.Errorf("session = %q, %v; want the echo, then ExitMissingError", got, err)
			}
			if got, err := play(t, conn, "ok\n"); err != nil || !strings.HasSuffix(got, "device#") {
				t.Errorf("next session on the connection = %q, %v", got, err)
			}
			if got := lines(srv); !slices.Equal(got, []string{"bad", "ok"}) {
				t.Errorf("recorded lines = %q, want bad and ok", got)
			}
			if errs := rec.reported(); len(errs) != 1 || !strings.Contains(errs[0], tc.report) {
				t.Errorf("reported %q, want one error containing %q", errs, tc.report)
			}
		})
	}
}

func TestStartPanics(t *testing.T) {
	for _, tc := range []struct {
		name string
		srv  func() *sshtest.Server
		want string
	}{
		{"started", func() *sshtest.Server { return sshtest.NewServer(t) }, "already started"},
		{"closed", func() *sshtest.Server { s := sshtest.NewUnstartedServer(t); s.Close(); return s }, "already closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.srv()
			defer srv.Close()
			defer func() {
				msg, _ := recover().(string)
				if !strings.HasPrefix(msg, "sshtest: ") || !strings.Contains(msg, tc.want) {
					t.Errorf("panic = %q, want sshtest: ... %s", msg, tc.want)
				}
			}()
			srv.Start()
		})
	}
}

func TestSetModesPanics(t *testing.T) {
	for _, tc := range []struct {
		name  string
		modes []sshtest.Mode
		want  string
	}{
		{"no name", []sshtest.Mode{{Prompt: ">"}}, "has no Name"},
		{"no prompt", []sshtest.Mode{{Name: "a"}}, "has no Prompt"},
		{"duplicate", []sshtest.Mode{{Name: "a", Prompt: ">"}, {Name: "a", Prompt: "#"}}, "duplicate mode"},
		{"unknown next", []sshtest.Mode{{Name: "a", Prompt: ">", Next: map[string]string{"x": "b"}}}, "unknown mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := sshtest.NewUnstartedServer(t)
			defer func() {
				msg, _ := recover().(string)
				if !strings.HasPrefix(msg, "sshtest: ") || !strings.Contains(msg, tc.want) {
					t.Errorf("panic = %q, want sshtest: ... %s", msg, tc.want)
				}
			}()
			srv.SetModes(tc.modes)
		})
	}
}

func TestSetUser(t *testing.T) {
	srv := sshtest.NewServer(t)
	login := func(cfg *ssh.ClientConfig) error {
		conn, err := ssh.Dial("tcp", srv.Addr, cfg)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	none := srv.ClientConfig("any", "")
	none.Auth = nil
	if err := login(none); err != nil {
		t.Errorf("login without users and password: %v", err)
	}
	srv.SetUser("admin", "right")
	if err := login(srv.ClientConfig("admin", "right")); err != nil {
		t.Errorf("right password: %v", err)
	}
	for _, cfg := range []*ssh.ClientConfig{none, srv.ClientConfig("admin", "wrong"), srv.ClientConfig("bob", "right")} {
		if login(cfg) == nil {
			t.Errorf("login as %q with a bad password worked", cfg.User)
		}
	}
}

func TestSetUserDuringHandshake(t *testing.T) {
	srv := sshtest.NewServer(t)
	cfg := srv.ClientConfig("any", "")
	cfg.Auth = nil
	check := cfg.HostKeyCallback
	cfg.HostKeyCallback = func(host string, addr net.Addr, key ssh.PublicKey) error {
		srv.SetUser("admin", "right")
		return check(host, addr, key)
	}
	if conn, err := ssh.Dial("tcp", srv.Addr, cfg); err == nil {
		_ = conn.Close()
		t.Error("login without a password worked after SetUser")
	}
}

func TestCommands(t *testing.T) {
	bubble(t, func(srv *sshtest.Server) {
		srv.SetModes(routerModes())
		srv.SetOnCommand(func(e *sshtest.Exchange) { e.Line, e.Command.User = "edited", "edited" })
	}, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		conn := dial()
		if _, err := play(t, conn, "enable\ns3cret\n\n show x\n"); err != nil {
			t.Fatal(err)
		}
		sess, err := conn.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.Run("show y"); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		want := []sshtest.Command{
			{Seq: 1, SessionID: 1, User: "admin", Mode: "exec", Line: "enable", ReceivedAt: now},
			{Seq: 2, SessionID: 1, User: "admin", Mode: "privileged", Line: " show x", ReceivedAt: now},
			{Seq: 3, SessionID: 2, User: "admin", Line: "show y", Exec: true, ReceivedAt: now},
		}
		if got := srv.Commands(); !slices.Equal(got, want) {
			t.Errorf("Commands() = %+v, want %+v", got, want)
		}
		srv.ResetCommands()
		if got := srv.Commands(); len(got) != 0 {
			t.Errorf("Commands() after reset = %+v", got)
		}
		if _, err := play(t, conn, "show z\n"); err != nil {
			t.Fatal(err)
		}
		if got := srv.Commands(); len(got) != 1 || got[0].Seq != 4 || got[0].SessionID != 3 {
			t.Errorf("Commands() = %+v, want one with Seq 4 and SessionID 3", got)
		}
	})
}

func TestWaitForCommand(t *testing.T) {
	bubble(t, nil, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		sh := openShell(t, dial())
		sh.send("one\n")
		if got := waitForLine(t, srv, "one"); got.Seq != 1 {
			t.Errorf("command = %+v, want Seq 1", got)
		}
		if got := waitForLine(t, srv, "one"); got.Seq != 1 {
			t.Errorf("already recorded command = %+v, want Seq 1", got)
		}

		type result struct {
			cmd sshtest.Command
			err error
		}
		wait := func(ctx context.Context, line string) <-chan result {
			ch := make(chan result, 1)
			go func() {
				cmd, err := srv.WaitForCommand(ctx, func(c sshtest.Command) bool { return c.Line == line })
				ch <- result{cmd, err}
			}()
			synctest.Wait()
			return ch
		}

		two := wait(t.Context(), "two")
		srv.ResetCommands()
		sh.send("two\n")
		if r := <-two; r.err != nil || r.cmd.Seq != 2 {
			t.Errorf("wait over a reset = %+v, want Seq 2", r)
		}

		ctx, cancel := context.WithCancel(t.Context())
		canceled := wait(ctx, "never")
		cancel()
		if r := <-canceled; !errors.Is(r.err, context.Canceled) {
			t.Errorf("canceled wait: %v", r.err)
		}

		closed := wait(t.Context(), "never")
		srv.Close()
		if r := <-closed; !errors.Is(r.err, net.ErrClosed) {
			t.Errorf("wait after Close: %v", r.err)
		}
	})
}

func TestOtherSSHRequestsAreRefused(t *testing.T) {
	bubble(t, nil, func(t *testing.T, srv *sshtest.Server, dial func() *ssh.Client) {
		conn := dial()
		if _, _, err := conn.OpenChannel("direct-tcpip", nil); err == nil {
			t.Error("direct-tcpip channel accepted")
		}
		sess, err := conn.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := sess.RequestSubsystem("sftp"); err == nil {
			t.Error("subsystem accepted")
		}
		if err := sess.Setenv("LANG", "C"); err != nil {
			t.Errorf("env: %v", err)
		}
		sh := openShell(t, conn)
		for _, req := range []struct {
			name string
			want bool
		}{{"shell", false}, {"exec", false}, {"window-change", true}} {
			payload := ssh.Marshal(struct{ Line string }{"x"})
			if ok, err := sh.sess.SendRequest(req.name, true, payload); ok != req.want || err != nil {
				t.Errorf("%s in a running shell = %v, %v; want %v", req.name, ok, err, req.want)
			}
		}
		sh.want("device#")
	})
}

func TestConcurrentUse(t *testing.T) {
	srv := sshtest.NewServer(t)
	srv.SetOutput("show a", "A")
	stop := make(chan struct{})
	var churn, clients sync.WaitGroup
	for _, f := range []func(){
		func() { srv.SetUser("admin", "admin") },
		func() { srv.SetOutput("show b", "B") },
		func() { srv.SetEcho(true) },
		func() { srv.SetOnCommand(func(e *sshtest.Exchange) { e.ExitStatus = 0 }) },
		func() { srv.Commands() },
		func() { srv.HostKey() },
		func() { srv.ResetCommands() },
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			defer cancel()
			_, _ = srv.WaitForCommand(ctx, func(sshtest.Command) bool { return false })
		},
	} {
		churn.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					f()
					time.Sleep(10 * time.Microsecond)
				}
			}
		})
	}
	for range 4 {
		conn := dialTCP(t, srv)
		for range 4 {
			clients.Go(func() {
				sess, err := conn.NewSession()
				if err != nil {
					t.Error(err)
					return
				}
				sess.Stdin = strings.NewReader("show a\nshow a\n")
				var out screen
				sess.Stdout = &out
				if err := sess.Shell(); err != nil {
					t.Error(err)
					return
				}
				err = sess.Wait()
				if got, want := out.take(), "device#show a\r\nA\r\ndevice#show a\r\nA\r\ndevice#"; got != want || err != nil {
					t.Errorf("transcript = %q, %v; want %q", got, err, want)
				}
			})
		}
	}
	clients.Wait()
	close(stop)
	churn.Wait()
}
