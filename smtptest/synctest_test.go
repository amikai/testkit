package smtptest_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func TestSynctestInMemoryListener(t *testing.T) {
	t.Run("Plaintext", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := smtptest.NewUnstartedServer()
			srv.Listener = ln
			srv.Start()
			defer srv.Close()

			conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			c, err := smtp.NewClient(conn, "localhost")
			if err != nil {
				t.Fatal(err)
			}
			deliver(t, c, "a@example.com", "b@example.com", "in bubble\r\n")
			if err := c.Quit(); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			msgs, err := srv.Wait(ctx, 1)
			if err != nil {
				t.Fatal(err)
			}
			if string(msgs[0].Data) != "in bubble\r\n" || msgs[0].RemoteAddr == "" {
				t.Fatalf("message = %+v", msgs[0])
			}
		})
	})

	t.Run("STARTTLS", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := smtptest.NewUnstartedServer()
			srv.Listener = ln
			srv.TLS = &tls.Config{}
			srv.Start()
			defer srv.Close()

			conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			c, err := smtp.NewClient(conn, "localhost")
			if err != nil {
				t.Fatal(err)
			}
			if err := c.StartTLS(srv.ClientTLSConfig()); err != nil {
				t.Fatalf("STARTTLS inside synctest: %v", err)
			}
			deliver(t, c, "a@example.com", "b@example.com", "secure bubble\r\n")
			if err := c.Quit(); err != nil {
				t.Fatalf("Quit after STARTTLS: %v", err)
			}

			msgs, err := srv.Wait(t.Context(), 1)
			if err != nil {
				t.Fatal(err)
			}
			if msgs[0].TLS == nil {
				t.Fatal("Message.TLS is nil after STARTTLS")
			}
		})
	})

	t.Run("ImplicitTLS", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := smtptest.NewUnstartedServer()
			srv.Listener = ln
			srv.StartTLS()
			defer srv.Close()

			conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			c, err := smtp.NewClient(tls.Client(conn, srv.ClientTLSConfig()), "localhost")
			if err != nil {
				t.Fatal(err)
			}
			deliver(t, c, "a@example.com", "b@example.com", "implicit bubble\r\n")
			if err := c.Quit(); err != nil {
				t.Fatalf("Quit over implicit TLS: %v", err)
			}

			msgs, err := srv.Wait(t.Context(), 1)
			if err != nil {
				t.Fatal(err)
			}
			if msgs[0].TLS == nil {
				t.Fatal("Message.TLS is nil over implicit TLS")
			}
		})
	})

	t.Run("CloseInterruptsTLSQuit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := smtptest.NewUnstartedServer()
			srv.Listener = ln
			srv.StartTLS()

			conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			w := newWire(t, tls.Client(conn, srv.ClientTLSConfig()))
			w.expect(220)
			w.cmd("QUIT", 221)
			synctest.Wait()

			start := time.Now()
			srv.Close()
			if d := time.Since(start); d != 0 {
				t.Fatalf("Close waited %v for the TLS QUIT shutdown", d)
			}
		})
	})

	t.Run("DelayOnVirtualClock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := smtptest.NewUnstartedServer()
			srv.Listener = ln
			srv.SetOnExchange(func(ex *smtptest.Exchange) {
				switch {
				case ex.Stage == smtptest.StageGreeting:
					ex.Delay = 30 * time.Second
				case ex.Verb == "NOOP":
					ex.Delay = 2 * time.Minute
				}
			})
			srv.Start()
			defer srv.Close()

			conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			c, err := smtp.NewClient(conn, "localhost")
			if err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d != 30*time.Second {
				t.Fatalf("greeting arrived after %v, want 30s", d)
			}
			start = time.Now()
			if err := c.Noop(); err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d != 2*time.Minute {
				t.Fatalf("NOOP reply arrived after %v, want 2m", d)
			}
			_ = c.Close()
		})
	})
}

func TestSynctestCloseWhileBlocked(t *testing.T) {
	cases := map[string]func(*smtptest.Server){
		"ImplicitTLSHandshake": (*smtptest.Server).StartTLS,
		"GreetingWrite":        (*smtptest.Server).Start,
	}
	for name, start := range cases {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ln := wiretest.NewPipeListener()
				srv := smtptest.NewUnstartedServer()
				srv.Listener = ln
				start(srv)

				conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				synctest.Wait()

				begin := time.Now()
				srv.Close()
				if d := time.Since(begin); d != 0 {
					t.Fatalf("Close took %v", d)
				}
			})
		})
	}
}

func TestSynctestTLSQuitSendsCloseNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := smtptest.NewUnstartedServer()
		srv.Listener = ln
		srv.StartTLS()
		defer srv.Close()

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		tc := tls.Client(conn, srv.ClientTLSConfig())
		w := newWire(t, tc)
		w.expect(220)
		w.cmd("QUIT", 221)

		start := time.Now()
		if _, err := io.Copy(io.Discard, tc); err != nil {
			t.Fatalf("read after 221 = %v, want io.EOF from close_notify", err)
		}
		if d := time.Since(start); d >= time.Second/2 {
			t.Fatalf("close_notify arrived after %v", d)
		}
	})
}

type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetDeadline(time.Time) error      { return os.ErrNoDeadline }
func (noDeadlineConn) SetReadDeadline(time.Time) error  { return os.ErrNoDeadline }
func (noDeadlineConn) SetWriteDeadline(time.Time) error { return os.ErrNoDeadline }

type noDeadlineListener struct{ *wiretest.PipeListener }

func (l noDeadlineListener) Accept() (net.Conn, error) {
	c, err := l.PipeListener.Accept()
	if err != nil {
		return nil, err
	}
	return noDeadlineConn{c}, nil
}

func TestSynctestTLSQuitWithoutDeadlineSupport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := smtptest.NewUnstartedServer()
		srv.Listener = noDeadlineListener{ln}
		srv.StartTLS()
		defer srv.Close()

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tc := tls.Client(conn, srv.ClientTLSConfig())
		tp := textproto.NewConn(tc)
		if _, _, err := tp.ReadResponse(220); err != nil {
			t.Fatal(err)
		}
		if err := tp.PrintfLine("QUIT"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := tp.ReadResponse(221); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, tc); err != nil {
			t.Fatalf("read after 221 = %v, want io.EOF from close_notify", err)
		}

		// Without read-deadline support the server closes right after sending
		// close_notify instead of waiting on a client that never closes.
		start := time.Now()
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("raw read = %v, want io.EOF after the server closes", err)
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("server held the connection for %v after QUIT", d)
		}
	})
}

func TestPipeListenerAddr(t *testing.T) {
	ln := wiretest.NewPipeListener()
	srv := smtptest.NewUnstartedServer()
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	if srv.Addr != "localhost:0" {
		t.Fatalf("Server.Addr = %q", srv.Addr)
	}
	if name := srv.ClientTLSConfig().ServerName; name != "localhost" {
		t.Fatalf("ClientTLSConfig().ServerName = %q", name)
	}
}

func TestSynctestWireFaultMidStreamDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
			Delay:                20 * time.Millisecond,
			DisconnectAfterBytes: 350,
		})
		srv := smtptest.NewUnstartedServer()
		srv.Listener = fln
		srv.Start()
		defer srv.Close()

		conn, err := fln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		start := time.Now()
		c, err := smtp.NewClient(conn, "localhost")
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if err := c.Mail("a@example.com"); err != nil {
			t.Fatalf("MAIL: %v", err)
		}
		if err := c.Rcpt("b@example.com"); err != nil {
			t.Fatalf("RCPT: %v", err)
		}
		wc, err := c.Data()
		if err != nil {
			t.Fatalf("DATA: %v", err)
		}
		if d := time.Since(start); d != 9*20*time.Millisecond {
			t.Fatalf("SMTP handshake elapsed = %v, want 180ms", d)
		}

		body := strings.Repeat("payload line\r\n", 40)
		_, writeErr := io.WriteString(wc, body)
		closeErr := wc.Close()
		if writeErr == nil && closeErr == nil {
			t.Fatal("expected mid-DATA disconnect error, got nil")
		}

		synctest.Wait()
		if got := srv.Count(); got != 0 {
			t.Fatalf("Count after mid-DATA disconnect = %d, want 0", got)
		}
	})
}
