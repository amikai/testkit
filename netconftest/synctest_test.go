package netconftest_test

import (
	"bufio"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/wiretest"
)

func TestSynctestPipeListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := netconftest.NewUnstartedServer(t)
		srv.Listener = ln
		srv.Start()
		defer srv.Close()
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetOnRPC(func(r *netconftest.Request) { r.Delay = time.Hour })

		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		c := dialConn(t, srv, conn)
		c.hello(bothBases...)

		start := time.Now()
		got := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)
		if got != runningCfg {
			t.Errorf("get-config = %q", got)
		}
		if d := time.Since(start); d != time.Hour {
			t.Errorf("virtual delay = %v, want 1h", d)
		}
		_ = conn.Close()
	})
}

func newPipeServer(t *testing.T) (*netconftest.Server, func() *client) {
	return startPipeServer(t, netconftest.NewUnstartedServer(t))
}

// newStandalonePipeServer is newPipeServer for tests that make the server
// report an error, which must not fail t.
func newStandalonePipeServer(t *testing.T) (*netconftest.Server, func() *client) {
	srv := netconftest.NewUnstartedServer(nil)
	t.Cleanup(srv.Close)
	return startPipeServer(t, srv)
}

func startPipeServer(t *testing.T, srv *netconftest.Server) (*netconftest.Server, func() *client) {
	ln := wiretest.NewPipeListener()
	srv.Listener = ln
	srv.Start()
	return srv, func() *client {
		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		c := dialConn(t, srv, conn)
		c.hello(bothBases...)
		return c
	}
}

func TestSynctestDisconnectReleasesDelayedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		a, b := dial(), dial()
		a.rpc(`<lock><target><running/></target></lock>`).ok(t)
		entered := make(chan struct{})
		srv.SetOnRPC(func(r *netconftest.Request) {
			if r.Operation == "get" {
				r.Delay = time.Hour
				close(entered)
			}
		})
		a.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
		<-entered
		_ = a.conn.Close()
		synctest.Wait()
		b.rpc(`<lock><target><running/></target></lock>`).ok(t)
	})
}

func TestSynctestCloseStopsPendingCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)
		c := dial()
		entered, release := make(chan struct{}), make(chan struct{})
		srv.SetOnRPC(func(*netconftest.Request) {
			close(entered)
			<-release
		})
		c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><commit/></rpc>`)
		<-entered
		done := make(chan struct{})
		go func() { srv.Close(); close(done) }()
		synctest.Wait()
		close(release)
		<-done
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Errorf("commit ran after Close: running = %q", got)
		}
		if got := srv.RPCs(); len(got) != 0 {
			t.Errorf("RPC recorded after Close: %+v", got)
		}
	})
}

func TestHalfCloseStillReceivesDelayedReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := netconftest.NewUnstartedServer(t)
		srv.Listener = ln
		srv.Start()
		defer srv.Close()
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetOnRPC(func(r *netconftest.Request) {
			if r.Operation == "get" {
				r.Delay = time.Second
			}
		})

		rawConn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		sc, chans, reqs, err := ssh.NewClientConn(rawConn, srv.Addr, srv.ClientConfig("admin", "admin"))
		if err != nil {
			t.Fatal(err)
		}
		clientConn := ssh.NewClient(sc, chans, reqs)
		defer clientConn.Close()

		ch, chReqs, err := clientConn.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		exitStatus := make(chan uint32, 1)
		go func() {
			for r := range chReqs {
				if r.Type == "exit-status" && len(r.Payload) == 4 {
					exitStatus <- uint32(r.Payload[0])<<24 | uint32(r.Payload[1])<<16 | uint32(r.Payload[2])<<8 | uint32(r.Payload[3])
				}
			}
		}()
		if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); err != nil || !ok {
			t.Fatalf("subsystem: ok=%v err=%v", ok, err)
		}
		r := bufio.NewReader(ch)
		c := &client{t: t, conn: clientConn, w: ch, r: r, nextID: 1}
		c.hello(netconftest.CapBase10)
		c.send(`<rpc xmlns="` + baseNS + `" message-id="half"><get/></rpc>`)
		if err := ch.CloseWrite(); err != nil {
			t.Fatal(err)
		}

		reply := parseReply(t, c.recv())
		if got := reply.data(t); got != runningCfg {
			t.Errorf("data = %q, want %q", got, runningCfg)
		}
		c.expectClosed()
		if st := <-exitStatus; st != 0 {
			t.Errorf("exit-status = %d, want 0", st)
		}
	})
}

type deferredFaultListener struct {
	*wiretest.PipeListener
	accepted chan *wiretest.FaultConn
}

func newDeferredFaultListener() *deferredFaultListener {
	return &deferredFaultListener{
		PipeListener: wiretest.NewPipeListener(),
		accepted:     make(chan *wiretest.FaultConn, 1),
	}
}

func (l *deferredFaultListener) Accept() (net.Conn, error) {
	c, err := l.PipeListener.Accept()
	if err != nil {
		return nil, err
	}
	fc := wiretest.WrapConn(c, wiretest.StreamFault{})
	l.accepted <- fc
	return fc, nil
}

func TestSynctestOutboundFaultDelayWithConcurrentNotify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fln := newDeferredFaultListener()
		srv := netconftest.NewUnstartedServer(t)
		srv.Listener = fln
		srv.Start()
		defer srv.Close()
		srv.SetConfig(netconftest.Running, runningCfg)

		rawConn, err := fln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		c := dialConn(t, srv, rawConn)
		fc := <-fln.accepted
		c.hello(netconftest.CapBase11)
		c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/>`).ok(t)
		synctest.Wait()

		fc.SetFault(wiretest.StreamFault{
			Delay:     5 * time.Millisecond,
			Direction: wiretest.DirOutbound,
		})
		start := time.Now()

		if got := srv.Notify(`<ev xmlns="urn:example"/>`); got != 1 {
			t.Fatalf("Notify = %d, want 1", got)
		}
		c.send(`<rpc xmlns="` + baseNS + `" message-id="c1"><get-config><source><running/></source></get-config></rpc>`)

		sawNotif, sawReply := false, false
		for range 2 {
			frame := c.recv()
			if frame[1] == 'n' {
				sawNotif = true
			} else if parseReply(t, frame).data(t) == runningCfg {
				sawReply = true
			}
		}
		if !sawNotif || !sawReply {
			t.Fatalf("sawNotif=%v sawReply=%v, want both true", sawNotif, sawReply)
		}
		if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
			t.Fatalf("virtual elapsed = %v, want >= 10ms", elapsed)
		}
	})
}

func TestSynctestConfirmedCommitDefaultTimeoutRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)

		c := dial()
		start := time.Now()
		c.rpc(`<commit><confirmed/></commit>`).ok(t)
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("running immediately after confirmed commit = %q, want %q", got, otherCfg)
		}

		time.Sleep(599 * time.Second)
		synctest.Wait()
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("running rolled back early at 599s: %q", got)
		}

		time.Sleep(time.Second)
		synctest.Wait()
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("running at 600s = %q, want rollback to %q", got, runningCfg)
		}
		if got := srv.Config(netconftest.Candidate); got != runningCfg {
			t.Fatalf("candidate at 600s = %q, want %q", got, runningCfg)
		}
		if d := time.Since(start); d != 600*time.Second {
			t.Fatalf("virtual elapsed = %v, want 600s", d)
		}
	})
}

func TestSynctestRejectedRenewalKeepsOriginalTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)
		a, b := dial(), dial()
		a.rpc(`<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>`).ok(t)
		time.Sleep(30 * time.Second)
		synctest.Wait()
		b.rpc(`<commit><confirmed/><confirm-timeout>120</confirm-timeout></commit>`).err(t, "in-use")
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("early rollback at 59s after rejected renewal: %q", got)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("running at original 60s timeout = %q, want %q", got, runningCfg)
		}
	})
}

func TestSynctestConfirmedCommitConfirmStopsTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)

		c := dial()
		c.rpc(`<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>`).ok(t)

		time.Sleep(30 * time.Second)
		synctest.Wait()
		c.rpc(`<commit/>`).ok(t)

		time.Sleep(600 * time.Second)
		synctest.Wait()
		if got := srv.Config(netconftest.Running); got != otherCfg {
			t.Fatalf("confirmed configuration rolled back after confirming commit: %q", got)
		}
	})
}

func TestSynctestConfirmedCommitFollowUpPreservesInitialRollback(t *testing.T) {
	const thirdCfg = `<system xmlns="urn:example:sys"><hostname>r2</hostname></system>`

	synctest.Test(t, func(t *testing.T) {
		srv, dial := newPipeServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)

		c := dial()
		c.rpc(`<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>`).ok(t)

		time.Sleep(45 * time.Second)
		synctest.Wait()

		c.rpc(`<copy-config><target><candidate/></target><source><config>` + thirdCfg + `</config></source></copy-config>`).ok(t)
		c.rpc(`<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>`).ok(t)
		if got := srv.Config(netconftest.Running); got != thirdCfg {
			t.Fatalf("running after follow-up confirmed commit = %q, want %q", got, thirdCfg)
		}

		// 45s + 30s = 75s (> original 60s), proving the follow-up reset the timer.
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if got := srv.Config(netconftest.Running); got != thirdCfg {
			t.Fatalf("follow-up timer expired early: running = %q", got)
		}

		// 30s more reaches 60s since the follow-up; rollback must restore pre-initial runningCfg.
		time.Sleep(30 * time.Second)
		synctest.Wait()
		if got := srv.Config(netconftest.Running); got != runningCfg {
			t.Fatalf("follow-up rollback = %q, want pre-initial %q", got, runningCfg)
		}
	})
}

func TestSynctestConfirmedCommitSessionTerminationRollback(t *testing.T) {
	for _, mode := range []string{"close-session", "kill-session", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, dial := newPipeServer(t)
				srv.SetConfig(netconftest.Running, runningCfg)
				srv.SetConfig(netconftest.Candidate, otherCfg)

				a, b := dial(), dial()
				a.rpc(`<commit><confirmed/></commit>`).ok(t)
				if got := srv.Config(netconftest.Running); got != otherCfg {
					t.Fatalf("running after confirmed commit = %q, want %q", got, otherCfg)
				}

				switch mode {
				case "close-session":
					a.rpc(`<close-session/>`).ok(t)
					a.expectClosed()
				case "kill-session":
					b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
					a.expectClosed()
				case "disconnect":
					_ = a.conn.Close()
				}
				synctest.Wait()

				if got := srv.Config(netconftest.Running); got != runningCfg {
					t.Fatalf("%s did not immediately roll back non-persistent confirmed commit: running = %q", mode, got)
				}
			})
		})
	}
}

func TestSynctestRollbackKeepsCandidateEdits(t *testing.T) {
	const stagedCfg = `<system xmlns="urn:example:sys"><hostname>staged</hostname></system>`
	for _, mode := range []string{"cancel-commit", "timeout", "close-session", "kill-session", "disconnect"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, dial := newPipeServer(t)
				srv.SetConfig(netconftest.Running, runningCfg)
				srv.SetConfig(netconftest.Candidate, otherCfg)

				a, b := dial(), dial()
				a.rpc(`<commit><confirmed/></commit>`).ok(t)
				b.rpc(`<copy-config><target><candidate/></target><source><config>` + stagedCfg + `</config></source></copy-config>`).ok(t)

				switch mode {
				case "cancel-commit":
					a.rpc(`<cancel-commit/>`).ok(t)
				case "timeout":
					time.Sleep(600 * time.Second)
				case "close-session":
					a.rpc(`<close-session/>`).ok(t)
				case "kill-session":
					b.rpc(`<kill-session><session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`).ok(t)
				case "disconnect":
					_ = a.conn.Close()
				}
				synctest.Wait()

				if got := srv.Config(netconftest.Running); got != runningCfg {
					t.Errorf("running after rollback = %q, want %q", got, runningCfg)
				}
				if got := srv.Config(netconftest.Candidate); got != stagedCfg {
					t.Fatalf("rollback dropped another session's edits: candidate = %q, want %q", got, stagedCfg)
				}
				b.rpc(`<commit/>`).ok(t)
				if got := srv.Config(netconftest.Running); got != stagedCfg {
					t.Errorf("running after commit = %q, want %q", got, stagedCfg)
				}
			})
		})
	}
}

func TestSynctestConfirmedCommitPersistLifecycle(t *testing.T) {
	t.Run("confirm_from_new_session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, dial := newPipeServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)

			a := dial()
			a.rpc(`<commit><confirmed/><confirm-timeout>120</confirm-timeout><persist>tok-42</persist></commit>`).ok(t)
			a.rpc(`<close-session/>`).ok(t)
			a.expectClosed()
			synctest.Wait()

			if got := srv.Config(netconftest.Running); got != otherCfg {
				t.Fatalf("persistent confirmed commit rolled back on close-session: %q", got)
			}

			time.Sleep(50 * time.Second)
			synctest.Wait()

			b := dial()
			b.rpc(`<commit/>`).err(t, "invalid-value")
			b.rpc(`<commit><persist-id>wrong</persist-id></commit>`).err(t, "invalid-value")
			b.rpc(`<commit><persist-id>tok-42</persist-id></commit>`).ok(t)

			time.Sleep(200 * time.Second)
			synctest.Wait()
			if got := srv.Config(netconftest.Running); got != otherCfg {
				t.Fatalf("confirmed persistent commit rolled back after confirm: %q", got)
			}
		})
	})

	t.Run("cancel_from_new_session", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, dial := newPipeServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)

			a := dial()
			a.rpc(`<commit><confirmed/><persist>tok-cancel</persist></commit>`).ok(t)
			_ = a.conn.Close()
			synctest.Wait()

			b := dial()
			b.rpc(`<cancel-commit/>`).err(t, "invalid-value")
			b.rpc(`<cancel-commit><persist-id>wrong</persist-id></cancel-commit>`).err(t, "invalid-value")
			b.rpc(`<cancel-commit><persist-id>tok-cancel</persist-id></cancel-commit>`).ok(t)
			if got := srv.Config(netconftest.Running); got != runningCfg {
				t.Fatalf("running after persistent cancel-commit = %q, want %q", got, runningCfg)
			}
		})
	})

	t.Run("timeout_after_disconnect", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, dial := newPipeServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)

			a := dial()
			a.rpc(`<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist>tok-exp</persist></commit>`).ok(t)
			_ = a.conn.Close()
			synctest.Wait()

			time.Sleep(89 * time.Second)
			synctest.Wait()
			if got := srv.Config(netconftest.Running); got != otherCfg {
				t.Fatalf("persistent commit rolled back early at 89s: %q", got)
			}

			time.Sleep(time.Second)
			synctest.Wait()
			if got := srv.Config(netconftest.Running); got != runningCfg {
				t.Fatalf("unconfirmed persistent commit did not roll back at 90s: %q", got)
			}
		})
	})

	t.Run("followup_preserve_rotate_and_upgrade_persist", func(t *testing.T) {
		const (
			thirdCfg  = `<system xmlns="urn:example:sys"><hostname>r2</hostname></system>`
			fourthCfg = `<system xmlns="urn:example:sys"><hostname>r3</hostname></system>`
		)

		synctest.Test(t, func(t *testing.T) {
			srv, dial := newPipeServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)

			// 1. Start ephemeral confirmed commit (60s), then upgrade to persistent ("p-1", 90s) and disconnect.
			a := dial()
			a.rpc(`<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>`).ok(t)
			time.Sleep(40 * time.Second)
			synctest.Wait()

			a.rpc(`<copy-config><target><candidate/></target><source><config>` + thirdCfg + `</config></source></copy-config>`).ok(t)
			a.rpc(`<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist>p-1</persist></commit>`).ok(t)
			_ = a.conn.Close()
			synctest.Wait()

			if got := srv.Config(netconftest.Running); got != thirdCfg {
				t.Fatalf("upgraded persistent commit rolled back on disconnect: %q", got)
			}

			// 2. Follow-up from b keeping original persist ("p-1", 90s), then disconnect.
			time.Sleep(50 * time.Second)
			synctest.Wait()
			b := dial()
			b.rpc(`<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist-id>p-1</persist-id></commit>`).ok(t)
			_ = b.conn.Close()
			synctest.Wait()

			// 3. Follow-up from c rotating persist ("p-1" -> "p-2", 60s), then let it expire to verify pre-initial rollback.
			time.Sleep(50 * time.Second)
			synctest.Wait()
			c := dial()
			c.rpc(`<copy-config><target><candidate/></target><source><config>` + fourthCfg + `</config></source></copy-config>`).ok(t)
			c.rpc(`<commit><confirmed/><confirm-timeout>60</confirm-timeout><persist>p-2</persist><persist-id>p-1</persist-id></commit>`).ok(t)
			c.rpc(`<commit><persist-id>p-1</persist-id></commit>`).err(t, "invalid-value")
			_ = c.conn.Close()
			synctest.Wait()

			time.Sleep(59 * time.Second)
			synctest.Wait()
			if got := srv.Config(netconftest.Running); got != fourthCfg {
				t.Fatalf("rotated persistent commit rolled back early at 59s: %q", got)
			}

			time.Sleep(time.Second)
			synctest.Wait()
			if got := srv.Config(netconftest.Running); got != runningCfg {
				t.Fatalf("expired chained persistent commit rolled back to %q, want pre-initial %q", got, runningCfg)
			}
		})
	})
}
