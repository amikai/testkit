package netconf_test

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"nemith.io/netconf"
	"nemith.io/netconf/pool"
	"nemith.io/netconf/rpc"
	"nemith.io/netconf/transport"
	ncssh "nemith.io/netconf/transport/ssh"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/wiretest"
)

func dialNemith(t *testing.T, srv *netconftest.Server, opts ...netconf.SessionOption) *netconf.Session {
	t.Helper()
	tr, err := ncssh.Dial(t.Context(), "tcp", srv.Addr, srv.ClientConfig(user, pass))
	require.NoError(t, err)
	allOpts := append([]netconf.SessionOption{netconf.WithLogger(nil)}, opts...)
	s, err := netconf.NewSessionContext(t.Context(), tr, allOpts...)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.Close(ctx)
	})
	return s
}

type managedWireSSHTransport struct {
	*ncssh.Transport
	client *ssh.Client
}

func (m *managedWireSSHTransport) Close() error {
	err1 := m.Transport.Close()
	err2 := m.client.Close()
	if errors.Is(err2, io.EOF) || errors.Is(err2, net.ErrClosed) {
		err2 = nil
	}
	return errors.Join(err1, err2)
}

func dialNemithWireSSH(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), addr string, cfg *ssh.ClientConfig) (transport.Transport, error) {
	rawConn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if !stop() {
		if err == nil {
			_ = sshConn.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	tr, err := ncssh.NewTransport(client)
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return &managedWireSSHTransport{Transport: tr, client: client}, nil
}

func TestNemithOperations(t *testing.T) {
	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			s := dialNemith(t, srv)
			ctx := t.Context()

			assert.True(t, s.ServerCaps().Has(netconftest.CapCandidate))
			assert.NotZero(t, s.SessionID())

			cfg, err := rpc.GetConfig{Source: rpc.Running}.Call(ctx, s)
			require.NoError(t, err)
			assert.Equal(t, runningCfg, string(cfg))

			data, err := rpc.Get{}.Call(ctx, s)
			require.NoError(t, err)
			assert.Equal(t, runningCfg+stateData, string(data))

			require.NoError(t, rpc.Lock{Target: rpc.Running}.Call(ctx, s))
			require.NoError(t, rpc.EditConfig{Target: rpc.Running, Config: editedCfg}.Call(ctx, s))
			require.NoError(t, rpc.Unlock{Target: rpc.Running}.Call(ctx, s))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			require.NoError(t, rpc.CopyConfig{Source: rpc.Running, Target: rpc.Startup}.Call(ctx, s))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Startup))
			require.NoError(t, rpc.Validate{Source: rpc.Candidate}.Call(ctx, s))
			require.NoError(t, rpc.DiscardChanges{}.Call(ctx, s))
			require.NoError(t, rpc.Commit{}.Call(ctx, s))

			require.NoError(t, s.Close(ctx))
			waitOp(t, srv, "close-session")
			assert.Equal(t, []string{
				"get-config", "get", "lock", "edit-config", "unlock",
				"copy-config", "validate", "discard-changes", "commit", "close-session",
			}, operations(srv))

			sessions := srv.Sessions()
			require.Len(t, sessions, 1)
			assert.Equal(t, user, sessions[0].User)
			assert.Equal(t, fr.caps == nil, sessions[0].Chunked)
		})
	}
}

func TestNemithRPCErrors(t *testing.T) {
	srv := newServer(t, nil)
	a := dialNemith(t, srv)
	b := dialNemith(t, srv)
	ctx := t.Context()

	require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, a))
	err := rpc.Lock{Target: rpc.Candidate}.Call(ctx, b)
	var rerr netconf.RPCError
	require.ErrorAs(t, err, &rerr)
	assert.Equal(t, netconf.ErrLockDenied, rerr.Tag)
	assert.Equal(t, netconf.ErrTypeProtocol, rerr.Type)
	assert.Contains(t, string(rerr.Info), "<session-id>")

	require.NoError(t, rpc.KillSession{SessionID: uint(a.SessionID())}.Call(ctx, b))
	require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, b))

	err = rpc.DeleteConfig{Target: rpc.Running}.Call(ctx, b)
	require.ErrorAs(t, err, &rerr)
	assert.Equal(t, netconf.ErrOperationNotSupported, rerr.Tag)
}

func TestNemithHandlerError(t *testing.T) {
	srv := newServer(t, nil)
	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "commit" {
			r.ReplyError(
				netconftest.RPCError{Type: netconftest.ErrorTypeApplication, Tag: netconftest.ErrorTagOperationFailed, Message: "first"},
				netconftest.RPCError{Type: netconftest.ErrorTypeProtocol, Tag: netconftest.ErrorTagInUse, Message: "second"},
			)
		}
	})
	s := dialNemith(t, srv)

	err := rpc.Commit{}.Call(t.Context(), s)
	var errs netconf.RPCErrors
	require.ErrorAs(t, err, &errs)
	require.Len(t, errs, 2)
	assert.Equal(t, "first", errs[0].Message)
	assert.Equal(t, netconf.ErrInUse, errs[1].Tag)
}

func TestNemithNotification(t *testing.T) {
	type linkDown struct {
		XMLName   xml.Name  `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 notification"`
		EventTime time.Time `xml:"eventTime"`
		Name      string    `xml:"urn:example:interfaces link-down>name"`
	}
	got := make(chan linkDown, 1)
	srv := newServer(t, nil)
	s := dialNemith(t, srv, netconf.WithNotifHandlerFunc(func(_ context.Context, msg *netconf.Message) {
		var n linkDown
		if err := msg.Decode(&n); err == nil {
			got <- n
		}
	}))

	require.NoError(t, rpc.CreateSubscription{}.Call(t.Context(), s))
	require.Equal(t, 1, srv.Notify(event))
	select {
	case n := <-got:
		assert.Equal(t, "eth0", n.Name)
		assert.WithinDuration(t, time.Now(), n.EventTime, time.Minute)
	case <-time.After(10 * time.Second):
		t.Fatal("notification not delivered")
	}
}

func TestNemithServerDisconnect(t *testing.T) {
	srv := newServer(t, nil)
	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "get" {
			r.Disconnect()
		}
	})
	s := dialNemith(t, srv)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err := rpc.Get{}.Call(ctx, s)
	require.Error(t, err)
	assert.False(t, errors.Is(err, context.DeadlineExceeded), "client hung instead of seeing the disconnect: %v", err)
}

func TestNemithConfirmedCommit(t *testing.T) {
	type confirmedTag struct{}
	type commitReq struct {
		XMLName        xml.Name      `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 commit"`
		Confirmed      *confirmedTag `xml:"confirmed,omitempty"`
		ConfirmTimeout uint32        `xml:"confirm-timeout,omitempty"`
		Persist        string        `xml:"persist,omitempty"`
		PersistID      string        `xml:"persist-id,omitempty"`
	}
	type cancelCommitReq struct {
		XMLName   xml.Name `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 cancel-commit"`
		PersistID string   `xml:"persist-id,omitempty"`
	}

	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			a := dialNemith(t, srv)
			ctx := t.Context()

			assert.True(t, a.ServerCaps().Has(netconftest.CapConfirmedCommit))

			require.NoError(t, rpc.EditConfig{Target: rpc.Candidate, Config: editedCfg}.Call(ctx, a))
			var ok rpc.OkReply
			require.NoError(t, a.Call(ctx, commitReq{Confirmed: &confirmedTag{}, ConfirmTimeout: 120}, &ok))
			require.True(t, bool(ok.OK))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			ok = rpc.OkReply{}
			require.NoError(t, a.Call(ctx, cancelCommitReq{}, &ok))
			require.True(t, bool(ok.OK))
			assert.Equal(t, runningCfg, srv.Config(netconftest.Running))

			// Persistent confirmed commit across sessions.
			require.NoError(t, rpc.EditConfig{Target: rpc.Candidate, Config: editedCfg}.Call(ctx, a))
			ok = rpc.OkReply{}
			require.NoError(t, a.Call(ctx, commitReq{
				Confirmed:      &confirmedTag{},
				ConfirmTimeout: 120,
				Persist:        "nemith-p1",
			}, &ok))
			require.True(t, bool(ok.OK))
			require.NoError(t, a.Close(ctx))
			waitOp(t, srv, "close-session")
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			b := dialNemith(t, srv)
			err := b.Call(ctx, cancelCommitReq{}, &ok)
			var rerr netconf.RPCError
			require.ErrorAs(t, err, &rerr)
			assert.Equal(t, string(netconftest.ErrorTagInvalidValue), string(rerr.Tag))

			ok = rpc.OkReply{}
			require.NoError(t, b.Call(ctx, commitReq{PersistID: "nemith-p1"}, &ok))
			require.True(t, bool(ok.OK))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))
		})
	}
}

func TestNemithPool(t *testing.T) {
	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			var dials atomic.Int64
			p := pool.New(func(ctx context.Context) (transport.Transport, error) {
				dials.Add(1)
				return ncssh.Dial(ctx, "tcp", srv.Addr, srv.ClientConfig(user, pass))
			},
				pool.WithMaxSessions(2),
				pool.WithSessionOptions(netconf.WithLogger(nil)),
			)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = p.Close(ctx)
			})

			ctx := t.Context()

			// Lazy dial on first stateless Call, then reuse across stateful Acquire/Release.
			assert.Zero(t, dials.Load())
			cfg, err := rpc.GetConfig{Source: rpc.Running}.Call(ctx, p)
			require.NoError(t, err)
			assert.Equal(t, runningCfg, string(cfg))
			assert.Equal(t, int64(1), dials.Load())

			s1, err := p.Acquire(ctx)
			require.NoError(t, err)
			firstID := s1.SessionID()
			require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, s1))
			require.NoError(t, rpc.EditConfig{Target: rpc.Candidate, Config: editedCfg}.Call(ctx, s1))
			require.NoError(t, rpc.Commit{}.Call(ctx, s1))
			require.NoError(t, rpc.Unlock{Target: rpc.Candidate}.Call(ctx, s1))
			s1.Release()
			assert.ErrorIs(t, s1.Call(ctx, rpc.Get{}, nil), pool.ErrReleased)

			// Re-acquiring reuses the idle session; explicit Session.Close evicts it
			// and releases server-side locks via <close-session>.
			s2, err := p.Acquire(ctx)
			require.NoError(t, err)
			assert.Equal(t, firstID, s2.SessionID())
			assert.Equal(t, int64(1), dials.Load())
			require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, s2))
			require.NoError(t, s2.Close(ctx))

			// Concurrent workers share at most MaxSessions(2) connections, and the
			// candidate lock held by s2 was released when s2 closed.
			var wg sync.WaitGroup
			for range 6 {
				wg.Go(func() {
					got, err := rpc.GetConfig{Source: rpc.Running}.Call(ctx, p)
					assert.NoError(t, err)
					assert.Equal(t, editedCfg, string(got))
				})
			}
			wg.Wait()
			assert.LessOrEqual(t, dials.Load(), int64(3))

			s3, err := p.Acquire(ctx)
			require.NoError(t, err)
			assert.NotEqual(t, firstID, s3.SessionID())
			require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, s3))
			require.NoError(t, rpc.Unlock{Target: rpc.Candidate}.Call(ctx, s3))
			s3.Release()

			require.NoError(t, p.Close(ctx))
			assert.ErrorIs(t, p.Call(ctx, rpc.Get{}, nil), pool.ErrClosed)
		})
	}
}

func TestNemithPoolSynctest(t *testing.T) {
	t.Run("retry_idle_expiry_and_remote_kill_eviction", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			srv := netconftest.NewUnstartedServer()
			srv.Listener = ln
			srv.Start()
			defer srv.Close()
			srv.SetUser(user, pass)
			srv.SetConfig(netconftest.Running, runningCfg)

			sshCfg := srv.ClientConfig(user, pass)
			var dials atomic.Int64
			var transientFailures atomic.Int64
			transientFailures.Store(2)

			p := pool.New(func(ctx context.Context) (transport.Transport, error) {
				dials.Add(1)
				if transientFailures.Add(-1) >= 0 {
					return nil, errors.New("transient dial failure")
				}
				return dialNemithWireSSH(ctx, ln.DialContext, srv.Addr, sshCfg)
			},
				pool.WithMaxSessions(2),
				pool.WithIdleTimeout(30*time.Second),
				pool.WithAcquireRetry(func(attempt int, _ error) (time.Duration, bool) {
					return time.Duration(attempt) * 5 * time.Second, attempt < 4
				}),
				pool.WithSessionOptions(netconf.WithLogger(nil)),
			)
			defer func() { _ = p.Close(t.Context()) }()

			ctx := t.Context()
			start := time.Now()
			cfg, err := rpc.GetConfig{Source: rpc.Running}.Call(ctx, p)
			require.NoError(t, err)
			assert.Equal(t, runningCfg, string(cfg))
			assert.Equal(t, 15*time.Second, time.Since(start))
			assert.Equal(t, int64(3), dials.Load())

			// Advance virtual clock past idle timeout; pool expires the idle session.
			time.Sleep(31 * time.Second)
			synctest.Wait()

			s1, err := p.Acquire(ctx)
			require.NoError(t, err)
			assert.Equal(t, int64(4), dials.Load())
			id1 := s1.SessionID()
			require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, s1))

			// NETCONF rpc-error (lock-denied) does not mark the session broken.
			s2, err := p.Acquire(ctx)
			require.NoError(t, err)
			id2 := s2.SessionID()
			err = rpc.Lock{Target: rpc.Candidate}.Call(ctx, s2)
			var rerr netconf.RPCError
			require.ErrorAs(t, err, &rerr)
			assert.Equal(t, netconf.ErrLockDenied, rerr.Tag)
			s2.Release()

			s2Again, err := p.Acquire(ctx)
			require.NoError(t, err)
			assert.Equal(t, id2, s2Again.SessionID())
			assert.Equal(t, int64(5), dials.Load())

			// Kill s1 while idle; acquiring another session evicts dead s1 and dials #6.
			s1.Release()
			require.NoError(t, rpc.KillSession{SessionID: uint(id1)}.Call(ctx, s2Again))
			synctest.Wait()

			s3, err := p.Acquire(ctx)
			require.NoError(t, err)
			assert.NotEqual(t, id1, s3.SessionID())
			assert.Equal(t, int64(6), dials.Load())
			require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, s3))
			require.NoError(t, rpc.Unlock{Target: rpc.Candidate}.Call(ctx, s3))
			s3.Release()
			s2Again.Release()
		})
	})

	t.Run("stalled_rpc_eviction_and_close_deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			var stallGet, stallClose atomic.Bool
			srv := netconftest.NewUnstartedServer()
			srv.Listener = ln
			srv.Start()
			defer srv.Close()
			srv.SetUser(user, pass)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetState(stateData)
			srv.SetRPCHandler(func(r *netconftest.Request) {
				if (r.Operation == "get" && stallGet.Load()) ||
					(r.Operation == "close-session" && stallClose.Load()) {
					r.Delay = time.Hour
				}
			})

			sshCfg := srv.ClientConfig(user, pass)
			var dials atomic.Int64
			p := pool.New(func(ctx context.Context) (transport.Transport, error) {
				dials.Add(1)
				return dialNemithWireSSH(ctx, ln.DialContext, srv.Addr, sshCfg)
			},
				pool.WithMaxSessions(1),
				pool.WithSessionOptions(netconf.WithLogger(nil)),
			)

			data, err := rpc.Get{}.Call(t.Context(), p)
			require.NoError(t, err)
			assert.Equal(t, runningCfg+stateData, string(data))
			assert.Equal(t, int64(1), dials.Load())

			// Timed-out Call aborts the stalled session and frees the single slot.
			stallGet.Store(true)
			callCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			_, err = rpc.Get{}.Call(callCtx, p)
			require.ErrorIs(t, err, context.DeadlineExceeded)

			stallGet.Store(false)
			data, err = rpc.Get{}.Call(t.Context(), p)
			require.NoError(t, err)
			assert.Equal(t, runningCfg+stateData, string(data))
			assert.Equal(t, int64(2), dials.Load())

			// Stalled <close-session> respects Pool.Close deadline and aborts transport.
			stallClose.Store(true)
			closeCtx, closeCancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer closeCancel()
			start := time.Now()
			require.ErrorIs(t, p.Close(closeCtx), context.DeadlineExceeded)
			assert.Equal(t, 3*time.Second, time.Since(start))
		})
	})
}
