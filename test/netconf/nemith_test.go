package netconf_test

import (
	"context"
	"encoding/xml"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"nemith.io/netconf"
	"nemith.io/netconf/rpc"
	ncssh "nemith.io/netconf/transport/ssh"

	"github.com/amikai/testkit/netconftest"
)

// dialNemith never calls Session.Close: in nemith v0.0.4 it races with the
// receive loop, both calling Transport.Close, which the race detector flags
// inside x/crypto/ssh. Closing the ssh.Client leaves the receive loop as the
// only caller.
func dialNemith(t *testing.T, srv *netconftest.Server, opts ...netconf.SessionOption) *netconf.Session {
	t.Helper()
	client, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig(user, pass))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	tr, err := ncssh.NewTransport(client)
	require.NoError(t, err)
	s, err := netconf.NewSession(tr, opts...)
	require.NoError(t, err)
	return s
}

func closeSession(ctx context.Context, s *netconf.Session) error {
	var reply rpc.OkReply
	if err := s.Exec(ctx, struct {
		XMLName xml.Name `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 close-session"`
	}{}, &reply); err != nil {
		return err
	}
	if !reply.OK {
		return errors.New("close-session: <ok/> not received")
	}
	return nil
}

func TestNemithOperations(t *testing.T) {
	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			s := dialNemith(t, srv)
			ctx := t.Context()

			assert.True(t, s.ServerCaps().Has(netconftest.CapCandidate))
			assert.NotZero(t, s.SessionID())

			cfg, err := rpc.GetConfig{Source: rpc.Running}.Exec(ctx, s)
			require.NoError(t, err)
			assert.Equal(t, runningCfg, string(cfg))

			data, err := (&rpc.Get{}).Exec(ctx, s)
			require.NoError(t, err)
			assert.Equal(t, runningCfg+stateData, string(data))

			require.NoError(t, rpc.Lock{Target: rpc.Running}.Exec(ctx, s))
			require.NoError(t, rpc.EditConfig{Target: rpc.Running, Config: editedCfg}.Exec(ctx, s))
			require.NoError(t, rpc.Unlock{Target: rpc.Running}.Exec(ctx, s))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			require.NoError(t, rpc.CopyConfig{Source: rpc.Running, Target: rpc.Startup}.Exec(ctx, s))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Startup))
			require.NoError(t, rpc.Validate{Source: rpc.Candidate}.Exec(ctx, s))
			require.NoError(t, rpc.DiscardChanges{}.Exec(ctx, s))
			require.NoError(t, rpc.Commit{}.Exec(ctx, s))

			require.NoError(t, closeSession(ctx, s))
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

	require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Exec(ctx, a))
	err := rpc.Lock{Target: rpc.Candidate}.Exec(ctx, b)
	var rerr netconf.RPCError
	require.ErrorAs(t, err, &rerr)
	assert.Equal(t, netconf.ErrLockDenied, rerr.Tag)
	assert.Equal(t, netconf.ErrTypeProtocol, rerr.Type)
	assert.Contains(t, string(rerr.Info), "<session-id>")

	// rpc.KillSession in nemith v0.0.4 marshals as <Operation>, which the
	// server rightly rejects, so send the operation directly.
	var ok rpc.OkReply
	require.NoError(t, b.Exec(ctx, struct {
		XMLName   xml.Name `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 kill-session"`
		SessionID uint64   `xml:"session-id"`
	}{SessionID: a.SessionID()}, &ok))
	require.True(t, bool(ok.OK))
	require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Exec(ctx, b))

	err = rpc.DeleteConfig{Target: rpc.Running}.Exec(ctx, b)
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

	err := rpc.Commit{}.Exec(t.Context(), s)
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

	require.NoError(t, (&rpc.CreateSubscription{}).Exec(t.Context(), s))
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
	_, err := (&rpc.Get{}).Exec(ctx, s)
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

			require.NoError(t, rpc.EditConfig{Target: rpc.Candidate, Config: editedCfg}.Exec(ctx, a))
			var ok rpc.OkReply
			require.NoError(t, a.Exec(ctx, commitReq{Confirmed: &confirmedTag{}, ConfirmTimeout: 120}, &ok))
			require.True(t, bool(ok.OK))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			ok = rpc.OkReply{}
			require.NoError(t, a.Exec(ctx, cancelCommitReq{}, &ok))
			require.True(t, bool(ok.OK))
			assert.Equal(t, runningCfg, srv.Config(netconftest.Running))

			// Persistent confirmed commit across sessions.
			require.NoError(t, rpc.EditConfig{Target: rpc.Candidate, Config: editedCfg}.Exec(ctx, a))
			ok = rpc.OkReply{}
			require.NoError(t, a.Exec(ctx, commitReq{
				Confirmed:      &confirmedTag{},
				ConfirmTimeout: 120,
				Persist:        "nemith-p1",
			}, &ok))
			require.True(t, bool(ok.OK))
			require.NoError(t, closeSession(ctx, a))
			waitOp(t, srv, "close-session")
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			b := dialNemith(t, srv)
			err := b.Exec(ctx, cancelCommitReq{}, &ok)
			var rerr netconf.RPCError
			require.ErrorAs(t, err, &rerr)
			assert.Equal(t, string(netconftest.ErrorTagInvalidValue), string(rerr.Tag))

			ok = rpc.OkReply{}
			require.NoError(t, b.Exec(ctx, commitReq{PersistID: "nemith-p1"}, &ok))
			require.True(t, bool(ok.OK))
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))
		})
	}
}
