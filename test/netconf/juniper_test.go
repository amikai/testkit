package netconf_test

import (
	"fmt"
	"testing"

	juniper "github.com/Juniper/go-netconf/netconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/netconftest"
)

func dialJuniper(t *testing.T, srv *netconftest.Server) *juniper.Session {
	t.Helper()
	s, err := juniper.DialSSH(srv.Addr, srv.ClientConfig(user, pass))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestJuniperOperations(t *testing.T) {
	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			s := dialJuniper(t, srv)

			assert.Contains(t, s.ServerCapabilities, netconftest.CapCandidate)
			assert.NotZero(t, s.SessionID)

			reply, err := s.Exec(juniper.MethodGetConfig("running"))
			require.NoError(t, err)
			assert.Contains(t, reply.Data, runningCfg)

			reply, err = s.Exec(juniper.RawMethod("<get/>"))
			require.NoError(t, err)
			assert.Contains(t, reply.Data, runningCfg)
			assert.Contains(t, reply.Data, stateData)

			_, err = s.Exec(juniper.MethodLock("running"))
			require.NoError(t, err)
			_, err = s.Exec(juniper.MethodEditConfig("running", editedCfg))
			require.NoError(t, err)
			_, err = s.Exec(juniper.MethodUnlock("running"))
			require.NoError(t, err)
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			_, err = s.Exec(juniper.RawMethod("<copy-config><target><startup/></target><source><running/></source></copy-config>"))
			require.NoError(t, err)
			assert.Equal(t, editedCfg, srv.Config(netconftest.Startup))

			_, err = s.Exec(juniper.RawMethod("<validate><source><candidate/></source></validate>"))
			require.NoError(t, err)
			_, err = s.Exec(juniper.RawMethod("<discard-changes/>"))
			require.NoError(t, err)
			_, err = s.Exec(juniper.RawMethod("<commit/>"))
			require.NoError(t, err)
			_, err = s.Exec(juniper.RawMethod("<close-session/>"))
			require.NoError(t, err)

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

func TestJuniperRPCErrors(t *testing.T) {
	srv := newServer(t, nil)
	a := dialJuniper(t, srv)
	b := dialJuniper(t, srv)

	_, err := a.Exec(juniper.MethodLock("candidate"))
	require.NoError(t, err)

	_, err = b.Exec(juniper.MethodLock("candidate"))
	var rpcErr *juniper.RPCError
	require.ErrorAs(t, err, &rpcErr)
	assert.Equal(t, string(netconftest.ErrorTagLockDenied), rpcErr.Tag)
	assert.Equal(t, string(netconftest.ErrorTypeProtocol), rpcErr.Type)

	_, err = b.Exec(juniper.RawMethod(fmt.Sprintf("<kill-session><session-id>%d</session-id></kill-session>", a.SessionID)))
	require.NoError(t, err)

	_, err = b.Exec(juniper.MethodLock("candidate"))
	require.NoError(t, err)

	_, err = b.Exec(juniper.RawMethod("<delete-config><target><running/></target></delete-config>"))
	require.ErrorAs(t, err, &rpcErr)
	assert.Equal(t, string(netconftest.ErrorTagOperationNotSupported), rpcErr.Tag)
}

func TestJuniperHandlerError(t *testing.T) {
	srv := newServer(t, nil)
	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "commit" {
			r.ReplyError(
				netconftest.RPCError{Type: netconftest.ErrorTypeApplication, Tag: netconftest.ErrorTagOperationFailed, Message: "first"},
				netconftest.RPCError{Type: netconftest.ErrorTypeProtocol, Tag: netconftest.ErrorTagInUse, Message: "second"},
			)
		}
	})
	s := dialJuniper(t, srv)

	_, err := s.Exec(juniper.RawMethod("<commit/>"))
	var rpcErr *juniper.RPCError
	require.ErrorAs(t, err, &rpcErr)
	assert.Equal(t, "first", rpcErr.Message)
	assert.Equal(t, string(netconftest.ErrorTagOperationFailed), rpcErr.Tag)
}

func TestJuniperServerDisconnect(t *testing.T) {
	srv := newServer(t, nil)
	srv.SetRPCHandler(func(r *netconftest.Request) {
		if r.Operation == "get" {
			r.Disconnect()
		}
	})
	s := dialJuniper(t, srv)

	_, err := s.Exec(juniper.RawMethod("<get/>"))
	require.Error(t, err)
}

func TestJuniperConfirmedCommit(t *testing.T) {
	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			a := dialJuniper(t, srv)
			assert.Contains(t, a.ServerCapabilities, netconftest.CapConfirmedCommit)

			_, err := a.Exec(juniper.MethodEditConfig("candidate", editedCfg))
			require.NoError(t, err)
			_, err = a.Exec(juniper.RawMethod("<commit><confirmed/><confirm-timeout>120</confirm-timeout></commit>"))
			require.NoError(t, err)
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			_, err = a.Exec(juniper.RawMethod("<cancel-commit/>"))
			require.NoError(t, err)
			assert.Equal(t, runningCfg, srv.Config(netconftest.Running))

			// Persistent confirmed commit survives session close and can be confirmed from a new session.
			_, err = a.Exec(juniper.MethodEditConfig("candidate", editedCfg))
			require.NoError(t, err)
			_, err = a.Exec(juniper.RawMethod("<commit><confirmed/><confirm-timeout>120</confirm-timeout><persist>juniper-p1</persist></commit>"))
			require.NoError(t, err)
			_, err = a.Exec(juniper.RawMethod("<close-session/>"))
			require.NoError(t, err)
			waitOp(t, srv, "close-session")
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			b := dialJuniper(t, srv)
			_, err = b.Exec(juniper.RawMethod("<commit><persist-id>wrong</persist-id></commit>"))
			var rpcErr *juniper.RPCError
			require.ErrorAs(t, err, &rpcErr)
			assert.Equal(t, string(netconftest.ErrorTagInvalidValue), rpcErr.Tag)

			_, err = b.Exec(juniper.RawMethod("<commit><persist-id>juniper-p1</persist-id></commit>"))
			require.NoError(t, err)
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))
		})
	}
}
