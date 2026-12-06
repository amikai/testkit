package netconf_test

import (
	"testing"

	junos "github.com/Juniper/go-netconf/netconf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/netconftest"
)

func dialJuniper(t *testing.T, srv *netconftest.Server) *junos.Session {
	t.Helper()
	s, err := junos.DialSSH(srv.Addr, srv.ClientConfig(user, pass))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestJuniperGoNetconf(t *testing.T) {
	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			s := dialJuniper(t, srv)
			assert.NotZero(t, s.SessionID)
			assert.Contains(t, s.ServerCapabilities, netconftest.CapBase10)

			reply, err := s.Exec(junos.MethodGetConfig("running"))
			require.NoError(t, err)
			assert.Contains(t, reply.Data, runningCfg)

			_, err = s.Exec(junos.MethodLock("candidate"))
			require.NoError(t, err)
			_, err = s.Exec(junos.MethodEditConfig("candidate", editedCfg))
			require.NoError(t, err)
			_, err = s.Exec(junos.MethodUnlock("candidate"))
			require.NoError(t, err)

			reply, err = s.Exec(junos.MethodGet("subtree", `<interfaces-state xmlns="`+ifNS+`"/>`))
			require.NoError(t, err)
			assert.Contains(t, reply.Data, stateData)

			edit := waitOp(t, srv, "edit-config")
			assert.Contains(t, string(edit.Body), "<default-operation>merge</default-operation>")
			assert.Contains(t, string(edit.Body), editedCfg)
			get := waitOp(t, srv, "get")
			assert.Contains(t, string(get.Body), `<filter type="subtree">`)

			assert.Equal(t, []string{"get-config", "lock", "edit-config", "unlock", "get"}, operations(srv))
			sessions := srv.Sessions()
			require.Len(t, sessions, 1)
			assert.Equal(t, fr.caps == nil, sessions[0].Chunked)
		})
	}
}

func TestJuniperGoNetconfRPCError(t *testing.T) {
	srv := newServer(t, nil)
	a := dialJuniper(t, srv)
	b := dialJuniper(t, srv)

	_, err := a.Exec(junos.MethodLock("running"))
	require.NoError(t, err)
	_, err = b.Exec(junos.MethodLock("running"))
	var rerr *junos.RPCError
	require.ErrorAs(t, err, &rerr)
	assert.Equal(t, "lock-denied", rerr.Tag)
	assert.Equal(t, "protocol", rerr.Type)
	assert.Contains(t, rerr.Message, "lock is held by session")
}
