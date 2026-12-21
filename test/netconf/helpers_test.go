package netconf_test

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/netconftest"
)

const (
	user = "admin"
	pass = "s3cret"

	ifNS       = "urn:example:interfaces"
	runningCfg = `<interfaces xmlns="` + ifNS + `"><interface><name>eth0</name><mtu>1500</mtu></interface></interfaces>`
	editedCfg  = `<interfaces xmlns="` + ifNS + `"><interface><name>eth0</name><mtu>9000</mtu></interface></interfaces>`
	stateData  = `<interfaces-state xmlns="` + ifNS + `"><interface><name>eth0</name><oper-status>up</oper-status></interface></interfaces-state>`
	event      = `<link-down xmlns="` + ifNS + `"><name>eth0</name></link-down>`
)

// base10Caps is a server that only speaks end-of-message framing.
var base10Caps = []string{
	netconftest.CapBase10, netconftest.CapWritableRunning, netconftest.CapCandidate,
	netconftest.CapConfirmedCommit, netconftest.CapStartup, netconftest.CapValidate,
	netconftest.CapNotification, netconftest.CapInterleave,
}

type framing struct {
	name string
	caps []string // nil means netconftest.DefaultCapabilities
}

var framings = []framing{
	{"base1.1", nil},
	{"base1.0", base10Caps},
}

// newServer starts a server with one user, a running config, operational
// state, and an edit-config handler that writes editedCfg to the target
// datastore, so a candidate edit reaches running only through commit.
func newServer(t *testing.T, caps []string) *netconftest.Server {
	t.Helper()
	srv := netconftest.NewUnstartedServer()
	srv.Capabilities = caps
	srv.Start()
	t.Cleanup(srv.Close)
	srv.SetUser(user, pass)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetState(stateData)
	srv.SetRPCHandler(applyEdits(srv))
	return srv
}

func applyEdits(srv *netconftest.Server) func(*netconftest.Request) {
	return func(r *netconftest.Request) {
		if r.Operation != "edit-config" {
			return
		}
		target := netconftest.Running
		if strings.Contains(string(r.Body), "candidate/>") {
			target = netconftest.Candidate
		}
		srv.SetConfig(target, editedCfg)
		r.ReplyOK()
	}
}

func hostPort(t *testing.T, srv *netconftest.Server) (string, int) {
	t.Helper()
	host, p, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)
	port, err := strconv.Atoi(p)
	require.NoError(t, err)
	return host, port
}

// operations returns the operation names the server recorded, in order.
func operations(srv *netconftest.Server) []string {
	var ops []string
	for _, r := range srv.RPCs() {
		ops = append(ops, r.Operation)
	}
	return ops
}

func waitOp(t *testing.T, srv *netconftest.Server, op string) netconftest.RPC {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r, err := srv.WaitRPC(ctx, func(r netconftest.RPC) bool { return r.Operation == op })
	require.NoError(t, err, "waiting for %s", op)
	return r
}
