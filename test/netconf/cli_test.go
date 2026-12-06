//go:build !windows && !plan9

package netconf_test

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/test/internal/clitest"
)

const pythonNcclient = `
import sys
from ncclient import manager
from ncclient.operations import RPCError

host, port, user, pw, edit = sys.argv[1:6]
with manager.connect(host=host, port=int(port), username=user, password=pw,
                     hostkey_verify=False, look_for_keys=False, allow_agent=False,
                     timeout=10) as m:
    print("session-id", m.session_id)
    print("candidate", ":candidate" in m.server_capabilities)
    print("running", m.get_config(source="running").data_xml)
    with m.locked("candidate"):
        m.edit_config(target="candidate",
                      config='<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">' + edit + '</config>')
        m.validate(source="candidate")
        m.commit()
    print("get", m.get().data_xml)
    try:
        m.delete_config(target="running")
    except RPCError as e:
        print("error", e.type, e.tag)
    m.create_subscription()
    n = m.take_notification(timeout=10)
    print("notification", n.notification_xml if n else None)
`

func ncclientPython(t *testing.T) string {
	t.Helper()
	py := clitest.LookPath(t, "python3")
	if _, err := (clitest.Cmd{}).Output(t, py, "-I", "-c", "import ncclient"); err != nil {
		clitest.SkipOrFailInCI(t, "python3 ncclient not installed")
	}
	return py
}

func TestPythonNcclientInterop(t *testing.T) {
	py := ncclientPython(t)
	for _, fr := range framings {
		t.Run(fr.name, func(t *testing.T) {
			srv := newServer(t, fr.caps)
			host, port := hostPort(t, srv)

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, py, "-I", "-c", pythonNcclient, host, strconv.Itoa(port), user, pass, editedCfg)
			var out strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &out
			require.NoError(t, cmd.Start())

			_, err := srv.WaitRPC(ctx, func(r netconftest.RPC) bool { return r.Operation == "create-subscription" })
			if err != nil {
				cancel()
				_ = cmd.Wait()
				t.Fatalf("waiting for create-subscription: %v\nncclient output:\n%s", err, out.String())
			}
			require.Equal(t, 1, srv.Notify(event))
			require.NoError(t, cmd.Wait(), "ncclient failed:\n%s", out.String())

			got := out.String()
			assert.Contains(t, got, "session-id 1\n")
			assert.Contains(t, got, "candidate True\n")
			assert.Contains(t, got, "<mtu>1500</mtu>")
			assert.Contains(t, got, "<oper-status>up</oper-status>")
			assert.Contains(t, got, "error protocol operation-not-supported\n")
			assert.Contains(t, got, "<name>eth0</name></link-down>")
			assert.Equal(t, editedCfg, srv.Config(netconftest.Running))

			assert.Equal(t, []string{
				"get-config", "lock", "edit-config", "validate", "commit", "unlock",
				"get", "delete-config", "create-subscription",
			}, operations(srv)[:9])
			assert.Equal(t, fr.caps == nil, srv.Sessions()[0].Chunked)
		})
	}
}

// TestOpenSSHSubsystem drives the server with the OpenSSH client's "netconf"
// subsystem and hand-written base:1.0 messages, pinning the host key.
func TestOpenSSHSubsystem(t *testing.T) {
	sshBin := clitest.LookPath(t, "ssh")
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	host, port := hostPort(t, srv)

	knownHosts := clitest.WriteFile(t, "known_hosts",
		[]byte("netconftest "+string(ssh.MarshalAuthorizedKey(srv.HostKey()))))
	stdin := strings.Join([]string{
		`<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>` +
			`<capability>` + netconftest.CapBase10 + `</capability></capabilities></hello>`,
		`<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1">` +
			`<get-config><source><running/></source></get-config></rpc>`,
		`<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"><close-session/></rpc>`,
	}, "]]>]]>") + "]]>]]>"

	out, err := clitest.Cmd{Stdin: strings.NewReader(stdin)}.Output(t, sshBin,
		"-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+knownHosts,
		"-o", "HostKeyAlias=netconftest",
		"-o", "PubkeyAuthentication=no",
		"-p", strconv.Itoa(port),
		"-s", "tester@"+host, "netconf",
	)
	require.NoError(t, err, "ssh failed:\n%s", out)

	msgs := strings.Split(string(out), "]]>]]>")
	require.Len(t, msgs, 4, "output:\n%s", out)
	assert.Contains(t, msgs[0], "<session-id>1</session-id>")
	assert.Equal(t, `<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="1"><data>`+runningCfg+`</data></rpc-reply>`, msgs[1])
	assert.Equal(t, `<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="2"><ok/></rpc-reply>`, msgs[2])
	assert.Equal(t, "tester", srv.Sessions()[0].User)
}
