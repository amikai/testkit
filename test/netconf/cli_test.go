//go:build !windows

package netconf_test

import (
	"context"
	"net"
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

const pythonNetopeer2Driver = `
import os, pty, select, sys, time

host, port, user, pw = sys.argv[1:5]
pid, master = pty.fork()
if pid == 0:
    os.environ["TERM"] = "dumb"
    os.execvp("netopeer2-cli", ["netopeer2-cli"])

def read_until(timeout=5.0, markers=()):
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], max(0.05, deadline - time.time()))
        if not r:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if any(m in buf for m in markers):
            break
    return buf.decode("utf-8", "replace")

def send(line):
    os.write(master, (line + "\r").encode())

print(read_until(5.0, (b"> ",)), end="", flush=True)
send(f"connect --ssh --host {host} --port {port} --login {user}")
for _ in range(6):
    out = read_until(5.0, (b"(yes/no)?", b"assword:", b"\n> "))
    print(out, end="", flush=True)
    if "(yes/no)?" in out:
        send("yes")
    elif "assword:" in out:
        send(pw)
    elif "\n> " in out:
        break

for cmd in [
    "status",
    "lock --target candidate",
    "validate --source candidate",
    "commit",
    "discard-changes",
    "unlock --target candidate",
    "disconnect",
    "quit",
]:
    send(cmd)
    out = read_until(3.0, (b"\n> ",))
    print(out, end="", flush=True)

os.waitpid(pid, 0)
os.close(master)
`

const netopeer2DockerImage = "sysrepo/sysrepo-netopeer2:latest"

// TestNetopeer2CLI verifies interoperability with CESNET's netopeer2-cli
// (libnetconf2 C reference client), using a local binary if present or a
// locally cached Docker image otherwise.
func TestNetopeer2CLI(t *testing.T) {
	_, localBinErr := exec.LookPath("netopeer2-cli")
	useDocker := localBinErr != nil
	if useDocker {
		dockerBin, err := exec.LookPath("docker")
		if err != nil {
			t.Skip("netopeer2-cli not installed and docker not available")
		}
		if err := exec.Command(dockerBin, "image", "inspect", netopeer2DockerImage).Run(); err != nil {
			t.Skipf("netopeer2-cli not installed and docker image %s not cached locally", netopeer2DockerImage)
		}
	}

	caps := append(netconftest.DefaultCapabilities(),
		"urn:ietf:params:xml:ns:netconf:base:1.0?module=ietf-netconf&revision=2011-06-01&features=writable-running,candidate,validate,startup",
	)
	srv := netconftest.NewUnstartedServer()
	srv.Capabilities = caps
	var host string
	if useDocker {
		ln, err := net.Listen("tcp4", "0.0.0.0:0")
		require.NoError(t, err)
		srv.Listener = ln
		host = "host.docker.internal"
	}
	srv.Start()
	t.Cleanup(srv.Close)
	srv.SetUser(user, pass)
	srv.SetConfig(netconftest.Running, runningCfg)

	listenHost, port := hostPort(t, srv)
	if !useDocker {
		host = listenHost
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if useDocker {
		cmd = exec.CommandContext(ctx, "docker", "run", "--rm", "--platform", "linux/amd64",
			"--entrypoint", "python3",
			netopeer2DockerImage,
			"-c", pythonNetopeer2Driver, host, strconv.Itoa(port), user, pass,
		)
	} else {
		py := clitest.LookPath(t, "python3")
		cmd = exec.CommandContext(ctx, py, "-c", pythonNetopeer2Driver, host, strconv.Itoa(port), user, pass)
	}

	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "netopeer2-cli failed:\n%s", out)

	got := string(out)
	assert.Contains(t, got, "Current NETCONF session:")
	assert.Contains(t, got, "Transport   : SSH")

	sessions := srv.Sessions()
	require.Len(t, sessions, 1)
	assert.Equal(t, user, sessions[0].User)
	assert.True(t, sessions[0].Chunked)

	ops := operations(srv)
	for _, want := range []string{"lock", "validate", "commit", "discard-changes", "unlock", "close-session"} {
		assert.Contains(t, ops, want)
	}
}
