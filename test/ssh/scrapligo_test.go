package ssh_test

import (
	"net"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/scrapli/scrapligo/driver/generic"
	"github.com/scrapli/scrapligo/driver/network"
	"github.com/scrapli/scrapligo/driver/opoptions"
	"github.com/scrapli/scrapligo/driver/options"
	"github.com/scrapli/scrapligo/transport"
	"github.com/scrapli/scrapligo/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/sshtest"
)

const (
	user   = "admin"
	pass   = "admin"
	enable = "s3cret"
)

// connect returns the host of srv and the options every scrapligo driver needs.
func connect(t *testing.T, srv *sshtest.Server) (string, []util.Option) {
	t.Helper()
	srv.SetUser(user, pass)
	host, p, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)
	port, err := strconv.Atoi(p)
	require.NoError(t, err)
	return host, []util.Option{
		options.WithPort(port),
		options.WithTransportType(transport.StandardTransport),
		options.WithAuthUsername(user),
		options.WithAuthPassword(pass),
		options.WithAuthNoStrictKey(),
		options.WithTimeoutOps(10 * time.Second),
	}
}

// iosxeLevels is modelled on scrapligo's cisco_iosxe platform. The platform
// package itself needs a YAML module that go.mod does not list.
func iosxeLevels() network.PrivilegeLevels {
	return network.PrivilegeLevels{
		"exec": {
			Name:    "exec",
			Pattern: `(?im)^[\w.\-@/:]{1,63}>$`,
		},
		"privilege-exec": {
			Name:           "privilege-exec",
			Pattern:        `(?im)^[\w.\-@/:]{1,63}#$`,
			PreviousPriv:   "exec",
			Deescalate:     "disable",
			Escalate:       "enable",
			EscalateAuth:   true,
			EscalatePrompt: `(?im)^(?:enable\s){0,1}password:\s?$`,
		},
		"configuration": {
			Name:         "configuration",
			Pattern:      `(?im)^[\w.\-@/:]{1,63}\([\w.\-@/:+]{0,32}\)#$`,
			PreviousPriv: "privilege-exec",
			Deescalate:   "end",
			Escalate:     "configure terminal",
		},
	}
}

// openIOSXE opens a network driver that enters privileged mode and sets up the
// terminal while it connects.
func openIOSXE(t *testing.T) (*sshtest.Server, *network.Driver) {
	t.Helper()
	srv := sshtest.NewUnstartedServer()
	srv.Modes = []sshtest.Mode{
		{Name: "exec", Prompt: "r1>", Next: map[string]string{"enable": "privileged"}},
		{Name: "privileged", Prompt: "r1#", Password: enable, Next: map[string]string{
			"configure terminal": "config",
			"disable":            "exec",
		}},
		{Name: "config", Prompt: "r1(config)#", Next: map[string]string{"end": "privileged"}},
	}
	srv.SetOutput("terminal length 0", "")
	srv.SetOutput("hostname r1", "")
	srv.SetOutput("show version", "Cisco IOS XE Software\nVersion 17.9")
	srv.Start()
	t.Cleanup(srv.Close)

	host, opts := connect(t, srv)
	d, err := network.NewDriver(host, append(opts,
		options.WithAuthSecondary(enable),
		options.WithPrivilegeLevels(iosxeLevels()),
		options.WithDefaultDesiredPriv("privilege-exec"),
		options.WithFailedWhenContains([]string{"% Unknown command"}),
		options.WithNetworkOnOpen(func(d *network.Driver) error {
			if err := d.AcquirePriv(d.DefaultDesiredPriv); err != nil {
				return err
			}
			_, err := d.SendCommand("terminal length 0")
			return err
		}),
	)...)
	require.NoError(t, err)
	require.NoError(t, d.Open())
	t.Cleanup(func() { _ = d.Close() })
	return srv, d
}

// openGeneric opens a driver that sends nothing by itself.
func openGeneric(t *testing.T) (*sshtest.Server, *generic.Driver) {
	t.Helper()
	srv := sshtest.NewUnstartedServer()
	srv.Modes = []sshtest.Mode{{Name: "privileged", Prompt: "r1#"}}
	srv.Start()
	t.Cleanup(srv.Close)

	host, opts := connect(t, srv)
	d, err := generic.NewDriver(host, append(opts,
		options.WithPromptPattern(regexp.MustCompile(`(?m)^r1#$`)))...)
	require.NoError(t, err)
	require.NoError(t, d.Open())
	t.Cleanup(func() { _ = d.Close() })
	return srv, d
}

func TestScrapligoCommand(t *testing.T) {
	_, d := openIOSXE(t)

	r, err := d.SendCommand("show version")
	require.NoError(t, err)
	require.NoError(t, r.Failed)
	assert.Equal(t, "Cisco IOS XE Software\nVersion 17.9", r.Result)

	r, err = d.SendCommand("show nonsense")
	require.NoError(t, err)
	assert.Error(t, r.Failed)
}

func TestScrapligoEnableAndConfig(t *testing.T) {
	srv, d := openIOSXE(t)

	r, err := d.SendConfig("hostname r1")
	require.NoError(t, err)
	require.NoError(t, r.Failed)
	r, err = d.SendCommand("show version")
	require.NoError(t, err)
	require.NoError(t, r.Failed)

	type command struct{ mode, line string }
	var got []command
	for _, c := range srv.Commands() {
		assert.Equal(t, user, c.User)
		got = append(got, command{c.Mode, c.Line})
	}
	assert.Equal(t, []command{
		{"exec", "enable"},
		{"privileged", "terminal length 0"},
		{"privileged", "configure terminal"},
		{"config", "hostname r1"},
		{"config", "end"},
		{"privileged", "show version"},
	}, got)
}

func TestScrapligoNoResponseTimesOut(t *testing.T) {
	srv, d := openGeneric(t)
	srv.SetOnCommand(func(e *sshtest.Exchange) { e.Drop() })

	_, err := d.SendCommand("show version", opoptions.WithTimeoutOps(300*time.Millisecond))
	require.ErrorIs(t, err, util.ErrTimeoutError)
}

func TestScrapligoConnectionCutMidOutput(t *testing.T) {
	srv, d := openGeneric(t)
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		e.SendRaw([]byte("Cisco IOS XE Soft"))
		e.CloseConn = true
	})

	_, err := d.SendCommand("show version")
	require.ErrorIs(t, err, util.ErrConnectionError)
}

// A client that scrapes a CLI knows that a command ended only because a prompt
// showed up. If output holds a line that looks like the prompt and the device
// then pauses, the client cannot tell the two apart and returns early. That
// ambiguity comes with CLI scraping. It is not a scrapligo bug, and this test
// only shows how to reproduce it with SendChunks.
func TestScrapligoPromptLookAlikeThenPause(t *testing.T) {
	srv, d := openGeneric(t)
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		e.SendChunks(
			sshtest.Chunk{Data: "banner x\r\nr1#"},
			// Long enough that a slow machine cannot see TAIL in time. The
			// server's Close interrupts it, so the test does not wait.
			sshtest.Chunk{Delay: 30 * time.Second, Data: "\r\nTAIL\r\nr1#"},
		)
	})

	r, err := d.SendCommand("show banner")
	require.NoError(t, err)
	require.NoError(t, r.Failed)
	assert.Contains(t, r.Result, "banner x")
	assert.NotContains(t, r.Result, "TAIL")
}
