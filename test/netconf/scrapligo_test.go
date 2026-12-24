package netconf_test

import (
	"os"
	"testing"
	"time"

	"github.com/scrapli/scrapligo/driver/netconf"
	"github.com/scrapli/scrapligo/driver/options"
	"github.com/scrapli/scrapligo/response"
	"github.com/scrapli/scrapligo/transport"
	"github.com/scrapli/scrapligo/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/netconftest"
)

type netconfResponse = response.NetconfResponse

func openScrapli(t *testing.T, srv *netconftest.Server, version string, opts ...util.Option) *netconf.Driver {
	t.Helper()
	host, port := hostPort(t, srv)
	d, err := netconf.NewDriver(host, append([]util.Option{
		options.WithPort(port),
		options.WithTransportType(transport.StandardTransport),
		options.WithAuthUsername(user),
		options.WithAuthPassword(pass),
		options.WithAuthNoStrictKey(),
		options.WithNetconfPreferredVersion(version),
		options.WithTimeoutOps(10 * time.Second),
	}, opts...)...)
	require.NoError(t, err)
	require.NoError(t, d.Open())
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestScrapligoNetconf(t *testing.T) {
	cases := []struct {
		framing
		version string
	}{
		{framings[0], netconf.V1Dot1},
		{framings[1], netconf.V1Dot0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, tc.caps)
			d := openScrapli(t, srv, tc.version)
			assert.True(t, d.ServerHasCapability(netconftest.CapCandidate))

			r, err := d.GetConfig("running")
			require.NoError(t, err)
			require.NoError(t, r.Failed)
			assert.Contains(t, r.Result, runningCfg)

			for _, op := range []func() (*netconfResponse, error){
				func() (*netconfResponse, error) { return d.Lock("candidate") },
				func() (*netconfResponse, error) { return d.EditConfig("candidate", editedCfg) },
				func() (*netconfResponse, error) { return d.Validate("candidate") },
				func() (*netconfResponse, error) { return d.Commit() },
				func() (*netconfResponse, error) { return d.Discard() },
				func() (*netconfResponse, error) { return d.Unlock("candidate") },
				func() (*netconfResponse, error) { return d.CopyConfig("running", "startup") },
				func() (*netconfResponse, error) { return d.DeleteConfig("startup") },
			} {
				r, err := op()
				require.NoError(t, err)
				require.NoError(t, r.Failed, "reply: %s", r.Result)
				assert.Contains(t, r.Result, "<ok")
			}

			r, err = d.Get("")
			require.NoError(t, err)
			require.NoError(t, r.Failed)
			assert.Contains(t, r.Result, editedCfg+stateData)

			assert.Equal(t, []string{
				"get-config", "lock", "edit-config", "validate", "commit",
				"discard-changes", "unlock", "copy-config", "delete-config", "get",
			}, operations(srv))
			assert.Equal(t, tc.caps == nil, srv.Sessions()[0].Chunked)
		})
	}
}

func TestScrapligoNetconfRPCError(t *testing.T) {
	srv := newServer(t, nil)
	srv.SetOnRPC(func(r *netconftest.Request) {
		if r.Operation == "edit-config" {
			r.ReplyError(netconftest.RPCError{
				Type:    netconftest.ErrorTypeApplication,
				Tag:     netconftest.ErrorTagInvalidValue,
				Path:    "/interfaces/interface[name='eth0']/mtu",
				Message: "MTU out of range",
			})
		}
	})
	d := openScrapli(t, srv, netconf.V1Dot1)

	r, err := d.EditConfig("running", editedCfg)
	require.NoError(t, err)
	require.Error(t, r.Failed)
	require.Len(t, r.ErrorMessages, 1)
	assert.Contains(t, r.ErrorMessages[0], "<error-tag>invalid-value</error-tag>")
	assert.Contains(t, r.ErrorMessages[0], "MTU out of range")
}

// doubleHashCfg holds a line that is only "##", the NETCONF 1.1 end-of-chunks
// marker. Inside chunk data it is plain content (RFC 6242, section 4.2).
const doubleHashCfg = `<interfaces xmlns="` + ifNS + `"><interface><name>eth0</name><description>` + "\n##\nuplink" + `</description></interface></interfaces>`

func TestScrapligoNetconfV1Dot1DoubleHashLine(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/scrapli/scrapligo/issues/266")
	}
	srv := newServer(t, nil)
	srv.SetConfig(netconftest.Running, doubleHashCfg)

	// The bug needs a read that ends right after "##". Reading one byte at a
	// time guarantees one.
	d := openScrapli(t, srv, netconf.V1Dot1, options.WithTransportReadSize(1))
	r, err := d.GetConfig("running")
	require.NoError(t, err)
	require.NoError(t, r.Failed)
	assert.Contains(t, r.Result, doubleHashCfg)
}
