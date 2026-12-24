package netconf_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/scrapli/scrapligo/v2/ffi"
	"github.com/scrapli/scrapligo/v2/netconf"
	"github.com/scrapli/scrapligo/v2/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/netconftest"
)

// openScrapliV2 connects scrapligo v2, which drives the native libscrapli
// library. The first use downloads that library from its GitHub release, so
// without network access the test is skipped, except in CI.
func openScrapliV2(t *testing.T, srv *netconftest.Server, opts ...options.Option) *netconf.Netconf {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	if _, err := ffi.EnsureLibscrapli(ctx); err != nil {
		if os.Getenv("CI") == "" {
			t.Skipf("libscrapli is not available: %v", err)
		}
		require.NoError(t, err)
	}

	host, port := hostPort(t, srv)
	d, err := netconf.NewNetconf(host, append([]options.Option{
		options.WithPort(uint16(port)),
		options.WithTransportSSH2(),
		options.WithUsername(user),
		options.WithPassword(pass),
		options.WithOperationTimeout(10 * time.Second),
	}, opts...)...)
	require.NoError(t, err)
	_, err = d.Open(ctx)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = d.Close(ctx)
	})
	return d
}

func TestScrapligoV2Netconf(t *testing.T) {
	for _, tc := range framings {
		t.Run(tc.name, func(t *testing.T) {
			srv := newServer(t, tc.caps)
			d := openScrapliV2(t, srv)
			ctx := t.Context()

			caps, err := d.GetCapabilities()
			require.NoError(t, err)
			assert.Contains(t, caps, netconftest.CapCandidate)

			r, err := d.GetConfig(ctx)
			require.NoError(t, err)
			require.False(t, r.Failed, "reply: %s", r.Result)
			assert.Contains(t, r.Result, runningCfg)

			const (
				running   = netconf.DatastoreTypeRunning
				candidate = netconf.DatastoreTypeCandidate
				startup   = netconf.DatastoreTypeStartup
			)
			for _, op := range []func() (*netconf.Result, error){
				func() (*netconf.Result, error) { return d.Lock(ctx, netconf.WithTargetType(candidate)) },
				func() (*netconf.Result, error) {
					return d.EditConfig(ctx, editedCfg, netconf.WithTargetType(candidate))
				},
				func() (*netconf.Result, error) { return d.Commit(ctx) },
				func() (*netconf.Result, error) { return d.Discard(ctx) },
				func() (*netconf.Result, error) { return d.Unlock(ctx, netconf.WithTargetType(candidate)) },
				func() (*netconf.Result, error) {
					return d.CopyConfig(ctx, netconf.WithSourceType(running), netconf.WithTargetType(startup))
				},
				func() (*netconf.Result, error) { return d.DeleteConfig(ctx, netconf.WithTargetType(startup)) },
			} {
				r, err := op()
				require.NoError(t, err)
				require.False(t, r.Failed, "reply: %s", r.Result)
				assert.Contains(t, r.Result, "<ok")
			}

			r, err = d.Get(ctx)
			require.NoError(t, err)
			require.False(t, r.Failed, "reply: %s", r.Result)
			assert.Contains(t, r.Result, editedCfg+stateData)

			assert.Equal(t, []string{
				"get-config", "lock", "edit-config", "commit", "discard-changes",
				"unlock", "copy-config", "delete-config", "get",
			}, operations(srv))
			assert.Equal(t, tc.caps == nil, srv.Sessions()[0].Chunked)
		})
	}
}

func TestScrapligoV2NetconfRPCError(t *testing.T) {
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
	d := openScrapliV2(t, srv)

	r, err := d.EditConfig(t.Context(), editedCfg, netconf.WithTargetType(netconf.DatastoreTypeRunning))
	require.NoError(t, err)
	require.True(t, r.Failed)
	errs := strings.Join(r.Errors, "\n")
	assert.Equal(t, 1, strings.Count(errs, "<error-tag>"), "errors: %s", errs)
	assert.Contains(t, errs, "<error-tag>invalid-value</error-tag>")
	assert.Contains(t, errs, "MTU out of range")
}

func TestScrapligoV2NetconfV1Dot1DoubleHashLine(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/scrapli/scrapligo/issues/266")
	}
	srv := newServer(t, nil)
	srv.SetConfig(netconftest.Running, doubleHashCfg)

	// As in v1, the bug needs a read that ends right after "##".
	d := openScrapliV2(t, srv, options.WithReadSize(1))
	r, err := d.GetConfig(t.Context())
	require.NoError(t, err)
	require.False(t, r.Failed, "reply: %s", r.Result)
	assert.Contains(t, r.Result, doubleHashCfg)
}

func TestScrapligoV2NetconfPreferredVersion10(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: libscrapli matches the preferred version against \"version_1_0\", so \"1.0\" selects 1.1")
	}
	srv := newServer(t, nil)
	d := openScrapliV2(t, srv, options.WithNetconfPreferredVersion(options.NetconfVersion10))
	_, err := d.GetConfig(t.Context())
	require.NoError(t, err)
	assert.False(t, srv.Sessions()[0].Chunked)
}

func TestScrapligoV2NetconfValidate(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: libscrapli sends validate outside the NETCONF base namespace (RFC 6241, section 8.6.4.1)")
	}
	srv := newServer(t, nil)
	d := openScrapliV2(t, srv)
	r, err := d.Validate(t.Context(), netconf.WithSource(netconf.DatastoreTypeCandidate))
	require.NoError(t, err)
	require.False(t, r.Failed, "reply: %s", r.Result)
	assert.Contains(t, r.Result, "<ok")
}
