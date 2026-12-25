package netconf_test

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/scrapli/scrapligo/driver/netconf"
	"github.com/scrapli/scrapligo/driver/options"
	"github.com/scrapli/scrapligo/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/netconftest"
)

// doubleHashCfg holds a line that is only "##", the NETCONF 1.1 end-of-chunks
// marker. Inside chunk data it is plain content (RFC 6242, section 4.2).
const doubleHashCfg = `<interfaces xmlns="urn:example:interfaces"><interface><name>eth0</name><description>` + "\n##\nuplink" + `</description></interface></interfaces>`

func TestScrapligoNetconfV1Dot1DoubleHashLine(t *testing.T) {
	srv := netconftest.NewServer(t)
	srv.SetUser("admin", "s3cret")
	srv.SetConfig(netconftest.Running, doubleHashCfg)
	host, p, err := net.SplitHostPort(srv.Addr)
	require.NoError(t, err)
	port, err := strconv.Atoi(p)
	require.NoError(t, err)

	d, err := netconf.NewDriver(host,
		options.WithPort(port),
		options.WithTransportType(transport.StandardTransport),
		options.WithAuthUsername("admin"),
		options.WithAuthPassword("s3cret"),
		options.WithAuthNoStrictKey(),
		options.WithNetconfPreferredVersion(netconf.V1Dot1),
		options.WithTimeoutOps(10*time.Second),
		// The bug needs a read that ends right after "##". Reading one byte at
		// a time guarantees one.
		options.WithTransportReadSize(1),
	)
	require.NoError(t, err)
	require.NoError(t, d.Open())
	t.Cleanup(func() { _ = d.Close() })

	r, err := d.GetConfig("running")
	require.NoError(t, err)
	require.NoError(t, r.Failed)
	assert.Contains(t, r.Result, doubleHashCfg)
}
