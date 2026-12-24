package snmp_test

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/snmptest"
	"github.com/amikai/testkit/wiretest"
)

func newInitializedGoSNMP(t *testing.T, timeout time.Duration, retries int) *gosnmp.GoSNMP {
	t.Helper()
	cli := &gosnmp.GoSNMP{
		Target:    "127.0.0.1",
		Port:      16100,
		Community: testReadCommunity,
		Version:   gosnmp.Version2c,
		Timeout:   timeout,
		Retries:   retries,
		Context:   context.Background(),
	}
	require.NoError(t, cli.Connect())
	require.NoError(t, cli.Conn.Close())
	cli.Conn = nil
	return cli
}

func TestGoSNMPWiretestGrayFailureMicroburstAndPartialHeal(t *testing.T) {
	preObserver := newInitializedGoSNMP(t, 40*time.Millisecond, 0)
	prePrimary := newInitializedGoSNMP(t, 40*time.Millisecond, 1)
	preSecondary := newInitializedGoSNMP(t, 40*time.Millisecond, 1)

	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(20261224)
		defer vnet.Close()

		primaryConn := vnet.MustListenPacket("udp", "10.0.1.1:16100")
		primary := snmptest.NewUnstartedAgent()
		primary.Conn = primaryConn
		primary.Set(oidSysDescr, snmptest.OctetString("primary-router"))
		primary.Set(oidSysName, snmptest.OctetString("primary-hostname"))
		primary.Start()
		defer primary.Close()

		secondaryConn := vnet.MustListenPacket("udp", "10.0.1.2:16100")
		secondary := snmptest.NewUnstartedAgent()
		secondary.Conn = secondaryConn
		secondary.Set(oidSysDescr, snmptest.OctetString("secondary-router"))
		secondary.Set(oidSysName, snmptest.OctetString("secondary-hostname"))
		secondary.Start()
		defer secondary.Close()

		bindVirtual := func(cli *gosnmp.GoSNMP, localIP, remoteAddr string) *gosnmp.GoSNMP {
			conn, err := vnet.DialFromContext(context.Background(), "udp", localIP+":0", remoteAddr)
			require.NoError(t, err)
			cli.Conn = conn
			return cli
		}

		appHost := &net.IPAddr{IP: net.ParseIP("10.0.0.10")}
		primaryAddr := primaryConn.LocalAddr()
		secondaryAddr := secondaryConn.LocalAddr()

		// 1. Gray Failure with differential observability:
		// Degrade only appHost -> primary (200ms latency, exceeding app client's 40ms timeout),
		// while healthObserver (10.0.0.20) -> primary and appHost -> secondary stay healthy (2ms).
		vnet.SetLinkPacketConfig(appHost, primaryAddr, wiretest.PacketConfig{
			MinDelay: 200 * time.Millisecond,
			MaxDelay: 200 * time.Millisecond,
			DropRate: 0.5,
		})
		vnet.SetLinkPacketConfig(appHost, secondaryAddr, wiretest.PacketConfig{
			MinDelay: 2 * time.Millisecond,
			MaxDelay: 2 * time.Millisecond,
		})

		observerCli := bindVirtual(preObserver, "10.0.0.20", primaryAddr.String())
		defer observerCli.Conn.Close()
		obsPkt, err := observerCli.Get([]string{oidSysDescr})
		require.NoError(t, err)
		require.Len(t, obsPkt.Variables, 1)
		assert.Equal(t, []byte("primary-router"), obsPkt.Variables[0].Value)

		appPrimary := bindVirtual(prePrimary, "10.0.0.10", primaryAddr.String())
		defer appPrimary.Conn.Close()
		appSecondary := bindVirtual(preSecondary, "10.0.0.10", secondaryAddr.String())
		defer appSecondary.Conn.Close()

		queryWithFailover := func(oid string) ([]byte, string, error) {
			if pkt, qerr := appPrimary.Get([]string{oid}); qerr == nil && len(pkt.Variables) == 1 {
				return pkt.Variables[0].Value.([]byte), "primary", nil
			}
			pkt, qerr := appSecondary.Get([]string{oid})
			if qerr != nil {
				return nil, "", qerr
			}
			return pkt.Variables[0].Value.([]byte), "secondary", nil
		}

		val, source, err := queryWithFailover(oidSysDescr)
		require.NoError(t, err)
		assert.Equal(t, "secondary", source)
		assert.Equal(t, []byte("secondary-router"), val)

		vnet.ClearLinkPacketConfig(appHost, primaryAddr)

		// 2. Link Stall & Microburst (Hold / Release):
		// Hold primary -> appPrimary replies across 1 initial send + 2 retries (3 held replies),
		// then Release all 3 stale replies in a burst right before the next Get(oidSysName).
		vnet.Hold(primaryAddr, appPrimary.Conn.LocalAddr())
		appPrimary.Retries = 2
		_, err = appPrimary.Get([]string{oidSysDescr})
		require.Error(t, err)
		assert.Equal(t, 3, vnet.HeldPackets())

		released := vnet.Release(primaryAddr, appPrimary.Conn.LocalAddr())
		assert.Equal(t, 3, released)
		assert.Equal(t, 0, vnet.HeldPackets())

		freshPkt, err := appPrimary.Get([]string{oidSysName})
		require.NoError(t, err)
		require.Len(t, freshPkt.Variables, 1)
		assert.Equal(t, []byte("primary-hostname"), freshPkt.Variables[0].Value)

		// 3. VOPR Partial Heal:
		// Fault both primary and secondary, then heal only secondary while primary stays dead.
		vnet.Isolate(primaryAddr, true)
		vnet.SetPartition(appHost, secondaryAddr, true)
		vnet.Heal(secondaryAddr)

		val, source, err = queryWithFailover(oidSysName)
		require.NoError(t, err)
		assert.Equal(t, "secondary", source)
		assert.Equal(t, []byte("secondary-hostname"), val)
	})
}
