//go:build !windows

package snmp_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/snmptest"
	"github.com/amikai/testkit/test/internal/clitest"
)

func dropSNMPEnv(key string) bool {
	return key == "LANG" ||
		key == "LANGUAGE" ||
		strings.HasPrefix(key, "LC_") ||
		key == "MIBS" ||
		key == "MIBDIRS" ||
		key == "SNMPCONFPATH" ||
		key == "HOME"
}

func snmpTarget(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err == nil {
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil && ip.Is6() {
			return fmt.Sprintf("udp6:[%s]:%s", host, port)
		}
		return fmt.Sprintf("udp:%s:%s", host, port)
	}
	return "udp:" + addr
}

func dotOID(oid string) string {
	if strings.HasPrefix(oid, ".") {
		return oid
	}
	return "." + oid
}

func runSNMPCmd(t *testing.T, bin string, args ...string) clitest.ExecResult {
	t.Helper()
	cmd := clitest.Cmd{
		Timeout: 15 * time.Second,
		Env:     clitest.Env(dropSNMPEnv, "LC_ALL=C", "HOME="+t.TempDir()),
	}
	fullArgs := append([]string{"-m", ""}, args...)
	return cmd.Exec(t, bin, fullArgs...)
}

func TestNetSNMPGetInterop(t *testing.T) {
	bin := clitest.LookPath(t, "snmpget")

	t.Run("v1", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		res := runSNMPCmd(t, bin,
			"-v", "1", "-c", testReadCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidSysDescr), dotOID(oidTypeInt),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, dotOID(oidSysDescr))
		assert.Contains(t, res.Output, "testkit-snmp-agent")
		assert.Contains(t, res.Output, "INTEGER: -42")
	})

	t.Run("v2c_all_types_and_exceptions", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		res := runSNMPCmd(t, bin,
			"-v", "2c", "-c", testReadCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidTypeInt),
			dotOID(oidTypeStr),
			dotOID(oidTypeBytes),
			dotOID(oidTypeOID),
			dotOID(oidTypeIP),
			dotOID(oidTypeCnt32),
			dotOID(oidTypeGauge32),
			dotOID(oidTypeTicks),
			dotOID(oidTypeOpaque),
			dotOID(oidTypeCnt64),
			dotOID(oidTypeNull),
			dotOID(oidMissingObject),
			dotOID(oidMissingInstance),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "INTEGER: -42")
		assert.Contains(t, res.Output, "STRING:")
		assert.Contains(t, res.Output, "hello-snmp")
		assert.Contains(t, res.Output, "Hex-STRING: 00 01 02 FE FF")
		assert.Contains(t, res.Output, "OID: .1.3.6.1.4.1.99999.42")
		assert.Contains(t, res.Output, "IpAddress: 192.0.2.10")
		assert.Contains(t, res.Output, "Counter32: 123456")
		assert.Contains(t, res.Output, "Gauge32: 98765")
		assert.Contains(t, res.Output, "Timeticks: (54321)")
		assert.Contains(t, strings.ToUpper(res.Output), "OPAQUE: DE AD BE EF")
		assert.Contains(t, res.Output, "Counter64: 123456789012345")
		assert.Contains(t, res.Output, "NULL")
		assert.Contains(t, res.Output, "No Such Object")
		assert.Contains(t, res.Output, "No Such Instance")
	})

	t.Run("v3_security_levels", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetUser(snmptest.V3User{Name: "cli-none"})
		agent.SetUser(snmptest.V3User{
			Name:         "cli-md5",
			AuthProtocol: snmptest.AuthMD5,
			AuthPass:     testAuthPass,
		})
		agent.SetUser(snmptest.V3User{
			Name:         "cli-sha",
			AuthProtocol: snmptest.AuthSHA1,
			AuthPass:     testAuthPass,
		})
		agent.SetUser(snmptest.V3User{
			Name:         "cli-des",
			AuthProtocol: snmptest.AuthMD5,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivDES,
			PrivPass:     testPrivPass,
		})
		agent.SetUser(snmptest.V3User{
			Name:         "cli-aes",
			AuthProtocol: snmptest.AuthSHA1,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES128,
			PrivPass:     testPrivPass,
		})

		cases := []struct {
			name string
			args []string
		}{
			{
				name: "noAuthNoPriv",
				args: []string{"-v", "3", "-l", "noAuthNoPriv", "-u", "cli-none"},
			},
			{
				name: "authNoPriv_MD5",
				args: []string{"-v", "3", "-l", "authNoPriv", "-u", "cli-md5", "-a", "MD5", "-A", testAuthPass},
			},
			{
				name: "authNoPriv_SHA",
				args: []string{"-v", "3", "-l", "authNoPriv", "-u", "cli-sha", "-a", "SHA", "-A", testAuthPass},
			},
			{
				name: "authPriv_MD5_DES",
				args: []string{"-v", "3", "-l", "authPriv", "-u", "cli-des", "-a", "MD5", "-A", testAuthPass, "-x", "DES", "-X", testPrivPass},
			},
			{
				name: "authPriv_SHA_AES",
				args: []string{"-v", "3", "-l", "authPriv", "-u", "cli-aes", "-a", "SHA", "-A", testAuthPass, "-x", "AES", "-X", testPrivPass},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				args := append([]string{}, tc.args...)
				args = append(args, "-On", "-r", "0", "-t", "1", snmpTarget(agent.Addr), dotOID(oidSysDescr))
				res := runSNMPCmd(t, bin, args...)
				assert.Equal(t, 0, res.ExitCode, res.Output)
				assert.Contains(t, res.Output, "testkit-snmp-agent")
			})
		}
	})

	t.Run("v3_sha256_aes", func(t *testing.T) {
		helpRes := runSNMPCmd(t, bin, "-h")
		if !strings.Contains(helpRes.Output, "SHA-256") {
			verRes := runSNMPCmd(t, bin, "-V")
			clitest.SkipOrFailInCI(t, "snmpget does not support SHA-256 (%s)", strings.TrimSpace(verRes.Output))
		}

		agent := newPopulatedAgent(t)
		agent.SetUser(snmptest.V3User{
			Name:         "cli-sha256",
			AuthProtocol: snmptest.AuthSHA256,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES128,
			PrivPass:     testPrivPass,
		})

		res := runSNMPCmd(t, bin,
			"-v", "3", "-l", "authPriv", "-u", "cli-sha256",
			"-a", "SHA-256", "-A", testAuthPass,
			"-x", "AES", "-X", testPrivPass,
			"-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidSysDescr),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.Contains(t, res.Output, "testkit-snmp-agent")
	})

	t.Run("v3_aes192_aes256", func(t *testing.T) {
		helpRes := runSNMPCmd(t, bin, "-h")
		if !strings.Contains(helpRes.Output, "AES-256") {
			verRes := runSNMPCmd(t, bin, "-V")
			clitest.SkipOrFailInCI(t, "snmpget does not support AES-192/AES-256 (%s)", strings.TrimSpace(verRes.Output))
		}

		agent := newPopulatedAgent(t)
		agent.SetUser(snmptest.V3User{
			Name:         "cli-sha-aes192",
			AuthProtocol: snmptest.AuthSHA1,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES192,
			PrivPass:     testPrivPass,
		})
		agent.SetUser(snmptest.V3User{
			Name:         "cli-sha-aes256",
			AuthProtocol: snmptest.AuthSHA1,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES256,
			PrivPass:     testPrivPass,
		})
		agent.SetUser(snmptest.V3User{
			Name:         "cli-sha256-aes256",
			AuthProtocol: snmptest.AuthSHA256,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES256,
			PrivPass:     testPrivPass,
		})

		for _, tc := range []struct {
			user string
			auth string
			priv string
		}{
			{"cli-sha-aes192", "SHA", "AES-192"},
			{"cli-sha-aes256", "SHA", "AES-256"},
			{"cli-sha256-aes256", "SHA-256", "AES-256"},
		} {
			res := runSNMPCmd(t, bin,
				"-v", "3", "-l", "authPriv", "-u", tc.user,
				"-a", tc.auth, "-A", testAuthPass,
				"-x", tc.priv, "-X", testPrivPass,
				"-On", "-r", "0", "-t", "1",
				snmpTarget(agent.Addr),
				dotOID(oidSysDescr),
			)
			assert.Equal(t, 0, res.ExitCode, res.Output)
			assert.Contains(t, res.Output, "testkit-snmp-agent")
		}
	})
}

func assertTableWalkOutput(t *testing.T, output string) {
	t.Helper()
	wantRows := []struct {
		oid string
		val string
	}{
		{dotOID(oidTable1), "row-1"},
		{dotOID(oidTable2), "row-2"},
		{dotOID(oidTable3), "row-3"},
		{dotOID(oidTable10), "row-10"},
		{dotOID(oidTable20), "row-20"},
	}

	var valueLines []string
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if strings.Contains(line, "STRING:") {
			valueLines = append(valueLines, line)
		}
	}
	require.Len(t, valueLines, len(wantRows), "unexpected walk output:\n%s", output)
	for i, want := range wantRows {
		assert.Contains(t, valueLines[i], want.oid+" =", "row %d OID mismatch in:\n%s", i, output)
		assert.Contains(t, valueLines[i], want.val, "row %d value mismatch in:\n%s", i, output)
	}
}

func TestNetSNMPWalkAndBulkWalkInterop(t *testing.T) {
	walkBin := clitest.LookPath(t, "snmpwalk")
	bulkBin := clitest.LookPath(t, "snmpbulkwalk")

	agent := newPopulatedAgent(t)
	agent.SetUser(snmptest.V3User{
		Name:         "cli-walk",
		AuthProtocol: snmptest.AuthSHA1,
		AuthPass:     testAuthPass,
		PrivProtocol: snmptest.PrivAES128,
		PrivPass:     testPrivPass,
	})

	t.Run("snmpwalk_v1", func(t *testing.T) {
		res := runSNMPCmd(t, walkBin,
			"-v", "1", "-c", testReadCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr), dotOID(oidTableRoot),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assertTableWalkOutput(t, res.Output)
	})

	t.Run("snmpwalk_v2c", func(t *testing.T) {
		res := runSNMPCmd(t, walkBin,
			"-v", "2c", "-c", testReadCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr), dotOID(oidTableRoot),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assertTableWalkOutput(t, res.Output)
	})

	t.Run("snmpwalk_v3_authPriv", func(t *testing.T) {
		res := runSNMPCmd(t, walkBin,
			"-v", "3", "-l", "authPriv", "-u", "cli-walk",
			"-a", "SHA", "-A", testAuthPass,
			"-x", "AES", "-X", testPrivPass,
			"-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr), dotOID(oidTableRoot),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assertTableWalkOutput(t, res.Output)
	})

	t.Run("snmpbulkwalk_v2c", func(t *testing.T) {
		res := runSNMPCmd(t, bulkBin,
			"-v", "2c", "-c", testReadCommunity, "-Cr3", "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr), dotOID(oidTableRoot),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assertTableWalkOutput(t, res.Output)
	})

	t.Run("snmpbulkwalk_v3_authPriv", func(t *testing.T) {
		res := runSNMPCmd(t, bulkBin,
			"-v", "3", "-l", "authPriv", "-u", "cli-walk",
			"-a", "SHA", "-A", testAuthPass,
			"-x", "AES", "-X", testPrivPass,
			"-Cr3", "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr), dotOID(oidTableRoot),
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assertTableWalkOutput(t, res.Output)
	})
}

func TestNetSNMPSetInterop(t *testing.T) {
	bin := clitest.LookPath(t, "snmpset")

	t.Run("v1_set_and_enforcement", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		res := runSNMPCmd(t, bin,
			"-v", "1", "-c", testWriteCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidTypeInt), "i", "101",
			dotOID(oidSysName), "s", "cli-v1-router",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		gotInt, ok := agent.Get(oidTypeInt)
		require.True(t, ok)
		vInt, ok := gotInt.Int32()
		require.True(t, ok)
		assert.Equal(t, int32(101), vInt)
		gotName, ok := agent.Get(oidSysName)
		require.True(t, ok)
		assert.Equal(t, "cli-v1-router", gotName.String())

		roRes := runSNMPCmd(t, bin,
			"-v", "1", "-c", testWriteCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidSysDescr), "s", "blocked",
		)
		assert.NotEqual(t, 0, roRes.ExitCode, roRes.Output)
		gotDescr, ok := agent.Get(oidSysDescr)
		require.True(t, ok)
		assert.Equal(t, "testkit-snmp-agent", gotDescr.String())

		commRes := runSNMPCmd(t, bin,
			"-v", "1", "-c", testReadCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidSysName), "s", "unauthorized",
		)
		assert.NotEqual(t, 0, commRes.ExitCode, commRes.Output)
		gotNameAfter, ok := agent.Get(oidSysName)
		require.True(t, ok)
		assert.Equal(t, "cli-v1-router", gotNameAfter.String())
	})

	t.Run("v2c_set_all_types", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		res := runSNMPCmd(t, bin,
			"-v", "2c", "-c", testWriteCommunity, "-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidTypeInt), "i", "202",
			dotOID(oidSysName), "s", "cli-v2c-router",
			dotOID(oidTypeOID), "o", ".1.3.6.1.4.1.99999.77",
			dotOID(oidTypeIP), "a", "198.51.100.7",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)

		vInt, ok := agent.Get(oidTypeInt)
		require.True(t, ok)
		n, ok := vInt.Int32()
		require.True(t, ok)
		assert.Equal(t, int32(202), n)

		vName, ok := agent.Get(oidSysName)
		require.True(t, ok)
		assert.Equal(t, "cli-v2c-router", vName.String())

		vOID, ok := agent.Get(oidTypeOID)
		require.True(t, ok)
		gotOID, ok := vOID.OID()
		require.True(t, ok)
		assert.Equal(t, "1.3.6.1.4.1.99999.77", gotOID.String())

		vIP, ok := agent.Get(oidTypeIP)
		require.True(t, ok)
		gotIP, ok := vIP.IP()
		require.True(t, ok)
		assert.Equal(t, netip.MustParseAddr("198.51.100.7"), gotIP)
	})

	t.Run("v3_authPriv_set", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetUser(snmptest.V3User{
			Name:         "cli-set",
			AuthProtocol: snmptest.AuthSHA1,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES128,
			PrivPass:     testPrivPass,
		})

		res := runSNMPCmd(t, bin,
			"-v", "3", "-l", "authPriv", "-u", "cli-set",
			"-a", "SHA", "-A", testAuthPass,
			"-x", "AES", "-X", testPrivPass,
			"-On", "-r", "0", "-t", "1",
			snmpTarget(agent.Addr),
			dotOID(oidSysContact), "s", "v3ops@example.com",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		got, ok := agent.Get(oidSysContact)
		require.True(t, ok)
		assert.Equal(t, "v3ops@example.com", got.String())
	})
}

func TestNetSNMPTrapAndInformInterop(t *testing.T) {
	trapBin := clitest.LookPath(t, "snmptrap")
	informBin := clitest.LookPath(t, "snmpinform")

	t.Run("snmptrap_v1", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)
		res := runSNMPCmd(t, trapBin,
			"-v", "1", "-c", "cli-v1-trap",
			snmpTarget(recv.Addr),
			dotOID(oidEnterpriseTest), "192.0.2.99", "6", "12", "5500",
			dotOID(oidTrapDetail), "s", "cli-v1-event",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.SpecificTrap == 12
		})
		require.NoError(t, err)
		require.NoError(t, tr.ParseErr)
		assert.Equal(t, snmptest.Version1, tr.Version)
		assert.Equal(t, snmptest.PDUTrapV1, tr.PDUType)
		assert.Equal(t, "cli-v1-trap", tr.Community)
		assert.Equal(t, oidEnterpriseTest+".0.12", tr.TrapOID.String())
		assert.Equal(t, netip.MustParseAddr("192.0.2.99"), tr.AgentAddr)
		assert.Equal(t, uint32(5500), tr.SysUpTime)
		require.Len(t, tr.VarBinds, 1)
		assert.Equal(t, "cli-v1-event", tr.VarBinds[0].Value.String())
	})

	t.Run("snmptrap_v2c", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)
		res := runSNMPCmd(t, trapBin,
			"-v", "2c", "-c", "cli-v2-trap",
			snmpTarget(recv.Addr),
			"6600", dotOID(oidTrapLinkDown),
			dotOID(oidTrapDetail), "s", "cli-v2-event",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.TrapOID.String() == oidTrapLinkDown
		})
		require.NoError(t, err)
		require.NoError(t, tr.ParseErr)
		assert.Equal(t, snmptest.Version2c, tr.Version)
		assert.Equal(t, snmptest.PDUTrapV2, tr.PDUType)
		assert.Equal(t, "cli-v2-trap", tr.Community)
		assert.Equal(t, uint32(6600), tr.SysUpTime)
		require.Len(t, tr.VarBinds, 3)
		assert.Equal(t, "cli-v2-event", tr.VarBinds[2].Value.String())
	})

	t.Run("snmptrap_v3_authPriv", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)
		senderEngineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x63, 0x6c, 0x69, 0x74, 0x72, 0x61, 0x70}
		recv.SetUser(snmptest.V3User{
			Name:         "cli-v3trap",
			AuthProtocol: snmptest.AuthSHA1,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES128,
			PrivPass:     testPrivPass,
			EngineID:     senderEngineID,
		})

		res := runSNMPCmd(t, trapBin,
			"-v", "3",
			"-e", "0x"+hex.EncodeToString(senderEngineID),
			"-l", "authPriv", "-u", "cli-v3trap",
			"-a", "SHA", "-A", testAuthPass,
			"-x", "AES", "-X", testPrivPass,
			snmpTarget(recv.Addr),
			"7700", dotOID(oidTrapLinkDown),
			dotOID(oidTrapDetail), "s", "cli-v3-event",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.UserName == "cli-v3trap"
		})
		require.NoError(t, err)
		require.NoError(t, tr.ParseErr)
		assert.Equal(t, snmptest.Version3, tr.Version)
		assert.Equal(t, snmptest.PDUTrapV2, tr.PDUType)
		assert.Equal(t, snmptest.SecAuthPriv, tr.SecurityLevel)
		assert.Equal(t, senderEngineID, tr.EngineID)
		assert.Equal(t, uint32(7700), tr.SysUpTime)
		require.Len(t, tr.VarBinds, 3)
		assert.Equal(t, "cli-v3-event", tr.VarBinds[2].Value.String())
	})

	t.Run("snmpinform_v2c_and_drop_retry", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)

		okRes := runSNMPCmd(t, informBin,
			"-v", "2c", "-c", "cli-v2-inform",
			"-r", "0", "-t", "1",
			snmpTarget(recv.Addr),
			"8700", dotOID(oidTrapLinkDown),
			dotOID(oidTrapDetail), "s", "cli-v2-inform-ok",
		)
		assert.Equal(t, 0, okRes.ExitCode, okRes.Output)
		assert.Equal(t, 1, recv.Count())

		var attempts atomic.Int32
		recv.SetOnTrap(func(ex *snmptest.TrapExchange) {
			if attempts.Add(1) == 1 {
				ex.Drop()
			}
		})

		res := runSNMPCmd(t, informBin,
			"-v", "2c", "-c", "cli-v2-inform",
			"-r", "2", "-t", "1",
			snmpTarget(recv.Addr),
			"8800", dotOID(oidTrapLinkDown),
			dotOID(oidTrapDetail), "s", "cli-v2-inform-retry",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)
		assert.GreaterOrEqual(t, attempts.Load(), int32(2))

		traps := recv.Traps()
		require.GreaterOrEqual(t, len(traps), 3)
		assert.Equal(t, snmptest.PDUInformRequest, traps[0].PDUType)
		assert.Equal(t, oidTrapLinkDown, traps[0].TrapOID.String())
	})

	t.Run("snmpinform_v3_authPriv", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)
		recv.SetUser(snmptest.V3User{
			Name:         "cli-v3inform",
			AuthProtocol: snmptest.AuthSHA1,
			AuthPass:     testAuthPass,
			PrivProtocol: snmptest.PrivAES128,
			PrivPass:     testPrivPass,
		})

		res := runSNMPCmd(t, informBin,
			"-v", "3", "-l", "authPriv", "-u", "cli-v3inform",
			"-a", "SHA", "-A", testAuthPass,
			"-x", "AES", "-X", testPrivPass,
			"-r", "1", "-t", "1",
			snmpTarget(recv.Addr),
			"9900", dotOID(oidTrapLinkDown),
			dotOID(oidTrapDetail), "s", "cli-v3-inform-event",
		)
		assert.Equal(t, 0, res.ExitCode, res.Output)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.PDUType == snmptest.PDUInformRequest && tr.UserName == "cli-v3inform"
		})
		require.NoError(t, err)
		require.NoError(t, tr.ParseErr)
		assert.Equal(t, snmptest.Version3, tr.Version)
		assert.Equal(t, snmptest.SecAuthPriv, tr.SecurityLevel)
		assert.Equal(t, recv.EngineID(), tr.EngineID)
		assert.Equal(t, uint32(9900), tr.SysUpTime)
		require.Len(t, tr.VarBinds, 3)
		assert.Equal(t, "cli-v3-inform-event", tr.VarBinds[2].Value.String())
	})
}
