package snmp_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/snmptest"
)

func dialGoSNMP(t *testing.T, params *gosnmp.GoSNMP) *gosnmp.GoSNMP {
	t.Helper()
	if params.Timeout == 0 {
		params.Timeout = 2 * time.Second
	}
	if params.Context == nil {
		params.Context = t.Context()
	}
	require.NoError(t, params.Connect())
	t.Cleanup(func() {
		_ = params.Conn.Close()
	})
	return params
}

func newV1Client(t *testing.T, agent *snmptest.Agent, community string) *gosnmp.GoSNMP {
	t.Helper()
	return dialGoSNMP(t, &gosnmp.GoSNMP{
		Target:    agent.Host(),
		Port:      agent.Port(),
		Community: community,
		Version:   gosnmp.Version1,
		Timeout:   2 * time.Second,
		Retries:   0,
	})
}

func newV2cClient(t *testing.T, agent *snmptest.Agent, community string) *gosnmp.GoSNMP {
	t.Helper()
	return dialGoSNMP(t, &gosnmp.GoSNMP{
		Target:    agent.Host(),
		Port:      agent.Port(),
		Community: community,
		Version:   gosnmp.Version2c,
		Timeout:   2 * time.Second,
		Retries:   0,
	})
}

func newV3Client(
	t *testing.T,
	host string,
	port uint16,
	flags gosnmp.SnmpV3MsgFlags,
	usm *gosnmp.UsmSecurityParameters,
	timeout time.Duration,
	retries int,
) *gosnmp.GoSNMP {
	t.Helper()
	return dialGoSNMP(t, &gosnmp.GoSNMP{
		Target:             host,
		Port:               port,
		Version:            gosnmp.Version3,
		SecurityModel:      gosnmp.UserSecurityModel,
		MsgFlags:           flags,
		SecurityParameters: usm,
		Timeout:            timeout,
		Retries:            retries,
	})
}

func trimDot(oid string) string {
	return strings.TrimPrefix(oid, ".")
}

func TestGoSNMPAgentV1(t *testing.T) {
	t.Run("get_getnext_walk_set", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		rc := newV1Client(t, agent, testReadCommunity)

		pkt, err := rc.Get([]string{oidSysDescr, oidTypeInt})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, pkt.Error)
		require.Len(t, pkt.Variables, 2)
		assert.Equal(t, oidSysDescr, trimDot(pkt.Variables[0].Name))
		assert.Equal(t, []byte("testkit-snmp-agent"), pkt.Variables[0].Value)
		assert.Equal(t, -42, pkt.Variables[1].Value)

		next, err := rc.GetNext([]string{oidSysDescr})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, next.Error)
		require.Len(t, next.Variables, 1)
		assert.Equal(t, oidSysObjectID, trimDot(next.Variables[0].Name))
		assert.Equal(t, "1.3.6.1.4.1.99999.0", trimDot(next.Variables[0].Value.(string)))

		walked, err := rc.WalkAll(oidTableRoot)
		require.NoError(t, err)
		require.Len(t, walked, 5)
		gotOIDs := make([]string, len(walked))
		for i, v := range walked {
			gotOIDs[i] = trimDot(v.Name)
		}
		assert.Equal(t, []string{oidTable1, oidTable2, oidTable3, oidTable10, oidTable20}, gotOIDs)

		wc := newV1Client(t, agent, testWriteCommunity)
		setResp, err := wc.Set([]gosnmp.SnmpPDU{
			{Name: oidSysName, Type: gosnmp.OctetString, Value: "router-v1"},
		})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, setResp.Error)

		v, ok := agent.Get(oidSysName)
		require.True(t, ok)
		assert.Equal(t, "router-v1", v.String())

		readWithWrite, err := wc.Get([]string{oidSysName})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, readWithWrite.Error)
		assert.Equal(t, []byte("router-v1"), readWithWrite.Variables[0].Value)
	})

	t.Run("missing_oid_and_readonly", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		rc := newV1Client(t, agent, testReadCommunity)

		pkt, err := rc.Get([]string{oidSysDescr, oidMissingObject})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoSuchName, pkt.Error)
		assert.Equal(t, uint8(2), pkt.ErrorIndex)

		wc := newV1Client(t, agent, testWriteCommunity)
		setResp, err := wc.Set([]gosnmp.SnmpPDU{
			{Name: oidSysDescr, Type: gosnmp.OctetString, Value: "overwrite"},
		})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.ReadOnly, setResp.Error)
		assert.Equal(t, uint8(1), setResp.ErrorIndex)

		v, ok := agent.Get(oidSysDescr)
		require.True(t, ok)
		assert.Equal(t, "testkit-snmp-agent", v.String())
	})

	t.Run("community_enforcement", func(t *testing.T) {
		agent := newPopulatedAgent(t)

		readOnlyClient := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    agent.Host(),
			Port:      agent.Port(),
			Community: testReadCommunity,
			Version:   gosnmp.Version1,
			Timeout:   150 * time.Millisecond,
			Retries:   0,
		})
		_, err := readOnlyClient.Set([]gosnmp.SnmpPDU{
			{Name: oidSysName, Type: gosnmp.OctetString, Value: "unauthorized"},
		})
		require.Error(t, err)
		v, ok := agent.Get(oidSysName)
		require.True(t, ok)
		assert.Equal(t, "router-01", v.String())

		wrongComm := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    agent.Host(),
			Port:      agent.Port(),
			Community: "wrong-community",
			Version:   gosnmp.Version1,
			Timeout:   150 * time.Millisecond,
			Retries:   0,
		})
		_, err = wrongComm.Get([]string{oidSysDescr})
		require.Error(t, err)
	})
}

func TestGoSNMPAgentV2c(t *testing.T) {
	t.Run("all_value_types", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		c := newV2cClient(t, agent, testReadCommunity)

		oids := []string{
			oidTypeInt,
			oidTypeStr,
			oidTypeBytes,
			oidTypeOID,
			oidTypeIP,
			oidTypeCnt32,
			oidTypeGauge32,
			oidTypeTicks,
			oidTypeOpaque,
			oidTypeCnt64,
			oidTypeNull,
		}
		pkt, err := c.Get(oids)
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, pkt.Error)
		require.Len(t, pkt.Variables, len(oids))

		assert.Equal(t, gosnmp.Integer, pkt.Variables[0].Type)
		assert.Equal(t, -42, pkt.Variables[0].Value)

		assert.Equal(t, gosnmp.OctetString, pkt.Variables[1].Type)
		assert.Equal(t, []byte("hello-snmp"), pkt.Variables[1].Value)

		assert.Equal(t, gosnmp.OctetString, pkt.Variables[2].Type)
		assert.Equal(t, testBinaryBytes, pkt.Variables[2].Value)

		assert.Equal(t, gosnmp.ObjectIdentifier, pkt.Variables[3].Type)
		assert.Equal(t, "1.3.6.1.4.1.99999.42", trimDot(pkt.Variables[3].Value.(string)))

		assert.Equal(t, gosnmp.IPAddress, pkt.Variables[4].Type)
		assert.Equal(t, "192.0.2.10", pkt.Variables[4].Value)

		assert.Equal(t, gosnmp.Counter32, pkt.Variables[5].Type)
		assert.Equal(t, uint(123456), pkt.Variables[5].Value)

		assert.Equal(t, gosnmp.Gauge32, pkt.Variables[6].Type)
		assert.Equal(t, uint(98765), pkt.Variables[6].Value)

		assert.Equal(t, gosnmp.TimeTicks, pkt.Variables[7].Type)
		assert.Equal(t, uint32(54321), pkt.Variables[7].Value)

		assert.Equal(t, gosnmp.Opaque, pkt.Variables[8].Type)
		assert.Equal(t, testOpaqueBytes, pkt.Variables[8].Value)

		assert.Equal(t, gosnmp.Counter64, pkt.Variables[9].Type)
		assert.Equal(t, uint64(123456789012345), pkt.Variables[9].Value)

		assert.Equal(t, gosnmp.Null, pkt.Variables[10].Type)
		assert.Nil(t, pkt.Variables[10].Value)
	})

	t.Run("no_such_object_and_no_such_instance", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		c := newV2cClient(t, agent, testReadCommunity)

		pkt, err := c.Get([]string{oidMissingObject, oidMissingInstance, oidSysDescr})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, pkt.Error)
		require.Len(t, pkt.Variables, 3)

		assert.Equal(t, gosnmp.NoSuchObject, pkt.Variables[0].Type)
		assert.Equal(t, gosnmp.NoSuchInstance, pkt.Variables[1].Type)
		assert.Equal(t, gosnmp.OctetString, pkt.Variables[2].Type)
		assert.Equal(t, []byte("testkit-snmp-agent"), pkt.Variables[2].Value)
	})

	t.Run("getnext_getbulk_walk_bulkwalk", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		c := newV2cClient(t, agent, testReadCommunity)

		next, err := c.GetNext([]string{oidTable2})
		require.NoError(t, err)
		require.Len(t, next.Variables, 1)
		assert.Equal(t, oidTable3, trimDot(next.Variables[0].Name))

		bulk, err := c.GetBulk([]string{oidSysDescr, oidTableRoot}, 1, 3)
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, bulk.Error)
		require.Len(t, bulk.Variables, 4)
		assert.Equal(t, oidSysObjectID, trimDot(bulk.Variables[0].Name))
		assert.Equal(t, oidTable1, trimDot(bulk.Variables[1].Name))
		assert.Equal(t, oidTable2, trimDot(bulk.Variables[2].Name))
		assert.Equal(t, oidTable3, trimDot(bulk.Variables[3].Name))

		wantOrder := []string{oidTable1, oidTable2, oidTable3, oidTable10, oidTable20}
		wantVals := []string{"row-1", "row-2", "row-3", "row-10", "row-20"}

		walked, err := c.WalkAll(oidTableRoot)
		require.NoError(t, err)
		require.Len(t, walked, len(wantOrder))
		for i, vb := range walked {
			assert.Equal(t, wantOrder[i], trimDot(vb.Name))
			assert.Equal(t, []byte(wantVals[i]), vb.Value)
		}

		c.MaxRepetitions = 2
		bulkWalked, err := c.BulkWalkAll(oidTableRoot)
		require.NoError(t, err)
		require.Len(t, bulkWalked, len(wantOrder))
		for i, vb := range bulkWalked {
			assert.Equal(t, wantOrder[i], trimDot(vb.Name))
			assert.Equal(t, []byte(wantVals[i]), vb.Value)
		}
	})

	t.Run("set_and_atomic_rollback", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		wc := newV2cClient(t, agent, testWriteCommunity)

		resp, err := wc.Set([]gosnmp.SnmpPDU{
			{Name: oidSysContact, Type: gosnmp.OctetString, Value: "noc@example.com"},
			{Name: oidTypeInt, Type: gosnmp.Integer, Value: 777},
		})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, resp.Error)

		contact, ok := agent.Get(oidSysContact)
		require.True(t, ok)
		assert.Equal(t, "noc@example.com", contact.String())
		intVal, ok := agent.Get(oidTypeInt)
		require.True(t, ok)
		gotInt, ok := intVal.Int32()
		require.True(t, ok)
		assert.Equal(t, int32(777), gotInt)

		failResp, err := wc.Set([]gosnmp.SnmpPDU{
			{Name: oidSysContact, Type: gosnmp.OctetString, Value: "should-rollback"},
			{Name: oidSysDescr, Type: gosnmp.OctetString, Value: "read-only-target"},
		})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NotWritable, failResp.Error)
		assert.Equal(t, uint8(2), failResp.ErrorIndex)

		contactAfter, ok := agent.Get(oidSysContact)
		require.True(t, ok)
		assert.Equal(t, "noc@example.com", contactAfter.String())
	})

	t.Run("setfunc_dynamic_value", func(t *testing.T) {
		agent := snmptest.NewTestAgent(t)
		var counter atomic.Uint32
		agent.SetFunc(oidTypeCnt32, func() snmptest.Value {
			return snmptest.Counter32(counter.Add(10))
		})

		c := newV2cClient(t, agent, testReadCommunity)
		for _, want := range []uint{10, 20, 30} {
			pkt, err := c.Get([]string{oidTypeCnt32})
			require.NoError(t, err)
			require.Len(t, pkt.Variables, 1)
			assert.Equal(t, gosnmp.Counter32, pkt.Variables[0].Type)
			assert.Equal(t, want, pkt.Variables[0].Value)
		}
	})
}

func TestGoSNMPAgentV3(t *testing.T) {
	t.Run("no_auth_no_priv", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetUser(snmptest.V3User{Name: "guest"})

		c := newV3Client(t, agent.Host(), agent.Port(), gosnmp.NoAuthNoPriv, &gosnmp.UsmSecurityParameters{
			UserName: "guest",
		}, 2*time.Second, 0)

		pkt, err := c.Get([]string{oidSysDescr})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, pkt.Error)
		require.Len(t, pkt.Variables, 1)
		assert.Equal(t, []byte("testkit-snmp-agent"), pkt.Variables[0].Value)
	})

	authCases := []struct {
		name      string
		agentAuth snmptest.AuthProtocol
		cliAuth   gosnmp.SnmpV3AuthProtocol
	}{
		{"md5", snmptest.AuthMD5, gosnmp.MD5},
		{"sha1", snmptest.AuthSHA1, gosnmp.SHA},
		{"sha224", snmptest.AuthSHA224, gosnmp.SHA224},
		{"sha256", snmptest.AuthSHA256, gosnmp.SHA256},
		{"sha384", snmptest.AuthSHA384, gosnmp.SHA384},
		{"sha512", snmptest.AuthSHA512, gosnmp.SHA512},
	}
	for _, tc := range authCases {
		t.Run("auth_no_priv_"+tc.name, func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "user-" + tc.name,
				AuthProtocol: tc.agentAuth,
				AuthPass:     testAuthPass,
			})

			c := newV3Client(t, agent.Host(), agent.Port(), gosnmp.AuthNoPriv, &gosnmp.UsmSecurityParameters{
				UserName:                 "user-" + tc.name,
				AuthenticationProtocol:   tc.cliAuth,
				AuthenticationPassphrase: testAuthPass,
			}, 2*time.Second, 0)

			pkt, err := c.Get([]string{oidSysDescr, oidTypeCnt64})
			require.NoError(t, err)
			assert.Equal(t, gosnmp.NoError, pkt.Error)
			require.Len(t, pkt.Variables, 2)
			assert.Equal(t, []byte("testkit-snmp-agent"), pkt.Variables[0].Value)
			assert.Equal(t, uint64(123456789012345), pkt.Variables[1].Value)
		})
	}

	privCases := []struct {
		name      string
		agentAuth snmptest.AuthProtocol
		cliAuth   gosnmp.SnmpV3AuthProtocol
		agentPriv snmptest.PrivProtocol
		cliPriv   gosnmp.SnmpV3PrivProtocol
	}{
		{"md5_des", snmptest.AuthMD5, gosnmp.MD5, snmptest.PrivDES, gosnmp.DES},
		{"sha1_des", snmptest.AuthSHA1, gosnmp.SHA, snmptest.PrivDES, gosnmp.DES},
		{"sha1_aes", snmptest.AuthSHA1, gosnmp.SHA, snmptest.PrivAES128, gosnmp.AES},
		{"sha256_aes", snmptest.AuthSHA256, gosnmp.SHA256, snmptest.PrivAES128, gosnmp.AES},
		{"sha512_aes", snmptest.AuthSHA512, gosnmp.SHA512, snmptest.PrivAES128, gosnmp.AES},
		{"md5_aes192_blumenthal", snmptest.AuthMD5, gosnmp.MD5, snmptest.PrivAES192, gosnmp.AES192},
		{"sha1_aes192_blumenthal", snmptest.AuthSHA1, gosnmp.SHA, snmptest.PrivAES192, gosnmp.AES192},
		{"sha224_aes192_blumenthal", snmptest.AuthSHA224, gosnmp.SHA224, snmptest.PrivAES192, gosnmp.AES192},
		{"sha256_aes192_blumenthal", snmptest.AuthSHA256, gosnmp.SHA256, snmptest.PrivAES192, gosnmp.AES192},
		{"md5_aes256_blumenthal", snmptest.AuthMD5, gosnmp.MD5, snmptest.PrivAES256, gosnmp.AES256},
		{"sha1_aes256_blumenthal", snmptest.AuthSHA1, gosnmp.SHA, snmptest.PrivAES256, gosnmp.AES256},
		{"sha224_aes256_blumenthal", snmptest.AuthSHA224, gosnmp.SHA224, snmptest.PrivAES256, gosnmp.AES256},
		{"sha256_aes256_blumenthal", snmptest.AuthSHA256, gosnmp.SHA256, snmptest.PrivAES256, gosnmp.AES256},
		{"sha384_aes256_blumenthal", snmptest.AuthSHA384, gosnmp.SHA384, snmptest.PrivAES256, gosnmp.AES256},
		{"sha512_aes256_blumenthal", snmptest.AuthSHA512, gosnmp.SHA512, snmptest.PrivAES256, gosnmp.AES256},
		{"md5_aes192c_reeder", snmptest.AuthMD5, gosnmp.MD5, snmptest.PrivAES192C, gosnmp.AES192C},
		{"sha1_aes192c_reeder", snmptest.AuthSHA1, gosnmp.SHA, snmptest.PrivAES192C, gosnmp.AES192C},
		{"md5_aes256c_reeder", snmptest.AuthMD5, gosnmp.MD5, snmptest.PrivAES256C, gosnmp.AES256C},
		{"sha1_aes256c_reeder", snmptest.AuthSHA1, gosnmp.SHA, snmptest.PrivAES256C, gosnmp.AES256C},
		{"sha224_aes256c_reeder", snmptest.AuthSHA224, gosnmp.SHA224, snmptest.PrivAES256C, gosnmp.AES256C},
		{"sha256_aes256c_reeder", snmptest.AuthSHA256, gosnmp.SHA256, snmptest.PrivAES256C, gosnmp.AES256C},
		{"sha512_aes256c_reeder", snmptest.AuthSHA512, gosnmp.SHA512, snmptest.PrivAES256C, gosnmp.AES256C},
	}
	for _, tc := range privCases {
		t.Run("auth_priv_"+tc.name, func(t *testing.T) {
			agent := newPopulatedAgent(t)
			userName := "priv-" + tc.name
			agent.SetUser(snmptest.V3User{
				Name:         userName,
				AuthProtocol: tc.agentAuth,
				AuthPass:     testAuthPass,
				PrivProtocol: tc.agentPriv,
				PrivPass:     testPrivPass,
			})

			c := newV3Client(t, agent.Host(), agent.Port(), gosnmp.AuthPriv, &gosnmp.UsmSecurityParameters{
				UserName:                 userName,
				AuthenticationProtocol:   tc.cliAuth,
				AuthenticationPassphrase: testAuthPass,
				PrivacyProtocol:          tc.cliPriv,
				PrivacyPassphrase:        testPrivPass,
			}, 2*time.Second, 0)

			pkt, err := c.Get([]string{oidSysDescr, oidTypeIP})
			require.NoError(t, err)
			assert.Equal(t, gosnmp.NoError, pkt.Error)
			require.Len(t, pkt.Variables, 2)
			assert.Equal(t, []byte("testkit-snmp-agent"), pkt.Variables[0].Value)
			assert.Equal(t, "192.0.2.10", pkt.Variables[1].Value)

			walked, err := c.WalkAll(oidTableRoot)
			require.NoError(t, err)
			require.Len(t, walked, 5)
			assert.Equal(t, oidTable2, trimDot(walked[1].Name))
			assert.Equal(t, oidTable10, trimDot(walked[3].Name))

			c.MaxRepetitions = 3
			bulkWalked, err := c.BulkWalkAll(oidTableRoot)
			require.NoError(t, err)
			require.Len(t, bulkWalked, 5)
			assert.Equal(t, []byte("row-10"), bulkWalked[3].Value)

			wantName := "v3-" + tc.name
			setResp, err := c.Set([]gosnmp.SnmpPDU{
				{Name: oidSysName, Type: gosnmp.OctetString, Value: wantName},
			})
			require.NoError(t, err)
			assert.Equal(t, gosnmp.NoError, setResp.Error)
			got, ok := agent.Get(oidSysName)
			require.True(t, ok)
			assert.Equal(t, wantName, got.String())
		})
	}

	t.Run("negative_usm_cases", func(t *testing.T) {
		assertV3Rejected := func(t *testing.T, agent *snmptest.Agent, pkt *gosnmp.SnmpPacket, err error, wantReportOIDPrefix string) {
			t.Helper()
			reqs := agent.Requests()
			sawUnauth := false
			for _, r := range reqs {
				if !r.IsDiscovery && !r.Authenticated {
					sawUnauth = true
					break
				}
			}
			assert.True(t, sawUnauth, "expected agent to record an unauthenticated non-discovery v3 request; got %d requests", len(reqs))

			if err != nil {
				return
			}
			require.NotNil(t, pkt)
			assert.Equal(t, gosnmp.Report, pkt.PDUType, "expected error or Report PDU, got %v with vars %+v", pkt.PDUType, pkt.Variables)
			if wantReportOIDPrefix != "" {
				require.NotEmpty(t, pkt.Variables)
				assert.True(t, strings.HasPrefix(trimDot(pkt.Variables[0].Name), wantReportOIDPrefix),
					"unexpected Report OID %s (want prefix %s)", pkt.Variables[0].Name, wantReportOIDPrefix)
			}
		}

		t.Run("unknown_user", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "realuser",
				AuthProtocol: snmptest.AuthSHA256,
				AuthPass:     testAuthPass,
			})
			c := newV3Client(t, agent.Host(), agent.Port(), gosnmp.AuthNoPriv, &gosnmp.UsmSecurityParameters{
				UserName:                 "nosuchuser",
				AuthenticationProtocol:   gosnmp.SHA256,
				AuthenticationPassphrase: testAuthPass,
			}, 500*time.Millisecond, 0)
			pkt, err := c.Get([]string{oidSysDescr})
			assertV3Rejected(t, agent, pkt, err, oidUsmStatsUnknownUserNamesPrefix)
		})

		t.Run("wrong_auth_password", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "authuser",
				AuthProtocol: snmptest.AuthSHA256,
				AuthPass:     testAuthPass,
			})
			c := newV3Client(t, agent.Host(), agent.Port(), gosnmp.AuthNoPriv, &gosnmp.UsmSecurityParameters{
				UserName:                 "authuser",
				AuthenticationProtocol:   gosnmp.SHA256,
				AuthenticationPassphrase: "wrong-auth-password",
			}, 500*time.Millisecond, 0)
			pkt, err := c.Get([]string{oidSysDescr})
			assertV3Rejected(t, agent, pkt, err, oidUsmStatsWrongDigestsPrefix)
		})

		t.Run("wrong_priv_password", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "privuser",
				AuthProtocol: snmptest.AuthSHA256,
				AuthPass:     testAuthPass,
				PrivProtocol: snmptest.PrivAES128,
				PrivPass:     testPrivPass,
			})
			c := newV3Client(t, agent.Host(), agent.Port(), gosnmp.AuthPriv, &gosnmp.UsmSecurityParameters{
				UserName:                 "privuser",
				AuthenticationProtocol:   gosnmp.SHA256,
				AuthenticationPassphrase: testAuthPass,
				PrivacyProtocol:          gosnmp.AES,
				PrivacyPassphrase:        "wrong-priv-password",
			}, 500*time.Millisecond, 0)
			pkt, err := c.Get([]string{oidSysDescr})
			assertV3Rejected(t, agent, pkt, err, oidUsmStatsDecryptionErrorsPrefix)
		})

		t.Run("security_level_mismatch", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "privonly",
				AuthProtocol: snmptest.AuthSHA256,
				AuthPass:     testAuthPass,
				PrivProtocol: snmptest.PrivAES128,
				PrivPass:     testPrivPass,
			})
			c := newV3Client(t, agent.Host(), agent.Port(), gosnmp.NoAuthNoPriv, &gosnmp.UsmSecurityParameters{
				UserName: "privonly",
			}, 500*time.Millisecond, 0)
			pkt, err := c.Get([]string{oidSysDescr})
			assertV3Rejected(t, agent, pkt, err, oidUsmStatsUnsupportedSecLevelsPrefix)
		})
	})
}

func TestGoSNMPFaultInjectionAndCapture(t *testing.T) {
	t.Run("drop_first_packet_retries_and_succeeds", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetOnPacket(func(ex *snmptest.Exchange) {
			if ex.Seq == 1 {
				ex.Drop()
			}
		})

		c := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    agent.Host(),
			Port:      agent.Port(),
			Community: testReadCommunity,
			Version:   gosnmp.Version2c,
			Timeout:   150 * time.Millisecond,
			Retries:   2,
		})

		pkt, err := c.Get([]string{oidSysDescr})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, pkt.Error)
		require.Len(t, pkt.Variables, 1)
		assert.Equal(t, []byte("testkit-snmp-agent"), pkt.Variables[0].Value)
		assert.GreaterOrEqual(t, len(agent.Requests()), 2)
	})

	t.Run("set_error_prevents_mib_mutation", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetOnPacket(func(ex *snmptest.Exchange) {
			ex.SetError(snmptest.ErrNoAccess, 1)
		})

		wc := newV2cClient(t, agent, testWriteCommunity)
		resp, err := wc.Set([]gosnmp.SnmpPDU{
			{Name: oidSysName, Type: gosnmp.OctetString, Value: "mutated"},
		})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoAccess, resp.Error)
		assert.Equal(t, uint8(1), resp.ErrorIndex)

		got, ok := agent.Get(oidSysName)
		require.True(t, ok)
		assert.Equal(t, "router-01", got.String())
	})

	t.Run("send_raw_corrupt_ber", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetOnPacket(func(ex *snmptest.Exchange) {
			ex.SendRaw([]byte{0x30, 0x80, 0xde, 0xad, 0xbe, 0xef})
		})

		c := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    agent.Host(),
			Port:      agent.Port(),
			Community: testReadCommunity,
			Version:   gosnmp.Version2c,
			Timeout:   500 * time.Millisecond,
			Retries:   0,
		})
		_, err := c.Get([]string{oidSysDescr})
		require.Error(t, err)
	})

	t.Run("delay_timeout_and_budget", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetDelay(200 * time.Millisecond)

		shortClient := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    agent.Host(),
			Port:      agent.Port(),
			Community: testReadCommunity,
			Version:   gosnmp.Version2c,
			Timeout:   60 * time.Millisecond,
			Retries:   0,
		})
		_, err := shortClient.Get([]string{oidSysDescr})
		require.Error(t, err)

		agent.SetDelay(0)
		agent.SetOnPacket(func(ex *snmptest.Exchange) {
			ex.Delay = 60 * time.Millisecond
		})
		budgetClient := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    agent.Host(),
			Port:      agent.Port(),
			Community: testReadCommunity,
			Version:   gosnmp.Version2c,
			Timeout:   2 * time.Second,
			Retries:   0,
		})
		start := time.Now()
		pkt, err := budgetClient.Get([]string{oidSysDescr})
		elapsed := time.Since(start)
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, pkt.Error)
		assert.GreaterOrEqual(t, elapsed, 50*time.Millisecond)
	})

	t.Run("requests_and_wait_for_request", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		c := newV2cClient(t, agent, testReadCommunity)

		pkt, err := c.Get([]string{oidSysDescr, oidSysName})
		require.NoError(t, err)
		assert.Equal(t, gosnmp.NoError, pkt.Error)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		rec, err := agent.WaitForRequest(ctx, func(r snmptest.RecordedRequest) bool {
			return r.Packet.PDUType == snmptest.PDUGetRequest
		})
		require.NoError(t, err)
		assert.Equal(t, snmptest.Version2c, rec.Packet.Version)
		assert.Equal(t, testReadCommunity, rec.Packet.Community)
		assert.True(t, rec.Authenticated)
		require.Len(t, rec.Packet.VarBinds, 2)
		assert.Equal(t, oidSysDescr, rec.Packet.VarBinds[0].OID.String())
		assert.Equal(t, oidSysName, rec.Packet.VarBinds[1].OID.String())

		reqs := agent.Requests()
		require.Len(t, reqs, 1)
		assert.Equal(t, rec.Seq, reqs[0].Seq)
	})
}

func TestGoSNMPTrapReceiver(t *testing.T) {
	t.Run("v1_generic_and_enterprise_traps", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)
		sender := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    recv.Host(),
			Port:      recv.Port(),
			Community: "trapcomm",
			Version:   gosnmp.Version1,
			Timeout:   2 * time.Second,
		})

		_, err := sender.SendTrap(gosnmp.SnmpTrap{
			Enterprise:   oidEnterpriseTest,
			AgentAddress: "192.0.2.50",
			GenericTrap:  2,
			SpecificTrap: 0,
			Timestamp:    4200,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidTrapDetail, Type: gosnmp.OctetString, Value: "eth0 down"},
			},
		})
		require.NoError(t, err)

		_, err = sender.SendTrap(gosnmp.SnmpTrap{
			Enterprise:   oidEnterpriseTest,
			AgentAddress: "192.0.2.51",
			GenericTrap:  6,
			SpecificTrap: 7,
			Timestamp:    8400,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidTrapCode, Type: gosnmp.Integer, Value: 99},
			},
		})
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		generic, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.GenericTrap == 2
		})
		require.NoError(t, err)
		require.NoError(t, generic.ParseErr)
		assert.Equal(t, snmptest.Version1, generic.Version)
		assert.Equal(t, snmptest.PDUTrapV1, generic.PDUType)
		assert.Equal(t, "trapcomm", generic.Community)
		assert.Equal(t, oidTrapLinkDown, generic.TrapOID.String())
		assert.Equal(t, oidEnterpriseTest, generic.Enterprise.String())
		assert.Equal(t, netip.MustParseAddr("192.0.2.50"), generic.AgentAddr)
		assert.Equal(t, uint32(4200), generic.SysUpTime)
		require.Len(t, generic.VarBinds, 1)
		assert.Equal(t, oidTrapDetail, generic.VarBinds[0].OID.String())
		assert.Equal(t, "eth0 down", generic.VarBinds[0].Value.String())

		specific, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.GenericTrap == 6 && tr.SpecificTrap == 7
		})
		require.NoError(t, err)
		require.NoError(t, specific.ParseErr)
		assert.Equal(t, oidEnterpriseTest+".0.7", specific.TrapOID.String())
		assert.Equal(t, netip.MustParseAddr("192.0.2.51"), specific.AgentAddr)
		assert.Equal(t, uint32(8400), specific.SysUpTime)
		require.Len(t, specific.VarBinds, 1)
		gotCode, ok := specific.VarBinds[0].Value.Int32()
		require.True(t, ok)
		assert.Equal(t, int32(99), gotCode)
	})

	t.Run("v2c_trap", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)
		sender := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    recv.Host(),
			Port:      recv.Port(),
			Community: "v2trap",
			Version:   gosnmp.Version2c,
			Timeout:   2 * time.Second,
		})

		_, err := sender.SendTrap(gosnmp.SnmpTrap{
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(7777)},
				{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: oidTrapLinkDown},
				{Name: oidTrapDetail, Type: gosnmp.OctetString, Value: "v2c-alert"},
			},
		})
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.TrapOID.String() == oidTrapLinkDown
		})
		require.NoError(t, err)
		require.NoError(t, tr.ParseErr)
		assert.Equal(t, snmptest.Version2c, tr.Version)
		assert.Equal(t, snmptest.PDUTrapV2, tr.PDUType)
		assert.Equal(t, "v2trap", tr.Community)
		assert.Equal(t, uint32(7777), tr.SysUpTime)
		require.Len(t, tr.VarBinds, 3)
		assert.Equal(t, oidTrapDetail, tr.VarBinds[2].OID.String())
		assert.Equal(t, "v2c-alert", tr.VarBinds[2].Value.String())
	})

	t.Run("v2c_inform_and_drop_retry", func(t *testing.T) {
		recv := snmptest.NewTestTrapReceiver(t)
		sender := dialGoSNMP(t, &gosnmp.GoSNMP{
			Target:    recv.Host(),
			Port:      recv.Port(),
			Community: "v2inform",
			Version:   gosnmp.Version2c,
			Timeout:   150 * time.Millisecond,
			Retries:   2,
		})

		ack, err := sender.SendTrap(gosnmp.SnmpTrap{
			IsInform: true,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(1000)},
				{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: oidTrapLinkDown},
				{Name: oidTrapDetail, Type: gosnmp.OctetString, Value: "inform-1"},
			},
		})
		require.NoError(t, err)
		require.NotNil(t, ack)
		assert.Equal(t, gosnmp.NoError, ack.Error)

		var attempts atomic.Int32
		recv.SetOnTrap(func(ex *snmptest.TrapExchange) {
			if attempts.Add(1) == 1 {
				ex.Drop()
			}
		})

		ack2, err := sender.SendTrap(gosnmp.SnmpTrap{
			IsInform: true,
			Variables: []gosnmp.SnmpPDU{
				{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(2000)},
				{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: oidTrapLinkDown},
				{Name: oidTrapDetail, Type: gosnmp.OctetString, Value: "inform-retry"},
			},
		})
		require.NoError(t, err)
		require.NotNil(t, ack2)
		assert.Equal(t, gosnmp.NoError, ack2.Error)
		assert.GreaterOrEqual(t, attempts.Load(), int32(2))
	})

	t.Run("v3_traps", func(t *testing.T) {
		senderEngineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x73, 0x65, 0x6e, 0x64, 0x65, 0x72}
		pinnedEngineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x70, 0x69, 0x6e, 0x6e, 0x65, 0x64}

		cases := []struct {
			name       string
			user       snmptest.V3User
			flags      gosnmp.SnmpV3MsgFlags
			usm        *gosnmp.UsmSecurityParameters
			wantSecLvl snmptest.SecurityLevel
			wantDetail string
			wantEngine []byte
		}{
			{
				name:  "no_auth_no_priv",
				user:  snmptest.V3User{Name: "v3trap-none"},
				flags: gosnmp.NoAuthNoPriv,
				usm: &gosnmp.UsmSecurityParameters{
					AuthoritativeEngineID:    string(senderEngineID),
					AuthoritativeEngineBoots: 1,
					AuthoritativeEngineTime:  10,
					UserName:                 "v3trap-none",
				},
				wantSecLvl: snmptest.SecNoAuthNoPriv,
				wantDetail: "v3-none",
				wantEngine: senderEngineID,
			},
			{
				name: "auth_no_priv_sha256_wildcard",
				user: snmptest.V3User{
					Name:         "v3trap-auth",
					AuthProtocol: snmptest.AuthSHA256,
					AuthPass:     testAuthPass,
				},
				flags: gosnmp.AuthNoPriv,
				usm: &gosnmp.UsmSecurityParameters{
					AuthoritativeEngineID:    string(senderEngineID),
					AuthoritativeEngineBoots: 1,
					AuthoritativeEngineTime:  20,
					UserName:                 "v3trap-auth",
					AuthenticationProtocol:   gosnmp.SHA256,
					AuthenticationPassphrase: testAuthPass,
				},
				wantSecLvl: snmptest.SecAuthNoPriv,
				wantDetail: "v3-sha256",
				wantEngine: senderEngineID,
			},
			{
				name: "auth_priv_sha256_aes_wildcard",
				user: snmptest.V3User{
					Name:         "v3trap-priv-wild",
					AuthProtocol: snmptest.AuthSHA256,
					AuthPass:     testAuthPass,
					PrivProtocol: snmptest.PrivAES128,
					PrivPass:     testPrivPass,
				},
				flags: gosnmp.AuthPriv,
				usm: &gosnmp.UsmSecurityParameters{
					AuthoritativeEngineID:    string(senderEngineID),
					AuthoritativeEngineBoots: 1,
					AuthoritativeEngineTime:  30,
					UserName:                 "v3trap-priv-wild",
					AuthenticationProtocol:   gosnmp.SHA256,
					AuthenticationPassphrase: testAuthPass,
					PrivacyProtocol:          gosnmp.AES,
					PrivacyPassphrase:        testPrivPass,
				},
				wantSecLvl: snmptest.SecAuthPriv,
				wantDetail: "v3-priv-wild",
				wantEngine: senderEngineID,
			},
			{
				name: "auth_priv_sha256_aes_pinned_engine",
				user: snmptest.V3User{
					Name:         "v3trap-priv-pin",
					AuthProtocol: snmptest.AuthSHA256,
					AuthPass:     testAuthPass,
					PrivProtocol: snmptest.PrivAES128,
					PrivPass:     testPrivPass,
					EngineID:     pinnedEngineID,
				},
				flags: gosnmp.AuthPriv,
				usm: &gosnmp.UsmSecurityParameters{
					AuthoritativeEngineID:    string(pinnedEngineID),
					AuthoritativeEngineBoots: 2,
					AuthoritativeEngineTime:  40,
					UserName:                 "v3trap-priv-pin",
					AuthenticationProtocol:   gosnmp.SHA256,
					AuthenticationPassphrase: testAuthPass,
					PrivacyProtocol:          gosnmp.AES,
					PrivacyPassphrase:        testPrivPass,
				},
				wantSecLvl: snmptest.SecAuthPriv,
				wantDetail: "v3-priv-pinned",
				wantEngine: pinnedEngineID,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				recv := snmptest.NewTestTrapReceiver(t)
				recv.SetUser(tc.user)

				sender := newV3Client(t, recv.Host(), recv.Port(), tc.flags, tc.usm, 2*time.Second, 0)
				_, err := sender.SendTrap(gosnmp.SnmpTrap{
					Variables: []gosnmp.SnmpPDU{
						{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(3333)},
						{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: oidTrapLinkDown},
						{Name: oidTrapDetail, Type: gosnmp.OctetString, Value: tc.wantDetail},
					},
				})
				require.NoError(t, err)

				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
					return tr.UserName == tc.user.Name
				})
				require.NoError(t, err)
				require.NoError(t, tr.ParseErr)
				assert.Equal(t, snmptest.Version3, tr.Version)
				assert.Equal(t, snmptest.PDUTrapV2, tr.PDUType)
				assert.Equal(t, tc.wantSecLvl, tr.SecurityLevel)
				assert.Equal(t, tc.wantEngine, tr.EngineID)
				assert.Equal(t, oidTrapLinkDown, tr.TrapOID.String())
				assert.Equal(t, uint32(3333), tr.SysUpTime)
				require.Len(t, tr.VarBinds, 3)
				assert.Equal(t, oidTrapDetail, tr.VarBinds[2].OID.String())
				assert.Equal(t, tc.wantDetail, tr.VarBinds[2].Value.String())
			})
		}
	})

	t.Run("v3_informs", func(t *testing.T) {
		t.Run("no_auth_no_priv", func(t *testing.T) {
			recv := snmptest.NewTestTrapReceiver(t)
			recv.SetUser(snmptest.V3User{Name: "inf-none"})

			sender := newV3Client(t, recv.Host(), recv.Port(), gosnmp.NoAuthNoPriv, &gosnmp.UsmSecurityParameters{
				UserName: "inf-none",
			}, 2*time.Second, 1)

			ack, err := sender.SendTrap(gosnmp.SnmpTrap{
				IsInform: true,
				Variables: []gosnmp.SnmpPDU{
					{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(4444)},
					{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: oidTrapLinkDown},
					{Name: oidTrapDetail, Type: gosnmp.OctetString, Value: "v3-inform-none"},
				},
			})
			require.NoError(t, err)
			require.NotNil(t, ack)
			assert.Equal(t, gosnmp.NoError, ack.Error)

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
				return tr.PDUType == snmptest.PDUInformRequest
			})
			require.NoError(t, err)
			require.NoError(t, tr.ParseErr)
			assert.Equal(t, "inf-none", tr.UserName)
			assert.Equal(t, snmptest.SecNoAuthNoPriv, tr.SecurityLevel)
			assert.Equal(t, recv.EngineID(), tr.EngineID)
			require.Len(t, tr.VarBinds, 3)
			assert.Equal(t, oidTrapDetail, tr.VarBinds[2].OID.String())
			assert.Equal(t, "v3-inform-none", tr.VarBinds[2].Value.String())
		})

		t.Run("auth_priv_sha256_aes", func(t *testing.T) {
			recv := snmptest.NewTestTrapReceiver(t)
			recv.SetUser(snmptest.V3User{
				Name:         "inf-priv",
				AuthProtocol: snmptest.AuthSHA256,
				AuthPass:     testAuthPass,
				PrivProtocol: snmptest.PrivAES128,
				PrivPass:     testPrivPass,
			})

			sender := newV3Client(t, recv.Host(), recv.Port(), gosnmp.AuthPriv, &gosnmp.UsmSecurityParameters{
				UserName:                 "inf-priv",
				AuthenticationProtocol:   gosnmp.SHA256,
				AuthenticationPassphrase: testAuthPass,
				PrivacyProtocol:          gosnmp.AES,
				PrivacyPassphrase:        testPrivPass,
			}, 2*time.Second, 1)

			ack, err := sender.SendTrap(gosnmp.SnmpTrap{
				IsInform: true,
				Variables: []gosnmp.SnmpPDU{
					{Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(5555)},
					{Name: "1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: oidTrapLinkDown},
					{Name: oidTrapDetail, Type: gosnmp.OctetString, Value: "v3-inform-priv"},
				},
			})
			require.NoError(t, err)
			require.NotNil(t, ack)
			assert.Equal(t, gosnmp.NoError, ack.Error)

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
				return tr.PDUType == snmptest.PDUInformRequest && tr.UserName == "inf-priv"
			})
			require.NoError(t, err)
			require.NoError(t, tr.ParseErr)
			assert.Equal(t, snmptest.SecAuthPriv, tr.SecurityLevel)
			assert.Equal(t, recv.EngineID(), tr.EngineID)
			require.Len(t, tr.VarBinds, 3)
			assert.Equal(t, oidTrapDetail, tr.VarBinds[2].OID.String())
			assert.Equal(t, "v3-inform-priv", tr.VarBinds[2].Value.String())
		})
	})
}

type trackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestGoSNMPTCPEOFReconnectClosesPreviousConn(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug: https://github.com/gosnmp/gosnmp/issues/666")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	var accepts atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n := accepts.Add(1)
			go func(c net.Conn, attempt int32) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 1024)
				nr, err := c.Read(buf)
				if err != nil || attempt == 1 {
					return
				}
				req, err := snmptest.UnmarshalPacket(buf[:nr])
				if err != nil {
					return
				}
				resp, err := snmptest.MarshalPacket(snmptest.Packet{
					Version:   req.Version,
					Community: req.Community,
					PDUType:   snmptest.PDUGetResponse,
					RequestID: req.RequestID,
					VarBinds: []snmptest.VarBind{
						{OID: snmptest.MustParseOID(oidSysDescr), Value: snmptest.OctetString("reconnected")},
					},
				})
				if err != nil {
					return
				}
				_, _ = c.Write(resp)
			}(conn, n)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	c := dialGoSNMP(t, &gosnmp.GoSNMP{
		Target:    host,
		Port:      uint16(port),
		Transport: "tcp",
		Community: testReadCommunity,
		Version:   gosnmp.Version2c,
		Timeout:   500 * time.Millisecond,
		Retries:   1,
	})
	firstConn := &trackingConn{Conn: c.Conn}
	c.Conn = firstConn
	t.Cleanup(func() { _ = firstConn.Conn.Close() })

	pkt, err := c.Get([]string{oidSysDescr})
	require.NoError(t, err)
	require.Len(t, pkt.Variables, 1)
	assert.Equal(t, []byte("reconnected"), pkt.Variables[0].Value)
	assert.GreaterOrEqual(t, accepts.Load(), int32(2))
	assert.True(t, c.Conn != net.Conn(firstConn), "expected c.Conn to be replaced on TCP EOF reconnect")
	assert.True(t, firstConn.closed.Load(), "previous Conn leaked without Close() on TCP EOF reconnect")
}
