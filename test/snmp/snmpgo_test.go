package snmp_test

import (
	"context"
	"testing"
	"time"

	"github.com/k-sone/snmpgo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/snmptest"
)

func openSNMPGo(t *testing.T, args snmpgo.SNMPArguments) *snmpgo.SNMP {
	t.Helper()
	if args.Timeout == 0 {
		args.Timeout = 2 * time.Second
	}
	client, err := snmpgo.NewSNMP(args)
	require.NoError(t, err)
	require.NoError(t, client.Open())
	t.Cleanup(client.Close)
	return client
}

func mustSNMPGoOIDs(t *testing.T, raw ...string) snmpgo.Oids {
	t.Helper()
	oids, err := snmpgo.NewOids(raw)
	require.NoError(t, err)
	return oids
}

func TestSNMPGoAgentV1(t *testing.T) {
	t.Run("get_and_getnext", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		client := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V1,
			Address:   agent.Addr,
			Community: testReadCommunity,
		})

		pdu, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr, oidTypeInt))
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())
		assert.Equal(t, 0, pdu.ErrorIndex())
		vbs := pdu.VarBinds()
		require.Len(t, vbs, 2)

		assert.Equal(t, oidSysDescr, vbs[0].Oid.String())
		descr, ok := vbs[0].Variable.(*snmpgo.OctetString)
		require.True(t, ok, "expected *snmpgo.OctetString, got %T", vbs[0].Variable)
		assert.Equal(t, []byte("testkit-snmp-agent"), descr.Value)

		assert.Equal(t, oidTypeInt, vbs[1].Oid.String())
		intVal, ok := vbs[1].Variable.(*snmpgo.Integer)
		require.True(t, ok, "expected *snmpgo.Integer, got %T", vbs[1].Variable)
		assert.Equal(t, int32(-42), intVal.Value)

		nextPDU, err := client.GetNextRequest(mustSNMPGoOIDs(t, oidSysDescr))
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, nextPDU.ErrorStatus())
		nextVBs := nextPDU.VarBinds()
		require.Len(t, nextVBs, 1)
		assert.Equal(t, oidSysObjectID, nextVBs[0].Oid.String())
		sysObjID, ok := nextVBs[0].Variable.(*snmpgo.Oid)
		require.True(t, ok, "expected *snmpgo.Oid, got %T", nextVBs[0].Variable)
		assert.Equal(t, "1.3.6.1.4.1.99999.0", sysObjID.String())
	})

	t.Run("missing_oid_no_such_name", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		client := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V1,
			Address:   agent.Addr,
			Community: testReadCommunity,
		})

		pdu, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr, oidMissingObject))
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoSuchName, pdu.ErrorStatus())
		assert.Equal(t, 2, pdu.ErrorIndex())
	})

	t.Run("wrong_community_timeout", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		client := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V1,
			Address:   agent.Addr,
			Community: "wrong-community",
			Timeout:   150 * time.Millisecond,
			Retries:   0,
		})

		_, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr))
		require.Error(t, err)
	})
}

func TestSNMPGoAgentV2c(t *testing.T) {
	t.Run("all_value_types", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		client := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V2c,
			Address:   agent.Addr,
			Community: testReadCommunity,
		})

		oids := mustSNMPGoOIDs(t,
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
		)
		pdu, err := client.GetRequest(oids)
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())
		vbs := pdu.VarBinds()
		require.Len(t, vbs, len(oids))

		vInt, ok := vbs[0].Variable.(*snmpgo.Integer)
		require.True(t, ok, "oidTypeInt: got %T", vbs[0].Variable)
		assert.Equal(t, int32(-42), vInt.Value)

		vStr, ok := vbs[1].Variable.(*snmpgo.OctetString)
		require.True(t, ok, "oidTypeStr: got %T", vbs[1].Variable)
		assert.Equal(t, []byte("hello-snmp"), vStr.Value)

		vBytes, ok := vbs[2].Variable.(*snmpgo.OctetString)
		require.True(t, ok, "oidTypeBytes: got %T", vbs[2].Variable)
		assert.Equal(t, testBinaryBytes, vBytes.Value)

		vOID, ok := vbs[3].Variable.(*snmpgo.Oid)
		require.True(t, ok, "oidTypeOID: got %T", vbs[3].Variable)
		assert.Equal(t, "1.3.6.1.4.1.99999.42", vOID.String())

		vIP, ok := vbs[4].Variable.(*snmpgo.Ipaddress)
		require.True(t, ok, "oidTypeIP: got %T", vbs[4].Variable)
		assert.Equal(t, "192.0.2.10", vIP.String())
		assert.Equal(t, []byte{192, 0, 2, 10}, vIP.Value)

		vCnt32, ok := vbs[5].Variable.(*snmpgo.Counter32)
		require.True(t, ok, "oidTypeCnt32: got %T", vbs[5].Variable)
		assert.Equal(t, uint32(123456), vCnt32.Value)

		vGauge32, ok := vbs[6].Variable.(*snmpgo.Gauge32)
		require.True(t, ok, "oidTypeGauge32: got %T", vbs[6].Variable)
		assert.Equal(t, uint32(98765), vGauge32.Value)

		vTicks, ok := vbs[7].Variable.(*snmpgo.TimeTicks)
		require.True(t, ok, "oidTypeTicks: got %T", vbs[7].Variable)
		assert.Equal(t, uint32(54321), vTicks.Value)

		vOpaque, ok := vbs[8].Variable.(*snmpgo.Opaque)
		require.True(t, ok, "oidTypeOpaque: got %T", vbs[8].Variable)
		assert.Equal(t, testOpaqueBytes, vOpaque.Value)

		vCnt64, ok := vbs[9].Variable.(*snmpgo.Counter64)
		require.True(t, ok, "oidTypeCnt64: got %T", vbs[9].Variable)
		assert.Equal(t, uint64(123456789012345), vCnt64.Value)

		_, ok = vbs[10].Variable.(*snmpgo.Null)
		require.True(t, ok, "oidTypeNull: got %T", vbs[10].Variable)
	})

	t.Run("no_such_object_and_no_such_instance", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		client := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V2c,
			Address:   agent.Addr,
			Community: testReadCommunity,
		})

		pdu, err := client.GetRequest(mustSNMPGoOIDs(t, oidMissingObject, oidMissingInstance, oidSysDescr))
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())
		vbs := pdu.VarBinds()
		require.Len(t, vbs, 3)

		assert.Equal(t, oidMissingObject, vbs[0].Oid.String())
		_, ok := vbs[0].Variable.(*snmpgo.NoSucheObject)
		require.True(t, ok, "expected *snmpgo.NoSucheObject, got %T", vbs[0].Variable)

		assert.Equal(t, oidMissingInstance, vbs[1].Oid.String())
		_, ok = vbs[1].Variable.(*snmpgo.NoSucheInstance)
		require.True(t, ok, "expected *snmpgo.NoSucheInstance, got %T", vbs[1].Variable)

		assert.Equal(t, oidSysDescr, vbs[2].Oid.String())
		descr, ok := vbs[2].Variable.(*snmpgo.OctetString)
		require.True(t, ok, "expected *snmpgo.OctetString, got %T", vbs[2].Variable)
		assert.Equal(t, []byte("testkit-snmp-agent"), descr.Value)
	})

	t.Run("getnext_getbulk_and_bulkwalk_order", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		client := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V2c,
			Address:   agent.Addr,
			Community: testReadCommunity,
		})

		nextPDU, err := client.GetNextRequest(mustSNMPGoOIDs(t, oidTable2))
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, nextPDU.ErrorStatus())
		require.Len(t, nextPDU.VarBinds(), 1)
		assert.Equal(t, oidTable3, nextPDU.VarBinds()[0].Oid.String())
		nextVal, ok := nextPDU.VarBinds()[0].Variable.(*snmpgo.OctetString)
		require.True(t, ok)
		assert.Equal(t, []byte("row-3"), nextVal.Value)

		bulkPDU, err := client.GetBulkRequest(mustSNMPGoOIDs(t, oidSysDescr, oidTableRoot), 1, 3)
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, bulkPDU.ErrorStatus())
		bulkVBs := bulkPDU.VarBinds()
		require.Len(t, bulkVBs, 4)
		assert.Equal(t, oidSysObjectID, bulkVBs[0].Oid.String())
		assert.Equal(t, oidTable1, bulkVBs[1].Oid.String())
		assert.Equal(t, oidTable2, bulkVBs[2].Oid.String())
		assert.Equal(t, oidTable3, bulkVBs[3].Oid.String())

		endBulkPDU, err := client.GetBulkRequest(mustSNMPGoOIDs(t, oidTable10), 0, 2)
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, endBulkPDU.ErrorStatus())
		endVBs := endBulkPDU.VarBinds()
		require.Len(t, endVBs, 2)
		assert.Equal(t, oidTable20, endVBs[0].Oid.String())
		row20, ok := endVBs[0].Variable.(*snmpgo.OctetString)
		require.True(t, ok)
		assert.Equal(t, []byte("row-20"), row20.Value)
		assert.Equal(t, oidTable20, endVBs[1].Oid.String())
		_, ok = endVBs[1].Variable.(*snmpgo.EndOfMibView)
		require.True(t, ok, "expected *snmpgo.EndOfMibView, got %T", endVBs[1].Variable)

		// Add an OID after oidTableRoot so GetBulkWalk exits the subtree cleanly
		// without hitting k-sone/snmpgo's sortableVarBinds.Less (< 1) bug when
		// EndOfMibView repeats the last OID in the same GetBulk response.
		agent.Set("1.3.6.1.4.1.99999.3.0", snmptest.OctetString("after-table"))

		walkPDU, err := client.GetBulkWalk(mustSNMPGoOIDs(t, oidTableRoot), 0, 2)
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, walkPDU.ErrorStatus())

		wantOIDs := []string{oidTable1, oidTable2, oidTable3, oidTable10, oidTable20}
		wantVals := []string{"row-1", "row-2", "row-3", "row-10", "row-20"}
		walkVBs := walkPDU.VarBinds()
		require.Len(t, walkVBs, len(wantOIDs))
		for i, vb := range walkVBs {
			assert.Equal(t, wantOIDs[i], vb.Oid.String())
			val, ok := vb.Variable.(*snmpgo.OctetString)
			require.True(t, ok, "row %d: got %T", i, vb.Variable)
			assert.Equal(t, []byte(wantVals[i]), val.Value)
		}
	})

	t.Run("fault_injection_drop_retry_and_delay_timeout", func(t *testing.T) {
		t.Run("drop_first_request_retries_and_succeeds", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetOnPacket(func(ex *snmptest.Exchange) {
				if ex.Seq == 1 {
					ex.Drop()
				}
			})

			client := openSNMPGo(t, snmpgo.SNMPArguments{
				Version:   snmpgo.V2c,
				Address:   agent.Addr,
				Community: testReadCommunity,
				Timeout:   150 * time.Millisecond,
				Retries:   2,
			})

			pdu, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr))
			require.NoError(t, err)
			assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())
			require.Len(t, pdu.VarBinds(), 1)
			descr, ok := pdu.VarBinds()[0].Variable.(*snmpgo.OctetString)
			require.True(t, ok)
			assert.Equal(t, []byte("testkit-snmp-agent"), descr.Value)
			assert.GreaterOrEqual(t, len(agent.Requests()), 2)
		})

		t.Run("delay_causes_timeout", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetDelay(200 * time.Millisecond)

			client := openSNMPGo(t, snmpgo.SNMPArguments{
				Version:   snmpgo.V2c,
				Address:   agent.Addr,
				Community: testReadCommunity,
				Timeout:   60 * time.Millisecond,
				Retries:   0,
			})

			_, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr))
			require.Error(t, err)
		})
	})
}

func TestSNMPGoAgentV3(t *testing.T) {
	t.Run("no_auth_no_priv", func(t *testing.T) {
		agent := newPopulatedAgent(t)
		agent.SetUser(snmptest.V3User{Name: "snmpgo-guest"})

		client := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:       snmpgo.V3,
			Address:       agent.Addr,
			UserName:      "snmpgo-guest",
			SecurityLevel: snmpgo.NoAuthNoPriv,
		})

		pdu, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr))
		require.NoError(t, err)
		assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())
		require.Len(t, pdu.VarBinds(), 1)
		descr, ok := pdu.VarBinds()[0].Variable.(*snmpgo.OctetString)
		require.True(t, ok)
		assert.Equal(t, []byte("testkit-snmp-agent"), descr.Value)
	})

	authCases := []struct {
		name      string
		agentAuth snmptest.AuthProtocol
		cliAuth   snmpgo.AuthProtocol
	}{
		{"md5", snmptest.AuthMD5, snmpgo.Md5},
		{"sha1", snmptest.AuthSHA1, snmpgo.Sha},
	}
	for _, tc := range authCases {
		t.Run("auth_no_priv_"+tc.name, func(t *testing.T) {
			agent := newPopulatedAgent(t)
			userName := "snmpgo-auth-" + tc.name
			agent.SetUser(snmptest.V3User{
				Name:         userName,
				AuthProtocol: tc.agentAuth,
				AuthPass:     testAuthPass,
			})

			client := openSNMPGo(t, snmpgo.SNMPArguments{
				Version:       snmpgo.V3,
				Address:       agent.Addr,
				UserName:      userName,
				SecurityLevel: snmpgo.AuthNoPriv,
				AuthProtocol:  tc.cliAuth,
				AuthPassword:  testAuthPass,
			})

			pdu, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr, oidTypeCnt64))
			require.NoError(t, err)
			assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())
			vbs := pdu.VarBinds()
			require.Len(t, vbs, 2)

			descr, ok := vbs[0].Variable.(*snmpgo.OctetString)
			require.True(t, ok)
			assert.Equal(t, []byte("testkit-snmp-agent"), descr.Value)

			cnt64, ok := vbs[1].Variable.(*snmpgo.Counter64)
			require.True(t, ok)
			assert.Equal(t, uint64(123456789012345), cnt64.Value)
		})
	}

	privCases := []struct {
		name      string
		agentAuth snmptest.AuthProtocol
		cliAuth   snmpgo.AuthProtocol
		agentPriv snmptest.PrivProtocol
		cliPriv   snmpgo.PrivProtocol
	}{
		{"md5_des", snmptest.AuthMD5, snmpgo.Md5, snmptest.PrivDES, snmpgo.Des},
		{"md5_aes", snmptest.AuthMD5, snmpgo.Md5, snmptest.PrivAES128, snmpgo.Aes},
		{"sha1_des", snmptest.AuthSHA1, snmpgo.Sha, snmptest.PrivDES, snmpgo.Des},
		{"sha1_aes", snmptest.AuthSHA1, snmpgo.Sha, snmptest.PrivAES128, snmpgo.Aes},
	}
	for _, tc := range privCases {
		t.Run("auth_priv_"+tc.name, func(t *testing.T) {
			agent := newPopulatedAgent(t)
			// Sentinel after oidTableRoot avoids k-sone/snmpgo's EndOfMibView
			// duplicate-OID sort bug during GetBulkWalk.
			agent.Set("1.3.6.1.4.1.99999.3.0", snmptest.OctetString("after-table"))
			userName := "snmpgo-priv-" + tc.name
			agent.SetUser(snmptest.V3User{
				Name:         userName,
				AuthProtocol: tc.agentAuth,
				AuthPass:     testAuthPass,
				PrivProtocol: tc.agentPriv,
				PrivPass:     testPrivPass,
			})

			client := openSNMPGo(t, snmpgo.SNMPArguments{
				Version:       snmpgo.V3,
				Address:       agent.Addr,
				UserName:      userName,
				SecurityLevel: snmpgo.AuthPriv,
				AuthProtocol:  tc.cliAuth,
				AuthPassword:  testAuthPass,
				PrivProtocol:  tc.cliPriv,
				PrivPassword:  testPrivPass,
			})

			pdu, err := client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr, oidTypeIP))
			require.NoError(t, err)
			assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())
			vbs := pdu.VarBinds()
			require.Len(t, vbs, 2)

			descr, ok := vbs[0].Variable.(*snmpgo.OctetString)
			require.True(t, ok)
			assert.Equal(t, []byte("testkit-snmp-agent"), descr.Value)

			ipVal, ok := vbs[1].Variable.(*snmpgo.Ipaddress)
			require.True(t, ok)
			assert.Equal(t, "192.0.2.10", ipVal.String())

			walkPDU, err := client.GetBulkWalk(mustSNMPGoOIDs(t, oidTableRoot), 0, 2)
			require.NoError(t, err)
			assert.Equal(t, snmpgo.NoError, walkPDU.ErrorStatus())

			wantOIDs := []string{oidTable1, oidTable2, oidTable3, oidTable10, oidTable20}
			wantVals := []string{"row-1", "row-2", "row-3", "row-10", "row-20"}
			walkVBs := walkPDU.VarBinds()
			require.Len(t, walkVBs, len(wantOIDs))
			for i, vb := range walkVBs {
				assert.Equal(t, wantOIDs[i], vb.Oid.String())
				val, ok := vb.Variable.(*snmpgo.OctetString)
				require.True(t, ok, "row %d: got %T", i, vb.Variable)
				assert.Equal(t, []byte(wantVals[i]), val.Value)
			}
		})
	}

	t.Run("negative_usm_cases", func(t *testing.T) {
		assertRejected := func(t *testing.T, agent *snmptest.Agent, args snmpgo.SNMPArguments) {
			t.Helper()
			args.Version = snmpgo.V3
			args.Address = agent.Addr
			args.Timeout = 500 * time.Millisecond
			args.Retries = 0

			client, err := snmpgo.NewSNMP(args)
			require.NoError(t, err)
			t.Cleanup(client.Close)

			openErr := client.Open()
			if openErr == nil {
				_, err = client.GetRequest(mustSNMPGoOIDs(t, oidSysDescr))
			} else {
				err = openErr
			}
			require.Error(t, err, "expected USM error for rejected v3 request")

			reqs := agent.Requests()
			sawUnauth := false
			for _, r := range reqs {
				if !r.IsDiscovery && !r.Authenticated {
					sawUnauth = true
					break
				}
			}
			assert.True(t, sawUnauth, "expected agent to record an unauthenticated non-discovery v3 request; got %d requests", len(reqs))
		}

		t.Run("unknown_user", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "realuser",
				AuthProtocol: snmptest.AuthSHA1,
				AuthPass:     testAuthPass,
			})
			assertRejected(t, agent, snmpgo.SNMPArguments{
				UserName:      "nosuchuser",
				SecurityLevel: snmpgo.AuthNoPriv,
				AuthProtocol:  snmpgo.Sha,
				AuthPassword:  testAuthPass,
			})
		})

		t.Run("wrong_auth_password", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "authuser",
				AuthProtocol: snmptest.AuthSHA1,
				AuthPass:     testAuthPass,
			})
			assertRejected(t, agent, snmpgo.SNMPArguments{
				UserName:      "authuser",
				SecurityLevel: snmpgo.AuthNoPriv,
				AuthProtocol:  snmpgo.Sha,
				AuthPassword:  "wrong-auth-password",
			})
		})

		t.Run("wrong_priv_password", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "privuser",
				AuthProtocol: snmptest.AuthSHA1,
				AuthPass:     testAuthPass,
				PrivProtocol: snmptest.PrivAES128,
				PrivPass:     testPrivPass,
			})
			assertRejected(t, agent, snmpgo.SNMPArguments{
				UserName:      "privuser",
				SecurityLevel: snmpgo.AuthPriv,
				AuthProtocol:  snmpgo.Sha,
				AuthPassword:  testAuthPass,
				PrivProtocol:  snmpgo.Aes,
				PrivPassword:  "wrong-priv-password",
			})
		})

		t.Run("security_level_mismatch", func(t *testing.T) {
			agent := newPopulatedAgent(t)
			agent.SetUser(snmptest.V3User{
				Name:         "privonly",
				AuthProtocol: snmptest.AuthSHA1,
				AuthPass:     testAuthPass,
				PrivProtocol: snmptest.PrivAES128,
				PrivPass:     testPrivPass,
			})
			assertRejected(t, agent, snmpgo.SNMPArguments{
				UserName:      "privonly",
				SecurityLevel: snmpgo.NoAuthNoPriv,
			})
		})
	})
}

func TestSNMPGoTrapReceiver(t *testing.T) {
	t.Run("v2c_trap", func(t *testing.T) {
		recv := snmptest.NewTrapReceiver(t)
		sender := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V2c,
			Address:   recv.Addr,
			Community: "snmpgo-v2trap",
		})

		varBinds := snmpgo.VarBinds{
			snmpgo.NewVarBind(snmpgo.OidSysUpTime, snmpgo.NewTimeTicks(7777)),
			snmpgo.NewVarBind(snmpgo.OidSnmpTrap, snmpgo.MustNewOid(oidTrapLinkDown)),
			snmpgo.NewVarBind(snmpgo.MustNewOid(oidTrapDetail), snmpgo.NewOctetString([]byte("snmpgo-v2c-alert"))),
			snmpgo.NewVarBind(snmpgo.MustNewOid(oidTrapCode), snmpgo.NewInteger(42)),
		}
		require.NoError(t, sender.V2Trap(varBinds))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.TrapOID.String() == oidTrapLinkDown
		})
		require.NoError(t, err)
		require.NoError(t, tr.ParseErr)
		assert.Equal(t, snmptest.Version2c, tr.Version)
		assert.Equal(t, snmptest.PDUTrapV2, tr.PDUType)
		assert.Equal(t, "snmpgo-v2trap", tr.Community)
		assert.Equal(t, oidTrapLinkDown, tr.TrapOID.String())
		assert.Equal(t, uint32(7777), tr.SysUpTime)
		require.Len(t, tr.VarBinds, 4)
		assert.Equal(t, oidTrapDetail, tr.VarBinds[2].OID.String())
		assert.Equal(t, "snmpgo-v2c-alert", tr.VarBinds[2].Value.String())
		assert.Equal(t, oidTrapCode, tr.VarBinds[3].OID.String())
		code, ok := tr.VarBinds[3].Value.Int32()
		require.True(t, ok)
		assert.Equal(t, int32(42), code)
	})

	t.Run("v2c_inform", func(t *testing.T) {
		recv := snmptest.NewTrapReceiver(t)
		sender := openSNMPGo(t, snmpgo.SNMPArguments{
			Version:   snmpgo.V2c,
			Address:   recv.Addr,
			Community: "snmpgo-v2inform",
			Timeout:   2 * time.Second,
			Retries:   1,
		})

		varBinds := snmpgo.VarBinds{
			snmpgo.NewVarBind(snmpgo.OidSysUpTime, snmpgo.NewTimeTicks(8888)),
			snmpgo.NewVarBind(snmpgo.OidSnmpTrap, snmpgo.MustNewOid(oidTrapLinkDown)),
			snmpgo.NewVarBind(snmpgo.MustNewOid(oidTrapDetail), snmpgo.NewOctetString([]byte("snmpgo-v2c-inform"))),
		}
		require.NoError(t, sender.InformRequest(varBinds))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
			return tr.PDUType == snmptest.PDUInformRequest
		})
		require.NoError(t, err)
		require.NoError(t, tr.ParseErr)
		assert.Equal(t, snmptest.Version2c, tr.Version)
		assert.Equal(t, "snmpgo-v2inform", tr.Community)
		assert.Equal(t, oidTrapLinkDown, tr.TrapOID.String())
		assert.Equal(t, uint32(8888), tr.SysUpTime)
		require.Len(t, tr.VarBinds, 3)
		assert.Equal(t, oidTrapDetail, tr.VarBinds[2].OID.String())
		assert.Equal(t, "snmpgo-v2c-inform", tr.VarBinds[2].Value.String())
	})

	v3InformCases := []struct {
		name      string
		agentPriv snmptest.PrivProtocol
		cliPriv   snmpgo.PrivProtocol
	}{
		{"des", snmptest.PrivDES, snmpgo.Des},
		{"aes", snmptest.PrivAES128, snmpgo.Aes},
	}
	for _, tc := range v3InformCases {
		t.Run("v3_inform_auth_priv_"+tc.name, func(t *testing.T) {
			recv := snmptest.NewTrapReceiver(t)
			userName := "snmpgo-inf-priv-" + tc.name
			recv.SetUser(snmptest.V3User{
				Name:         userName,
				AuthProtocol: snmptest.AuthSHA1,
				AuthPass:     testAuthPass,
				PrivProtocol: tc.agentPriv,
				PrivPass:     testPrivPass,
			})

			sender := openSNMPGo(t, snmpgo.SNMPArguments{
				Version:       snmpgo.V3,
				Address:       recv.Addr,
				UserName:      userName,
				SecurityLevel: snmpgo.AuthPriv,
				AuthProtocol:  snmpgo.Sha,
				AuthPassword:  testAuthPass,
				PrivProtocol:  tc.cliPriv,
				PrivPassword:  testPrivPass,
				Timeout:       2 * time.Second,
				Retries:       1,
			})

			detail := "snmpgo-v3-inform-" + tc.name
			varBinds := snmpgo.VarBinds{
				snmpgo.NewVarBind(snmpgo.OidSysUpTime, snmpgo.NewTimeTicks(9999)),
				snmpgo.NewVarBind(snmpgo.OidSnmpTrap, snmpgo.MustNewOid(oidTrapLinkDown)),
				snmpgo.NewVarBind(snmpgo.MustNewOid(oidTrapDetail), snmpgo.NewOctetString([]byte(detail))),
			}
			require.NoError(t, sender.InformRequest(varBinds))

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			tr, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
				return tr.PDUType == snmptest.PDUInformRequest && tr.UserName == userName
			})
			require.NoError(t, err)
			require.NoError(t, tr.ParseErr)
			assert.Equal(t, snmptest.Version3, tr.Version)
			assert.Equal(t, snmptest.SecAuthPriv, tr.SecurityLevel)
			assert.Equal(t, recv.EngineID(), tr.EngineID)
			assert.Equal(t, oidTrapLinkDown, tr.TrapOID.String())
			assert.Equal(t, uint32(9999), tr.SysUpTime)
			require.Len(t, tr.VarBinds, 3)
			assert.Equal(t, oidTrapDetail, tr.VarBinds[2].OID.String())
			assert.Equal(t, detail, tr.VarBinds[2].Value.String())
		})
	}
}
