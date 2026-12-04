package snmp_test

import (
	"net/netip"
	"testing"

	"github.com/amikai/testkit/snmptest"
)

const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSysContact  = "1.3.6.1.2.1.1.4.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"

	oidMissingInstance = "1.3.6.1.2.1.1.1.99"
	oidMissingObject   = "1.3.6.1.4.1.88888.1.0"

	oidTypesBase   = "1.3.6.1.4.1.99999.1"
	oidTypeInt     = "1.3.6.1.4.1.99999.1.1.0"
	oidTypeStr     = "1.3.6.1.4.1.99999.1.2.0"
	oidTypeBytes   = "1.3.6.1.4.1.99999.1.3.0"
	oidTypeOID     = "1.3.6.1.4.1.99999.1.4.0"
	oidTypeIP      = "1.3.6.1.4.1.99999.1.5.0"
	oidTypeCnt32   = "1.3.6.1.4.1.99999.1.6.0"
	oidTypeGauge32 = "1.3.6.1.4.1.99999.1.7.0"
	oidTypeTicks   = "1.3.6.1.4.1.99999.1.8.0"
	oidTypeOpaque  = "1.3.6.1.4.1.99999.1.9.0"
	oidTypeCnt64   = "1.3.6.1.4.1.99999.1.10.0"
	oidTypeNull    = "1.3.6.1.4.1.99999.1.11.0"

	oidTableRoot = "1.3.6.1.4.1.99999.2.1"
	oidTable1    = "1.3.6.1.4.1.99999.2.1.1"
	oidTable2    = "1.3.6.1.4.1.99999.2.1.2"
	oidTable3    = "1.3.6.1.4.1.99999.2.1.3"
	oidTable10   = "1.3.6.1.4.1.99999.2.1.10"
	oidTable20   = "1.3.6.1.4.1.99999.2.1.20"

	oidTrapLinkDown   = "1.3.6.1.6.3.1.1.5.3"
	oidEnterpriseTest = "1.3.6.1.4.1.99999"
	oidTrapDetail     = "1.3.6.1.4.1.99999.10.1.0"
	oidTrapCode       = "1.3.6.1.4.1.99999.10.2.0"

	oidUsmStatsUnsupportedSecLevelsPrefix = "1.3.6.1.6.3.15.1.1.1"
	oidUsmStatsUnknownUserNamesPrefix     = "1.3.6.1.6.3.15.1.1.3"
	oidUsmStatsWrongDigestsPrefix         = "1.3.6.1.6.3.15.1.1.5"
	oidUsmStatsDecryptionErrorsPrefix     = "1.3.6.1.6.3.15.1.1.6"

	testReadCommunity  = "public"
	testWriteCommunity = "private"
	testAuthPass       = "authpass1234"
	testPrivPass       = "privpass1234"
)

var (
	testBinaryBytes = []byte{0x00, 0x01, 0x02, 0xfe, 0xff}
	testOpaqueBytes = []byte{0xde, 0xad, 0xbe, 0xef}
)

func newPopulatedAgent(t *testing.T) *snmptest.Agent {
	t.Helper()
	agent := snmptest.NewTestAgent(t)
	agent.SetReadCommunity(testReadCommunity)
	agent.SetWriteCommunity(testWriteCommunity)

	agent.SetReadOnly(oidSysDescr, snmptest.OctetString("testkit-snmp-agent"))
	agent.SetReadOnly(oidSysObjectID, snmptest.ObjectID("1.3.6.1.4.1.99999.0"))
	agent.Set(oidSysUpTime, snmptest.TimeTicks(123456))
	agent.Set(oidSysContact, snmptest.OctetString("ops@example.com"))
	agent.Set(oidSysName, snmptest.OctetString("router-01"))

	agent.Set(oidTypeInt, snmptest.Integer(-42))
	agent.Set(oidTypeStr, snmptest.OctetString("hello-snmp"))
	agent.Set(oidTypeBytes, snmptest.Bytes(testBinaryBytes))
	agent.Set(oidTypeOID, snmptest.ObjectID("1.3.6.1.4.1.99999.42"))
	agent.Set(oidTypeIP, snmptest.IPAddress(netip.MustParseAddr("192.0.2.10")))
	agent.Set(oidTypeCnt32, snmptest.Counter32(123456))
	agent.Set(oidTypeGauge32, snmptest.Gauge32(98765))
	agent.Set(oidTypeTicks, snmptest.TimeTicks(54321))
	agent.Set(oidTypeOpaque, snmptest.Opaque(testOpaqueBytes))
	agent.Set(oidTypeCnt64, snmptest.Counter64(123456789012345))
	agent.Set(oidTypeNull, snmptest.Null())

	agent.Set(oidTable20, snmptest.OctetString("row-20"))
	agent.Set(oidTable10, snmptest.OctetString("row-10"))
	agent.Set(oidTable2, snmptest.OctetString("row-2"))
	agent.Set(oidTable1, snmptest.OctetString("row-1"))
	agent.Set(oidTable3, snmptest.OctetString("row-3"))

	return agent
}
