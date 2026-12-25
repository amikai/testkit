package snmp_test

import (
	"os"
	"testing"
	"time"

	"github.com/k-sone/snmpgo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/snmptest"
)

func TestSNMPGoGetBulkWalkKeepsLastRowBeforeEndOfMibView(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/k-sone/snmpgo v3.2.0, not reported yet: sortableVarBinds.Less uses Compare < 1, swapping EndOfMibView ahead of the last row and dropping it")
	}

	const (
		oidTableRoot = "1.3.6.1.4.1.99999.2.1"
		oidTable1    = "1.3.6.1.4.1.99999.2.1.1"
		oidTable2    = "1.3.6.1.4.1.99999.2.1.2"
		oidTable3    = "1.3.6.1.4.1.99999.2.1.3"
		oidTable10   = "1.3.6.1.4.1.99999.2.1.10"
		oidTable20   = "1.3.6.1.4.1.99999.2.1.20"
	)

	agent := snmptest.NewAgent(t)
	agent.SetReadCommunity(testReadCommunity)
	agent.Set(oidTable1, snmptest.OctetString("row-1"))
	agent.Set(oidTable2, snmptest.OctetString("row-2"))
	agent.Set(oidTable3, snmptest.OctetString("row-3"))
	agent.Set(oidTable10, snmptest.OctetString("row-10"))
	agent.Set(oidTable20, snmptest.OctetString("row-20"))

	client, err := snmpgo.NewSNMP(snmpgo.SNMPArguments{
		Version:   snmpgo.V2c,
		Address:   agent.Addr,
		Community: testReadCommunity,
		Timeout:   2 * time.Second,
	})
	require.NoError(t, err)
	require.NoError(t, client.Open())
	t.Cleanup(client.Close)

	root, err := snmpgo.NewOids([]string{oidTableRoot})
	require.NoError(t, err)

	pdu, err := client.GetBulkWalk(root, 0, 2)
	require.NoError(t, err)
	assert.Equal(t, snmpgo.NoError, pdu.ErrorStatus())

	wantOIDs := []string{oidTable1, oidTable2, oidTable3, oidTable10, oidTable20}
	wantVals := []string{"row-1", "row-2", "row-3", "row-10", "row-20"}

	vbs := pdu.VarBinds()
	require.Len(t, vbs, len(wantOIDs), "GetBulkWalk dropped the last row before EndOfMibView")
	for i, vb := range vbs {
		assert.Equal(t, wantOIDs[i], vb.Oid.String())
		val, ok := vb.Variable.(*snmpgo.OctetString)
		require.True(t, ok, "row %d: expected *snmpgo.OctetString, got %T", i, vb.Variable)
		assert.Equal(t, []byte(wantVals[i]), val.Value)
	}
}
