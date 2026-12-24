package snmp_test

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/prometheus/snmp_exporter/collector"
	"github.com/prometheus/snmp_exporter/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/snmptest"
)

const (
	oidIfDescr      = "1.3.6.1.2.1.2.2.1.2"
	oidIfOperStatus = "1.3.6.1.2.1.2.2.1.8"
	oidIfHCInOctets = "1.3.6.1.2.1.31.1.1.1.6"
	exporterV3User  = "exporter"
)

// ifModule is a small version of the exporter's if_mib module: one scalar and
// two columns labelled with ifDescr.
func ifModule() *config.Module {
	retries := 0
	index := []*config.Index{{Labelname: "ifIndex", Type: "gauge"}}
	lookup := []*config.Lookup{{Labels: []string{"ifIndex"}, Labelname: "ifDescr", Oid: oidIfDescr, Type: "DisplayString"}}
	return &config.Module{
		Get:  []string{oidSysUpTime},
		Walk: []string{oidIfDescr, oidIfOperStatus, oidIfHCInOctets},
		Metrics: []*config.Metric{
			{Name: "sysUpTime", Oid: strings.TrimSuffix(oidSysUpTime, ".0"), Type: "gauge", Help: "uptime"},
			{Name: "ifOperStatus", Oid: oidIfOperStatus, Type: "gauge", Help: "status", Indexes: index, Lookups: lookup},
			{Name: "ifHCInOctets", Oid: oidIfHCInOctets, Type: "counter", Help: "octets", Indexes: index, Lookups: lookup},
		},
		WalkParams: config.WalkParams{MaxRepetitions: 2, Retries: &retries, Timeout: 2 * time.Second},
	}
}

func newInterfaceAgent(t *testing.T) *snmptest.Agent {
	t.Helper()
	agent := snmptest.NewAgent(t)
	agent.SetReadCommunity(testReadCommunity)
	agent.SetUser(snmptest.V3User{
		Name:         exporterV3User,
		AuthProtocol: snmptest.AuthSHA256,
		AuthPass:     testAuthPass,
		PrivProtocol: snmptest.PrivAES128,
		PrivPass:     testPrivPass,
	})
	agent.Set(oidSysUpTime, snmptest.TimeTicks(123456))
	agent.Set(oidIfDescr+".1", snmptest.OctetString("eth0"))
	agent.Set(oidIfDescr+".2", snmptest.OctetString("eth1"))
	agent.Set(oidIfOperStatus+".1", snmptest.Integer(1))
	agent.Set(oidIfOperStatus+".2", snmptest.Integer(2))
	agent.Set(oidIfHCInOctets+".1", snmptest.Counter64(1<<40))
	agent.Set(oidIfHCInOctets+".2", snmptest.Counter64(7))
	return agent
}

func newExporter(t *testing.T, agent *snmptest.Agent, auth *config.Auth) *prometheus.Registry {
	t.Helper()
	metrics := collector.Metrics{
		SNMPCollectionDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "collection"}, []string{"module"}),
		SNMPUnexpectedPduType:  prometheus.NewCounter(prometheus.CounterOpts{Name: "unexpected"}),
		SNMPDuration:           prometheus.NewHistogram(prometheus.HistogramOpts{Name: "duration"}),
		SNMPPackets:            prometheus.NewCounter(prometheus.CounterOpts{Name: "packets"}),
		SNMPRetries:            prometheus.NewCounter(prometheus.CounterOpts{Name: "retries"}),
		SNMPInflight:           prometheus.NewGauge(prometheus.GaugeOpts{Name: "inflight"}),
	}
	c := collector.New(t.Context(), agent.Addr, "test", "", "", auth,
		[]*collector.NamedModule{collector.NewNamedModule("if_mib", ifModule())},
		slog.New(slog.DiscardHandler), metrics, 1, false)
	reg := prometheus.NewRegistry()
	require.NoError(t, reg.Register(c))
	return reg
}

func TestSNMPExporterScrape(t *testing.T) {
	const want = `
# HELP ifHCInOctets octets
# TYPE ifHCInOctets counter
ifHCInOctets{ifDescr="eth0",ifIndex="1"} 1.099511627776e+12
ifHCInOctets{ifDescr="eth1",ifIndex="2"} 7
# HELP ifOperStatus status
# TYPE ifOperStatus gauge
ifOperStatus{ifDescr="eth0",ifIndex="1"} 1
ifOperStatus{ifDescr="eth1",ifIndex="2"} 2
# HELP sysUpTime uptime
# TYPE sysUpTime gauge
sysUpTime 123456
`
	for name, auth := range map[string]*config.Auth{
		"v2c": {Version: 2, Community: testReadCommunity},
		"v3_authpriv": {
			Version:       3,
			SecurityLevel: "authPriv",
			Username:      exporterV3User,
			Password:      testAuthPass,
			AuthProtocol:  "SHA256",
			PrivProtocol:  "AES",
			PrivPassword:  testPrivPass,
		},
	} {
		t.Run(name, func(t *testing.T) {
			reg := newExporter(t, newInterfaceAgent(t), auth)

			assert.NoError(t, testutil.GatherAndCompare(reg, strings.NewReader(want), "sysUpTime", "ifOperStatus", "ifHCInOctets"))
		})
	}
}

func TestSNMPExporterWrongPassword(t *testing.T) {
	reg := newExporter(t, newInterfaceAgent(t), &config.Auth{
		Version:       3,
		SecurityLevel: "authNoPriv",
		Username:      exporterV3User,
		Password:      "wrongpass1234",
		AuthProtocol:  "SHA256",
	})

	_, err := reg.Gather()

	require.ErrorContains(t, err, "snmp_error")
}
