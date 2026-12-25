package snmp_test

import (
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/snmptest"
)

const (
	oidSysDescr       = "1.3.6.1.2.1.1.1.0"
	testReadCommunity = "public"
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
				req, err := snmptest.ParsePacket(buf[:nr])
				if err != nil {
					return
				}
				resp, err := (snmptest.Packet{
					Version:   req.Version,
					Community: req.Community,
					PDUType:   snmptest.PDUGetResponse,
					RequestID: req.RequestID,
					VarBinds: []snmptest.VarBind{
						{OID: snmptest.MustParseOID(oidSysDescr), Value: snmptest.OctetString("reconnected")},
					},
				}).MarshalBinary()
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
