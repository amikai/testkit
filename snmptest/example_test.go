package snmptest_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/amikai/testkit/snmptest"
)

func Example() {
	agent := snmptest.NewUnstartedAgent(nil)
	agent.Start()
	defer agent.Close()

	agent.Set("1.3.6.1.2.1.1.1.0", snmptest.OctetString("testkit-agent"))

	conn, err := net.DialTimeout("udp", agent.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}

	reqWire, err := snmptest.MarshalPacket(snmptest.Packet{
		Version:   snmptest.Version2c,
		Community: "public",
		PDUType:   snmptest.PDUGetRequest,
		RequestID: 1,
		VarBinds: []snmptest.VarBind{
			{OID: snmptest.MustParseOID("1.3.6.1.2.1.1.1.0"), Value: snmptest.Null()},
		},
	})
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(reqWire); err != nil {
		panic(err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		panic(err)
	}
	resp, err := snmptest.UnmarshalPacket(buf[:n])
	if err != nil {
		panic(err)
	}
	fmt.Println(resp.PDUType, resp.ErrorStatus, resp.VarBinds[0].OID, resp.VarBinds[0].Value)
	// Output:
	// GetResponse noError 1.3.6.1.2.1.1.1.0 testkit-agent
}

func ExampleAgent_SetUser() {
	agent := snmptest.NewUnstartedAgent(nil)
	agent.Start()
	defer agent.Close()

	agent.Set("1.3.6.1.2.1.1.5.0", snmptest.OctetString("edge-router-1"))
	agent.SetUser(snmptest.V3User{Name: "ops"})
	agent.SetUser(snmptest.V3User{
		Name:         "secops",
		AuthProtocol: snmptest.AuthSHA256,
		AuthPass:     "authpass123",
		PrivProtocol: snmptest.PrivAES128,
		PrivPass:     "privpass123",
	})

	conn, err := net.DialTimeout("udp", agent.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}

	// Send an SNMPv3 noAuthNoPriv GetRequest for user "ops".
	reqWire, err := snmptest.MarshalPacket(snmptest.Packet{
		Version:   snmptest.Version3,
		PDUType:   snmptest.PDUGetRequest,
		RequestID: 7,
		V3: &snmptest.V3Header{
			MsgID:           7,
			MaxSize:         65507,
			Flags:           0x04, // reportable, noAuthNoPriv
			SecurityModel:   3,
			EngineID:        agent.EngineID(),
			UserName:        "ops",
			ContextEngineID: agent.EngineID(),
		},
		VarBinds: []snmptest.VarBind{
			{OID: snmptest.MustParseOID("1.3.6.1.2.1.1.5.0"), Value: snmptest.Null()},
		},
	})
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(reqWire); err != nil {
		panic(err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		panic(err)
	}
	resp, err := snmptest.UnmarshalPacket(buf[:n])
	if err != nil {
		panic(err)
	}
	fmt.Println(resp.Version, resp.V3.UserName, resp.VarBinds[0].Value)
	// Output:
	// SNMPv3 ops edge-router-1
}

func ExampleNewUnstartedTrapReceiver() {
	recv := snmptest.NewUnstartedTrapReceiver(nil)
	recv.Start()
	defer recv.Close()

	conn, err := net.DialTimeout("udp", recv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	wire, err := snmptest.MarshalPacket(snmptest.Packet{
		Version:   snmptest.Version1,
		Community: "public",
		PDUType:   snmptest.PDUTrapV1,
		TrapV1: &snmptest.V1TrapPDU{
			Enterprise:   snmptest.MustParseOID("1.3.6.1.4.1.8072"),
			AgentAddr:    netip.MustParseAddr("127.0.0.1"),
			GenericTrap:  6,
			SpecificTrap: 42,
			Timestamp:    500,
		},
		VarBinds: []snmptest.VarBind{
			{OID: snmptest.MustParseOID("1.3.6.1.4.1.8072.1.0"), Value: snmptest.OctetString("disk full")},
		},
	})
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(wire); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	trap, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
		return tr.SpecificTrap == 42
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(trap.PDUType, trap.TrapOID, trap.SysUpTime, trap.VarBinds[0].Value)
	// Output:
	// TrapV1 1.3.6.1.4.1.8072.0.42 500 disk full
}
