package snmptest

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestCloseInterruptsDelayedHandlersNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	agentSrvConn, agentCliConn := wiretest.NewPacketPair(161, 53000)
	agent := NewUnstartedAgent()
	agent.t = t
	agent.Conn = agentSrvConn
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("sysDescr"))
	agent.SetDelay(time.Hour)
	agentEntered := make(chan struct{}, 3)
	agent.SetOnPacket(func(ex *Exchange) {
		ex.Delay = time.Hour
		agentEntered <- struct{}{}
	})
	agent.Start()

	trapSrvConn, trapCliConn := wiretest.NewPacketPair(162, 53001)
	tr := NewUnstartedTrapReceiver()
	tr.t = t
	tr.Conn = trapSrvConn
	trapEntered := make(chan struct{}, 3)
	tr.SetOnTrap(func(ex *TrapExchange) {
		ex.Delay = time.Hour
		trapEntered <- struct{}{}
	})
	tr.Start()

	for i := range 3 {
		getWire, err := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "public",
			PDUType:   PDUGetRequest,
			RequestID: int32(i + 1),
			VarBinds:  []VarBind{{OID: OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, Value: Null()}},
		})
		if err != nil {
			t.Fatalf("MarshalPacket(GetRequest): %v", err)
		}
		if _, err := agentCliConn.WriteTo(getWire, agentSrvConn.LocalAddr()); err != nil {
			t.Fatalf("agentCliConn.WriteTo: %v", err)
		}

		informWire, err := MarshalPacket(Packet{
			Version:   Version2c,
			Community: "public",
			PDUType:   PDUInformRequest,
			RequestID: int32(100 + i),
			VarBinds: []VarBind{
				{OID: OID{1, 3, 6, 1, 2, 1, 1, 3, 0}, Value: TimeTicks(42)},
				{OID: OID{1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0}, Value: OIDValue(OID{1, 3, 6, 1, 6, 3, 1, 1, 5, 1})},
			},
		})
		if err != nil {
			t.Fatalf("MarshalPacket(InformRequest): %v", err)
		}
		if _, err := trapCliConn.WriteTo(informWire, trapSrvConn.LocalAddr()); err != nil {
			t.Fatalf("trapCliConn.WriteTo: %v", err)
		}
	}

	for range 3 {
		<-agentEntered
		<-trapEntered
	}

	agent.Close()
	tr.Close()
	_ = agentCliConn.Close()
	_ = trapCliConn.Close()

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestUnmarshalBEROversizedLengthAllocationBomb(t *testing.T) {
	len2GiB := []byte{0x84, 0x7f, 0xff, 0xff, 0xff}
	len16MiB := []byte{0x83, 0xff, 0xff, 0xff}

	wrapSeq := func(tag byte, body ...[]byte) []byte {
		var inner []byte
		for _, part := range body {
			inner = append(inner, part...)
		}
		return appendBERTLV(nil, tag, inner)
	}

	v3Global := []byte{
		0x30, 0x0c,
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x40,
		0x04, 0x01, 0x00,
		0x02, 0x01, 0x03,
	}
	v3SecParams := []byte{
		0x04, 0x10,
		0x30, 0x0e,
		0x04, 0x00,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x00,
		0x04, 0x00,
		0x04, 0x00,
		0x04, 0x00,
	}
	pduHdr := []byte{
		0x02, 0x01, 0x01,
		0x02, 0x01, 0x00,
		0x02, 0x01, 0x00,
	}

	buildV3HeaderFlags := func(badLen []byte) []byte {
		global := wrapSeq(berTagSequence,
			[]byte{0x02, 0x01, 0x01, 0x02, 0x01, 0x40, 0x04},
			badLen,
		)
		return wrapSeq(berTagSequence, []byte{0x02, 0x01, 0x03}, global)
	}
	buildV3HeaderSecParams := func(badLen []byte) []byte {
		return wrapSeq(berTagSequence, []byte{0x02, 0x01, 0x03}, v3Global, []byte{0x04}, badLen)
	}
	buildV3MsgData := func(badLen []byte) []byte {
		return wrapSeq(berTagSequence, []byte{0x02, 0x01, 0x03}, v3Global, v3SecParams, []byte{0x04}, badLen)
	}
	buildVarBindOID := func(badLen []byte) []byte {
		vb := wrapSeq(berTagSequence, []byte{0x06}, badLen)
		vbs := wrapSeq(berTagSequence, vb)
		pdu := wrapSeq(byte(PDUGetRequest), pduHdr, vbs)
		return wrapSeq(berTagSequence, []byte{0x02, 0x01, 0x01, 0x04, 0x00}, pdu)
	}
	buildVarBindOctet := func(badLen []byte) []byte {
		vb := wrapSeq(berTagSequence, []byte{0x06, 0x01, 0x2b, 0x04}, badLen)
		vbs := wrapSeq(berTagSequence, vb)
		pdu := wrapSeq(byte(PDUGetRequest), pduHdr, vbs)
		return wrapSeq(berTagSequence, []byte{0x02, 0x01, 0x01, 0x04, 0x00}, pdu)
	}

	cases := []struct {
		name       string
		in         []byte
		wantErrSub string
	}{
		{
			name:       "outer_seq_2gib",
			in:         append(append([]byte{0x30}, len2GiB...), 0x02, 0x01, 0x01, 0x04, 0x00),
			wantErrSub: "truncated BER",
		},
		{
			name:       "outer_seq_16mib",
			in:         append(append([]byte{0x30}, len16MiB...), 0x02, 0x01, 0x01, 0x04, 0x00),
			wantErrSub: "truncated BER",
		},
		{
			name:       "community_2gib",
			in:         wrapSeq(berTagSequence, []byte{0x02, 0x01, 0x01, 0x04}, len2GiB, []byte{'p', 'u'}),
			wantErrSub: "community:",
		},
		{
			name:       "community_16mib",
			in:         wrapSeq(berTagSequence, []byte{0x02, 0x01, 0x01, 0x04}, len16MiB, []byte{'p', 'u'}),
			wantErrSub: "community:",
		},
		{
			name:       "v3_header_flags_2gib",
			in:         buildV3HeaderFlags(len2GiB),
			wantErrSub: "msgFlags:",
		},
		{
			name:       "v3_header_secparams_16mib",
			in:         buildV3HeaderSecParams(len16MiB),
			wantErrSub: "msgSecurityParameters:",
		},
		{
			name:       "v3_msgdata_2gib",
			in:         buildV3MsgData(len2GiB),
			wantErrSub: "msgData:",
		},
		{
			name:       "v3_msgdata_16mib",
			in:         buildV3MsgData(len16MiB),
			wantErrSub: "msgData:",
		},
		{
			name:       "varbind_oid_2gib",
			in:         buildVarBindOID(len2GiB),
			wantErrSub: "varbind OID:",
		},
		{
			name:       "varbind_oid_16mib",
			in:         buildVarBindOID(len16MiB),
			wantErrSub: "varbind OID:",
		},
		{
			name:       "varbind_octet_2gib",
			in:         buildVarBindOctet(len2GiB),
			wantErrSub: "varbind value:",
		},
		{
			name:       "varbind_octet_16mib",
			in:         buildVarBindOctet(len16MiB),
			wantErrSub: "varbind value:",
		},
	}

	const runs = 50
	for _, tc := range cases {
		if _, err := UnmarshalPacket(tc.in); err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
			t.Fatalf("%s (len=%d): err = %v, want substring %q", tc.name, len(tc.in), err, tc.wantErrSub)
		}

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			if _, err := UnmarshalPacket(tc.in); err == nil {
				t.Fatalf("%s: UnmarshalPacket unexpectedly succeeded", tc.name)
			}
		}
		runtime.ReadMemStats(&after)

		bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
		t.Logf("%s (len=%d): bytesPerOp=%d", tc.name, len(tc.in), bytesPerOp)
		if bytesPerOp > 4096 {
			t.Fatalf("%s: bytesPerOp = %d, want <= 4096", tc.name, bytesPerOp)
		}
	}
}
