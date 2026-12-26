package snmptest

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// waitTrap returns the trap with the given Seq.
func waitTrap(t *testing.T, recv *TrapReceiver, seq int) Trap {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	tr, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.Seq == seq })
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestTrapReceiverFlagsPDUThatIsNoTrap(t *testing.T) {
	v1 := &V1TrapPDU{Enterprise: MustParseOID("1.3.6.1.4.1.8072"), AgentAddr: netip.MustParseAddr("10.0.0.1")}
	for _, pkt := range []Packet{
		{Version: Version1, PDUType: PDUTrapV2},
		{Version: Version1, PDUType: PDUInformRequest},
		{Version: Version1, PDUType: PDUGetRequest},
		{Version: Version2c, PDUType: PDUTrapV1, TrapV1: v1},
		{Version: Version2c, PDUType: PDUGetRequest},
		{Version: Version2c, PDUType: PDUGetResponse},
		{Version: Version3, PDUType: PDUGetRequest, V3: &V3Header{UserName: "u", EngineID: []byte{0x80, 1, 2, 3, 4}}},
		{Version: Version3, PDUType: PDUTrapV1, TrapV1: v1, V3: &V3Header{UserName: "u", EngineID: []byte{0x80, 1, 2, 3, 4}}},
	} {
		t.Run(pkt.Version.String()+"/"+pkt.PDUType.String(), func(t *testing.T) {
			recv := NewTrapReceiver(t)
			recv.SetUser(V3User{Name: "u"})
			wire, err := pkt.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			expectNoReply(t, dialUDP(t, recv.Addr), wire)
			tr := waitTrap(t, recv, 1)
			if tr.ParseErr == nil || tr.PDUType != pkt.PDUType {
				t.Errorf("recorded %v with ParseErr = %v, want an error", tr.PDUType, tr.ParseErr)
			}
		})
	}
}
