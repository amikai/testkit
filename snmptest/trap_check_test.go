package snmptest

import (
	"context"
	"errors"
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

// RFC 3412 section 6.4: the reportable flag of a trap counts as zero, so the
// receiver checks it as a trap from the sender's engine and sends no Report.
func TestTrapReceiverIgnoresReportableFlagOfTrap(t *testing.T) {
	senderEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 'd', 'e', 'v'}
	for _, user := range []V3User{
		{Name: "plain"},
		{Name: "auth", AuthProtocol: AuthSHA1, AuthPass: "authpass123"},
		{Name: "priv", AuthProtocol: AuthSHA1, AuthPass: "authpass123", PrivProtocol: PrivAES128, PrivPass: "privpass123"},
	} {
		t.Run(user.Name, func(t *testing.T) {
			recv := NewTrapReceiver(t)
			pinned := user
			pinned.EngineID = senderEngine
			recv.SetUser(pinned)
			conn := dialUDP(t, recv.Addr)
			trap := func(user V3User) []byte {
				wire, err := encodeV3Message(Packet{
					Version: Version3, PDUType: PDUTrapV2, RequestID: 1,
					VarBinds: []VarBind{{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")}},
					V3: &V3Header{
						MsgID: 1, Flags: byte(user.SecurityLevel()) | v3FlagReportable,
						EngineID: senderEngine, EngineBoots: 4, EngineTime: 1000, UserName: user.Name,
					},
				}, &user)
				if err != nil {
					t.Fatal(err)
				}
				return wire
			}

			expectNoReply(t, conn, trap(user))
			if tr := waitTrap(t, recv, 1); tr.ParseErr != nil || tr.TrapOID.String() != "1.3.6.1.6.3.1.1.5.3" {
				t.Errorf("trap = %+v, want a valid linkDown", tr)
			}

			if user.SecurityLevel() != SecAuthNoPriv {
				return
			}
			wrong := user
			wrong.AuthPass = "wrongpass123"
			expectNoReply(t, conn, trap(wrong))
			if tr := waitTrap(t, recv, 2); !errors.Is(tr.ParseErr, ErrAuthenticationFailure) {
				t.Errorf("ParseErr = %v, want ErrAuthenticationFailure", tr.ParseErr)
			}
		})
	}
}
