package snmptest

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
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

// RFC 3414 section 3.2 step 7b.
func TestTrapReceiverChecksSenderTimeWindow(t *testing.T) {
	const maxInt32 = 1<<31 - 1
	type step struct {
		wait        time.Duration
		engine      byte
		boots, time int32
		noAuth      bool
		wrongPass   bool
		inform      bool
		stale       bool
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"time goes back", []step{{boots: 5, time: 1000}, {boots: 5, time: 850}, {boots: 5, time: 849, stale: true}, {boots: 5, time: 1001}}},
		{"restart without a new boots value", []step{{boots: 5, time: 1000}, {boots: 5, time: 1, stale: true}, {boots: 6, time: 1}}},
		{"boots go back", []step{{boots: 5, time: 10}, {boots: 4, time: 5000, stale: true}}},
		{"time stands still", []step{{boots: 1, time: 10}, {wait: 150 * time.Second, boots: 1, time: 10}, {wait: time.Second, boots: 1, time: 10, stale: true}, {boots: 1, time: 11}}},
		{"boots at the maximum", []step{{boots: maxInt32, stale: true}, {boots: 1, stale: true}}},
		{"engines are independent", []step{{engine: 1, boots: 5, time: 1000}, {engine: 2, boots: 1, time: 1}}},
		{"stale inform", []step{{boots: 5, time: 10}, {boots: 4, time: 10, inform: true, stale: true}}},
		{"unauthenticated trap", []step{{boots: 5, time: 1000}, {boots: 1, noAuth: true}, {boots: 9, time: 9000, wrongPass: true}, {boots: 5, time: 1000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv, cli := wiretest.NewPacketPair(16162, 16163)
				defer cli.Close()
				recv := NewUnstartedTrapReceiver(t)
				recv.Conn = srv
				user := V3User{Name: "auth", AuthProtocol: AuthSHA1, AuthPass: "authpass123"}
				recv.SetUser(user)
				recv.SetUser(V3User{Name: "plain"})
				recv.Start()

				for i, st := range tc.steps {
					time.Sleep(st.wait)
					sender, pduType := user, PDUTrapV2
					if st.noAuth {
						sender = V3User{Name: "plain"}
					}
					if st.wrongPass {
						sender.AuthPass = "wrongpass123"
					}
					if st.inform {
						pduType = PDUInformRequest
					}
					wire, err := encodeV3Message(Packet{
						Version: Version3, PDUType: pduType, RequestID: int32(i),
						V3: &V3Header{
							MsgID: int32(i), Flags: byte(sender.SecurityLevel()), UserName: sender.Name,
							EngineID: []byte{0x80, 0, 0, 1, st.engine}, EngineBoots: st.boots, EngineTime: st.time,
						},
					}, &sender)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := cli.Write(wire); err != nil {
						t.Fatal(err)
					}
					var want error
					if st.stale {
						want = ErrNotInTimeWindow
					}
					if st.wrongPass {
						want = ErrAuthenticationFailure
					}
					if tr := waitTrap(t, recv, i+1); !errors.Is(tr.ParseErr, want) {
						t.Errorf("step %d: ParseErr = %v, want %v", i+1, tr.ParseErr, want)
					}
				}
				synctest.Wait()
				_ = cli.SetReadDeadline(time.Now().Add(time.Second))
				if n, err := cli.Read(make([]byte, 1500)); err == nil {
					t.Errorf("receiver answered with %d bytes", n)
				}
			})
		})
	}
}

// A trap with the receiver's own engine ID is checked against its clock if it
// is reportable (RFC 3414 section 3.2 step 7a).
func TestTrapReceiverChecksOwnTimeWindow(t *testing.T) {
	user := V3User{Name: "auth", AuthProtocol: AuthSHA1, AuthPass: "authpass123"}
	recv := NewTrapReceiver(t)
	recv.SetUser(user)
	conn := dialUDP(t, recv.Addr)
	for i, tc := range []struct {
		flags       byte
		boots, time int32
		want        error
	}{
		{v3FlagAuth | v3FlagReportable, 1, 0, nil},
		{v3FlagAuth | v3FlagReportable, 2, 0, ErrNotInTimeWindow},
		{v3FlagAuth | v3FlagReportable, 1, 1000, ErrNotInTimeWindow},
		{v3FlagAuth, 0, 0, nil},
	} {
		wire, err := encodeV3Message(Packet{
			Version: Version3, PDUType: PDUTrapV2, RequestID: 1,
			V3: &V3Header{MsgID: 1, Flags: tc.flags, UserName: user.Name, EngineID: recv.EngineID(), EngineBoots: tc.boots, EngineTime: tc.time},
		}, &user)
		if err != nil {
			t.Fatal(err)
		}
		expectNoReply(t, conn, wire)
		if tr := waitTrap(t, recv, i+1); !errors.Is(tr.ParseErr, tc.want) {
			t.Errorf("flags %#x boots %d time %d: ParseErr = %v, want %v", tc.flags, tc.boots, tc.time, tr.ParseErr, tc.want)
		}
	}
}
