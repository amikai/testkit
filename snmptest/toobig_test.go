package snmptest

import (
	"net"
	"strings"
	"testing"
	"time"
)

// bigMIB fills 1.3.6.1.4.1.8072.9.1 to .count with values of size bytes and
// returns one varbind for each, whose OID the offset lengthens for GetNext.
func bigMIB(agent *Agent, count uint32, size int, pduType PDUType) []VarBind {
	var vbs []VarBind
	for i := uint32(1); i <= count; i++ {
		oid := OID{1, 3, 6, 1, 4, 1, 8072, 9, i}
		agent.SetOID(oid, OctetString(strings.Repeat("x", size)))
		if pduType != PDUGetRequest {
			oid = OID{1, 3, 6, 1, 4, 1, 8072, 9, i - 1}
		}
		vbs = append(vbs, VarBind{OID: oid, Value: Null()})
	}
	return vbs
}

func TestAgentAnswersTooBigOverUDPLimit(t *testing.T) {
	for _, version := range []Version{Version1, Version2c} {
		for _, pduType := range []PDUType{PDUGetRequest, PDUGetNextRequest} {
			t.Run(version.String()+"/"+pduType.String(), func(t *testing.T) {
				agent := NewAgent(t)
				vbs := bigMIB(agent, 30, 3000, pduType)
				resp := roundTripPacket(t, dialUDP(t, agent.Addr), Packet{
					Version: version, Community: "public", PDUType: pduType, RequestID: 5, VarBinds: vbs,
				})
				if resp.ErrorStatus != ErrTooBig || resp.ErrorIndex != 0 || resp.RequestID != 5 {
					t.Fatalf("response = (%v, %d, id %d), want (tooBig, 0, id 5)", resp.ErrorStatus, resp.ErrorIndex, resp.RequestID)
				}
				want := 0
				if version == Version1 {
					want = len(vbs) // RFC 1157: "of identical form"
				}
				if len(resp.VarBinds) != want {
					t.Fatalf("tooBig response has %d varbinds, want %d", len(resp.VarBinds), want)
				}
			})
		}
	}

	t.Run("GetBulk non-repeaters", func(t *testing.T) {
		agent := NewAgent(t)
		vbs := bigMIB(agent, 30, 3000, PDUGetBulkRequest)
		resp := roundTripPacket(t, dialUDP(t, agent.Addr), Packet{
			Version: Version2c, Community: "public", PDUType: PDUGetBulkRequest, NonRepeaters: 30, VarBinds: vbs,
		})
		if resp.ErrorStatus != ErrNoError || len(resp.VarBinds) != 21 { // 21 * 3018 bytes < 65507
			t.Fatalf("response = (%v, %d varbinds), want (noError, 21)", resp.ErrorStatus, len(resp.VarBinds))
		}
	})
}

// macOS limits a datagram to 9216 bytes unless the socket asks for more.
func TestAgentSendsLargeResponse(t *testing.T) {
	agent := NewAgent(t)
	resp := roundTripPacket(t, dialUDP(t, agent.Addr), Packet{
		Version: Version2c, Community: "public", PDUType: PDUGetRequest, VarBinds: bigMIB(agent, 20, 3000, PDUGetRequest),
	})
	if resp.ErrorStatus != ErrNoError || len(resp.VarBinds) != 20 {
		t.Fatalf("response = (%v, %d varbinds), want (noError, 20)", resp.ErrorStatus, len(resp.VarBinds))
	}
}

func TestAgentV3RespectsMsgMaxSize(t *testing.T) {
	for _, user := range []V3User{
		{Name: "plain"},
		{Name: "auth", AuthProtocol: AuthSHA256, AuthPass: "authpass123"},
		{Name: "des", AuthProtocol: AuthMD5, AuthPass: "authpass123", PrivProtocol: PrivDES, PrivPass: "privpass123"},
		{Name: "aes", AuthProtocol: AuthSHA512, AuthPass: "authpass123", PrivProtocol: PrivAES128, PrivPass: "privpass123"},
	} {
		t.Run(user.Name, func(t *testing.T) {
			agent := NewAgent(t)
			agent.SetUser(user)
			conn := dialUDP(t, agent.Addr)
			usm := newUSMProcessorWithSeed(1)
			lookup := func(string, []byte) (V3User, bool) { return user, true }

			send := func(t *testing.T, pduType PDUType, maxSize int32, contextName string, vbs []VarBind) {
				t.Helper()
				raw, err := usm.encodeV3Message(Packet{
					Version: Version3, PDUType: pduType, RequestID: 3, MaxRepetitions: 5, VarBinds: vbs,
					V3: &V3Header{
						MsgID: 3, MaxSize: maxSize, Flags: byte(user.SecurityLevel()) | v3FlagReportable,
						EngineID: agent.EngineID(), EngineBoots: 1, UserName: user.Name, ContextName: contextName,
					},
				}, &user)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(raw); err != nil {
					t.Fatal(err)
				}
			}
			exchange := func(t *testing.T, pduType PDUType, maxSize int32, vbs []VarBind) (Packet, int) {
				t.Helper()
				send(t, pduType, maxSize, "", vbs)
				if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, readBufferSize)
				n, err := conn.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := usm.decodeV3Message(buf[:n], lookup)
				if err != nil {
					t.Fatal(err)
				}
				if n > int(maxSize) {
					t.Errorf("%v with msgMaxSize %d: response has %d bytes", pduType, maxSize, n)
				}
				return resp, n
			}

			for _, pduType := range []PDUType{PDUGetRequest, PDUGetNextRequest} {
				// Consecutive value sizes cover every DES padding length.
				for size := 600; size < 608; size++ {
					vbs := bigMIB(agent, 1, size, pduType)
					full, n := exchange(t, pduType, v3DefaultMaxSize, vbs)
					if full.ErrorStatus != ErrNoError {
						t.Fatalf("%v = %+v", pduType, full)
					}
					if resp, _ := exchange(t, pduType, int32(n), vbs); resp.ErrorStatus != ErrNoError {
						t.Errorf("%v whose response has exactly msgMaxSize %d bytes = %v", pduType, n, resp.ErrorStatus)
					}
					for _, maxSize := range []int32{int32(n - 1), 484} {
						resp, _ := exchange(t, pduType, maxSize, vbs)
						if resp.PDUType != PDUGetResponse || resp.ErrorStatus != ErrTooBig || resp.ErrorIndex != 0 || len(resp.VarBinds) != 0 {
							t.Errorf("%v with a %d byte response and msgMaxSize %d = %+v, want tooBig without varbinds", pduType, n, maxSize, resp)
						}
					}
				}
			}

			bulk := []VarBind{{OID: OID{1, 3, 6, 1, 4, 1, 8072, 9}, Value: Null()}}
			if resp, _ := exchange(t, PDUGetBulkRequest, 484, bulk); resp.ErrorStatus != ErrNoError || len(resp.VarBinds) != 0 {
				t.Errorf("GetBulk of a value over msgMaxSize = %+v, want noError without varbinds", resp)
			}

			target := OID{1, 3, 6, 1, 4, 1, 8072, 10}
			agent.SetOID(target, OctetString("old"))
			resp, _ := exchange(t, PDUSetRequest, 484, []VarBind{{OID: target, Value: OctetString(strings.Repeat("n", 600))}})
			if resp.ErrorStatus != ErrTooBig || len(resp.VarBinds) != 0 {
				t.Errorf("SET over msgMaxSize = %+v, want tooBig", resp)
			}
			if v, _ := agent.Get(target.String()); v.String() != "old" {
				t.Errorf("SET answered with tooBig changed the value to %d bytes", len(v.String()))
			}

			// Not even tooBig fits next to this contextName.
			send(t, PDUGetRequest, 484, strings.Repeat("c", 500), bulk)
			if err := conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, err := conn.Read(make([]byte, readBufferSize)); err == nil {
				t.Errorf("got a %d byte response to msgMaxSize 484", n)
			} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatal(err)
			}
		})
	}
}
