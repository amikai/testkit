package snmptest

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/wiretest"
)

func TestAgentExchangeDelayPrepopulated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16401, 16402)
		defer cliConn.Close()

		agent := NewUnstartedAgent(t)
		agent.PacketConn = srvConn
		agent.Set("1.3.6.1.2.1.1.1.0", OctetString("ok"))
		agent.SetDelay(100 * time.Millisecond)

		var sawInitial []time.Duration
		agent.SetOnPacket(func(ex *Exchange) {
			sawInitial = append(sawInitial, ex.Delay)
			switch ex.Request.RequestID {
			case 1:
				ex.Delay = 0
			case 2:
				ex.Delay = 40 * time.Millisecond
			case 3:
				ex.Delay += 50 * time.Millisecond
			case 4:
				ex.Delay = -time.Second
			}
		})
		agent.Start()
		defer agent.Close()

		buf := make([]byte, readBufferSize)
		for _, tc := range []struct {
			id   int32
			want time.Duration
		}{
			{1, 0},
			{2, 40 * time.Millisecond},
			{3, 150 * time.Millisecond},
			{4, 0},
		} {
			wire, err := (Packet{
				Version:   Version2c,
				Community: "public",
				PDUType:   PDUGetRequest,
				RequestID: tc.id,
				VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
			}).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			t0 := time.Now()
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatal(err)
			}
			if _, err := cliConn.Read(buf); err != nil {
				t.Fatal(err)
			}
			if got := time.Since(t0); got != tc.want {
				t.Fatalf("id=%d elapsed = %v, want %v", tc.id, got, tc.want)
			}
		}
		for i, d := range sawInitial {
			if d != 100*time.Millisecond {
				t.Fatalf("call %d initial ex.Delay = %v, want 100ms", i, d)
			}
		}
	})
}

func TestTrapReceiverV3NonTrapDoesNotPolluteTimelinessOrDropReportable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16411, 16412)
		defer cliConn.Close()

		recv := NewUnstartedTrapReceiver(t)
		recv.PacketConn = srvConn
		user := V3User{Name: "auth", AuthProtocol: AuthSHA1, AuthPass: "authpass123"}
		recv.SetUser(user)
		recv.Start()
		defer recv.Close()

		senderEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 'n', 't'}

		// 1. Non-reportable authentic SNMPv3 GetRequest with high boots/time:
		// must fail checkNotification and must NOT update sender timeliness clock.
		nonTrapHigh, err := encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 1,
			V3: &V3Header{
				MsgID: 1, Flags: v3FlagAuth, UserName: user.Name,
				EngineID: senderEngine, EngineBoots: 50, EngineTime: 5000,
			},
		}, &user)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(nonTrapHigh); err != nil {
			t.Fatal(err)
		}
		tr1 := waitTrap(t, recv, 1)
		if tr1.ParseErr == nil || errors.Is(tr1.ParseErr, ErrNotInTimeWindow) || !strings.Contains(tr1.ParseErr.Error(), "not a trap or inform") {
			t.Fatalf("tr1.ParseErr = %v, want non-trap error", tr1.ParseErr)
		}

		// 2. Subsequent valid trap with lower boots/time must succeed (clock untouched).
		validTrap, err := encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   PDUTrapV2,
			RequestID: 2,
			VarBinds:  []VarBind{{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")}},
			V3: &V3Header{
				MsgID: 2, Flags: v3FlagAuth, UserName: user.Name,
				EngineID: senderEngine, EngineBoots: 10, EngineTime: 1000,
			},
		}, &user)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(validTrap); err != nil {
			t.Fatal(err)
		}
		tr2 := waitTrap(t, recv, 2)
		if tr2.ParseErr != nil {
			t.Fatalf("valid trap after non-trap got ParseErr = %v, want nil", tr2.ParseErr)
		}

		// 3. Stale non-trap must keep non-trap ParseErr (not overwritten by ErrNotInTimeWindow).
		staleNonTrap, err := encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 3,
			V3: &V3Header{
				MsgID: 3, Flags: v3FlagAuth, UserName: user.Name,
				EngineID: senderEngine, EngineBoots: 1, EngineTime: 1,
			},
		}, &user)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(staleNonTrap); err != nil {
			t.Fatal(err)
		}
		tr3 := waitTrap(t, recv, 3)
		if tr3.ParseErr == nil || errors.Is(tr3.ParseErr, ErrNotInTimeWindow) || !strings.Contains(tr3.ParseErr.Error(), "not a trap or inform") {
			t.Fatalf("stale non-trap ParseErr = %v, want non-trap error", tr3.ParseErr)
		}

		// 4. Reportable authentic SNMPv3 GetRequest matching receiver EngineID
		// must be recorded with ParseErr (not silently dropped).
		reportableNonTrap, err := encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: 4,
			V3: &V3Header{
				MsgID: 4, Flags: v3FlagAuth | v3FlagReportable, UserName: user.Name,
				EngineID: recv.EngineID(), EngineBoots: 1, EngineTime: 0,
			},
		}, &user)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(reportableNonTrap); err != nil {
			t.Fatal(err)
		}
		tr4 := waitTrap(t, recv, 4)
		if tr4.PDUType != PDUGetRequest || tr4.ParseErr == nil || !strings.Contains(tr4.ParseErr.Error(), "not a trap or inform") {
			t.Fatalf("reportable non-trap = (PDUType=%v, ParseErr=%v), want (GetRequest, non-trap error)", tr4.PDUType, tr4.ParseErr)
		}
	})
}

func TestAgentV3GetBulkClampsSmallMaxSizeTo484(t *testing.T) {
	t.Parallel()

	agent := NewAgent(t)
	user := V3User{Name: "bulkuser", AuthProtocol: AuthSHA1, AuthPass: "authpass123"}
	agent.SetUser(user)
	agent.Set("1.3.6.1.4.1.9999.1.0", OctetString("val1"))
	agent.Set("1.3.6.1.4.1.9999.2.0", OctetString("val2"))

	reqWire, err := encodeV3Message(Packet{
		Version:        Version3,
		PDUType:        PDUGetBulkRequest,
		RequestID:      7,
		NonRepeaters:   0,
		MaxRepetitions: 2,
		VarBinds:       []VarBind{{OID: MustParseOID("1.3.6.1.4.1.9999"), Value: Null()}},
		V3: &V3Header{
			MsgID:       7,
			MaxSize:     50, // in 1..483: must clamp to v3MinMaxSize (484)
			Flags:       v3FlagAuth | v3FlagReportable,
			EngineID:    agent.EngineID(),
			EngineBoots: 1,
			EngineTime:  0,
			UserName:    user.Name,
		},
	}, &user)
	if err != nil {
		t.Fatal(err)
	}

	conn := dialUDP(t, agent.Addr)
	if _, err := conn.Write(reqWire); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, readBufferSize)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newUSMProcessor().decodeV3Message(buf[:n], func(string, []byte) (V3User, bool) { return user, true })
	if err != nil {
		t.Fatalf("decodeV3Message: %v", err)
	}
	if len(resp.VarBinds) != 2 {
		t.Fatalf("GetBulk with MaxSize=50 returned %d varbinds, want 2 (clamped to 484)", len(resp.VarBinds))
	}
}

func TestTrapExchangeSetErrorPanicsOnUnacknowledgedTrap(t *testing.T) {
	t.Parallel()

	ex := &TrapExchange{}
	defer func() {
		if rec := recover(); rec == nil {
			t.Fatal("TrapExchange.SetError on unacknowledged trap did not panic")
		}
	}()
	ex.SetError(ErrGenErr, 1)
}

func TestTrapReceiverNonReportableInformOwnEngineTimeliness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16421, 16422)
		defer cliConn.Close()

		recv := NewUnstartedTrapReceiver(t)
		recv.PacketConn = srvConn
		recv.SetEngineBoots(5)
		user := V3User{Name: "auth", AuthProtocol: AuthSHA1, AuthPass: "authpass123"}
		recv.SetUser(user)
		recv.Start()
		defer recv.Close()

		send := func(id int32, pdu PDUType, boots, engTime int32) {
			t.Helper()
			wire, err := encodeV3Message(Packet{
				Version:   Version3,
				PDUType:   pdu,
				RequestID: id,
				VarBinds:  []VarBind{{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")}},
				V3: &V3Header{
					MsgID:       id,
					Flags:       v3FlagAuth, // non-reportable
					UserName:    user.Name,
					EngineID:    recv.EngineID(),
					EngineBoots: boots,
					EngineTime:  engTime,
				},
			}, &user)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatal(err)
			}
		}

		// 1. Non-reportable InformRequest carrying receiver EngineID with wrong boots must fail timeliness and send no ACK.
		send(1, PDUInformRequest, 0, 0)
		if tr := waitTrap(t, recv, 1); !errors.Is(tr.ParseErr, ErrNotInTimeWindow) {
			t.Fatalf("stale non-reportable inform (wrong boots) ParseErr = %v, want ErrNotInTimeWindow", tr.ParseErr)
		}

		// 2. Non-reportable InformRequest carrying receiver EngineID with out-of-window time must fail timeliness and send no ACK.
		send(2, PDUInformRequest, 5, 1000)
		if tr := waitTrap(t, recv, 2); !errors.Is(tr.ParseErr, ErrNotInTimeWindow) {
			t.Fatalf("stale non-reportable inform (out-of-window time) ParseErr = %v, want ErrNotInTimeWindow", tr.ParseErr)
		}

		synctest.Wait()
		_ = cliConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, err := cliConn.Read(make([]byte, 1500)); err == nil {
			t.Fatalf("unexpected ACK (%d bytes) for out-of-window non-reportable InformRequest", n)
		}
		_ = cliConn.SetReadDeadline(time.Time{})

		// 3. Non-reportable TrapV2 carrying receiver EngineID with made-up non-negative boots/time still passes.
		send(3, PDUTrapV2, 0, 0)
		if tr := waitTrap(t, recv, 3); tr.ParseErr != nil {
			t.Fatalf("non-reportable TrapV2 with own engine got ParseErr = %v, want nil", tr.ParseErr)
		}

		// 4. Non-reportable InformRequest carrying receiver EngineID with matching boots/time succeeds and returns ACK.
		send(4, PDUInformRequest, 5, 0)
		if tr := waitTrap(t, recv, 4); tr.ParseErr != nil {
			t.Fatalf("valid non-reportable inform ParseErr = %v, want nil", tr.ParseErr)
		}
		buf := make([]byte, readBufferSize)
		_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("expected Inform ACK, got read err: %v", err)
		}
		ack, err := newUSMProcessor().decodeV3Message(buf[:n], func(string, []byte) (V3User, bool) { return user, true })
		if err != nil {
			t.Fatalf("decode Inform ACK: %v", err)
		}
		if ack.PDUType != PDUGetResponse || ack.RequestID != 4 {
			t.Fatalf("Inform ACK = (PDUType=%v, RequestID=%d), want (GetResponse, 4)", ack.PDUType, ack.RequestID)
		}
	})
}

func TestNegativeEngineBootsAndTimeRejected(t *testing.T) {
	t.Parallel()

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", name)
			}
		}()
		fn()
	}

	agent := NewAgent(t)
	assertPanics("Agent.SetEngineBoots(-1)", func() { agent.SetEngineBoots(-1) })

	recv := NewTrapReceiver(t)
	assertPanics("TrapReceiver.SetEngineBoots(-1)", func() { recv.SetEngineBoots(-1) })

	user := V3User{Name: "auth", AuthProtocol: AuthSHA1, AuthPass: "authpass123"}
	agent.SetUser(user)
	recv.SetUser(user)

	// Agent must reject negative EngineBoots or EngineTime with usmStatsNotInTimeWindows.
	agentConn := dialUDP(t, agent.Addr)
	for _, tc := range []struct {
		name  string
		boots int32
		time  int32
	}{
		{"negative boots", -1, 0},
		{"negative time", 1, -1},
	} {
		t.Run("agent/"+tc.name, func(t *testing.T) {
			wire, err := encodeV3Message(Packet{
				Version:   Version3,
				PDUType:   PDUGetRequest,
				RequestID: 1,
				V3: &V3Header{
					MsgID:       1,
					Flags:       v3FlagAuth | v3FlagReportable,
					UserName:    user.Name,
					EngineID:    agent.EngineID(),
					EngineBoots: tc.boots,
					EngineTime:  tc.time,
				},
			}, &user)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := agentConn.Write(wire); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, readBufferSize)
			n, err := agentConn.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := newUSMProcessor().decodeV3Message(buf[:n], func(string, []byte) (V3User, bool) { return user, true })
			if err != nil {
				t.Fatalf("decode Report: %v", err)
			}
			if rep.PDUType != PDUReport || len(rep.VarBinds) != 1 || !rep.VarBinds[0].OID.Equal(oidUsmStatsNotInTimeWindows) {
				t.Fatalf("Report = %+v, want usmStatsNotInTimeWindows", rep)
			}
		})
	}

	// TrapReceiver must reject negative boots/time from both foreign and own engines
	// without polluting engineClocks.
	trapConn := dialUDP(t, recv.Addr)
	foreignEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 'n', 'e', 'g'}
	seq := 0
	for _, tc := range []struct {
		name   string
		engine []byte
		pdu    PDUType
		boots  int32
		time   int32
		want   error
	}{
		{"foreign negative boots", foreignEngine, PDUTrapV2, -1, 0, ErrNotInTimeWindow},
		{"foreign negative time", foreignEngine, PDUTrapV2, 0, -1, ErrNotInTimeWindow},
		{"foreign valid zero after negatives", foreignEngine, PDUTrapV2, 0, 0, nil},
		{"own engine negative boots trap", recv.EngineID(), PDUTrapV2, -1, 0, ErrNotInTimeWindow},
		{"own engine negative time trap", recv.EngineID(), PDUTrapV2, 1, -1, ErrNotInTimeWindow},
		{"own engine negative time inform", recv.EngineID(), PDUInformRequest, 1, -1, ErrNotInTimeWindow},
	} {
		seq++
		wire, err := encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   tc.pdu,
			RequestID: int32(seq),
			VarBinds:  []VarBind{{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")}},
			V3: &V3Header{
				MsgID:       int32(seq),
				Flags:       v3FlagAuth,
				UserName:    user.Name,
				EngineID:    tc.engine,
				EngineBoots: tc.boots,
				EngineTime:  tc.time,
			},
		}, &user)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := trapConn.Write(wire); err != nil {
			t.Fatal(err)
		}
		if tr := waitTrap(t, recv, seq); !errors.Is(tr.ParseErr, tc.want) {
			t.Fatalf("%s: ParseErr = %v, want %v", tc.name, tr.ParseErr, tc.want)
		}
	}
}

func TestTrapReceiverEmptyEngineIDDoesNotMatchScopedUser(t *testing.T) {
	t.Parallel()

	recv := NewTrapReceiver(t)
	scopedEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 's', 'c', 'p'}
	recv.SetUser(V3User{Name: "scoped-plain", EngineID: scopedEngine})
	recv.SetUser(V3User{Name: "unpinned-plain"})

	conn := dialUDP(t, recv.Addr)

	// Empty EngineID must NOT match scoped-plain.
	scopedWire, err := (Packet{
		Version:   Version3,
		PDUType:   PDUTrapV2,
		RequestID: 1,
		VarBinds:  []VarBind{{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")}},
		V3: &V3Header{
			MsgID:         1,
			MaxSize:       65507,
			Flags:         0,
			SecurityModel: v3SecurityUSM,
			EngineID:      nil,
			UserName:      "scoped-plain",
		},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(scopedWire); err != nil {
		t.Fatal(err)
	}
	if tr := waitTrap(t, recv, 1); !errors.Is(tr.ParseErr, ErrUnknownUserName) {
		t.Fatalf("empty EngineID against scoped user: ParseErr = %v, want ErrUnknownUserName", tr.ParseErr)
	}

	// Empty EngineID MUST still match an unpinned user.
	unpinnedWire, err := (Packet{
		Version:   Version3,
		PDUType:   PDUTrapV2,
		RequestID: 2,
		VarBinds:  []VarBind{{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")}},
		V3: &V3Header{
			MsgID:         2,
			MaxSize:       65507,
			Flags:         0,
			SecurityModel: v3SecurityUSM,
			EngineID:      nil,
			UserName:      "unpinned-plain",
		},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(unpinnedWire); err != nil {
		t.Fatal(err)
	}
	if tr := waitTrap(t, recv, 2); tr.ParseErr != nil {
		t.Fatalf("empty EngineID against unpinned user: ParseErr = %v, want nil", tr.ParseErr)
	}
}
