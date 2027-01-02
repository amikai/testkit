package snmptest

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/wiretest"
)

func TestTrapReceiverLifecycleAndAddrHelpers(t *testing.T) {
	unstarted := NewUnstartedTrapReceiver(t)
	if unstarted.Host() != "" || unstarted.Port() != 0 {
		t.Fatalf("unstarted Host/Port = (%q, %d), want (\"\", 0)", unstarted.Host(), unstarted.Port())
	}
	unstarted.Close()
	unstarted.Close()

	recv := NewTrapReceiver(t)
	if recv.Host() != "127.0.0.1" && recv.Host() != "::1" {
		t.Fatalf("Host() = %q, want loopback", recv.Host())
	}
	if recv.Port() == 0 {
		t.Fatalf("Port() = 0, want non-zero ephemeral port")
	}
	recv.Close()
	recv.Close()
}

func TestTrapReceiverV1GenericAndEnterpriseSpecific(t *testing.T) {
	recv := NewTrapReceiver(t)
	conn := dialUDP(t, recv.Addr)

	// Generic linkDown (generic=2) -> 1.3.6.1.6.3.1.1.5.3.
	w1, err := (Packet{
		Version:   Version1,
		Community: "public",
		PDUType:   PDUTrapV1,
		TrapV1: &V1TrapPDU{
			Enterprise:   MustParseOID("1.3.6.1.4.1.8072"),
			AgentAddr:    netip.MustParseAddr("10.0.0.1"),
			GenericTrap:  2,
			SpecificTrap: 0,
			Timestamp:    1234,
		},
		VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.2.1.2.2.1.1.1"), Value: Integer(1)}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(w1); err != nil {
		t.Fatal(err)
	}

	// Enterprise-specific (generic=6, specific=9) -> 1.3.6.1.4.1.8072.0.9.
	w2, err := (Packet{
		Version:   Version1,
		Community: "alerts",
		PDUType:   PDUTrapV1,
		TrapV1: &V1TrapPDU{
			Enterprise:   MustParseOID("1.3.6.1.4.1.8072"),
			AgentAddr:    netip.MustParseAddr("10.0.0.2"),
			GenericTrap:  6,
			SpecificTrap: 9,
			Timestamp:    5678,
		},
		VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.4.1.8072.2.1"), Value: OctetString("overheat")}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(w2); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	t1, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.GenericTrap == 2 })
	if err != nil {
		t.Fatal(err)
	}
	if t1.TrapOID.String() != "1.3.6.1.6.3.1.1.5.3" || t1.SysUpTime != 1234 || t1.AgentAddr.String() != "10.0.0.1" {
		t.Fatalf("generic v1 trap = %+v", t1)
	}

	t2, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.SpecificTrap == 9 })
	if err != nil {
		t.Fatal(err)
	}
	if t2.TrapOID.String() != "1.3.6.1.4.1.8072.0.9" || t2.SysUpTime != 5678 || t2.Community != "alerts" {
		t.Fatalf("enterprise v1 trap = %+v", t2)
	}
	if t2.VarBinds[0].Value.String() != "overheat" {
		t.Fatalf("enterprise v1 varbind = %+v", t2.VarBinds)
	}
}

func TestTrapReceiverV2cTrapAndInformWithOnTrap(t *testing.T) {
	recv := NewTrapReceiver(t)
	conn := dialUDP(t, recv.Addr)

	// Unacknowledged v2c Trap: recorded, no reply.
	trapWire, err := (Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUTrapV2,
		RequestID: 10,
		VarBinds: []VarBind{
			{OID: oidSysUpTime, Value: TimeTicks(4200)},
			{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.4")},
			{OID: MustParseOID("1.3.6.1.2.1.2.2.1.2.1"), Value: OctetString("eth0")},
		},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, trapWire)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	tr, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.RequestID == 10 })
	if err != nil {
		t.Fatal(err)
	}
	if tr.SysUpTime != 4200 || tr.TrapOID.String() != "1.3.6.1.6.3.1.1.5.4" {
		t.Fatalf("v2c Trap = %+v", tr)
	}

	// v2c Inform: automatic GetResponse ACK echoing RequestID and VarBinds.
	informPkt := Packet{
		Version:   Version2c,
		Community: "informcomm",
		PDUType:   PDUInformRequest,
		RequestID: 11,
		VarBinds: []VarBind{
			{OID: oidSysUpTime, Value: TimeTicks(9000)},
			{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.4.1.9999.0.1")},
		},
	}
	ack := roundTripPacket(t, conn, informPkt)
	if ack.PDUType != PDUGetResponse || ack.RequestID != 11 || ack.ErrorStatus != ErrNoError || ack.Community != "informcomm" {
		t.Fatalf("v2c Inform ACK = %+v", ack)
	}
	if len(ack.VarBinds) != 2 || ack.VarBinds[1].Value.String() != "1.3.6.1.4.1.9999.0.1" {
		t.Fatalf("v2c Inform ACK varbinds = %+v", ack.VarBinds)
	}

	// Script OnTrap: drop first Inform ACK, return ErrGenErr on second Inform ACK.
	recv.SetOnTrap(func(ex *TrapExchange) {
		switch ex.Trap.RequestID {
		case 12:
			ex.Drop()
		case 13:
			ex.SetError(ErrGenErr, 1)
		}
	})

	inform12 := informPkt
	inform12.RequestID = 12
	w12, _ := inform12.MarshalBinary()
	expectNoReply(t, conn, w12)
	if _, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.RequestID == 12 }); err != nil {
		t.Fatalf("dropped Inform should still be recorded: %v", err)
	}

	inform13 := informPkt
	inform13.RequestID = 13
	ack13 := roundTripPacket(t, conn, inform13)
	if ack13.ErrorStatus != ErrGenErr || ack13.ErrorIndex != 1 {
		t.Fatalf("OnTrap SetError ACK = (%v, %d), want (genErr, 1)", ack13.ErrorStatus, ack13.ErrorIndex)
	}
}

func TestTrapReceiverV3TrapsWildcardAndPinnedEngineID(t *testing.T) {
	recv := NewTrapReceiver(t)

	senderA := []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0xAA, 0xAA}
	senderB := []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0xBB, 0xBB}

	wildcardUser := V3User{
		Name:         "shared",
		AuthProtocol: AuthSHA1,
		AuthPass:     "wildcardauth1",
		PrivProtocol: PrivDES,
		PrivPass:     "wildcardpriv1",
	}
	pinnedUser := V3User{
		Name:         "shared",
		AuthProtocol: AuthSHA256,
		AuthPass:     "pinnedauth123",
		PrivProtocol: PrivAES128,
		PrivPass:     "pinnedpriv123",
		EngineID:     senderB,
	}
	noAuthUser := V3User{Name: "plain"}

	recv.SetUser(wildcardUser)
	recv.SetUser(pinnedUser)
	recv.SetUser(noAuthUser)

	conn := dialUDP(t, recv.Addr)
	sendTrap := func(reqID int32, engineID []byte, flags byte, u *V3User) {
		t.Helper()
		wire, err := encodeV3Message(Packet{
			Version:   Version3,
			PDUType:   PDUTrapV2,
			RequestID: reqID,
			VarBinds: []VarBind{
				{OID: oidSysUpTime, Value: TimeTicks(uint32(reqID * 100))},
				{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.4.1.8072.0.5")},
			},
			V3: &V3Header{
				MsgID:           reqID,
				Flags:           flags,
				EngineID:        engineID,
				EngineBoots:     2,
				EngineTime:      55,
				UserName:        u.Name,
				ContextEngineID: engineID,
			},
		}, u)
		if err != nil {
			t.Fatalf("encodeV3Message: %v", err)
		}
		if _, err := conn.Write(wire); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	// 1. noAuthNoPriv trap.
	sendTrap(1, senderA, 0, &noAuthUser)
	// 2. DES trap from senderA matched via wildcard user (empty EngineID).
	sendTrap(2, senderA, v3FlagAuth|v3FlagPriv, &wildcardUser)
	// 3. AES-128 trap from senderB matched via pinned EngineID user.
	sendTrap(3, senderB, v3FlagAuth|v3FlagPriv, &pinnedUser)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for _, want := range []struct {
		id     int32
		user   string
		sec    SecurityLevel
		engine []byte
	}{
		{1, "plain", SecNoAuthNoPriv, senderA},
		{2, "shared", SecAuthPriv, senderA},
		{3, "shared", SecAuthPriv, senderB},
	} {
		tr, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.RequestID == want.id })
		if err != nil {
			t.Fatalf("WaitFor id=%d: %v", want.id, err)
		}
		if tr.ParseErr != nil || tr.UserName != want.user || tr.SecurityLevel != want.sec || !bytes.Equal(tr.EngineID, want.engine) {
			t.Fatalf("trap id=%d = %+v", want.id, tr)
		}
		if tr.TrapOID.String() != "1.3.6.1.4.1.8072.0.5" {
			t.Fatalf("trap id=%d TrapOID = %s", want.id, tr.TrapOID)
		}
	}
}

func TestTrapReceiverV3InformDiscoveryAndAck(t *testing.T) {
	recv := NewTrapReceiver(t)
	recv.SetEngineBoots(3)
	user := V3User{
		Name:         "informer",
		AuthProtocol: AuthSHA256,
		AuthPass:     "informauth12",
		PrivProtocol: PrivAES128,
		PrivPass:     "informpriv12",
	}
	recv.SetUser(user)

	conn := dialUDP(t, recv.Addr)
	lookup := func(name string, _ []byte) (V3User, bool) {
		return user, name == user.Name
	}

	// Step 1: Discovery probe (empty EngineID, reportable=1) -> Report, NOT recorded in Traps().
	disc := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 1,
		V3:        &V3Header{MsgID: 1, Flags: v3FlagReportable},
	}, nil, nil)
	if disc.PDUType != PDUReport || !bytes.Equal(disc.V3.EngineID, recv.EngineID()) || disc.V3.EngineBoots != 3 {
		t.Fatalf("Inform discovery Report = %+v", disc)
	}
	if recv.Count() != 0 {
		t.Fatalf("discovery probe should not be recorded in Traps(), got count=%d", recv.Count())
	}

	// Step 2: Stale-boots time-sync -> authenticated Report, NOT recorded in Traps().
	tsRep := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUInformRequest,
		RequestID: 2,
		V3: &V3Header{
			MsgID:       2,
			Flags:       v3FlagAuth | v3FlagReportable,
			EngineID:    disc.V3.EngineID,
			EngineBoots: 0,
			EngineTime:  0,
			UserName:    user.Name,
		},
	}, &user, lookup)
	if tsRep.PDUType != PDUReport || !tsRep.VarBinds[0].OID.Equal(oidUsmStatsNotInTimeWindows) {
		t.Fatalf("time-sync Report = %+v", tsRep)
	}
	if recv.Count() != 0 {
		t.Fatalf("time-sync probe should not be recorded in Traps(), got count=%d", recv.Count())
	}

	// Step 3: Authenticated & encrypted InformRequest -> signed/encrypted GetResponse ACK and recorded once.
	ack := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUInformRequest,
		RequestID: 3,
		VarBinds: []VarBind{
			{OID: oidSysUpTime, Value: TimeTicks(777)},
			{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.1")},
		},
		V3: &V3Header{
			MsgID:       3,
			Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID:    disc.V3.EngineID,
			EngineBoots: disc.V3.EngineBoots,
			EngineTime:  disc.V3.EngineTime,
			UserName:    user.Name,
		},
	}, &user, lookup)
	if ack.PDUType != PDUGetResponse || ack.RequestID != 3 || ack.ErrorStatus != ErrNoError {
		t.Fatalf("v3 Inform ACK = %+v", ack)
	}
	if ack.V3.Flags != (v3FlagAuth | v3FlagPriv) {
		t.Fatalf("v3 Inform ACK flags = 0x%02x, want authPriv without reportable", ack.V3.Flags)
	}
	if recv.Count() != 1 {
		t.Fatalf("Count = %d, want 1", recv.Count())
	}
	traps := recv.Traps()
	if traps[0].PDUType != PDUInformRequest || traps[0].SysUpTime != 777 || traps[0].TrapOID.String() != "1.3.6.1.6.3.1.1.5.1" {
		t.Fatalf("recorded v3 Inform = %+v", traps[0])
	}
}

func TestTrapReceiverMalformedResetWaitForAndPanic(t *testing.T) {
	spy := &spyTB{TB: t}
	recv := NewTrapReceiver(spy)
	recv.SetUser(V3User{
		Name:         "sec",
		AuthProtocol: AuthSHA1,
		AuthPass:     "correctauth1",
	})

	conn := dialUDP(t, recv.Addr)

	// Malformed BER datagram recorded with ParseErr.
	badBytes := []byte{0x30, 0xFF, 0x01, 0x02}
	if _, err := conn.Write(badBytes); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	malformed, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.ParseErr != nil })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(malformed.Raw, badBytes) {
		t.Fatalf("malformed Raw = %x, want %x", malformed.Raw, badBytes)
	}

	// Failed v3 trap auth recorded with ErrAuthenticationFailure.
	wrongUser := V3User{Name: "sec", AuthProtocol: AuthSHA1, AuthPass: "wrongauth123"}
	badV3, err := encodeV3Message(Packet{
		Version:   Version3,
		PDUType:   PDUTrapV2,
		RequestID: 1,
		V3: &V3Header{
			MsgID:       1,
			Flags:       v3FlagAuth,
			EngineID:    []byte{0x80, 0x00, 0x01, 0x02, 0x03},
			EngineBoots: 1,
			EngineTime:  1,
			UserName:    "sec",
		},
	}, &wrongUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(badV3); err != nil {
		t.Fatal(err)
	}
	authFail, err := recv.WaitFor(ctx, func(tr Trap) bool {
		return errors.Is(tr.ParseErr, ErrAuthenticationFailure)
	})
	if err != nil {
		t.Fatalf("expected auth failure trap: %v", err)
	}
	if authFail.UserName != "sec" {
		t.Fatalf("authFail UserName = %q, want sec", authFail.UserName)
	}

	// Reset clears Count while Seq keeps increasing.
	recv.Reset()
	if recv.Count() != 0 {
		t.Fatalf("Count after Reset = %d, want 0", recv.Count())
	}

	// Panic in OnTrap is caught and reported to testing.TB.
	recv.SetOnTrap(func(*TrapExchange) {
		panic("trap hook boom")
	})
	if _, err := conn.Write(badBytes); err != nil {
		t.Fatal(err)
	}
	afterReset, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.Seq == 3 })
	if err != nil {
		t.Fatalf("expected Seq=3 after Reset: %v", err)
	}
	if afterReset.Seq != 3 {
		t.Fatalf("Seq = %d, want 3", afterReset.Seq)
	}

	// Close wakes blocked WaitFor with ErrClosed.
	closeErrCh := make(chan error, 1)
	go func() {
		_, err := recv.WaitFor(t.Context(), func(Trap) bool { return false })
		closeErrCh <- err
	}()
	time.Sleep(10 * time.Millisecond)
	recv.Close()
	if err := <-closeErrCh; !errors.Is(err, ErrClosed) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WaitFor on Close = %v, want ErrClosed and net.ErrClosed", err)
	}

	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.errors) != 1 {
		t.Fatalf("expected 1 reported OnTrap panic, got %v", spy.errors)
	}
}

func TestTrapReceiverEdgeCasesAndTransportErrors(t *testing.T) {
	customEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0xbe, 0xef}
	unstarted := NewUnstartedTrapReceiver(t)
	unstarted.SetEngineID(customEngine)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("TrapReceiver.SetEngineID(nil) did not panic")
			}
		}()
		unstarted.SetEngineID(nil)
	}()
	unstarted.Start()
	defer unstarted.Close()
	if !bytes.Equal(unstarted.EngineID(), customEngine) {
		t.Fatalf("EngineID after Start = %x, want %x", unstarted.EngineID(), customEngine)
	}

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16401, 16402)
		defer cliConn.Close()
		delayed := &scriptedPacketConn{PacketConn: srvConn, closeDelay: 50 * time.Millisecond}
		zeroRecv := &TrapReceiver{PacketConn: delayed}
		zeroRecv.Start()
		if !bytes.Equal(zeroRecv.EngineID(), defaultTrapEngineID) {
			t.Fatalf("zeroRecv EngineID = %x, want %x", zeroRecv.EngineID(), defaultTrapEngineID)
		}

		start := time.Now()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			zeroRecv.Close()
		}()
		synctest.Wait()
		zeroRecv.Close()
		if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
			t.Fatalf("concurrent TrapReceiver.Close returned early after %v", elapsed)
		}
		wg.Wait()
	})

	recv := NewTrapReceiver(t)
	recv.SetEngineID(customEngine)
	pinnedEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x11, 0x11}
	pinnedNoAuth := V3User{Name: "pinned-plain", EngineID: pinnedEngine}
	authUser := V3User{Name: "inf-nr", AuthProtocol: AuthSHA1, AuthPass: "oldpassword1"}
	recv.SetUser(pinnedNoAuth)
	recv.SetUser(authUser)
	authUser.AuthPass = "newpassword1"
	recv.SetUser(authUser)

	lookupUser := func(name string, engineID []byte) (V3User, bool) {
		recv.mu.Lock()
		defer recv.mu.Unlock()
		return recv.core.lookupUser(name, engineID)
	}
	if u, ok := lookupUser("pinned-plain", nil); ok {
		t.Fatalf("lookupUser(pinned-only, empty engine) = (%+v, %v), want false", u, ok)
	}
	if u, ok := lookupUser(authUser.Name, nil); !ok || u.Name != authUser.Name {
		t.Fatalf("lookupUser(unpinned, empty engine) = (%+v, %v), want (%s, true)", u, ok, authUser.Name)
	}
	if _, ok := lookupUser("pinned-plain", []byte{0x80, 0x99}); ok {
		t.Fatal("lookupUser(pinned-only, wrong engine) should be false")
	}

	conn := dialUDP(t, recv.Addr)
	lookup := func(name string, _ []byte) (V3User, bool) { return authUser, name == authUser.Name }

	customCtx := []byte{0x80, 0x00, 0x55, 0x66}
	nrAck1 := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUInformRequest,
		RequestID: 101,
		VarBinds:  []VarBind{{OID: oidSysUpTime, Value: TimeTicks(111)}},
		V3: &V3Header{
			MsgID: 101, Flags: v3FlagAuth,
			EngineID: customEngine, EngineBoots: 1, UserName: authUser.Name,
			ContextEngineID: customCtx, ContextName: "nr-ctx",
		},
	}, &authUser, lookup)
	if nrAck1.PDUType != PDUGetResponse || !bytes.Equal(nrAck1.V3.ContextEngineID, customCtx) || nrAck1.V3.Flags != v3FlagAuth {
		t.Fatalf("non-reportable auth Inform ACK = %+v (V3=%+v)", nrAck1, nrAck1.V3)
	}

	nrAck2 := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUInformRequest,
		RequestID: 102,
		V3: &V3Header{
			MsgID: 102, Flags: 0,
			EngineID: pinnedEngine, EngineBoots: 1, UserName: pinnedNoAuth.Name,
		},
	}, nil, nil)
	if nrAck2.PDUType != PDUGetResponse || !bytes.Equal(nrAck2.V3.EngineID, pinnedEngine) || nrAck2.V3.Flags != 0 {
		t.Fatalf("non-reportable noAuth Inform ACK = %+v (V3=%+v)", nrAck2, nrAck2.V3)
	}

	repAck := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUInformRequest,
		RequestID: 103,
		V3: &V3Header{
			MsgID: 103, Flags: v3FlagAuth | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: authUser.Name,
			ContextEngineID: customCtx,
		},
	}, &authUser, lookup)
	if repAck.PDUType != PDUGetResponse || !bytes.Equal(repAck.V3.ContextEngineID, customCtx) {
		t.Fatalf("reportable Inform custom ContextEngineID ACK = %+v (V3=%+v)", repAck, repAck.V3)
	}

	repTrapWire, err := encodeV3Message(Packet{
		Version:   Version3,
		PDUType:   PDUTrapV2,
		RequestID: 104,
		VarBinds:  []VarBind{{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.2")}},
		V3: &V3Header{
			MsgID: 104, Flags: v3FlagAuth | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: authUser.Name,
		},
	}, &authUser)
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, repTrapWire)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.RequestID == 104 }); err != nil {
		t.Fatalf("reportable v3 TrapV2 not recorded: %v", err)
	}

	beforeGet := recv.Count()
	repGetWire, err := encodeV3Message(Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 105,
		V3: &V3Header{
			MsgID: 105, Flags: v3FlagAuth | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: authUser.Name,
		},
	}, &authUser)
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, repGetWire)
	trGet, err := recv.WaitFor(ctx, func(tr Trap) bool { return tr.RequestID == 105 })
	if err != nil {
		t.Fatalf("reportable v3 GetRequest not recorded: %v", err)
	}
	if trGet.PDUType != PDUGetRequest || trGet.ParseErr == nil {
		t.Fatalf("reportable v3 GetRequest = (PDUType=%v, ParseErr=%v), want (GetRequest, non-nil)", trGet.PDUType, trGet.ParseErr)
	}
	if recv.Count() != beforeGet+1 {
		t.Fatalf("TrapReceiver recorded GetRequest: count=%d, want %d", recv.Count(), beforeGet+1)
	}

	recv.DeleteUser(authUser.Name)
	if _, ok := lookupUser(authUser.Name, customEngine); ok {
		t.Fatal("user still found after DeleteUser")
	}

	ent := MustParseOID("1.3.6.1.4.1.8072")
	addr := netip.MustParseAddr("10.0.0.1")
	v1Cases := []struct {
		trap *V1TrapPDU
		want string
	}{
		{nil, ""},
		{&V1TrapPDU{Enterprise: ent, AgentAddr: addr, GenericTrap: 0}, "1.3.6.1.6.3.1.1.5.1"},
		{&V1TrapPDU{Enterprise: ent, AgentAddr: addr, GenericTrap: 5}, "1.3.6.1.6.3.1.1.5.6"},
		{&V1TrapPDU{Enterprise: ent, AgentAddr: addr, GenericTrap: -1}, ""},
		{&V1TrapPDU{Enterprise: ent, AgentAddr: addr, GenericTrap: 7}, ""},
		{&V1TrapPDU{Enterprise: ent, AgentAddr: addr, GenericTrap: 6, SpecificTrap: 0}, "1.3.6.1.4.1.8072.0.0"},
		{&V1TrapPDU{Enterprise: ent, AgentAddr: addr, GenericTrap: 6, SpecificTrap: -1}, ""},
		{&V1TrapPDU{Enterprise: nil, AgentAddr: addr, GenericTrap: 6, SpecificTrap: 1}, ""},
	}
	for i, tc := range v1Cases {
		got := trapFromPacket(netip.AddrPort{}, Packet{Version: Version1, PDUType: PDUTrapV1, TrapV1: tc.trap}, nil)
		if got.TrapOID.String() != tc.want {
			t.Errorf("v1Cases[%d] TrapOID = %q, want %q", i, got.TrapOID.String(), tc.want)
		}
	}
	wrongTypes := trapFromPacket(netip.AddrPort{}, Packet{
		Version: Version2c,
		PDUType: PDUTrapV2,
		VarBinds: []VarBind{
			{OID: oidSysUpTime, Value: Counter32(99)},
			{OID: oidSnmpTrap, Value: OctetString("not-an-oid")},
			{OID: MustParseOID("1.3.6.1.4.1.8072.9.1"), Value: TimeTicks(555)},
			{OID: MustParseOID("1.3.6.1.4.1.8072.9.2"), Value: ObjectID("1.3.6.1.4.1.8072.9.9")},
		},
	}, nil)
	if wrongTypes.SysUpTime != 0 || len(wrongTypes.TrapOID) != 0 {
		t.Fatalf("wrong-typed/unrelated v2 trap varbinds extracted = (%d, %v)", wrongTypes.SysUpTime, wrongTypes.TrapOID)
	}

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16411, 16412)
		defer cliConn.Close()
		r := NewUnstartedTrapReceiver(t)
		r.PacketConn = srvConn
		r.Start()
		defer r.Close()

		sendV2Trap := func(id int32) {
			w, _ := (Packet{Version: Version2c, Community: "public", PDUType: PDUTrapV2, RequestID: id}).MarshalBinary()
			_, _ = cliConn.Write(w)
		}
		sendV2Trap(1)
		sendV2Trap(2)
		synctest.Wait()

		foundCh := make(chan Trap, 1)
		go func() {
			tr, err := r.WaitFor(t.Context(), func(tr Trap) bool { return tr.RequestID == 77 })
			if err == nil {
				foundCh <- tr
			}
		}()
		synctest.Wait()
		r.Reset()
		synctest.Wait()
		sendV2Trap(77)
		synctest.Wait()

		select {
		case tr := <-foundCh:
			if tr.RequestID != 77 || tr.Seq != 3 {
				t.Fatalf("got %+v, want RequestID=77 Seq=3", tr)
			}
		default:
			t.Fatal("WaitFor missed trap at index 0 after Reset")
		}
	})

	synctest.Test(t, func(t *testing.T) {
		spy := &spyTB{TB: t}
		srvConn, cliConn := wiretest.NewPacketPair(16421, 16422)
		defer cliConn.Close()
		rShort := NewUnstartedTrapReceiver(t)
		rShort.t = spy
		rShort.PacketConn = &scriptedPacketConn{PacketConn: srvConn, shortWrite: true}
		rShort.Start()
		infWire, _ := (Packet{Version: Version2c, Community: "public", PDUType: PDUInformRequest, RequestID: 1}).MarshalBinary()
		_, _ = cliConn.Write(infWire)
		if _, err := rShort.WaitFor(t.Context(), func(tr Trap) bool { return tr.Seq == 1 }); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		rShort.Close()
		spy.mu.Lock()
		sawShort := len(spy.errors) == 1 && strings.Contains(spy.errors[0], io.ErrShortWrite.Error())
		spy.mu.Unlock()
		if !sawShort {
			t.Fatalf("expected TrapReceiver ErrShortWrite reported, got %v", spy.errors)
		}
	})

	prevOut := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prevOut)

	srvConn2, cliConn2 := wiretest.NewPacketPair(16431, 16432)
	defer cliConn2.Close()
	readBoom := errors.New("trap socket read boom")
	rFail := NewUnstartedTrapReceiver(nil)
	rFail.PacketConn = &scriptedPacketConn{PacketConn: srvConn2, readErr: readBoom}
	rFail.Start()
	defer rFail.Close()
	if _, err := rFail.WaitFor(ctx, func(Trap) bool { return true }); !errors.Is(err, readBoom) {
		t.Fatalf("WaitFor on ReadFrom failure = %v, want %v", err, readBoom)
	}
}

func TestTrapReceiverStandaloneOnTrapPanicAndGoexit(t *testing.T) {
	origOut := log.Writer()
	var logBuf snmpSyncBuf
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16460, 16461)
		defer cliConn.Close()

		recv := NewUnstartedTrapReceiver(nil)
		recv.PacketConn = srvConn
		recv.SetOnTrap(func(ex *TrapExchange) {
			switch ex.Trap.Seq {
			case 1:
				panic("standalone-trap-panic")
			case 2:
				runtime.Goexit()
			}
		})
		recv.Start()

		for id := int32(1); id <= 3; id++ {
			w, _ := (Packet{Version: Version2c, Community: "public", PDUType: PDUInformRequest, RequestID: id}).MarshalBinary()
			if _, err := cliConn.Write(w); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		buf := make([]byte, readBufferSize)
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("read seq 3 ACK: %v", err)
		}
		ack, err := ParsePacket(buf[:n])
		if err != nil || ack.PDUType != PDUGetResponse || ack.RequestID != 3 {
			t.Fatalf("seq 3 ACK = (%+v, %v)", ack, err)
		}
		recv.Close()
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnTrap: standalone-trap-panic") || !strings.Contains(logged, "OnTrap exited via runtime.Goexit") {
		t.Fatalf("missing standalone TrapReceiver panic/Goexit logs: %q", logged)
	}
}
