package snmptest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

type spyTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
	logs   []string
}

func (s *spyTB) Helper() {}
func (s *spyTB) Errorf(format string, args ...any) {
	s.mu.Lock()
	s.errors = append(s.errors, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}
func (s *spyTB) Logf(format string, args ...any) {
	s.mu.Lock()
	s.logs = append(s.logs, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}
func (s *spyTB) Cleanup(fn func()) {
	s.TB.Cleanup(fn)
}

func dialUDP(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func roundTripPacket(t *testing.T, conn net.Conn, req Packet) Packet {
	t.Helper()
	wire, err := req.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, readBufferSize)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	resp, err := ParsePacket(buf[:n])
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	return resp
}

func roundTripV3(t *testing.T, conn net.Conn, req Packet, sendUser *V3User, recvLookup v3UserLookup) Packet {
	t.Helper()
	wire, err := encodeV3Message(req, sendUser)
	if err != nil {
		t.Fatalf("encodeV3Message: %v", err)
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, readBufferSize)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	resp, err := decodeV3Message(buf[:n], recvLookup)
	if err != nil {
		t.Fatalf("decodeV3Message: %v", err)
	}
	return resp
}

func expectNoReply(t *testing.T, conn net.Conn, wire []byte) {
	t.Helper()
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected timeout (no reply), got %d bytes, err=%v", n, err)
	}
}

func TestAgentLifecycleAndAddrHelpers(t *testing.T) {
	unstarted := NewUnstartedAgent(t)
	if unstarted.Host() != "" || unstarted.Port() != 0 {
		t.Fatalf("unstarted Host/Port = (%q, %d), want (\"\", 0)", unstarted.Host(), unstarted.Port())
	}
	unstarted.Close()
	unstarted.Close() // idempotent

	agent := NewAgent(t)
	if agent.Host() != "127.0.0.1" && agent.Host() != "::1" {
		t.Fatalf("Host() = %q, want loopback", agent.Host())
	}
	if agent.Port() == 0 {
		t.Fatalf("Port() = 0, want non-zero ephemeral port")
	}
	agent.Close()
	agent.Close() // idempotent
}

func TestAgentV1GetGetNextSetAndCommunity(t *testing.T) {
	agent := NewAgent(t)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("router-v1"))
	agent.SetReadOnly("1.3.6.1.2.1.1.2.0", ObjectID("1.3.6.1.4.1.8072"))
	agent.Set("1.3.6.1.2.1.1.10.0", Integer(10))

	conn := dialUDP(t, agent.Addr)

	// Get existing OIDs.
	resp := roundTripPacket(t, conn, Packet{
		Version:   Version1,
		Community: "public",
		PDUType:   PDUGetRequest,
		RequestID: 101,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()},
			{OID: MustParseOID("1.3.6.1.2.1.1.10.0"), Value: Null()},
		},
	})
	if resp.ErrorStatus != ErrNoError || len(resp.VarBinds) != 2 {
		t.Fatalf("v1 Get = (%v, len=%d), want noError len=2", resp.ErrorStatus, len(resp.VarBinds))
	}
	if resp.VarBinds[0].Value.String() != "router-v1" || resp.VarBinds[1].Value.String() != "10" {
		t.Fatalf("unexpected v1 Get values: %+v", resp.VarBinds)
	}

	// Get with missing second OID -> v1 ErrNoSuchName with ErrorIndex=2 and original varbinds.
	resp = roundTripPacket(t, conn, Packet{
		Version:   Version1,
		Community: "public",
		PDUType:   PDUGetRequest,
		RequestID: 102,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()},
			{OID: MustParseOID("1.3.6.1.2.1.1.99.0"), Value: Null()},
		},
	})
	if resp.ErrorStatus != ErrNoSuchName || resp.ErrorIndex != 2 {
		t.Fatalf("v1 Get missing = (%v, idx=%d), want (noSuchName, 2)", resp.ErrorStatus, resp.ErrorIndex)
	}
	if resp.VarBinds[0].Value.Type() != TypeNull {
		t.Fatalf("v1 error response should keep original varbinds, got %v", resp.VarBinds[0].Value.Type())
	}

	// GetNext numeric ordering: 1.1.0 -> 1.2.0 -> 1.10.0 -> ErrNoSuchName.
	resp = roundTripPacket(t, conn, Packet{
		Version:   Version1,
		Community: "public",
		PDUType:   PDUGetNextRequest,
		RequestID: 103,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.2.0"), Value: Null()}},
	})
	if resp.ErrorStatus != ErrNoError || resp.VarBinds[0].OID.String() != "1.3.6.1.2.1.1.10.0" {
		t.Fatalf("v1 GetNext = (%v, %v), want 1.3.6.1.2.1.1.10.0", resp.ErrorStatus, resp.VarBinds)
	}

	resp = roundTripPacket(t, conn, Packet{
		Version:   Version1,
		Community: "public",
		PDUType:   PDUGetNextRequest,
		RequestID: 104,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.10.0"), Value: Null()}},
	})
	if resp.ErrorStatus != ErrNoSuchName || resp.ErrorIndex != 1 {
		t.Fatalf("v1 GetNext at end = (%v, %d), want (noSuchName, 1)", resp.ErrorStatus, resp.ErrorIndex)
	}

	// Read with write community succeeds.
	resp = roundTripPacket(t, conn, Packet{
		Version:   Version1,
		Community: "private",
		PDUType:   PDUGetRequest,
		RequestID: 105,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
	})
	if resp.ErrorStatus != ErrNoError || resp.VarBinds[0].Value.String() != "router-v1" {
		t.Fatalf("v1 Get with write community failed: %+v", resp)
	}

	// Wrong community silently dropped (and recorded with Authenticated=false).
	badCommWire, err := (Packet{
		Version:   Version1,
		Community: "wrong",
		PDUType:   PDUGetRequest,
		RequestID: 106,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, badCommWire)

	// SET with read community silently dropped.
	readSetWire, err := (Packet{
		Version:   Version1,
		Community: "public",
		PDUType:   PDUSetRequest,
		RequestID: 107,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: OctetString("blocked")}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, readSetWire)

	// v1 GetBulk silently dropped.
	v1BulkWire, err := (Packet{
		Version:        Version1,
		Community:      "public",
		PDUType:        PDUGetBulkRequest,
		RequestID:      108,
		MaxRepetitions: 2,
		VarBinds:       []VarBind{{OID: MustParseOID("1.3.6.1"), Value: Null()}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, v1BulkWire)

	// v1 SET on read-only OID fails with ErrReadOnly and rolls back earlier varbind.
	resp = roundTripPacket(t, conn, Packet{
		Version:   Version1,
		Community: "private",
		PDUType:   PDUSetRequest,
		RequestID: 109,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: OctetString("should-not-commit")},
			{OID: MustParseOID("1.3.6.1.2.1.1.2.0"), Value: ObjectID("1.3.6.1.4.1.1")},
		},
	})
	if resp.ErrorStatus != ErrReadOnly || resp.ErrorIndex != 2 {
		t.Fatalf("v1 Set ReadOnly = (%v, %d), want (readOnly, 2)", resp.ErrorStatus, resp.ErrorIndex)
	}
	if v, ok := agent.Get("1.3.6.1.2.1.1.1.0"); !ok || v.String() != "router-v1" {
		t.Fatalf("atomic rollback failed: got (%v, %v)", v, ok)
	}

	// Valid v1 SET succeeds.
	resp = roundTripPacket(t, conn, Packet{
		Version:   Version1,
		Community: "private",
		PDUType:   PDUSetRequest,
		RequestID: 110,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: OctetString("updated-v1")},
		},
	})
	if resp.ErrorStatus != ErrNoError {
		t.Fatalf("v1 Set error = %v", resp.ErrorStatus)
	}
	if v, ok := agent.Get("1.3.6.1.2.1.1.1.0"); !ok || v.String() != "updated-v1" {
		t.Fatalf("Agent.Get after SET = (%v, %v)", v, ok)
	}
}

func TestAgentV2cGetExceptionsAndDynamicFunc(t *testing.T) {
	agent := NewAgent(t)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("sysdescr"))
	agent.Set("1.3.6.1.2.1.2.2.1.10.1", Counter32(100))
	agent.Set("1.3.6.1.2.1.1.8.0", NoSuchObject())
	agent.Set("1.3.6.1.2.1.1.9.0", NoSuchInstance())

	var ticks atomic.Uint32
	agent.SetFunc("1.3.6.1.2.1.1.3.0", func() Value {
		// Verify callback runs outside Agent's mutex by calling Agent.Get.
		_, _ = agent.Get("1.3.6.1.2.1.1.1.0")
		return TimeTicks(ticks.Add(10))
	})

	conn := dialUDP(t, agent.Addr)
	resp := roundTripPacket(t, conn, Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUGetRequest,
		RequestID: 201,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()},       // exact match
			{OID: MustParseOID("1.3.6.1.2.1.1.1.1"), Value: Null()},       // sibling scalar -> NoSuchInstance
			{OID: MustParseOID("1.3.6.1.2.1.1.1"), Value: Null()},         // missing .0 -> NoSuchInstance
			{OID: MustParseOID("1.3.6.1.2.1.1.1.0.5"), Value: Null()},     // extra arc -> NoSuchInstance
			{OID: MustParseOID("1.3.6.1.2.1.2.2.1.10.99"), Value: Null()}, // table sibling -> NoSuchInstance
			{OID: MustParseOID("1.3.6.1.2.1.1.99.0"), Value: Null()},      // unknown object -> NoSuchObject
			{OID: MustParseOID("1.3.6.1.2.1.1.99"), Value: Null()},        // unknown object under group -> NoSuchObject
			{OID: MustParseOID("1.3.6.1.2.1.1.8.0"), Value: Null()},       // explicit NoSuchObject
			{OID: MustParseOID("1.3.6.1.2.1.1.9.0"), Value: Null()},       // explicit NoSuchInstance
			{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: Null()},       // dynamic SetFunc
		},
	})
	if resp.ErrorStatus != ErrNoError {
		t.Fatalf("v2c Get ErrorStatus = %v, want noError", resp.ErrorStatus)
	}
	wantTypes := []ValueType{
		TypeOctetString,
		TypeNoSuchInstance,
		TypeNoSuchInstance,
		TypeNoSuchInstance,
		TypeNoSuchInstance,
		TypeNoSuchObject,
		TypeNoSuchObject,
		TypeNoSuchObject,
		TypeNoSuchInstance,
		TypeTimeTicks,
	}
	for i, want := range wantTypes {
		if got := resp.VarBinds[i].Value.Type(); got != want {
			t.Errorf("varbind[%d] (%s) type = %v, want %v", i, resp.VarBinds[i].OID, got, want)
		}
	}
	if v, ok := resp.VarBinds[9].Value.Uint32(); !ok || v != 10 {
		t.Fatalf("first SetFunc read = %v, want 10", resp.VarBinds[9].Value)
	}

	// Second read increments SetFunc.
	if v, ok := agent.Get("1.3.6.1.2.1.1.3.0"); !ok || v.String() != "20" {
		t.Fatalf("second SetFunc read = (%v, %v), want 20", v, ok)
	}

	// SET on SetFunc OID fails with ErrNotWritable in v2c.
	resp = roundTripPacket(t, conn, Packet{
		Version:   Version2c,
		Community: "private",
		PDUType:   PDUSetRequest,
		RequestID: 202,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: TimeTicks(999)}},
	})
	if resp.ErrorStatus != ErrNotWritable || resp.ErrorIndex != 1 {
		t.Fatalf("v2c Set on SetFunc = (%v, %d), want (notWritable, 1)", resp.ErrorStatus, resp.ErrorIndex)
	}

	// Overwriting SetFunc with static Set makes it writable, and Delete removes it.
	agent.Set("1.3.6.1.2.1.1.3.0", TimeTicks(500))
	resp = roundTripPacket(t, conn, Packet{
		Version:   Version2c,
		Community: "private",
		PDUType:   PDUSetRequest,
		RequestID: 203,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.3.0"), Value: TimeTicks(600)}},
	})
	if resp.ErrorStatus != ErrNoError {
		t.Fatalf("v2c Set after overwrite = %v", resp.ErrorStatus)
	}
	agent.Delete("1.3.6.1.2.1.1.3.0")
	if _, ok := agent.Get("1.3.6.1.2.1.1.3.0"); ok {
		t.Fatal("OID still present after Delete")
	}
}

func TestAgentV2cGetNextAndGetBulk(t *testing.T) {
	agent := NewAgent(t)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("descr"))
	agent.Set("1.3.6.1.2.1.2.2.1.1.1", Integer(1))
	agent.Set("1.3.6.1.2.1.2.2.1.1.2", Integer(2))
	agent.Set("1.3.6.1.2.1.2.2.1.1.10", Integer(10))
	agent.Set("1.3.6.1.2.1.2.2.1.2.1", OctetString("eth0"))
	agent.Set("1.3.6.1.2.1.2.2.1.2.2", OctetString("eth1"))
	agent.Set("1.3.6.1.2.1.2.2.1.2.10", OctetString("eth10"))

	conn := dialUDP(t, agent.Addr)

	// GetNext end-of-MIB returns EndOfMibView with original OID.
	resp := roundTripPacket(t, conn, Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUGetNextRequest,
		RequestID: 301,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.2.2.1.2.10"), Value: Null()}},
	})
	if resp.ErrorStatus != ErrNoError || len(resp.VarBinds) != 1 || resp.VarBinds[0].Value.Type() != TypeEndOfMibView {
		t.Fatalf("v2c GetNext end = %+v", resp)
	}

	// GetBulk: 1 non-repeater (sysDescr) + 2 repeaters (ifIndex, ifDescr), maxRep=3.
	resp = roundTripPacket(t, conn, Packet{
		Version:        Version2c,
		Community:      "public",
		PDUType:        PDUGetBulkRequest,
		RequestID:      302,
		NonRepeaters:   1,
		MaxRepetitions: 3,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.1"), Value: Null()},
			{OID: MustParseOID("1.3.6.1.2.1.2.2.1.1"), Value: Null()},
			{OID: MustParseOID("1.3.6.1.2.1.2.2.1.2"), Value: Null()},
		},
	})
	if resp.ErrorStatus != ErrNoError || len(resp.VarBinds) != 7 {
		t.Fatalf("GetBulk got status=%v len=%d, want noError len=7", resp.ErrorStatus, len(resp.VarBinds))
	}
	wantOIDs := []string{
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.2.1.2.2.1.1.1",
		"1.3.6.1.2.1.2.2.1.2.1",
		"1.3.6.1.2.1.2.2.1.1.2",
		"1.3.6.1.2.1.2.2.1.2.2",
		"1.3.6.1.2.1.2.2.1.1.10",
		"1.3.6.1.2.1.2.2.1.2.10",
	}
	for i, want := range wantOIDs {
		if got := resp.VarBinds[i].OID.String(); got != want {
			t.Errorf("GetBulk[%d] OID = %s, want %s", i, got, want)
		}
	}

	// GetBulk stops after emitting a single all-EndOfMibView row even if MaxRepetitions is huge.
	resp = roundTripPacket(t, conn, Packet{
		Version:        Version2c,
		Community:      "public",
		PDUType:        PDUGetBulkRequest,
		RequestID:      303,
		NonRepeaters:   0,
		MaxRepetitions: 500,
		VarBinds: []VarBind{
			{OID: MustParseOID("1.3.6.1.2.1.2.2.1.2.2"), Value: Null()},
		},
	})
	if len(resp.VarBinds) != 2 {
		t.Fatalf("GetBulk near end len = %d, want 2 (1 value + 1 EndOfMibView)", len(resp.VarBinds))
	}
	if resp.VarBinds[0].OID.String() != "1.3.6.1.2.1.2.2.1.2.10" || resp.VarBinds[1].Value.Type() != TypeEndOfMibView {
		t.Fatalf("unexpected GetBulk near-end varbinds: %+v", resp.VarBinds)
	}
}

func TestAgentV3USMDiscoveryAuthPrivAndReports(t *testing.T) {
	agent := NewAgent(t)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("v3-device"))
	agent.SetEngineBoots(7)

	noAuthUser := V3User{Name: "guest"}
	authOnlyUser := V3User{
		Name:         "monitor",
		AuthProtocol: AuthSHA1,
		AuthPass:     "monitorpass1",
	}
	aesUser := V3User{
		Name:         "admin",
		AuthProtocol: AuthSHA256,
		AuthPass:     "adminauth123",
		PrivProtocol: PrivAES128,
		PrivPass:     "adminpriv123",
	}
	desUser := V3User{
		Name:         "legacy",
		AuthProtocol: AuthMD5,
		AuthPass:     "legacyauth12",
		PrivProtocol: PrivDES,
		PrivPass:     "legacypriv12",
	}
	agent.SetUser(noAuthUser)
	agent.SetUser(authOnlyUser)
	agent.SetUser(aesUser)
	agent.SetUser(desUser)

	conn := dialUDP(t, agent.Addr)

	// 1. Engine discovery probe (empty EngineID, reportable=1).
	discResp := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 1,
		V3: &V3Header{
			MsgID: 1001,
			Flags: v3FlagReportable,
		},
	}, nil, nil)
	if discResp.PDUType != PDUReport || discResp.RequestID != 1 || discResp.V3.MsgID != 1001 {
		t.Fatalf("discovery Report = %+v", discResp)
	}
	if !bytes.Equal(discResp.V3.EngineID, agent.EngineID()) || discResp.V3.EngineBoots != 7 {
		t.Fatalf("discovery EngineID/Boots = (%x, %d), want (%x, 7)", discResp.V3.EngineID, discResp.V3.EngineBoots, agent.EngineID())
	}
	if len(discResp.VarBinds) != 1 || !discResp.VarBinds[0].OID.Equal(oidUsmStatsUnknownEngineIDs) {
		t.Fatalf("discovery Report varbinds = %+v, want usmStatsUnknownEngineIDs", discResp.VarBinds)
	}
	reqs := agent.Requests()
	if len(reqs) != 1 || !reqs[0].IsDiscovery || reqs[0].Authenticated {
		t.Fatalf("discovery RecordedRequest = %+v", reqs)
	}

	engID := discResp.V3.EngineID
	boots := discResp.V3.EngineBoots
	engTime := discResp.V3.EngineTime

	lookupFor := func(u V3User) v3UserLookup {
		return func(name string, _ []byte) (V3User, bool) {
			if name == u.Name {
				return u, true
			}
			return V3User{}, false
		}
	}

	// 2. noAuthNoPriv Get.
	resp := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 2,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		V3: &V3Header{
			MsgID:       1002,
			Flags:       v3FlagReportable,
			EngineID:    engID,
			EngineBoots: boots,
			EngineTime:  engTime,
			UserName:    noAuthUser.Name,
		},
	}, &noAuthUser, lookupFor(noAuthUser))
	if resp.PDUType != PDUGetResponse || resp.VarBinds[0].Value.String() != "v3-device" {
		t.Fatalf("noAuthNoPriv Get = %+v", resp)
	}
	if resp.V3.Flags&v3FlagReportable != 0 {
		t.Fatalf("response must clear reportable flag, got 0x%02x", resp.V3.Flags)
	}

	// 3. authPriv AES-128 Get & Set, and DES Get.
	for idx, u := range []V3User{aesUser, desUser} {
		r := roundTripV3(t, conn, Packet{
			Version:   Version3,
			PDUType:   PDUGetRequest,
			RequestID: int32(10 + idx),
			VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
			V3: &V3Header{
				MsgID:       int32(2000 + idx),
				Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
				EngineID:    engID,
				EngineBoots: boots,
				EngineTime:  engTime,
				UserName:    u.Name,
			},
		}, &u, lookupFor(u))
		if r.PDUType != PDUGetResponse || r.VarBinds[0].Value.String() != "v3-device" {
			t.Fatalf("%s Get = %+v", u.Name, r)
		}
	}

	// 4. Unknown user -> usmStatsUnknownUserNames.
	rep := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 20,
		V3: &V3Header{
			MsgID:       2020,
			Flags:       v3FlagReportable,
			EngineID:    engID,
			EngineBoots: boots,
			EngineTime:  engTime,
			UserName:    "nobody",
		},
	}, nil, nil)
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsUnknownUserNames) {
		t.Fatalf("unknown user Report = %+v", rep)
	}

	// 5. Wrong digest -> usmStatsWrongDigests.
	wrongAuth := aesUser
	wrongAuth.AuthPass = "wrongpassword"
	rep = roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 21,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		V3: &V3Header{
			MsgID:       2021,
			Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID:    engID,
			EngineBoots: boots,
			EngineTime:  engTime,
			UserName:    aesUser.Name,
		},
	}, &wrongAuth, nil)
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsWrongDigests) {
		t.Fatalf("wrong digest Report = %+v", rep)
	}

	// 6. Out-of-time-window (even as authNoPriv probe for an authPriv user) -> authenticated usmStatsNotInTimeWindows Report.
	rep = roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 22,
		V3: &V3Header{
			MsgID:       2022,
			Flags:       v3FlagAuth | v3FlagReportable,
			EngineID:    engID,
			EngineBoots: 0,
			EngineTime:  0,
			UserName:    aesUser.Name,
		},
	}, &aesUser, lookupFor(aesUser))
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsNotInTimeWindows) {
		t.Fatalf("notInTimeWindows Report = %+v", rep)
	}
	if rep.V3.Flags != v3FlagAuth || rep.V3.EngineBoots != 7 {
		t.Fatalf("notInTimeWindows must be authNoPriv with boots=7, got flags=0x%02x boots=%d", rep.V3.Flags, rep.V3.EngineBoots)
	}

	// 7. In-window authNoPriv for authPriv user -> usmStatsUnsupportedSecLevels.
	rep = roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 23,
		V3: &V3Header{
			MsgID:       2023,
			Flags:       v3FlagAuth | v3FlagReportable,
			EngineID:    engID,
			EngineBoots: boots,
			EngineTime:  engTime,
			UserName:    aesUser.Name,
		},
	}, &aesUser, nil)
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsUnsupportedSecLevels) {
		t.Fatalf("unsupportedSecLevels Report = %+v", rep)
	}

	// 8. Wrong priv pass (valid HMAC, bad ciphertext) -> usmStatsDecryptionErrors.
	wrongPriv := aesUser
	wrongPriv.PrivPass = "wrongprivpass"
	rep = roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 24,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		V3: &V3Header{
			MsgID:       2024,
			Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID:    engID,
			EngineBoots: boots,
			EngineTime:  engTime,
			UserName:    aesUser.Name,
		},
	}, &wrongPriv, nil)
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsDecryptionErrors) {
		t.Fatalf("decryptionErrors Report = %+v", rep)
	}

	// 9. Non-reportable unknown-user request must NOT send a Report.
	unreportableWire, err := encodeV3Message(Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 25,
		V3: &V3Header{
			MsgID:       2025,
			Flags:       0,
			EngineID:    engID,
			EngineBoots: boots,
			EngineTime:  engTime,
			UserName:    "nobody",
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	expectNoReply(t, conn, unreportableWire)
}

func TestAgentOnPacketFaultInjectionAndSetVeto(t *testing.T) {
	agent := NewAgent(t)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("initial"))
	conn := dialUDP(t, agent.Addr)

	// Script: seq 1 Drop SET (veto), seq 2 SetError on SET (veto), seq 3 SendRaw on SET (veto), seq 4 allow SET.
	agent.SetOnPacket(func(ex *Exchange) {
		switch ex.Seq {
		case 1:
			ex.SetError(ErrGenErr, 1)
			ex.Drop() // last call wins
		case 2:
			ex.Drop()
			ex.SetError(ErrNoAccess, 1) // last call wins
		case 3:
			ex.SendRaw([]byte{0xDE, 0xAD, 0xBE, 0xEF})
		}
	})

	setReq := func(id int32, val string) Packet {
		return Packet{
			Version:   Version2c,
			Community: "private",
			PDUType:   PDUSetRequest,
			RequestID: id,
			VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: OctetString(val)}},
		}
	}

	// Seq 1: Dropped.
	w1, _ := setReq(1, "v1").MarshalBinary()
	expectNoReply(t, conn, w1)
	if v, _ := agent.Get("1.3.6.1.2.1.1.1.0"); v.String() != "initial" {
		t.Fatalf("Drop should veto SET, got %q", v.String())
	}

	// Seq 2: SetError.
	r2 := roundTripPacket(t, conn, setReq(2, "v2"))
	if r2.ErrorStatus != ErrNoAccess || r2.ErrorIndex != 1 {
		t.Fatalf("Seq 2 = (%v, %d), want (noAccess, 1)", r2.ErrorStatus, r2.ErrorIndex)
	}
	if v, _ := agent.Get("1.3.6.1.2.1.1.1.0"); v.String() != "initial" {
		t.Fatalf("SetError should veto SET, got %q", v.String())
	}

	// Seq 3: SendRaw.
	w3, _ := setReq(3, "v3").MarshalBinary()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(w3); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("Seq 3 raw = %x, want deadbeef", buf[:n])
	}
	if v, _ := agent.Get("1.3.6.1.2.1.1.1.0"); v.String() != "initial" {
		t.Fatalf("SendRaw should veto SET, got %q", v.String())
	}

	// Seq 4: Succeeds.
	r4 := roundTripPacket(t, conn, setReq(4, "committed"))
	if r4.ErrorStatus != ErrNoError {
		t.Fatalf("Seq 4 = %v, want noError", r4.ErrorStatus)
	}
	if v, _ := agent.Get("1.3.6.1.2.1.1.1.0"); v.String() != "committed" {
		t.Fatalf("Seq 4 did not commit SET, got %q", v.String())
	}
}

func TestAgentWaitForRequestAndReset(t *testing.T) {
	agent := NewAgent(t)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("ok"))
	conn := dialUDP(t, agent.Addr)

	// Send first request before WaitForRequest.
	_ = roundTripPacket(t, conn, Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUGetRequest,
		RequestID: 501,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
	})

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	got, err := agent.WaitForRequest(ctx, func(r RecordedRequest) bool {
		return r.Packet.RequestID == 501
	})
	if err != nil || got.Seq != 1 || !got.Authenticated {
		t.Fatalf("WaitForRequest existing = (%+v, %v)", got, err)
	}

	// ResetRequests clears snapshot while keeping Seq monotonic.
	agent.ResetRequests()
	if len(agent.Requests()) != 0 {
		t.Fatalf("Requests after Reset = %d, want 0", len(agent.Requests()))
	}

	// WaitForRequest blocks until arrival.
	done := make(chan RecordedRequest, 1)
	errCh := make(chan error, 1)
	go func() {
		req, err := agent.WaitForRequest(ctx, func(r RecordedRequest) bool {
			return r.Packet.RequestID == 502
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- req
	}()

	_ = roundTripPacket(t, conn, Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUGetRequest,
		RequestID: 502,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
	})

	select {
	case req := <-done:
		if req.Seq != 2 {
			t.Fatalf("Seq after Reset = %d, want 2", req.Seq)
		}
	case err := <-errCh:
		t.Fatalf("WaitForRequest async failed: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("WaitForRequest timed out")
	}

	// Closing agent wakes blocked WaitForRequest with ErrClosed.
	closeErrCh := make(chan error, 1)
	go func() {
		_, err := agent.WaitForRequest(t.Context(), func(RecordedRequest) bool { return false })
		closeErrCh <- err
	}()
	time.Sleep(10 * time.Millisecond)
	agent.Close()
	if err := <-closeErrCh; !errors.Is(err, ErrClosed) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WaitForRequest on Close = %v, want ErrClosed and net.ErrClosed", err)
	}
}

func TestAgentOnPacketPanicReported(t *testing.T) {
	spy := &spyTB{TB: t}
	agent := NewAgent(spy)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("x"))
	agent.SetOnPacket(func(*Exchange) {
		panic("boom")
	})

	conn := dialUDP(t, agent.Addr)
	wire, _ := (Packet{
		Version:   Version2c,
		Community: "public",
		PDUType:   PDUGetRequest,
		RequestID: 1,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
	}).MarshalBinary()
	expectNoReply(t, conn, wire)
	agent.Close()

	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.errors) != 1 {
		t.Fatalf("expected 1 reported panic error, got %v", spy.errors)
	}
}

func TestAgentConcurrentClients(t *testing.T) {
	agent := NewAgent(t)
	agent.Set("1.3.6.1.2.1.1.1.0", OctetString("concurrent"))
	u := V3User{
		Name:         "worker",
		AuthProtocol: AuthSHA256,
		AuthPass:     "workerauth12",
		PrivProtocol: PrivAES128,
		PrivPass:     "workerpriv12",
	}
	agent.SetUser(u)

	engID := agent.EngineID()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := net.DialTimeout("udp", agent.Addr, time.Second)
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Errorf("SetDeadline: %v", err)
				return
			}
			for j := range 5 {
				var wire []byte
				var err error
				if id%2 == 0 {
					wire, err = (Packet{
						Version:   Version2c,
						Community: "public",
						PDUType:   PDUGetRequest,
						RequestID: int32(id*100 + j),
						VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
					}).MarshalBinary()
				} else {
					wire, err = encodeV3Message(Packet{
						Version:   Version3,
						PDUType:   PDUGetRequest,
						RequestID: int32(id*100 + j),
						VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
						V3: &V3Header{
							MsgID:       int32(id*100 + j),
							Flags:       v3FlagAuth | v3FlagPriv | v3FlagReportable,
							EngineID:    engID,
							EngineBoots: 1,
							EngineTime:  0,
							UserName:    u.Name,
						},
					}, &u)
				}
				if err != nil {
					t.Errorf("encode: %v", err)
					return
				}
				if _, err := conn.Write(wire); err != nil {
					t.Errorf("write: %v", err)
					return
				}
				buf := make([]byte, readBufferSize)
				n, err := conn.Read(buf)
				if err != nil {
					t.Errorf("read: %v", err)
					return
				}
				var resp Packet
				if id%2 == 0 {
					resp, err = ParsePacket(buf[:n])
				} else {
					resp, err = decodeV3Message(buf[:n], func(name string, _ []byte) (V3User, bool) {
						return u, name == u.Name
					})
				}
				if err != nil {
					t.Errorf("decode: %v", err)
					return
				}
				if resp.ErrorStatus != ErrNoError || resp.VarBinds[0].Value.String() != "concurrent" {
					t.Errorf("unexpected resp: %+v", resp)
					return
				}
			}
		}(i)
	}
	wg.Wait()

	if got := len(agent.Requests()); got != 40 {
		t.Fatalf("recorded requests = %d, want 40", got)
	}
}

type scriptedPacketConn struct {
	net.PacketConn
	closeDelay time.Duration
	readErr    error
	shortWrite bool
	writeErr   error
}

func (c *scriptedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.readErr != nil {
		return 0, nil, c.readErr
	}
	return c.PacketConn.ReadFrom(p)
}

func (c *scriptedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.shortWrite && len(p) > 1 {
		return 1, nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *scriptedPacketConn) Close() error {
	if c.closeDelay > 0 {
		time.Sleep(c.closeDelay)
	}
	return c.PacketConn.Close()
}

func TestAgentV3OperationsEngineIDAndTransportErrors(t *testing.T) {
	customEngine := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0xca, 0xfe}
	unstarted := NewUnstartedAgent(t)
	unstarted.SetEngineID(customEngine)
	unstarted.SetCommunity("shared-rw")
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("SetEngineID(nil) did not panic")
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
		srvConn, cliConn := wiretest.NewPacketPair(16301, 16302)
		defer cliConn.Close()
		delayed := &scriptedPacketConn{PacketConn: srvConn, closeDelay: 50 * time.Millisecond}
		zeroAgent := &Agent{Conn: delayed}
		zeroAgent.Start()
		if !bytes.Equal(zeroAgent.EngineID(), defaultAgentEngineID) {
			t.Fatalf("zeroAgent EngineID = %x, want %x", zeroAgent.EngineID(), defaultAgentEngineID)
		}

		start := time.Now()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			zeroAgent.Close()
		}()
		synctest.Wait()
		zeroAgent.Close()
		if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
			t.Fatalf("concurrent Agent.Close returned early after %v, want >= 50ms", elapsed)
		}
		wg.Wait()
	})

	agent := NewAgent(t)
	agent.SetEngineID(customEngine)
	agent.Set("1.3.6.1.4.1.50.1", OctetString(strings.Repeat("A", 110)))
	agent.Set("1.3.6.1.4.1.50.2", OctetString(strings.Repeat("B", 110)))
	agent.Set("1.3.6.1.4.1.50.3", OctetString(strings.Repeat("C", 110)))
	agent.SetReadOnly("1.3.6.1.4.1.50.9", Integer(9))

	noAuthU := V3User{Name: "plain"}
	authOnlyU := V3User{Name: "authonly", AuthProtocol: AuthSHA1, AuthPass: "authonly1234"}
	privU := V3User{
		Name:         "privu",
		AuthProtocol: AuthSHA256,
		AuthPass:     "privuauth123",
		PrivProtocol: PrivAES128,
		PrivPass:     "privupriv123",
	}
	agent.SetUser(noAuthU)
	agent.SetUser(authOnlyU)
	agent.SetUser(privU)

	conn := dialUDP(t, agent.Addr)
	lookup := func(u V3User) v3UserLookup {
		return func(name string, _ []byte) (V3User, bool) { return u, name == u.Name }
	}

	wrongEngResp := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: 1,
		V3:        &V3Header{MsgID: 1, Flags: v3FlagReportable, EngineID: []byte{0x80, 0x00, 0x99}, UserName: privU.Name},
	}, nil, nil)
	if wrongEngResp.PDUType != PDUReport || !wrongEngResp.VarBinds[0].OID.Equal(oidUsmStatsUnknownEngineIDs) {
		t.Fatalf("wrong EngineID Report = %+v", wrongEngResp)
	}
	reqs := agent.Requests()
	if reqs[len(reqs)-1].IsDiscovery {
		t.Fatal("non-empty wrong EngineID must record IsDiscovery=false")
	}

	privNoAuthWire, _, _, err := marshalV3Envelope(&V3Header{
		MsgID:    2,
		Flags:    v3FlagPriv | v3FlagReportable,
		EngineID: customEngine,
		UserName: privU.Name,
	}, appendBEROctetString(nil, berTagOctetString, []byte{1, 2, 3, 4}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(privNoAuthWire); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, readBufferSize)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	pnaRep, err := ParsePacket(buf[:n])
	if err != nil || pnaRep.PDUType != PDUReport || !pnaRep.VarBinds[0].OID.Equal(oidUsmStatsUnsupportedSecLevels) {
		t.Fatalf("priv-without-auth Report = (%+v, %v)", pnaRep, err)
	}

	fakeAuthForPlain := V3User{Name: noAuthU.Name, AuthProtocol: AuthSHA1, AuthPass: " temporary123"}
	rep := roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUGetRequest, RequestID: 3,
		V3: &V3Header{MsgID: 3, Flags: v3FlagAuth | v3FlagReportable, EngineID: customEngine, EngineBoots: 1, UserName: noAuthU.Name},
	}, &fakeAuthForPlain, nil)
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsUnsupportedSecLevels) {
		t.Fatalf("auth-for-noAuth Report = %+v", rep)
	}

	fakePrivForAuthOnly := V3User{
		Name: authOnlyU.Name, AuthProtocol: AuthSHA1, AuthPass: authOnlyU.AuthPass,
		PrivProtocol: PrivAES128, PrivPass: "temporary123",
	}
	rep = roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUGetRequest, RequestID: 4,
		V3: &V3Header{MsgID: 4, Flags: v3FlagAuth | v3FlagPriv | v3FlagReportable, EngineID: customEngine, EngineBoots: 1, UserName: authOnlyU.Name},
	}, &fakePrivForAuthOnly, nil)
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsUnsupportedSecLevels) {
		t.Fatalf("priv-for-authOnly Report = %+v", rep)
	}

	rep = roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUGetRequest, RequestID: 5,
		V3: &V3Header{MsgID: 5, Flags: v3FlagReportable, EngineID: customEngine, EngineBoots: 1, UserName: authOnlyU.Name},
	}, nil, nil)
	if rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(oidUsmStatsUnsupportedSecLevels) {
		t.Fatalf("noAuth-for-authOnly Report = %+v", rep)
	}

	customCtxEng := []byte{0x80, 0x00, 0x77, 0x77}
	gnResp := roundTripV3(t, conn, Packet{
		Version:   Version3,
		PDUType:   PDUGetNextRequest,
		RequestID: 10,
		VarBinds:  []VarBind{{OID: MustParseOID("1.3.6.1.4.1.50"), Value: Null()}},
		V3: &V3Header{
			MsgID: 10, Flags: v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: privU.Name,
			ContextEngineID: customCtxEng, ContextName: "subctx",
		},
	}, &privU, lookup(privU))
	if gnResp.PDUType != PDUGetResponse || gnResp.VarBinds[0].OID.String() != "1.3.6.1.4.1.50.1" {
		t.Fatalf("v3 GetNext = %+v", gnResp)
	}
	if !bytes.Equal(gnResp.V3.ContextEngineID, customCtxEng) || gnResp.V3.ContextName != "subctx" {
		t.Fatalf("v3 ContextEngineID/Name = (%x, %q)", gnResp.V3.ContextEngineID, gnResp.V3.ContextName)
	}

	gbSmall := roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUGetBulkRequest, RequestID: 11, MaxRepetitions: 4,
		VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.4.1.50"), Value: Null()}},
		V3: &V3Header{
			MsgID: 11, MaxSize: 484, Flags: v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: privU.Name,
		},
	}, &privU, lookup(privU))
	if len(gbSmall.VarBinds) != 2 {
		t.Fatalf("v3 GetBulk MaxSize=484 len = %d, want 2", len(gbSmall.VarBinds))
	}
	gbTiny := roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUGetBulkRequest, RequestID: 12, MaxRepetitions: 4,
		VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.4.1.50"), Value: Null()}},
		V3: &V3Header{
			MsgID: 12, MaxSize: 256, Flags: v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: privU.Name,
		},
	}, &privU, lookup(privU))
	if len(gbTiny.VarBinds) != 1 {
		t.Fatalf("v3 GetBulk MaxSize=256 len = %d, want 1", len(gbTiny.VarBinds))
	}

	setOK := roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUSetRequest, RequestID: 13,
		VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.4.1.50.1"), Value: OctetString("v3-updated")}},
		V3: &V3Header{
			MsgID: 13, Flags: v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: privU.Name,
		},
	}, &privU, lookup(privU))
	if setOK.ErrorStatus != ErrNoError {
		t.Fatalf("v3 writable Set = %v", setOK.ErrorStatus)
	}
	if gotV3Set, ok := agent.Get("1.3.6.1.4.1.50.1"); !ok || gotV3Set.String() != "v3-updated" {
		t.Fatalf("Agent.Get after v3 Set = (%v, %v), want v3-updated", gotV3Set, ok)
	}
	setRO := roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUSetRequest, RequestID: 14,
		VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.4.1.50.9"), Value: Integer(99)}},
		V3: &V3Header{
			MsgID: 14, Flags: v3FlagAuth | v3FlagPriv | v3FlagReportable,
			EngineID: customEngine, EngineBoots: 1, UserName: privU.Name,
		},
	}, &privU, lookup(privU))
	if setRO.ErrorStatus != ErrNotWritable || setRO.ErrorIndex != 1 {
		t.Fatalf("v3 read-only Set = (%v, %d), want (notWritable, 1)", setRO.ErrorStatus, setRO.ErrorIndex)
	}

	for idx, pduType := range []PDUType{PDUTrapV2, PDUInformRequest, PDUReport} {
		w, err := encodeV3Message(Packet{
			Version: Version3, PDUType: pduType, RequestID: int32(30 + idx),
			V3: &V3Header{
				MsgID: int32(30 + idx), Flags: v3FlagAuth,
				EngineID: customEngine, EngineBoots: 1, UserName: authOnlyU.Name,
			},
		}, &authOnlyU)
		if err != nil {
			t.Fatal(err)
		}
		expectNoReply(t, conn, w)
	}

	agent.DeleteUser(authOnlyU.Name)
	delRep := roundTripV3(t, conn, Packet{
		Version: Version3, PDUType: PDUGetRequest, RequestID: 40,
		V3: &V3Header{MsgID: 40, Flags: v3FlagAuth | v3FlagReportable, EngineID: customEngine, EngineBoots: 1, UserName: authOnlyU.Name},
	}, &authOnlyU, nil)
	if delRep.PDUType != PDUReport || !delRep.VarBinds[0].OID.Equal(oidUsmStatsUnknownUserNames) {
		t.Fatalf("after DeleteUser Report = %+v", delRep)
	}
}

func TestAgentWaitResetAndTransportFailures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16311, 16312)
		defer cliConn.Close()
		agent := NewUnstartedAgent(t)
		agent.Conn = srvConn
		agent.Set("1.3.6.1.2.1.1.1.0", OctetString("v"))
		agent.Start()
		defer agent.Close()

		sendReq := func(id int32) {
			w, _ := (Packet{
				Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: id,
				VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
			}).MarshalBinary()
			_, _ = cliConn.Write(w)
			b := make([]byte, 1024)
			_, _ = cliConn.Read(b)
		}

		sendReq(1)
		sendReq(2)

		resCh := make(chan RecordedRequest, 1)
		go func() {
			r, err := agent.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Packet.RequestID == 99
			})
			if err == nil {
				resCh <- r
			}
		}()
		synctest.Wait()

		agent.ResetRequests()
		synctest.Wait()
		sendReq(99)
		synctest.Wait()

		select {
		case got := <-resCh:
			if got.Packet.RequestID != 99 || got.Seq != 3 {
				t.Fatalf("got %+v, want RequestID=99 Seq=3", got)
			}
		default:
			t.Fatal("WaitForRequest missed request at index 0 after ResetRequests")
		}
	})

	synctest.Test(t, func(t *testing.T) {
		spy := &spyTB{TB: t}
		srvConn, cliConn := wiretest.NewPacketPair(16321, 16322)
		defer cliConn.Close()
		sc := &scriptedPacketConn{PacketConn: srvConn, shortWrite: true}
		agent := NewUnstartedAgent(t)
		agent.t = spy
		agent.Conn = sc
		agent.Set("1.3.6.1.2.1.1.1.0", OctetString("short"))
		agent.Start()

		reqWire, _ := (Packet{
			Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 1,
			VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		}).MarshalBinary()
		_, _ = cliConn.Write(reqWire)
		if _, err := agent.WaitForRequest(t.Context(), func(r RecordedRequest) bool { return r.Seq == 1 }); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		agent.Close()

		spy.mu.Lock()
		sawShort := len(spy.errors) == 1 && strings.Contains(spy.errors[0], io.ErrShortWrite.Error())
		spy.mu.Unlock()
		if !sawShort {
			t.Fatalf("expected ErrShortWrite reported, got %v", spy.errors)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	prevOut := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prevOut)

	srvConn2, cliConn2 := wiretest.NewPacketPair(16331, 16332)
	defer cliConn2.Close()
	readBoom := errors.New("socket read boom")
	failAgent := NewUnstartedAgent(nil)
	failAgent.Conn = &scriptedPacketConn{PacketConn: srvConn2, readErr: readBoom}
	failAgent.Start()
	defer failAgent.Close()

	_, waitErr := failAgent.WaitForRequest(ctx, func(RecordedRequest) bool { return true })
	if !errors.Is(waitErr, readBoom) {
		t.Fatalf("WaitForRequest on ReadFrom failure = %v, want %v", waitErr, readBoom)
	}
}

type snmpSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *snmpSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *snmpSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestAgentStandaloneOnPacketPanicAndGoexit(t *testing.T) {
	origOut := log.Writer()
	var logBuf snmpSyncBuf
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16360, 16361)
		defer cliConn.Close()

		agent := NewUnstartedAgent(nil)
		agent.Conn = srvConn
		agent.Set("1.3.6.1.2.1.1.1.0", OctetString("healthy"))
		agent.SetOnPacket(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				panic("standalone-agent-panic")
			case 2:
				runtime.Goexit()
			}
		})
		agent.Start()

		reqWire, _ := (Packet{
			Version: Version2c, Community: "public", PDUType: PDUGetRequest, RequestID: 1,
			VarBinds: []VarBind{{OID: MustParseOID("1.3.6.1.2.1.1.1.0"), Value: Null()}},
		}).MarshalBinary()
		for range 3 {
			if _, err := cliConn.Write(reqWire); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		buf := make([]byte, readBufferSize)
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("read seq 3: %v", err)
		}
		resp, err := ParsePacket(buf[:n])
		if err != nil || len(resp.VarBinds) != 1 || resp.VarBinds[0].Value.String() != "healthy" {
			t.Fatalf("seq 3 reply = (%+v, %v)", resp, err)
		}
		agent.Close()
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnPacket: standalone-agent-panic") || !strings.Contains(logged, "OnPacket exited via runtime.Goexit") {
		t.Fatalf("missing standalone Agent panic/Goexit logs: %q", logged)
	}
}

func TestAgentV3GetBulkRespectsSmallMaxSize(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("n", 32) // RFC 3411 allows 32-byte engine IDs, user names, and context names.
	for _, tc := range []struct {
		name        string
		user        V3User
		engineID    []byte
		contextName string
		flags       byte
		maxSizes    []int32
	}{
		// 484 is the smallest msgMaxSize RFC 3412 §6 allows.
		{
			name: "noAuthNoPriv", user: V3User{Name: "bulk"}, engineID: []byte{0x80, 0, 0, 1, 5},
			maxSizes: []int32{240, 256, 484, 511, 512, 1400},
		},
		{
			name:     "authPriv AES long names",
			user:     V3User{Name: long, AuthProtocol: AuthSHA512, AuthPass: "authpass123", PrivProtocol: PrivAES256, PrivPass: "privpass123"},
			engineID: []byte(long), contextName: long, flags: v3FlagAuth | v3FlagPriv,
			maxSizes: []int32{484, 511, 512, 1400},
		},
		{
			name:     "authPriv DES long names",
			user:     V3User{Name: long, AuthProtocol: AuthSHA512, AuthPass: "authpass123", PrivProtocol: PrivDES, PrivPass: "privpass123"},
			engineID: []byte(long), contextName: long, flags: v3FlagAuth | v3FlagPriv,
			maxSizes: []int32{484, 485, 486, 487, 488, 489, 490, 491, 512, 1400},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			agent := NewUnstartedAgent(t)
			agent.SetEngineID(tc.engineID)
			agent.SetUser(tc.user)
			for i := uint32(1); i <= 200; i++ {
				agent.SetOID(OID{1, 3, 6, 1, 4, 1, 50, i}, Integer(int32(i)))
				agent.SetOID(OID{1, 3, 6, 1, 4, 1, 60, i}, OctetString(strings.Repeat("Z", 110)))
			}
			agent.Start()
			conn, err := net.Dial("udp", agent.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			usm := newUSMProcessorWithSeed(1)
			lookup := func(string, []byte) (V3User, bool) { return tc.user, true }
			for i, maxSize := range slices.Concat(tc.maxSizes, tc.maxSizes) {
				column := uint32(50) // small rows
				if i >= len(tc.maxSizes) {
					column = 60 // rows of about 126 bytes
				}
				raw, err := usm.encodeV3Message(Packet{
					Version: Version3, PDUType: PDUGetBulkRequest, RequestID: int32(i + 1), MaxRepetitions: 200,
					VarBinds: []VarBind{{OID: OID{1, 3, 6, 1, 4, 1, column}, Value: Null()}},
					V3: &V3Header{
						MsgID: int32(i + 1), MaxSize: maxSize, Flags: tc.flags | v3FlagReportable, SecurityModel: v3SecurityUSM,
						EngineID: tc.engineID, EngineBoots: 1, UserName: tc.user.Name, ContextName: tc.contextName,
					},
				}, &tc.user)
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(raw); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 65535)
				n, err := conn.Read(buf)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := usm.decodeV3Message(buf[:n], lookup)
				if err != nil || resp.PDUType != PDUGetResponse || len(resp.VarBinds) == 0 {
					t.Fatalf("column %d MaxSize=%d response = (%+v, %v)", column, maxSize, resp, err)
				}
				if n > int(maxSize) {
					t.Errorf("column %d MaxSize=%d response = %d bytes, want at most %d", column, maxSize, n, maxSize)
				}
			}
		})
	}
}

func TestAgentSetRejectsNull(t *testing.T) {
	const oid, readOnlyOID = "1.3.6.1.4.1.8072.1.0", "1.3.6.1.4.1.8072.2.0"
	agent := NewAgent(t)
	agent.Set(oid, Integer(1))
	agent.SetReadOnly(readOnlyOID, Integer(2))
	conn := dialUDP(t, agent.Addr)
	for _, tc := range []struct {
		version Version
		oid     string
		want    ErrorStatus
	}{
		{Version1, oid, ErrBadValue},
		{Version2c, oid, ErrWrongType},
		{Version1, readOnlyOID, ErrReadOnly},
		{Version2c, readOnlyOID, ErrNotWritable},
	} {
		resp := roundTripPacket(t, conn, Packet{
			Version: tc.version, Community: "private", PDUType: PDUSetRequest, RequestID: 1,
			VarBinds: []VarBind{{OID: MustParseOID(tc.oid), Value: Null()}},
		})
		if resp.ErrorStatus != tc.want || resp.ErrorIndex != 1 {
			t.Errorf("%v SET of %s to Null = (%v, %d), want (%v, 1)", tc.version, tc.oid, resp.ErrorStatus, resp.ErrorIndex, tc.want)
		}
	}
	if v, _ := agent.Get(oid); !v.Equal(Integer(1)) {
		t.Errorf("value = %v (%v), want 1", v, v.Type())
	}
}

// The package documentation lists these deviations from RFC 3412.
func TestAgentV3AcceptsLenientHeaders(t *testing.T) {
	agent := NewAgent(t)
	agent.SetUser(V3User{Name: "u"})
	conn := dialUDP(t, agent.Addr)
	ask := func(h V3Header) Packet {
		t.Helper()
		h.EngineID, h.UserName, h.Flags = agent.EngineID(), "u", h.Flags|v3FlagReportable
		return roundTripPacket(t, conn, Packet{Version: Version3, PDUType: PDUGetRequest, RequestID: 1, V3: &h})
	}
	for _, h := range []V3Header{
		{ContextEngineID: []byte{0x80, 9, 9, 9, 9}, ContextName: "unknown"},
		{MsgID: -1},
		{MaxSize: 1},
		{MaxSize: -1},
	} {
		if resp := ask(h); resp.PDUType != PDUGetResponse || resp.ErrorStatus != ErrNoError {
			t.Errorf("header %+v: response = %+v, want noError", h, resp)
		}
	}
	if resp := ask(V3Header{Flags: v3FlagPriv}); resp.PDUType != PDUReport {
		t.Errorf("privacy without authentication: response = %+v, want a Report", resp)
	}
}
