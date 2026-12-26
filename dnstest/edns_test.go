package dnstest

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestExtendedRCodeReachesClient(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	wire, err := (Message{
		Header:      Header{ID: 1, Opcode: OpcodeQuery},
		Questions:   []Question{{Name: "a.test.", Type: TypeA, Class: ClassIN}},
		Additionals: []Record{makeOPTRecord(1232)},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, rc := range []RCode{15, 16, 23, 255} {
		core := newServerCore()
		core.onQuery = func(ex *Exchange) { ex.SetRCode(rc) }
		reply := core.step(now, coreQuery{Wire: wire, Network: "udp"})
		resp, err := ParseMessage(reply.Wire)
		if err != nil {
			t.Fatalf("RCode %d: %v", rc, err)
		}
		if resp.Header.RCode != rc || core.queries[0].ResponseRCode != rc {
			t.Errorf("SetRCode(%d): client sees %d, recorded %d", rc, resp.Header.RCode, core.queries[0].ResponseRCode)
		}
	}
}

func TestExtendedRCodeCodec(t *testing.T) {
	t.Parallel()

	if _, err := (Message{Header: Header{RCode: 16}}).MarshalBinary(); err == nil {
		t.Error("RCode 16 without an OPT record was encoded")
	}

	// Marshaling sets only the extended RCODE byte and leaves the caller's record alone.
	msg := Message{Header: Header{RCode: 0x17}, Additionals: []Record{{Name: ".", Type: TypeOPT, Class: 1232, TTL: 0x8000}}}
	wire, err := msg.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if msg.Additionals[0].TTL != 0x8000 {
		t.Errorf("MarshalBinary changed the caller's OPT TTL to %#x", msg.Additionals[0].TTL)
	}
	got, err := ParseMessage(wire)
	if err != nil || got.Header.RCode != 0x17 || got.Additionals[0].TTL != 0x01008000 {
		t.Errorf("round trip = RCode %d, OPT TTL %#x, err %v", got.Header.RCode, got.Additionals[0].TTL, err)
	}

	// A 12-bit code that does not fit RCode survives in the OPT record.
	msg = Message{Header: Header{RCode: 3}, Additionals: []Record{{Name: ".", Type: TypeOPT, Class: 1232, TTL: 0xFF000000}}}
	if wire, err = msg.MarshalBinary(); err != nil {
		t.Fatal(err)
	}
	got, err = ParseMessage(wire)
	if err != nil || got.Header.RCode != 3 || got.Additionals[0].TTL != 0xFF000000 {
		t.Errorf("RCODE 4083 = RCode %d, OPT TTL %#x, err %v", got.Header.RCode, got.Additionals[0].TTL, err)
	}
}

func TestExtendedRCodeWithoutEDNSIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recordingDNSTB{TB: t}
		srvUDP, cliUDP := wiretest.NewPacketPair(53060, 53061)
		defer cliUDP.Close()
		srv := NewUnstartedServer(t)
		srv.t = rec
		srv.PacketConn = srvUDP
		srv.SetOnQuery(func(ex *Exchange) { ex.SetRCode(16) })
		srv.Start()
		defer srv.Close()

		if _, err := cliUDP.WriteTo(orderQueryWire(t, 1), srvUDP.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "OPT record") {
			t.Fatalf("reported errors = %q, want one about the missing OPT record", rec.errors)
		}
	})
}

func TestUnsupportedEDNSVersionGetsBadVers(t *testing.T) {
	t.Parallel()

	const badVers = 16
	core := newServerCore()
	core.addRecord(RecordA("a.test", "192.0.2.1", 60))
	var asked Question
	core.onQuery = func(ex *Exchange) { asked = ex.Question }

	question := Question{Name: "a.test.", Type: TypeA, Class: ClassIN}
	wire, err := (Message{
		Header:      Header{ID: 1, Opcode: OpcodeQuery},
		Questions:   []Question{question},
		Additionals: []Record{{Name: ".", Type: TypeOPT, Class: 1232, TTL: 1 << 16}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reply := core.step(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), coreQuery{Wire: wire, Network: "udp"})
	resp, err := ParseMessage(reply.Wire)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.RCode != badVers || len(resp.Answers) != 0 || core.queries[0].ResponseRCode != badVers {
		t.Fatalf("EDNS version 1: RCode %d with %d answers, recorded %d, want BADVERS", resp.Header.RCode, len(resp.Answers), core.queries[0].ResponseRCode)
	}
	if !resp.EDNS || uint8(resp.Additionals[0].TTL>>16) != 0 {
		t.Fatalf("BADVERS reply OPT = %+v, want version 0", resp.Additionals)
	}
	if asked != question {
		t.Fatalf("hook saw question %+v, want %+v", asked, question)
	}
}
