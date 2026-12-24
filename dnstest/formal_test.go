package dnstest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFormalDNSLookupAndTruncationMatrix(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	type zoneKind uint8
	const (
		zoneEmpty zoneKind = iota
		zoneHasA
		zoneHasCNAME
		zoneDanglingCNAME
		zoneCNAMELoop
		zoneChaosTXT
		zoneCount
	)

	networks := []string{"udp", "tcp", "tls"}
	qtypes := []Type{TypeA, TypeAAAA, TypeCNAME, TypeTXT, TypeANY}
	qclasses := []Class{ClassIN, ClassCH, ClassANY}
	limits := []int{0, 36}
	ednsModes := []bool{false, true}

	tested := 0
	for _, netName := range networks {
		for zk := zoneKind(0); zk < zoneCount; zk++ {
			for _, qt := range qtypes {
				for _, qc := range qclasses {
					for _, lim := range limits {
						for _, edns := range ednsModes {
							tested++
							core := newServerCore()
							core.udpLimit = lim
							switch zk {
							case zoneHasA:
								core.addRecord(RecordA("host.example.com", "192.0.2.1", 60))
							case zoneHasCNAME:
								core.addRecord(RecordCNAME("host.example.com", "target.example.com", 60))
								core.addRecord(RecordA("target.example.com", "192.0.2.2", 60))
							case zoneDanglingCNAME:
								core.addRecord(RecordCNAME("host.example.com", "missing.example.com", 60))
							case zoneCNAMELoop:
								core.addRecord(RecordCNAME("host.example.com", "peer.example.com", 60))
								core.addRecord(RecordCNAME("peer.example.com", "host.example.com", 60))
							case zoneChaosTXT:
								r := RecordTXT("host.example.com", 30, "dnstest-chaos-version")
								r.Class = ClassCH
								core.addRecord(r)
							}

							qMsg := Message{
								Header:    Header{ID: 0x0042, Opcode: OpcodeQuery, RecursionDesired: true},
								Questions: []Question{{Name: "host.example.com.", Type: qt, Class: qc}},
							}
							if edns {
								qMsg.Additionals = []Record{makeOPTRecord(1232)}
							}
							qWire, err := qMsg.MarshalBinary()
							if err != nil {
								t.Fatal(err)
							}

							res := core.step(now, coreQuery{Wire: qWire, Network: netName})
							if res.Drop {
								t.Fatalf("net=%s zk=%d qt=%d qc=%d lim=%d edns=%v unexpectedly dropped",
									netName, zk, qt, qc, lim, edns)
							}
							parsed, err := ParseMessage(res.Wire)
							if err != nil {
								t.Fatalf("ParseMessage reply failed: %v", err)
							}

							if !parsed.Header.Response || parsed.Header.ID != 0x0042 || !parsed.Header.Authoritative {
								t.Fatalf("header mismatch: %+v", parsed.Header)
							}
							if parsed.EDNS != edns {
								t.Fatalf("EDNS echo = %v, want %v", parsed.EDNS, edns)
							}
							if netName != "udp" && parsed.Header.Truncated {
								t.Fatalf("net=%s unexpectedly truncated", netName)
							}
							if parsed.Header.Truncated {
								if len(parsed.Answers) != 0 || len(parsed.Authorities) != 0 {
									t.Fatalf("truncated reply retained answers/authorities: %+v", parsed)
								}
							}

							wantRCode := RCodeNoError
							if zk == zoneEmpty {
								wantRCode = RCodeNXDomain
							}
							if parsed.Header.RCode != wantRCode {
								t.Fatalf("net=%s zk=%d qt=%d qc=%d rcode=%d, want %d",
									netName, zk, qt, qc, parsed.Header.RCode, wantRCode)
							}
						}
					}
				}
			}
		}
	}

	wantTotal := len(networks) * int(zoneCount) * len(qtypes) * len(qclasses) * len(limits) * len(ednsModes)
	if tested != wantTotal {
		t.Fatalf("tested %d entries, want %d", tested, wantTotal)
	}
}

func TestFormalDNSProtocolDecisionTable(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	validQuery, err := (Message{
		Header:    Header{ID: 0x1111, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions: []Question{{Name: "a.example.com.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	responseBitPacket, err := (Message{
		Header:    Header{ID: 0x2222, Response: true, Opcode: OpcodeQuery},
		Questions: []Question{{Name: "a.example.com.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	malformedResponseBit := make([]byte, 14)
	binary.BigEndian.PutUint16(malformedResponseBit[0:2], 0x3333)
	malformedResponseBit[2] = 0x80
	binary.BigEndian.PutUint16(malformedResponseBit[4:6], 5)

	malformedQuery := make([]byte, 14)
	binary.BigEndian.PutUint16(malformedQuery[0:2], 0x4444)
	binary.BigEndian.PutUint16(malformedQuery[4:6], 5)

	emptyQuestions, err := (Message{
		Header: Header{ID: 0x5555, Opcode: OpcodeQuery},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	iqueryWire, err := (Message{
		Header:    Header{ID: 0x6666, Opcode: OpcodeIQuery},
		Questions: []Question{{Name: "a.example.com.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	twoOPTWire, err := (Message{
		Header:      Header{ID: 0x7777, Opcode: OpcodeQuery},
		Questions:   []Question{{Name: "a.example.com.", Type: TypeA, Class: ClassIN}},
		Additionals: []Record{makeOPTRecord(1232), makeOPTRecord(1400)},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	nonRootOPT := makeOPTRecord(1232)
	nonRootOPT.Name = "bad.example.com."
	nonRootOPTWire, err := (Message{
		Header:      Header{ID: 0x8888, Opcode: OpcodeQuery},
		Questions:   []Question{{Name: "a.example.com.", Type: TypeA, Class: ClassIN}},
		Additionals: []Record{nonRootOPT},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		wire       []byte
		wantDrop   bool
		wantHook   bool
		wantID     uint16
		wantRCode  RCode
		wantAnsLen int
	}{
		{name: "short_under_12b", wire: []byte{1, 2, 3}, wantDrop: true},
		{name: "qr1_valid_response_dropped", wire: responseBitPacket, wantDrop: true},
		{name: "qr1_malformed_response_dropped", wire: malformedResponseBit, wantDrop: true},
		{name: "qr0_malformed_returns_formerr", wire: malformedQuery, wantID: 0x4444, wantRCode: RCodeFormErr},
		{name: "zero_questions_formerr", wire: emptyQuestions, wantHook: true, wantID: 0x5555, wantRCode: RCodeFormErr},
		{name: "iquery_notimp", wire: iqueryWire, wantHook: true, wantID: 0x6666, wantRCode: RCodeNotImp},
		{name: "duplicate_opt_formerr", wire: twoOPTWire, wantHook: true, wantID: 0x7777, wantRCode: RCodeFormErr},
		{name: "non_root_opt_formerr", wire: nonRootOPTWire, wantHook: true, wantID: 0x8888, wantRCode: RCodeFormErr},
		{name: "standard_query_noerror", wire: validQuery, wantHook: true, wantID: 0x1111, wantRCode: RCodeNoError, wantAnsLen: 1},
	}

	for _, tc := range cases {
		core := newServerCore()
		core.addRecord(RecordA("a.example.com", "192.0.2.10", 60))
		hookCalled := false
		core.onQuery = func(*Exchange) { hookCalled = true }

		res := core.step(now, coreQuery{Wire: tc.wire, Network: "udp"})
		if res.Drop != tc.wantDrop {
			t.Fatalf("%s: Drop = %v, want %v", tc.name, res.Drop, tc.wantDrop)
		}
		if hookCalled != tc.wantHook {
			t.Fatalf("%s: hookCalled = %v, want %v", tc.name, hookCalled, tc.wantHook)
		}
		if tc.wantDrop {
			if qs := core.queriesSnapshot(); len(qs) != 0 {
				t.Fatalf("%s: silently dropped packet recorded %d queries", tc.name, len(qs))
			}
			continue
		}
		resp, err := ParseMessage(res.Wire)
		if err != nil {
			t.Fatalf("%s: ParseMessage failed: %v", tc.name, err)
		}
		if !resp.Header.Response || resp.Header.ID != tc.wantID || resp.Header.RCode != tc.wantRCode {
			t.Fatalf("%s: header = %+v, want ID=%#x RCode=%d", tc.name, resp.Header, tc.wantID, tc.wantRCode)
		}
		if len(resp.Answers) != tc.wantAnsLen {
			t.Fatalf("%s: len(Answers) = %d, want %d", tc.name, len(resp.Answers), tc.wantAnsLen)
		}
	}
}

type formalZoneEntry uint8

const (
	fzNone formalZoneEntry = iota
	fzA1
	fzA2
	fzA1AndAAAA
	fzCNAMEToOther
)

type formalZoneKey struct {
	a formalZoneEntry
	b formalZoneEntry
}

func hydrateFormalZone(k formalZoneKey) serverCore {
	c := newServerCore()
	applyFormalEntry(&c, "a.test.", "b.test.", k.a)
	applyFormalEntry(&c, "b.test.", "a.test.", k.b)
	return c
}

func applyFormalEntry(c *serverCore, self, peer string, e formalZoneEntry) {
	switch e {
	case fzNone:
	case fzA1:
		c.setRecords(self, []Record{RecordA(self, "192.0.2.1", 60)})
	case fzA2:
		c.setRecords(self, []Record{RecordA(self, "192.0.2.2", 60)})
	case fzA1AndAAAA:
		c.setRecords(self, []Record{
			RecordA(self, "192.0.2.1", 60),
			RecordAAAA(self, "2001:db8::1", 60),
		})
	case fzCNAMEToOther:
		c.setRecords(self, []Record{RecordCNAME(self, peer, 60)})
	}
}

func snapshotFormalEntry(recs []Record, peer string) formalZoneEntry {
	if len(recs) == 0 {
		return fzNone
	}
	if len(recs) == 2 && recs[0].Type == TypeA && recs[1].Type == TypeAAAA {
		return fzA1AndAAAA
	}
	if len(recs) == 1 {
		switch recs[0].Type {
		case TypeA:
			if recs[0].Data[3] == 1 {
				return fzA1
			}
			return fzA2
		case TypeCNAME:
			target, _, err := decodeName(recs[0].Data, 0)
			if err == nil && target == peer {
				return fzCNAMEToOther
			}
		}
	}
	panic(fmt.Sprintf("unexpected formal zone records: %+v", recs))
}

func snapshotFormalZone(c *serverCore) formalZoneKey {
	return formalZoneKey{
		a: snapshotFormalEntry(c.records["a.test."], "b.test."),
		b: snapshotFormalEntry(c.records["b.test."], "a.test."),
	}
}

func TestFormalDNSZoneStateMachineBFS(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	visited := map[formalZoneKey]bool{{}: true}
	queue := []formalZoneKey{{}}

	transitions := 0
	for len(queue) > 0 {
		curKey := queue[0]
		queue = queue[1:]

		checkCore := hydrateFormalZone(curKey)
		if got := snapshotFormalZone(&checkCore); got != curKey {
			t.Fatalf("snapshot/hydrate bijection broken: got %+v, want %+v", got, curKey)
		}

		for _, qname := range []string{"a.test.", "b.test."} {
			for _, qt := range []Type{TypeA, TypeAAAA, TypeCNAME, TypeANY} {
				qWire, err := (Message{
					Header:    Header{ID: 0x99, Opcode: OpcodeQuery},
					Questions: []Question{{Name: qname, Type: qt, Class: ClassIN}},
				}).MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				res := checkCore.step(now, coreQuery{Wire: qWire, Network: "tcp"})
				if res.Drop {
					t.Fatalf("state %+v query (%s, %d) dropped", curKey, qname, qt)
				}
				resp, err := ParseMessage(res.Wire)
				if err != nil {
					t.Fatalf("state %+v query (%s, %d) unparseable: %v", curKey, qname, qt, err)
				}

				selfEntry := curKey.a
				peerEntry := curKey.b
				if qname == "b.test." {
					selfEntry, peerEntry = curKey.b, curKey.a
				}
				if selfEntry == fzNone {
					if resp.Header.RCode != RCodeNXDomain || len(resp.Answers) != 0 {
						t.Fatalf("state %+v empty %s got (%d, %d answers)", curKey, qname, resp.Header.RCode, len(resp.Answers))
					}
					continue
				}
				if resp.Header.RCode != RCodeNoError {
					t.Fatalf("state %+v non-empty %s got RCode %d, want NOERROR", curKey, qname, resp.Header.RCode)
				}
				if selfEntry == fzCNAMEToOther && peerEntry == fzCNAMEToOther && qt == TypeA {
					if len(resp.Answers) != 2 || resp.Answers[0].Type != TypeCNAME || resp.Answers[1].Type != TypeCNAME {
						t.Fatalf("state %+v CNAME 2-cycle answers = %+v", curKey, resp.Answers)
					}
				}
			}
		}

		for _, targetIsB := range []bool{false, true} {
			self, peer := "a.test.", "b.test."
			if targetIsB {
				self, peer = "b.test.", "a.test."
			}
			for nextEntry := fzNone; nextEntry <= fzCNAMEToOther; nextEntry++ {
				transitions++
				c := hydrateFormalZone(curKey)
				if nextEntry == fzNone {
					c.deleteRecords(strings.ToUpper(self))
				} else {
					applyFormalEntry(&c, self, peer, nextEntry)
				}
				nextKey := snapshotFormalZone(&c)
				wantKey := curKey
				if targetIsB {
					wantKey.b = nextEntry
				} else {
					wantKey.a = nextEntry
				}
				if nextKey != wantKey {
					t.Fatalf("transition from %+v got %+v, want %+v", curKey, nextKey, wantKey)
				}
				if !visited[nextKey] {
					visited[nextKey] = true
					queue = append(queue, nextKey)
				}
			}
		}
	}

	if len(visited) != 25 {
		t.Fatalf("BFS explored %d states, want 25", len(visited))
	}
	if transitions != 250 {
		t.Fatalf("BFS explored %d transitions, want 250", transitions)
	}
}

func assertMessagesEqual(t *testing.T, a, b Message) {
	t.Helper()
	if a.Header != b.Header || a.EDNS != b.EDNS || a.UDPSize != b.UDPSize {
		t.Fatalf("message envelope mismatch:\na=%+v\nb=%+v", a, b)
	}
	if !slices.Equal(a.Questions, b.Questions) {
		t.Fatalf("questions mismatch:\na=%+v\nb=%+v", a.Questions, b.Questions)
	}
	assertRecordSlicesEqual := func(sec string, ra, rb []Record) {
		if len(ra) != len(rb) {
			t.Fatalf("%s len = %d vs %d", sec, len(ra), len(rb))
		}
		for i := range ra {
			if ra[i].Name != rb[i].Name || ra[i].Type != rb[i].Type ||
				ra[i].Class != rb[i].Class || ra[i].TTL != rb[i].TTL ||
				!bytes.Equal(ra[i].Data, rb[i].Data) {
				t.Fatalf("%s[%d] mismatch:\na=%+v\nb=%+v", sec, i, ra[i], rb[i])
			}
		}
	}
	assertRecordSlicesEqual("Answers", a.Answers, b.Answers)
	assertRecordSlicesEqual("Authorities", a.Authorities, b.Authorities)
	assertRecordSlicesEqual("Additionals", a.Additionals, b.Additionals)
}

func FuzzParseMessage(f *testing.F) {
	qWire, _ := (Message{
		Header:      Header{ID: 1, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions:   []Question{{Name: "example.com.", Type: TypeA, Class: ClassIN}},
		Answers:     []Record{RecordA("example.com", "192.0.2.1", 60), RecordMX("example.com", "mail.example.com", 10, 60)},
		Authorities: []Record{RecordSOA("example.com", SOA{MName: "ns1.example.com", RName: "ops.example.com", Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minimum: 60}, 60)},
		Additionals: []Record{makeOPTRecord(1232)},
	}).MarshalBinary()
	f.Add(qWire)
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1})
	f.Add([]byte{0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, '.', 0, 0, 1, 0, 1})
	f.Add([]byte{0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, '\\', 0, 0, 1, 0, 1})
	f.Add([]byte{0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, ' ', 0, 0, 1, 0, 1})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, wire []byte) {
		msg, err := ParseMessage(wire)
		if err != nil {
			return
		}
		re, err := msg.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary failed after ParseMessage succeeded: %v (msg=%+v)", err, msg)
		}
		msg2, err := ParseMessage(re)
		if err != nil {
			t.Fatalf("roundtrip ParseMessage failed: %v", err)
		}
		assertMessagesEqual(t, msg, msg2)
		re2, err := msg2.MarshalBinary()
		if err != nil || !bytes.Equal(re, re2) {
			t.Fatalf("MarshalBinary not idempotent: err=%v\nre1=%x\nre2=%x", err, re, re2)
		}
	})
}

func FuzzServerCoreStep(f *testing.F) {
	qWire, _ := (Message{
		Header:    Header{ID: 7, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions: []Question{{Name: "svc.example.com.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
	f.Add(qWire, uint8(0))
	f.Add(qWire, uint8(1))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, '.', 0, 0, 1, 0, 1}, uint8(0))
	f.Add([]byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}, uint8(0))

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, wire []byte, netSel uint8) {
		core := newServerCore()
		core.addRecord(RecordA("svc.example.com", "192.0.2.9", 60))
		core.addRecord(RecordCNAME("alias.example.com", "svc.example.com", 60))
		core.addRecord(RecordTXT("svc.example.com", 60, "hello"))
		if netSel&2 != 0 {
			core.udpLimit = 64
		}

		network := "udp"
		if netSel&1 != 0 {
			network = "tcp"
		}
		res := core.step(now, coreQuery{Wire: wire, Network: network})
		if len(wire) < dnsHeaderSize || wire[2]&0x80 != 0 {
			if !res.Drop {
				t.Fatalf("short or QR=1 packet was not dropped (len=%d)", len(wire))
			}
			return
		}
		if !res.Drop && len(res.Wire) > 0 {
			resp, err := ParseMessage(res.Wire)
			if err != nil {
				t.Fatalf("server produced unparseable DNS reply: %v", err)
			}
			if !resp.Header.Response || resp.Header.ID != binary.BigEndian.Uint16(wire[0:2]) {
				t.Fatalf("reply header mismatch: %+v", resp.Header)
			}
		}
	})
}
