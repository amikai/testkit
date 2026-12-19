package dnstest

import (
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
		zoneCount
	)

	networks := []string{"udp", "tcp", "tls"}
	qtypes := []Type{TypeA, TypeAAAA, TypeCNAME, TypeTXT, TypeANY}
	limits := []int{0, 40}

	tested := 0
	for _, netName := range networks {
		for zk := zoneKind(0); zk < zoneCount; zk++ {
			for _, qt := range qtypes {
				for _, lim := range limits {
					tested++
					core := newServerCore()
					core.udpLimit = lim
					switch zk {
					case zoneHasA:
						core.addRecord(RecordA("host.example.com", "192.0.2.1", 60))
					case zoneHasCNAME:
						core.addRecord(RecordCNAME("host.example.com", "target.example.com", 60))
						core.addRecord(RecordA("target.example.com", "192.0.2.2", 60))
					}

					qWire, err := MarshalMessage(Message{
						Header:    Header{ID: 0x0042, Opcode: OpcodeQuery, RecursionDesired: true},
						Questions: []Question{{Name: "host.example.com.", Type: qt, Class: ClassIN}},
					})
					if err != nil {
						t.Fatal(err)
					}

					res := core.step(now, coreQuery{Wire: qWire, Network: netName})
					if res.Drop {
						t.Fatalf("net=%s zk=%d qt=%d lim=%d unexpectedly dropped", netName, zk, qt, lim)
					}
					parsed, err := ParseMessage(res.Wire)
					if err != nil {
						t.Fatalf("ParseMessage reply failed: %v", err)
					}

					// Invariant 1: Response bit set and ID echoed.
					if !parsed.Header.Response || parsed.Header.ID != 0x0042 {
						t.Fatalf("header mismatch: %+v", parsed.Header)
					}
					// Invariant 2: TCP/TLS never truncated by udpLimit.
					if netName != "udp" && parsed.Header.Truncated {
						t.Fatalf("net=%s unexpectedly truncated", netName)
					}
					// Invariant 3: Exact RCode expectations.
					wantRCode := RCodeNoError
					if zk == zoneEmpty {
						wantRCode = RCodeNXDomain
					}
					if parsed.Header.RCode != wantRCode {
						t.Fatalf("net=%s zk=%d qt=%d rcode=%d, want %d", netName, zk, qt, parsed.Header.RCode, wantRCode)
					}
				}
			}
		}
	}

	if tested != len(networks)*int(zoneCount)*len(qtypes)*len(limits) {
		t.Fatalf("tested %d entries", tested)
	}
}

func FuzzParseMessage(f *testing.F) {
	qWire, _ := MarshalMessage(Message{
		Header:      Header{ID: 1, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions:   []Question{{Name: "example.com.", Type: TypeA, Class: ClassIN}},
		Additionals: []Record{makeOPTRecord(1232)},
	})
	f.Add(qWire)
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, wire []byte) {
		msg, err := ParseMessage(wire)
		if err != nil {
			return
		}
		re, err := MarshalMessage(msg)
		if err != nil {
			return
		}
		if _, err := ParseMessage(re); err != nil {
			t.Fatalf("roundtrip ParseMessage failed: %v", err)
		}
	})
}

func FuzzServerCoreStep(f *testing.F) {
	qWire, _ := MarshalMessage(Message{
		Header:    Header{ID: 7, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions: []Question{{Name: "svc.example.com.", Type: TypeA, Class: ClassIN}},
	})
	f.Add(qWire, uint8(0))
	f.Add(qWire, uint8(1))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1}, uint8(0))

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, wire []byte, netSel uint8) {
		core := newServerCore()
		core.addRecord(RecordA("svc.example.com", "192.0.2.9", 60))
		core.addRecord(RecordTXT("svc.example.com", 60, "hello"))

		network := "udp"
		if netSel&1 != 0 {
			network = "tcp"
		}
		res := core.step(now, coreQuery{Wire: wire, Network: network})
		if !res.Drop && len(res.Wire) > 0 {
			if _, err := ParseMessage(res.Wire); err != nil {
				t.Fatalf("server produced unparseable DNS reply: %v", err)
			}
		}
	})
}
