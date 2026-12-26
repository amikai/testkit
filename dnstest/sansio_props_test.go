package dnstest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func scrambleASCII(s string, mask uint64) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'a' && c <= 'z' && (mask>>(uint(i)%64))&1 != 0 {
			out[i] = c - ('a' - 'A')
		}
	}
	return string(out)
}

func TestDNSCoreStatefulRandomWalk(t *testing.T) {
	t.Parallel()

	names := []string{
		"api.example.com.",
		"www.example.com.",
		"web.example.com.",
		"svc.example.com.",
	}
	qtypes := []Type{TypeA, TypeAAAA, TypeCNAME, TypeTXT, TypeMX, TypeSRV, TypeANY}

	for _, seed := range []uint64{1, 2, 3, 4} {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		core := newServerCore()
		refZone := make(map[string][]Record)
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

		var (
			refSeq      int
			refGen      uint64
			refRetained int
		)

		ips4 := []string{"192.0.2.1", "192.0.2.2", "192.0.2.5", "192.0.2.9", "192.0.2.10", "192.0.2.42"}
		ips6 := []string{"2001:db8::1", "2001:db8::10"}

		makeRec := func(owner string, idx int) Record {
			switch idx % 6 {
			case 0:
				return RecordA(owner, ips4[idx%len(ips4)], 60)
			case 1:
				return RecordAAAA(owner, ips6[idx%len(ips6)], 120)
			case 2:
				target := names[(idx+1)%len(names)]
				return RecordCNAME(owner, target, 45)
			case 3:
				return RecordTXT(owner, 30, "v=test1", "k=v")
			case 4:
				return RecordMX(owner, "mail.example.com", uint16(10+(idx%5)*10), 90)
			default:
				return RecordSRV(owner, SRV{Target: "svc.example.com", Priority: 10, Weight: 20, Port: uint16(8000 + idx%100)}, 60)
			}
		}

		for stepIdx := range 200 {
			now = now.Add(time.Duration(rng.IntN(200)) * time.Millisecond)
			switch rng.IntN(6) {
			case 0:
				owner := names[rng.IntN(len(names))]
				rec := makeRec(owner, stepIdx)
				core.addRecord(rec)
				refZone[owner] = append(refZone[owner], cloneRecord(rec))

			case 1:
				owner := names[rng.IntN(len(names))]
				cnt := rng.IntN(4)
				if cnt == 0 {
					core.setRecords(owner, nil)
					delete(refZone, owner)
				} else {
					recs := make([]Record, cnt)
					for i := range cnt {
						recs[i] = makeRec(owner, stepIdx+i)
					}
					core.setRecords(owner, recs)
					refZone[owner] = cloneRecords(recs)
				}

			case 2:
				owner := names[rng.IntN(len(names))]
				core.deleteRecords(strings.ToUpper(owner))
				delete(refZone, owner)

			case 3:
				core.resetQueries()
				refGen++
				refRetained = 0

			case 4, 5:
				qname := names[rng.IntN(len(names))]
				if rng.IntN(5) == 0 {
					qname = "missing.example.com."
				}
				qt := qtypes[rng.IntN(len(qtypes))]
				netName := "udp"
				if rng.IntN(2) == 1 {
					netName = "tcp"
				}
				core.udpLimit = 0
				if rng.IntN(4) == 0 {
					core.udpLimit = 44
				}

				hookKind := rng.IntN(4)
				switch hookKind {
				case 0:
					core.onQuery = nil
				case 1:
					core.onQuery = func(ex *Exchange) { ex.Drop() }
				case 2:
					core.onQuery = func(ex *Exchange) { ex.SetRCode(RCodeServFail) }
				case 3:
					core.onQuery = func(ex *Exchange) { ex.Delay = 15 * time.Millisecond }
				}

				reqID := uint16(1000 + stepIdx)
				qWire, err := (Message{
					Header:    Header{ID: reqID, Opcode: OpcodeQuery, RecursionDesired: true},
					Questions: []Question{{Name: qname, Type: qt, Class: ClassIN}},
				}).MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}

				res := core.step(now, coreQuery{Wire: qWire, RemoteAddr: "127.0.0.1:53000", Network: netName})
				refSeq++
				refRetained++

				if hookKind == 1 {
					if !res.Drop {
						t.Fatalf("seed=%d step=%d expected Drop", seed, stepIdx)
					}
					break
				}
				if res.Drop {
					t.Fatalf("seed=%d step=%d unexpected Drop", seed, stepIdx)
				}
				resp, err := ParseMessage(res.Wire)
				if err != nil {
					t.Fatalf("seed=%d step=%d ParseMessage reply: %v", seed, stepIdx, err)
				}
				if resp.Header.ID != reqID || !resp.Header.Response {
					t.Fatalf("seed=%d step=%d header=%+v", seed, stepIdx, resp.Header)
				}
				if hookKind == 2 {
					if resp.Header.RCode != RCodeServFail || len(resp.Answers) != 0 {
						t.Fatalf("seed=%d step=%d SetRCode(SERVFAIL) got %+v", seed, stepIdx, resp)
					}
					break
				}

				_, exists := refZone[qname]
				if !exists {
					if resp.Header.RCode != RCodeNXDomain {
						t.Fatalf("seed=%d step=%d missing %s got RCode=%d, want NXDOMAIN", seed, stepIdx, qname, resp.Header.RCode)
					}
				} else if resp.Header.RCode != RCodeNoError {
					t.Fatalf("seed=%d step=%d existing %s got RCode=%d, want NOERROR", seed, stepIdx, qname, resp.Header.RCode)
				}
			}

			snap := core.queriesSnapshot()
			if len(snap) != refRetained || core.reqGen != refGen || core.seq != refSeq {
				t.Fatalf("seed=%d step=%d tracking mismatch: len=%d/%d gen=%d/%d seq=%d/%d",
					seed, stepIdx, len(snap), refRetained, core.reqGen, refGen, core.seq, refSeq)
			}
		}
	}
}

func TestDNSCoreMetamorphicCaseInsensitivityAndIsolation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("case_scrambling_invariance", func(t *testing.T) {
		aliasName := "alias.example.com."
		targetName := "target.example.com."

		cLower := newServerCore()
		cLower.addRecord(RecordCNAME(aliasName, targetName, 60))
		cLower.addRecord(RecordA(targetName, "192.0.2.10", 60))

		cMixed := newServerCore()
		cMixed.addRecord(RecordCNAME(scrambleASCII(aliasName, 0x5555), scrambleASCII(targetName, 0xAAAA), 60))
		cMixed.addRecord(RecordA(scrambleASCII(targetName, 0xFFFF), "192.0.2.10", 60))

		q1, _ := (Message{
			Header:    Header{ID: 0x10, Opcode: OpcodeQuery},
			Questions: []Question{{Name: aliasName, Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()
		q2, _ := (Message{
			Header:    Header{ID: 0x10, Opcode: OpcodeQuery},
			Questions: []Question{{Name: scrambleASCII(aliasName, 0x33CC), Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()

		r1 := cLower.step(now, coreQuery{Wire: q1, Network: "tcp"})
		r2 := cMixed.step(now, coreQuery{Wire: q2, Network: "tcp"})
		m1, err1 := ParseMessage(r1.Wire)
		m2, err2 := ParseMessage(r2.Wire)
		if err1 != nil || err2 != nil {
			t.Fatalf("ParseMessage: %v / %v", err1, err2)
		}
		if m1.Header != m2.Header || len(m1.Answers) != len(m2.Answers) || len(m1.Answers) != 2 {
			t.Fatalf("case-scrambled answers diverged:\nm1=%+v\nm2=%+v", m1, m2)
		}
		if !bytes.Equal(m1.Answers[1].Data, m2.Answers[1].Data) {
			t.Fatalf("terminal A RDATA mismatch: %x vs %x", m1.Answers[1].Data, m2.Answers[1].Data)
		}
	})

	t.Run("defensive_clone_and_hook_precedence", func(t *testing.T) {
		core := newServerCore()
		rawIP := []byte{192, 0, 2, 10}
		rec := Record{Name: "api.example.com", Data: rawIP}
		core.addRecord(rec)
		rawIP[3] = 99

		qWire, _ := (Message{
			Header:    Header{ID: 1, Opcode: OpcodeQuery},
			Questions: []Question{{Name: "api.example.com.", Type: TypeANY, Class: ClassIN}},
		}).MarshalBinary()
		res := core.step(now, coreQuery{Wire: qWire, Network: "udp"})
		parsed, err := ParseMessage(res.Wire)
		if err != nil || len(parsed.Answers) != 1 {
			t.Fatalf("lookup failed: %+v, %v", parsed, err)
		}
		if parsed.Answers[0].Class != ClassIN || parsed.Answers[0].TTL != defaultServerTTL || parsed.Answers[0].Data[3] != 10 {
			t.Fatalf("record defaults or defensive copy violated: %+v", parsed.Answers[0])
		}

		snap := core.queriesSnapshot()
		snap[0].Message.Questions[0].Name = "www.example.com."
		if core.queriesSnapshot()[0].Message.Questions[0].Name != "api.example.com." {
			t.Fatal("mutating queriesSnapshot corrupted internal state")
		}

		rawBuf := []byte{0xAA, 0xBB, 0xCC}
		core.onQuery = func(ex *Exchange) {
			ex.Drop()
			ex.SendRaw(rawBuf)
		}
		resRaw := core.step(now, coreQuery{Wire: qWire, Network: "udp"})
		rawBuf[0] = 0x00
		if resRaw.Drop || !bytes.Equal(resRaw.Wire, []byte{0xAA, 0xBB, 0xCC}) {
			t.Fatalf("SendRaw after Drop failed or aliased caller buffer: %+v", resRaw)
		}

		core.onQuery = func(ex *Exchange) {
			ex.SendRaw([]byte{1, 2, 3})
			ex.Drop()
		}
		if resDrop := core.step(now, coreQuery{Wire: qWire, Network: "udp"}); !resDrop.Drop || len(resDrop.Wire) != 0 {
			t.Fatalf("Drop after SendRaw did not win: %+v", resDrop)
		}
	})

	t.Run("exact_truncation_boundary_and_cname_hop_cap", func(t *testing.T) {
		hops := []string{
			"www.example.com",
			"alias.example.com",
			"api.example.com",
			"svc.example.com",
			"txt.example.com",
			"dot.example.com",
			"clock.example.com",
			"secure.example.com",
			"host.example.com",
			"web.example.com",
		}
		core := newServerCore()
		for i := range len(hops) - 1 {
			core.addRecord(RecordCNAME(hops[i], hops[i+1], 60))
		}
		core.addRecord(RecordA(hops[len(hops)-1], "192.0.2.99", 60))

		// 7-hop CNAME chain (hops[2] -> hops[9]) resolves 7 CNAMEs + 1 A = 8 records.
		q7, _ := (Message{
			Header:    Header{ID: 7, Opcode: OpcodeQuery},
			Questions: []Question{{Name: NormalizeName(hops[2]), Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()
		r7 := core.step(now, coreQuery{Wire: q7, Network: "tcp"})
		m7, _ := ParseMessage(r7.Wire)
		if len(m7.Answers) != 8 || m7.Answers[7].Type != TypeA {
			t.Fatalf("7-hop CNAME chain answers = %d (last=%v), want 8 ending in TypeA", len(m7.Answers), m7.Answers)
		}

		// 9-hop CNAME chain (hops[0] -> hops[9]) stops at maxCNAMEHops (8 CNAME records) cleanly.
		q9, _ := (Message{
			Header:    Header{ID: 9, Opcode: OpcodeQuery},
			Questions: []Question{{Name: NormalizeName(hops[0]), Type: TypeA, Class: ClassIN}},
		}).MarshalBinary()
		r9 := core.step(now, coreQuery{Wire: q9, Network: "tcp"})
		m9, _ := ParseMessage(r9.Wire)
		if m9.Header.RCode != RCodeNoError || len(m9.Answers) != maxCNAMEHops {
			t.Fatalf("capped CNAME chain = (rcode=%d, len=%d), want (0, %d)", m9.Header.RCode, len(m9.Answers), maxCNAMEHops)
		}

		// Exact UDP size boundary: len(full) fits, len(full)-1 truncates while preserving OPT.
		qEDNS, _ := (Message{
			Header:      Header{ID: 11, Opcode: OpcodeQuery},
			Questions:   []Question{{Name: "web.example.com.", Type: TypeA, Class: ClassIN}},
			Additionals: []Record{makeOPTRecord(1232)},
		}).MarshalBinary()
		core.udpLimit = 0
		full := core.step(now, coreQuery{Wire: qEDNS, Network: "udp"})
		if full.Truncated {
			t.Fatal("expected untruncated EDNS reply")
		}

		core.udpLimit = len(full.Wire)
		exact := core.step(now, coreQuery{Wire: qEDNS, Network: "udp"})
		if exact.Truncated || len(exact.Wire) != len(full.Wire) {
			t.Fatalf("exact udpLimit=%d truncated=%v", core.udpLimit, exact.Truncated)
		}

		core.udpLimit = len(full.Wire) - 1
		oneShort := core.step(now, coreQuery{Wire: qEDNS, Network: "udp"})
		if !oneShort.Truncated {
			t.Fatalf("udpLimit=%d (1 byte below %d) did not truncate", core.udpLimit, len(full.Wire))
		}
		truncMsg, err := ParseMessage(oneShort.Wire)
		if err != nil || !truncMsg.Header.Truncated || len(truncMsg.Answers) != 0 || !truncMsg.EDNS {
			t.Fatalf("truncated EDNS message malformed: %+v, err=%v", truncMsg, err)
		}
	})
}

func TestDNSCodecBoundaryAndPanicGuards(t *testing.T) {
	t.Parallel()

	lbl63 := strings.Repeat("a", 63)
	if _, err := encodeName(lbl63); err != nil {
		t.Fatalf("63-byte label failed: %v", err)
	}
	if _, err := encodeName(strings.Repeat("a", 64)); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("64-byte label err = %v, want ErrInvalidName", err)
	}

	name255 := strings.Join([]string{lbl63, lbl63, lbl63, strings.Repeat("b", 61)}, ".") + "."
	enc255, err := encodeName(name255)
	if err != nil || len(enc255) != 255 {
		t.Fatalf("255-byte wire name = (len=%d, err=%v), want (255, nil)", len(enc255), err)
	}
	dec255, nextOff, err := decodeName(enc255, 0)
	if err != nil || dec255 != name255 || nextOff != 255 {
		t.Fatalf("decodeName 255-byte = (%q, %d, %v)", dec255, nextOff, err)
	}

	name256 := strings.Join([]string{lbl63, lbl63, lbl63, strings.Repeat("b", 62)}, ".") + "."
	if _, err := encodeName(name256); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("256-byte wire name err = %v, want ErrInvalidName", err)
	}

	wire := make([]byte, 12)
	binary.BigEndian.PutUint16(wire[4:6], 3)
	wire = append(wire, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 0, 1, 0, 1)
	wire = append(wire, 0xC0, 12, 0, 1, 0, 1) // offset 27
	wire = append(wire, 0xC0, 27, 0, 1, 0, 1)
	msg, err := ParseMessage(wire)
	if err != nil || len(msg.Questions) != 3 || msg.Questions[2].Name != "localhost." {
		t.Fatalf("double pointer ParseMessage = (%+v, %v)", msg, err)
	}

	rawSpecial := []byte{
		0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		5, '.', '\\', ' ', 0x00, 0xff,
		9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0,
		0, 1, 0, 1,
	}
	spMsg, err := ParseMessage(rawSpecial)
	if err != nil {
		t.Fatalf("ParseMessage special bytes: %v", err)
	}
	reSpecial, err := spMsg.MarshalBinary()
	if err != nil || !bytes.Equal(reSpecial, rawSpecial) {
		t.Fatalf("special label roundtrip = (%x, %v), want %x", reSpecial, err, rawSpecial)
	}

	compRData := make([]byte, 12)
	binary.BigEndian.PutUint16(compRData[4:6], 1)
	binary.BigEndian.PutUint16(compRData[6:8], 2)
	compRData = append(compRData, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	compRData = append(compRData, 0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, 'w', 'w', 'w', 0xC0, 12)
	compRData = append(compRData, 0xC0, 12, 0, 15, 0, 1, 0, 0, 0, 60, 0, 4, 0, 10, 0xC0, 12)

	compMsg, err := ParseMessage(compRData)
	if err != nil {
		t.Fatalf("ParseMessage compressed RDATA: %v", err)
	}
	wantCNAME := RecordCNAME("example.com", "www.example.com", 60)
	wantMX := RecordMX("example.com", "example.com", 10, 60)
	if !bytes.Equal(compMsg.Answers[0].Data, wantCNAME.Data) || !bytes.Equal(compMsg.Answers[1].Data, wantMX.Data) {
		t.Fatalf("compressed RDATA did not expand to canonical uncompressed wire:\ngot0=%x want0=%x\ngot1=%x want1=%x",
			compMsg.Answers[0].Data, wantCNAME.Data, compMsg.Answers[1].Data, wantMX.Data)
	}

	if got := NormalizeName("foo\\ "); got != "foo\\032." {
		t.Fatalf("NormalizeName(escaped trailing space) = %q, want %q", got, "foo\\032.")
	}
	if enc, err := encodeName(NormalizeName("foo\\ ")); err != nil || !bytes.Equal(enc, []byte{4, 'f', 'o', 'o', ' ', 0}) {
		t.Fatalf("encodeName(NormalizeName(escaped trailing space)) = (%x, %v)", enc, err)
	}
	if got := NormalizeName("A\u212ab.EXAMPLE.com"); got != "a\\226\\132\\170b.example.com." {
		t.Fatalf("NormalizeName(non-ASCII Kelvin sign) = %q, want %q", got, "a\\226\\132\\170b.example.com.")
	}

	emptyTXT := RecordTXT("txt.example.com", 60)
	if !bytes.Equal(emptyTXT.Data, []byte{0}) {
		t.Fatalf("empty RecordTXT Data = %x, want 00", emptyTXT.Data)
	}
	maxTXT := RecordTXT("txt.example.com", 60, strings.Repeat("z", 255))
	if len(maxTXT.Data) != 256 || maxTXT.Data[0] != 255 {
		t.Fatalf("255-byte RecordTXT len = %d", len(maxTXT.Data))
	}

	expectPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", name)
			}
		}()
		fn()
	}
	expectPanic("RecordA_bad_ip", func() { RecordA("host.example.com", "not-an-ip", 60) })
	expectPanic("RecordA_ipv6", func() { RecordA("host.example.com", "2001:db8::1", 60) })
	expectPanic("RecordAAAA_ipv4", func() { RecordAAAA("host.example.com", "192.0.2.1", 60) })
	expectPanic("RecordTXT_256", func() { RecordTXT("host.example.com", 60, strings.Repeat("x", 256)) })
	expectPanic("RecordCNAME_empty_label", func() { RecordCNAME("host.example.com", string([]byte{'a', '.', '.', 'b'}), 60) })
}

func TestDNSCoreGoldenWireVector(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	core := newServerCore()
	core.addRecord(RecordCNAME("www.example.com", "web.example.com", 120))
	core.addRecord(RecordA("web.example.com", "192.0.2.42", 60))

	qWire, err := (Message{
		Header:      Header{ID: 0x1337, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions:   []Question{{Name: "www.example.com.", Type: TypeA, Class: ClassIN}},
		Additionals: []Record{makeOPTRecord(1232)},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	res := core.step(now, coreQuery{Wire: qWire, Network: "udp"})
	if res.Drop || res.RCode != RCodeNoError {
		t.Fatalf("golden step failed: %+v", res)
	}
	sum := sha256.Sum256(res.Wire)
	const wantSHA256 = "88084acc3c2b4822473d13bdf894fe0819c23b7e15ee4f5e05c4f03fee1ef3f7"
	if got := hex.EncodeToString(sum[:]); got != wantSHA256 {
		t.Fatalf("DNS golden wire SHA-256 = %s, want %s", got, wantSHA256)
	}
	res2 := core.step(now, coreQuery{Wire: qWire, Network: "udp"})
	if !bytes.Equal(res.Wire, res2.Wire) {
		t.Fatalf("golden wire not deterministic: %x vs %x", res.Wire, res2.Wire)
	}
}
