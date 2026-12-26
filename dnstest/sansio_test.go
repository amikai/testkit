package dnstest

import (
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"strconv"
	"testing"
	"time"
)

func TestSansIOCoreHasNoIOOrClockDependencies(t *testing.T) {
	t.Parallel()

	coreFiles := []string{
		"packet.go",
		"core.go",
	}

	forbiddenImports := map[string]bool{
		"crypto/rand": true,
		"net":         true,
		"net/http":    true,
		"context":     true,
		"os":          true,
		"io":          true,
		"log":         true,
		"testing":     true,
		"sync":        true,
		"github.com/amikai/testkit/internal/lock": true,
	}

	forbiddenTimeCalls := map[string]bool{
		"Now":       true,
		"Since":     true,
		"Until":     true,
		"Sleep":     true,
		"After":     true,
		"AfterFunc": true,
		"NewTimer":  true,
		"NewTicker": true,
		"Tick":      true,
	}

	fset := token.NewFileSet()
	for _, filename := range coreFiles {
		file, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", filename, err)
		}

		timeAliases := map[string]bool{}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: unquote import %s: %v", filename, imp.Path.Value, err)
			}
			if forbiddenImports[path] {
				t.Errorf("%s imports forbidden package %q", filename, path)
			}
			if path == "time" {
				if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
					timeAliases[imp.Name.Name] = true
				} else {
					timeAliases["time"] = true
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !timeAliases[id.Name] {
				return true
			}
			if forbiddenTimeCalls[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls forbidden %s.%s", filename, pos.Line, id.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestDNSWireCodecAndCompression(t *testing.T) {
	t.Parallel()

	t.Run("roundtrip_all_record_types", func(t *testing.T) {
		msg := Message{
			Header: Header{
				ID:                 0xBEEF,
				Response:           true,
				Opcode:             OpcodeQuery,
				Authoritative:      true,
				RecursionDesired:   true,
				RecursionAvailable: true,
				RCode:              RCodeNoError,
			},
			Questions: []Question{{Name: "Example.COM.", Type: TypeA, Class: ClassIN}},
			Answers: []Record{
				RecordA("example.com", "192.0.2.10", 60),
				RecordAAAA("example.com", "2001:db8::1", 60),
				RecordCNAME("www.example.com", "example.com", 60),
				RecordPTR("10.2.0.192.in-addr.arpa", "example.com", 60),
				RecordNS("example.com", "ns1.example.com", 300),
				RecordTXT("example.com", 60, "v=spf1 -all", "k=v"),
				RecordMX("example.com", "mail.example.com", 10, 60),
				RecordSRV("_https._tcp.example.com", SRV{Target: "web.example.com", Priority: 10, Weight: 20, Port: 443}, 60),
				RecordSOA("example.com", SOA{MName: "ns1.example.com", RName: "hostmaster.example.com", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}, 60),
			},
			Additionals: []Record{makeOPTRecord(1232)},
		}

		wire, err := msg.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}
		got, err := ParseMessage(wire)
		if err != nil {
			t.Fatalf("ParseMessage: %v", err)
		}
		if got.Header != msg.Header {
			t.Fatalf("Header = %+v, want %+v", got.Header, msg.Header)
		}
		if len(got.Answers) != len(msg.Answers) {
			t.Fatalf("Answers len = %d, want %d", len(got.Answers), len(msg.Answers))
		}
		if !got.EDNS || got.UDPSize != 1232 {
			t.Fatalf("EDNS = (%v, %d), want (true, 1232)", got.EDNS, got.UDPSize)
		}
	})

	t.Run("compression_pointer_and_loop_guard", func(t *testing.T) {
		// Build a valid compressed name: offset 12 = "\x03com\x00", offset 17 = "\x07example\xC0\x0C".
		wire := make([]byte, 12)
		binary.BigEndian.PutUint16(wire[0:2], 0x1234)
		binary.BigEndian.PutUint16(wire[4:6], 2) // 2 questions
		wire = append(wire, 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
		wire = append(wire, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0xC0, 12, 0, 1, 0, 1)

		msg, err := ParseMessage(wire)
		if err != nil {
			t.Fatalf("ParseMessage compressed: %v", err)
		}
		if len(msg.Questions) != 2 || msg.Questions[1].Name != "example.com." {
			t.Fatalf("compressed Q2 = %+v", msg.Questions)
		}

		// Self-referencing pointer loop at offset 12 -> 0xC0 0x0C.
		loop := make([]byte, 12)
		binary.BigEndian.PutUint16(loop[4:6], 1)
		loop = append(loop, 0xC0, 12, 0, 1, 0, 1)
		if _, err := ParseMessage(loop); !errors.Is(err, ErrPointerLoop) {
			t.Fatalf("pointer loop err = %v, want ErrPointerLoop", err)
		}
	})
}

func TestServerCoreSansIO(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	makeQuery := func(name string, qtype Type, edns bool) []byte {
		m := Message{
			Header:    Header{ID: 0x4242, Opcode: OpcodeQuery, RecursionDesired: true},
			Questions: []Question{{Name: name, Type: qtype, Class: ClassIN}},
		}
		if edns {
			m.Additionals = []Record{makeOPTRecord(1232)}
		}
		w, err := m.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}
		return w
	}

	t.Run("lookup_cname_nodata_nxdomain_and_truncation", func(t *testing.T) {
		core := newServerCore()
		core.addRecord(RecordA("target.example.com", "192.0.2.5", 60))
		core.addRecord(RecordCNAME("alias.example.com", "target.example.com", 60))
		core.addRecord(RecordCNAME("loop1.example.com", "loop2.example.com", 60))
		core.addRecord(RecordCNAME("loop2.example.com", "loop1.example.com", 60))

		// Case-insensitive CNAME chase.
		res := core.step(now, coreQuery{Wire: makeQuery("ALIAS.EXAMPLE.COM", TypeA, true), Network: "udp"})
		resp, err := ParseMessage(res.Wire)
		if err != nil {
			t.Fatalf("ParseMessage: %v", err)
		}
		if resp.Header.RCode != RCodeNoError || len(resp.Answers) != 2 || !resp.EDNS {
			t.Fatalf("CNAME chase resp = %+v", resp)
		}

		// CNAME loop terminates safely without infinite recursion.
		loopRes := core.step(now, coreQuery{Wire: makeQuery("loop1.example.com", TypeA, false), Network: "udp"})
		if loopRes.RCode != RCodeNoError {
			t.Fatalf("CNAME loop RCode = %d", loopRes.RCode)
		}

		// NODATA: name exists for A, queried for AAAA -> NOERROR + 0 answers.
		nodata := core.step(now, coreQuery{Wire: makeQuery("target.example.com", TypeAAAA, false), Network: "udp"})
		ndMsg, _ := ParseMessage(nodata.Wire)
		if ndMsg.Header.RCode != RCodeNoError || len(ndMsg.Answers) != 0 {
			t.Fatalf("NODATA resp = %+v", ndMsg)
		}

		// NXDOMAIN: missing name.
		nxd := core.step(now, coreQuery{Wire: makeQuery("missing.example.com", TypeA, false), Network: "udp"})
		if nxd.RCode != RCodeNXDomain {
			t.Fatalf("NXDOMAIN RCode = %d, want %d", nxd.RCode, RCodeNXDomain)
		}

		// UDP truncation (TC=1) vs TCP full reply.
		core.udpLimit = 40
		truncUDP := core.step(now, coreQuery{Wire: makeQuery("target.example.com", TypeA, false), Network: "udp"})
		if !truncUDP.Truncated {
			t.Fatalf("UDP with limit 40 should be truncated")
		}
		fullTCP := core.step(now, coreQuery{Wire: makeQuery("target.example.com", TypeA, false), Network: "tcp"})
		if fullTCP.Truncated {
			t.Fatalf("TCP should never be truncated by udpLimit")
		}
		fullMsg, _ := ParseMessage(fullTCP.Wire)
		if len(fullMsg.Answers) != 1 {
			t.Fatalf("TCP answers = %d, want 1", len(fullMsg.Answers))
		}

		// Delay saturation guard.
		if got := responseDelay(time.Duration(math.MaxInt64), time.Second); got != time.Duration(math.MaxInt64) {
			t.Fatalf("responseDelay overflow = %v, want MaxInt64", got)
		}
	})

	t.Run("hooks_drop_raw_and_rcode", func(t *testing.T) {
		core := newServerCore()
		core.addRecord(RecordA("a.example.com", "192.0.2.1", 60))

		core.onQuery = func(ex *Exchange) { ex.Drop() }
		if res := core.step(now, coreQuery{Wire: makeQuery("a.example.com", TypeA, false), Network: "udp"}); !res.Drop {
			t.Fatalf("Drop hook did not drop")
		}

		core.onQuery = func(ex *Exchange) { ex.SetRCode(RCodeServFail) }
		res := core.step(now, coreQuery{Wire: makeQuery("a.example.com", TypeA, false), Network: "udp"})
		if res.RCode != RCodeServFail {
			t.Fatalf("SetRCode = %d, want SERVFAIL", res.RCode)
		}

		core.onQuery = func(ex *Exchange) { ex.SendRaw([]byte{0xDE, 0xAD}) }
		raw := core.step(now, coreQuery{Wire: makeQuery("a.example.com", TypeA, false), Network: "udp"})
		if len(raw.Wire) != 2 || raw.Wire[0] != 0xDE {
			t.Fatalf("SendRaw = %x", raw.Wire)
		}

		// SendRaw with a valid DNS message updates recorded RCode and Truncated.
		refusedWire, err := (Message{
			Header: Header{ID: 0x4242, Response: true, Truncated: true, RCode: RCodeRefused},
		}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		core.onQuery = func(ex *Exchange) { ex.SendRaw(refusedWire) }
		rawValid := core.step(now, coreQuery{Wire: makeQuery("a.example.com", TypeA, false), Network: "udp"})
		if rawValid.RCode != RCodeRefused || !rawValid.Truncated {
			t.Fatalf("SendRaw valid DNS reply = (rcode=%d, trunc=%v), want (REFUSED, true)", rawValid.RCode, rawValid.Truncated)
		}
		qs := core.queriesSnapshot()
		last := qs[len(qs)-1]
		if last.ResponseRCode != RCodeRefused || !last.Truncated {
			t.Fatalf("recorded SendRaw query = (rcode=%d, trunc=%v), want (REFUSED, true)", last.ResponseRCode, last.Truncated)
		}
	})
}

func TestDNSCoreStepAllocBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc bound check in short mode")
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	core := newServerCore()
	core.addRecord(RecordA("app.example.com", "192.0.2.42", 60))

	qWire, err := (Message{
		Header:    Header{ID: 1, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions: []Question{{Name: "app.example.com.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	req := coreQuery{Wire: qWire, Network: "udp"}

	allocs := testing.AllocsPerRun(200, func() {
		core.queries = core.queries[:0]
		res := core.step(now, req)
		if res.RCode != RCodeNoError || len(res.Wire) == 0 {
			t.Fatalf("unexpected reply: %+v", res)
		}
	})
	if allocs > 30 {
		t.Fatalf("DNS core.step allocs = %.1f, want <= 30", allocs)
	}
}

func BenchmarkDNSCoreStepA(b *testing.B) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	core := newServerCore()
	core.addRecord(RecordA("app.example.com", "192.0.2.42", 60))
	qWire, _ := (Message{
		Header:    Header{ID: 1, Opcode: OpcodeQuery, RecursionDesired: true},
		Questions: []Question{{Name: "app.example.com.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
	req := coreQuery{Wire: qWire, Network: "udp"}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		core.queries = core.queries[:0]
		_ = core.step(now, req)
	}
}
