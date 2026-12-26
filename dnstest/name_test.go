package dnstest

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func stepQuery(t *testing.T, core *serverCore, q Question) Message {
	t.Helper()
	wire, err := (Message{
		Header:    Header{ID: 7, Opcode: OpcodeQuery},
		Questions: []Question{q},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reply := core.step(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), coreQuery{Wire: wire, Network: "tcp"})
	resp, err := ParseMessage(reply.Wire)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestNamesWithSpecialBytesResolve(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ stored, asked string }{
		{"My Printer._ipp._tcp.local", `my\032printer._ipp._tcp.local.`},
		{"café.local", `caf\195\169.local.`},
		{`a\.b.example`, `a\046b.example.`},
		{`\065bc.example`, "abc.example."},
		{`semi\;colon.example`, "semi;colon.example."},
	} {
		t.Run(tc.stored, func(t *testing.T) {
			t.Parallel()
			q := Question{Name: tc.asked, Type: TypeA, Class: ClassIN}

			core := newServerCore()
			core.addRecord(RecordA(tc.stored, "192.0.2.1", 60))
			core.addRecord(RecordCNAME("alias.test", tc.stored, 60))
			if resp := stepQuery(t, &core, q); resp.Header.RCode != RCodeNoError || len(resp.Answers) != 1 {
				t.Errorf("AddRecord(%q): query %q got RCode %d with %d answers", tc.stored, tc.asked, resp.Header.RCode, len(resp.Answers))
			}
			if resp := stepQuery(t, &core, Question{Name: "alias.test.", Type: TypeA, Class: ClassIN}); len(resp.Answers) != 2 {
				t.Errorf("CNAME to %q: got %d answers, want CNAME and A", tc.stored, len(resp.Answers))
			}

			core.deleteRecords(tc.asked)
			if resp := stepQuery(t, &core, q); resp.Header.RCode != RCodeNXDomain {
				t.Errorf("after deleteRecords(%q): RCode %d, want NXDOMAIN", tc.asked, resp.Header.RCode)
			}
			core.setRecords(tc.stored, []Record{RecordA(tc.stored, "192.0.2.2", 60)})
			if resp := stepQuery(t, &core, q); resp.Header.RCode != RCodeNoError || len(resp.Answers) != 1 {
				t.Errorf("SetRecords(%q): query %q got RCode %d with %d answers", tc.stored, tc.asked, resp.Header.RCode, len(resp.Answers))
			}

			parsed := stepQuery(t, &core, q).Questions[0].Name
			if got := NormalizeName(tc.stored); got != strings.ToLower(parsed) || NormalizeName(got) != got {
				t.Errorf("NormalizeName(%q) = %q, want the parsed name %q", tc.stored, got, parsed)
			}
		})
	}
}

func TestNormalizeNameKeepsUnencodableNames(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("É", 32) // 64 bytes in one label
	for in, want := range map[string]string{
		"A b..C":      "a b..c.",
		`Bad\999.x`:   `bad\999.x.`,
		long + ".Com": long + ".com.",
	} {
		if got := NormalizeName(in); got != want {
			t.Errorf("NormalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEmptyNonTerminalIsNoData(t *testing.T) {
	t.Parallel()

	core := newServerCore()
	core.addRecord(RecordA("a.b.example", "192.0.2.1", 60))
	core.addRecord(RecordA(`x\.dotted.test`, "192.0.2.2", 60))
	for name, want := range map[string]RCode{
		"b.example.":     RCodeNoError,
		"B.Example.":     RCodeNoError,
		"example.":       RCodeNoError,
		".":              RCodeNoError,
		"test.":          RCodeNoError,
		"dotted.test.":   RCodeNXDomain, // the dot in x\.dotted is part of the label
		"ample.":         RCodeNXDomain,
		"c.example.":     RCodeNXDomain,
		"z.a.b.example.": RCodeNXDomain,
	} {
		resp := stepQuery(t, &core, Question{Name: name, Type: TypeA, Class: ClassIN})
		if resp.Header.RCode != want || len(resp.Answers) != 0 {
			t.Errorf("query %q: RCode %d with %d answers, want RCode %d and none", name, resp.Header.RCode, len(resp.Answers), want)
		}
	}

	core.deleteRecords("a.b.example")
	if resp := stepQuery(t, &core, Question{Name: "b.example.", Type: TypeA, Class: ClassIN}); resp.Header.RCode != RCodeNXDomain {
		t.Errorf("after deleting the only descendant: RCode %d, want NXDOMAIN", resp.Header.RCode)
	}
}

func TestZeroTTLDefaultAndHookOverride(t *testing.T) {
	t.Parallel()

	core := newServerCore()
	core.addRecord(RecordA("a.test", "192.0.2.1", 0))
	q := Question{Name: "a.test.", Type: TypeA, Class: ClassIN}
	if got := stepQuery(t, &core, q).Answers[0].TTL; got != 60 {
		t.Errorf("stored TTL 0 was served as %d, want 60", got)
	}
	core.onQuery = func(ex *Exchange) { ex.Response.Answers[0].TTL = 0 }
	if got := stepQuery(t, &core, q).Answers[0].TTL; got != 0 {
		t.Errorf("hook TTL 0 was served as %d", got)
	}
}

func TestHandBuiltAliasModeRecordWithParams(t *testing.T) {
	t.Parallel()

	data := append(RecordHTTPS("a.test", 0, "b.test", 60).Data, 0, 3, 0, 2, 0x01, 0xBB) // port=443
	core := newServerCore()
	core.addRecord(Record{Name: "a.test", Type: TypeHTTPS, TTL: 60, Data: data})
	resp := stepQuery(t, &core, Question{Name: "a.test.", Type: TypeHTTPS, Class: ClassIN})
	if len(resp.Answers) != 1 || !bytes.Equal(resp.Answers[0].Data, data) {
		t.Errorf("answers = %+v, want RDATA %x", resp.Answers, data)
	}
}
