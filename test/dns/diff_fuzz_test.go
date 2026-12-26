package dns_test

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/amikai/testkit/dnstest"
)

type dnsFuzzCursor struct {
	b   []byte
	pos int
}

func (c *dnsFuzzCursor) u8() byte {
	if len(c.b) == 0 {
		return 0
	}
	v := c.b[c.pos%len(c.b)]
	c.pos++
	return v
}

func (c *dnsFuzzCursor) u16() uint16 {
	return uint16(c.u8())<<8 | uint16(c.u8())
}

func (c *dnsFuzzCursor) u32() uint32 {
	return uint32(c.u16())<<16 | uint32(c.u16())
}

var diffNamesPool = []string{
	".",
	"example.com.",
	"api.example.com.",
	"www.example.com.",
	"web.example.com.",
	"svc.example.com.",
	"txt.example.com.",
	"mail.example.com.",
	"ns1.example.com.",
	"admin.example.com.",
	"host.example.com.",
	"target.example.com.",
	"_https._tcp.example.com.",
	"10.2.0.192.in-addr.arpa.",
}

func (c *dnsFuzzCursor) pickName(nonRoot bool) string {
	idx := int(c.u8()) % len(diffNamesPool)
	if nonRoot && idx == 0 {
		idx = 1
	}
	return diffNamesPool[idx]
}

func (c *dnsFuzzCursor) safeTXT(maxLen int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=-_:/. "
	n := 1 + int(c.u8())%maxLen
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[int(c.u8())%len(alphabet)]
	}
	return string(out)
}

func (c *dnsFuzzCursor) drawRecord() dnstest.Record {
	owner := c.pickName(true)
	ttl := c.u32() & 0x7fffffff
	switch c.u8() % 12 {
	case 0:
		ip := net.IPv4(192, 0, 2, 1+(c.u8()%250)).String()
		return dnstest.RecordA(owner, ip, ttl)
	case 1:
		var a16 [16]byte
		a16[0], a16[1], a16[2], a16[3] = 0x20, 0x01, 0x0d, 0xb8
		for i := 8; i < 16; i++ {
			a16[i] = c.u8()
		}
		ip := net.IP(a16[:]).String()
		return dnstest.RecordAAAA(owner, ip, ttl)
	case 2:
		return dnstest.RecordCNAME(owner, c.pickName(false), ttl)
	case 3:
		return dnstest.RecordNS(owner, c.pickName(true), ttl)
	case 4:
		return dnstest.RecordPTR(owner, c.pickName(true), ttl)
	case 5:
		cnt := 1 + int(c.u8()%3)
		txts := make([]string, cnt)
		for i := range txts {
			txts[i] = c.safeTXT(32)
		}
		return dnstest.RecordTXT(owner, ttl, txts...)
	case 6:
		return dnstest.RecordMX(owner, c.pickName(true), c.u16(), ttl)
	case 7:
		return dnstest.RecordSRV(owner, dnstest.SRV{Target: c.pickName(false), Priority: c.u16(), Weight: c.u16(), Port: c.u16()}, ttl)
	case 8:
		tags := []string{"issue", "issuewild", "iodef"}
		flag := uint8(0)
		if c.u8()&1 != 0 {
			flag = dnstest.CAAFlagIssuerCritical
		}
		return dnstest.RecordCAA(owner, flag, tags[int(c.u8())%len(tags)], c.safeTXT(24), ttl)
	case 9:
		if c.u8()&1 == 0 {
			return dnstest.RecordSVCB(owner, 0, c.pickName(true), ttl)
		}
		return dnstest.RecordSVCB(owner, 1+uint16(c.u8()%10), c.pickName(false), ttl,
			dnstest.SvcALPN("h2"),
			dnstest.SvcPort(443+uint16(c.u8())),
		)
	case 10:
		ip := net.IPv4(192, 0, 2, 1+(c.u8()%250)).String()
		return dnstest.RecordHTTPS(owner, 1, c.pickName(false), ttl,
			dnstest.SvcMandatory(dnstest.SvcParamALPN),
			dnstest.SvcALPN("h3", "h2"),
			dnstest.SvcIPv4Hint(ip),
		)
	default:
		return dnstest.RecordSOA(
			owner,
			dnstest.SOA{
				MName:   c.pickName(true),
				RName:   c.pickName(true),
				Serial:  c.u32(),
				Refresh: c.u32() & 0x7fffffff,
				Retry:   c.u32() & 0x7fffffff,
				Expire:  c.u32() & 0x7fffffff,
				Minimum: c.u32() & 0x7fffffff,
			},
			ttl,
		)
	}
}

func synthesizeStructuredMessage(cur *dnsFuzzCursor) dnstest.Message {
	flags := cur.u8()
	qTypes := []dnstest.Type{
		dnstest.TypeA, dnstest.TypeAAAA, dnstest.TypeCNAME, dnstest.TypeNS,
		dnstest.TypePTR, dnstest.TypeTXT, dnstest.TypeMX, dnstest.TypeSRV,
		dnstest.TypeSOA, dnstest.TypeCAA, dnstest.TypeSVCB, dnstest.TypeHTTPS,
		dnstest.TypeANY,
	}
	qClasses := []dnstest.Class{dnstest.ClassIN, dnstest.ClassCH, dnstest.ClassANY}

	msg := dnstest.Message{
		Header: dnstest.Header{
			ID:                 cur.u16(),
			Response:           flags&1 != 0,
			Opcode:             dnstest.Opcode(cur.u8() % 3),
			Authoritative:      flags&2 != 0,
			Truncated:          flags&4 != 0,
			RecursionDesired:   flags&8 != 0,
			RecursionAvailable: flags&16 != 0,
			RCode:              dnstest.RCode(cur.u8() % 6),
		},
	}

	qCount := int(cur.u8() % 3)
	for range qCount {
		msg.Questions = append(msg.Questions, dnstest.Question{
			Name:  cur.pickName(false),
			Type:  qTypes[int(cur.u8())%len(qTypes)],
			Class: qClasses[int(cur.u8())%len(qClasses)],
		})
	}
	anCount := int(cur.u8() % 4)
	for range anCount {
		msg.Answers = append(msg.Answers, cur.drawRecord())
	}
	nsCount := int(cur.u8() % 3)
	for range nsCount {
		msg.Authorities = append(msg.Authorities, cur.drawRecord())
	}
	arCount := int(cur.u8() % 3)
	for range arCount {
		msg.Additionals = append(msg.Additionals, cur.drawRecord())
	}
	if flags&32 != 0 {
		udpSize := uint16(512 + int(cur.u16()%3585))
		msg.EDNS = true
		msg.UDPSize = udpSize
		msg.Additionals = append(msg.Additionals, dnstest.Record{
			Name:  ".",
			Type:  dnstest.TypeOPT,
			Class: dnstest.Class(udpSize),
			TTL:   0,
		})
	}
	return msg
}

func asciiLowerWireName(wire []byte) ([]byte, int) {
	out := bytes.Clone(wire)
	pos := 0
	for pos < len(out) {
		l := int(out[pos])
		pos++
		if l == 0 {
			return out[:pos], pos
		}
		if pos+l > len(out) {
			return out, len(out)
		}
		for i := pos; i < pos+l; i++ {
			if out[i] >= 'A' && out[i] <= 'Z' {
				out[i] += 'a' - 'A'
			}
		}
		pos += l
	}
	return out, len(out)
}

func assertRecordAgreesWithMiekg(t *testing.T, label string, rec dnstest.Record, rr dns.RR) {
	t.Helper()
	hdr := rr.Header()
	if dnstest.NormalizeName(rec.Name) != strings.ToLower(hdr.Name) {
		t.Fatalf("%s: Name = %q vs %q", label, rec.Name, hdr.Name)
	}
	if uint16(rec.Type) != hdr.Rrtype {
		t.Fatalf("%s: Type = %d vs %d", label, rec.Type, hdr.Rrtype)
	}
	if uint16(rec.Class) != hdr.Class {
		t.Fatalf("%s: Class = %d vs %d", label, rec.Class, hdr.Class)
	}
	if rec.TTL != hdr.Ttl {
		t.Fatalf("%s: TTL = %d vs %d", label, rec.TTL, hdr.Ttl)
	}

	switch v := rr.(type) {
	case *dns.A:
		if !bytes.Equal(rec.Data, v.A.To4()) {
			t.Fatalf("%s: A = %x vs %v", label, rec.Data, v.A)
		}
	case *dns.AAAA:
		if !bytes.Equal(rec.Data, v.AAAA.To16()) {
			t.Fatalf("%s: AAAA = %x vs %v", label, rec.Data, v.AAAA)
		}
	case *dns.CNAME:
		want := dnstest.RecordCNAME(rec.Name, strings.ToLower(v.Target), rec.TTL)
		gotName, n := asciiLowerWireName(rec.Data)
		if n != len(rec.Data) || !bytes.Equal(gotName, want.Data) {
			t.Fatalf("%s: CNAME RDATA = %x vs target %q (%x)", label, rec.Data, v.Target, want.Data)
		}
	case *dns.NS:
		want := dnstest.RecordNS(rec.Name, strings.ToLower(v.Ns), rec.TTL)
		gotName, n := asciiLowerWireName(rec.Data)
		if n != len(rec.Data) || !bytes.Equal(gotName, want.Data) {
			t.Fatalf("%s: NS RDATA = %x vs %q", label, rec.Data, v.Ns)
		}
	case *dns.PTR:
		want := dnstest.RecordPTR(rec.Name, strings.ToLower(v.Ptr), rec.TTL)
		gotName, n := asciiLowerWireName(rec.Data)
		if n != len(rec.Data) || !bytes.Equal(gotName, want.Data) {
			t.Fatalf("%s: PTR RDATA = %x vs %q", label, rec.Data, v.Ptr)
		}
	case *dns.TXT:
		want := dnstest.RecordTXT(rec.Name, rec.TTL, v.Txt...)
		if !bytes.Equal(rec.Data, want.Data) {
			t.Fatalf("%s: TXT RDATA = %x vs %v (%x)", label, rec.Data, v.Txt, want.Data)
		}
	case *dns.MX:
		want := dnstest.RecordMX(rec.Name, strings.ToLower(v.Mx), v.Preference, rec.TTL)
		if len(rec.Data) < 3 || !bytes.Equal(rec.Data[:2], want.Data[:2]) {
			t.Fatalf("%s: MX prefix = %x vs %x", label, rec.Data, want.Data)
		}
		gotName, n := asciiLowerWireName(rec.Data[2:])
		if 2+n != len(rec.Data) || !bytes.Equal(gotName, want.Data[2:]) {
			t.Fatalf("%s: MX RDATA = %x vs (%d, %q)", label, rec.Data, v.Preference, v.Mx)
		}
	case *dns.SRV:
		want := dnstest.RecordSRV(rec.Name, dnstest.SRV{Target: strings.ToLower(v.Target), Priority: v.Priority, Weight: v.Weight, Port: v.Port}, rec.TTL)
		if len(rec.Data) < 7 || !bytes.Equal(rec.Data[:6], want.Data[:6]) {
			t.Fatalf("%s: SRV prefix = %x vs %x", label, rec.Data, want.Data)
		}
		gotName, n := asciiLowerWireName(rec.Data[6:])
		if 6+n != len(rec.Data) || !bytes.Equal(gotName, want.Data[6:]) {
			t.Fatalf("%s: SRV RDATA = %x vs (%d,%d,%d,%q)", label, rec.Data, v.Priority, v.Weight, v.Port, v.Target)
		}
	case *dns.SOA:
		want := dnstest.RecordSOA(rec.Name, dnstest.SOA{MName: strings.ToLower(v.Ns), RName: strings.ToLower(v.Mbox), Serial: v.Serial, Refresh: v.Refresh, Retry: v.Retry, Expire: v.Expire, Minimum: v.Minttl}, rec.TTL)
		mName, n1 := asciiLowerWireName(rec.Data)
		rName, n2 := asciiLowerWireName(rec.Data[n1:])
		normSOA := append(append(mName, rName...), rec.Data[n1+n2:]...)
		if n1+n2+20 != len(rec.Data) || !bytes.Equal(normSOA, want.Data) {
			t.Fatalf("%s: SOA RDATA = %x vs %+v", label, rec.Data, v)
		}
	case *dns.CAA:
		want := dnstest.RecordCAA(rec.Name, v.Flag, v.Tag, v.Value, rec.TTL)
		if !bytes.Equal(rec.Data, want.Data) {
			t.Fatalf("%s: CAA RDATA = %x vs %+v (%x)", label, rec.Data, v, want.Data)
		}
	case *dns.SVCB:
		m := &dns.Msg{Answer: []dns.RR{&dns.SVCB{
			Hdr:      dns.RR_Header{Name: ".", Rrtype: dns.TypeSVCB, Class: dns.ClassINET},
			Priority: v.Priority,
			Target:   strings.ToLower(v.Target),
			Value:    v.Value,
		}}}
		packed, err := m.Pack()
		if err != nil {
			t.Fatalf("%s: pack reference SVCB: %v", label, err)
		}
		if len(packed) < 23 {
			t.Fatalf("%s: short packed reference SVCB (%d bytes)", label, len(packed))
		}
		rdLen := int(binary.BigEndian.Uint16(packed[21:23]))
		if 23+rdLen != len(packed) {
			t.Fatalf("%s: unexpected packed reference SVCB length %d (rdLen=%d)", label, len(packed), rdLen)
		}
		wantData := packed[23:]
		if len(rec.Data) < 3 {
			t.Fatalf("%s: short SVCB rec.Data (%x), want %x", label, rec.Data, wantData)
		}
		gotTarget, n := asciiLowerWireName(rec.Data[2:])
		normGot := append(append(bytes.Clone(rec.Data[:2]), gotTarget...), rec.Data[2+n:]...)
		if !bytes.Equal(normGot, wantData) {
			t.Fatalf("%s: SVCB RDATA = %x vs %x", label, normGot, wantData)
		}
	case *dns.HTTPS:
		m := &dns.Msg{Answer: []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
			Hdr:      dns.RR_Header{Name: ".", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET},
			Priority: v.Priority,
			Target:   strings.ToLower(v.Target),
			Value:    v.Value,
		}}}}
		packed, err := m.Pack()
		if err != nil {
			t.Fatalf("%s: pack reference HTTPS: %v", label, err)
		}
		if len(packed) < 23 {
			t.Fatalf("%s: short packed reference HTTPS (%d bytes)", label, len(packed))
		}
		rdLen := int(binary.BigEndian.Uint16(packed[21:23]))
		if 23+rdLen != len(packed) {
			t.Fatalf("%s: unexpected packed reference HTTPS length %d (rdLen=%d)", label, len(packed), rdLen)
		}
		wantData := packed[23:]
		if len(rec.Data) < 3 {
			t.Fatalf("%s: short HTTPS rec.Data (%x), want %x", label, rec.Data, wantData)
		}
		gotTarget, n := asciiLowerWireName(rec.Data[2:])
		normGot := append(append(bytes.Clone(rec.Data[:2]), gotTarget...), rec.Data[2+n:]...)
		if !bytes.Equal(normGot, wantData) {
			t.Fatalf("%s: HTTPS RDATA = %x vs %x", label, normGot, wantData)
		}
	case *dns.OPT:
		if uint16(rec.Class) != v.UDPSize() {
			t.Fatalf("%s: OPT UDPSize = %d vs %d", label, rec.Class, v.UDPSize())
		}
	}
}

// miekgRCodeAsDnstest returns the RCode that dnstest should report for mk. dnstest
// reads the extended bits from the first OPT record and miekg from the last one.
func miekgRCodeAsDnstest(mk *dns.Msg) int {
	rc := mk.Rcode & 0x0F
	for _, rr := range mk.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			if full := opt.ExtendedRcode() | rc; full <= 0xFF {
				return full
			}
			break
		}
	}
	return rc
}

func assertMessagesAgreeWithMiekg(t *testing.T, label string, dt dnstest.Message, mk *dns.Msg) {
	t.Helper()
	if dt.Header.ID != mk.Id ||
		dt.Header.Response != mk.Response ||
		int(dt.Header.Opcode) != mk.Opcode ||
		dt.Header.Authoritative != mk.Authoritative ||
		dt.Header.Truncated != mk.Truncated ||
		dt.Header.RecursionDesired != mk.RecursionDesired ||
		dt.Header.RecursionAvailable != mk.RecursionAvailable ||
		int(dt.Header.RCode) != miekgRCodeAsDnstest(mk) {
		t.Fatalf("%s: header mismatch:\ndt=%+v\nmk=%+v", label, dt.Header, mk.MsgHdr)
	}
	if len(dt.Questions) != len(mk.Question) {
		t.Fatalf("%s: Questions len = %d vs %d", label, len(dt.Questions), len(mk.Question))
	}
	for i, q := range dt.Questions {
		mq := mk.Question[i]
		if uint16(q.Type) != mq.Qtype || uint16(q.Class) != mq.Qclass ||
			dnstest.NormalizeName(q.Name) != strings.ToLower(mq.Name) {
			t.Fatalf("%s: Question[%d] = %+v vs %+v", label, i, q, mq)
		}
	}
	if len(dt.Answers) != len(mk.Answer) || len(dt.Authorities) != len(mk.Ns) || len(dt.Additionals) != len(mk.Extra) {
		t.Fatalf("%s: RR section counts = (%d,%d,%d) vs (%d,%d,%d)",
			label, len(dt.Answers), len(dt.Authorities), len(dt.Additionals),
			len(mk.Answer), len(mk.Ns), len(mk.Extra))
	}
	for i := range dt.Answers {
		assertRecordAgreesWithMiekg(t, label+"/Answer", dt.Answers[i], mk.Answer[i])
	}
	for i := range dt.Authorities {
		assertRecordAgreesWithMiekg(t, label+"/Authority", dt.Authorities[i], mk.Ns[i])
	}
	for i := range dt.Additionals {
		assertRecordAgreesWithMiekg(t, label+"/Additional", dt.Additionals[i], mk.Extra[i])
	}
}

func TestDiffDNSCompressedRDataAndAllRecordTypes(t *testing.T) {
	for seed := range 32 {
		buf := make([]byte, 64)
		for i := range buf {
			buf[i] = byte(seed*37 + i*13 + 7)
		}
		cur := &dnsFuzzCursor{b: buf}
		msg := synthesizeStructuredMessage(cur)

		wire, err := msg.MarshalBinary()
		if err != nil {
			t.Fatalf("seed %d MarshalBinary: %v", seed, err)
		}
		mk := new(dns.Msg)
		if err := mk.Unpack(wire); err != nil {
			t.Fatalf("seed %d miekg Unpack(wire): %v", seed, err)
		}
		assertMessagesAgreeWithMiekg(t, "uncompressed", msg, mk)

		mk.Compress = true
		compWire, err := mk.Pack()
		if err != nil {
			t.Fatalf("seed %d miekg Pack(Compress=true): %v", seed, err)
		}
		dtFromComp, err := dnstest.ParseMessage(compWire)
		if err != nil {
			t.Fatalf("seed %d ParseMessage(miekg compressed): %v", seed, err)
		}
		assertMessagesAgreeWithMiekg(t, "compressed", dtFromComp, mk)

		reWire, err := dtFromComp.MarshalBinary()
		if err != nil || !bytes.Equal(reWire, wire) {
			t.Fatalf("seed %d re-marshaled compressed message diverged:\ngot:  %x\nwant: %x", seed, reWire, wire)
		}
	}
}

func FuzzDiffDNSWireAndMiekg(f *testing.F) {
	seedMsg := dnstest.Message{
		Header: dnstest.Header{
			ID:                 0x4242,
			Response:           true,
			Authoritative:      true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		},
		Questions: []dnstest.Question{{Name: "www.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}},
		Answers: []dnstest.Record{
			dnstest.RecordCNAME("www.example.com", "api.example.com", 60),
			dnstest.RecordA("api.example.com", "192.0.2.10", 60),
			dnstest.RecordAAAA("api.example.com", "2001:db8::10", 60),
			dnstest.RecordMX("example.com", "mail.example.com", 10, 60),
			dnstest.RecordSOA("example.com", dnstest.SOA{MName: "ns1.example.com", RName: "admin.example.com", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}, 60),
		},
		Authorities: []dnstest.Record{
			dnstest.RecordNS("example.com", "ns1.example.com", 300),
		},
		Additionals: []dnstest.Record{
			dnstest.RecordTXT("txt.example.com", 60, "v=spf1 -all", "mode=diff"),
			dnstest.RecordSRV("_https._tcp.example.com", dnstest.SRV{Target: "api.example.com", Priority: 10, Weight: 20, Port: 443}, 60),
			{Name: ".", Type: dnstest.TypeOPT, Class: dnstest.Class(1232)},
		},
	}
	if raw, err := seedMsg.MarshalBinary(); err == nil {
		f.Add(raw)
		mk := new(dns.Msg)
		if mk.Unpack(raw) == nil {
			mk.Compress = true
			if comp, err := mk.Pack(); err == nil {
				f.Add(comp)
			}
		}
	}
	for _, ttl := range []uint32{1 << 24, 0xFF << 24} { // extended RCODE 16 and one above 255
		extended := dnstest.Message{
			Header:      dnstest.Header{ID: 0x4243, Response: true},
			Additionals: []dnstest.Record{{Name: ".", Type: dnstest.TypeOPT, Class: 1232, TTL: ttl}},
		}
		if raw, err := extended.MarshalBinary(); err == nil {
			f.Add(raw)
		}
	}
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1})

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Raw wire differential check.
		dtRaw, dtErr := dnstest.ParseMessage(data)
		mkRaw := new(dns.Msg)
		mkErr := mkRaw.Unpack(data)

		if len(data) < 12 {
			if dtErr == nil || mkErr == nil {
				t.Fatalf("short packet (<12B) accepted: dtErr=%v mkErr=%v", dtErr, mkErr)
			}
		}

		if dtErr == nil {
			reWire, mErr := dtRaw.MarshalBinary()
			if mErr != nil {
				t.Fatalf("dnstest MarshalBinary failed after ParseMessage succeeded: %v", mErr)
			}
			dtAgain, pErr := dnstest.ParseMessage(reWire)
			if pErr != nil {
				t.Fatalf("dnstest re-parse failed: %v", pErr)
			}
			reWire2, mErr2 := dtAgain.MarshalBinary()
			if mErr2 != nil || !bytes.Equal(reWire, reWire2) {
				t.Fatalf("dnstest MarshalBinary non-idempotent: err=%v", mErr2)
			}

			if mkErr == nil && !mkRaw.Truncated {
				if dtRaw.Header.ID != mkRaw.Id ||
					dtRaw.Header.Response != mkRaw.Response ||
					int(dtRaw.Header.Opcode) != mkRaw.Opcode ||
					dtRaw.Header.Authoritative != mkRaw.Authoritative ||
					dtRaw.Header.Truncated != mkRaw.Truncated ||
					dtRaw.Header.RecursionDesired != mkRaw.RecursionDesired ||
					dtRaw.Header.RecursionAvailable != mkRaw.RecursionAvailable ||
					int(dtRaw.Header.RCode) != miekgRCodeAsDnstest(mkRaw) {
					t.Fatalf("raw header disagreement:\ndt=%+v\nmk=%+v", dtRaw.Header, mkRaw.MsgHdr)
				}
				if len(dtRaw.Questions) != len(mkRaw.Question) ||
					len(dtRaw.Answers) != len(mkRaw.Answer) ||
					len(dtRaw.Authorities) != len(mkRaw.Ns) ||
					len(dtRaw.Additionals) != len(mkRaw.Extra) {
					t.Fatalf("raw section lengths disagree: dt=(%d,%d,%d,%d) mk=(%d,%d,%d,%d)",
						len(dtRaw.Questions), len(dtRaw.Answers), len(dtRaw.Authorities), len(dtRaw.Additionals),
						len(mkRaw.Question), len(mkRaw.Answer), len(mkRaw.Ns), len(mkRaw.Extra))
				}
				for i, q := range dtRaw.Questions {
					if uint16(q.Type) != mkRaw.Question[i].Qtype || uint16(q.Class) != mkRaw.Question[i].Qclass {
						t.Fatalf("raw Question[%d] type/class mismatch: %+v vs %+v", i, q, mkRaw.Question[i])
					}
				}
			}
		}

		// 2. Structured bidirectional Marshal <-> miekg Unpack <-> miekg Pack(Compress=true) <-> ParseMessage.
		cur := &dnsFuzzCursor{b: data}
		synth := synthesizeStructuredMessage(cur)
		synthWire, err := synth.MarshalBinary()
		if err != nil {
			t.Fatalf("structured MarshalBinary failed: %v", err)
		}

		mkSynth := new(dns.Msg)
		if err := mkSynth.Unpack(synthWire); err != nil {
			t.Fatalf("miekg Unpack rejected dnstest wire (%x): %v", synthWire, err)
		}
		assertMessagesAgreeWithMiekg(t, "structured_uncompressed", synth, mkSynth)

		mkSynth.Compress = cur.u8()&1 == 0
		compWire, err := mkSynth.Pack()
		if err != nil {
			t.Fatalf("miekg Pack(Compress=%v) failed: %v", mkSynth.Compress, err)
		}
		dtSynth, err := dnstest.ParseMessage(compWire)
		if err != nil {
			t.Fatalf("dnstest ParseMessage rejected miekg wire (Compress=%v, %x): %v", mkSynth.Compress, compWire, err)
		}
		assertMessagesAgreeWithMiekg(t, "structured_roundtrip", dtSynth, mkSynth)

		canonicalWire, err := dtSynth.MarshalBinary()
		if err != nil || !bytes.Equal(canonicalWire, synthWire) {
			t.Fatalf("canonical re-marshal mismatch after miekg Compress=%v:\ngot:  %x\nwant: %x",
				mkSynth.Compress, canonicalWire, synthWire)
		}
	})
}
