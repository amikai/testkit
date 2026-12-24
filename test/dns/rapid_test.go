package dns_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/wiretest"
)

type dnsHookMode uint8

const (
	dnsHookNil dnsHookMode = iota
	dnsHookDelayOnly
	dnsHookDrop
	dnsHookSetRCode
	dnsHookSendRaw
)

var rapidDNSNames = []string{
	"api.example.com.",
	"www.example.com.",
	"web.example.com.",
	"svc.example.com.",
	"txt.example.com.",
	"host.example.com.",
}

type dnsStateMachine struct {
	srv    *dnstest.Server
	cliUDP *wiretest.PacketConn
	tcpLn  *wiretest.PipeListener

	zone        map[string][]dnstest.Record
	serverDelay time.Duration
	udpLimit    int
	hookMode    dnsHookMode
	hookRCode   dnstest.RCode
	hookDelay   time.Duration
	nextID      uint16

	expectedSeq     int
	retainedQueries int
}

func newDNSStateMachine() *dnsStateMachine {
	srvUDP, cliUDP := wiretest.NewPacketPair(53100, 53101)
	tcpLn := wiretest.NewPipeListener()

	srv := dnstest.NewUnstartedServer(nil)
	srv.PacketConn = srvUDP
	srv.Listener = tcpLn
	srv.Start()

	return &dnsStateMachine{
		srv:    srv,
		cliUDP: cliUDP,
		tcpLn:  tcpLn,
		zone:   make(map[string][]dnstest.Record),
		nextID: 100,
	}
}

func (m *dnsStateMachine) teardown() {
	m.srv.Close()
	_ = m.cliUDP.Close()
	_ = m.tcpLn.Close()
}

func scrambleRapidCase(s string, mask uint64) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'a' && c <= 'z' && (mask>>(uint(i)%64))&1 != 0 {
			out[i] = c - ('a' - 'A')
		}
	}
	return string(out)
}

func drawRapidDNSRecord(rt *rapid.T, owner string) dnstest.Record {
	ttl := rapid.SampledFrom([]uint32{0, 30, 60, 300}).Draw(rt, "ttl")
	switch rapid.IntRange(0, 8).Draw(rt, "recKind") {
	case 0:
		ip := rapid.SampledFrom([]string{"192.0.2.1", "192.0.2.10", "192.0.2.42", "192.0.2.99"}).Draw(rt, "ip4")
		return dnstest.RecordA(owner, ip, ttl)
	case 1:
		ip6 := rapid.SampledFrom([]string{"2001:db8::1", "2001:db8::10", "2001:db8::99"}).Draw(rt, "ip6")
		return dnstest.RecordAAAA(owner, ip6, ttl)
	case 2:
		target := rapid.SampledFrom(rapidDNSNames).Draw(rt, "cnameTarget")
		return dnstest.RecordCNAME(owner, target, ttl)
	case 3:
		txtA := rapid.SampledFrom([]string{"v=test1", "hello-dnstest", "long-record-payload-0123456789abcdef0123456789abcdef"}).Draw(rt, "txtA")
		return dnstest.RecordTXT(owner, ttl, txtA, "k=v")
	case 4:
		return dnstest.RecordMX(owner, "mail.example.com", 10, ttl)
	case 5:
		return dnstest.RecordSRV(owner, dnstest.SRV{Target: "web.example.com", Priority: 10, Weight: 20, Port: 443}, ttl)
	case 6:
		return dnstest.RecordCAA(owner, 0, "issue", "letsencrypt.org", ttl)
	case 7:
		return dnstest.RecordHTTPS(owner, 1, ".", ttl, dnstest.SvcALPN("h3", "h2"), dnstest.SvcPort(443))
	default:
		return dnstest.RecordSOA(owner, dnstest.SOA{MName: "ns1.example.com", RName: "admin.example.com", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}, ttl)
	}
}

func normalizeModelRecord(owner string, r dnstest.Record) dnstest.Record {
	r.Name = dnstest.NormalizeName(owner)
	if r.Class == 0 {
		r.Class = dnstest.ClassIN
	}
	if r.TTL == 0 {
		r.TTL = 60
	}
	r.Data = bytes.Clone(r.Data)
	return r
}

func (m *dnsStateMachine) modelLookup(q dnstest.Question) ([]dnstest.Record, dnstest.RCode) {
	cur := dnstest.NormalizeName(q.Name)
	var answers []dnstest.Record
	seen := make(map[string]bool, 4)

	for range 8 {
		if seen[cur] {
			break
		}
		seen[cur] = true
		recs, exists := m.zone[cur]
		if !exists {
			if len(answers) > 0 {
				return answers, dnstest.RCodeNoError
			}
			return nil, dnstest.RCodeNXDomain
		}

		var matched []dnstest.Record
		var cname *dnstest.Record
		for i := range recs {
			r := recs[i]
			if q.Class != dnstest.ClassANY && r.Class != q.Class {
				continue
			}
			if q.Type == dnstest.TypeANY || r.Type == q.Type {
				matched = append(matched, normalizeModelRecord(r.Name, r))
			} else if r.Type == dnstest.TypeCNAME && cname == nil {
				cp := normalizeModelRecord(r.Name, r)
				cname = &cp
			}
		}
		if len(matched) > 0 {
			answers = append(answers, matched...)
			return answers, dnstest.RCodeNoError
		}
		if cname == nil || q.Type == dnstest.TypeCNAME {
			return answers, dnstest.RCodeNoError
		}
		answers = append(answers, *cname)
		target, ok := decodeUncompressedWireName(cname.Data)
		if !ok {
			return answers, dnstest.RCodeNoError
		}
		cur = dnstest.NormalizeName(target)
	}
	return answers, dnstest.RCodeNoError
}

func decodeUncompressedWireName(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	if b[0] == 0 {
		return ".", true
	}
	var out []byte
	pos := 0
	for pos < len(b) {
		l := int(b[pos])
		if l == 0 {
			return string(out) + ".", true
		}
		if pos+1+l > len(b) {
			return "", false
		}
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = append(out, b[pos+1:pos+1+l]...)
		pos += 1 + l
	}
	return "", false
}

func (m *dnsStateMachine) AddRecord(rt *rapid.T) {
	base := rapid.SampledFrom(rapidDNSNames).Draw(rt, "owner")
	mask := rapid.Uint64().Draw(rt, "caseMask")
	rec := drawRapidDNSRecord(rt, scrambleRapidCase(base, mask))
	m.srv.AddRecord(rec)

	key := dnstest.NormalizeName(base)
	m.zone[key] = append(m.zone[key], normalizeModelRecord(key, rec))
}

func (m *dnsStateMachine) SetRecords(rt *rapid.T) {
	base := rapid.SampledFrom(rapidDNSNames).Draw(rt, "owner")
	mask := rapid.Uint64().Draw(rt, "caseMask")
	count := rapid.IntRange(0, 3).Draw(rt, "count")
	key := dnstest.NormalizeName(base)

	if count == 0 {
		m.srv.SetRecords(scrambleRapidCase(base, mask))
		delete(m.zone, key)
		return
	}
	recs := make([]dnstest.Record, count)
	norm := make([]dnstest.Record, count)
	for i := range count {
		recs[i] = drawRapidDNSRecord(rt, base)
		norm[i] = normalizeModelRecord(key, recs[i])
	}
	m.srv.SetRecords(scrambleRapidCase(base, mask), recs...)
	m.zone[key] = norm
}

func (m *dnsStateMachine) DeleteRecords(rt *rapid.T) {
	base := rapid.SampledFrom(rapidDNSNames).Draw(rt, "owner")
	mask := rapid.Uint64().Draw(rt, "caseMask")
	m.srv.DeleteRecords(scrambleRapidCase(base, mask))
	delete(m.zone, dnstest.NormalizeName(base))
}

func (m *dnsStateMachine) ConfigureFaultsAndDelays(rt *rapid.T) {
	delays := []time.Duration{-5 * time.Millisecond, 0, 10 * time.Millisecond, 25 * time.Millisecond}
	sd := rapid.SampledFrom(delays).Draw(rt, "serverDelay")
	m.srv.SetDelay(sd)
	m.serverDelay = max(sd, 0)

	lim := rapid.SampledFrom([]int{-1, 0, 36, 72, 512}).Draw(rt, "udpLimit")
	m.srv.SetUDPSizeLimit(lim)
	m.udpLimit = max(lim, 0)

	m.hookMode = dnsHookMode(rapid.IntRange(0, 4).Draw(rt, "hookMode"))
	m.hookDelay = rapid.SampledFrom([]time.Duration{0, 15 * time.Millisecond}).Draw(rt, "hookDelay")
	m.hookRCode = rapid.SampledFrom([]dnstest.RCode{dnstest.RCodeServFail, dnstest.RCodeRefused}).Draw(rt, "hookRCode")

	switch m.hookMode {
	case dnsHookNil:
		m.hookDelay = 0
		m.srv.SetOnQuery(nil)
	case dnsHookDelayOnly:
		hd := m.hookDelay
		m.srv.SetOnQuery(func(ex *dnstest.Exchange) {
			ex.Delay = hd
		})
	case dnsHookDrop:
		m.srv.SetOnQuery(func(ex *dnstest.Exchange) {
			ex.Delay = time.Second
			ex.Drop()
		})
	case dnsHookSetRCode:
		hd := m.hookDelay
		rc := m.hookRCode
		m.srv.SetOnQuery(func(ex *dnstest.Exchange) {
			ex.Delay = hd
			ex.SetRCode(rc)
		})
	case dnsHookSendRaw:
		hd := m.hookDelay
		m.srv.SetOnQuery(func(ex *dnstest.Exchange) {
			ex.Delay = hd
			raw, _ := dnstest.MarshalMessage(dnstest.Message{
				Header: dnstest.Header{
					ID:       ex.Query.Header.ID,
					Response: true,
					RCode:    dnstest.RCodeRefused,
				},
			})
			ex.SendRaw(raw)
		})
	}
}

func (m *dnsStateMachine) ResetQueries(*rapid.T) {
	m.srv.ResetQueries()
	m.retainedQueries = 0
}

func writeRapidTCPDNS(w io.Writer, wire []byte) error {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(wire)))
	if _, err := w.Write(append(hdr[:], wire...)); err != nil {
		return err
	}
	return nil
}

func readRapidTCPDNS(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (m *dnsStateMachine) QueryUDPWithTCPFallback(rt *rapid.T) {
	qname := rapid.SampledFrom(append(append([]string(nil), rapidDNSNames...), "missing.example.com.")).Draw(rt, "qname")
	qname = scrambleRapidCase(qname, rapid.Uint64().Draw(rt, "qMask"))
	qtype := rapid.SampledFrom([]dnstest.Type{
		dnstest.TypeA, dnstest.TypeAAAA, dnstest.TypeCNAME,
		dnstest.TypeTXT, dnstest.TypeMX, dnstest.TypeSRV,
		dnstest.TypeCAA, dnstest.TypeHTTPS, dnstest.TypeANY,
	}).Draw(rt, "qtype")
	withEDNS := rapid.Bool().Draw(rt, "withEDNS")

	m.nextID++
	reqID := m.nextID
	qMsg := dnstest.Message{
		Header:    dnstest.Header{ID: reqID, Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
		Questions: []dnstest.Question{{Name: qname, Type: qtype, Class: dnstest.ClassIN}},
	}
	if withEDNS {
		qMsg.Additionals = []dnstest.Record{{Name: ".", Type: dnstest.TypeOPT, Class: dnstest.Class(1232)}}
	}
	qWire, err := dnstest.MarshalMessage(qMsg)
	if err != nil {
		rt.Fatalf("MarshalMessage: %v", err)
	}

	t0 := time.Now()
	m.expectedSeq++
	m.retainedQueries++
	if _, err := m.cliUDP.Write(qWire); err != nil {
		rt.Fatalf("UDP Write: %v", err)
	}

	buf := make([]byte, 4096)
	if m.hookMode == dnsHookDrop {
		_ = m.cliUDP.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		n, rerr := m.cliUDP.Read(buf)
		_ = m.cliUDP.SetReadDeadline(time.Time{})
		if n != 0 || !errors.Is(rerr, os.ErrDeadlineExceeded) {
			rt.Fatalf("dropped UDP query got (%d, %v), want timeout", n, rerr)
		}
		return
	}

	_ = m.cliUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := m.cliUDP.Read(buf)
	_ = m.cliUDP.SetReadDeadline(time.Time{})
	if err != nil {
		rt.Fatalf("UDP Read: %v", err)
	}

	wantElapsed := m.serverDelay + m.hookDelay
	if elapsed := time.Since(t0); elapsed != wantElapsed {
		rt.Fatalf("UDP virtual elapsed = %v, want %v", elapsed, wantElapsed)
	}

	resp, err := dnstest.ParseMessage(buf[:n])
	if err != nil {
		rt.Fatalf("ParseMessage UDP reply: %v", err)
	}
	if resp.Header.ID != reqID || !resp.Header.Response {
		rt.Fatalf("UDP reply header mismatch: %+v", resp.Header)
	}

	m.verifyReplyAgainstOracle(rt, qMsg.Questions[0], withEDNS, true, resp)

	if resp.Header.Truncated {
		conn, err := m.tcpLn.DialContext(context.Background(), "tcp", m.srv.Addr)
		if err != nil {
			rt.Fatalf("TCP fallback dial: %v", err)
		}
		defer conn.Close()

		m.nextID++
		qMsg.Header.ID = m.nextID
		tcpWire, _ := dnstest.MarshalMessage(qMsg)
		m.expectedSeq++
		m.retainedQueries++
		if err := writeRapidTCPDNS(conn, tcpWire); err != nil {
			rt.Fatalf("TCP fallback write: %v", err)
		}
		rawTCP, err := readRapidTCPDNS(conn)
		if err != nil {
			rt.Fatalf("TCP fallback read: %v", err)
		}
		tcpResp, err := dnstest.ParseMessage(rawTCP)
		if err != nil {
			rt.Fatalf("ParseMessage TCP reply: %v", err)
		}
		if tcpResp.Header.Truncated {
			rt.Fatal("TCP fallback reply was truncated")
		}
		m.verifyReplyAgainstOracle(rt, qMsg.Questions[0], withEDNS, false, tcpResp)
	}
}

func (m *dnsStateMachine) QueryTCPPipelined(rt *rapid.T) {
	if m.hookMode == dnsHookDrop {
		conn, err := m.tcpLn.DialContext(context.Background(), "tcp", m.srv.Addr)
		if err != nil {
			rt.Fatalf("TCP dial: %v", err)
		}
		defer conn.Close()
		m.nextID++
		qWire, _ := dnstest.MarshalMessage(dnstest.Message{
			Header:    dnstest.Header{ID: m.nextID, Opcode: dnstest.OpcodeQuery},
			Questions: []dnstest.Question{{Name: "api.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}},
		})
		m.expectedSeq++
		m.retainedQueries++
		_ = writeRapidTCPDNS(conn, qWire)
		if _, err := readRapidTCPDNS(conn); err == nil {
			rt.Fatal("expected EOF on TCP connection when OnQuery called Drop()")
		}
		return
	}

	batch := rapid.IntRange(2, 4).Draw(rt, "batch")
	conn, err := m.tcpLn.DialContext(context.Background(), "tcp", m.srv.Addr)
	if err != nil {
		rt.Fatalf("TCP dial: %v", err)
	}
	defer conn.Close()

	questions := make([]dnstest.Question, batch)
	ids := make([]uint16, batch)
	var pipeline bytes.Buffer
	for i := range batch {
		m.nextID++
		ids[i] = m.nextID
		q := dnstest.Question{
			Name:  rapid.SampledFrom(rapidDNSNames).Draw(rt, "pipeQName"),
			Type:  rapid.SampledFrom([]dnstest.Type{dnstest.TypeA, dnstest.TypeTXT, dnstest.TypeANY}).Draw(rt, "pipeQType"),
			Class: dnstest.ClassIN,
		}
		questions[i] = q
		w, err := dnstest.MarshalMessage(dnstest.Message{
			Header:    dnstest.Header{ID: ids[i], Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
			Questions: []dnstest.Question{q},
		})
		if err != nil {
			rt.Fatal(err)
		}
		_ = writeRapidTCPDNS(&pipeline, w)
		m.expectedSeq++
		m.retainedQueries++
	}

	if _, err := conn.Write(pipeline.Bytes()); err != nil {
		rt.Fatalf("TCP pipeline write: %v", err)
	}
	for i := range batch {
		raw, err := readRapidTCPDNS(conn)
		if err != nil {
			rt.Fatalf("TCP pipeline read[%d]: %v", i, err)
		}
		resp, err := dnstest.ParseMessage(raw)
		if err != nil {
			rt.Fatalf("TCP pipeline parse[%d]: %v", i, err)
		}
		if resp.Header.ID != ids[i] {
			rt.Fatalf("TCP pipeline ID[%d] = %d, want %d", i, resp.Header.ID, ids[i])
		}
		m.verifyReplyAgainstOracle(rt, questions[i], false, false, resp)
	}
}

func (m *dnsStateMachine) SendMalformedOrResponsePacket(rt *rapid.T) {
	kind := rapid.IntRange(0, 3).Draw(rt, "badKind")

	switch kind {
	case 0: // < 12 bytes -> dropped silently (not recorded)
		short := make([]byte, rapid.IntRange(1, 11).Draw(rt, "shortLen"))
		if _, err := m.cliUDP.Write(short); err != nil {
			rt.Fatal(err)
		}
		synctest.Wait()

	case 1: // QR=1 response packet -> dropped silently (anti-reflection, not recorded)
		qr1, _ := dnstest.MarshalMessage(dnstest.Message{
			Header:    dnstest.Header{ID: 0x9999, Response: true},
			Questions: []dnstest.Question{{Name: "api.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}},
		})
		if _, err := m.cliUDP.Write(qr1); err != nil {
			rt.Fatal(err)
		}
		_ = m.cliUDP.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		buf := make([]byte, 256)
		if n, rerr := m.cliUDP.Read(buf); n != 0 || !errors.Is(rerr, os.ErrDeadlineExceeded) {
			_ = m.cliUDP.SetReadDeadline(time.Time{})
			rt.Fatalf("QR=1 response packet elicited reply (%d, %v)", n, rerr)
		}
		_ = m.cliUDP.SetReadDeadline(time.Time{})

	case 2: // >= 12 bytes malformed QR=0 -> FORMERR (bypassing OnQuery)
		m.expectedSeq++
		m.retainedQueries++
		bad := make([]byte, 14)
		binary.BigEndian.PutUint16(bad[0:2], 0x7788)
		binary.BigEndian.PutUint16(bad[4:6], 3)
		if _, err := m.cliUDP.Write(bad); err != nil {
			rt.Fatal(err)
		}
		_ = m.cliUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		n, err := m.cliUDP.Read(buf)
		_ = m.cliUDP.SetReadDeadline(time.Time{})
		if err != nil {
			rt.Fatalf("read FORMERR failed: %v", err)
		}
		resp, err := dnstest.ParseMessage(buf[:n])
		if err != nil || resp.Header.ID != 0x7788 || resp.Header.RCode != dnstest.RCodeFormErr {
			rt.Fatalf("malformed QR=0 reply = (%+v, %v), want FORMERR", resp, err)
		}

	default: // OpcodeStatus -> NOTIMP (unless overridden by hook)
		m.expectedSeq++
		m.retainedQueries++
		stWire, _ := dnstest.MarshalMessage(dnstest.Message{
			Header:    dnstest.Header{ID: 0x6655, Opcode: dnstest.OpcodeStatus},
			Questions: []dnstest.Question{{Name: "api.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}},
		})
		if _, err := m.cliUDP.Write(stWire); err != nil {
			rt.Fatal(err)
		}
		if m.hookMode == dnsHookDrop {
			synctest.Wait()
			return
		}
		_ = m.cliUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		n, err := m.cliUDP.Read(buf)
		_ = m.cliUDP.SetReadDeadline(time.Time{})
		if err != nil {
			rt.Fatalf("read NOTIMP failed: %v", err)
		}
		resp, err := dnstest.ParseMessage(buf[:n])
		if err != nil {
			rt.Fatal(err)
		}
		if m.hookMode == dnsHookNil || m.hookMode == dnsHookDelayOnly {
			if resp.Header.RCode != dnstest.RCodeNotImp {
				rt.Fatalf("OpcodeStatus RCode = %d, want NOTIMP", resp.Header.RCode)
			}
		}
	}
}

func (m *dnsStateMachine) verifyReplyAgainstOracle(rt *rapid.T, q dnstest.Question, withEDNS, isUDP bool, resp dnstest.Message) {
	switch m.hookMode {
	case dnsHookSendRaw:
		if resp.Header.RCode != dnstest.RCodeRefused || len(resp.Answers) != 0 {
			rt.Fatalf("SendRaw hook reply = %+v, want REFUSED empty", resp)
		}
		return
	case dnsHookSetRCode:
		if resp.Header.RCode != m.hookRCode || len(resp.Answers) != 0 {
			rt.Fatalf("SetRCode hook reply = %+v, want RCode=%d empty", resp, m.hookRCode)
		}
		return
	}

	if resp.EDNS != withEDNS {
		rt.Fatalf("EDNS echo = %v, want %v", resp.EDNS, withEDNS)
	}
	wantAns, wantRCode := m.modelLookup(q)
	if resp.Header.RCode != wantRCode {
		rt.Fatalf("RCode for %+v = %d, want %d", q, resp.Header.RCode, wantRCode)
	}
	if isUDP && resp.Header.Truncated {
		if len(resp.Answers) != 0 {
			rt.Fatalf("truncated UDP reply carried %d answers", len(resp.Answers))
		}
		return
	}
	if len(resp.Answers) != len(wantAns) {
		rt.Fatalf("Answers len for %+v = %d, want %d\ngot:  %+v\nwant: %+v",
			q, len(resp.Answers), len(wantAns), resp.Answers, wantAns)
	}
	for i := range wantAns {
		g, w := resp.Answers[i], wantAns[i]
		if g.Name != w.Name || g.Type != w.Type || g.Class != w.Class || g.TTL != w.TTL || !bytes.Equal(g.Data, w.Data) {
			rt.Fatalf("Answer[%d] = %+v, want %+v", i, g, w)
		}
	}
}

func (m *dnsStateMachine) Check(rt *rapid.T) {
	synctest.Wait()
	qs := m.srv.Queries()
	if len(qs) != m.retainedQueries {
		rt.Fatalf("len(Queries()) = %d, want %d", len(qs), m.retainedQueries)
	}
	for i, q := range qs {
		if i > 0 && q.Seq != qs[i-1].Seq+1 {
			rt.Fatalf("non-contiguous Seq at %d: %d -> %d", i, qs[i-1].Seq, q.Seq)
		}
	}
	if len(qs) > 0 {
		last := qs[len(qs)-1]
		if last.Seq != m.expectedSeq {
			rt.Fatalf("last Seq = %d, want %d", last.Seq, m.expectedSeq)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		defer cancel()
		got, err := m.srv.WaitForQuery(ctx, func(rq dnstest.RecordedQuery) bool {
			return rq.Seq == last.Seq
		})
		if err != nil || got.Seq != last.Seq {
			rt.Fatalf("WaitForQuery(Seq=%d) = (%+v, %v)", last.Seq, got, err)
		}
	}
}

func runDNSStateMachineProp(rt *rapid.T) {
	rapid.SyncTest(rt, func(rt *rapid.T) {
		m := newDNSStateMachine()
		defer m.teardown()
		rt.Repeat(rapid.StateMachineActions(m))
	})
}

func TestRapidDNSStateMachine(t *testing.T) {
	rapid.Check(t, runDNSStateMachineProp)
}

func FuzzRapidDNSStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runDNSStateMachineProp))
}
