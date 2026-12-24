package dns_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/wiretest"
)

type metaDNSTB interface {
	Helper()
	Fatal(...any)
	Fatalf(string, ...any)
}

func TestMetamorphicDNSTCPStreamSegmentationAndPipelining(t *testing.T) {
	buildPipelinedQueries := func() ([]byte, int) {
		queries := []dnstest.Message{
			{
				Header:    dnstest.Header{ID: 101, Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
				Questions: []dnstest.Question{{Name: "www.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}},
			},
			{
				Header:      dnstest.Header{ID: 102, Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
				Questions:   []dnstest.Question{{Name: "txt.example.com.", Type: dnstest.TypeTXT, Class: dnstest.ClassIN}},
				Additionals: []dnstest.Record{{Name: ".", Type: dnstest.TypeOPT, Class: dnstest.Class(1232)}},
			},
			{
				Header:    dnstest.Header{ID: 103, Opcode: dnstest.OpcodeQuery},
				Questions: []dnstest.Question{{Name: "_https._tcp.example.com.", Type: dnstest.TypeSRV, Class: dnstest.ClassIN}},
			},
			{
				Header:    dnstest.Header{ID: 104, Opcode: dnstest.OpcodeQuery},
				Questions: []dnstest.Question{{Name: "txt.example.com.", Type: dnstest.TypeAAAA, Class: dnstest.ClassIN}},
			},
			{
				Header:    dnstest.Header{ID: 105, Opcode: dnstest.OpcodeQuery},
				Questions: []dnstest.Question{{Name: "missing.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}},
			},
			{
				Header:    dnstest.Header{ID: 106, Opcode: dnstest.OpcodeStatus},
				Questions: []dnstest.Question{{Name: "example.com.", Type: dnstest.TypeSOA, Class: dnstest.ClassIN}},
			},
		}
		var buf bytes.Buffer
		for _, q := range queries {
			w, err := dnstest.MarshalMessage(q)
			if err != nil {
				t.Fatal(err)
			}
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(w)))
			buf.Write(hdr[:])
			buf.Write(w)
		}
		return buf.Bytes(), len(queries)
	}

	stream, wantCount := buildPipelinedQueries()

	t.Run("deterministic_1byte_chunks", func(t *testing.T) {
		singleBytes := make([][]byte, len(stream))
		for i := range stream {
			singleBytes[i] = stream[i : i+1]
		}
		raw1, q1 := runSegmentedDNSTCPStream(t, [][]byte{stream}, wantCount)
		raw2, q2 := runSegmentedDNSTCPStream(t, singleBytes, wantCount)
		if !bytes.Equal(raw1, raw2) {
			t.Fatalf("1-byte chunked TCP replies diverged:\nsingle=%x\nchunked=%x", raw1, raw2)
		}
		assertRecordedQueriesEquivalent(t, q1, q2)
	})

	rapid.Check(t, func(rt *rapid.T) {
		var chunks [][]byte
		for off := 0; off < len(stream); {
			span := min(rapid.IntRange(1, 11).Draw(rt, "chunkSpan"), len(stream)-off)
			chunks = append(chunks, stream[off:off+span])
			off += span
		}
		raw1, q1 := runSegmentedDNSTCPStream(rt, [][]byte{stream}, wantCount)
		raw2, q2 := runSegmentedDNSTCPStream(rt, chunks, wantCount)
		if !bytes.Equal(raw1, raw2) {
			rt.Fatal("segmented TCP stream replies diverged from single-write stream")
		}
		assertRecordedQueriesEquivalent(rt, q1, q2)
	})
}

func runSegmentedDNSTCPStream(tb metaDNSTB, chunks [][]byte, wantReplies int) ([]byte, []dnstest.RecordedQuery) {
	tb.Helper()
	ln := wiretest.NewPipeListener()
	ln.SetReadBufferSize(-1)

	srv := dnstest.NewUnstartedServer(nil)
	srv.Listener = ln
	srv.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
	srv.AddRecord(dnstest.RecordCNAME("www.example.com", "api.example.com", 60))
	srv.AddRecord(dnstest.RecordTXT("txt.example.com", 60, "v=test1", "k=v"))
	srv.AddRecord(dnstest.RecordSRV("_https._tcp.example.com", dnstest.SRV{Target: "api.example.com", Priority: 10, Weight: 20, Port: 443}, 60))
	srv.AddRecord(dnstest.RecordSOA("example.com", dnstest.SOA{MName: "ns1.example.com", RName: "admin.example.com", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minimum: 60}, 60))
	srv.Start()
	defer srv.Close()

	cli, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		tb.Fatalf("DialContext: %v", err)
	}
	defer cli.Close()

	for _, c := range chunks {
		if len(c) == 0 {
			continue
		}
		if _, err := cli.Write(c); err != nil {
			tb.Fatalf("Write: %v", err)
		}
	}
	if cw, ok := cli.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			tb.Fatalf("CloseWrite: %v", err)
		}
	}

	var replyStream bytes.Buffer
	for i := range wantReplies {
		var hdr [2]byte
		if _, err := io.ReadFull(cli, hdr[:]); err != nil {
			tb.Fatalf("read reply[%d] length: %v", i, err)
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		body := make([]byte, n)
		if _, err := io.ReadFull(cli, body); err != nil {
			tb.Fatalf("read reply[%d] body: %v", i, err)
		}
		replyStream.Write(hdr[:])
		replyStream.Write(body)
	}
	return replyStream.Bytes(), srv.Queries()
}

func assertRecordedQueriesEquivalent(tb metaDNSTB, a, b []dnstest.RecordedQuery) {
	tb.Helper()
	if len(a) != len(b) {
		tb.Fatalf("RecordedQuery count mismatch: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Seq != b[i].Seq || a[i].Network != b[i].Network ||
			a[i].ResponseRCode != b[i].ResponseRCode || a[i].Truncated != b[i].Truncated ||
			a[i].Message.Header != b[i].Message.Header || !slices.Equal(a[i].Message.Questions, b[i].Message.Questions) {
			tb.Fatalf("RecordedQuery[%d] mismatch:\na=%+v\nb=%+v", i, a[i], b[i])
		}
	}
}

func TestMetamorphicDNSCompressionCaseAndTransportEquivalence(t *testing.T) {
	dualSrv := dnstest.NewServer(t)
	tlsSrv := dnstest.NewTLSServer(t)

	populate := func(s *dnstest.Server) {
		s.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
		s.AddRecord(dnstest.RecordAAAA("api.example.com", "2001:db8::10", 60))
		s.AddRecord(dnstest.RecordCNAME("www.example.com", "api.example.com", 60))
		s.AddRecord(dnstest.RecordCNAME("alias.example.com", "www.example.com", 60))
		s.AddRecord(dnstest.RecordTXT("txt.example.com", 60, "v=meta1", "transport=all"))
		s.AddRecord(dnstest.RecordMX("example.com", "mail.example.com", 10, 60))
		s.AddRecord(dnstest.RecordSRV("_https._tcp.example.com", dnstest.SRV{Target: "api.example.com", Priority: 10, Weight: 20, Port: 443}, 60))
	}
	populate(dualSrv)
	populate(tlsSrv)

	targets := []string{
		"api.example.com.",
		"www.example.com.",
		"alias.example.com.",
		"txt.example.com.",
		"example.com.",
		"_https._tcp.example.com.",
		"missing.example.com.",
	}
	qtypes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeMX, dns.TypeSRV, dns.TypeANY}

	exchangeRawUDP := func(tb metaDNSTB, addr string, wire []byte) dnstest.Message {
		tb.Helper()
		c, err := net.Dial("udp", addr)
		if err != nil {
			tb.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write(wire); err != nil {
			tb.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			tb.Fatal(err)
		}
		m, err := dnstest.ParseMessage(buf[:n])
		if err != nil {
			tb.Fatal(err)
		}
		return m
	}

	exchangeRawStream := func(tb metaDNSTB, conn net.Conn, wire []byte) dnstest.Message {
		tb.Helper()
		defer conn.Close()
		if err := writeRapidTCPDNS(conn, wire); err != nil {
			tb.Fatal(err)
		}
		raw, err := readRapidTCPDNS(conn)
		if err != nil {
			tb.Fatal(err)
		}
		m, err := dnstest.ParseMessage(raw)
		if err != nil {
			tb.Fatal(err)
		}
		return m
	}

	rapid.Check(t, func(rt *rapid.T) {
		qname := rapid.SampledFrom(targets).Draw(rt, "qname")
		qtype := rapid.SampledFrom(qtypes).Draw(rt, "qtype")
		mask := rapid.Uint64().Draw(rt, "caseMask")
		scrambled := scrambleRapidCase(qname, mask)

		// Uncompressed lowercase query vs compressed multi-question case-scrambled query.
		mPlain := new(dns.Msg)
		mPlain.Id = 0x3131
		mPlain.RecursionDesired = true
		mPlain.SetQuestion(qname, qtype)
		mPlain.SetEdns0(4096, false)
		mPlain.Compress = false
		wPlain, err := mPlain.Pack()
		if err != nil {
			rt.Fatal(err)
		}

		// Second dummy question shares suffix "example.com." to exercise compression on question section.
		mComp := new(dns.Msg)
		mComp.Id = 0x3131
		mComp.RecursionDesired = true
		mComp.Question = []dns.Question{
			{Name: scrambled, Qtype: qtype, Qclass: dns.ClassINET},
			{Name: "example.com.", Qtype: dns.TypeNS, Qclass: dns.ClassINET},
		}
		mComp.SetEdns0(4096, false)
		mComp.Compress = true
		wComp, err := mComp.Pack()
		if err != nil {
			rt.Fatal(err)
		}

		udpResp := exchangeRawUDP(rt, dualSrv.Addr, wPlain)

		tcpConn, err := net.Dial("tcp", dualSrv.Addr)
		if err != nil {
			rt.Fatal(err)
		}
		tcpResp := exchangeRawStream(rt, tcpConn, wComp)

		dotConn, err := tls.Dial("tcp", tlsSrv.Addr, tlsSrv.ClientTLSConfig())
		if err != nil {
			rt.Fatal(err)
		}
		dotResp := exchangeRawStream(rt, dotConn, wComp)

		for _, other := range []dnstest.Message{tcpResp, dotResp} {
			if udpResp.Header.RCode != other.Header.RCode || len(udpResp.Answers) != len(other.Answers) {
				rt.Fatalf("transport/compression equivalence broken:\nudp=%+v\nother=%+v", udpResp, other)
			}
			for i := range udpResp.Answers {
				a, b := udpResp.Answers[i], other.Answers[i]
				if strings.ToLower(a.Name) != strings.ToLower(b.Name) || a.Type != b.Type ||
					a.Class != b.Class || a.TTL != b.TTL || !bytes.Equal(a.Data, b.Data) {
					rt.Fatalf("Answer[%d] diverged across transports:\nudp=%+v\nother=%+v", i, a, b)
				}
			}
		}
	})
}

func TestMetamorphicDNSCNAMEChainUnrolling(t *testing.T) {
	chainPool := []string{
		"www.example.com.",
		"alias.example.com.",
		"svc.example.com.",
		"web.example.com.",
		"api.example.com.",
		"target.example.com.",
	}

	rapid.Check(t, func(rt *rapid.T) {
		ln := wiretest.NewPipeListener()
		srv := dnstest.NewUnstartedServer(nil)
		srv.Listener = ln
		srv.Start()
		defer srv.Close()

		hops := rapid.IntRange(1, len(chainPool)-1).Draw(rt, "hops")
		for i := range hops {
			srv.AddRecord(dnstest.RecordCNAME(chainPool[i], chainPool[i+1], 60))
		}

		terminal := chainPool[hops]
		switch rapid.IntRange(0, 2).Draw(rt, "terminalKind") {
		case 0: // Terminal has A record
			srv.AddRecord(dnstest.RecordA(terminal, "192.0.2.88", 60))
		case 1: // Terminal exists for TXT only (NODATA for TypeA)
			srv.AddRecord(dnstest.RecordTXT(terminal, 60, "only-txt"))
		case 2: // Dangling CNAME (terminal does not exist)
		}

		queryTCP := func(name string, qtype dnstest.Type) dnstest.Message {
			c, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
			if err != nil {
				rt.Fatal(err)
			}
			defer c.Close()
			w, err := dnstest.MarshalMessage(dnstest.Message{
				Header:    dnstest.Header{ID: 1, Opcode: dnstest.OpcodeQuery},
				Questions: []dnstest.Question{{Name: name, Type: qtype, Class: dnstest.ClassIN}},
			})
			if err != nil {
				rt.Fatal(err)
			}
			if err := writeRapidTCPDNS(c, w); err != nil {
				rt.Fatal(err)
			}
			raw, err := readRapidTCPDNS(c)
			if err != nil {
				rt.Fatal(err)
			}
			resp, err := dnstest.ParseMessage(raw)
			if err != nil {
				rt.Fatal(err)
			}
			return resp
		}

		chased := queryTCP(chainPool[0], dnstest.TypeA)
		if chased.Header.RCode != dnstest.RCodeNoError {
			rt.Fatalf("CNAME chain head RCode = %d, want NOERROR", chased.Header.RCode)
		}

		var unrolled []dnstest.Record
		for i := range hops {
			stepResp := queryTCP(chainPool[i], dnstest.TypeCNAME)
			if len(stepResp.Answers) != 1 || stepResp.Answers[0].Type != dnstest.TypeCNAME {
				rt.Fatalf("hop %d TypeCNAME = %+v", i, stepResp.Answers)
			}
			unrolled = append(unrolled, stepResp.Answers[0])
		}
		termResp := queryTCP(terminal, dnstest.TypeA)
		if termResp.Header.RCode == dnstest.RCodeNoError {
			unrolled = append(unrolled, termResp.Answers...)
		}

		if len(chased.Answers) != len(unrolled) {
			rt.Fatalf("chased len=%d vs unrolled len=%d", len(chased.Answers), len(unrolled))
		}
		for i := range unrolled {
			if chased.Answers[i].Name != unrolled[i].Name ||
				chased.Answers[i].Type != unrolled[i].Type ||
				!bytes.Equal(chased.Answers[i].Data, unrolled[i].Data) {
				rt.Fatalf("Answer[%d] chased=%+v vs unrolled=%+v", i, chased.Answers[i], unrolled[i])
			}
		}
	})
}
