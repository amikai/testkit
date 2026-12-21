package dnstest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestRecordCAASVCBAndHTTPSWireValidation(t *testing.T) {
	t.Parallel()

	caa := RecordCAA("example.com", CAAFlagIssuerCritical, "issue", "letsencrypt.org", 300)
	svcbAlias := RecordSVCB("svc.example.com", 0, "target.example.com", 120)
	httpsSvc := RecordHTTPS(
		"example.com",
		1,
		".",
		60,
		// Deliberately pass unsorted keys to verify automatic RFC 9460 §2.2 key sorting.
		SvcIPv6Hint("2001:db8::1", "2001:db8::2"),
		SvcPort(8443),
		SvcECH([]byte{0xfe, 0x0d, 0x00, 0x04, 1, 2, 3, 4}),
		SvcALPN("h3", "h2"),
		SvcNoDefaultALPN(),
		SvcIPv4Hint("192.0.2.1", "192.0.2.2"),
		SvcMandatory(SvcParamPort, SvcParamALPN),
	)

	msg := Message{
		Header:    Header{ID: 0x1122, Response: true, Authoritative: true},
		Questions: []Question{{Name: "example.com.", Type: TypeHTTPS, Class: ClassIN}},
		Answers:   []Record{caa, svcbAlias, httpsSvc},
	}
	wire, err := MarshalMessage(msg)
	if err != nil {
		t.Fatalf("MarshalMessage: %v", err)
	}
	parsed, err := ParseMessage(wire)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	if len(parsed.Answers) != 3 {
		t.Fatalf("Answers len = %d, want 3", len(parsed.Answers))
	}
	for i, want := range msg.Answers {
		got := parsed.Answers[i]
		if got.Type != want.Type || got.Name != want.Name || !bytes.Equal(got.Data, want.Data) {
			t.Fatalf("Answer[%d] mismatch: got %+v, want %+v", i, got, want)
		}
	}

	// Negative wire decoding checks: out-of-order SvcParamKeys, compressed SVCB TargetName, truncated CAA.
	t.Run("malformed_svcb_and_caa_wire", func(t *testing.T) {
		// Out-of-order SvcParamKeys (key 3 followed by key 1).
		badOrder := Record{
			Name:  "example.com.",
			Type:  TypeHTTPS,
			Class: ClassIN,
			TTL:   60,
			Data:  []byte{0, 1, 0, 0, 3, 0, 2, 0x01, 0xbb, 0, 1, 0, 3, 2, 'h', '2'},
		}
		badWire, err := MarshalMessage(Message{
			Header:  Header{ID: 1, Response: true},
			Answers: []Record{badOrder},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseMessage(badWire); err == nil {
			t.Fatal("expected ParseMessage to reject out-of-order SvcParamKeys")
		}

		// Compressed TargetName inside SVCB RDATA (0xC0 0x0C pointer).
		compSVCB := Record{
			Name:  "example.com.",
			Type:  TypeSVCB,
			Class: ClassIN,
			TTL:   60,
			Data:  []byte{0, 1, 0xC0, 0x0C},
		}
		compWire, err := MarshalMessage(Message{
			Header:  Header{ID: 2, Response: true},
			Answers: []Record{compSVCB},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseMessage(compWire); err == nil {
			t.Fatal("expected ParseMessage to reject compressed SVCB TargetName")
		}

		// Truncated CAA tag length exceeding RDLENGTH.
		truncCAA := Record{
			Name:  "example.com.",
			Type:  TypeCAA,
			Class: ClassIN,
			TTL:   60,
			Data:  []byte{0, 10, 'i', 's', 's'},
		}
		caaWire, err := MarshalMessage(Message{
			Header:  Header{ID: 3, Response: true},
			Answers: []Record{truncCAA},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseMessage(caaWire); err == nil {
			t.Fatal("expected ParseMessage to reject truncated CAA tag")
		}

		// Empty CAA tag (tagLen == 0) violates RFC 8659 §4.1.1.
		emptyTagCAA := Record{
			Name:  "example.com.",
			Type:  TypeCAA,
			Class: ClassIN,
			TTL:   60,
			Data:  []byte{0, 0, 'v', 'a', 'l'},
		}
		emptyCAAWire, err := MarshalMessage(Message{
			Header:  Header{ID: 4, Response: true},
			Answers: []Record{emptyTagCAA},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseMessage(emptyCAAWire); err == nil {
			t.Fatal("expected ParseMessage to reject empty CAA tag")
		}
	})

	// Constructor validation panics.
	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", name)
			}
		}()
		fn()
	}
	assertPanics("caa_empty_tag", func() { RecordCAA("example.com", 0, "", "v", 60) })
	assertPanics("caa_non_alnum_tag", func() { RecordCAA("example.com", 0, "bad-tag", "v", 60) })
	assertPanics("svcb_alias_with_params", func() { RecordHTTPS("example.com", 0, "svc.example.com", 60, SvcPort(443)) })
	assertPanics("svcb_duplicate_key", func() { RecordHTTPS("example.com", 1, ".", 60, SvcPort(443), SvcPort(8443)) })
	assertPanics("svcb_missing_mandatory", func() { RecordHTTPS("example.com", 1, ".", 60, SvcMandatory(SvcParamPort)) })
	assertPanics("svcb_mandatory_zero", func() { SvcMandatory(SvcParamMandatory) })
	assertPanics("svcb_mandatory_dup", func() { SvcMandatory(SvcParamALPN, SvcParamALPN) })
	assertPanics("svcb_alpn_empty", func() { SvcALPN() })
	assertPanics("svcb_alpn_empty_proto", func() { SvcALPN("") })
	assertPanics("svcb_ipv4hint_v6", func() { SvcIPv4Hint("2001:db8::1") })
	assertPanics("svcb_ipv6hint_v4", func() { SvcIPv6Hint("192.0.2.1") })
}

func TestDoHServerHTTP2GETPOSTAndErrorHandling(t *testing.T) {
	base := leaktest.Snapshot()

	srv := NewDoHServer()
	if srv.URL == "" || !strings.HasSuffix(srv.URL, "/dns-query") {
		srv.Close()
		t.Fatalf("unexpected DoH URL %q", srv.URL)
	}
	srv.AddRecord(RecordA("doh.example.com", "192.0.2.77", 60))
	srv.AddRecord(RecordCAA("doh.example.com", 0, "issue", "letsencrypt.org", 60))
	srv.AddRecord(RecordHTTPS("doh.example.com", 1, ".", 60, SvcALPN("h3", "h2"), SvcIPv4Hint("192.0.2.77")))

	cli := srv.HTTPClient()

	makeQuery := func(qtype Type) []byte {
		w, err := MarshalMessage(Message{
			Header:    Header{ID: 0, Opcode: OpcodeQuery, RecursionDesired: true},
			Questions: []Question{{Name: "doh.example.com.", Type: qtype, Class: ClassIN}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}

	// 1. POST over HTTPS negotiates HTTP/2 (h2).
	qPost := makeQuery(TypeHTTPS)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, bytes.NewReader(qPost))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", MediaTypeDNSMessage)
	req.Header.Set("Accept", MediaTypeDNSMessage)
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("DoH POST failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Proto != "HTTP/2.0" {
		t.Fatalf("DoH POST status=%d proto=%q, want (200, HTTP/2.0)", resp.StatusCode, resp.Proto)
	}
	if ct := resp.Header.Get("Content-Type"); ct != MediaTypeDNSMessage {
		t.Fatalf("Content-Type = %q, want %q", ct, MediaTypeDNSMessage)
	}
	msgPost, err := ParseMessage(body)
	if err != nil || len(msgPost.Answers) != 1 || msgPost.Answers[0].Type != TypeHTTPS {
		t.Fatalf("DoH POST parsed = (%+v, %v)", msgPost, err)
	}

	// 2. GET with base64url unpadded ?dns=...
	qGet := makeQuery(TypeCAA)
	b64 := base64.RawURLEncoding.EncodeToString(qGet)
	respGet, err := cli.Get(srv.URL + "?dns=" + b64)
	if err != nil {
		t.Fatalf("DoH GET failed: %v", err)
	}
	bodyGet, err := io.ReadAll(respGet.Body)
	_ = respGet.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if respGet.StatusCode != http.StatusOK {
		t.Fatalf("DoH GET status = %d", respGet.StatusCode)
	}
	msgGet, err := ParseMessage(bodyGet)
	if err != nil || len(msgGet.Answers) != 1 || msgGet.Answers[0].Type != TypeCAA {
		t.Fatalf("DoH GET parsed = (%+v, %v)", msgGet, err)
	}

	// 3. HEAD returns Content-Length with empty body.
	headReq, _ := http.NewRequestWithContext(t.Context(), http.MethodHead, srv.URL+"?dns="+b64, nil)
	respHead, err := cli.Do(headReq)
	if err != nil {
		t.Fatal(err)
	}
	headBody, _ := io.ReadAll(respHead.Body)
	_ = respHead.Body.Close()
	if respHead.StatusCode != http.StatusOK || len(headBody) != 0 || respHead.ContentLength <= 0 {
		t.Fatalf("DoH HEAD = (status=%d, len=%d, cl=%d)", respHead.StatusCode, len(headBody), respHead.ContentLength)
	}

	// 4. RecordedQuery has Network == "doh" and is never truncated by SetUDPSizeLimit.
	srv.SetUDPSizeLimit(16)
	respNoTrunc, err := cli.Post(srv.URL, MediaTypeDNSMessage, bytes.NewReader(qPost))
	if err != nil {
		t.Fatal(err)
	}
	noTruncBytes, _ := io.ReadAll(respNoTrunc.Body)
	_ = respNoTrunc.Body.Close()
	noTruncMsg, err := ParseMessage(noTruncBytes)
	if err != nil || noTruncMsg.Header.Truncated || len(noTruncMsg.Answers) != 1 {
		t.Fatalf("DoH should ignore UDP size limit: (%+v, %v)", noTruncMsg, err)
	}

	recQ, err := srv.WaitForQuery(t.Context(), func(q RecordedQuery) bool {
		return q.Network == "doh" && len(q.Message.Questions) == 1 && q.Message.Questions[0].Type == TypeCAA
	})
	if err != nil || recQ.ResponseRCode != RCodeNoError {
		t.Fatalf("WaitForQuery DoH = (%+v, %v)", recQ, err)
	}

	// 5. RFC 8484 HTTP error status codes: 404, 405, 406, 415, 400 (padded base64, missing dns, QR=1, short).
	rootBase := strings.TrimSuffix(srv.URL, "/dns-query")
	if r404, err := cli.Get(rootBase + "/wrong"); err != nil {
		t.Fatal(err)
	} else {
		_ = r404.Body.Close()
		if r404.StatusCode != http.StatusNotFound {
			t.Fatalf("wrong path status = %d, want 404", r404.StatusCode)
		}
	}

	putReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, srv.URL, nil)
	if r405, err := cli.Do(putReq); err != nil {
		t.Fatal(err)
	} else {
		_ = r405.Body.Close()
		if r405.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("PUT status = %d, want 405", r405.StatusCode)
		}
	}

	for _, badAccept := range []string{
		"text/html, application/dns-message;q=0",
		"application/dns-message;q=0, */*;q=1",
		"application/*;q=0, */*;q=0.8",
	} {
		badAcceptReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"?dns="+b64, nil)
		badAcceptReq.Header.Set("Accept", badAccept)
		if r406, err := cli.Do(badAcceptReq); err != nil {
			t.Fatal(err)
		} else {
			_ = r406.Body.Close()
			if r406.StatusCode != http.StatusNotAcceptable {
				t.Fatalf("Accept %q status = %d, want 406", badAccept, r406.StatusCode)
			}
		}
	}

	if r415, err := cli.Post(srv.URL, "application/json", bytes.NewReader(qPost)); err != nil {
		t.Fatal(err)
	} else {
		_ = r415.Body.Close()
		if r415.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("wrong Content-Type status = %d, want 415", r415.StatusCode)
		}
	}

	if r413, err := cli.Post(srv.URL, MediaTypeDNSMessage, bytes.NewReader(make([]byte, maxDoHMessageBytes+1))); err != nil {
		t.Fatal(err)
	} else {
		_ = r413.Body.Close()
		if r413.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body status = %d, want 413", r413.StatusCode)
		}
	}

	paddedB64 := base64.URLEncoding.EncodeToString([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13})
	for _, badURL := range []string{
		srv.URL,
		srv.URL + "?dns=" + paddedB64,
		srv.URL + "?dns=" + b64[:4] + "%0A" + b64[4:],
		srv.URL + "?dns=" + b64[:4] + "%0D" + b64[4:],
		srv.URL + "?dns=!!!",
		srv.URL + "?dns=" + base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}),
	} {
		r400, err := cli.Get(badURL)
		if err != nil {
			t.Fatal(err)
		}
		_ = r400.Body.Close()
		if r400.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s status = %d, want 400", badURL, r400.StatusCode)
		}
	}

	// DoH-only Resolver() fails fast with clear error.
	if _, err := srv.Resolver().LookupHost(t.Context(), "doh.example.com."); err == nil || !strings.Contains(err.Error(), "DoH") {
		t.Fatalf("expected DoH Resolver() error, got %v", err)
	}

	srv.Close()
	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after DoH server Close:\n%s", leaked)
	}
}

func TestDoHSynctestVirtualNetDropAndDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(77)
		defer vnet.Close()

		srv := NewUnstartedServer()
		srv.t = t
		srv.DoH = true
		srv.DoHPath = "custom-dns"
		srv.TLS = &tls.Config{}
		srv.Listener = vnet.MustListen("tcp", "10.0.0.53:443")
		srv.AddRecord(RecordA("virtual.doh.test", "192.0.2.100", 60))
		srv.SetDelay(250 * time.Millisecond)
		srv.Start()
		defer srv.Close()

		if !strings.HasSuffix(srv.URL, "/custom-dns") {
			t.Fatalf("normalized DoH URL = %q, want suffix /custom-dns", srv.URL)
		}

		cli := srv.HTTPClient()
		qWire, err := MarshalMessage(Message{
			Header:    Header{ID: 0, Opcode: OpcodeQuery},
			Questions: []Question{{Name: "virtual.doh.test.", Type: TypeA, Class: ClassIN}},
		})
		if err != nil {
			t.Fatal(err)
		}

		t0 := time.Now()
		resp, err := cli.Post(srv.URL, MediaTypeDNSMessage, bytes.NewReader(qWire))
		if err != nil {
			t.Fatalf("virtual DoH POST: %v", err)
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(t0); elapsed != 250*time.Millisecond {
			t.Fatalf("virtual DoH elapsed = %v, want 250ms", elapsed)
		}
		if resp.Proto != "HTTP/2.0" {
			t.Fatalf("virtual DoH Proto = %q, want HTTP/2.0", resp.Proto)
		}
		parsed, err := ParseMessage(raw)
		if err != nil || len(parsed.Answers) != 1 {
			t.Fatalf("virtual DoH parsed = (%+v, %v)", parsed, err)
		}

		// Plaintext DoH supports cleartext HTTP/2 (h2c prior knowledge, used by BIND 9 dig +http-plain).
		h2cSrv := NewUnstartedServer()
		h2cSrv.t = t
		h2cSrv.DoH = true
		h2cSrv.Listener = vnet.MustListen("tcp", "10.0.0.55:80")
		h2cSrv.AddRecord(RecordA("virtual.doh.test", "192.0.2.101", 60))
		h2cSrv.Start()
		defer h2cSrv.Close()

		h2cCli := h2cSrv.HTTPClient()
		h2cTr := h2cCli.Transport.(*http.Transport).Clone()
		h2cProtos := new(http.Protocols)
		h2cProtos.SetUnencryptedHTTP2(true)
		h2cTr.Protocols = h2cProtos
		h2cCli = &http.Client{Transport: h2cTr}
		h2cResp, err := h2cCli.Post(h2cSrv.URL, MediaTypeDNSMessage, bytes.NewReader(qWire))
		if err != nil {
			t.Fatalf("plaintext h2c DoH POST failed: %v", err)
		}
		h2cRaw, err := io.ReadAll(h2cResp.Body)
		_ = h2cResp.Body.Close()
		if err != nil || h2cResp.Proto != "HTTP/2.0" || h2cResp.StatusCode != http.StatusOK {
			t.Fatalf("plaintext h2c DoH = (status=%d, proto=%q, err=%v)", h2cResp.StatusCode, h2cResp.Proto, err)
		}
		if h2cParsed, err := ParseMessage(h2cRaw); err != nil || len(h2cParsed.Answers) != 1 {
			t.Fatalf("plaintext h2c DoH parsed = (%+v, %v)", h2cParsed, err)
		}
		h2cTr.CloseIdleConnections()
		h2cSrv.Close()

		// Plaintext HTTP/1.1 DoH drop hook aborts connection immediately.
		plainSrv := NewUnstartedServer()
		plainSrv.t = t
		plainSrv.DoH = true
		plainSrv.Listener = vnet.MustListen("tcp", "10.0.0.54:80")
		plainSrv.SetOnQuery(func(ex *Exchange) {
			ex.Drop()
		})
		plainSrv.Start()
		defer plainSrv.Close()

		plainCli := plainSrv.HTTPClient()
		if _, err := plainCli.Post(plainSrv.URL, MediaTypeDNSMessage, bytes.NewReader(qWire)); err == nil {
			t.Fatal("expected connection abort error when OnQuery calls Drop()")
		}
		var _ net.Listener = plainSrv.Listener
		_ = context.Background()
	})

	tDoh := NewTestDoHServer(t)
	if tDoh.Certificate() == nil {
		t.Fatal("NewTestDoHServer missing generated certificate")
	}
}

func TestDoHHTTP2ConcurrentCloseNoWaitGroupRace(t *testing.T) {
	base := leaktest.Snapshot()

	qWire, err := MarshalMessage(Message{
		Header:    Header{ID: 0, Opcode: OpcodeQuery},
		Questions: []Question{{Name: "race.doh.test.", Type: TypeA, Class: ClassIN}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for range 20 {
		srv := NewDoHServer()
		srv.AddRecord(RecordA("race.doh.test", "192.0.2.88", 60))
		cli := srv.HTTPClient()

		// Warm up a single multiplexed HTTP/2 connection first.
		resp, err := cli.Post(srv.URL, MediaTypeDNSMessage, bytes.NewReader(qWire))
		if err != nil {
			srv.Close()
			t.Fatalf("warm-up DoH POST failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.Proto != "HTTP/2.0" {
			srv.Close()
			t.Fatalf("warm-up proto = %q, want HTTP/2.0", resp.Proto)
		}

		start := make(chan struct{})
		var workers sync.WaitGroup
		for range 16 {
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-start
				r, err := cli.Post(srv.URL, MediaTypeDNSMessage, bytes.NewReader(qWire))
				if err == nil {
					_, _ = io.Copy(io.Discard, r.Body)
					_ = r.Body.Close()
				}
			}()
		}
		close(start)
		srv.Close()
		workers.Wait()
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after concurrent HTTP/2 DoH Close:\n%s", leaked)
	}
}
