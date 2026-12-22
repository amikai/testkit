package dnstest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
	"github.com/amikai/testkit/wiretest"
)

func assertDoTMTLSRejected(t *testing.T, addr string, cfg *tls.Config) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		var ne net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("TLS dial timed out instead of rejecting handshake: %v", err)
		}
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, rerr := c.Read(one[:])
	if rerr == nil {
		t.Fatal("expected DoT mTLS connection to be rejected, but Read succeeded")
	}
	var ne net.Error
	if errors.Is(rerr, os.ErrDeadlineExceeded) || (errors.As(rerr, &ne) && ne.Timeout()) {
		t.Fatalf("DoT mTLS rejection check timed out (server kept connection open): %v", rerr)
	}
}

func TestDNSDoTAndDoHMTLSAndConnectionState(t *testing.T) {
	t.Parallel()

	plain := NewTestUDPServer(t)
	if plain.CertPool() != nil {
		t.Fatal("plaintext UDP server must return nil CertPool")
	}

	standaloneMTLS := NewMTLSServer()
	if standaloneMTLS.CertPool() == nil {
		standaloneMTLS.Close()
		t.Fatal("NewMTLSServer CertPool() returned nil")
	}
	standaloneMTLS.Close()

	dot := NewTestMTLSServer(t)
	dot.AddRecord(RecordA("mtls.example.com", "192.0.2.200", 60))

	addrs, err := dot.Resolver().LookupHost(t.Context(), "mtls.example.com")
	if err != nil || len(addrs) != 1 || addrs[0] != "192.0.2.200" {
		t.Fatalf("mTLS DoT Resolver().LookupHost = (%v, %v)", addrs, err)
	}

	noCertCfg := dot.ClientTLSConfig()
	noCertCfg.Certificates = nil
	assertDoTMTLSRejected(t, dot.Addr, noCertCfg)

	otherSrv := NewTestMTLSServer(t)
	untrustedCfg := dot.ClientTLSConfig()
	untrustedCfg.Certificates = []tls.Certificate{otherSrv.IssueClientCert("mallory")}
	assertDoTMTLSRejected(t, dot.Addr, untrustedCfg)

	dot.ResetQueries()
	dot.SetOnQuery(func(ex *Exchange) {
		if ex.TLS == nil || len(ex.TLS.PeerCertificates) == 0 {
			t.Errorf("Exchange.TLS missing PeerCertificates: %+v", ex.TLS)
			return
		}
		ex.TLS.PeerCertificates[0].Subject.CommonName = "hook-mutated"
		ex.TLS.PeerCertificates[0].Raw[0] ^= 0xff
		ex.TLS.PeerCertificates[0] = nil
		if len(ex.TLS.LocalCertificate) > 0 && len(ex.TLS.LocalCertificate[0]) > 0 {
			ex.TLS.LocalCertificate[0][0] ^= 0xff
		}
	})

	aliceCfg := dot.ClientTLSConfig()
	aliceCfg.Certificates = []tls.Certificate{dot.IssueClientCert("alice-dns")}
	conn, err := tls.Dial("tcp", dot.Addr, aliceCfg)
	if err != nil {
		t.Fatalf("tls.Dial(alice-dns): %v", err)
	}
	defer conn.Close()

	qWire, err := MarshalMessage(Message{
		Header:    Header{ID: 0x4242, Opcode: OpcodeQuery},
		Questions: []Question{{Name: "mtls.example.com.", Type: TypeA, Class: ClassIN}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeTCPFrame(conn, qWire); err != nil {
		t.Fatal(err)
	}
	if _, err := readTCPFrame(conn); err != nil {
		t.Fatal(err)
	}

	queries := dot.Queries()
	if len(queries) != 1 || queries[0].TLS == nil || len(queries[0].TLS.PeerCertificates) != 1 {
		t.Fatalf("RecordedQuery.TLS missing or corrupted by hook: %+v", queries)
	}
	if cn := queries[0].TLS.PeerCertificates[0].Subject.CommonName; cn != "alice-dns" {
		t.Fatalf("RecordedQuery PeerCertificates CN = %q, want alice-dns", cn)
	}
	if !bytes.Equal(queries[0].TLS.LocalCertificate[0], dot.Certificate().Raw) {
		t.Fatal("hook mutation to Exchange.TLS.LocalCertificate corrupted RecordedQuery.TLS")
	}
	queries[0].TLS.PeerCertificates[0].Subject.CommonName = "caller-mutated"
	queries[0].TLS.PeerCertificates[0] = nil
	if again := dot.Queries(); again[0].TLS.PeerCertificates[0] == nil || again[0].TLS.PeerCertificates[0].Subject.CommonName != "alice-dns" {
		t.Fatal("mutating Queries()[0].TLS mutated stored RecordedQuery")
	}

	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		doh := NewUnstartedServer()
		doh.DoH = true
		doh.Listener = ln
		doh.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
		doh.AddRecord(RecordA("doh-mtls.test", "192.0.2.201", 60))
		doh.Start()
		defer doh.Close()

		dohWire, _ := MarshalMessage(Message{
			Header:    Header{ID: 0, Opcode: OpcodeQuery},
			Questions: []Question{{Name: "doh-mtls.test.", Type: TypeA, Class: ClassIN}},
		})

		defCli := doh.HTTPClient()
		respDef, err := defCli.Post(doh.URL, MediaTypeDNSMessage, bytes.NewReader(dohWire))
		if err != nil {
			t.Fatalf("default DoH HTTPClient() mTLS POST failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, respDef.Body)
		_ = respDef.Body.Close()

		noCertTr := defCli.Transport.(*http.Transport).Clone()
		noCertTr.TLSClientConfig = doh.ClientTLSConfig()
		noCertTr.TLSClientConfig.Certificates = nil
		noCertHTTP := &http.Client{Transport: noCertTr}
		defer noCertTr.CloseIdleConnections()
		if r, err := noCertHTTP.Post(doh.URL, MediaTypeDNSMessage, bytes.NewReader(dohWire)); err == nil {
			_ = r.Body.Close()
			t.Fatal("expected DoH mTLS POST without client cert to fail handshake")
		}

		untrustedTr := defCli.Transport.(*http.Transport).Clone()
		untrustedTr.TLSClientConfig = doh.ClientTLSConfig()
		untrustedTr.TLSClientConfig.Certificates = []tls.Certificate{otherSrv.IssueClientCert("mallory")}
		untrustedHTTP := &http.Client{Transport: untrustedTr}
		defer untrustedTr.CloseIdleConnections()
		if r, err := untrustedHTTP.Post(doh.URL, MediaTypeDNSMessage, bytes.NewReader(dohWire)); err == nil {
			_ = r.Body.Close()
			t.Fatal("expected DoH mTLS POST with untrusted client cert to fail handshake")
		}

		bobTr := defCli.Transport.(*http.Transport).Clone()
		bobTr.TLSClientConfig = doh.ClientTLSConfig()
		bobTr.TLSClientConfig.Certificates = []tls.Certificate{doh.IssueClientCert("doh-bob")}
		bobCli := &http.Client{Transport: bobTr}
		defer bobTr.CloseIdleConnections()

		respBob, err := bobCli.Post(doh.URL, MediaTypeDNSMessage, bytes.NewReader(dohWire))
		if err != nil {
			t.Fatalf("DoH mTLS POST (doh-bob): %v", err)
		}
		_, _ = io.Copy(io.Discard, respBob.Body)
		_ = respBob.Body.Close()

		qs := doh.Queries()
		if len(qs) != 2 {
			t.Fatalf("len(DoH Queries) = %d, want 2", len(qs))
		}
		if qs[0].Network != "doh" || qs[0].TLS == nil || qs[0].TLS.PeerCertificates[0].Subject.CommonName != "client" {
			t.Fatalf("qs[0] = %+v, want CN=client", qs[0])
		}
		if qs[1].Network != "doh" || qs[1].TLS == nil || qs[1].TLS.PeerCertificates[0].Subject.CommonName != "doh-bob" {
			t.Fatalf("qs[1] = %+v, want CN=doh-bob", qs[1])
		}
	})
}

func TestDNSIssueClientCertCustomServerCertAndPanicGuards(t *testing.T) {
	t.Parallel()

	customSrvCert, customSrvLeaf, err := tlstest.GenerateLoopbackCert("dnstest")
	if err != nil {
		t.Fatal(err)
	}
	customMTLS := NewUnstartedServer()
	customMTLS.mode = modeTLS
	customMTLS.TLS = &tls.Config{
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	customMTLS.AddRecord(RecordA("custom.example.com", "192.0.2.210", 60))
	customMTLS.Start()
	t.Cleanup(customMTLS.Close)

	if customMTLS.Certificate() != nil || customMTLS.CertPool() != nil || customMTLS.ClientTLSConfig() != nil {
		t.Fatal("custom server cert must return nil Certificate, CertPool, and ClientTLSConfig")
	}
	issued := customMTLS.IssueClientCert("custom-dns-client")
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	c, err := tls.Dial("tcp", customMTLS.Addr, &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{issued},
	})
	if err != nil {
		t.Fatalf("custom server cert + IssueClientCert DoT dial failed: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	qWire, err := MarshalMessage(Message{
		Header:    Header{ID: 0x5151, Opcode: OpcodeQuery},
		Questions: []Question{{Name: "custom.example.com.", Type: TypeA, Class: ClassIN}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writeTCPFrame(c, qWire); err != nil {
		t.Fatalf("writeTCPFrame over custom-cert DoT failed: %v", err)
	}
	respWire, err := readTCPFrame(c)
	if err != nil {
		t.Fatalf("readTCPFrame over custom-cert DoT failed: %v", err)
	}
	respMsg, err := ParseMessage(respWire)
	if err != nil || respMsg.Header.RCode != RCodeNoError || len(respMsg.Answers) != 1 {
		t.Fatalf("custom-cert DoT reply = (%+v, %v)", respMsg, err)
	}
	if qs := customMTLS.Queries(); len(qs) != 1 || qs[0].TLS == nil || qs[0].TLS.PeerCertificates[0].Subject.CommonName != "custom-dns-client" {
		t.Fatalf("custom-cert DoT RecordedQuery = %+v", qs)
	}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected IssueClientCert panic", name)
			}
		}()
		fn()
	}

	unstarted := NewUnstartedServer()
	assertPanics("unstarted", func() { _ = unstarted.IssueClientCert("x") })

	udp := NewTestUDPServer(t)
	assertPanics("plaintext_udp", func() { _ = udp.IssueClientCert("x") })

	oneWay := NewTestTLSServer(t)
	assertPanics("one_way_tls", func() { _ = oneWay.IssueClientCert("x") })

	anyAuth := NewUnstartedServer()
	anyAuth.mode = modeTLS
	anyAuth.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	anyAuth.Start()
	t.Cleanup(anyAuth.Close)
	assertPanics("require_any_client_cert", func() { _ = anyAuth.IssueClientCert("x") })

	customCA := NewUnstartedServer()
	customCA.mode = modeTLS
	customCA.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  rootPool,
	}
	customCA.Start()
	t.Cleanup(customCA.Close)
	assertPanics("custom_client_cas", func() { _ = customCA.IssueClientCert("x") })
}
