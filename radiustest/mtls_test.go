package radiustest

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
	"github.com/amikai/testkit/wiretest"
)

func assertRadSecHandshakeRejected(t *testing.T, addr string, cfg *tls.Config) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		var ne net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("RadSec TLS dial timed out instead of rejecting handshake: %v", err)
		}
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, rerr := c.Read(one[:])
	if rerr == nil {
		t.Fatal("expected RadSec mTLS connection to be rejected, but Read succeeded")
	}
	var ne net.Error
	if errors.Is(rerr, os.ErrDeadlineExceeded) || (errors.As(rerr, &ne) && ne.Timeout()) {
		t.Fatalf("RadSec mTLS rejection check timed out (server kept connection open): %v", rerr)
	}
}

func TestRadSecMTLSAndConnectionStateRecording(t *testing.T) {
	t.Parallel()

	srv := NewMTLSServer(t)
	if srv.CertPool() == nil {
		t.Fatal("NewMTLSServer CertPool() returned nil")
	}
	var hookMu sync.Mutex
	var hookSawCN string
	srv.SetOnPacket(func(ex *Exchange) {
		if ex.TLS != nil && len(ex.TLS.PeerCertificates) > 0 {
			hookMu.Lock()
			hookSawCN = ex.TLS.PeerCertificates[0].Subject.CommonName
			hookMu.Unlock()
			ex.TLS.PeerCertificates[0].Subject.CommonName = "hook-tampered"
			ex.TLS.PeerCertificates[0].Raw[0] ^= 0xff
			ex.TLS.PeerCertificates[0] = nil
		}
	})

	defConn, err := srv.DialTLS(t.Context())
	if err != nil {
		t.Fatalf("mTLS DialTLS failed: %v", err)
	}
	stAuth := [16]byte{1, 2, 3, 4}
	if _, err := defConn.Write(stWireForSecret(t, DefaultRadSecSecret, 1, stAuth)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPacketStream(defConn); err != nil {
		t.Fatal(err)
	}
	_ = defConn.Close()
	hookMu.Lock()
	gotFirstCN := hookSawCN
	hookMu.Unlock()
	if gotFirstCN != "client" {
		t.Fatalf("default DialTLS CN = %q, want client", gotFirstCN)
	}

	noCertCfg := srv.ClientTLSConfig()
	noCertCfg.Certificates = nil
	assertRadSecHandshakeRejected(t, srv.Addr, noCertCfg)

	other := NewMTLSServer(t)
	badCfg := srv.ClientTLSConfig()
	badCfg.Certificates = []tls.Certificate{other.IssueClientCert("rogue-proxy")}
	assertRadSecHandshakeRejected(t, srv.Addr, badCfg)

	srv.ResetRequests()
	edgeCfg := srv.ClientTLSConfig()
	edgeCfg.Certificates = []tls.Certificate{srv.IssueClientCert("radsec-edge-01")}
	edgeConn, err := tls.Dial("tcp", srv.Addr, edgeCfg)
	if err != nil {
		t.Fatalf("tls.Dial(radsec-edge-01): %v", err)
	}
	defer edgeConn.Close()
	if _, err := edgeConn.Write(stWireForSecret(t, DefaultRadSecSecret, 2, stAuth)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPacketStream(edgeConn); err != nil {
		t.Fatal(err)
	}

	reqs := srv.Requests()
	if len(reqs) != 1 || reqs[0].TLS == nil || len(reqs[0].TLS.PeerCertificates) != 1 {
		t.Fatalf("RecordedRequest.TLS missing or corrupted: %+v", reqs)
	}
	if got := reqs[0].TLS.PeerCertificates[0].Subject.CommonName; got != "radsec-edge-01" {
		t.Fatalf("RecordedRequest PeerCertificates CN = %q, want radsec-edge-01", got)
	}
	reqs[0].TLS.PeerCertificates[0].Subject.CommonName = "caller-tampered"
	reqs[0].TLS.PeerCertificates[0] = nil
	if again := srv.Requests(); again[0].TLS.PeerCertificates[0] == nil || again[0].TLS.PeerCertificates[0].Subject.CommonName != "radsec-edge-01" {
		t.Fatal("mutating Requests()[0].TLS mutated stored RecordedRequest")
	}

	udpSrv := NewServer(t, "udp-sec")
	_ = exchangeUDP(t, udpSrv.Addr, stWireForSecret(t, "udp-sec", 3, stAuth))
	if uReqs := udpSrv.Requests(); len(uReqs) != 1 || uReqs[0].TLS != nil {
		t.Fatalf("expected nil TLS on UDP RecordedRequest, got %+v", uReqs)
	}
}

func TestRadSecIssueClientCertCustomServerCertAndPanicGuards(t *testing.T) {
	t.Parallel()

	customSrvCert, customSrvLeaf, err := tlstest.GenerateLoopbackCert("radiustest")
	if err != nil {
		t.Fatal(err)
	}
	customMTLS := NewUnstartedServer(t)
	customMTLS.Secret = DefaultRadSecSecret
	customMTLS.TLS = &tls.Config{
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	customMTLS.Start()

	if customMTLS.Certificate() != nil || customMTLS.CertPool() != nil || customMTLS.ClientTLSConfig() != nil {
		t.Fatal("custom server cert must return nil Certificate, CertPool, and ClientTLSConfig")
	}
	issued := customMTLS.IssueClientCert("custom-radsec-peer")
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	c, err := tls.Dial("tcp", customMTLS.Addr, &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{issued},
	})
	if err != nil {
		t.Fatalf("custom server cert + IssueClientCert RadSec dial failed: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	stAuth := [16]byte{9, 9, 9, 9}
	if _, err := c.Write(stWireForSecret(t, DefaultRadSecSecret, 42, stAuth)); err != nil {
		t.Fatalf("write Status-Server over custom-cert RadSec failed: %v", err)
	}
	rawReply, err := ReadPacketStream(c)
	if err != nil {
		t.Fatalf("read Status-Server reply over custom-cert RadSec failed: %v", err)
	}
	if got := verifySignedResponse(t, rawReply, stAuth, DefaultRadSecSecret, true); got.Code != CodeAccessAccept {
		t.Fatalf("custom-cert RadSec reply = %v, want Access-Accept", got.Code)
	}
	if reqs := customMTLS.Requests(); len(reqs) != 1 || reqs[0].TLS == nil || reqs[0].TLS.PeerCertificates[0].Subject.CommonName != "custom-radsec-peer" {
		t.Fatalf("custom-cert RadSec RecordedRequest = %+v", reqs)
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

	unstarted := NewUnstartedServer(t)
	unstarted.Secret = "sec"
	assertPanics("unstarted", func() { _ = unstarted.IssueClientCert("x") })

	udp := NewServer(t, "sec")
	assertPanics("plaintext_udp", func() { _ = udp.IssueClientCert("x") })

	oneWay := NewTLSServer(t)
	assertPanics("one_way_tls", func() { _ = oneWay.IssueClientCert("x") })

	anyAuth := NewUnstartedServer(t)
	anyAuth.Secret = DefaultRadSecSecret
	anyAuth.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	anyAuth.Start()
	assertPanics("require_any_client_cert", func() { _ = anyAuth.IssueClientCert("x") })

	customCA := NewUnstartedServer(t)
	customCA.Secret = DefaultRadSecSecret
	customCA.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  rootPool,
	}
	customCA.Start()
	assertPanics("custom_client_cas", func() { _ = customCA.IssueClientCert("x") })
}

func TestRadSecHandshakeFailureIsLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		recTB := &recordingTB{TB: t}
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.t = recTB
		srv.Listener = ln
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
		srv.Start()
		defer srv.Close()

		// A client that connects and leaves without a handshake is not logged.
		probe, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = probe.Close()
		synctest.Wait()

		raw, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		cfg := srv.ClientTLSConfig()
		cfg.Certificates = nil
		conn := tls.Client(raw, cfg)
		_ = conn.HandshakeContext(t.Context())
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Fatal("server accepted a client without a certificate")
		}
		synctest.Wait()

		recTB.mu.Lock()
		defer recTB.mu.Unlock()
		if len(recTB.logs) != 1 || !strings.Contains(recTB.logs[0], "TLS handshake from") {
			t.Fatalf("server logs = %q, want one TLS handshake failure", recTB.logs)
		}
		if len(recTB.errors) != 0 {
			t.Fatalf("handshake failure reported as test error: %q", recTB.errors)
		}
	})
}
