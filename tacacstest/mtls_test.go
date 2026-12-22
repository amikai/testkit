package tacacstest_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
	"github.com/amikai/testkit/tacacstest"
	"github.com/amikai/testkit/wiretest"
)

func assertTACACSMTLSRejected(t *testing.T, addr string, cfg *tls.Config) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		var ne net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("TACACS+ TLS dial timed out instead of rejecting handshake: %v", err)
		}
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, rerr := c.Read(one[:])
	if rerr == nil {
		t.Fatal("expected TACACS+ mTLS connection to be rejected, but Read succeeded")
	}
	var ne net.Error
	if errors.Is(rerr, os.ErrDeadlineExceeded) || (errors.As(rerr, &ne) && ne.Timeout()) {
		t.Fatalf("TACACS+ mTLS rejection check timed out (server kept connection open): %v", rerr)
	}
}

func TestTACACSMTLSAndTLSConnectionStateRecording(t *testing.T) {
	t.Parallel()

	standalone := tacacstest.NewMTLSServer()
	if standalone.CertPool() == nil {
		standalone.Close()
		t.Fatal("NewMTLSServer CertPool() returned nil")
	}
	standalone.Close()

	srv := tacacstest.NewTestMTLSServer(t)
	srv.SetUser("alice", "pw", tacacstest.WithPrivLevel(15))

	var hookMu sync.Mutex
	var hookSawCN string
	srv.SetOnPacket(func(ex *tacacstest.Exchange) {
		if ex.TLS && ex.TLSState != nil && len(ex.TLSState.PeerCertificates) > 0 {
			hookMu.Lock()
			hookSawCN = ex.TLSState.PeerCertificates[0].Subject.CommonName
			hookMu.Unlock()
			ex.TLSState.PeerCertificates[0].Subject.CommonName = "hook-mutated"
			ex.TLSState.PeerCertificates[0].Raw[0] ^= 0xff
			ex.TLSState.PeerCertificates[0] = nil
		}
	})

	noCertCfg := srv.ClientTLSConfig()
	noCertCfg.Certificates = nil
	assertTACACSMTLSRejected(t, srv.Addr, noCertCfg)

	other := tacacstest.NewTestMTLSServer(t)
	badCfg := srv.ClientTLSConfig()
	badCfg.Certificates = []tls.Certificate{other.IssueClientCert("rogue-nas")}
	assertTACACSMTLSRejected(t, srv.Addr, badCfg)

	nasCfg := srv.ClientTLSConfig()
	nasCfg.Certificates = []tls.Certificate{srv.IssueClientCert("nas-core-01")}
	conn, err := tls.Dial("tcp", srv.Addr, nasCfg)
	if err != nil {
		t.Fatalf("tls.Dial(nas-core-01): %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	body, _ := (tacacstest.AuthorRequest{User: "alice", Args: []string{"service=shell"}}).Encode()
	_, rb := exchangeFrame(t, conn, "", tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthorization,
		SeqNo:     1,
		Flags:     tacacstest.FlagSingleConnect | tacacstest.FlagUnencrypted,
		SessionID: 801,
	}, body)
	if resp, err := tacacstest.DecodeAuthorResponse(rb); err != nil || resp.Status != tacacstest.AuthorStatusPassAdd {
		t.Fatalf("AuthorResponse = (%+v, %v)", resp, err)
	}

	hookMu.Lock()
	gotHookCN := hookSawCN
	hookMu.Unlock()
	if gotHookCN != "nas-core-01" {
		t.Fatalf("Exchange.TLSState CN = %q, want nas-core-01", gotHookCN)
	}
	recs := srv.Records()
	if len(recs) != 1 || recs[0].TLS == nil || len(recs[0].TLS.PeerCertificates) != 1 {
		t.Fatalf("Record.TLS missing or corrupted by hook: %+v", recs)
	}
	if got := recs[0].TLS.PeerCertificates[0].Subject.CommonName; got != "nas-core-01" {
		t.Fatalf("Record.TLS CN = %q, want nas-core-01", got)
	}
	recs[0].TLS.PeerCertificates[0].Subject.CommonName = "caller-mutated"
	recs[0].TLS.PeerCertificates[0] = nil
	if again := srv.Records(); again[0].TLS.PeerCertificates[0] == nil || again[0].TLS.PeerCertificates[0].Subject.CommonName != "nas-core-01" {
		t.Fatal("mutating Records()[0].TLS mutated stored Record")
	}

	plainSrv := tacacstest.NewUnstartedServer()
	plainSrv.AllowUnencrypted = true
	plainSrv.Start()
	t.Cleanup(plainSrv.Close)
	plainConn, err := net.DialTimeout("tcp", plainSrv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer plainConn.Close()
	_ = plainConn.SetDeadline(time.Now().Add(time.Second))
	_, _ = exchangeFrame(t, plainConn, "", tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthorization,
		SeqNo:     1,
		Flags:     tacacstest.FlagUnencrypted,
		SessionID: 802,
	}, body)
	if pRecs := plainSrv.Records(); len(pRecs) != 1 || pRecs[0].TLS != nil {
		t.Fatalf("expected nil Record.TLS on plaintext TCP, got %+v", pRecs)
	}
}

func TestTACACSIssueClientCertCustomServerCertAndPanicGuards(t *testing.T) {
	t.Parallel()

	customSrvCert, customSrvLeaf, err := tlstest.GenerateLoopbackCert("tacacstest")
	if err != nil {
		t.Fatal(err)
	}
	ln := wiretest.NewPipeListener()
	customMTLS := tacacstest.NewUnstartedServer()
	customMTLS.Listener = ln
	customMTLS.AllowUnencrypted = true
	customMTLS.SetUser("alice", "pw", tacacstest.WithPrivLevel(15))
	customMTLS.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	customMTLS.Start()
	t.Cleanup(customMTLS.Close)

	if customMTLS.Certificate() != nil || customMTLS.CertPool() != nil || customMTLS.ClientTLSConfig() != nil {
		t.Fatal("custom server cert must return nil Certificate, CertPool, and ClientTLSConfig")
	}
	issued := customMTLS.IssueClientCert("custom-tacacs-nas")
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	raw, err := ln.DialContext(t.Context(), "tcp", customMTLS.Addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{issued},
	})
	defer tc.Close()

	body, _ := (tacacstest.AuthorRequest{User: "alice", Args: []string{"service=shell"}}).Encode()
	_, rb := exchangeFrame(t, tc, "", tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthorization,
		SeqNo:     1,
		Flags:     tacacstest.FlagUnencrypted,
		SessionID: 901,
	}, body)
	if resp, err := tacacstest.DecodeAuthorResponse(rb); err != nil || resp.Status != tacacstest.AuthorStatusPassAdd {
		t.Fatalf("custom-cert TACACS+ AuthorResponse = (%+v, %v)", resp, err)
	}
	if recs := customMTLS.Records(); len(recs) != 1 || recs[0].TLS == nil || recs[0].TLS.PeerCertificates[0].Subject.CommonName != "custom-tacacs-nas" {
		t.Fatalf("custom-cert TACACS+ Record = %+v", recs)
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

	unstarted := tacacstest.NewUnstartedServer()
	assertPanics("unstarted", func() { _ = unstarted.IssueClientCert("x") })

	plain := tacacstest.NewUnstartedServer()
	plain.AllowUnencrypted = true
	plain.Start()
	t.Cleanup(plain.Close)
	assertPanics("plaintext", func() { _ = plain.IssueClientCert("x") })

	oneWay := tacacstest.NewTestTLSServer(t)
	assertPanics("one_way_tls", func() { _ = oneWay.IssueClientCert("x") })

	anyAuth := tacacstest.NewUnstartedServer()
	anyAuth.Listener = wiretest.NewPipeListener()
	anyAuth.AllowUnencrypted = true
	anyAuth.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert,
	}
	anyAuth.Start()
	t.Cleanup(anyAuth.Close)
	assertPanics("require_any_client_cert", func() { _ = anyAuth.IssueClientCert("x") })

	customCA := tacacstest.NewUnstartedServer()
	customCA.Listener = wiretest.NewPipeListener()
	customCA.AllowUnencrypted = true
	customCA.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  rootPool,
	}
	customCA.Start()
	t.Cleanup(customCA.Close)
	assertPanics("custom_client_cas", func() { _ = customCA.IssueClientCert("x") })
}
