package syslogtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/tlstest"
	"github.com/amikai/testkit/wiretest"
)

func assertSyslogMTLSRejected(t *testing.T, addr string, cfg *tls.Config) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		var ne net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("syslog TLS dial timed out instead of rejecting handshake: %v", err)
		}
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, rerr := c.Read(one[:])
	if rerr == nil {
		t.Fatal("expected syslog mTLS connection to be rejected, but Read succeeded")
	}
	var ne net.Error
	if errors.Is(rerr, os.ErrDeadlineExceeded) || (errors.As(rerr, &ne) && ne.Timeout()) {
		t.Fatalf("syslog mTLS rejection check timed out (server kept connection open): %v", rerr)
	}
}

func TestSyslogMTLSConstructorsOnMessageIsolationAndRejections(t *testing.T) {
	t.Parallel()

	if NewTestUDPServer(t).CertPool() != nil {
		t.Fatal("UDP syslog server must return nil CertPool")
	}

	standalone := NewMTLSServer()
	if standalone.CertPool() == nil {
		standalone.Close()
		t.Fatal("NewMTLSServer CertPool() returned nil")
	}
	standalone.Close()

	srv := NewTestMTLSServer(t)

	noCertCfg := srv.ClientTLSConfig()
	noCertCfg.Certificates = nil
	assertSyslogMTLSRejected(t, srv.Addr, noCertCfg)

	other := NewTestMTLSServer(t)
	badCfg := srv.ClientTLSConfig()
	badCfg.Certificates = []tls.Certificate{other.IssueClientCert("rogue-sensor")}
	assertSyslogMTLSRejected(t, srv.Addr, badCfg)

	var hookDone atomic.Bool
	hookCh := make(chan struct{})
	srv.SetOnMessage(func(m Message) {
		if m.TLS == nil || len(m.TLS.PeerCertificates) == 0 {
			t.Errorf("OnMessage missing Message.TLS: %+v", m.TLS)
		} else {
			m.TLS.PeerCertificates[0].Subject.CommonName = "hook-mutated"
			m.TLS.PeerCertificates[0].Raw[0] ^= 0xff
			m.TLS.PeerCertificates[0] = nil
			if len(m.TLS.LocalCertificate) > 0 {
				clear(m.TLS.LocalCertificate[0])
			}
		}
		if hookDone.CompareAndSwap(false, true) {
			close(hookCh)
		}
	})

	sensorCfg := srv.ClientTLSConfig()
	sensorCfg.Certificates = []tls.Certificate{srv.IssueClientCert("sensor-07")}
	conn, err := tls.Dial("tcp", srv.Addr, sensorCfg)
	if err != nil {
		t.Fatalf("tls.Dial(sensor-07): %v", err)
	}
	defer conn.Close()

	payload := "<14>1 2026-12-22T00:00:00Z sensor07 app - MTLS_HELPER - ok"
	if _, err := fmt.Fprintf(conn, "%d %s", len(payload), payload); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	msg, err := srv.WaitFor(ctx, func(m Message) bool { return m.MsgID == "MTLS_HELPER" })
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-hookCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for OnMessage hook")
	}

	if msg.TLS == nil || len(msg.TLS.PeerCertificates) != 1 || msg.TLS.PeerCertificates[0].Subject.CommonName != "sensor-07" {
		t.Fatalf("Message.TLS PeerCertificates = %+v", msg.TLS)
	}
	wantDER := srv.Certificate().Raw
	if len(msg.TLS.LocalCertificate) != 1 || !bytes.Equal(msg.TLS.LocalCertificate[0], wantDER) {
		t.Fatal("Message.TLS.LocalCertificate does not match Server.Certificate().Raw")
	}
	clear(msg.TLS.LocalCertificate[0])
	msg.TLS.PeerCertificates[0].Subject.CommonName = "caller-mutated"

	stored := srv.Messages()
	if len(stored) != 1 || stored[0].TLS.PeerCertificates[0].Subject.CommonName != "sensor-07" || !bytes.Equal(stored[0].TLS.LocalCertificate[0], wantDER) {
		t.Fatalf("stored Message.TLS corrupted by OnMessage or caller mutation: %+v", stored[0].TLS)
	}
}

type nilAddrSyslogListener struct {
	*wiretest.PipeListener
}

func (nilAddrSyslogListener) Addr() net.Addr { return nil }

func TestSyslogNilAddrOrderingCustomServerCertAndPanicGuards(t *testing.T) {
	t.Parallel()

	badLnSrv := NewUnstartedServer()
	badLnSrv.Listener = nilAddrSyslogListener{PipeListener: wiretest.NewPipeListener()}
	badLnSrv.TLS = &tls.Config{}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected Start to panic on nil Listener.Addr()")
			}
		}()
		badLnSrv.Start()
	}()
	if badLnSrv.Certificate() != nil || badLnSrv.CertPool() != nil || badLnSrv.ClientTLSConfig() != nil {
		t.Fatal("Start panic on nil Listener.Addr() leaked generated PKI on unstarted Server")
	}

	customSrvCert, customSrvLeaf, err := tlstest.GenerateLoopbackCert("syslogtest")
	if err != nil {
		t.Fatal(err)
	}
	ln := wiretest.NewPipeListener()
	customMTLS := NewUnstartedServer()
	customMTLS.Listener = ln
	customMTLS.TLS = &tls.Config{
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	customMTLS.Start()
	t.Cleanup(customMTLS.Close)

	if customMTLS.Certificate() != nil || customMTLS.CertPool() != nil || customMTLS.ClientTLSConfig() != nil {
		t.Fatal("custom server cert must return nil Certificate, CertPool, and ClientTLSConfig")
	}
	issued := customMTLS.IssueClientCert("custom-syslog-peer")
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	raw, err := ln.DialContext(t.Context(), "tcp", customMTLS.Addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{issued},
	})
	defer tc.Close()

	payload := "<14>1 2026-12-22T00:00:00Z custompeer app - CUSTOM_SRV - delivered"
	if _, err := fmt.Fprintf(tc, "%d %s", len(payload), payload); err != nil {
		t.Fatalf("write syslog frame over custom-cert mTLS failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	msgs, err := customMTLS.Wait(ctx, 1)
	if err != nil {
		t.Fatalf("Wait(1) over custom-cert syslog mTLS failed: %v", err)
	}
	if msgs[0].MsgID != "CUSTOM_SRV" || msgs[0].TLS == nil || msgs[0].TLS.PeerCertificates[0].Subject.CommonName != "custom-syslog-peer" {
		t.Fatalf("custom-cert syslog Message = %+v", msgs[0])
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
	anyAuth.Listener = wiretest.NewPipeListener()
	anyAuth.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	anyAuth.Start()
	t.Cleanup(anyAuth.Close)
	assertPanics("require_any_client_cert", func() { _ = anyAuth.IssueClientCert("x") })

	customCA := NewUnstartedServer()
	customCA.Listener = wiretest.NewPipeListener()
	customCA.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  rootPool,
	}
	customCA.Start()
	t.Cleanup(customCA.Close)
	assertPanics("custom_client_cas", func() { _ = customCA.IssueClientCert("x") })
}
