package modbustest

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/amikai/antlion/internal/tlstest"
	"github.com/amikai/antlion/wiretest"
)

func exchangeModbusFrame(t *testing.T, conn net.Conn, txID uint16, unitID uint8, fn FunctionCode, data []byte) Frame {
	t.Helper()
	wire, err := (Frame{
		Header:   MBAPHeader{TransactionID: txID, UnitID: unitID},
		Function: fn,
		Data:     data,
	}).MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	resp, _, err := ReadFrame(conn, MaxPDULength)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	return resp
}

func assertModbusMTLSRejected(t *testing.T, addr string, cfg *tls.Config) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		var ne net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("MBAPS TLS dial timed out instead of rejecting handshake: %v", err)
		}
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, rerr := c.Read(one[:])
	if rerr == nil {
		t.Fatal("expected MBAPS mTLS connection to be rejected, but Read succeeded")
	}
	var ne net.Error
	if errors.Is(rerr, os.ErrDeadlineExceeded) || (errors.As(rerr, &ne) && ne.Timeout()) {
		t.Fatalf("MBAPS mTLS rejection check timed out (server kept connection open): %v", rerr)
	}
}

func TestModbusMTLSAndRoleAuthorization(t *testing.T) {
	t.Parallel()

	if NewTLSServer(t).Certificate() == nil {
		t.Fatal("NewTLSServer Certificate() returned nil")
	}

	srv := NewMTLSServer(t)
	if srv.CertPool() == nil {
		t.Fatal("NewMTLSServer CertPool() returned nil")
	}
	srv.SetHoldingRegisters(10, 0x1111)

	var hookMu sync.Mutex
	var hookSawCN, hookSawRole string
	srv.SetOnRequest(func(ex *Exchange) {
		if ex.TLS != nil && len(ex.TLS.PeerCertificates) > 0 {
			role := ex.ClientRole()
			hookMu.Lock()
			hookSawCN = ex.TLS.PeerCertificates[0].Subject.CommonName
			hookSawRole = role
			hookMu.Unlock()

			// Enforce RBAC using Modbus/TCP Security Role OID before mutating hook copy.
			if ex.Request.Function == FuncWriteSingleRegister && role != "Operator" {
				ex.ReplyException(ExceptionIllegalFunction)
			}

			// Attempt to corrupt hook TLSState in-place; RecordedRequest.TLS must stay intact.
			ex.TLS.PeerCertificates[0].Subject.CommonName = "hook-mutated"
			ex.TLS.PeerCertificates[0].Raw[0] ^= 0xff
			ex.TLS.PeerCertificates[0].Extensions = nil
			ex.TLS.PeerCertificates[0] = nil
		}
	})

	// 1. Missing client certificate is rejected.
	noCertCfg := srv.ClientTLSConfig()
	noCertCfg.Certificates = nil
	assertModbusMTLSRejected(t, srv.Addr, noCertCfg)

	// 2. Client certificate signed by a different CA is rejected.
	other := NewMTLSServer(t)
	badCfg := srv.ClientTLSConfig()
	badCfg.Certificates = []tls.Certificate{other.IssueClientCert("rogue-plc")}
	assertModbusMTLSRejected(t, srv.Addr, badCfg)

	// 3. Viewer role certificate can read registers, but write is denied by hook.
	viewerCfg := srv.ClientTLSConfig()
	viewerCfg.Certificates = []tls.Certificate{srv.IssueClientCertWithRole("hmi-viewer-01", "Viewer")}
	viewerConn, err := tls.Dial("tcp", srv.Addr, viewerCfg)
	if err != nil {
		t.Fatalf("tls.Dial(viewer): %v", err)
	}
	defer viewerConn.Close()
	_ = viewerConn.SetDeadline(time.Now().Add(2 * time.Second))

	readResp := exchangeModbusFrame(t, viewerConn, 1, 1, FuncReadHoldingRegisters, u16Pair(10, 1))
	if readResp.IsException() || len(readResp.Data) != 3 || readResp.Data[1] != 0x11 || readResp.Data[2] != 0x11 {
		t.Fatalf("viewer read failed: %+v", readResp)
	}
	writeDenied := exchangeModbusFrame(t, viewerConn, 2, 1, FuncWriteSingleRegister, u16Pair(10, 0x9999))
	if writeDenied.Exception() != ExceptionIllegalFunction {
		t.Fatalf("viewer write exception = %v, want IllegalFunction", writeDenied.Exception())
	}
	if got := srv.HoldingRegisters(10, 1)[0]; got != 0x1111 {
		t.Fatalf("denied viewer write still mutated register to 0x%04X", got)
	}

	hookMu.Lock()
	gotCN, gotRole := hookSawCN, hookSawRole
	hookMu.Unlock()
	if gotCN != "hmi-viewer-01" || gotRole != "Viewer" {
		t.Fatalf("hook saw CN=%q Role=%q, want hmi-viewer-01 / Viewer", gotCN, gotRole)
	}

	// 4. Operator role certificate is permitted to write.
	opCfg := srv.ClientTLSConfig()
	opCfg.Certificates = []tls.Certificate{srv.IssueClientCertWithRole("eng-station-01", "Operator")}
	opConn, err := tls.Dial("tcp", srv.Addr, opCfg)
	if err != nil {
		t.Fatalf("tls.Dial(operator): %v", err)
	}
	defer opConn.Close()
	_ = opConn.SetDeadline(time.Now().Add(2 * time.Second))

	writeOK := exchangeModbusFrame(t, opConn, 3, 1, FuncWriteSingleRegister, u16Pair(10, 0x2222))
	if writeOK.IsException() || srv.HoldingRegisters(10, 1)[0] != 0x2222 {
		t.Fatalf("operator write failed: resp=%+v reg=0x%04X", writeOK, srv.HoldingRegisters(10, 1)[0])
	}

	// 5. Verify RecordedRequest.TLS and ClientRole() were not corrupted by hook or caller mutation.
	reqs := srv.Requests()
	if len(reqs) != 3 {
		t.Fatalf("len(Requests) = %d, want 3", len(reqs))
	}
	if reqs[0].ClientRole() != "Viewer" || reqs[2].ClientRole() != "Operator" {
		t.Fatalf("recorded roles = (%q, %q), want (Viewer, Operator)", reqs[0].ClientRole(), reqs[2].ClientRole())
	}
	reqs[0].TLS.PeerCertificates[0].Subject.CommonName = "caller-mutated"
	reqs[0].TLS.PeerCertificates[0].Extensions = nil
	reqs[0].TLS.PeerCertificates[0] = nil
	reqs[0].TLS.VerifiedChains[0][0].Extensions = nil
	reqs[0].TLS.VerifiedChains[0][0] = nil
	fresh := srv.Requests()
	if fresh[0].TLS.PeerCertificates[0] == nil ||
		fresh[0].TLS.PeerCertificates[0].Subject.CommonName != "hmi-viewer-01" ||
		fresh[0].ClientRole() != "Viewer" {
		t.Fatal("mutating Requests()[0].TLS corrupted stored RecordedRequest")
	}

	// 6. Plaintext TCP records nil TLS and empty ClientRole().
	plain := NewServer(t)
	plainConn, err := net.DialTimeout("tcp", plain.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer plainConn.Close()
	_ = plainConn.SetDeadline(time.Now().Add(time.Second))
	_ = exchangeModbusFrame(t, plainConn, 1, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
	pReqs := plain.Requests()
	if len(pReqs) != 1 || pReqs[0].TLS != nil || pReqs[0].ClientRole() != "" {
		t.Fatalf("expected nil TLS on plaintext request, got %+v", pReqs)
	}
}

func TestModbusIssueClientCertCustomServerCertAndPanicGuards(t *testing.T) {
	t.Parallel()

	customSrvCert, customSrvLeaf, err := tlstest.GenerateLoopbackCert("modbustest")
	if err != nil {
		t.Fatal(err)
	}
	ln := wiretest.NewPipeListener()
	customMTLS := NewUnstartedServer(t)
	customMTLS.Listener = ln
	customMTLS.SetHoldingRegisters(0, 777)
	customMTLS.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	customMTLS.Start()

	if customMTLS.Certificate() != nil || customMTLS.CertPool() != nil || customMTLS.ClientTLSConfig() != nil {
		t.Fatal("custom server cert must return nil Certificate, CertPool, and ClientTLSConfig")
	}
	issued := customMTLS.IssueClientCertWithRole("custom-mbaps-client", "Maintainer")
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	raw, err := ln.DialContext(t.Context(), "tcp", customMTLS.Addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{issued},
	})
	defer tc.Close()

	resp := exchangeModbusFrame(t, tc, 91, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
	if resp.IsException() {
		t.Fatalf("custom-cert MBAPS read failed: %+v", resp)
	}
	if reqs := customMTLS.Requests(); len(reqs) != 1 || reqs[0].ClientRole() != "Maintainer" {
		t.Fatalf("custom-cert MBAPS RecordedRequest = %+v", reqs)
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
	assertPanics("unstarted", func() { _ = unstarted.IssueClientCert("x") })
	assertPanics("unstarted_role", func() { _ = unstarted.IssueClientCertWithRole("x", "Viewer") })

	plain := NewServer(t)
	assertPanics("plaintext", func() { _ = plain.IssueClientCert("x") })

	oneWay := NewTLSServer(t)
	assertPanics("one_way_tls", func() { _ = oneWay.IssueClientCert("x") })

	anyAuth := NewUnstartedServer(t)
	anyAuth.Listener = wiretest.NewPipeListener()
	anyAuth.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAnyClientCert,
	}
	anyAuth.Start()
	assertPanics("require_any_client_cert", func() { _ = anyAuth.IssueClientCert("x") })

	customCA := NewUnstartedServer(t)
	customCA.Listener = wiretest.NewPipeListener()
	customCA.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  rootPool,
	}
	customCA.Start()
	assertPanics("custom_client_cas", func() { _ = customCA.IssueClientCert("x") })
}

func TestClientRoleRequiresVerifiedChains(t *testing.T) {
	t.Parallel()

	otherMTLS := NewMTLSServer(t)
	rogueCert := otherMTLS.IssueClientCertWithRole("unverified-operator", "Operator")

	for _, mode := range []tls.ClientAuthType{tls.RequestClientCert, tls.RequireAnyClientCert} {
		pipeLn := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.Listener = pipeLn
		srv.TLS = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ClientAuth: mode,
		}

		var hookRole string
		var hookPeerCerts, hookVerifiedChains int
		srv.SetOnRequest(func(ex *Exchange) {
			hookRole = ex.ClientRole()
			if ex.TLS != nil {
				hookPeerCerts = len(ex.TLS.PeerCertificates)
				hookVerifiedChains = len(ex.TLS.VerifiedChains)
			}
		})
		srv.Start()

		cliCfg := srv.ClientTLSConfig()
		cliCfg.Certificates = []tls.Certificate{rogueCert}
		rawConn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("mode=%v DialContext: %v", mode, err)
		}
		tc := tls.Client(rawConn, cliCfg)
		resp := exchangeModbusFrame(t, tc, 1, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
		_ = tc.Close()
		if resp.IsException() {
			t.Fatalf("mode=%v unexpected exception: %+v", mode, resp)
		}

		if hookPeerCerts != 1 || hookVerifiedChains != 0 {
			t.Fatalf("mode=%v PeerCertificates=%d VerifiedChains=%d, want 1 and 0", mode, hookPeerCerts, hookVerifiedChains)
		}
		if hookRole != "" {
			t.Fatalf("mode=%v Exchange.ClientRole() = %q on unverified cert, want empty string", mode, hookRole)
		}
		reqs := srv.Requests()
		if len(reqs) != 1 || reqs[0].ClientRole() != "" {
			t.Fatalf("mode=%v RecordedRequest.ClientRole() = %q on unverified cert, want empty string", mode, reqs[0].ClientRole())
		}
	}
}

func TestModbusStartPanicsOnTLSBelow12(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"MinVersion_TLS10", &tls.Config{MinVersion: tls.VersionTLS10}},
		{"MinVersion_TLS11", &tls.Config{MinVersion: tls.VersionTLS11}},
		{"MaxVersion_TLS11", &tls.Config{MaxVersion: tls.VersionTLS11}},
		{"MinAndMax_Below12", &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ln := wiretest.NewPipeListener()
			defer ln.Close()
			srv := NewUnstartedServer(t)
			srv.Listener = ln
			srv.TLS = tc.cfg
			defer func() {
				if recover() == nil {
					t.Fatalf("%s: expected Start panic for TLS below 1.2", tc.name)
				}
			}()
			srv.Start()
		})
	}

	// TLS 1.2 and TLS 1.3 configurations start cleanly.
	for _, minVer := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.Listener = ln
		srv.TLS = &tls.Config{MinVersion: minVer}
		srv.Start()
		srv.Close()
	}
}
