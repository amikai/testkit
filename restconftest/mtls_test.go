package restconftest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/amikai/testkit/internal/tlstest"
	"github.com/amikai/testkit/wiretest"
)

func makeSelfSignedRESTCONFClientCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"SelfSignedClientOrg"}},
		NotBefore:             tlstest.CertNotBefore,
		NotAfter:              tlstest.CertNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func TestRESTCONFMTLSClientCertAuthSSEAndTLSRecording(t *testing.T) {
	t.Parallel()

	if NewTestServer(t).CertPool() != nil {
		t.Fatal("plaintext HTTP server must return nil CertPool")
	}
	standalone := NewMTLSServer()
	if standalone.CertPool() == nil {
		standalone.Close()
		t.Fatal("NewMTLSServer CertPool() returned nil")
	}
	standalone.Close()

	srv := NewTestMTLSServer(t)
	srv.SetResource("ietf-system:system", []byte(`{"hostname":"mtls-core"}`))
	srv.SetClientCertUser("alice")

	srv.SetOnRequest(func(ex *Exchange) {
		if ex.TLS == nil || len(ex.TLS.PeerCertificates) == 0 {
			t.Errorf("Exchange.TLS missing PeerCertificates: %+v", ex.TLS)
			return
		}
		ex.TLS.PeerCertificates[0].Subject.CommonName = "hook-mutated"
		ex.TLS.PeerCertificates[0] = nil
	})

	makeClient := func(cfg *tls.Config) *http.Client {
		tr := &http.Transport{TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr}
	}

	respDefault, err := srv.Client().Get(srv.URL + "/restconf/data/ietf-system:system")
	if err != nil {
		t.Fatalf("default mTLS Client().Get failed handshake: %v", err)
	}
	_, _ = io.Copy(io.Discard, respDefault.Body)
	respDefault.Body.Close()
	if respDefault.StatusCode != http.StatusUnauthorized || respDefault.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("unauthorized CRUD status=%d www-auth=%q, want (401, empty)",
			respDefault.StatusCode, respDefault.Header.Get("WWW-Authenticate"))
	}

	sseUnauthReq, _ := http.NewRequest("GET", srv.URL+"/restconf/streams/NETCONF", nil)
	sseUnauthReq.Header.Set("Accept", MediaTypeEventStream)
	sseUnauthResp, err := srv.Client().Do(sseUnauthReq)
	if err != nil {
		t.Fatalf("default mTLS SSE GET failed handshake: %v", err)
	}
	_, _ = io.Copy(io.Discard, sseUnauthResp.Body)
	sseUnauthResp.Body.Close()
	if sseUnauthResp.StatusCode != http.StatusUnauthorized || sseUnauthResp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("unauthorized SSE status=%d www-auth=%q, want (401, empty)",
			sseUnauthResp.StatusCode, sseUnauthResp.Header.Get("WWW-Authenticate"))
	}

	emptyCNCfg := srv.ClientTLSConfig()
	emptyCNCfg.Certificates = []tls.Certificate{srv.IssueClientCert("")}
	respEmptyCN, err := makeClient(emptyCNCfg).Get(srv.URL + "/restconf/data/ietf-system:system")
	if err != nil {
		t.Fatalf("empty-CN mTLS GET failed handshake: %v", err)
	}
	_, _ = io.Copy(io.Discard, respEmptyCN.Body)
	respEmptyCN.Body.Close()
	if respEmptyCN.StatusCode != http.StatusUnauthorized {
		t.Fatalf("empty-CN status = %d, want 401", respEmptyCN.StatusCode)
	}

	aliceCfg := srv.ClientTLSConfig()
	aliceCfg.Certificates = []tls.Certificate{srv.IssueClientCert("alice")}
	aliceCli := makeClient(aliceCfg)

	respAlice, err := aliceCli.Get(srv.URL + "/restconf/data/ietf-system:system")
	if err != nil {
		t.Fatalf("alice mTLS GET: %v", err)
	}
	bodyAlice, _ := io.ReadAll(respAlice.Body)
	respAlice.Body.Close()
	if respAlice.StatusCode != http.StatusOK || string(bodyAlice) != `{"hostname":"mtls-core"}` {
		t.Fatalf("alice GET = (%d, %q)", respAlice.StatusCode, bodyAlice)
	}

	sseGetReq, _ := http.NewRequestWithContext(t.Context(), "GET", srv.URL+"/restconf/streams/NETCONF", nil)
	sseGetReq.Header.Set("Accept", MediaTypeEventStream)
	sseGetResp, err := aliceCli.Do(sseGetReq)
	if err != nil {
		t.Fatalf("alice SSE GET: %v", err)
	}
	if sseGetResp.StatusCode != http.StatusOK {
		sseGetResp.Body.Close()
		t.Fatalf("alice SSE GET status = %d, want 200", sseGetResp.StatusCode)
	}
	if n := srv.Notify([]byte(`{"example:alarm":{"id":"mtls-sse"}}`)); n != 1 {
		sseGetResp.Body.Close()
		t.Fatalf("Notify delivered to %d subscribers, want 1", n)
	}
	br := bufio.NewReader(sseGetResp.Body)
	var sseLines strings.Builder
	for range 4 {
		line, lerr := br.ReadString('\n')
		if lerr != nil {
			sseGetResp.Body.Close()
			t.Fatalf("reading SSE event: %v", lerr)
		}
		sseLines.WriteString(line)
		if line == "\n" && strings.Contains(sseLines.String(), "mtls-sse") {
			break
		}
	}
	_ = sseGetResp.Body.Close()
	if !strings.Contains(sseLines.String(), `"mtls-sse"`) {
		t.Fatalf("SSE payload missing notification: %q", sseLines.String())
	}

	reqs := srv.Requests()
	if len(reqs) != 5 {
		t.Fatalf("len(Requests) = %d, want 5", len(reqs))
	}
	if reqs[0].Authenticated || reqs[0].TLS == nil || reqs[0].TLS.PeerCertificates[0].Subject.CommonName != "client" {
		t.Fatalf("reqs[0] = %+v", reqs[0])
	}
	if reqs[1].Authenticated || reqs[1].TLS == nil || reqs[1].TLS.PeerCertificates[0].Subject.CommonName != "client" {
		t.Fatalf("reqs[1] (unauth SSE) = %+v", reqs[1])
	}
	if reqs[2].Authenticated || reqs[2].TLS == nil || reqs[2].TLS.PeerCertificates[0].Subject.CommonName != "" {
		t.Fatalf("reqs[2] (empty CN) = %+v", reqs[2])
	}
	if !reqs[3].Authenticated || reqs[3].TLS == nil || reqs[3].TLS.PeerCertificates[0].Subject.CommonName != "alice" {
		t.Fatalf("reqs[3] (alice CRUD) = %+v", reqs[3])
	}
	if !reqs[4].Authenticated || reqs[4].TLS == nil || reqs[4].TLS.PeerCertificates[0].Subject.CommonName != "alice" {
		t.Fatalf("reqs[4] (alice SSE GET) = %+v", reqs[4])
	}
	reqs[3].TLS.PeerCertificates[0].Subject.CommonName = "caller-mutated"
	reqs[3].TLS.PeerCertificates[0] = nil
	if fresh := srv.Requests()[3]; fresh.TLS.PeerCertificates[0] == nil || fresh.TLS.PeerCertificates[0].Subject.CommonName != "alice" {
		t.Fatal("mutating Requests()[3].TLS mutated stored RecordedRequest")
	}

	srv.DeleteClientCertUser("alice")
	srv.SetClientCertUser("bob")
	revokedResp, err := aliceCli.Get(srv.URL + "/restconf/data/ietf-system:system")
	if err != nil {
		t.Fatal(err)
	}
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked alice status = %d, want 401", revokedResp.StatusCode)
	}

	noCertCfg := srv.ClientTLSConfig()
	noCertCfg.Certificates = nil
	if r, err := makeClient(noCertCfg).Get(srv.URL + "/restconf/data"); err == nil {
		r.Body.Close()
		t.Fatal("expected mTLS GET without client cert to fail handshake")
	}
	otherSrv := NewTestMTLSServer(t)
	badCACfg := srv.ClientTLSConfig()
	badCACfg.Certificates = []tls.Certificate{otherSrv.IssueClientCert("bob")}
	if r, err := makeClient(badCACfg).Get(srv.URL + "/restconf/data"); err == nil {
		r.Body.Close()
		t.Fatal("expected mTLS GET with untrusted CA cert to fail handshake")
	}
}

func TestRESTCONFRequireAnyAndRequestClientCertSelfSignedAndVerifyIfGiven(t *testing.T) {
	t.Parallel()

	// Truly self-signed client certificate whose Issuer DN is NOT "testkit client CA":
	// verifies that RequestClientCert and RequireAnyClientCert do NOT inject ClientCAs
	// into AcceptableCAs, while RESTCONF checkAuth still rejects empty VerifiedChains.
	selfSignedAlice := makeSelfSignedRESTCONFClientCert(t, "alice")

	synctest.Test(t, func(t *testing.T) {
		for _, mode := range []tls.ClientAuthType{tls.RequestClientCert, tls.RequireAnyClientCert} {
			ln := wiretest.NewPipeListener()
			anySrv := NewUnstartedServer()
			anySrv.Listener = ln
			anySrv.TLS = &tls.Config{ClientAuth: mode}
			anySrv.SetClientCertUser("alice")
			anySrv.SetResource("example:sec", []byte(`{"ok":true}`))
			anySrv.Start()

			spoofTr := anySrv.Client().Transport.(*http.Transport).Clone()
			spoofTr.TLSClientConfig.Certificates = []tls.Certificate{selfSignedAlice}
			spoofCli := &http.Client{Transport: spoofTr}

			r401, err := spoofCli.Get(anySrv.URL + "/restconf/data/example:sec")
			if err != nil {
				spoofTr.CloseIdleConnections()
				anySrv.Close()
				t.Fatalf("mode=%v GET with self-signed client cert failed handshake: %v", mode, err)
			}
			_, _ = io.Copy(io.Discard, r401.Body)
			r401.Body.Close()
			if r401.StatusCode != http.StatusUnauthorized {
				spoofTr.CloseIdleConnections()
				anySrv.Close()
				t.Fatalf("mode=%v unverified self-signed client cert with matching CN=alice returned %d, want 401", mode, r401.StatusCode)
			}
			reqs := anySrv.Requests()
			if len(reqs) != 1 || reqs[0].Authenticated || len(reqs[0].TLS.PeerCertificates) != 1 || reqs[0].TLS.PeerCertificates[0].Subject.CommonName != "alice" || len(reqs[0].TLS.VerifiedChains) != 0 {
				spoofTr.CloseIdleConnections()
				anySrv.Close()
				t.Fatalf("mode=%v unexpected RecordedRequest: %+v", mode, reqs)
			}
			spoofTr.CloseIdleConnections()
			anySrv.Close()
		}

		ln2 := wiretest.NewPipeListener()
		optSrv := NewUnstartedServer()
		optSrv.Listener = ln2
		optSrv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven}
		optSrv.SetClientCertUser("cert-admin")
		optSrv.SetToken("fallback-tok")
		optSrv.SetResource("example:opt", []byte(`{"v":1}`))
		optSrv.Start()
		defer optSrv.Close()

		noCertTr := optSrv.Client().Transport.(*http.Transport).Clone()
		noCertTr.TLSClientConfig.Certificates = nil
		noCertCli := &http.Client{Transport: noCertTr}
		defer noCertTr.CloseIdleConnections()

		rNoAuth, err := noCertCli.Get(optSrv.URL + "/restconf/data/example:opt")
		if err != nil {
			t.Fatal(err)
		}
		rNoAuth.Body.Close()
		if rNoAuth.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(rNoAuth.Header.Get("WWW-Authenticate"), "Bearer ") {
			t.Fatalf("no-cert without token = (%d, %q), want (401, Bearer)", rNoAuth.StatusCode, rNoAuth.Header.Get("WWW-Authenticate"))
		}

		tokReq, _ := http.NewRequest("GET", optSrv.URL+"/restconf/data/example:opt", nil)
		tokReq.Header.Set("Authorization", "Bearer fallback-tok")
		rTok, err := noCertCli.Do(tokReq)
		if err != nil {
			t.Fatal(err)
		}
		rTok.Body.Close()
		if rTok.StatusCode != http.StatusOK {
			t.Fatalf("Bearer fallback status = %d, want 200", rTok.StatusCode)
		}

		certTr := optSrv.Client().Transport.(*http.Transport).Clone()
		certTr.TLSClientConfig.Certificates = []tls.Certificate{optSrv.IssueClientCert("cert-admin")}
		certCli := &http.Client{Transport: certTr}
		defer certTr.CloseIdleConnections()

		rCert, err := certCli.Get(optSrv.URL + "/restconf/data/example:opt")
		if err != nil {
			t.Fatal(err)
		}
		rCert.Body.Close()
		if rCert.StatusCode != http.StatusOK {
			t.Fatalf("cert-admin status = %d, want 200", rCert.StatusCode)
		}
	})
}

func TestRESTCONFIssueClientCertCustomServerCertAndPanicGuards(t *testing.T) {
	t.Parallel()

	customSrvCert, customSrvLeaf, err := tlstest.GenerateLoopbackCert("restconftest")
	if err != nil {
		t.Fatal(err)
	}
	customMTLS := NewUnstartedServer()
	customMTLS.TLS = &tls.Config{
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	customMTLS.SetClientCertUser("custom-ops")
	customMTLS.Start()
	t.Cleanup(customMTLS.Close)

	if customMTLS.Certificate() != nil || customMTLS.CertPool() != nil || customMTLS.ClientTLSConfig() != nil {
		t.Fatal("custom server cert must return nil Certificate, CertPool, and ClientTLSConfig")
	}
	issued := customMTLS.IssueClientCert("custom-ops")
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      rootPool,
			ServerName:   "localhost",
			Certificates: []tls.Certificate{issued},
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	resp, err := (&http.Client{Transport: tr}).Get(customMTLS.URL + "/restconf/yang-library-version")
	if err != nil {
		t.Fatalf("custom server cert + IssueClientCert HTTPS GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic", name)
			}
		}()
		fn()
	}

	assertPanics("empty_client_cert_user", func() { customMTLS.SetClientCertUser("") })

	unstarted := NewUnstartedServer()
	assertPanics("unstarted", func() { _ = unstarted.IssueClientCert("x") })

	httpSrv := NewTestServer(t)
	assertPanics("plaintext_http", func() { _ = httpSrv.IssueClientCert("x") })

	oneWay := NewTestTLSServer(t)
	assertPanics("one_way_https", func() { _ = oneWay.IssueClientCert("x") })

	anyAuth := NewUnstartedServer()
	anyAuth.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	anyAuth.Start()
	t.Cleanup(anyAuth.Close)
	assertPanics("require_any_client_cert", func() { _ = anyAuth.IssueClientCert("x") })

	customCA := NewUnstartedServer()
	customCA.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  rootPool,
	}
	customCA.Start()
	t.Cleanup(customCA.Close)
	assertPanics("custom_client_cas", func() { _ = customCA.IssueClientCert("x") })
}
