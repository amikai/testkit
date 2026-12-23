package tlstest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"strings"
	"testing"
)

func makeSelfSignedClientCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             CertNotBefore,
		NotAfter:              CertNotAfter,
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

func TestSetupServerDecoupledPKIMatrix(t *testing.T) {
	t.Parallel()

	pkiNil, err := SetupServer("pkgtest", nil)
	if err != nil || pkiNil != nil {
		t.Fatalf("SetupServer(nil) = (%v, %v), want (nil, nil)", pkiNil, err)
	}
	if pkiNil.Certificate() != nil || pkiNil.CertPool() != nil || pkiNil.ClientTLSConfig("", 0) != nil {
		t.Fatal("nil *PKI must return nil Certificate, CertPool, and ClientTLSConfig")
	}

	assertIssuePanics := func(name string, p *PKI) {
		t.Helper()
		defer func() {
			r := recover()
			if r == nil {
				t.Fatalf("%s: expected IssueClientCert panic", name)
			}
			if s, ok := r.(string); !ok || !strings.HasPrefix(s, "pkgtest: IssueClientCert") {
				t.Fatalf("%s: unexpected panic value %v", name, r)
			}
		}()
		_ = p.IssueClientCert("pkgtest", "alice")
	}
	assertIssuePanics("nil_pki", pkiNil)

	// 1. Single-way generated server cert: ServerAuth cert generated, no Client CA.
	oneWayCfg := &tls.Config{}
	pkiOneWay, err := SetupServer("pkgtest", oneWayCfg)
	if err != nil || pkiOneWay == nil {
		t.Fatalf("SetupServer(one-way) = (%v, %v)", pkiOneWay, err)
	}
	if !oneWayCfg.SessionTicketsDisabled || len(oneWayCfg.Certificates) != 1 || oneWayCfg.ClientCAs != nil {
		t.Fatalf("unexpected oneWayCfg state: %+v", oneWayCfg)
	}
	if pkiOneWay.Certificate() == nil || pkiOneWay.CertPool() == nil {
		t.Fatal("expected generated Certificate and CertPool")
	}
	cliOneWay := pkiOneWay.ClientTLSConfig("", tls.VersionTLS13)
	if cliOneWay == nil || cliOneWay.ServerName != "localhost" || cliOneWay.MinVersion != tls.VersionTLS13 || len(cliOneWay.Certificates) != 0 {
		t.Fatalf("unexpected cliOneWay: %+v", cliOneWay)
	}
	assertIssuePanics("one_way_pki", pkiOneWay)

	// 2. Non-verifying modes (RequestClientCert & RequireAnyClientCert) must NOT
	// populate cfg.ClientCAs, so Go TLS clients can send self-signed certificates
	// whose Issuer DN differs from "testkit client CA".
	selfSignedClient := makeSelfSignedClientCert(t, "self-signed-alice")
	for _, mode := range []tls.ClientAuthType{tls.RequestClientCert, tls.RequireAnyClientCert} {
		anyCfg := &tls.Config{ClientAuth: mode}
		pkiAny, err := SetupServer("pkgtest", anyCfg)
		if err != nil || pkiAny == nil {
			t.Fatalf("SetupServer(mode=%v) = (%v, %v)", mode, pkiAny, err)
		}
		if anyCfg.ClientCAs != nil {
			t.Fatalf("mode=%v must leave cfg.ClientCAs nil so AcceptableCAs is empty", mode)
		}
		assertIssuePanics("non_verifying_mode", pkiAny)

		sPipe, cPipe := net.Pipe()
		errCh := make(chan error, 1)
		var srvState tls.ConnectionState
		go func() {
			sc := tls.Server(sPipe, anyCfg)
			herr := sc.Handshake()
			srvState = sc.ConnectionState()
			errCh <- herr
		}()
		cliCfg := pkiAny.ClientTLSConfig("localhost", 0)
		cliCfg.Certificates = []tls.Certificate{selfSignedClient}
		cc := tls.Client(cPipe, cliCfg)
		if err := cc.Handshake(); err != nil {
			_ = sPipe.Close()
			_ = cPipe.Close()
			t.Fatalf("mode=%v client handshake with self-signed cert failed: %v", mode, err)
		}
		if err := <-errCh; err != nil {
			_ = sPipe.Close()
			_ = cPipe.Close()
			t.Fatalf("mode=%v server handshake with self-signed cert failed: %v", mode, err)
		}
		_ = sPipe.Close()
		_ = cPipe.Close()
		if len(srvState.PeerCertificates) != 1 || srvState.PeerCertificates[0].Subject.CommonName != "self-signed-alice" || len(srvState.VerifiedChains) != 0 {
			t.Fatalf("mode=%v unexpected server PeerCertificates/VerifiedChains: %+v", mode, srvState)
		}
	}

	// 3. Verifying modes (VerifyClientCertIfGiven & RequireAndVerifyClientCert) generate Client CA.
	mtlsCfg := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	pkiMTLS, err := SetupServer("pkgtest", mtlsCfg)
	if err != nil || pkiMTLS == nil {
		t.Fatalf("SetupServer(mTLS) = (%v, %v)", pkiMTLS, err)
	}
	if mtlsCfg.ClientCAs == nil || len(mtlsCfg.Certificates) != 1 {
		t.Fatalf("expected generated server cert and ClientCAs: %+v", mtlsCfg)
	}
	cliMTLS := pkiMTLS.ClientTLSConfig("127.0.0.1", tls.VersionTLS12)
	if cliMTLS == nil || cliMTLS.ServerName != "127.0.0.1" || len(cliMTLS.Certificates) != 1 {
		t.Fatalf("unexpected cliMTLS: %+v", cliMTLS)
	}
	if cliMTLS.Certificates[0].Leaf.Subject.CommonName != "client" {
		t.Fatalf("default client cert CN = %q, want client", cliMTLS.Certificates[0].Leaf.Subject.CommonName)
	}
	cliMTLS.Certificates[0].Certificate[0][0] ^= 0xff
	cliMTLS.Certificates[0].Leaf.Subject.CommonName = "tampered"
	freshMTLS := pkiMTLS.ClientTLSConfig("127.0.0.1", tls.VersionTLS12)
	if freshMTLS.Certificates[0].Leaf.Subject.CommonName != "client" {
		t.Fatal("mutating ClientTLSConfig().Certificates[0].Leaf corrupted internal defaultClientCert")
	}

	emptyCNCert := pkiMTLS.IssueClientCert("pkgtest", "")
	if emptyCNCert.Leaf == nil || emptyCNCert.Leaf.Subject.CommonName != "" {
		t.Fatalf("IssueClientCert(\"\") Leaf = %+v, want empty CN", emptyCNCert.Leaf)
	}

	// 4. Custom server cert + generated Client CA (skips unused defaultClientCert, supports IssueClientCert).
	customSrvCert, customSrvLeaf, err := GenerateLoopbackCert("pkgtest")
	if err != nil {
		t.Fatal(err)
	}
	customSrvMTLS := &tls.Config{
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	pkiCustomSrv, err := SetupServer("pkgtest", customSrvMTLS)
	if err != nil || pkiCustomSrv == nil {
		t.Fatalf("SetupServer(custom server cert + mTLS) = (%v, %v)", pkiCustomSrv, err)
	}
	if pkiCustomSrv.Certificate() != nil || pkiCustomSrv.CertPool() != nil || pkiCustomSrv.ClientTLSConfig("localhost", 0) != nil {
		t.Fatal("custom server cert must still return nil Certificate, CertPool, and ClientTLSConfig")
	}
	if len(pkiCustomSrv.defaultClientCert.Certificate) != 0 {
		t.Fatal("expected defaultClientCert not to be minted when server cert was caller-supplied")
	}
	if customSrvMTLS.ClientCAs == nil {
		t.Fatal("custom server cert with RequireAndVerifyClientCert and nil ClientCAs must generate ClientCAs")
	}
	issuedOnCustom := pkiCustomSrv.IssueClientCert("pkgtest", "custom-srv-client")
	sPipe, cPipe := net.Pipe()
	defer sPipe.Close()
	defer cPipe.Close()
	errCh := make(chan error, 1)
	go func() {
		sc := tls.Server(sPipe, customSrvMTLS)
		errCh <- sc.Handshake()
	}()
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	cc := tls.Client(cPipe, &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{issuedOnCustom},
	})
	if err := cc.Handshake(); err != nil {
		t.Fatalf("client handshake with custom server cert + IssueClientCert failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake with custom server cert + IssueClientCert failed: %v", err)
	}

	// 5. Generated server cert + caller-supplied ClientCAs.
	callerPool := x509.NewCertPool()
	callerPool.AddCert(customSrvLeaf)
	customCACfg := &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  callerPool,
	}
	pkiCustomCA, err := SetupServer("pkgtest", customCACfg)
	if err != nil || pkiCustomCA == nil {
		t.Fatalf("SetupServer(custom ClientCAs) = (%v, %v)", pkiCustomCA, err)
	}
	if customCACfg.ClientCAs != callerPool {
		t.Fatal("SetupServer overwrote caller-supplied ClientCAs")
	}
	if pkiCustomCA.Certificate() == nil || pkiCustomCA.ClientTLSConfig("localhost", 0) == nil {
		t.Fatal("expected generated server cert helpers when only ClientCAs was caller-supplied")
	}
	if len(pkiCustomCA.ClientTLSConfig("localhost", 0).Certificates) != 0 {
		t.Fatal("expected empty ClientTLSConfig.Certificates when caller supplied custom ClientCAs")
	}
	assertIssuePanics("custom_client_ca", pkiCustomCA)

	// 6. Custom server cert + RequireAnyClientCert (non-verifying) returns (nil, nil).
	customAny, err := SetupServer("pkgtest", &tls.Config{
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	if err != nil || customAny != nil {
		t.Fatalf("SetupServer(custom server cert + RequireAnyClientCert) = (%v, %v), want (nil, nil)", customAny, err)
	}
}

func TestCloneConnectionStateDeepCopiesCertsAndSlices(t *testing.T) {
	t.Parallel()

	if CloneConnectionState(nil) != nil {
		t.Fatal("CloneConnectionState(nil) != nil")
	}

	_, realCert, err := GenerateLoopbackCert("pkgtest")
	if err != nil {
		t.Fatal(err)
	}
	oidA, err := x509.ParseOID("1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	oidB, err := x509.ParseOID("1.2.3.5")
	if err != nil {
		t.Fatal(err)
	}
	oidC, err := x509.ParseOID("1.2.3.6")
	if err != nil {
		t.Fatal(err)
	}
	synthCert := &x509.Certificate{
		Raw:                   []byte{0x01, 0x02},
		RawSignatureAlgorithm: []byte{0x06, 0x08},
		SerialNumber:          big.NewInt(12345),
		Subject: pkix.Name{
			CommonName:   "synthetic",
			Organization: []string{"OrigOrg"},
			Names: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "synthetic"},
			},
			ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: []byte("ExtraBytes")},
			},
		},
		Issuer: pkix.Name{
			Country: []string{"TW"},
			Names: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "TW"},
			},
		},
		Extensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: []byte{0xaa, 0xbb}},
		},
		DNSNames:    []string{"synth.local"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		PolicyMappings: []x509.PolicyMapping{
			{IssuerDomainPolicy: oidA, SubjectDomainPolicy: oidB},
		},
	}

	origRealDER := bytes.Clone(realCert.Raw)
	src := &tls.ConnectionState{
		Version:                     tls.VersionTLS13,
		HandshakeComplete:           true,
		PeerCertificates:            []*x509.Certificate{realCert, synthCert},
		VerifiedChains:              [][]*x509.Certificate{{realCert}},
		SignedCertificateTimestamps: [][]byte{{0x11, 0x22}},
		OCSPResponse:                []byte{0x33, 0x44},
		TLSUnique:                   []byte{0x55, 0x66},
		LocalCertificate:            [][]byte{bytes.Clone(origRealDER)},
	}

	cp := CloneConnectionState(src)
	if cp == src || cp.PeerCertificates[0] == realCert || cp.PeerCertificates[1] == synthCert || cp.VerifiedChains[0][0] == realCert {
		t.Fatal("CloneConnectionState aliased *x509.Certificate pointers")
	}

	clonedSynth := cp.PeerCertificates[1]
	if len(clonedSynth.Subject.Names) != 1 ||
		!clonedSynth.Subject.Names[0].Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) ||
		clonedSynth.Subject.Names[0].Value != "synthetic" {
		t.Fatalf("cloned Subject.Names lost values: %+v", clonedSynth.Subject.Names)
	}
	if len(clonedSynth.Subject.ExtraNames) != 1 ||
		!clonedSynth.Subject.ExtraNames[0].Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 10}) ||
		string(clonedSynth.Subject.ExtraNames[0].Value.([]byte)) != "ExtraBytes" {
		t.Fatalf("cloned Subject.ExtraNames lost values: %+v", clonedSynth.Subject.ExtraNames)
	}
	if len(clonedSynth.Issuer.Names) != 1 ||
		!clonedSynth.Issuer.Names[0].Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 6}) ||
		clonedSynth.Issuer.Names[0].Value != "TW" {
		t.Fatalf("cloned Issuer.Names lost values: %+v", clonedSynth.Issuer.Names)
	}
	if !bytes.Equal(clonedSynth.RawSignatureAlgorithm, []byte{0x06, 0x08}) {
		t.Fatalf("cloned RawSignatureAlgorithm = %x, want 0608", clonedSynth.RawSignatureAlgorithm)
	}
	if len(clonedSynth.PolicyMappings) != 1 ||
		!clonedSynth.PolicyMappings[0].IssuerDomainPolicy.Equal(oidA) ||
		!clonedSynth.PolicyMappings[0].SubjectDomainPolicy.Equal(oidB) {
		t.Fatalf("cloned PolicyMappings = %+v", clonedSynth.PolicyMappings)
	}

	cp.PeerCertificates[0].Subject.CommonName = "evil-real"
	cp.PeerCertificates[0].Raw[0] ^= 0xff
	clonedSynth.Subject.CommonName = "evil-synth"
	clonedSynth.Subject.Organization[0] = "MutatedOrg"
	clonedSynth.Subject.Names[0].Type[0] = 99
	clonedSynth.Subject.Names[0].Value = "mutated"
	clonedSynth.Subject.ExtraNames[0].Type[0] = 99
	clonedSynth.Subject.ExtraNames[0].Value.([]byte)[0] = 'X'
	clonedSynth.Issuer.Country[0] = "US"
	clonedSynth.Issuer.Names[0].Type[0] = 99
	clonedSynth.Issuer.Names[0].Value = "US"
	clonedSynth.SerialNumber.SetInt64(99999)
	clonedSynth.Extensions[0].Value[0] = 0x00
	clonedSynth.Raw[0] ^= 0xff
	clonedSynth.RawSignatureAlgorithm[0] ^= 0xff
	clonedSynth.DNSNames[0] = "mutated.local"
	clear(clonedSynth.IPAddresses[0])
	clonedSynth.PolicyMappings[0] = x509.PolicyMapping{IssuerDomainPolicy: oidC, SubjectDomainPolicy: oidC}
	cp.VerifiedChains[0][0].Subject.CommonName = "evil-chain"
	cp.SignedCertificateTimestamps[0][0] = 0
	cp.OCSPResponse[0] = 0
	cp.TLSUnique[0] = 0
	cp.LocalCertificate[0][0] ^= 0xff

	if realCert.Subject.CommonName != "localhost" || !bytes.Equal(realCert.Raw, origRealDER) {
		t.Fatal("in-place mutation of cloned real *x509.Certificate mutated original")
	}
	if synthCert.Subject.CommonName != "synthetic" ||
		synthCert.Subject.Organization[0] != "OrigOrg" ||
		synthCert.Subject.Names[0].Type[0] != 2 ||
		synthCert.Subject.Names[0].Value != "synthetic" ||
		synthCert.Subject.ExtraNames[0].Type[0] != 2 ||
		string(synthCert.Subject.ExtraNames[0].Value.([]byte)) != "ExtraBytes" ||
		synthCert.Issuer.Country[0] != "TW" ||
		synthCert.Issuer.Names[0].Type[0] != 2 ||
		synthCert.Issuer.Names[0].Value != "TW" ||
		synthCert.SerialNumber.Int64() != 12345 ||
		synthCert.Extensions[0].Value[0] != 0xaa ||
		synthCert.Raw[0] != 0x01 ||
		synthCert.RawSignatureAlgorithm[0] != 0x06 ||
		synthCert.DNSNames[0] != "synth.local" ||
		!synthCert.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) ||
		!synthCert.PolicyMappings[0].IssuerDomainPolicy.Equal(oidA) {
		t.Fatalf("in-place mutation of cloned synthetic *x509.Certificate mutated original: %+v", synthCert)
	}
	if src.SignedCertificateTimestamps[0][0] != 0x11 || src.OCSPResponse[0] != 0x33 || src.TLSUnique[0] != 0x55 || !bytes.Equal(src.LocalCertificate[0], origRealDER) {
		t.Fatal("byte slice mutation on cloned ConnectionState mutated original")
	}
}

func TestIssueClientCertWithExtensions(t *testing.T) {
	t.Parallel()

	cfg := &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	pki, err := SetupServer("pkgtest", cfg)
	if err != nil || pki == nil {
		t.Fatalf("SetupServer: (%v, %v)", pki, err)
	}
	roleOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 50316, 802, 1}
	roleDER, err := asn1.MarshalWithParams("Operator", "utf8")
	if err != nil {
		t.Fatal(err)
	}
	ext := pkix.Extension{Id: roleOID, Value: bytes.Clone(roleDER)}
	cert := pki.IssueClientCertWithExtensions("pkgtest", "plc-hmi-01", ext)
	ext.Value[0] ^= 0xff // mutating input slice after call must not affect issued cert
	if cert.Leaf == nil || cert.Leaf.Subject.CommonName != "plc-hmi-01" {
		t.Fatalf("unexpected Leaf: %+v", cert.Leaf)
	}
	found := false
	for _, e := range cert.Leaf.Extensions {
		if e.Id.Equal(roleOID) && bytes.Equal(e.Value, roleDER) {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing role extension on issued client cert: %+v", cert.Leaf.Extensions)
	}
}
