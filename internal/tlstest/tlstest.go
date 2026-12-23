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
	"fmt"
	"math/big"
	"net"
	"net/url"
	"slices"
	"time"
)

// Fixed wide certificate validity window (matching net/http/httptest) so
// generated certificates stay valid inside testing/synctest bubbles whose
// virtual clock starts at 2000-01-01 UTC.
var (
	CertNotBefore = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	CertNotAfter  = time.Date(2084, 1, 1, 0, 0, 0, 0, time.UTC)
)

// PKI holds ephemeral server and client-CA material generated for a test
// server. A nil *PKI is safe to query and reports no generated material.
type PKI struct {
	serverDER         []byte
	clientCACert      *x509.Certificate
	clientCAKey       *ecdsa.PrivateKey
	defaultClientCert tls.Certificate
}

func verifiesClientCert(auth tls.ClientAuthType) bool {
	return auth == tls.VerifyClientCertIfGiven || auth == tls.RequireAndVerifyClientCert
}

// SetupServer populates generated server certificate and/or ephemeral client CA
// material on a cloned server *tls.Config.
//
// Server certificate generation and client CA generation are independent:
//   - If cfg has no Certificates, GetCertificate, or GetConfigForClient,
//     SetupServer generates a self-signed loopback ECDSA P-256 server
//     certificate and disables session tickets.
//   - Independently, if cfg.ClientAuth verifies client certificates
//     (tls.VerifyClientCertIfGiven or tls.RequireAndVerifyClientCert) and
//     cfg.ClientCAs is nil, SetupServer generates an ephemeral ECDSA P-256
//     client CA and assigns it to cfg.ClientCAs (and mints a default "client"
//     certificate for ClientTLSConfig when the server certificate was also
//     generated). Non-verifying modes (RequestClientCert, RequireAnyClientCert)
//     leave cfg.ClientCAs untouched so CertificateRequest does not restrict
//     AcceptableCAs against self-signed or external-CA client certificates.
func SetupServer(pkg string, cfg *tls.Config) (*PKI, error) {
	if cfg == nil {
		return nil, nil
	}
	needServerCert := len(cfg.Certificates) == 0 && cfg.GetCertificate == nil && cfg.GetConfigForClient == nil
	needClientCA := verifiesClientCert(cfg.ClientAuth) && cfg.ClientCAs == nil
	if !needServerCert && !needClientCA {
		return nil, nil
	}

	pki := &PKI{}
	if needServerCert {
		srvCert, srvLeaf, err := GenerateLoopbackCert(pkg)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{srvCert}
		cfg.SessionTicketsDisabled = true
		pki.serverDER = bytes.Clone(srvLeaf.Raw)
	}
	if needClientCA {
		caCert, caKey, err := generateClientCA(pkg)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		cfg.ClientCAs = pool
		pki.clientCACert = caCert
		pki.clientCAKey = caKey

		if needServerCert {
			defClient, err := issueClientCertFromCA(pkg, caCert, caKey, "client")
			if err != nil {
				return nil, err
			}
			pki.defaultClientCert = defClient
		}
	}
	return pki, nil
}

// Certificate returns a freshly parsed *x509.Certificate for the generated
// server certificate, or nil if no server certificate was generated.
func (p *PKI) Certificate() *x509.Certificate {
	if p == nil || len(p.serverDER) == 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(bytes.Clone(p.serverDER))
	if err != nil {
		return nil
	}
	return cert
}

// CertPool returns a fresh *x509.CertPool containing Certificate(), or nil if
// Certificate() returns nil.
func (p *PKI) CertPool() *x509.CertPool {
	cert := p.Certificate()
	if cert == nil {
		return nil
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

// ClientTLSConfig returns a fresh *tls.Config trusting Certificate() (and
// carrying a cloned default client certificate when an ephemeral client CA was
// generated), or nil if Certificate() returns nil.
func (p *PKI) ClientTLSConfig(serverName string, minVersion uint16) *tls.Config {
	pool := p.CertPool()
	if pool == nil {
		return nil
	}
	if serverName == "" {
		serverName = "localhost"
	}
	cfg := &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
		MinVersion: minVersion,
	}
	if p.clientCACert != nil {
		cfg.Certificates = []tls.Certificate{cloneTLSCertificate(p.defaultClientCert)}
	}
	return cfg
}

// IssueClientCert mints a fresh client tls.Certificate with Subject.CommonName
// set to commonName, signed by the generated client CA. Panics with a
// pkg-prefixed message if no client CA was generated.
func (p *PKI) IssueClientCert(pkg, commonName string) tls.Certificate {
	return p.IssueClientCertWithExtensions(pkg, commonName)
}

// IssueClientCertWithExtensions mints a fresh client tls.Certificate with
// Subject.CommonName set to commonName and extraExts attached to the leaf
// certificate, signed by the generated client CA. Panics with a pkg-prefixed
// message if no client CA was generated.
func (p *PKI) IssueClientCertWithExtensions(pkg, commonName string, extraExts ...pkix.Extension) tls.Certificate {
	if p == nil || p.clientCACert == nil {
		panic(pkg + ": IssueClientCert requires started mTLS server with generated ClientCAs")
	}
	cert, err := issueClientCertFromCA(pkg, p.clientCACert, p.clientCAKey, commonName, extraExts...)
	if err != nil {
		panic(err)
	}
	return cert
}

// GenerateLoopbackCert generates a self-signed ECDSA P-256 loopback server
// certificate valid for localhost, 127.0.0.1, and ::1.
func GenerateLoopbackCert(pkg string) (tls.Certificate, *x509.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("%s: generate TLS key: %w", pkg, err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("%s: generate TLS serial: %w", pkg, err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             CertNotBefore,
		NotAfter:              CertNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses: []net.IP{
			net.IPv4(127, 0, 0, 1),
			net.IPv6loopback,
		},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("%s: create TLS certificate: %w", pkg, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("%s: parse TLS certificate: %w", pkg, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, leaf, nil
}

func generateClientCA(pkg string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: generate client CA key: %w", pkg, err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: generate client CA serial: %w", pkg, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "testkit client CA"},
		NotBefore:             CertNotBefore,
		NotAfter:              CertNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: create client CA certificate: %w", pkg, err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: parse client CA certificate: %w", pkg, err)
	}
	return caCert, priv, nil
}

func issueClientCertFromCA(pkg string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string, extraExts ...pkix.Extension) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: generate client TLS key: %w", pkg, err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: generate client TLS serial: %w", pkg, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             CertNotBefore,
		NotAfter:              CertNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		ExtraExtensions:       clonePKIXExtensions(extraExts),
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: create client TLS certificate: %w", pkg, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%s: parse client TLS certificate: %w", pkg, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

func cloneTLSCertificate(src tls.Certificate) tls.Certificate {
	cp := src
	cp.Certificate = cloneByteSlices(src.Certificate)
	cp.SignedCertificateTimestamps = cloneByteSlices(src.SignedCertificateTimestamps)
	cp.OCSPStaple = bytes.Clone(src.OCSPStaple)
	cp.Leaf = cloneX509Certificate(src.Leaf)
	return cp
}

func clonePKIXATVs(src []pkix.AttributeTypeAndValue) []pkix.AttributeTypeAndValue {
	if src == nil {
		return nil
	}
	out := make([]pkix.AttributeTypeAndValue, len(src))
	for i, atv := range src {
		atv.Type = slices.Clone(atv.Type)
		if b, ok := atv.Value.([]byte); ok {
			atv.Value = bytes.Clone(b)
		}
		out[i] = atv
	}
	return out
}

func clonePKIXName(n pkix.Name) pkix.Name {
	n.Country = slices.Clone(n.Country)
	n.Organization = slices.Clone(n.Organization)
	n.OrganizationalUnit = slices.Clone(n.OrganizationalUnit)
	n.Locality = slices.Clone(n.Locality)
	n.Province = slices.Clone(n.Province)
	n.StreetAddress = slices.Clone(n.StreetAddress)
	n.PostalCode = slices.Clone(n.PostalCode)
	n.Names = clonePKIXATVs(n.Names)
	n.ExtraNames = clonePKIXATVs(n.ExtraNames)
	return n
}

func clonePKIXExtensions(exts []pkix.Extension) []pkix.Extension {
	if exts == nil {
		return nil
	}
	out := make([]pkix.Extension, len(exts))
	for i, e := range exts {
		e.Id = slices.Clone(e.Id)
		e.Value = bytes.Clone(e.Value)
		out[i] = e
	}
	return out
}

func cloneASN1OIDs(oids []asn1.ObjectIdentifier) []asn1.ObjectIdentifier {
	if oids == nil {
		return nil
	}
	out := make([]asn1.ObjectIdentifier, len(oids))
	for i, oid := range oids {
		out[i] = slices.Clone(oid)
	}
	return out
}

func cloneIPNets(nets []*net.IPNet) []*net.IPNet {
	if nets == nil {
		return nil
	}
	out := make([]*net.IPNet, len(nets))
	for i, n := range nets {
		if n != nil {
			out[i] = &net.IPNet{
				IP:   bytes.Clone(n.IP),
				Mask: bytes.Clone(n.Mask),
			}
		}
	}
	return out
}

func cloneX509Certificate(c *x509.Certificate) *x509.Certificate {
	if c == nil {
		return nil
	}
	if len(c.Raw) > 0 {
		if parsed, err := x509.ParseCertificate(bytes.Clone(c.Raw)); err == nil {
			return parsed
		}
	}
	cp := *c
	cp.Raw = bytes.Clone(c.Raw)
	cp.RawTBSCertificate = bytes.Clone(c.RawTBSCertificate)
	cp.RawSubjectPublicKeyInfo = bytes.Clone(c.RawSubjectPublicKeyInfo)
	cp.RawSubject = bytes.Clone(c.RawSubject)
	cp.RawIssuer = bytes.Clone(c.RawIssuer)
	cp.RawSignatureAlgorithm = bytes.Clone(c.RawSignatureAlgorithm)
	cp.Signature = bytes.Clone(c.Signature)
	if c.SerialNumber != nil {
		cp.SerialNumber = new(big.Int).Set(c.SerialNumber)
	}
	cp.Issuer = clonePKIXName(c.Issuer)
	cp.Subject = clonePKIXName(c.Subject)
	cp.Extensions = clonePKIXExtensions(c.Extensions)
	cp.ExtraExtensions = clonePKIXExtensions(c.ExtraExtensions)
	cp.UnhandledCriticalExtensions = cloneASN1OIDs(c.UnhandledCriticalExtensions)
	cp.ExtKeyUsage = slices.Clone(c.ExtKeyUsage)
	cp.UnknownExtKeyUsage = cloneASN1OIDs(c.UnknownExtKeyUsage)
	cp.SubjectKeyId = bytes.Clone(c.SubjectKeyId)
	cp.AuthorityKeyId = bytes.Clone(c.AuthorityKeyId)
	cp.OCSPServer = slices.Clone(c.OCSPServer)
	cp.IssuingCertificateURL = slices.Clone(c.IssuingCertificateURL)
	cp.DNSNames = slices.Clone(c.DNSNames)
	cp.EmailAddresses = slices.Clone(c.EmailAddresses)
	if c.IPAddresses != nil {
		cp.IPAddresses = make([]net.IP, len(c.IPAddresses))
		for i, ip := range c.IPAddresses {
			cp.IPAddresses[i] = bytes.Clone(ip)
		}
	}
	if c.URIs != nil {
		cp.URIs = make([]*url.URL, len(c.URIs))
		for i, u := range c.URIs {
			if u != nil {
				uCopy := *u
				cp.URIs[i] = &uCopy
			}
		}
	}
	cp.PermittedDNSDomains = slices.Clone(c.PermittedDNSDomains)
	cp.ExcludedDNSDomains = slices.Clone(c.ExcludedDNSDomains)
	cp.PermittedIPRanges = cloneIPNets(c.PermittedIPRanges)
	cp.ExcludedIPRanges = cloneIPNets(c.ExcludedIPRanges)
	cp.PermittedEmailAddresses = slices.Clone(c.PermittedEmailAddresses)
	cp.ExcludedEmailAddresses = slices.Clone(c.ExcludedEmailAddresses)
	cp.PermittedURIDomains = slices.Clone(c.PermittedURIDomains)
	cp.ExcludedURIDomains = slices.Clone(c.ExcludedURIDomains)
	cp.CRLDistributionPoints = slices.Clone(c.CRLDistributionPoints)
	cp.PolicyIdentifiers = cloneASN1OIDs(c.PolicyIdentifiers)
	cp.Policies = slices.Clone(c.Policies)
	cp.PolicyMappings = slices.Clone(c.PolicyMappings)
	return &cp
}

func cloneCertSlice(src []*x509.Certificate) []*x509.Certificate {
	if src == nil {
		return nil
	}
	out := make([]*x509.Certificate, len(src))
	for i, c := range src {
		out[i] = cloneX509Certificate(c)
	}
	return out
}

// CloneConnectionState returns a deep-copied *tls.ConnectionState whose slices
// and *x509.Certificate values do not alias src.
func CloneConnectionState(src *tls.ConnectionState) *tls.ConnectionState {
	if src == nil {
		return nil
	}
	cp := *src
	cp.PeerCertificates = cloneCertSlice(src.PeerCertificates)
	if src.VerifiedChains != nil {
		cp.VerifiedChains = make([][]*x509.Certificate, len(src.VerifiedChains))
		for i, chain := range src.VerifiedChains {
			cp.VerifiedChains[i] = cloneCertSlice(chain)
		}
	}
	cp.SignedCertificateTimestamps = cloneByteSlices(src.SignedCertificateTimestamps)
	cp.OCSPResponse = bytes.Clone(src.OCSPResponse)
	cp.TLSUnique = bytes.Clone(src.TLSUnique)
	// LocalCertificate aliases the listener's certificate DER; deep-copy it so
	// caller mutations cannot corrupt subsequent TLS handshakes.
	cp.LocalCertificate = cloneByteSlices(src.LocalCertificate)
	return &cp
}

func cloneByteSlices(src [][]byte) [][]byte {
	if src == nil {
		return nil
	}
	out := make([][]byte, len(src))
	for i, b := range src {
		out[i] = bytes.Clone(b)
	}
	return out
}
