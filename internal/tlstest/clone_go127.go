//go:build go1.27

package tlstest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
)

// cloneCertificateGo127Fields deep-copies the reference fields that Go 1.27
// added to x509.Certificate.
func cloneCertificateGo127Fields(dst, src *x509.Certificate) {
	dst.RawSignatureAlgorithm = bytes.Clone(src.RawSignatureAlgorithm)
}

// cloneConnectionStateGo127Fields deep-copies the reference fields that Go 1.27
// added to tls.ConnectionState.
func cloneConnectionStateGo127Fields(dst, src *tls.ConnectionState) {
	// LocalCertificate aliases the listener's certificate DER; deep-copy it so
	// caller mutations cannot corrupt subsequent TLS handshakes.
	dst.LocalCertificate = cloneByteSlices(src.LocalCertificate)
}
