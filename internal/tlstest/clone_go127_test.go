//go:build go1.27

package tlstest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestCloneConnectionStateDeepCopiesGo127Fields(t *testing.T) {
	t.Parallel()

	// Raw is not valid DER, so the clone takes the field-by-field path.
	cert := &x509.Certificate{
		Raw:                   []byte{0x01, 0x02},
		RawSignatureAlgorithm: []byte{0x06, 0x08},
	}
	src := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		LocalCertificate: [][]byte{{0x30, 0x82}},
	}

	cp := CloneConnectionState(src)
	if got := cp.PeerCertificates[0].RawSignatureAlgorithm; !bytes.Equal(got, []byte{0x06, 0x08}) {
		t.Fatalf("cloned RawSignatureAlgorithm = %x, want 0608", got)
	}
	if got := cp.LocalCertificate; len(got) != 1 || !bytes.Equal(got[0], []byte{0x30, 0x82}) {
		t.Fatalf("cloned LocalCertificate = %x, want [3082]", got)
	}

	cp.PeerCertificates[0].RawSignatureAlgorithm[0] ^= 0xff
	cp.LocalCertificate[0][0] ^= 0xff
	if cert.RawSignatureAlgorithm[0] != 0x06 {
		t.Fatal("mutating the cloned RawSignatureAlgorithm mutated the original")
	}
	if src.LocalCertificate[0][0] != 0x30 {
		t.Fatal("mutating the cloned LocalCertificate mutated the original")
	}
}
