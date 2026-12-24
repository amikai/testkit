//go:build go1.27

package dnstest

import (
	"bytes"
	"testing"
)

func TestDNSLocalCertificateIsolatedFromOnQuery(t *testing.T) {
	t.Parallel()

	dot := NewMTLSServer(t)
	dot.AddRecord(RecordA("mtls.example.com", "192.0.2.200", 60))
	dot.SetOnQuery(func(ex *Exchange) {
		if ex.TLS == nil || len(ex.TLS.LocalCertificate) == 0 {
			t.Errorf("Exchange.TLS missing LocalCertificate: %+v", ex.TLS)
			return
		}
		ex.TLS.LocalCertificate[0][0] ^= 0xff
	})

	if _, err := dot.Resolver().LookupHost(t.Context(), "mtls.example.com"); err != nil {
		t.Fatalf("LookupHost: %v", err)
	}

	queries := dot.Queries()
	if len(queries) == 0 {
		t.Fatal("no queries recorded")
	}
	for i, q := range queries {
		if q.TLS == nil || len(q.TLS.LocalCertificate) != 1 || !bytes.Equal(q.TLS.LocalCertificate[0], dot.Certificate().Raw) {
			t.Fatalf("hook mutation to Exchange.TLS.LocalCertificate corrupted Queries()[%d].TLS", i)
		}
	}
}
