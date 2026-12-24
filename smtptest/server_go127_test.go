//go:build go1.27

package smtptest_test

import (
	"crypto/tls"
	"net/smtp"
	"slices"
	"testing"

	"github.com/amikai/testkit/smtptest"
)

func TestMessageTLSSnapshotIsDetached(t *testing.T) {
	srv := smtptest.NewTLSServer(t)
	sendOverTLS := func() {
		t.Helper()
		conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
		if err != nil {
			t.Fatalf("verified TLS dial: %v", err)
		}
		c, err := smtp.NewClient(conn, "localhost")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		deliver(t, c, "a@example.com", "b@example.com", "x\r\n")
	}
	sendOverTLS()
	if _, err := srv.Wait(waitCtx(t), 1); err != nil {
		t.Fatal(err)
	}

	want := srv.Certificate().Raw
	local := srv.Messages()[0].TLS.LocalCertificate
	if len(local) != 1 || !slices.Equal(local[0], want) {
		t.Fatalf("LocalCertificate does not hold the server certificate")
	}
	clear(local[0])
	local[0] = nil

	if got := srv.Messages()[0].TLS.LocalCertificate; len(got) != 1 || !slices.Equal(got[0], want) {
		t.Fatal("mutating a snapshot's LocalCertificate changed later snapshots")
	}
	sendOverTLS()
}
