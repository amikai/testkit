//go:build go1.27

package syslogtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"testing"
	"time"
)

func TestSyslogLocalCertificateIsolatedFromOnMessageAndCaller(t *testing.T) {
	t.Parallel()

	srv := NewMTLSServer(t)
	hookCh := make(chan struct{}, 1)
	srv.SetOnMessage(func(m Message) {
		if m.TLS == nil || len(m.TLS.LocalCertificate) == 0 {
			t.Errorf("OnMessage missing LocalCertificate: %+v", m.TLS)
		} else {
			clear(m.TLS.LocalCertificate[0])
		}
		hookCh <- struct{}{}
	})

	conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()
	payload := "<14>1 2026-12-22T00:00:00Z sensor07 app - LOCAL_CERT - ok"
	if _, err := fmt.Fprintf(conn, "%d %s", len(payload), payload); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-hookCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for OnMessage hook")
	}

	wantDER := srv.Certificate().Raw
	if msgs[0].TLS == nil || len(msgs[0].TLS.LocalCertificate) != 1 || !bytes.Equal(msgs[0].TLS.LocalCertificate[0], wantDER) {
		t.Fatal("Message.TLS.LocalCertificate does not match Server.Certificate().Raw")
	}
	clear(msgs[0].TLS.LocalCertificate[0])

	if stored := srv.Messages(); len(stored) != 1 || !bytes.Equal(stored[0].TLS.LocalCertificate[0], wantDER) {
		t.Fatal("stored LocalCertificate corrupted by OnMessage or caller mutation")
	}
}
