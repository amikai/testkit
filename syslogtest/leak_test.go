package syslogtest

import (
	"crypto/tls"
	"net"
	"runtime"
	"testing"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestAbruptStreamDisconnectNoGoroutineLeak(t *testing.T) {
	base := leaktest.Snapshot()

	tcpLn := wiretest.NewPipeListener()
	tcpSrv := NewUnstartedServer()
	tcpSrv.t = t
	tcpSrv.Listener = tcpLn
	tcpSrv.Start()

	tlsLn := wiretest.NewPipeListener()
	tlsSrv := NewUnstartedServer()
	tlsSrv.t = t
	tlsSrv.Listener = tlsLn
	tlsSrv.TLS = &tls.Config{}
	tlsSrv.Start()

	var heldOpen []net.Conn

	for i := range 4 {
		c, err := tcpLn.DialContext(t.Context(), "pipe", tcpSrv.Addr)
		if err != nil {
			t.Fatalf("tcp dial %d: %v", i, err)
		}
		if _, err := c.Write([]byte("500 abc")); err != nil {
			t.Fatalf("tcp write %d: %v", i, err)
		}
		if i == 3 {
			heldOpen = append(heldOpen, c)
		} else {
			_ = c.Close()
		}
	}

	for i := range 4 {
		c, err := tlsLn.DialContext(t.Context(), "pipe", tlsSrv.Addr)
		if err != nil {
			t.Fatalf("tls partial dial %d: %v", i, err)
		}
		if _, err := c.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x25, 0x01, 0x00}); err != nil {
			t.Fatalf("tls partial write %d: %v", i, err)
		}
		if i == 3 {
			heldOpen = append(heldOpen, c)
		} else {
			_ = c.Close()
		}
	}

	clientTLS := tlsSrv.ClientTLSConfig()
	for i := range 4 {
		raw, err := tlsLn.DialContext(t.Context(), "pipe", tlsSrv.Addr)
		if err != nil {
			t.Fatalf("tls dial %d: %v", i, err)
		}
		tc := tls.Client(raw, clientTLS.Clone())
		if err := tc.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("tls handshake %d: %v", i, err)
		}
		if _, err := tc.Write([]byte("500 abc")); err != nil {
			t.Fatalf("tls frame write %d: %v", i, err)
		}
		if i == 3 {
			heldOpen = append(heldOpen, raw)
		} else {
			_ = raw.Close()
		}
	}

	for range 16 {
		runtime.Gosched()
	}

	tcpSrv.Close()
	tlsSrv.Close()
	for _, c := range heldOpen {
		_ = c.Close()
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}
