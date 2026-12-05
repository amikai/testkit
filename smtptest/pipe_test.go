package smtptest_test

import (
	"testing"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func TestPipeListenerAddr(t *testing.T) {
	ln := smtptest.NewPipeListener()
	var _ *wiretest.PipeListener = ln
	if a := ln.Addr(); a.Network() != "pipe" || a.String() != "localhost:0" {
		t.Fatalf("Addr = %s %q", a.Network(), a.String())
	}

	srv := smtptest.NewUnstartedServer()
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	if srv.Addr != "localhost:0" {
		t.Fatalf("Server.Addr = %q", srv.Addr)
	}
	if name := srv.ClientTLSConfig().ServerName; name != "localhost" {
		t.Fatalf("ClientTLSConfig().ServerName = %q", name)
	}
}
