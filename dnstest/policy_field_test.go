package dnstest_test

import (
	"testing"
	"testing/synctest"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/wiretest"
)

func TestServerUDPSizeLimitStartupField(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()

		srv := dnstest.NewUnstartedServer()
		srv.PacketConn = vnet.MustListenPacket("udp", "10.0.0.53:53")
		srv.Listener = vnet.MustListen("tcp", "10.0.0.53:53")
		srv.UDPSizeLimit = 32
		srv.AddRecord(dnstest.RecordTXT("field.virtual.test", 60, "startup-field-tc-fallback-to-tcp"))
		srv.Start()
		defer srv.Close()

		txts, err := srv.Resolver().LookupTXT(t.Context(), "field.virtual.test.")
		if err != nil || len(txts) != 1 || txts[0] != "startup-field-tc-fallback-to-tcp" {
			t.Fatalf("LookupTXT = (%v, %v)", txts, err)
		}
		qs := srv.Queries()
		if len(qs) < 2 || !qs[0].Truncated || qs[1].Network != "tcp" {
			t.Fatalf("expected UDP TC=1 truncation followed by TCP retry, got %+v", qs)
		}

		// Pre-Start SetUDPSizeLimit(0) must override a non-zero UDPSizeLimit field.
		srv2 := dnstest.NewUnstartedServer()
		srv2.PacketConn = vnet.MustListenPacket("udp", "10.0.0.54:53")
		srv2.Listener = vnet.MustListen("tcp", "10.0.0.54:53")
		srv2.UDPSizeLimit = 32
		srv2.SetUDPSizeLimit(0)
		srv2.AddRecord(dnstest.RecordTXT("field.virtual.test", 60, "startup-field-disabled-via-setter"))
		srv2.Start()
		defer srv2.Close()

		txts2, err := srv2.Resolver().LookupTXT(t.Context(), "field.virtual.test.")
		if err != nil || len(txts2) != 1 || txts2[0] != "startup-field-disabled-via-setter" {
			t.Fatalf("LookupTXT after pre-Start SetUDPSizeLimit(0) = (%v, %v)", txts2, err)
		}
		qs2 := srv2.Queries()
		if len(qs2) != 1 || qs2[0].Truncated || qs2[0].Network != "udp" {
			t.Fatalf("expected single untruncated UDP query, got %+v", qs2)
		}
	})
}
