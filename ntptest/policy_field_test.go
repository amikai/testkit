package ntptest_test

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/ntptest"
	"github.com/amikai/testkit/wiretest"
)

func TestServerRequireAuthStartupField(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(12301, 12302)
		defer cliConn.Close()

		key := []byte("0123456789abcdef")
		srv := ntptest.NewUnstartedServer()
		srv.Conn = srvConn
		srv.RequireAuth = true
		srv.SetKey(1, ntptest.AuthAES128, key)
		srv.Start()
		defer srv.Close()

		req, err := (ntptest.Packet{Version: 4, Mode: ntptest.ModeClient, TransmitTime: 0x1234}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(req); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 128)
		_ = cliConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		if _, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("unsigned request err = %v, want deadline exceeded", err)
		}

		signed, err := ntptest.AppendMAC(req, 1, ntptest.AuthAES128, key)
		if err != nil {
			t.Fatal(err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := cliConn.Write(signed); err != nil {
			t.Fatal(err)
		}
		n, err := cliConn.Read(buf)
		if err != nil || !ntptest.VerifyMAC(buf[:n], 1, ntptest.AuthAES128, key) {
			t.Fatalf("signed reply = (n=%d, err=%v)", n, err)
		}

		// Pre-Start SetRequireAuth(false) must override RequireAuth = true.
		srvConn2, cliConn2 := wiretest.NewPacketPair(12303, 12304)
		defer cliConn2.Close()

		srv2 := ntptest.NewUnstartedServer()
		srv2.Conn = srvConn2
		srv2.RequireAuth = true
		srv2.SetRequireAuth(false)
		srv2.Start()
		defer srv2.Close()

		_ = cliConn2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := cliConn2.Write(req); err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn2.Read(buf); err != nil {
			t.Fatalf("unsigned reply after pre-Start SetRequireAuth(false) err = %v", err)
		}
	})
}
