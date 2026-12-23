package radiustest_test

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/radiustest"
	"github.com/amikai/testkit/wiretest"
)

func TestServerRequireMessageAuthenticatorStartupField(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const secret = "field-secret"
		srvConn, cliConn := wiretest.NewPacketPair(18120, 18121)
		defer cliConn.Close()

		srv := radiustest.NewUnstartedServer()
		srv.Secret = secret
		srv.Conn = srvConn
		srv.RequireMessageAuthenticator = true
		srv.SetUser("alice", "pw")
		srv.Start()
		defer srv.Close()

		auth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		encPW, err := radiustest.EncryptUserPassword("pw", auth, secret)
		if err != nil {
			t.Fatal(err)
		}
		pkt := radiustest.Packet{
			Code:          radiustest.CodeAccessRequest,
			Identifier:    1,
			Authenticator: auth,
			Attributes: []radiustest.Attribute{
				radiustest.StringAttr(radiustest.AttrUserName, "alice"),
				{Type: radiustest.AttrUserPassword, Value: encPW},
			},
		}
		unsigned, err := pkt.SignRequest(secret, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(unsigned); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		_ = cliConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		if _, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("unsigned Access-Request err = %v, want deadline exceeded", err)
		}

		pkt.Identifier = 2
		signed, err := pkt.SignRequest(secret, true)
		if err != nil {
			t.Fatal(err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := cliConn.Write(signed); err != nil {
			t.Fatal(err)
		}
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := radiustest.ParsePacket(buf[:n])
		if err != nil || resp.Code != radiustest.CodeAccessAccept {
			t.Fatalf("signed reply = (%+v, %v)", resp, err)
		}

		// Pre-Start SetRequireMessageAuthenticator(false) must override RequireMessageAuthenticator = true.
		srvConn2, cliConn2 := wiretest.NewPacketPair(18122, 18123)
		defer cliConn2.Close()

		srv2 := radiustest.NewUnstartedServer()
		srv2.Secret = secret
		srv2.Conn = srvConn2
		srv2.RequireMessageAuthenticator = true
		srv2.SetRequireMessageAuthenticator(false)
		srv2.SetUser("alice", "pw")
		srv2.Start()
		defer srv2.Close()

		_ = cliConn2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := cliConn2.Write(unsigned); err != nil {
			t.Fatal(err)
		}
		n2, err := cliConn2.Read(buf)
		if err != nil {
			t.Fatalf("unsigned Access-Request after pre-Start SetRequireMessageAuthenticator(false) err = %v", err)
		}
		resp2, err := radiustest.ParsePacket(buf[:n2])
		if err != nil || resp2.Code != radiustest.CodeAccessAccept {
			t.Fatalf("unsigned reply after setter override = (%+v, %v)", resp2, err)
		}
	})
}
