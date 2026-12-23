package radiustest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestCloseInterruptsDelayedPacketNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	srvConn, cliConn := wiretest.NewPacketPair(1812, 51000)
	srv := NewUnstartedServer()
	srv.Secret = "shared-secret"
	srv.t = t
	srv.Conn = srvConn
	srv.SetDelay(time.Hour)

	entered := make(chan struct{}, 4)
	srv.SetOnPacket(func(ex *Exchange) {
		ex.Delay = time.Hour
		entered <- struct{}{}
	})
	srv.Start()

	for i := range 4 {
		wire, err := (Packet{
			Code:       CodeAccessRequest,
			Identifier: uint8(i + 1),
			Attributes: []Attribute{StringAttr(AttrUserName, "alice")},
		}).MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}
		if _, err := cliConn.WriteTo(wire, srvConn.LocalAddr()); err != nil {
			t.Fatalf("cliConn.WriteTo: %v", err)
		}
	}
	for range 4 {
		<-entered
	}

	srv.Close()
	_ = cliConn.Close()

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestParsePacketOversizedLengthAllocationBomb(t *testing.T) {
	hdr4096 := make([]byte, HeaderSize)
	hdr4096[0] = byte(CodeAccessRequest)
	hdr4096[1] = 1
	binary.BigEndian.PutUint16(hdr4096[2:4], 4096)

	hdr65535 := make([]byte, HeaderSize)
	hdr65535[0] = byte(CodeAccessRequest)
	hdr65535[1] = 2
	binary.BigEndian.PutUint16(hdr65535[2:4], 65535)

	vsaOuter255 := make([]byte, 28)
	vsaOuter255[0] = byte(CodeAccessRequest)
	vsaOuter255[1] = 3
	binary.BigEndian.PutUint16(vsaOuter255[2:4], 28)
	vsaOuter255[20] = byte(AttrVendorSpecific)
	vsaOuter255[21] = 255
	binary.BigEndian.PutUint32(vsaOuter255[22:26], VendorMicrosoft)
	vsaOuter255[26] = 1
	vsaOuter255[27] = 4

	vsaSub255 := make([]byte, 28)
	vsaSub255[0] = byte(CodeAccessRequest)
	vsaSub255[1] = 4
	binary.BigEndian.PutUint16(vsaSub255[2:4], 28)
	vsaSub255[20] = byte(AttrVendorSpecific)
	vsaSub255[21] = 8
	binary.BigEndian.PutUint32(vsaSub255[22:26], VendorMicrosoft)
	vsaSub255[26] = 1
	vsaSub255[27] = 255

	cases := []struct {
		name      string
		in        []byte
		wantErr   error
		badVSASub bool
	}{
		{name: "header_len_4096", in: hdr4096, wantErr: ErrInvalidLength},
		{name: "header_len_65535", in: hdr65535, wantErr: ErrInvalidLength},
		{name: "truncated_vsa_attr_len_255", in: vsaOuter255, wantErr: ErrInvalidAttribute},
		{name: "truncated_vsa_subattr_len_255", in: vsaSub255, badVSASub: true},
	}

	const runs = 50
	for _, tc := range cases {
		pkt, err := ParsePacket(tc.in)
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: ParsePacket err = %v, want %v", tc.name, err, tc.wantErr)
		}
		if tc.wantErr != nil {
			if verr := VerifyRequest(tc.in, "secret"); !errors.Is(verr, tc.wantErr) {
				t.Fatalf("%s: VerifyRequest err = %v, want %v", tc.name, verr, tc.wantErr)
			}
		} else if tc.badVSASub {
			if len(pkt.Attributes) != 1 {
				t.Fatalf("%s: len(Attributes) = %d, want 1", tc.name, len(pkt.Attributes))
			}
			if _, _, ok := ParseVSA(pkt.Attributes[0]); ok {
				t.Fatalf("%s: ParseVSA unexpectedly succeeded", tc.name)
			}
		}

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			p, callErr := ParsePacket(tc.in)
			if tc.wantErr != nil {
				if callErr == nil {
					t.Fatalf("%s: ParsePacket unexpectedly succeeded", tc.name)
				}
				_ = VerifyRequest(tc.in, "secret")
			} else {
				if callErr != nil {
					t.Fatalf("%s: ParsePacket err = %v", tc.name, callErr)
				}
				_, _, ok := ParseVSA(p.Attributes[0])
				if ok {
					t.Fatalf("%s: ParseVSA unexpectedly succeeded", tc.name)
				}
			}
		}
		runtime.ReadMemStats(&after)

		bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
		t.Logf("%s: bytesPerOp=%d", tc.name, bytesPerOp)
		if bytesPerOp > 4096 {
			t.Fatalf("%s: bytesPerOp = %d, want <= 4096", tc.name, bytesPerOp)
		}
	}
}

func TestRadSecAbruptDisconnectAndCloseNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	ln := wiretest.NewPipeListener()
	srv := NewUnstartedServer()
	srv.Secret = DefaultRadSecSecret
	srv.t = t
	srv.Listener = ln
	srv.TLS = &tls.Config{}

	entered := make(chan struct{}, 2)
	srv.SetOnPacket(func(ex *Exchange) {
		ex.Delay = time.Hour
		entered <- struct{}{}
	})
	srv.Start()

	// 1. Abrupt close before TLS ClientHello.
	c0, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c0.Close()

	// 2. Plaintext garbage into TLS listener.
	c1, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write([]byte("not-a-tls-record\r\n"))
	_ = c1.Close()

	// 3. Valid TLS handshake followed by truncated mid-packet disconnect.
	tcTrunc, err := srv.DialTLS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tcTrunc.Write([]byte{byte(CodeStatusServer), 1, 0, 40, 1, 2, 3})
	_ = tcTrunc.Close()

	// 4. Two concurrent in-flight RadSec CoA requests stalled in delay when Server.Close runs.
	tcLive, err := srv.DialTLS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		w, err := (Packet{
			Code:       CodeCoARequest,
			Identifier: uint8(50 + i),
			Attributes: []Attribute{StringAttr(AttrUserName, "alice")},
		}).SignRequest(DefaultRadSecSecret, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tcLive.Write(w); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		<-entered
	}

	srv.Close()
	_ = tcLive.Close()

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines after RadSec teardown:\n%s", leaked)
	}
}

func TestSynctestRadSecMultiplexingDisconnectCancelAndVirtualUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer()
		srv.Secret = DefaultRadSecSecret
		srv.t = t
		srv.Listener = ln
		srv.TLS = &tls.Config{}

		// Unstarted Server with PipeListener/TLS must return immediately instead of blocking Accept or reporting wrong TLS error.
		if _, err := srv.Dial(context.Background()); err == nil {
			t.Fatal("expected unstarted Server.Dial to fail immediately in synctest")
		}
		if _, err := srv.DialTLS(context.Background()); err == nil {
			t.Fatal("expected unstarted Server.DialTLS to fail immediately in synctest")
		}
		srv.SetUser("alice", "radsec-pw", StringAttr(AttrFilterID, "radsec-admins"))

		entered1h := make(chan struct{}, 1)
		srv.SetOnPacket(func(ex *Exchange) {
			switch ex.Request.Identifier {
			case 1:
				ex.Delay = 5 * time.Second
			case 2:
				ex.Delay = 0
				ex.DisconnectACK(StringAttr(AttrReplyMessage, "disconnected"))
			case 3:
				ex.Delay = time.Hour
				entered1h <- struct{}{}
			}
		})
		srv.Start()
		defer srv.Close()

		conn, err := srv.DialTLS(context.Background())
		if err != nil {
			t.Fatalf("DialTLS in synctest: %v", err)
		}
		defer conn.Close()

		auth1 := [16]byte{1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4}
		encPW, err := EncryptUserPassword("radsec-pw", auth1, DefaultRadSecSecret)
		if err != nil {
			t.Fatal(err)
		}
		pkt1, err := (Packet{
			Code:          CodeAccessRequest,
			Identifier:    1,
			Authenticator: auth1,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encPW},
			},
		}).SignRequest(DefaultRadSecSecret, true)
		if err != nil {
			t.Fatal(err)
		}

		pkt2, err := (Packet{
			Code:       CodeDisconnectRequest,
			Identifier: 2,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				StringAttr(AttrAcctSessionID, "radsec-sess-1"),
			},
		}).SignRequest(DefaultRadSecSecret, true)
		if err != nil {
			t.Fatal(err)
		}
		var auth2 [16]byte
		copy(auth2[:], pkt2[4:20])

		start := time.Now()
		if _, err := conn.Write(append(bytes.Clone(pkt1), pkt2...)); err != nil {
			t.Fatal(err)
		}

		rawFirst, err := ReadPacketStream(conn)
		if err != nil {
			t.Fatalf("ReadPacketStream(1): %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("Identifier 2 elapsed = %v, want 0", elapsed)
		}
		respFirst := verifySignedResponse(t, rawFirst, auth2, DefaultRadSecSecret, true)
		if respFirst.Identifier != 2 || respFirst.Code != CodeDisconnectACK {
			t.Fatalf("first reply = (id=%d, code=%v), want (2, Disconnect-ACK)", respFirst.Identifier, respFirst.Code)
		}

		rawSecond, err := ReadPacketStream(conn)
		if err != nil {
			t.Fatalf("ReadPacketStream(2): %v", err)
		}
		if elapsed := time.Since(start); elapsed != 5*time.Second {
			t.Fatalf("Identifier 1 elapsed = %v, want 5s", elapsed)
		}
		respSecond := verifySignedResponse(t, rawSecond, auth1, DefaultRadSecSecret, true)
		if respSecond.Identifier != 1 || respSecond.Code != CodeAccessAccept {
			t.Fatalf("second reply = (id=%d, code=%v), want (1, Access-Accept)", respSecond.Identifier, respSecond.Code)
		}

		// Send Identifier 3 (1h delay) followed by a malformed frame length (< 20).
		// The connection error must cancel connCtx immediately without waiting 1 hour.
		pkt3, err := (Packet{
			Code:       CodeCoARequest,
			Identifier: 3,
			Attributes: []Attribute{StringAttr(AttrUserName, "alice")},
		}).SignRequest(DefaultRadSecSecret, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(pkt3); err != nil {
			t.Fatal(err)
		}
		<-entered1h
		synctest.Wait()

		cancelStart := time.Now()
		if _, err := conn.Write([]byte{byte(CodeStatusServer), 99, 0, 10}); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPacketStream(conn); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF on malformed frame, got %v", err)
		}
		synctest.Wait()

		if elapsed := time.Since(cancelStart); elapsed != 0 {
			t.Fatalf("malformed frame took %v virtual time instead of canceling 1h delay immediately", elapsed)
		}
		srv.mu.Lock()
		remConns := len(srv.streamConns)
		srv.mu.Unlock()
		if remConns != 0 {
			t.Fatalf("streamConns = %d after malformed frame disconnect, want 0", remConns)
		}

		// Virtual UDP Server.Dial via wiretest.NewNet() inside synctest.Test.
		vnet := wiretest.NewNet(7)
		defer vnet.Close()

		udpSrv := NewUnstartedServer()
		udpSrv.Secret = "vnet-udp-secret"
		udpSrv.t = t
		udpSrv.Conn = vnet.MustListenPacket("udp", "10.0.0.1:1812")
		udpSrv.Start()
		defer udpSrv.Close()

		uCli, err := udpSrv.Dial(context.Background())
		if err != nil {
			t.Fatalf("virtual UDP Server.Dial in synctest: %v", err)
		}
		defer uCli.Close()

		stAuth := [16]byte{7, 7, 7, 7}
		stReq, err := (Packet{
			Code:          CodeStatusServer,
			Identifier:    12,
			Authenticator: stAuth,
		}).SignRequest("vnet-udp-secret", true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := uCli.Write(stReq); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, err := uCli.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		uResp := verifySignedResponse(t, buf[:n], stAuth, "vnet-udp-secret", true)
		if uResp.Code != CodeAccessAccept || uResp.Identifier != 12 {
			t.Fatalf("virtual UDP Status-Server reply = (%v, id=%d)", uResp.Code, uResp.Identifier)
		}
	})
}
