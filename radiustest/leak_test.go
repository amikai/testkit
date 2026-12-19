package radiustest

import (
	"encoding/binary"
	"errors"
	"runtime"
	"testing"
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
	srv := NewUnstartedServer("shared-secret")
	srv.t = t
	srv.Conn = srvConn
	srv.SetDelay(time.Hour)

	entered := make(chan struct{}, 4)
	srv.SetOnPacket(func(ex *Exchange) {
		ex.ProcessingDelay = time.Hour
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
