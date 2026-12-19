package ntptest

import (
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

	srvConn, cliConn := wiretest.NewPacketPair(123, 52000)
	srv := NewUnstartedServer()
	srv.t = t
	srv.Conn = srvConn
	srv.SetNetworkDelay(0, time.Hour)

	entered := make(chan struct{}, 4)
	srv.SetOnPacket(func(ex *Exchange) {
		ex.ProcessingDelay = time.Hour
		entered <- struct{}{}
	})
	srv.Start()

	reqWire, err := (Packet{
		Version:      4,
		Mode:         ModeClient,
		TransmitTime: TimestampFromTime(time.Unix(1700000000, 0).UTC()),
	}).MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	for range 4 {
		if _, err := cliConn.WriteTo(reqWire, srvConn.LocalAddr()); err != nil {
			t.Fatalf("cliConn.WriteTo: %v", err)
		}
	}
	for range 4 {
		<-entered
	}

	srv.SetNetworkDelay(time.Hour, time.Hour)
	for range 2 {
		if _, err := cliConn.WriteTo(reqWire, srvConn.LocalAddr()); err != nil {
			t.Fatalf("cliConn.WriteTo: %v", err)
		}
	}
	deadline := time.Now().Add(time.Second)
	for srv.RequestCount() < 6 {
		if !time.Now().Before(deadline) {
			t.Fatalf("RequestCount = %d, want 6", srv.RequestCount())
		}
		runtime.Gosched()
	}
	for range 8 {
		runtime.Gosched()
	}

	srv.Close()
	_ = cliConn.Close()

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestParsePacketShortAndExtensionAllocationBound(t *testing.T) {
	validHdr, err := (Packet{
		Version:      4,
		Mode:         ModeClient,
		TransmitTime: TimestampFromTime(time.Unix(1700000000, 0).UTC()),
	}).MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	extClaim64K := append(append([]byte(nil), validHdr...), 0x01, 0x02, 0xff, 0xff)
	extTrailing256 := make([]byte, 256)
	copy(extTrailing256, validHdr)
	extTrailing256[48] = 0x00
	extTrailing256[49] = 0x02
	extTrailing256[50] = 0xff
	extTrailing256[51] = 0xff

	cases := []struct {
		name    string
		in      []byte
		wantErr error
	}{
		{name: "empty", in: []byte{}, wantErr: ErrPacketTooShort},
		{name: "short_1b", in: []byte{0x23}, wantErr: ErrPacketTooShort},
		{name: "short_47b", in: make([]byte, HeaderSize-1), wantErr: ErrPacketTooShort},
		{name: "extension_oversized_len_52b", in: extClaim64K, wantErr: nil},
		{name: "extension_trailing_256b", in: extTrailing256, wantErr: nil},
	}

	const runs = 50
	var sink Packet
	for _, tc := range cases {
		pkt, err := ParsePacket(tc.in)
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
		}
		sink = pkt

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			p, callErr := ParsePacket(tc.in)
			if (callErr != nil) != (tc.wantErr != nil) {
				t.Fatalf("%s: unexpected err %v", tc.name, callErr)
			}
			sink = p
		}
		runtime.ReadMemStats(&after)

		bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
		t.Logf("%s: bytesPerOp=%d", tc.name, bytesPerOp)
		if bytesPerOp > 4096 {
			t.Fatalf("%s: bytesPerOp = %d, want <= 4096", tc.name, bytesPerOp)
		}
	}
	_ = sink
}
