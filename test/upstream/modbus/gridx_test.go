package modbus_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"sync/atomic"
	"testing"

	gridx "github.com/grid-x/modbus"

	"github.com/amikai/testkit/modbustest"
	"github.com/amikai/testkit/wiretest"
)

func TestGridXReadDeviceIdentificationTruncatedTLVPanic(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/grid-x/modbus (client.go:584): ReadDeviceIdentification panics with index out of range on truncated object TLV")
	}

	pipeLn := wiretest.NewPipeListener()
	t.Cleanup(func() { _ = pipeLn.Close() })

	srv := modbustest.NewUnstartedServer(t)
	srv.Listener = pipeLn
	srv.SetOnRequest(func(ex *modbustest.Exchange) {
		// 6-byte MEI 0x0E header claiming numObjects = 1 with 0 object TLV bytes.
		ex.ReplyPDU(modbustest.FuncEncapsulatedInterface, []byte{
			modbustest.MEIReadDeviceID,
			modbustest.ReadDevIDBasic,
			0x81,
			0x00,
			0x00,
			0x01,
		})
	})
	srv.Start()

	handler := gridx.NewTCPClientHandler(srv.Addr, gridx.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return pipeLn.DialContext(ctx, network, addr)
	}))
	handler.IdleTimeout = -1
	handler.SlaveID = 1
	cli := gridx.NewClient(handler)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("ReadDeviceIdentification panicked instead of returning error on truncated TLV: %v", r)
		}
	}()
	if _, err := cli.ReadDeviceIdentification(t.Context(), gridx.ReadDeviceIDCodeBasic); err == nil {
		t.Fatal("expected error on truncated ReadDeviceIdentification TLV, got nil")
	}
}

func TestGridXReadFIFOQueueOffByOneAndSliceBoundsPanic(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/grid-x/modbus (client.go:491-499): ReadFIFOQueue rejects valid V1.1b3 §6.18 responses (len-1 vs len-2) and panics with slice bounds out of range")
	}

	t.Run("valid_v1_1b3_response_rejected", func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		t.Cleanup(func() { _ = pipeLn.Close() })

		srv := modbustest.NewUnstartedServer(t)
		srv.Listener = pipeLn
		srv.SetOnRequest(func(ex *modbustest.Exchange) {
			// Modbus V1.1b3 §6.18: 2-byte ByteCount (4) + 2-byte FIFOCount (1) + 1 register (0x1234).
			ex.ReplyPDU(0x18, []byte{0x00, 0x04, 0x00, 0x01, 0x12, 0x34})
		})
		srv.Start()

		handler := gridx.NewTCPClientHandler(srv.Addr, gridx.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return pipeLn.DialContext(ctx, network, addr)
		}))
		handler.IdleTimeout = -1
		cli := gridx.NewClient(handler)

		got, err := cli.ReadFIFOQueue(t.Context(), 0)
		if err != nil || !bytes.Equal(got, []byte{0x12, 0x34}) {
			t.Fatalf("ReadFIFOQueue rejected valid V1.1b3 §6.18 response: got=(%#x, %v)", got, err)
		}
	})

	t.Run("malformed_count_0_panics", func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		t.Cleanup(func() { _ = pipeLn.Close() })

		srv := modbustest.NewUnstartedServer(t)
		srv.Listener = pipeLn
		srv.SetOnRequest(func(ex *modbustest.Exchange) {
			// len(Data) == 4, ByteCount == 0 passes len >= 4 and length < count,
			// then panics in binary.BigEndian.Uint16(response.Data[2:2]).
			ex.ReplyPDU(0x18, []byte{0x00, 0x00, 0x00, 0x00})
		})
		srv.Start()

		handler := gridx.NewTCPClientHandler(srv.Addr, gridx.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return pipeLn.DialContext(ctx, network, addr)
		}))
		handler.IdleTimeout = -1
		cli := gridx.NewClient(handler)

		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("ReadFIFOQueue panicked with slice bounds out of range: %v", r)
			}
		}()
		_, _ = cli.ReadFIFOQueue(t.Context(), 0)
	})
}

func TestGridXReadDeviceIdentificationCyclicNextObjectIDUnboundedRecursion(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/grid-x/modbus (client.go:607-624): ReadDeviceIdentification recurses without bound when MoreFollows=0xFF repeats NextObjectID")
	}

	pipeLn := wiretest.NewPipeListener()
	t.Cleanup(func() { _ = pipeLn.Close() })

	var calls atomic.Int32
	srv := modbustest.NewUnstartedServer(t)
	srv.Listener = pipeLn
	srv.SetOnRequest(func(ex *modbustest.Exchange) {
		// There are only 256 possible uint8 Object IDs (0x00..0xFF). Stop feeding
		// cyclic MoreFollows=0xFF after 300 calls so the test fails cleanly rather
		// than crashing the test binary with a goroutine stack overflow.
		if calls.Add(1) > 300 {
			ex.ReplyException(modbustest.ExceptionServerDeviceFailure)
			return
		}
		ex.ReplyPDU(modbustest.FuncEncapsulatedInterface, []byte{
			modbustest.MEIReadDeviceID,
			modbustest.ReadDevIDBasic,
			0x81,
			0xFF, // MoreFollows = true
			0x01, // repeating NextObjectID = 0x01
			0x01,
			0x01, 0x01, 'X',
		})
	})
	srv.Start()

	handler := gridx.NewTCPClientHandler(srv.Addr, gridx.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return pipeLn.DialContext(ctx, network, addr)
	}))
	handler.IdleTimeout = -1
	cli := gridx.NewClient(handler)

	_, _ = cli.ReadDeviceIdentification(t.Context(), gridx.ReadDeviceIDCodeBasic)
	if got := calls.Load(); got > 256 {
		t.Fatalf("ReadDeviceIdentification issued %d recursive requests (> 256 distinct uint8 Object IDs) without detecting repeated NextObjectID", got)
	}
}
