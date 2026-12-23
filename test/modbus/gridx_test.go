package modbus_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	gridx "github.com/grid-x/modbus"

	"github.com/amikai/testkit/modbustest"
	"github.com/amikai/testkit/wiretest"
)

func TestGridXModbusInterop(t *testing.T) {
	t.Parallel()

	t.Run("segmented_tcp_all_functions_and_multi_unit", func(t *testing.T) {
		t.Parallel()

		pipeLn := wiretest.NewPipeListener()
		segLn := wiretest.WrapListener(pipeLn, wiretest.StreamFault{
			MaxSegment: 3,
		})
		t.Cleanup(func() { _ = segLn.Close() })

		srv := modbustest.NewUnstartedServer()
		srv.Listener = segLn
		srv.SetCoils(10, true, false, true, true, false, false, false, true, true)
		srv.SetDiscreteInputs(20, false, true, true, false)
		srv.SetHoldingRegisters(100, 0x1234, 0x5678, 0x9ABC)
		srv.SetInputRegisters(200, 0xCAFE, 0xBABE)
		srv.SetDeviceIdentification(map[uint8]string{
			0x00: "testkit",
			0x01: "modbustest",
			0x02: "v0.6.0",
			0x03: "https://example.invalid",
			0x80: string(bytes.Repeat([]byte("A"), 200)),
			0x81: string(bytes.Repeat([]byte("B"), 120)),
		})
		srv.Unit(2).SetHoldingRegisters(100, 0x2222, 0x3333, 0x4444)
		srv.SetAllowedUnits(1, 2)
		srv.Start()
		t.Cleanup(srv.Close)

		handler := gridx.NewTCPClientHandler(srv.Addr, gridx.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return pipeLn.DialContext(ctx, network, addr)
		}))
		handler.Timeout = 2 * time.Second
		handler.IdleTimeout = -1
		handler.SlaveID = 1

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := handler.Connect(ctx); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		t.Cleanup(func() { _ = handler.Close() })

		cli := gridx.NewClient(handler)

		// FC 0x01 & 0x02
		coils, err := cli.ReadCoils(ctx, 10, 9)
		if err != nil || !bytes.Equal(coils, []byte{0x8D, 0x01}) {
			t.Fatalf("ReadCoils = (%#x, %v), want 0x8d01", coils, err)
		}
		discs, err := cli.ReadDiscreteInputs(ctx, 20, 4)
		if err != nil || !bytes.Equal(discs, []byte{0x06}) {
			t.Fatalf("ReadDiscreteInputs = (%#x, %v), want 0x06", discs, err)
		}

		// FC 0x03 & 0x04
		hRegs, err := cli.ReadHoldingRegisters(ctx, 100, 3)
		if err != nil || !bytes.Equal(hRegs, modbustest.PackRegisters([]uint16{0x1234, 0x5678, 0x9ABC})) {
			t.Fatalf("ReadHoldingRegisters = (%#x, %v)", hRegs, err)
		}
		iRegs, err := cli.ReadInputRegisters(ctx, 200, 2)
		if err != nil || !bytes.Equal(iRegs, modbustest.PackRegisters([]uint16{0xCAFE, 0xBABE})) {
			t.Fatalf("ReadInputRegisters = (%#x, %v)", iRegs, err)
		}

		// FC 0x05, 0x06, 0x0F, 0x10
		if _, err := cli.WriteSingleCoil(ctx, 11, 0xFF00); err != nil || !srv.Coils(11, 1)[0] {
			t.Fatalf("WriteSingleCoil: err=%v coil=%v", err, srv.Coils(11, 1))
		}
		if _, err := cli.WriteSingleRegister(ctx, 101, 0x7777); err != nil || srv.HoldingRegisters(101, 1)[0] != 0x7777 {
			t.Fatalf("WriteSingleRegister: err=%v", err)
		}
		if _, err := cli.WriteMultipleCoils(ctx, 30, 10, []byte{0x55, 0x02}); err != nil {
			t.Fatalf("WriteMultipleCoils: %v", err)
		}
		if got := srv.Coils(30, 10); !reflect.DeepEqual(got, modbustest.UnpackCoils([]byte{0x55, 0x02}, 10)) {
			t.Fatalf("coils after FC 0x0F = %v", got)
		}
		if _, err := cli.WriteMultipleRegisters(ctx, 300, 2, []byte{0x00, 0x12, 0x00, 0x34}); err != nil {
			t.Fatalf("WriteMultipleRegisters: %v", err)
		}

		// FC 0x16 MaskWriteRegister (V1.1b3 §6.16 example: 0x0012 -> 0x0017)
		if _, err := cli.MaskWriteRegister(ctx, 300, 0x00F2, 0x0025); err != nil {
			t.Fatalf("MaskWriteRegister: %v", err)
		}
		if got := srv.HoldingRegisters(300, 1)[0]; got != 0x0017 {
			t.Fatalf("after MaskWriteRegister got 0x%04X, want 0x0017", got)
		}

		// FC 0x17 ReadWriteMultipleRegisters (atomic write-before-read on overlap)
		rwOut, err := cli.ReadWriteMultipleRegisters(ctx, 300, 2, 301, 1, []byte{0xAB, 0xCD})
		if err != nil || !bytes.Equal(rwOut, []byte{0x00, 0x17, 0xAB, 0xCD}) {
			t.Fatalf("ReadWriteMultipleRegisters = (%#x, %v)", rwOut, err)
		}

		// FC 0x2B / 0x0E ReadDeviceIdentification (Basic + MoreFollows=0xFF Extended pagination)
		basicObjs, err := cli.ReadDeviceIdentification(ctx, gridx.ReadDeviceIDCodeBasic)
		if err != nil || string(basicObjs[0x00]) != "testkit" || string(basicObjs[0x02]) != "v0.6.0" {
			t.Fatalf("ReadDeviceIdentification(Basic) = (%v, %v)", basicObjs, err)
		}
		extObjs, err := cli.ReadDeviceIdentification(ctx, gridx.ReadDeviceIDCodeExtended)
		if err != nil {
			t.Fatalf("ReadDeviceIdentification(Extended): %v", err)
		}
		if len(extObjs[0x80]) != 200 || len(extObjs[0x81]) != 120 {
			t.Fatalf("unexpected paginated device ID map: keys=%d", len(extObjs))
		}
		specObj, err := cli.ReadDeviceIdentificationSpecificObject(ctx, 0x01)
		if err != nil || string(specObj[0x01]) != "modbustest" {
			t.Fatalf("ReadDeviceIdentificationSpecificObject = (%v, %v)", specObj, err)
		}

		// Multi-unit gateway switch & unlisted UnitID 0x0B exception.
		handler.SetSlave(2)
		u2Regs, err := cli.ReadHoldingRegisters(ctx, 100, 2)
		if err != nil || !bytes.Equal(u2Regs, []byte{0x22, 0x22, 0x33, 0x33}) {
			t.Fatalf("Unit 2 ReadHoldingRegisters = (%#x, %v)", u2Regs, err)
		}
		handler.SetSlave(3)
		_, err = cli.ReadHoldingRegisters(ctx, 100, 1)
		var mbErr *gridx.Error
		if !errors.As(err, &mbErr) || mbErr.ExceptionCode != byte(modbustest.ExceptionGatewayTargetDeviceFailedToRespond) {
			t.Fatalf("Unit 3 err = %v, want Modbus exception 0x0B", err)
		}
	})

	t.Run("mbaps_mtls_with_role_oid", func(t *testing.T) {
		t.Parallel()

		srv := modbustest.NewTestMTLSServer(t)
		srv.SetHoldingRegisters(0, 0x4242)
		srv.SetOnRequest(func(ex *modbustest.Exchange) {
			if ex.Request.Function == modbustest.FuncWriteSingleRegister && ex.ClientRole() != "Operator" {
				ex.ReplyException(modbustest.ExceptionIllegalFunction)
			}
		})

		tlsCfg := srv.ClientTLSConfig()
		tlsCfg.Certificates = []tls.Certificate{srv.IssueClientCertWithRole("gridx-viewer", "Viewer")}
		handler := gridx.NewTCPClientHandler(srv.Addr, gridx.WithTLSConfig(tlsCfg))
		handler.Timeout = 2 * time.Second
		handler.IdleTimeout = -1
		handler.SlaveID = 1

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := handler.Connect(ctx); err != nil {
			t.Fatalf("mTLS Connect: %v", err)
		}
		t.Cleanup(func() { _ = handler.Close() })

		cli := gridx.NewClient(handler)
		got, err := cli.ReadHoldingRegisters(ctx, 0, 1)
		if err != nil || !bytes.Equal(got, []byte{0x42, 0x42}) {
			t.Fatalf("mTLS ReadHoldingRegisters = (%#x, %v)", got, err)
		}
		_, err = cli.WriteSingleRegister(ctx, 0, 0x9999)
		var mbErr *gridx.Error
		if !errors.As(err, &mbErr) || mbErr.ExceptionCode != byte(modbustest.ExceptionIllegalFunction) {
			t.Fatalf("Viewer write err = %v, want IllegalFunction(0x01)", err)
		}
	})
}

func TestGridXReadDeviceIdentificationTruncatedTLVPanic(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/grid-x/modbus (client.go:584): ReadDeviceIdentification panics with index out of range on truncated object TLV")
	}

	pipeLn := wiretest.NewPipeListener()
	t.Cleanup(func() { _ = pipeLn.Close() })

	srv := modbustest.NewUnstartedServer()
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
	t.Cleanup(srv.Close)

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

		srv := modbustest.NewUnstartedServer()
		srv.Listener = pipeLn
		srv.SetOnRequest(func(ex *modbustest.Exchange) {
			// Modbus V1.1b3 §6.18: 2-byte ByteCount (4) + 2-byte FIFOCount (1) + 1 register (0x1234).
			ex.ReplyPDU(0x18, []byte{0x00, 0x04, 0x00, 0x01, 0x12, 0x34})
		})
		srv.Start()
		t.Cleanup(srv.Close)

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

		srv := modbustest.NewUnstartedServer()
		srv.Listener = pipeLn
		srv.SetOnRequest(func(ex *modbustest.Exchange) {
			// len(Data) == 4, ByteCount == 0 passes len >= 4 and length < count,
			// then panics in binary.BigEndian.Uint16(response.Data[2:2]).
			ex.ReplyPDU(0x18, []byte{0x00, 0x00, 0x00, 0x00})
		})
		srv.Start()
		t.Cleanup(srv.Close)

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
	srv := modbustest.NewUnstartedServer()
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
	t.Cleanup(srv.Close)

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
