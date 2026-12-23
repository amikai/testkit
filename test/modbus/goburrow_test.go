package modbus_test

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	gbmodbus "github.com/goburrow/modbus"

	"github.com/amikai/testkit/modbustest"
)

func TestGoburrowModbusInterop(t *testing.T) {
	t.Parallel()

	srv := modbustest.NewUnstartedServer()
	srv.Listener = listenLoopbackSegmented(t, 2)
	srv.SetCoils(0, true, true, false, true)
	srv.SetDiscreteInputs(8, true, false, true, false)
	srv.SetHoldingRegisters(100, 0x0102, 0x0304)
	srv.SetInputRegisters(200, 0x5566)
	srv.Start()
	t.Cleanup(srv.Close)

	// Note: goburrow/modbus leaves handler.SlaveId == 0 by default; verify default
	// UnitID 0 works out-of-the-box against modbustest.Server.
	handler := gbmodbus.NewTCPClientHandler(srv.Addr)
	handler.Timeout = 2 * time.Second
	handler.IdleTimeout = 5 * time.Second
	if err := handler.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = handler.Close() })

	cli := gbmodbus.NewClient(handler)

	coils, err := cli.ReadCoils(0, 4)
	if err != nil || !bytes.Equal(coils, []byte{0x0B}) {
		t.Fatalf("ReadCoils = (%#x, %v), want 0x0b", coils, err)
	}
	discs, err := cli.ReadDiscreteInputs(8, 4)
	if err != nil || !bytes.Equal(discs, []byte{0x05}) {
		t.Fatalf("ReadDiscreteInputs = (%#x, %v), want 0x05", discs, err)
	}
	hRegs, err := cli.ReadHoldingRegisters(100, 2)
	if err != nil || !bytes.Equal(hRegs, []byte{0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("ReadHoldingRegisters = (%#x, %v)", hRegs, err)
	}
	iRegs, err := cli.ReadInputRegisters(200, 1)
	if err != nil || !bytes.Equal(iRegs, []byte{0x55, 0x66}) {
		t.Fatalf("ReadInputRegisters = (%#x, %v)", iRegs, err)
	}

	if _, err := cli.WriteSingleCoil(1, 0x0000); err != nil || srv.Coils(1, 1)[0] {
		t.Fatalf("WriteSingleCoil: err=%v", err)
	}
	if _, err := cli.WriteSingleRegister(100, 0x9999); err != nil || srv.HoldingRegisters(100, 1)[0] != 0x9999 {
		t.Fatalf("WriteSingleRegister: err=%v", err)
	}
	if _, err := cli.WriteMultipleCoils(16, 5, []byte{0x15}); err != nil {
		t.Fatalf("WriteMultipleCoils: %v", err)
	}
	if got := srv.Coils(16, 5); !reflect.DeepEqual(got, []bool{true, false, true, false, true}) {
		t.Fatalf("Coils(16, 5) = %v", got)
	}
	if _, err := cli.WriteMultipleRegisters(300, 2, []byte{0x00, 0x12, 0xAA, 0xBB}); err != nil {
		t.Fatalf("WriteMultipleRegisters: %v", err)
	}
	if _, err := cli.MaskWriteRegister(300, 0x00F2, 0x0025); err != nil || srv.HoldingRegisters(300, 1)[0] != 0x0017 {
		t.Fatalf("MaskWriteRegister: err=%v reg=0x%04X", err, srv.HoldingRegisters(300, 1)[0])
	}
	rw, err := cli.ReadWriteMultipleRegisters(300, 2, 301, 1, []byte{0xCC, 0xDD})
	if err != nil || !bytes.Equal(rw, []byte{0x00, 0x17, 0xCC, 0xDD}) {
		t.Fatalf("ReadWriteMultipleRegisters = (%#x, %v)", rw, err)
	}

	// Verify ModbusError exception mapping under StrictAddressing.
	srv.SetStrictAddressing(true)
	_, err = cli.ReadHoldingRegisters(999, 1)
	var mbErr *gbmodbus.ModbusError
	if !errors.As(err, &mbErr) || mbErr.ExceptionCode != byte(modbustest.ExceptionIllegalDataAddress) {
		t.Fatalf("unmapped StrictAddressing err = %v, want ModbusError(0x02)", err)
	}
}

func TestGoburrowReadHoldingRegistersShortByteCountAccepted(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("dormant upstream bug in github.com/goburrow/modbus v0.1.0 (client.go:116-122): ReadHoldingRegisters does not verify response ByteCount == 2*quantity")
	}

	srv := modbustest.NewTestServer(t)
	srv.SetOnRequest(func(ex *modbustest.Exchange) {
		// Client requests 4 registers (8 bytes), server returns ByteCount=2 (1 register).
		ex.ReplyPDU(modbustest.FuncReadHoldingRegisters, []byte{2, 0x12, 0x34})
	})

	cli := gbmodbus.TCPClient(srv.Addr)
	got, err := cli.ReadHoldingRegisters(0, 4)
	if err == nil {
		t.Fatalf("ReadHoldingRegisters(quantity=4) accepted 1-register short reply without error: %#x", got)
	}
}
