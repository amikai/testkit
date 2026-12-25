package modbus_test

import (
	"os"
	"testing"

	gbmodbus "github.com/goburrow/modbus"

	"github.com/amikai/testkit/modbustest"
)

func TestGoburrowReadHoldingRegistersShortByteCountAccepted(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("dormant upstream bug in github.com/goburrow/modbus v0.1.0 (client.go:116-122): ReadHoldingRegisters does not verify response ByteCount == 2*quantity")
	}

	srv := modbustest.NewServer(t)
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
