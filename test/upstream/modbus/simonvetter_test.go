package modbus_test

import (
	"bytes"
	"errors"
	"io"
	"log"
	"os"
	"testing"
	"time"

	svmodbus "github.com/simonvetter/modbus"

	"github.com/amikai/testkit/modbustest"
)

func TestSimonVetterWriteBytesMutatesCallerSlice(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/simonvetter/modbus (client.go:879-896): WriteBytes and WriteRawBytes mutate caller's input byte slice and spare capacity in place")
	}

	srv := modbustest.NewServer(t)
	cli, err := svmodbus.NewClient(&svmodbus.ClientConfiguration{
		URL:     "tcp://" + srv.Addr,
		Timeout: 2 * time.Second,
		Logger:  log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	if err := cli.SetEncoding(svmodbus.LITTLE_ENDIAN, svmodbus.HIGH_WORD_FIRST); err != nil {
		t.Fatal(err)
	}
	payload := []byte{0x01, 0x02, 0x03, 0x04}
	if err := cli.WriteBytes(0, payload); err != nil {
		t.Fatalf("WriteBytes: %v", err)
	}
	if !bytes.Equal(payload, []byte{0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("WriteBytes mutated caller slice in-place to %#x, want 0x01020304", payload)
	}

	backing := []byte{0xAA, 0xBB, 0xCC, 0xFF}
	if err := cli.WriteRawBytes(10, backing[:3]); err != nil {
		t.Fatalf("WriteRawBytes: %v", err)
	}
	if backing[3] != 0xFF {
		t.Fatalf("WriteRawBytes overwrote caller backing array beyond len: backing[3]=0x%02X, want 0xFF", backing[3])
	}
}

func TestSimonVetterReadUint32sQuantityUint16Overflow(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/simonvetter/modbus (client.go:440,468,496,524): ReadUint32s/ReadFloat32s/ReadUint64s/ReadFloat64s overflow uint16 quantity multiplication and bypass >125 check")
	}

	srv := modbustest.NewServer(t)
	srv.SetHoldingRegisters(0, 0x1122, 0x3344)

	cli, err := svmodbus.NewClient(&svmodbus.ClientConfiguration{
		URL:     "tcp://" + srv.Addr,
		Timeout: 2 * time.Second,
		Logger:  log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })

	// 32769 * 2 wraps uint16 to 2, bypassing quantity*2 > 125 and silently reading 1 uint32!
	vals, err := cli.ReadUint32s(0, 32769, svmodbus.HOLDING_REGISTER)
	if !errors.Is(err, svmodbus.ErrUnexpectedParameters) {
		t.Fatalf("ReadUint32s(quantity=32769) returned (len=%d, err=%v), want ErrUnexpectedParameters", len(vals), err)
	}
}
