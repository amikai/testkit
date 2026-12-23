package modbus_test

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	svmodbus "github.com/simonvetter/modbus"

	"github.com/amikai/testkit/modbustest"
	"github.com/amikai/testkit/wiretest"
)

func listenLoopbackSegmented(t *testing.T, maxSeg int) net.Listener {
	t.Helper()
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	return wiretest.WrapListener(rawLn, wiretest.StreamFault{
		MaxSegment: maxSeg,
	})
}

func TestSimonVetterModbusInterop(t *testing.T) {
	t.Parallel()

	t.Run("segmented_tcp_encodings_and_stale_txid_discard", func(t *testing.T) {
		t.Parallel()

		srv := modbustest.NewUnstartedServer()
		srv.Listener = listenLoopbackSegmented(t, 2)
		srv.SetCoils(0, true, false, true, true, false, true, false, false, true, true)
		srv.SetDiscreteInputs(10, false, true, false, true)
		srv.SetInputRegisters(50, 0x1357, 0x2468)
		srv.Unit(2).SetHoldingRegisters(0, 0x7788)
		srv.SetAllowedUnits(1, 2)
		srv.Start()
		t.Cleanup(srv.Close)

		cli, err := svmodbus.NewClient(&svmodbus.ClientConfiguration{
			URL:     "tcp://" + srv.Addr,
			Timeout: 2 * time.Second,
			Logger:  log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if err := cli.Open(); err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = cli.Close() })

		// Coils, discrete inputs, and input registers over 2-byte segmented stream.
		coils, err := cli.ReadCoils(0, 10)
		if err != nil || !reflect.DeepEqual(coils, []bool{true, false, true, true, false, true, false, false, true, true}) {
			t.Fatalf("ReadCoils = (%v, %v)", coils, err)
		}
		if err := cli.WriteCoils(20, []bool{false, true, true, false, true, false, false, true, true}); err != nil {
			t.Fatalf("WriteCoils: %v", err)
		}
		if got := srv.Coils(20, 9); !reflect.DeepEqual(got, []bool{false, true, true, false, true, false, false, true, true}) {
			t.Fatalf("server Coils(20, 9) = %v", got)
		}
		discs, err := cli.ReadDiscreteInputs(10, 4)
		if err != nil || !reflect.DeepEqual(discs, []bool{false, true, false, true}) {
			t.Fatalf("ReadDiscreteInputs = (%v, %v)", discs, err)
		}
		inRegs, err := cli.ReadRegisters(50, 2, svmodbus.INPUT_REGISTER)
		if err != nil || !reflect.DeepEqual(inRegs, []uint16{0x1357, 0x2468}) {
			t.Fatalf("ReadRegisters(INPUT) = (%v, %v)", inRegs, err)
		}

		// Cross-verify all 4 endianness × word-order modes against modbustest.WordOrder.
		for _, mode := range []struct {
			svEnd   svmodbus.Endianness
			svWord  svmodbus.WordOrder
			tkOrder modbustest.WordOrder
		}{
			{svmodbus.BIG_ENDIAN, svmodbus.HIGH_WORD_FIRST, modbustest.BigEndian},
			{svmodbus.BIG_ENDIAN, svmodbus.LOW_WORD_FIRST, modbustest.BigEndianWordSwap},
			{svmodbus.LITTLE_ENDIAN, svmodbus.LOW_WORD_FIRST, modbustest.LittleEndian},
			{svmodbus.LITTLE_ENDIAN, svmodbus.HIGH_WORD_FIRST, modbustest.LittleEndianWordSwap},
		} {
			if err := cli.SetEncoding(mode.svEnd, mode.svWord); err != nil {
				t.Fatalf("SetEncoding(%v, %v): %v", mode.svEnd, mode.svWord, err)
			}
			const wantU32 uint32 = 0x11223344
			const wantF32 float32 = -42.125
			const wantU64 uint64 = 0x0102030405060708
			const wantF64 float64 = 3.141592653589793

			if err := cli.WriteUint32(100, wantU32); err != nil {
				t.Fatalf("WriteUint32: %v", err)
			}
			r32 := srv.HoldingRegisters(100, 2)
			if got := modbustest.DecodeUint32(mode.tkOrder, [2]uint16{r32[0], r32[1]}); got != wantU32 {
				t.Fatalf("order=%v DecodeUint32 = %#x, want %#x", mode.tkOrder, got, wantU32)
			}
			if err := cli.WriteFloat32(102, wantF32); err != nil {
				t.Fatalf("WriteFloat32: %v", err)
			}
			rf32 := srv.HoldingRegisters(102, 2)
			if got := modbustest.DecodeFloat32(mode.tkOrder, [2]uint16{rf32[0], rf32[1]}); got != wantF32 {
				t.Fatalf("order=%v DecodeFloat32 = %v, want %v", mode.tkOrder, got, wantF32)
			}
			u64Regs := modbustest.Uint64Registers(mode.tkOrder, wantU64)
			srv.SetHoldingRegisters(110, u64Regs[:]...)
			if got, err := cli.ReadUint64(110, svmodbus.HOLDING_REGISTER); err != nil || got != wantU64 {
				t.Fatalf("order=%v ReadUint64 = (%#x, %v), want %#x", mode.tkOrder, got, err, wantU64)
			}
			f64Regs := modbustest.Float64Registers(mode.tkOrder, wantF64)
			srv.SetHoldingRegisters(114, f64Regs[:]...)
			if got, err := cli.ReadFloat64(114, svmodbus.HOLDING_REGISTER); err != nil || got != wantF64 {
				t.Fatalf("order=%v ReadFloat64 = (%v, %v), want %v", mode.tkOrder, got, err, wantF64)
			}
		}

		// Multi-unit gateway switch & unlisted unit exception mapping.
		if err := cli.SetEncoding(svmodbus.BIG_ENDIAN, svmodbus.HIGH_WORD_FIRST); err != nil {
			t.Fatal(err)
		}
		if err := cli.SetUnitId(2); err != nil {
			t.Fatal(err)
		}
		if reg, err := cli.ReadRegister(0, svmodbus.HOLDING_REGISTER); err != nil || reg != 0x7788 {
			t.Fatalf("Unit 2 ReadRegister = (0x%04X, %v), want 0x7788", reg, err)
		}
		if err := cli.SetUnitId(3); err != nil {
			t.Fatal(err)
		}
		if _, err := cli.ReadRegister(0, svmodbus.HOLDING_REGISTER); !errors.Is(err, svmodbus.ErrGWTargetFailedToRespond) {
			t.Fatalf("Unit 3 err = %v, want ErrGWTargetFailedToRespond", err)
		}

		// Prepend a stale mismatched TransactionID frame ahead of the real response:
		// simonvetter/modbus should discard the stale frame and read the matching one.
		if err := cli.SetUnitId(1); err != nil {
			t.Fatal(err)
		}
		srv.SetHoldingRegisters(300, 0xBEEF)
		srv.SetOnRequest(func(ex *modbustest.Exchange) {
			stale, _ := modbustest.EncodeFrame(modbustest.Frame{
				Header:   modbustest.MBAPHeader{TransactionID: ex.Request.Header.TransactionID + 900, UnitID: 1},
				Function: modbustest.FuncReadHoldingRegisters,
				Data:     []byte{2, 0xDE, 0xAD},
			})
			realWire, _ := modbustest.EncodeFrame(ex.Response)
			ex.SendRaw(append(stale, realWire...))
		})
		if reg, err := cli.ReadRegister(300, svmodbus.HOLDING_REGISTER); err != nil || reg != 0xBEEF {
			t.Fatalf("stale TxID resilience ReadRegister = (0x%04X, %v), want 0xBEEF", reg, err)
		}
	})

	t.Run("mbaps_mtls_tcp_plus_tls_and_role_rbac", func(t *testing.T) {
		t.Parallel()

		srv := modbustest.NewTestMTLSServer(t)
		srv.SetHoldingRegisters(0, 0x1111)
		srv.SetOnRequest(func(ex *modbustest.Exchange) {
			if ex.Request.Function == modbustest.FuncWriteSingleRegister && ex.ClientRole() != "Operator" {
				ex.ReplyException(modbustest.ExceptionIllegalFunction)
			}
		})

		viewerCert := srv.IssueClientCertWithRole("sv-viewer", "Viewer")
		viewerCli, err := svmodbus.NewClient(&svmodbus.ClientConfiguration{
			URL:           "tcp+tls://" + srv.Addr,
			Timeout:       2 * time.Second,
			TLSClientCert: &viewerCert,
			TLSRootCAs:    srv.CertPool(),
			Logger:        log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("NewClient(viewer): %v", err)
		}
		if err := viewerCli.Open(); err != nil {
			t.Fatalf("viewer Open: %v", err)
		}
		t.Cleanup(func() { _ = viewerCli.Close() })

		if got, err := viewerCli.ReadRegister(0, svmodbus.HOLDING_REGISTER); err != nil || got != 0x1111 {
			t.Fatalf("viewer ReadRegister = (0x%04X, %v)", got, err)
		}
		if err := viewerCli.WriteRegister(0, 0x2222); !errors.Is(err, svmodbus.ErrIllegalFunction) {
			t.Fatalf("viewer WriteRegister err = %v, want ErrIllegalFunction", err)
		}

		opCert := srv.IssueClientCertWithRole("sv-operator", "Operator")
		opCli, err := svmodbus.NewClient(&svmodbus.ClientConfiguration{
			URL:           "tcp+tls://" + srv.Addr,
			Timeout:       2 * time.Second,
			TLSClientCert: &opCert,
			TLSRootCAs:    srv.CertPool(),
			Logger:        log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("NewClient(operator): %v", err)
		}
		if err := opCli.Open(); err != nil {
			t.Fatalf("operator Open: %v", err)
		}
		t.Cleanup(func() { _ = opCli.Close() })

		if err := opCli.WriteRegister(0, 0x2222); err != nil || srv.HoldingRegisters(0, 1)[0] != 0x2222 {
			t.Fatalf("operator WriteRegister failed: err=%v reg=0x%04X", err, srv.HoldingRegisters(0, 1)[0])
		}
	})
}

func TestSimonVetterWriteBytesMutatesCallerSlice(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/simonvetter/modbus (client.go:879-896): WriteBytes and WriteRawBytes mutate caller's input byte slice and spare capacity in place")
	}

	srv := modbustest.NewTestServer(t)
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

	srv := modbustest.NewTestServer(t)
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
