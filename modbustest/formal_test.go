package modbustest

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

// TestFormalModbusExceptionPrecedenceAndWriteNonInterference exhaustively checks
// Modbus Application Protocol V1.1b3 flowchart precedence:
//
//  1. Unlisted UnitID -> ExceptionGatewayTargetDeviceFailedToRespond (0x0B)
//  2. Unsupported / exception-bit FunctionCode -> ExceptionIllegalFunction (0x01)
//  3. Invalid PDU length, quantity bounds, byteCount mismatch, or single-coil
//     value != {0x0000, 0xFF00} -> ExceptionIllegalDataValue (0x03) BEFORE
//     checking address mapping or 64K address overflow!
//  4. Unmapped address (StrictAddressing) or 16-bit wraparound ->
//     ExceptionIllegalDataAddress (0x02)
//  5. Non-interference: every rejected request or overridden hook action
//     (Drop, ReplyException, ReplyPDU, SendRaw) leaves all four data tables
//     bit-for-bit identical to their pre-step snapshot.
func TestFormalModbusExceptionPrecedenceAndWriteNonInterference(t *testing.T) {
	t.Parallel()

	peer := netip.MustParseAddrPort("192.0.2.77:50201")
	t0 := time.Unix(1700000000, 0).UTC()

	type pduCase struct {
		name     string
		fn       FunctionCode
		data     []byte
		mutating bool
		wantExc  ExceptionCode
		strict   bool
	}

	cases := []pduCase{
		// Unsupported / exception-bit request function codes -> 0x01 even with bogus data.
		{name: "unsupported_fc_0x07", fn: 0x07, data: nil, wantExc: ExceptionIllegalFunction},
		{name: "unsupported_fc_0x65", fn: 0x65, data: []byte{1, 2, 3}, wantExc: ExceptionIllegalFunction},
		{name: "exception_bit_in_req", fn: FuncReadHoldingRegisters | ExceptionBit, data: u16Pair(65535, 0), wantExc: ExceptionIllegalFunction},

		// Precedence: quantity=0 or quantity>Max at addr=65535 MUST return 0x03 (IllegalDataValue), NOT 0x02!
		{name: "fc01_qty_zero_at_65535", fn: FuncReadCoils, data: u16Pair(65535, 0), strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc01_qty_2001_at_65535", fn: FuncReadCoils, data: u16Pair(65535, 2001), strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc02_short_pdu", fn: FuncReadDiscreteInputs, data: []byte{0x00, 0x01}, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc03_qty_zero_at_65535", fn: FuncReadHoldingRegisters, data: u16Pair(65535, 0), strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc03_qty_126_at_65535", fn: FuncReadHoldingRegisters, data: u16Pair(65535, 126), strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc04_qty_126_at_65535", fn: FuncReadInputRegisters, data: u16Pair(65535, 126), strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc05_bad_val_at_unmapped", fn: FuncWriteSingleCoil, data: u16Pair(999, 0x0001), mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc06_long_pdu_at_unmapped", fn: FuncWriteSingleRegister, data: []byte{0, 99, 0, 1, 0}, mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc0f_qty_1969_at_65535", fn: FuncWriteMultipleCoils, data: append(u16Pair(65535, 1969), make([]byte, 1+247)...), mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc0f_bad_bytecount_at_unmapped", fn: FuncWriteMultipleCoils, data: []byte{0x03, 0xE8, 0x00, 0x02, 0x02, 0x01, 0x00}, mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc10_qty_124_at_65535", fn: FuncWriteMultipleRegisters, data: append(u16Pair(65535, 124), make([]byte, 1+248)...), mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc10_qty_124_short_bytes_at_65535", fn: FuncWriteMultipleRegisters, data: append(u16Pair(65535, 124), make([]byte, 1+246)...), mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc10_mismatch_bytecount", fn: FuncWriteMultipleRegisters, data: []byte{0, 10, 0, 2, 2, 0, 1}, mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc16_short_pdu_at_unmapped", fn: FuncMaskWriteRegister, data: []byte{0x03, 0xE8, 0, 1}, mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc17_write_qty_122_at_65535", fn: FuncReadWriteMultipleRegisters, data: func() []byte {
			b := make([]byte, 9+244)
			binary.BigEndian.PutUint16(b[0:2], 65535)
			binary.BigEndian.PutUint16(b[2:4], 1)
			binary.BigEndian.PutUint16(b[4:6], 65535)
			binary.BigEndian.PutUint16(b[6:8], 122)
			b[8] = 244
			return b
		}(), mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},
		{name: "fc17_read_qty_126_at_65535", fn: FuncReadWriteMultipleRegisters, data: func() []byte {
			b := make([]byte, 9+2)
			binary.BigEndian.PutUint16(b[0:2], 65535)
			binary.BigEndian.PutUint16(b[2:4], 126)
			binary.BigEndian.PutUint16(b[4:6], 65535)
			binary.BigEndian.PutUint16(b[6:8], 1)
			b[8] = 2
			return b
		}(), mutating: true, strict: true, wantExc: ExceptionIllegalDataValue},

		// Address boundary & StrictAddressing -> 0x02 (IllegalDataAddress).
		{name: "fc01_wraparound", fn: FuncReadCoils, data: u16Pair(65535, 2), wantExc: ExceptionIllegalDataAddress},
		{name: "fc03_wraparound", fn: FuncReadHoldingRegisters, data: u16Pair(65530, 10), wantExc: ExceptionIllegalDataAddress},
		{name: "fc05_strict_unmapped", fn: FuncWriteSingleCoil, data: u16Pair(12, CoilOn), mutating: true, strict: true, wantExc: ExceptionIllegalDataAddress},
		{name: "fc06_strict_unmapped", fn: FuncWriteSingleRegister, data: u16Pair(12, 0x5555), mutating: true, strict: true, wantExc: ExceptionIllegalDataAddress},
		{name: "fc0f_partial_unmapped", fn: FuncWriteMultipleCoils, data: []byte{0, 10, 0, 3, 1, 0x07}, mutating: true, strict: true, wantExc: ExceptionIllegalDataAddress},
		{name: "fc10_wraparound", fn: FuncWriteMultipleRegisters, data: []byte{0xFF, 0xFF, 0, 2, 4, 0, 1, 0, 2}, mutating: true, wantExc: ExceptionIllegalDataAddress},
		{name: "fc16_strict_unmapped", fn: FuncMaskWriteRegister, data: []byte{0, 12, 0xFF, 0x00, 0x00, 0x11}, mutating: true, strict: true, wantExc: ExceptionIllegalDataAddress},

		// MEI 0x2B / 0x0E precedence.
		{name: "fc2b_empty_data", fn: FuncEncapsulatedInterface, data: nil, wantExc: ExceptionIllegalDataValue},
		{name: "fc2b_unsupported_mei_0x0d", fn: FuncEncapsulatedInterface, data: []byte{0x0D}, wantExc: ExceptionIllegalFunction},
		{name: "fc2b_bad_read_code_0x05", fn: FuncEncapsulatedInterface, data: []byte{MEIReadDeviceID, 0x05, 0x00}, wantExc: ExceptionIllegalDataValue},
		{name: "fc2b_unknown_specific_obj", fn: FuncEncapsulatedInterface, data: []byte{MEIReadDeviceID, ReadDevIDSpecific, 0xFE}, wantExc: ExceptionIllegalDataAddress},

		// Valid writes & reads -> ExceptionNone.
		{name: "fc05_valid", fn: FuncWriteSingleCoil, data: u16Pair(10, CoilOff), mutating: true, strict: true, wantExc: ExceptionNone},
		{name: "fc06_valid", fn: FuncWriteSingleRegister, data: u16Pair(10, 0x4321), mutating: true, strict: true, wantExc: ExceptionNone},
		{name: "fc0f_valid", fn: FuncWriteMultipleCoils, data: []byte{0, 10, 0, 2, 1, 0x02}, mutating: true, strict: true, wantExc: ExceptionNone},
		{name: "fc10_valid", fn: FuncWriteMultipleRegisters, data: []byte{0, 10, 0, 2, 4, 0xAA, 0xBB, 0xCC, 0xDD}, mutating: true, strict: true, wantExc: ExceptionNone},
		{name: "fc16_valid", fn: FuncMaskWriteRegister, data: []byte{0, 10, 0xFF, 0x00, 0x12, 0x34}, mutating: true, strict: true, wantExc: ExceptionNone},
		{name: "fc17_valid", fn: FuncReadWriteMultipleRegisters, data: []byte{0, 10, 0, 2, 0, 10, 0, 2, 4, 0x11, 0x22, 0x33, 0x44}, mutating: true, strict: true, wantExc: ExceptionNone},
	}

	type hookMode uint8
	const (
		hookNone hookMode = iota
		hookDrop
		hookException
		hookPDU
		hookRaw
		hookModeCount
	)

	totalChecked := 0
	for _, maxPDU := range []int{MaxPDULength, 300} {
		for _, tc := range cases {
			for _, unitAllowed := range []bool{true, false} {
				for hm := hookMode(0); hm < hookModeCount; hm++ {
					totalChecked++

					var core serverCore
					core.maxPDU = maxPDU
					core.strictAddressing = tc.strict
					core.defaultData.setCoils(10, []bool{true, false})
					core.defaultData.setDiscreteInputs(10, []bool{false, true})
					core.defaultData.setHoldingRegisters(10, []uint16{0x1001, 0x1002})
					core.defaultData.setInputRegisters(10, []uint16{0x2001, 0x2002})
					if !unitAllowed {
						core.setAllowedUnits([]uint8{2})
					}

					beforeCoils := core.defaultData.getCoils(0, 32)
					beforeHolding := core.defaultData.getHoldingRegisters(0, 32)
					beforeHoldingEnd := core.defaultData.getHoldingRegisters(65530, 6)

					switch hm {
					case hookDrop:
						core.onRequest = func(ex *Exchange) { ex.Drop() }
					case hookException:
						core.onRequest = func(ex *Exchange) { ex.ReplyException(ExceptionServerDeviceFailure) }
					case hookPDU:
						core.onRequest = func(ex *Exchange) { ex.ReplyPDU(FuncReadHoldingRegisters, []byte{2, 0, 7}) }
					case hookRaw:
						core.onRequest = func(ex *Exchange) { ex.SendRaw([]byte("custom-raw")) }
					}

					wireReq, err := (Frame{
						Header:   MBAPHeader{TransactionID: 55, UnitID: 1},
						Function: tc.fn,
						Data:     tc.data,
					}).MarshalBinary()
					if err != nil {
						t.Fatal(err)
					}

					res := core.step(t0, peer, nil, wireReq)
					if 1+len(tc.data) > maxPDU {
						if res.discardErr == nil || !res.closeConn || res.send || len(core.requests) != 0 {
							t.Fatalf("%s maxPDU=%d: expected ErrFrameTooLarge discard, got %+v", tc.name, maxPDU, res)
						}
						if !reflect.DeepEqual(core.defaultData.getCoils(0, 32), beforeCoils) ||
							!reflect.DeepEqual(core.defaultData.getHoldingRegisters(0, 32), beforeHolding) ||
							!reflect.DeepEqual(core.defaultData.getHoldingRegisters(65530, 6), beforeHoldingEnd) {
							t.Fatalf("%s maxPDU=%d: discarded oversized frame altered state!", tc.name, maxPDU)
						}
						continue
					}
					if res.discardErr != nil || res.encodeErr != nil {
						t.Fatalf("%s maxPDU=%d allowed=%v hm=%d: unexpected discard/err: %+v", tc.name, maxPDU, unitAllowed, hm, res)
					}

					wantExc := tc.wantExc
					if !unitAllowed {
						wantExc = ExceptionGatewayTargetDeviceFailedToRespond
					}

					shouldMutate := hm == hookNone && wantExc == ExceptionNone && tc.mutating
					if !shouldMutate {
						if !reflect.DeepEqual(core.defaultData.getCoils(0, 32), beforeCoils) ||
							!reflect.DeepEqual(core.defaultData.getHoldingRegisters(0, 32), beforeHolding) ||
							!reflect.DeepEqual(core.defaultData.getHoldingRegisters(65530, 6), beforeHoldingEnd) {
							t.Fatalf("%s allowed=%v hm=%d: non-mutating/rejected request altered state!", tc.name, unitAllowed, hm)
						}
					} else {
						if reflect.DeepEqual(core.defaultData.getCoils(0, 32), beforeCoils) &&
							reflect.DeepEqual(core.defaultData.getHoldingRegisters(0, 32), beforeHolding) {
							t.Fatalf("%s: expected valid mutating request to update state", tc.name)
						}
					}

					switch hm {
					case hookDrop:
						if res.send || !res.recorded.Dropped {
							t.Fatalf("%s: hookDrop expected Dropped=true send=false, got %+v", tc.name, res)
						}
					case hookRaw:
						if !res.send || !bytes.Equal(res.wire, []byte("custom-raw")) {
							t.Fatalf("%s: hookRaw mismatch: %+v", tc.name, res)
						}
					case hookException:
						parsed, err := ParseFrame(res.wire)
						if err != nil || parsed.Exception() != ExceptionServerDeviceFailure {
							t.Fatalf("%s: hookException got (%+v, %v)", tc.name, parsed, err)
						}
					case hookPDU:
						parsed, err := ParseFrame(res.wire)
						if err != nil || !bytes.Equal(parsed.Data, []byte{2, 0, 7}) {
							t.Fatalf("%s: hookPDU got (%+v, %v)", tc.name, parsed, err)
						}
					case hookNone:
						parsed, err := ParseFrame(res.wire)
						if err != nil {
							t.Fatalf("%s: ParseFrame(resp): %v", tc.name, err)
						}
						if parsed.Exception() != wantExc {
							t.Fatalf("%s allowed=%v: got exc %v, want %v", tc.name, unitAllowed, parsed.Exception(), wantExc)
						}
					}
				}
			}
		}
	}

	if totalChecked < 600 {
		t.Fatalf("unexpectedly small formal matrix count: %d", totalChecked)
	}
}
