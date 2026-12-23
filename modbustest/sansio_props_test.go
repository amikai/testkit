package modbustest

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

type shadowTable struct {
	coils      [128]bool
	coilsMap   [128]bool
	discretes  [128]bool
	discMap    [128]bool
	holding    [128]uint16
	holdingMap [128]bool
	inputs     [128]uint16
	inputsMap  [128]bool
}

func TestModbusCoreStatefulRandomWalk(t *testing.T) {
	t.Parallel()

	peer := netip.MustParseAddrPort("192.0.2.90:50200")
	t0 := time.Unix(1700000000, 0).UTC()

	for _, seed := range []uint64{1, 42, 20261223, 0xCAFE502, 0x80213614} {
		rng := rand.New(rand.NewPCG(seed, seed^0xA5A5))
		var core serverCore
		core.strictAddressing = seed%2 == 1

		var defShadow, u2Shadow shadowTable
		// Pre-populate unit 2 as an isolated unit table and seed initial mapped ranges.
		_ = core.unitTableForWrite(2)
		for a := uint16(0); a < 64; a += 2 {
			v := uint16(rng.UintN(65536))
			b := rng.IntN(2) == 1
			core.defaultData.setHoldingRegisters(a, []uint16{v})
			defShadow.holding[a] = v
			defShadow.holdingMap[a] = true

			core.defaultData.setCoils(a, []bool{b})
			defShadow.coils[a] = b
			defShadow.coilsMap[a] = true

			core.defaultData.setDiscreteInputs(a, []bool{!b})
			defShadow.discretes[a] = !b
			defShadow.discMap[a] = true

			core.defaultData.setInputRegisters(a, []uint16{^v})
			defShadow.inputs[a] = ^v
			defShadow.inputsMap[a] = true

			u2Tbl := core.unitTableForWrite(2)
			u2Tbl.setHoldingRegisters(a, []uint16{v ^ 0x1234})
			u2Shadow.holding[a] = v ^ 0x1234
			u2Shadow.holdingMap[a] = true
			u2Tbl.setCoils(a, []bool{!b})
			u2Shadow.coils[a] = !b
			u2Shadow.coilsMap[a] = true
		}

		allowedOnly12 := false

		for step := 1; step <= 300; step++ {
			if rng.IntN(20) == 0 {
				core.strictAddressing = !core.strictAddressing
			}
			if rng.IntN(25) == 0 {
				allowedOnly12 = !allowedOnly12
				if allowedOnly12 {
					core.setAllowedUnits([]uint8{1, 2})
				} else {
					core.allowAllUnits()
				}
			}

			unitID := []uint8{0, 1, 2, 3}[rng.IntN(4)]
			sh := &defShadow
			if unitID == 2 {
				sh = &u2Shadow
			}

			// 15% chance of hook override (Drop or ServerDeviceBusy).
			hookKind := 0
			if rng.IntN(20) < 3 {
				if rng.IntN(2) == 0 {
					hookKind = 1
					core.onRequest = func(ex *Exchange) { ex.Drop() }
				} else {
					hookKind = 2
					core.onRequest = func(ex *Exchange) { ex.ReplyException(ExceptionServerDeviceBusy) }
				}
			} else {
				core.onRequest = nil
			}

			addr := uint16(rng.IntN(96))
			qty := uint16(1 + rng.IntN(12))
			if addr+qty > 128 {
				qty = 128 - addr
			}

			var fn FunctionCode
			var data []byte
			switch rng.IntN(10) {
			case 0:
				fn = FuncReadCoils
				data = u16Pair(addr, qty)
			case 1:
				fn = FuncReadDiscreteInputs
				data = u16Pair(addr, qty)
			case 2:
				fn = FuncReadHoldingRegisters
				data = u16Pair(addr, qty)
			case 3:
				fn = FuncReadInputRegisters
				data = u16Pair(addr, qty)
			case 4:
				fn = FuncWriteSingleCoil
				val := CoilOff
				if rng.IntN(2) == 1 {
					val = CoilOn
				}
				data = u16Pair(addr, val)
			case 5:
				fn = FuncWriteSingleRegister
				data = u16Pair(addr, uint16(rng.UintN(65536)))
			case 6:
				fn = FuncWriteMultipleCoils
				vals := make([]bool, qty)
				for i := range vals {
					vals[i] = rng.IntN(2) == 1
				}
				packed := PackCoils(vals)
				data = append(u16Pair(addr, qty), byte(len(packed)))
				data = append(data, packed...)
			case 7:
				fn = FuncWriteMultipleRegisters
				vals := make([]uint16, qty)
				for i := range vals {
					vals[i] = uint16(rng.UintN(65536))
				}
				packed := PackRegisters(vals)
				data = append(u16Pair(addr, qty), byte(len(packed)))
				data = append(data, packed...)
			case 8:
				fn = FuncMaskWriteRegister
				data = make([]byte, 6)
				binary.BigEndian.PutUint16(data[0:2], addr)
				binary.BigEndian.PutUint16(data[2:4], uint16(rng.UintN(65536)))
				binary.BigEndian.PutUint16(data[4:6], uint16(rng.UintN(65536)))
			default:
				fn = FuncReadWriteMultipleRegisters
				wAddr := uint16(rng.IntN(96))
				wQty := uint16(1 + rng.IntN(8))
				if wAddr+wQty > 128 {
					wQty = 128 - wAddr
				}
				vals := make([]uint16, wQty)
				for i := range vals {
					vals[i] = uint16(rng.UintN(65536))
				}
				data = make([]byte, 9+len(vals)*2)
				binary.BigEndian.PutUint16(data[0:2], addr)
				binary.BigEndian.PutUint16(data[2:4], qty)
				binary.BigEndian.PutUint16(data[4:6], wAddr)
				binary.BigEndian.PutUint16(data[6:8], wQty)
				data[8] = uint8(len(vals) * 2)
				copy(data[9:], PackRegisters(vals))
			}

			rawReq := mustEncodeReq(t, uint16(step), unitID, fn, data)
			res := core.step(t0.Add(time.Duration(step)*time.Millisecond), peer, nil, rawReq)

			if hookKind == 1 {
				if res.send || !res.recorded.Dropped {
					t.Fatalf("seed=%d step=%d: expected Drop", seed, step)
				}
			} else if hookKind == 2 {
				resp, err := ParseFrame(res.wire)
				if err != nil || resp.Exception() != ExceptionServerDeviceBusy {
					t.Fatalf("seed=%d step=%d: expected ServerDeviceBusy, got (%+v, %v)", seed, step, resp, err)
				}
			} else {
				resp, err := ParseFrame(res.wire)
				if err != nil {
					t.Fatalf("seed=%d step=%d: ParseFrame: %v", seed, step, err)
				}
				if allowedOnly12 && unitID != 1 && unitID != 2 {
					if resp.Exception() != ExceptionGatewayTargetDeviceFailedToRespond {
						t.Fatalf("seed=%d step=%d: expected 0x0B, got %v", seed, step, resp.Exception())
					}
				} else {
					wantExc, wantData := stepShadowOracle(sh, core.strictAddressing, fn, data)
					if resp.Exception() != wantExc {
						t.Fatalf("seed=%d step=%d fn=%s unit=%d strict=%v: got exc %v, want %v",
							seed, step, fn, unitID, core.strictAddressing, resp.Exception(), wantExc)
					}
					if wantExc == ExceptionNone && !bytes.Equal(resp.Data, wantData) {
						t.Fatalf("seed=%d step=%d fn=%s: got data %#x, want %#x",
							seed, step, fn, resp.Data, wantData)
					}
				}
			}

			// Verify full 128-element state parity on both default table and unit 2 table.
			if got := core.defaultData.getHoldingRegisters(0, 128); !reflect.DeepEqual(got, defShadow.holding[:]) {
				t.Fatalf("seed=%d step=%d: default holding diverged", seed, step)
			}
			if got := core.defaultData.getCoils(0, 128); !reflect.DeepEqual(got, defShadow.coils[:]) {
				t.Fatalf("seed=%d step=%d: default coils diverged", seed, step)
			}
			if got := core.activeTable(2).getHoldingRegisters(0, 128); !reflect.DeepEqual(got, u2Shadow.holding[:]) {
				t.Fatalf("seed=%d step=%d: unit 2 holding diverged", seed, step)
			}
			if got := core.activeTable(2).getCoils(0, 128); !reflect.DeepEqual(got, u2Shadow.coils[:]) {
				t.Fatalf("seed=%d step=%d: unit 2 coils diverged", seed, step)
			}
		}
	}
}

func stepShadowOracle(sh *shadowTable, strict bool, fn FunctionCode, d []byte) (ExceptionCode, []byte) {
	checkMapped := func(m *[128]bool, addr, qty uint16) bool {
		if !strict {
			return true
		}
		for i := range qty {
			if !m[addr+i] {
				return false
			}
		}
		return true
	}

	switch fn {
	case FuncReadCoils:
		addr, qty := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.coilsMap, addr, qty) {
			return ExceptionIllegalDataAddress, nil
		}
		p := PackCoils(sh.coils[addr : addr+qty])
		return ExceptionNone, append([]byte{byte(len(p))}, p...)

	case FuncReadDiscreteInputs:
		addr, qty := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.discMap, addr, qty) {
			return ExceptionIllegalDataAddress, nil
		}
		p := PackCoils(sh.discretes[addr : addr+qty])
		return ExceptionNone, append([]byte{byte(len(p))}, p...)

	case FuncReadHoldingRegisters:
		addr, qty := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.holdingMap, addr, qty) {
			return ExceptionIllegalDataAddress, nil
		}
		p := PackRegisters(sh.holding[addr : addr+qty])
		return ExceptionNone, append([]byte{byte(len(p))}, p...)

	case FuncReadInputRegisters:
		addr, qty := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.inputsMap, addr, qty) {
			return ExceptionIllegalDataAddress, nil
		}
		p := PackRegisters(sh.inputs[addr : addr+qty])
		return ExceptionNone, append([]byte{byte(len(p))}, p...)

	case FuncWriteSingleCoil:
		addr, val := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.coilsMap, addr, 1) {
			return ExceptionIllegalDataAddress, nil
		}
		sh.coils[addr] = val == CoilOn
		sh.coilsMap[addr] = true
		return ExceptionNone, bytes.Clone(d)

	case FuncWriteSingleRegister:
		addr, val := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.holdingMap, addr, 1) {
			return ExceptionIllegalDataAddress, nil
		}
		sh.holding[addr] = val
		sh.holdingMap[addr] = true
		return ExceptionNone, bytes.Clone(d)

	case FuncWriteMultipleCoils:
		addr, qty := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.coilsMap, addr, qty) {
			return ExceptionIllegalDataAddress, nil
		}
		vals := UnpackCoils(d[5:], int(qty))
		for i, v := range vals {
			sh.coils[addr+uint16(i)] = v
			sh.coilsMap[addr+uint16(i)] = true
		}
		return ExceptionNone, bytes.Clone(d[0:4])

	case FuncWriteMultipleRegisters:
		addr, qty := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		if !checkMapped(&sh.holdingMap, addr, qty) {
			return ExceptionIllegalDataAddress, nil
		}
		vals, _ := UnpackRegisters(d[5:])
		for i, v := range vals {
			sh.holding[addr+uint16(i)] = v
			sh.holdingMap[addr+uint16(i)] = true
		}
		return ExceptionNone, bytes.Clone(d[0:4])

	case FuncMaskWriteRegister:
		addr := binary.BigEndian.Uint16(d[0:2])
		andMask := binary.BigEndian.Uint16(d[2:4])
		orMask := binary.BigEndian.Uint16(d[4:6])
		if !checkMapped(&sh.holdingMap, addr, 1) {
			return ExceptionIllegalDataAddress, nil
		}
		sh.holding[addr] = (sh.holding[addr] & andMask) | (orMask &^ andMask)
		sh.holdingMap[addr] = true
		return ExceptionNone, bytes.Clone(d)

	case FuncReadWriteMultipleRegisters:
		rAddr, rQty := binary.BigEndian.Uint16(d[0:2]), binary.BigEndian.Uint16(d[2:4])
		wAddr, wQty := binary.BigEndian.Uint16(d[4:6]), binary.BigEndian.Uint16(d[6:8])
		if !checkMapped(&sh.holdingMap, rAddr, rQty) || !checkMapped(&sh.holdingMap, wAddr, wQty) {
			return ExceptionIllegalDataAddress, nil
		}
		vals, _ := UnpackRegisters(d[9:])
		for i, v := range vals {
			sh.holding[wAddr+uint16(i)] = v
			sh.holdingMap[wAddr+uint16(i)] = true
		}
		p := PackRegisters(sh.holding[rAddr : rAddr+rQty])
		return ExceptionNone, append([]byte{byte(len(p))}, p...)

	default:
		return ExceptionIllegalFunction, nil
	}
}

func TestModbusMetamorphicRelations(t *testing.T) {
	t.Parallel()

	peer := netip.MustParseAddrPort("127.0.0.1:50200")
	t0 := time.Unix(1700000000, 0).UTC()
	rng := rand.New(rand.NewPCG(0x502, 0x802))

	for iter := range 100 {
		// Relation 1: FC 0x10 WriteMultipleRegisters == sequential FC 0x06 WriteSingleRegister.
		addr := uint16(rng.IntN(500))
		qty := uint16(1 + rng.IntN(20))
		vals := make([]uint16, qty)
		for i := range vals {
			vals[i] = uint16(rng.UintN(65536))
		}

		var cBatch, cSeq serverCore
		wmr := append(u16Pair(addr, qty), byte(len(vals)*2))
		wmr = append(wmr, PackRegisters(vals)...)
		cBatch.step(t0, peer, nil, mustEncodeReq(t, 1, 1, FuncWriteMultipleRegisters, wmr))
		for i, v := range vals {
			cSeq.step(t0, peer, nil, mustEncodeReq(t, uint16(i+1), 1, FuncWriteSingleRegister, u16Pair(addr+uint16(i), v)))
		}
		if !reflect.DeepEqual(cBatch.defaultData.getHoldingRegisters(addr, qty), cSeq.defaultData.getHoldingRegisters(addr, qty)) {
			t.Fatalf("iter %d: FC 0x10 vs FC 0x06 metamorphic mismatch", iter)
		}

		// Relation 2: FC 0x16 MaskWriteRegister idempotence & boundary identities.
		initVal := uint16(rng.UintN(65536))
		andMask := uint16(rng.UintN(65536))
		orMask := uint16(rng.UintN(65536))
		mData := make([]byte, 6)
		binary.BigEndian.PutUint16(mData[0:2], addr)
		binary.BigEndian.PutUint16(mData[2:4], andMask)
		binary.BigEndian.PutUint16(mData[4:6], orMask)

		var cMask serverCore
		cMask.defaultData.setHoldingRegisters(addr, []uint16{initVal})
		cMask.step(t0, peer, nil, mustEncodeReq(t, 1, 1, FuncMaskWriteRegister, mData))
		once := cMask.defaultData.getHoldingRegisters(addr, 1)[0]
		cMask.step(t0, peer, nil, mustEncodeReq(t, 2, 1, FuncMaskWriteRegister, mData))
		twice := cMask.defaultData.getHoldingRegisters(addr, 1)[0]
		if once != twice {
			t.Fatalf("iter %d: FC 0x16 not idempotent: once=0x%04X twice=0x%04X", iter, once, twice)
		}

		// Relation 3: FC 0x17 ReadWriteMultipleRegisters == FC 0x10 followed by FC 0x03 on overlapping range.
		rAddr := addr
		if rAddr > 3 && rng.IntN(2) == 0 {
			rAddr -= 3
		}
		rQty := uint16(1 + rng.IntN(20))
		var c17, c10Then03 serverCore
		seedRegs := make([]uint16, 30)
		for i := range seedRegs {
			seedRegs[i] = uint16(rng.UintN(65536))
		}
		base := min(rAddr, addr)
		c17.defaultData.setHoldingRegisters(base, seedRegs)
		c10Then03.defaultData.setHoldingRegisters(base, seedRegs)

		rw := make([]byte, 9+len(vals)*2)
		binary.BigEndian.PutUint16(rw[0:2], rAddr)
		binary.BigEndian.PutUint16(rw[2:4], rQty)
		binary.BigEndian.PutUint16(rw[4:6], addr)
		binary.BigEndian.PutUint16(rw[6:8], qty)
		rw[8] = uint8(len(vals) * 2)
		copy(rw[9:], PackRegisters(vals))

		res17 := c17.step(t0, peer, nil, mustEncodeReq(t, 1, 1, FuncReadWriteMultipleRegisters, rw))
		c10Then03.step(t0, peer, nil, mustEncodeReq(t, 1, 1, FuncWriteMultipleRegisters, wmr))
		res03 := c10Then03.step(t0, peer, nil, mustEncodeReq(t, 2, 1, FuncReadHoldingRegisters, u16Pair(rAddr, rQty)))

		f17, _ := ParseFrame(res17.wire)
		f03, _ := ParseFrame(res03.wire)
		if !bytes.Equal(f17.Data, f03.Data) {
			t.Fatalf("iter %d: FC 0x17 read payload %#x != FC 0x10+0x03 %#x", iter, f17.Data, f03.Data)
		}
	}
}
