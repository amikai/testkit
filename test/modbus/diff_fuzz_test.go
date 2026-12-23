package modbus_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"

	gridx "github.com/grid-x/modbus"
	svmodbus "github.com/simonvetter/modbus"

	"github.com/amikai/testkit/modbustest"
	"github.com/amikai/testkit/wiretest"
)

type modbusFuzzCursor struct {
	b   []byte
	pos int
}

func (c *modbusFuzzCursor) u8() byte {
	if len(c.b) == 0 {
		return 0
	}
	v := c.b[c.pos%len(c.b)]
	c.pos++
	return v
}

func (c *modbusFuzzCursor) u16() uint16 {
	hi := uint16(c.u8())
	lo := uint16(c.u8())
	return (hi << 8) | lo
}

func (c *modbusFuzzCursor) u32() uint32 {
	return (uint32(c.u16()) << 16) | uint32(c.u16())
}

func (c *modbusFuzzCursor) u64() uint64 {
	return (uint64(c.u32()) << 32) | uint64(c.u32())
}

func (c *modbusFuzzCursor) take(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c.u8()
	}
	return out
}

func (c *modbusFuzzCursor) asciiStr(minLen, maxLen int) string {
	if maxLen < minLen {
		maxLen = minLen
	}
	span := maxLen - minLen + 1
	n := minLen + int(c.u8())%span
	raw := c.take(n)
	for i, b := range raw {
		raw[i] = 33 + (b % 90)
	}
	return string(raw)
}

// refDecodeModbusFrame implements an independent clean-room Modbus TCP MBAP +
// PDU decoder per Modbus Messaging on TCP/IP Implementation Guide V1.0b §3.1
// to cross-check modbustest.ParseFrame, DecodeMBAPHeader, and ReadFrame.
func refDecodeModbusFrame(wire []byte) (modbustest.Frame, error) {
	if len(wire) < 7 {
		return modbustest.Frame{}, modbustest.ErrTruncatedFrame
	}
	txID := binary.BigEndian.Uint16(wire[0:2])
	protoID := binary.BigEndian.Uint16(wire[2:4])
	length := binary.BigEndian.Uint16(wire[4:6])
	unitID := wire[6]
	if protoID != 0 {
		return modbustest.Frame{}, modbustest.ErrInvalidProtocolID
	}
	if length < 2 {
		return modbustest.Frame{}, modbustest.ErrInvalidLength
	}
	total := 6 + int(length)
	if len(wire) < total {
		return modbustest.Frame{}, modbustest.ErrTruncatedFrame
	}
	if len(wire) > total {
		return modbustest.Frame{}, modbustest.ErrInvalidLength
	}
	data := make([]byte, total-8)
	copy(data, wire[8:total])
	return modbustest.Frame{
		Header: modbustest.MBAPHeader{
			TransactionID: txID,
			ProtocolID:    protoID,
			Length:        length,
			UnitID:        unitID,
		},
		Function: modbustest.FunctionCode(wire[7]),
		Data:     data,
	}, nil
}

// refPackBits independently packs LSB-first coil booleans into bytes.
func refPackBits(bits []bool) []byte {
	if len(bits) == 0 {
		return nil
	}
	out := make([]byte, (len(bits)+7)/8)
	for i, b := range bits {
		if b {
			out[i>>3] |= byte(1 << (uint(i) & 7))
		}
	}
	return out
}

// refUint32Words computes the 2-register representation of v by explicit
// byte-array permutation rather than shift arithmetic.
func refUint32Words(order modbustest.WordOrder, v uint32) [2]uint16 {
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], v)
	var perm [4]byte
	switch order {
	case modbustest.BigEndian:
		perm = [4]byte{be[0], be[1], be[2], be[3]}
	case modbustest.BigEndianWordSwap:
		perm = [4]byte{be[2], be[3], be[0], be[1]}
	case modbustest.LittleEndian:
		perm = [4]byte{be[3], be[2], be[1], be[0]}
	case modbustest.LittleEndianWordSwap:
		perm = [4]byte{be[1], be[0], be[3], be[2]}
	}
	return [2]uint16{
		binary.BigEndian.Uint16(perm[0:2]),
		binary.BigEndian.Uint16(perm[2:4]),
	}
}

// refUint64Words computes the 4-register representation of v by explicit
// byte-array permutation rather than shift arithmetic.
func refUint64Words(order modbustest.WordOrder, v uint64) [4]uint16 {
	var be [8]byte
	binary.BigEndian.PutUint64(be[:], v)
	var perm [8]byte
	switch order {
	case modbustest.BigEndian:
		perm = [8]byte{be[0], be[1], be[2], be[3], be[4], be[5], be[6], be[7]}
	case modbustest.BigEndianWordSwap:
		perm = [8]byte{be[6], be[7], be[4], be[5], be[2], be[3], be[0], be[1]}
	case modbustest.LittleEndian:
		perm = [8]byte{be[7], be[6], be[5], be[4], be[3], be[2], be[1], be[0]}
	case modbustest.LittleEndianWordSwap:
		perm = [8]byte{be[1], be[0], be[3], be[2], be[5], be[4], be[7], be[6]}
	}
	return [4]uint16{
		binary.BigEndian.Uint16(perm[0:2]),
		binary.BigEndian.Uint16(perm[2:4]),
		binary.BigEndian.Uint16(perm[4:6]),
		binary.BigEndian.Uint16(perm[6:8]),
	}
}

type stepChunkReader struct {
	b    []byte
	step int
}

func (r *stepChunkReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.step, len(r.b))
	copy(p, r.b[:n])
	r.b = r.b[n:]
	return n, nil
}

func checkRawWireAndCodecDifferential(t *testing.T, data []byte) {
	t.Helper()

	gotFrame, gotErr := modbustest.ParseFrame(data)
	refFrame, refErr := refDecodeModbusFrame(data)
	if (gotErr == nil) != (refErr == nil) {
		t.Fatalf("ParseFrame vs ref accept mismatch on %x: gotErr=%v refErr=%v", data, gotErr, refErr)
	}
	if gotErr != nil {
		if !errors.Is(gotErr, refErr) {
			t.Fatalf("ParseFrame error class mismatch on %x: got %v, want %v", data, gotErr, refErr)
		}
	} else {
		if gotFrame.Header != refFrame.Header || gotFrame.Function != refFrame.Function || !bytes.Equal(gotFrame.Data, refFrame.Data) {
			t.Fatalf("ParseFrame vs ref output mismatch:\ngot=%+v\nref=%+v", gotFrame, refFrame)
		}
		reWire, err := modbustest.EncodeFrame(gotFrame)
		if err != nil {
			t.Fatalf("EncodeFrame failed on parsed frame: %v", err)
		}
		if !bytes.Equal(reWire, data) {
			t.Fatalf("EncodeFrame round-trip diverged:\ngot =%x\nwant=%x", reWire, data)
		}

		// Cross-check segmented ReadFrame across arbitrary chunk boundary.
		step := 1 + int(data[0]%17)
		maxPDU := max(modbustest.MaxPDULength, 1+len(gotFrame.Data))
		streamFrame, streamRaw, err := modbustest.ReadFrame(&stepChunkReader{b: data, step: step}, maxPDU)
		if err != nil {
			t.Fatalf("ReadFrame(step=%d) failed on valid frame: %v", step, err)
		}
		if !bytes.Equal(streamRaw, data) || streamFrame.Header != gotFrame.Header ||
			streamFrame.Function != gotFrame.Function || !bytes.Equal(streamFrame.Data, gotFrame.Data) {
			t.Fatalf("ReadFrame(step=%d) diverged from ParseFrame", step)
		}
	}

	// Codec differential check (PackCoils/UnpackCoils, PackRegisters/UnpackRegisters, 4 WordOrders).
	cur := &modbusFuzzCursor{b: data}
	bitCount := int(cur.u8())
	bits := make([]bool, bitCount)
	for i := range bits {
		bits[i] = cur.u8()&1 != 0
	}
	gotPacked := modbustest.PackCoils(bits)
	refPacked := refPackBits(bits)
	if !bytes.Equal(gotPacked, refPacked) {
		t.Fatalf("PackCoils mismatch: got %x, want %x", gotPacked, refPacked)
	}
	unpacked := modbustest.UnpackCoils(gotPacked, bitCount)
	if (bitCount > 0 || len(unpacked) > 0) && !slices.Equal(unpacked, bits) {
		t.Fatalf("UnpackCoils mismatch: got %v, want %v", unpacked, bits)
	}

	u32 := cur.u32()
	u64 := cur.u64()
	for _, order := range []modbustest.WordOrder{
		modbustest.BigEndian,
		modbustest.BigEndianWordSwap,
		modbustest.LittleEndian,
		modbustest.LittleEndianWordSwap,
	} {
		w32 := modbustest.Uint32Registers(order, u32)
		if w32 != refUint32Words(order, u32) || modbustest.DecodeUint32(order, w32) != u32 {
			t.Fatalf("Uint32 WordOrder(%d) mismatch for %#x: got %#x", order, u32, w32)
		}
		f32 := math.Float32frombits(u32)
		fw32 := modbustest.Float32Registers(order, f32)
		if math.Float32bits(modbustest.DecodeFloat32(order, fw32)) != u32 {
			t.Fatalf("Float32 bit-exact roundtrip failed for bits %#x order %d", u32, order)
		}

		w64 := modbustest.Uint64Registers(order, u64)
		if w64 != refUint64Words(order, u64) || modbustest.DecodeUint64(order, w64) != u64 {
			t.Fatalf("Uint64 WordOrder(%d) mismatch for %#x: got %#x", order, u64, w64)
		}
		f64 := math.Float64frombits(u64)
		fw64 := modbustest.Float64Registers(order, f64)
		if math.Float64bits(modbustest.DecodeFloat64(order, fw64)) != u64 {
			t.Fatalf("Float64 bit-exact roundtrip failed for bits %#x order %d", u64, order)
		}
	}
}

func runGridXBidirectionalRoundtrip(t *testing.T, cur *modbusFuzzCursor) {
	t.Helper()

	maxSeg := int(cur.u8() % 9) // 0 disables segmentation; 1..8 segments TCP stream
	pipeLn := wiretest.NewPipeListener()
	defer pipeLn.Close()

	var ln net.Listener = pipeLn
	dialFn := pipeLn.DialContext
	if maxSeg > 0 {
		segLn := wiretest.WrapListener(pipeLn, wiretest.StreamFault{
			MaxSegment: maxSeg,
			Direction:  wiretest.DirBoth,
		})
		defer segLn.Close()
		ln = segLn
		dialFn = segLn.DialContext
	}

	unitA := 1 + (cur.u8() % 10)
	unitB := unitA + 1 + (cur.u8() % 10)
	unlistedUnit := unitB + 1

	srv := modbustest.NewUnstartedServer()
	srv.Listener = ln
	srv.SetAllowedUnits(unitA, unitB)

	// Draw randomized coil/discrete/register regions including multi-byte and boundary quantities.
	coilAddr := cur.u16() % 60000
	coilQty := uint16(1 + int(cur.u16())%160)
	initCoils := make([]bool, coilQty)
	for i := range initCoils {
		initCoils[i] = cur.u8()&1 != 0
	}
	srv.SetCoils(coilAddr, initCoils...)

	discAddr := cur.u16() % 60000
	discQty := uint16(1 + int(cur.u8())%120)
	initDiscs := make([]bool, discQty)
	for i := range initDiscs {
		initDiscs[i] = cur.u8()&1 != 0
	}
	srv.SetDiscreteInputs(discAddr, initDiscs...)

	holdAddr := cur.u16() % 60000
	holdQty := uint16(4 + int(cur.u8())%40) // <= 43 (within MaxReadRegisters=125)
	initHold := make([]uint16, holdQty)
	for i := range initHold {
		initHold[i] = cur.u16()
	}
	srv.SetHoldingRegisters(holdAddr, initHold...)

	inAddr := cur.u16() % 60000
	inQty := uint16(1 + int(cur.u8())%40)
	initIn := make([]uint16, inQty)
	for i := range initIn {
		initIn[i] = cur.u16()
	}
	srv.SetInputRegisters(inAddr, initIn...)

	// Isolated Unit B register to verify gateway UnitID multiplexing.
	unitBVal := cur.u16()
	srv.Unit(unitB).SetHoldingRegisters(holdAddr, unitBVal)

	// Device Identification objects spanning Basic (0x00..0x02) and Extended
	// (0x80..0x81) sized to exercise MoreFollows=0xFF pagination (> 252B data).
	vendor := cur.asciiStr(1, 24)
	product := cur.asciiStr(1, 24)
	rev := cur.asciiStr(1, 16)
	ext80 := cur.asciiStr(140, modbustest.MaxDeviceIDObjectLen)
	ext81 := cur.asciiStr(130, 180)
	srv.SetDeviceIdentification(map[uint8]string{
		0x00: vendor,
		0x01: product,
		0x02: rev,
		0x80: ext80,
		0x81: ext81,
	})

	srv.Start()
	defer srv.Close()

	handler := gridx.NewTCPClientHandler(srv.Addr, gridx.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialFn(ctx, network, addr)
	}))
	handler.Timeout = 3 * time.Second
	handler.IdleTimeout = -1
	handler.SlaveID = unitA

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := handler.Connect(ctx); err != nil {
		t.Fatalf("gridx Connect: %v", err)
	}
	defer handler.Close()

	cli := gridx.NewClient(handler)

	// 1. FC 0x01 ReadCoils & FC 0x02 ReadDiscreteInputs
	gotCoils, err := cli.ReadCoils(ctx, coilAddr, coilQty)
	if err != nil || !bytes.Equal(gotCoils, refPackBits(initCoils)) {
		t.Fatalf("ReadCoils(%d,%d) = (%x, %v), want %x", coilAddr, coilQty, gotCoils, err, refPackBits(initCoils))
	}
	gotDiscs, err := cli.ReadDiscreteInputs(ctx, discAddr, discQty)
	if err != nil || !bytes.Equal(gotDiscs, refPackBits(initDiscs)) {
		t.Fatalf("ReadDiscreteInputs(%d,%d) = (%x, %v), want %x", discAddr, discQty, gotDiscs, err, refPackBits(initDiscs))
	}

	// 2. FC 0x03 ReadHoldingRegisters & FC 0x04 ReadInputRegisters
	gotHold, err := cli.ReadHoldingRegisters(ctx, holdAddr, holdQty)
	if err != nil || !bytes.Equal(gotHold, modbustest.PackRegisters(initHold)) {
		t.Fatalf("ReadHoldingRegisters = (%x, %v)", gotHold, err)
	}
	gotIn, err := cli.ReadInputRegisters(ctx, inAddr, inQty)
	if err != nil || !bytes.Equal(gotIn, modbustest.PackRegisters(initIn)) {
		t.Fatalf("ReadInputRegisters = (%x, %v)", gotIn, err)
	}

	// 3. FC 0x05 WriteSingleCoil & FC 0x06 WriteSingleRegister
	singleCoilOn := cur.u8()&1 != 0
	var singleCoilWire uint16
	if singleCoilOn {
		singleCoilWire = modbustest.CoilOn
	}
	if _, err := cli.WriteSingleCoil(ctx, coilAddr, singleCoilWire); err != nil {
		t.Fatalf("WriteSingleCoil: %v", err)
	}
	if srv.Coils(coilAddr, 1)[0] != singleCoilOn {
		t.Fatalf("server coil after 0x05 = %v, want %v", srv.Coils(coilAddr, 1)[0], singleCoilOn)
	}

	singleRegVal := cur.u16()
	if _, err := cli.WriteSingleRegister(ctx, holdAddr, singleRegVal); err != nil {
		t.Fatalf("WriteSingleRegister: %v", err)
	}
	if srv.HoldingRegisters(holdAddr, 1)[0] != singleRegVal {
		t.Fatalf("server register after 0x06 = %#x, want %#x", srv.HoldingRegisters(holdAddr, 1)[0], singleRegVal)
	}

	// 4. FC 0x0F WriteMultipleCoils & FC 0x10 WriteMultipleRegisters
	wCoilQty := uint16(1 + int(cur.u8())%73)
	wCoils := make([]bool, wCoilQty)
	for i := range wCoils {
		wCoils[i] = cur.u8()&1 != 0
	}
	if _, err := cli.WriteMultipleCoils(ctx, coilAddr, wCoilQty, refPackBits(wCoils)); err != nil {
		t.Fatalf("WriteMultipleCoils: %v", err)
	}
	if got := srv.Coils(coilAddr, wCoilQty); !slices.Equal(got, wCoils) {
		t.Fatalf("coils after 0x0F = %v, want %v", got, wCoils)
	}

	wRegQty := uint16(1 + int(cur.u8())%32)
	wRegs := make([]uint16, wRegQty)
	for i := range wRegs {
		wRegs[i] = cur.u16()
	}
	if _, err := cli.WriteMultipleRegisters(ctx, holdAddr, wRegQty, modbustest.PackRegisters(wRegs)); err != nil {
		t.Fatalf("WriteMultipleRegisters: %v", err)
	}
	if got := srv.HoldingRegisters(holdAddr, wRegQty); !slices.Equal(got, wRegs) {
		t.Fatalf("registers after 0x10 = %v, want %v", got, wRegs)
	}

	// 5. FC 0x16 MaskWriteRegister & FC 0x17 ReadWriteMultipleRegisters (overlapping)
	beforeMask := srv.HoldingRegisters(holdAddr, 1)[0]
	andMask := cur.u16()
	orMask := cur.u16()
	wantMasked := (beforeMask & andMask) | (orMask &^ andMask)
	if _, err := cli.MaskWriteRegister(ctx, holdAddr, andMask, orMask); err != nil {
		t.Fatalf("MaskWriteRegister: %v", err)
	}
	if got := srv.HoldingRegisters(holdAddr, 1)[0]; got != wantMasked {
		t.Fatalf("after MaskWriteRegister got %#x, want %#x", got, wantMasked)
	}

	rwWrite := []uint16{cur.u16(), cur.u16()}
	rwBytes, err := cli.ReadWriteMultipleRegisters(ctx, holdAddr, 3, holdAddr+1, 2, modbustest.PackRegisters(rwWrite))
	if err != nil {
		t.Fatalf("ReadWriteMultipleRegisters: %v", err)
	}
	wantRW := modbustest.PackRegisters([]uint16{wantMasked, rwWrite[0], rwWrite[1]})
	if !bytes.Equal(rwBytes, wantRW) {
		t.Fatalf("ReadWriteMultipleRegisters = %x, want %x", rwBytes, wantRW)
	}

	// 6. FC 0x2B / MEI 0x0E ReadDeviceIdentification (Basic, Paginated Extended, Specific)
	gotBasic, err := cli.ReadDeviceIdentification(ctx, gridx.ReadDeviceIDCodeBasic)
	if err != nil || string(gotBasic[0x00]) != vendor || string(gotBasic[0x01]) != product || string(gotBasic[0x02]) != rev {
		t.Fatalf("ReadDeviceIdentification(Basic) = (%v, %v)", gotBasic, err)
	}
	gotExt, err := cli.ReadDeviceIdentification(ctx, gridx.ReadDeviceIDCodeExtended)
	if err != nil || string(gotExt[0x80]) != ext80 || string(gotExt[0x81]) != ext81 {
		t.Fatalf("ReadDeviceIdentification(Extended paginated) mismatch: err=%v len80=%d len81=%d",
			err, len(gotExt[0x80]), len(gotExt[0x81]))
	}
	gotSpec, err := cli.ReadDeviceIdentificationSpecificObject(ctx, 0x01)
	if err != nil || string(gotSpec[0x01]) != product {
		t.Fatalf("ReadDeviceIdentificationSpecificObject = (%v, %v)", gotSpec, err)
	}

	// 7. Unit B isolated read & unlisted Unit 0x0B exception differential check.
	handler.SetSlave(unitB)
	gotUnitB, err := cli.ReadHoldingRegisters(ctx, holdAddr, 1)
	if err != nil || !bytes.Equal(gotUnitB, modbustest.PackRegisters([]uint16{unitBVal})) {
		t.Fatalf("Unit B ReadHoldingRegisters = (%x, %v), want %#x", gotUnitB, err, unitBVal)
	}
	// Default unitA table must remain untouched at holdAddr.
	if srv.HoldingRegisters(holdAddr, 1)[0] != wantMasked {
		t.Fatalf("Unit A register was polluted by Unit B access")
	}

	handler.SetSlave(unlistedUnit)
	_, err = cli.ReadHoldingRegisters(ctx, holdAddr, 1)
	var mbErr *gridx.Error
	if !errors.As(err, &mbErr) || mbErr.ExceptionCode != byte(modbustest.ExceptionGatewayTargetDeviceFailedToRespond) {
		t.Fatalf("unlisted UnitID error = %v, want exception 0x0B", err)
	}

	// 8. Verify every recorded request wire frame re-encodes canonically to Raw.
	reqs := srv.Requests()
	if len(reqs) == 0 {
		t.Fatal("expected non-empty recorded requests")
	}
	for i, r := range reqs {
		if i > 0 && r.Seq <= reqs[i-1].Seq {
			t.Fatalf("non-monotonic Seq at %d: %d <= %d", i, r.Seq, reqs[i-1].Seq)
		}
		reWire, err := modbustest.EncodeFrame(r.Request)
		if err != nil || !bytes.Equal(reWire, r.Raw) {
			t.Fatalf("request[%d] canonical re-encode diverged from grid-x raw wire:\ngot =%x\nwant=%x (err=%v)",
				i, reWire, r.Raw, err)
		}
	}
}

func TestDiffModbusAllFunctionsAndWordOrders(t *testing.T) {
	t.Parallel()

	seeds := [][]byte{
		[]byte("deterministic-modbus-diff-seed-alpha-0123456789"),
		{0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x10, 0x00, 0x02},
		bytes.Repeat([]byte{0x5A, 0xA5, 0xFF, 0x00, 0x7F}, 24),
		bytes.Repeat([]byte{0x01, 0x80, 0x2B, 0x0E}, 20),
	}
	for i, s := range seeds {
		t.Run(fmt.Sprintf("seed_%d", i), func(t *testing.T) {
			checkRawWireAndCodecDifferential(t, s)
			runGridXBidirectionalRoundtrip(t, &modbusFuzzCursor{b: s})
		})
	}

	// Cross-check all 4 32/64-bit WordOrder modes against simonvetter/modbus over loopback.
	t.Run("simonvetter_word_order_fuzz_vectors", func(t *testing.T) {
		t.Parallel()
		srv := modbustest.NewTestServer(t)
		cli, err := svmodbus.NewClient(&svmodbus.ClientConfiguration{
			URL:     "tcp://" + srv.Addr,
			Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := cli.Open(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cli.Close() })

		modes := []struct {
			svEnd   svmodbus.Endianness
			svWord  svmodbus.WordOrder
			tkOrder modbustest.WordOrder
		}{
			{svmodbus.BIG_ENDIAN, svmodbus.HIGH_WORD_FIRST, modbustest.BigEndian},
			{svmodbus.BIG_ENDIAN, svmodbus.LOW_WORD_FIRST, modbustest.BigEndianWordSwap},
			{svmodbus.LITTLE_ENDIAN, svmodbus.LOW_WORD_FIRST, modbustest.LittleEndian},
			{svmodbus.LITTLE_ENDIAN, svmodbus.HIGH_WORD_FIRST, modbustest.LittleEndianWordSwap},
		}
		u32Vectors := []uint32{0, 1, 0x01020304, 0x80000001, 0xDEADBEEF, math.MaxUint32}
		u64Vectors := []uint64{0, 1, 0x0102030405060708, 0x8000000000000001, 0xCAFEBABEDEADC0DE, math.MaxUint64}

		for _, m := range modes {
			if err := cli.SetEncoding(m.svEnd, m.svWord); err != nil {
				t.Fatal(err)
			}
			for _, v32 := range u32Vectors {
				if err := cli.WriteUint32(0, v32); err != nil {
					t.Fatal(err)
				}
				r := srv.HoldingRegisters(0, 2)
				if got := modbustest.DecodeUint32(m.tkOrder, [2]uint16{r[0], r[1]}); got != v32 {
					t.Fatalf("order=%d sv->tk uint32(%#x) = %#x", m.tkOrder, v32, got)
				}
				enc := modbustest.Uint32Registers(m.tkOrder, v32)
				srv.SetInputRegisters(10, enc[:]...)
				if got, err := cli.ReadUint32(10, svmodbus.INPUT_REGISTER); err != nil || got != v32 {
					t.Fatalf("order=%d tk->sv uint32(%#x) = (%#x, %v)", m.tkOrder, v32, got, err)
				}
			}
			for _, v64 := range u64Vectors {
				if err := cli.WriteUint64(20, v64); err != nil {
					t.Fatal(err)
				}
				r := srv.HoldingRegisters(20, 4)
				if got := modbustest.DecodeUint64(m.tkOrder, [4]uint16{r[0], r[1], r[2], r[3]}); got != v64 {
					t.Fatalf("order=%d sv->tk uint64(%#x) = %#x", m.tkOrder, v64, got)
				}
				enc := modbustest.Uint64Registers(m.tkOrder, v64)
				srv.SetInputRegisters(30, enc[:]...)
				if got, err := cli.ReadUint64(30, svmodbus.INPUT_REGISTER); err != nil || got != v64 {
					t.Fatalf("order=%d tk->sv uint64(%#x) = (%#x, %v)", m.tkOrder, v64, got, err)
				}
			}
		}
	})

	// sanity check reflect import usage on empty unpack
	if got := modbustest.UnpackCoils(nil, 0); !reflect.ValueOf(got).IsNil() {
		t.Fatalf("UnpackCoils(nil, 0) should be nil, got %v", got)
	}
}

func FuzzDiffModbusWireAndGridX(f *testing.F) {
	readHoldWire, _ := modbustest.EncodeFrame(modbustest.Frame{
		Header:   modbustest.MBAPHeader{TransactionID: 1, UnitID: 1},
		Function: modbustest.FuncReadHoldingRegisters,
		Data:     []byte{0x00, 0x64, 0x00, 0x03},
	})
	devIDWire, _ := modbustest.EncodeFrame(modbustest.Frame{
		Header:   modbustest.MBAPHeader{TransactionID: 42, UnitID: 2},
		Function: modbustest.FuncEncapsulatedInterface,
		Data:     []byte{modbustest.MEIReadDeviceID, modbustest.ReadDevIDExtended, 0x80},
	})
	excWire, _ := modbustest.EncodeFrame(modbustest.Frame{
		Header:   modbustest.MBAPHeader{TransactionID: 9, UnitID: 3},
		Function: modbustest.FuncReadCoils | modbustest.ExceptionBit,
		Data:     []byte{byte(modbustest.ExceptionGatewayTargetDeviceFailedToRespond)},
	})

	f.Add(readHoldWire)
	f.Add(devIDWire)
	f.Add(excWire)
	f.Add([]byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x01, 0x03}) // invalid ProtocolID=1
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01})       // invalid Length=1
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		checkRawWireAndCodecDifferential(t, data)
		runGridXBidirectionalRoundtrip(t, &modbusFuzzCursor{b: data})
	})
}
