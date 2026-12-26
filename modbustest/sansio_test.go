package modbustest

import (
	"bytes"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestSansIOCoreHasNoIOOrClockDependencies(t *testing.T) {
	t.Parallel()

	coreFiles := []string{
		"packet.go",
		"server_core.go",
	}

	forbiddenImports := map[string]bool{
		"crypto/rand": true,
		"net":         true,
		"net/http":    true,
		"context":     true,
		"os":          true,
		"io":          true,
		"log":         true,
		"testing":     true,
		"sync":        true,
		"github.com/amikai/testkit/internal/lock": true,
	}

	forbiddenTimeCalls := map[string]bool{
		"Now":       true,
		"Since":     true,
		"Until":     true,
		"Sleep":     true,
		"After":     true,
		"AfterFunc": true,
		"NewTimer":  true,
		"NewTicker": true,
		"Tick":      true,
	}

	fset := token.NewFileSet()
	for _, filename := range coreFiles {
		file, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", filename, err)
		}

		timeAliases := map[string]bool{}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: unquote import %s: %v", filename, imp.Path.Value, err)
			}
			if forbiddenImports[path] {
				t.Errorf("%s imports forbidden I/O package %q", filename, path)
			}
			if path == "time" {
				if imp.Name != nil {
					timeAliases[imp.Name.Name] = true
				} else {
					timeAliases["time"] = true
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if timeAliases[ident.Name] && forbiddenTimeCalls[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls wall-clock/timer function %s.%s", filename, pos.Line, ident.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func mustEncodeReq(t *testing.T, txID uint16, unitID uint8, fn FunctionCode, data []byte) []byte {
	t.Helper()
	b, err := (Frame{
		Header:   MBAPHeader{TransactionID: txID, UnitID: unitID},
		Function: fn,
		Data:     data,
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func u16Pair(a, b uint16) []byte {
	var out [4]byte
	binary.BigEndian.PutUint16(out[0:2], a)
	binary.BigEndian.PutUint16(out[2:4], b)
	return out[:]
}

func TestServerCoreSansIODeterministicStep(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 23, 9, 30, 0, 0, time.FixedZone("CST", 8*3600))
	peer := netip.MustParseAddrPort("192.0.2.55:50200")

	var core serverCore
	core.delay = 15 * time.Millisecond
	core.defaultData.setCoils(10, []bool{true, false, true})
	core.defaultData.setDiscreteInputs(20, []bool{false, true})
	core.defaultData.setHoldingRegisters(100, []uint16{0x1234, 0x5678})
	core.defaultData.setInputRegisters(200, []uint16{0x9ABC})

	// 1. Read Holding Registers (0x03).
	res := core.step(t0, peer, nil, mustEncodeReq(t, 1, 1, FuncReadHoldingRegisters, u16Pair(100, 2)))
	if !res.send || res.discardErr != nil || res.delay != 15*time.Millisecond {
		t.Fatalf("unexpected step result: %+v", res)
	}
	resp, err := ParseFrame(res.wire)
	if err != nil || resp.IsException() || !bytes.Equal(resp.Data, []byte{4, 0x12, 0x34, 0x56, 0x78}) {
		t.Fatalf("unexpected FC 0x03 response: (%+v, %v)", resp, err)
	}
	if !res.recorded.ReceivedAt.Equal(t0.UTC()) || res.recorded.Seq != 1 {
		t.Fatalf("unexpected recorded metadata: %+v", res.recorded)
	}

	// 2. Mask Write Register (0x16): Result = (Cur & And) | (Or & ^And).
	// Initial 0x0012 (at reg 105), And=0x00F2, Or=0x0025 => (0x12 & 0xF2) | (0x25 & 0x0D) = 0x12 | 0x05 = 0x0017 (V1.1b3 §6.16 example!).
	core.defaultData.setHoldingRegisters(105, []uint16{0x0012})
	maskData := make([]byte, 6)
	binary.BigEndian.PutUint16(maskData[0:2], 105)
	binary.BigEndian.PutUint16(maskData[2:4], 0x00F2)
	binary.BigEndian.PutUint16(maskData[4:6], 0x0025)
	res = core.step(t0.Add(time.Second), peer, nil, mustEncodeReq(t, 2, 1, FuncMaskWriteRegister, maskData))
	if !res.send || res.recorded.Exception != ExceptionNone {
		t.Fatalf("FC 0x16 failed: %+v", res)
	}
	if got := core.defaultData.getHoldingRegisters(105, 1); got[0] != 0x0017 {
		t.Fatalf("FC 0x16 register = 0x%04X, want 0x0017 (V1.1b3 §6.16 example)", got[0])
	}

	// 3. Read/Write Multiple Registers (0x17) overlapping write-before-read + pre-hook preview parity.
	var previewSaw []byte
	core.onRequest = func(ex *Exchange) {
		previewSaw = bytes.Clone(ex.Response.Data)
		ex.Delay = time.Duration(math.MaxInt64) // tests duration clamp without overflow
	}
	rwData := make([]byte, 9+4)
	binary.BigEndian.PutUint16(rwData[0:2], 100) // read 100..102
	binary.BigEndian.PutUint16(rwData[2:4], 3)
	binary.BigEndian.PutUint16(rwData[4:6], 101) // write 101..102 = {0xAAAA, 0xBBBB}
	binary.BigEndian.PutUint16(rwData[6:8], 2)
	rwData[8] = 4
	copy(rwData[9:], PackRegisters([]uint16{0xAAAA, 0xBBBB}))
	res = core.step(t0.Add(2*time.Second), peer, nil, mustEncodeReq(t, 3, 1, FuncReadWriteMultipleRegisters, rwData))
	wantRW := append([]byte{6}, PackRegisters([]uint16{0x1234, 0xAAAA, 0xBBBB})...)
	if !bytes.Equal(previewSaw, wantRW) {
		t.Fatalf("pre-hook preview Data = %#x, want %#x", previewSaw, wantRW)
	}
	resp, err = ParseFrame(res.wire)
	if err != nil || !bytes.Equal(resp.Data, wantRW) {
		t.Fatalf("committed FC 0x17 Data = %#x, want %#x (err=%v)", resp.Data, wantRW, err)
	}
	if res.delay != time.Duration(math.MaxInt64) {
		t.Fatalf("clamped delay = %v, want MaxInt64", res.delay)
	}
	core.onRequest = nil

	// 4. Read Device Identification (0x2B / 0x0E) pagination & restart on unknown ObjectID.
	core.setDeviceIdentification(map[uint8]string{
		0x00: "VendorA",
		0x01: "ProductB",
		0x02: "RevC",
		0x03: "https://example.invalid",
		0x80: string(bytes.Repeat([]byte("X"), 220)),
		0x81: string(bytes.Repeat([]byte("Y"), 100)),
	})
	// Unknown ObjectID 0x55 in Basic stream (0x01) must restart from object 0x00.
	res = core.step(t0, peer, nil, mustEncodeReq(t, 4, 1, FuncEncapsulatedInterface, []byte{MEIReadDeviceID, ReadDevIDBasic, 0x55}))
	resp, err = ParseFrame(res.wire)
	if err != nil || resp.IsException() {
		t.Fatalf("MEI Basic restart failed: (%+v, %v)", resp, err)
	}
	if resp.Data[2] != 0x83 || resp.Data[3] != 0x00 || resp.Data[5] != 3 || resp.Data[6] != 0x00 {
		t.Fatalf("unexpected MEI Basic header: %#x", resp.Data[:10])
	}

	// Extended stream (0x03) from 0x80 must paginate because 2+220 + 2+100 + 6 > 252 bytes!
	res = core.step(t0, peer, nil, mustEncodeReq(t, 5, 1, FuncEncapsulatedInterface, []byte{MEIReadDeviceID, ReadDevIDExtended, 0x80}))
	resp, err = ParseFrame(res.wire)
	if err != nil || resp.IsException() {
		t.Fatalf("MEI Extended page 1 failed: (%+v, %v)", resp, err)
	}
	if resp.Data[3] != 0xFF || resp.Data[4] != 0x81 || resp.Data[5] != 1 {
		t.Fatalf("expected MoreFollows=0xFF NextObjectID=0x81 Count=1, got %#x", resp.Data[:8])
	}
	res = core.step(t0, peer, nil, mustEncodeReq(t, 6, 1, FuncEncapsulatedInterface, []byte{MEIReadDeviceID, ReadDevIDExtended, 0x81}))
	resp, err = ParseFrame(res.wire)
	if err != nil || resp.IsException() || resp.Data[3] != 0x00 || resp.Data[5] != 1 {
		t.Fatalf("expected final MEI page MoreFollows=0x00 Count=1, got (%+v, %v)", resp, err)
	}

	// 5. Snapshots and ResetRequests preserve monotonic Seq/reqCount.
	snap1 := core.requestsSnapshot()
	if len(snap1) != 6 {
		t.Fatalf("len(requestsSnapshot) = %d, want 6", len(snap1))
	}
	core.resetRequests()
	if core.requestsSnapshot() != nil || core.reqGen != 1 {
		t.Fatalf("after resetRequests: snap=%v reqGen=%d", core.requestsSnapshot(), core.reqGen)
	}
	badRes := core.step(t0, peer, nil, []byte{0x00, 0x01, 0x00})
	if badRes.discardErr == nil || !badRes.closeConn || core.requestsSnapshot() != nil {
		t.Fatalf("malformed step should discard and closeConn: %+v", badRes)
	}
	nextRes := core.step(t0, peer, nil, mustEncodeReq(t, 8, 1, FuncReadInputRegisters, u16Pair(200, 1)))
	if nextRes.recorded.Seq != 8 || !reflect.DeepEqual(core.requestsSnapshot()[0].Response.Data, []byte{2, 0x9A, 0xBC}) {
		t.Fatalf("post-reset step = %+v", nextRes)
	}
}

func TestModbusCoreStepAllocBounds(t *testing.T) {
	var core serverCore
	core.defaultData.setHoldingRegisters(0, []uint16{1, 2, 3, 4})
	raw := mustEncodeReq(t, 1, 1, FuncReadHoldingRegisters, u16Pair(0, 4))
	peer := netip.MustParseAddrPort("127.0.0.1:50200")
	now := time.Unix(1700000000, 0).UTC()

	allocs := testing.AllocsPerRun(200, func() {
		core.requests = core.requests[:0]
		res := core.step(now, peer, nil, raw)
		if !res.send {
			t.Fatal("step did not send")
		}
	})
	if allocs > 16 {
		t.Fatalf("serverCore.step allocated %.1f objects/op, want <= 16", allocs)
	}
}
