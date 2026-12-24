package modbustest

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"
)

func FuzzParseAndEncodeFrame(f *testing.F) {
	w1, _ := (Frame{
		Header:   MBAPHeader{TransactionID: 1, UnitID: 1},
		Function: FuncReadHoldingRegisters,
		Data:     []byte{0x00, 0x00, 0x00, 0x0A},
	}).MarshalBinary()
	w2, _ := (Frame{
		Header:   MBAPHeader{TransactionID: 2, UnitID: 255},
		Function: FuncWriteMultipleRegisters | ExceptionBit,
		Data:     []byte{byte(ExceptionIllegalDataAddress)},
	}).MarshalBinary()
	f.Add(w1)
	f.Add(w2)
	f.Add([]byte{0, 1, 0, 0, 0, 2, 1, 0x03})

	f.Fuzz(func(t *testing.T, raw []byte) {
		frame, err := ParseFrame(raw)
		if err != nil {
			return
		}
		reencoded, err := frame.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary failed on parsed frame %+v: %v", frame, err)
		}
		if !bytes.Equal(reencoded, raw) {
			t.Fatalf("ParseFrame/MarshalBinary round-trip mismatch:\n got %#x\nwant %#x", reencoded, raw)
		}
	})
}

func FuzzServerCoreStep(f *testing.F) {
	r1, _ := (Frame{Header: MBAPHeader{TransactionID: 1, UnitID: 1}, Function: FuncReadCoils, Data: []byte{0, 0, 0, 16}}).MarshalBinary()
	r2, _ := (Frame{Header: MBAPHeader{TransactionID: 2, UnitID: 1}, Function: FuncWriteMultipleRegisters, Data: []byte{0, 4, 0, 2, 4, 0x12, 0x34, 0x56, 0x78}}).MarshalBinary()
	r3, _ := (Frame{Header: MBAPHeader{TransactionID: 3, UnitID: 1}, Function: FuncMaskWriteRegister, Data: []byte{0, 4, 0xFF, 0x00, 0x00, 0xAA}}).MarshalBinary()
	r4, _ := (Frame{Header: MBAPHeader{TransactionID: 4, UnitID: 1}, Function: FuncReadWriteMultipleRegisters, Data: []byte{0, 4, 0, 2, 0, 4, 0, 1, 2, 0x99, 0x88}}).MarshalBinary()
	r5, _ := (Frame{Header: MBAPHeader{TransactionID: 5, UnitID: 1}, Function: FuncEncapsulatedInterface, Data: []byte{MEIReadDeviceID, ReadDevIDBasic, 0x00}}).MarshalBinary()
	f.Add(r1, false)
	f.Add(r2, false)
	f.Add(r3, true)
	f.Add(r4, false)
	f.Add(r5, true)

	peer := netip.MustParseAddrPort("127.0.0.1:50200")
	now := time.Unix(1700000000, 0).UTC()

	f.Fuzz(func(t *testing.T, raw []byte, strict bool) {
		var core serverCore
		core.strictAddressing = strict
		core.defaultData.setCoils(0, []bool{true, false, true, true})
		core.defaultData.setHoldingRegisters(4, []uint16{0x1111, 0x2222})

		res := core.step(now, peer, nil, raw)
		if res.discardErr != nil {
			if res.send || len(core.requests) != 0 {
				t.Fatalf("discarded frame still sent or recorded: %+v", res)
			}
			return
		}
		if res.encodeErr != nil {
			t.Fatalf("unexpected encodeErr on valid request: %v", res.encodeErr)
		}
		if !res.send {
			t.Fatalf("expected reply without Drop hook: %+v", res)
		}
		resp, err := ParseFrame(res.wire)
		if err != nil {
			t.Fatalf("serverCore emitted invalid MBAP frame %#x: %v", res.wire, err)
		}
		if resp.Header.TransactionID != res.recorded.Request.Header.TransactionID ||
			resp.Header.UnitID != res.recorded.Request.Header.UnitID {
			t.Fatalf("MBAP TransactionID/UnitID mismatch: req=%+v resp=%+v", res.recorded.Request.Header, resp.Header)
		}
	})
}

type chunkedReader struct {
	data []byte
	step int
}

func (cr *chunkedReader) Read(p []byte) (int, error) {
	if len(cr.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), cr.step, len(cr.data))
	copy(p, cr.data[:n])
	cr.data = cr.data[n:]
	return n, nil
}

func FuzzReadFrameSegmented(f *testing.F) {
	w1, _ := (Frame{
		Header:   MBAPHeader{TransactionID: 9, UnitID: 3},
		Function: FuncReadHoldingRegisters,
		Data:     []byte{0, 10, 0, 5},
	}).MarshalBinary()
	f.Add(append(bytes.Clone(w1), w1...), uint8(1))
	f.Add(w1[:5], uint8(2))

	f.Fuzz(func(t *testing.T, stream []byte, rawChunk uint8) {
		step := int(rawChunk%16) + 1
		rAll := bytes.NewReader(stream)
		rSeg := &chunkedReader{data: stream, step: step}

		for {
			f1, w1, err1 := ReadFrame(rAll, MaxPDULength)
			f2, w2, err2 := ReadFrame(rSeg, MaxPDULength)
			if (err1 == nil) != (err2 == nil) {
				t.Fatalf("segmented ReadFrame error mismatch (step=%d): all=%v seg=%v", step, err1, err2)
			}
			if err1 != nil {
				if errors.Is(err1, io.EOF) != errors.Is(err2, io.EOF) {
					t.Fatalf("EOF mismatch: all=%v seg=%v", err1, err2)
				}
				return
			}
			if !bytes.Equal(w1, w2) || f1.Header != f2.Header || f1.Function != f2.Function || !bytes.Equal(f1.Data, f2.Data) {
				t.Fatalf("segmented ReadFrame output diverged: all=%+v seg=%+v", f1, f2)
			}
		}
	})
}
