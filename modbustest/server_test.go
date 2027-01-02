package modbustest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/wiretest"
)

func TestServerAllFunctionCodesOverOneByteSegmentedStream(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		segLn := wiretest.WrapListener(pipeLn, wiretest.StreamFault{
			Delay:      time.Millisecond,
			MaxSegment: 1,
		})
		defer segLn.Close()

		srv := NewUnstartedServer(t)
		srv.Listener = segLn
		srv.SetCoils(10, true, false, true, false, true)
		srv.SetDiscreteInputs(20, false, true, true, false)
		srv.SetHoldingRegisters(100, 0x1111, 0x2222, 0x3333)
		srv.SetInputRegisters(200, 0xAAAA, 0xBBBB)
		srv.Start()
		defer srv.Close()

		conn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()

		// 0x01 Read Coils
		r1 := exchangeModbusFrame(t, conn, 101, 1, FuncReadCoils, u16Pair(10, 5))
		if r1.IsException() || !reflect.DeepEqual(UnpackCoils(r1.Data[1:], 5), []bool{true, false, true, false, true}) {
			t.Fatalf("FC 0x01: %+v", r1)
		}

		// 0x02 Read Discrete Inputs
		r2 := exchangeModbusFrame(t, conn, 102, 1, FuncReadDiscreteInputs, u16Pair(20, 4))
		if r2.IsException() || !reflect.DeepEqual(UnpackCoils(r2.Data[1:], 4), []bool{false, true, true, false}) {
			t.Fatalf("FC 0x02: %+v", r2)
		}

		// 0x03 Read Holding Registers
		r3 := exchangeModbusFrame(t, conn, 103, 1, FuncReadHoldingRegisters, u16Pair(100, 3))
		regs3, err := UnpackRegisters(r3.Data[1:])
		if err != nil || !reflect.DeepEqual(regs3, []uint16{0x1111, 0x2222, 0x3333}) {
			t.Fatalf("FC 0x03: (%v, %v)", regs3, err)
		}

		// 0x04 Read Input Registers
		r4 := exchangeModbusFrame(t, conn, 104, 1, FuncReadInputRegisters, u16Pair(200, 2))
		regs4, err := UnpackRegisters(r4.Data[1:])
		if err != nil || !reflect.DeepEqual(regs4, []uint16{0xAAAA, 0xBBBB}) {
			t.Fatalf("FC 0x04: (%v, %v)", regs4, err)
		}

		// 0x05 Write Single Coil (ON & OFF)
		r5 := exchangeModbusFrame(t, conn, 105, 1, FuncWriteSingleCoil, u16Pair(11, CoilOn))
		if r5.IsException() || !srv.Coils(11, 1)[0] {
			t.Fatalf("FC 0x05 ON: %+v", r5)
		}
		r5Off := exchangeModbusFrame(t, conn, 106, 1, FuncWriteSingleCoil, u16Pair(10, CoilOff))
		if r5Off.IsException() || srv.Coils(10, 1)[0] {
			t.Fatalf("FC 0x05 OFF: %+v", r5Off)
		}

		// 0x06 Write Single Register
		r6 := exchangeModbusFrame(t, conn, 107, 1, FuncWriteSingleRegister, u16Pair(101, 0x7777))
		if r6.IsException() || srv.HoldingRegisters(101, 1)[0] != 0x7777 {
			t.Fatalf("FC 0x06: %+v", r6)
		}

		// 0x0F Write Multiple Coils (10 coils = 2 bytes)
		wantCoils := []bool{true, true, false, false, true, false, true, true, false, true}
		packedCoils := PackCoils(wantCoils)
		wmc := append(u16Pair(30, 10), byte(len(packedCoils)))
		wmc = append(wmc, packedCoils...)
		r15 := exchangeModbusFrame(t, conn, 108, 1, FuncWriteMultipleCoils, wmc)
		if r15.IsException() || !reflect.DeepEqual(srv.Coils(30, 10), wantCoils) {
			t.Fatalf("FC 0x0F: %+v coils=%v", r15, srv.Coils(30, 10))
		}

		// 0x10 Write Multiple Registers
		wantRegs := []uint16{0x0100, 0x0200, 0x0300, 0x0400}
		packedRegs := PackRegisters(wantRegs)
		wmr := append(u16Pair(300, 4), byte(len(packedRegs)))
		wmr = append(wmr, packedRegs...)
		r16 := exchangeModbusFrame(t, conn, 109, 1, FuncWriteMultipleRegisters, wmr)
		if r16.IsException() || !reflect.DeepEqual(srv.HoldingRegisters(300, 4), wantRegs) {
			t.Fatalf("FC 0x10: %+v regs=%v", r16, srv.HoldingRegisters(300, 4))
		}

		// 0x16 Mask Write Register
		mwr := make([]byte, 6)
		binary.BigEndian.PutUint16(mwr[0:2], 300)    // cur = 0x0100
		binary.BigEndian.PutUint16(mwr[2:4], 0xFF00) // keep high byte
		binary.BigEndian.PutUint16(mwr[4:6], 0xABCD) // set low byte to 0xCD
		r22 := exchangeModbusFrame(t, conn, 110, 1, FuncMaskWriteRegister, mwr)
		if r22.IsException() || srv.HoldingRegisters(300, 1)[0] != 0x01CD {
			t.Fatalf("FC 0x16: %+v reg=0x%04X", r22, srv.HoldingRegisters(300, 1)[0])
		}

		// 0x17 Read/Write Multiple Registers (write 301..302, read 300..303)
		rw := make([]byte, 9+4)
		binary.BigEndian.PutUint16(rw[0:2], 300)
		binary.BigEndian.PutUint16(rw[2:4], 4)
		binary.BigEndian.PutUint16(rw[4:6], 301)
		binary.BigEndian.PutUint16(rw[6:8], 2)
		rw[8] = 4
		copy(rw[9:], PackRegisters([]uint16{0x02EE, 0x03FF}))
		r23 := exchangeModbusFrame(t, conn, 111, 1, FuncReadWriteMultipleRegisters, rw)
		regs23, err := UnpackRegisters(r23.Data[1:])
		if err != nil || !reflect.DeepEqual(regs23, []uint16{0x01CD, 0x02EE, 0x03FF, 0x0400}) {
			t.Fatalf("FC 0x17: (%#x, %v)", regs23, err)
		}

		// 0x2B / 0x0E Read Device Identification (default & custom Specific)
		r43 := exchangeModbusFrame(t, conn, 112, 1, FuncEncapsulatedInterface, []byte{MEIReadDeviceID, ReadDevIDSpecific, 0x01})
		if r43.IsException() || !strings.HasSuffix(string(r43.Data), "modbustest") {
			t.Fatalf("FC 0x2B default Specific: %+v (%q)", r43, r43.Data)
		}
	})
}

func TestStrictAddressingAtomicityAndMultiUnitGateway(t *testing.T) {
	t.Parallel()

	srv := NewServer(t)
	srv.SetStrictAddressing(true)
	srv.SetHoldingRegisters(10, 0, 100) // address 10 mapped with explicit zero, 11 mapped with 100
	srv.SetCoils(5, false, true)

	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	// Mapped zero value at address 10 is readable under StrictAddressing.
	okRead := exchangeModbusFrame(t, conn, 1, 1, FuncReadHoldingRegisters, u16Pair(10, 2))
	if okRead.IsException() {
		t.Fatalf("mapped zero failed under StrictAddressing: %+v", okRead)
	}

	// Partial unmapped write (10..12 where 12 is unmapped) must reject atomically without mutating 10..11.
	wmr := append(u16Pair(10, 3), 6)
	wmr = append(wmr, PackRegisters([]uint16{9, 9, 9})...)
	badWrite := exchangeModbusFrame(t, conn, 2, 1, FuncWriteMultipleRegisters, wmr)
	if badWrite.Exception() != ExceptionIllegalDataAddress {
		t.Fatalf("partial unmapped FC 0x10 exc = %v, want IllegalDataAddress", badWrite.Exception())
	}
	if got := srv.HoldingRegisters(10, 2); !reflect.DeepEqual(got, []uint16{0, 100}) {
		t.Fatalf("failed FC 0x10 partially mutated registers: %v", got)
	}

	// FC 0x17 where write range (10..11) is mapped, but read range (11..12) touches unmapped 12:
	// must reject atomically without mutating 10..11!
	rw := make([]byte, 9+4)
	binary.BigEndian.PutUint16(rw[0:2], 11)
	binary.BigEndian.PutUint16(rw[2:4], 2) // 12 is unmapped
	binary.BigEndian.PutUint16(rw[4:6], 10)
	binary.BigEndian.PutUint16(rw[6:8], 2)
	rw[8] = 4
	copy(rw[9:], PackRegisters([]uint16{555, 666}))
	badRW := exchangeModbusFrame(t, conn, 3, 1, FuncReadWriteMultipleRegisters, rw)
	if badRW.Exception() != ExceptionIllegalDataAddress {
		t.Fatalf("FC 0x17 bad read range exc = %v, want IllegalDataAddress", badRW.Exception())
	}
	if got := srv.HoldingRegisters(10, 2); !reflect.DeepEqual(got, []uint16{0, 100}) {
		t.Fatalf("failed FC 0x17 leaked write side effects: %v", got)
	}

	// Multi-unit gateway isolation & unit allowlist.
	srv.SetStrictAddressing(false)
	srv.Unit(1).SetHoldingRegisters(0, 111)
	srv.Unit(2).SetHoldingRegisters(0, 222)
	srv.SetAllowedUnits(1, 2)

	if srv.Unit(1).ID() != 1 || srv.Unit(1).HoldingRegisters(0, 1)[0] != 111 || srv.Unit(2).HoldingRegisters(0, 1)[0] != 222 {
		t.Fatal("Unit isolated registers mismatch")
	}

	u1Resp := exchangeModbusFrame(t, conn, 4, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
	u2Resp := exchangeModbusFrame(t, conn, 5, 2, FuncReadHoldingRegisters, u16Pair(0, 1))
	u3Resp := exchangeModbusFrame(t, conn, 6, 3, FuncReadHoldingRegisters, u16Pair(0, 1))
	if regs, _ := UnpackRegisters(u1Resp.Data[1:]); regs[0] != 111 {
		t.Fatalf("unit 1 read = %v, want [111]", regs)
	}
	if regs, _ := UnpackRegisters(u2Resp.Data[1:]); regs[0] != 222 {
		t.Fatalf("unit 2 read = %v, want [222]", regs)
	}
	if u3Resp.Exception() != ExceptionGatewayTargetDeviceFailedToRespond {
		t.Fatalf("unlisted unit 3 exc = %v, want 0x0B", u3Resp.Exception())
	}

	// AllowAllUnits restores access to default table on Unit 3.
	srv.AllowAllUnits()
	srv.SetHoldingRegisters(0, 333)
	u3Allowed := exchangeModbusFrame(t, conn, 7, 3, FuncReadHoldingRegisters, u16Pair(0, 1))
	if regs, _ := UnpackRegisters(u3Allowed.Data[1:]); regs[0] != 333 {
		t.Fatalf("unit 3 default table read = %v, want [333]", regs)
	}

	// Unit.Clear and Server.Clear.
	srv.Unit(1).Clear()
	if got := srv.Unit(1).HoldingRegisters(0, 1)[0]; got != 0 {
		t.Fatalf("after Unit(1).Clear(), got %d, want 0", got)
	}
	srv.Clear()
	if got := srv.Unit(2).HoldingRegisters(0, 1)[0]; got != 0 {
		t.Fatalf("after Clear(), Unit(2) got %d, want 0", got)
	}
}

func TestRequestsResetWaitForRequestAndHookIsolation(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		rec := &recordingTB{TB: t}

		srv := NewUnstartedServer(rec)
		srv.Listener = pipeLn
		srv.SetHoldingRegisters(0, 10)

		srv.SetOnRequest(func(ex *Exchange) {
			txID := ex.Request.Header.TransactionID
			// Mutate every pre-hook field on ex in-place to verify RecordedRequest isolation.
			ex.Seq = 99999
			ex.RemoteAddr = netip.MustParseAddrPort("198.51.100.9:1")
			ex.Request.Header.UnitID = 250
			if len(ex.Request.Data) > 0 {
				ex.Request.Data[0] ^= 0xff
			}
			if len(ex.RequestRaw) > 0 {
				ex.RequestRaw[0] ^= 0xff
			}

			switch txID {
			case 1:
				// Long Delay: WaitForRequest must wake BEFORE this 5s sleep finishes!
				ex.Delay = 5 * time.Second
				ex.Response.Header.TransactionID = 1001
			case 2:
				ex.Drop()
			case 3:
				ex.ReplyException(ExceptionServerDeviceBusy)
			case 4:
				ex.ReplyPDU(FuncReadHoldingRegisters, []byte{2, 0xBE, 0xEF})
			case 5:
				rawFrame, _ := (Frame{
					Header:   MBAPHeader{TransactionID: 5, UnitID: 1},
					Function: FuncWriteSingleRegister | ExceptionBit,
					Data:     []byte{byte(ExceptionAcknowledge)},
				}).MarshalBinary()
				ex.SendRaw(rawFrame)
			case 6:
				panic("simulated hook boom")
			case 7:
				ex.CloseConn = true
			}
		})
		srv.Start()

		conn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}

		// Tx 1: write register 0 = 55 with 5s Delay + TransactionID override 1001.
		w1, _ := (Frame{
			Header:   MBAPHeader{TransactionID: 1, UnitID: 1},
			Function: FuncWriteSingleRegister,
			Data:     u16Pair(0, 55),
		}).MarshalBinary()
		startVirtual := time.Now()
		if _, err := conn.Write(w1); err != nil {
			t.Fatal(err)
		}

		// WaitForRequest wakes at t=0 (before the 5s Delay elapses) and
		// re-entrantly calls srv.Requests() inside pred without deadlocking.
		rec1, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
			all := srv.Requests()
			return len(all) >= 1 && r.Request.Header.TransactionID == 1
		})
		if err != nil {
			t.Fatalf("WaitForRequest(tx=1): %v", err)
		}
		if elapsed := time.Since(startVirtual); elapsed >= 5*time.Second {
			t.Fatalf("WaitForRequest blocked on Delay: elapsed=%v", elapsed)
		}
		if rec1.Seq != 1 || rec1.Request.Header.UnitID != 1 || !bytes.Equal(rec1.Request.Data, u16Pair(0, 55)) || !bytes.Equal(rec1.Raw, w1) {
			t.Fatalf("pre-hook mutation leaked into RecordedRequest: %+v", rec1)
		}
		if rec1.Response.Header.TransactionID != 1001 || srv.HoldingRegisters(0, 1)[0] != 55 {
			t.Fatalf("header override or write commit failed: resp=%+v reg=%d", rec1.Response, srv.HoldingRegisters(0, 1)[0])
		}

		// Advance virtual clock so Tx 1 reply arrives.
		resp1, _, err := ReadFrame(conn, MaxPDULength)
		if err != nil || resp1.Header.TransactionID != 1001 {
			t.Fatalf("ReadFrame(tx=1) = (%+v, %v)", resp1, err)
		}
		if elapsed := time.Since(startVirtual); elapsed < 5*time.Second {
			t.Fatalf("expected 5s Delay before wire reply, got %v", elapsed)
		}

		// Tx 2 (Drop), Tx 3 (ReplyException), Tx 4 (ReplyPDU), Tx 5 (SendRaw): none may mutate register 0!
		for _, tx := range []uint16{2, 3, 4, 5} {
			w, _ := (Frame{
				Header:   MBAPHeader{TransactionID: tx, UnitID: 1},
				Function: FuncWriteSingleRegister,
				Data:     u16Pair(0, 999),
			}).MarshalBinary()
			if _, err := conn.Write(w); err != nil {
				t.Fatal(err)
			}
			if tx == 2 {
				if _, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
					return r.Request.Header.TransactionID == 2 && r.Dropped
				}); err != nil {
					t.Fatal(err)
				}
				continue
			}
			rf, _, err := ReadFrame(conn, MaxPDULength)
			if err != nil {
				t.Fatalf("ReadFrame(tx=%d): %v", tx, err)
			}
			switch tx {
			case 3:
				if rf.Exception() != ExceptionServerDeviceBusy {
					t.Fatalf("tx=3 exc = %v", rf.Exception())
				}
			case 4:
				if !bytes.Equal(rf.Data, []byte{2, 0xBE, 0xEF}) {
					t.Fatalf("tx=4 data = %#x", rf.Data)
				}
			case 5:
				if rf.Exception() != ExceptionAcknowledge {
					t.Fatalf("tx=5 raw exc = %v", rf.Exception())
				}
			}
		}
		if got := srv.HoldingRegisters(0, 1)[0]; got != 55 {
			t.Fatalf("overridden write hooks mutated register 0 to %d, want 55", got)
		}

		w6, _ := (Frame{
			Header:   MBAPHeader{TransactionID: 6, UnitID: 1},
			Function: FuncWriteSingleRegister,
			Data:     u16Pair(0, 888),
		}).MarshalBinary()
		_, _ = conn.Write(w6)
		if _, _, err := ReadFrame(conn, MaxPDULength); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after hook panic, got %v", err)
		}
		_ = conn.Close()
		synctest.Wait()

		logged := strings.Join(rec.reported(), "\n")
		if !strings.Contains(logged, "panic in OnRequest: simulated hook boom") {
			t.Fatalf("expected panic reported via t.Errorf, got %q", logged)
		}
		if srv.HoldingRegisters(0, 1)[0] != 55 || len(srv.Requests()) != 5 {
			t.Fatalf("after panic: reg=%d len(Requests)=%d", srv.HoldingRegisters(0, 1)[0], len(srv.Requests()))
		}

		// Clean idle connection close (0 bytes sent) must NOT increment RequestCount,
		// whereas a malformed frame MUST increment RequestCount without recording.
		beforeCount := srv.RequestCount()
		idleConn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = idleConn.Close()
		synctest.Wait()
		if srv.RequestCount() != beforeCount {
			t.Fatalf("clean idle EOF incremented RequestCount from %d to %d", beforeCount, srv.RequestCount())
		}

		badConn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = badConn.Write([]byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x01, 0x03}) // ProtocolID = 1 (invalid)
		_ = badConn.Close()
		synctest.Wait()
		if srv.RequestCount() != beforeCount+1 || len(srv.Requests()) != 5 {
			t.Fatalf("malformed frame counts: RequestCount=%d (want %d), Requests=%d (want 5)",
				srv.RequestCount(), beforeCount+1, len(srv.Requests()))
		}

		// ResetRequests wakes blocked WaitForRequest to rescan from index 0 while preserving monotonic Seq.
		waitCh := make(chan RecordedRequest, 1)
		go func() {
			r, werr := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Request.Header.TransactionID == 7
			})
			if werr != nil {
				t.Errorf("WaitForRequest(tx=7): %v", werr)
				return
			}
			waitCh <- r
		}()
		synctest.Wait()
		srv.ResetRequests()
		synctest.Wait()

		conn7, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		resp7 := exchangeModbusFrame(t, conn7, 7, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
		if resp7.IsException() {
			t.Fatalf("tx=7 failed: %+v", resp7)
		}
		// CloseConn=true on Tx 7 closes server end immediately after writing reply.
		if _, _, err := ReadFrame(conn7, MaxPDULength); !errors.Is(err, io.EOF) {
			t.Fatalf("expected CloseConn EOF after tx=7, got %v", err)
		}
		_ = conn7.Close()

		got7 := <-waitCh
		if got7.Seq <= 6 {
			t.Fatalf("expected monotonic Seq > 6 after ResetRequests, got %d", got7.Seq)
		}

		// WaitForRequest nil predicate panics, and canceled ctx returns context.Canceled.
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("expected panic on nil WaitForRequest predicate")
				}
			}()
			_, _ = srv.WaitForRequest(t.Context(), nil)
		}()
		cancelCtx, cancelNow := context.WithCancel(t.Context())
		cancelNow()
		if _, err := srv.WaitForRequest(cancelCtx, func(RecordedRequest) bool { return false }); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled ctx WaitForRequest err = %v, want context.Canceled", err)
		}

		// Close() wakes blocked WaitForRequest, and post-Close WaitForRequest still
		// returns already-recorded hits while returning net.ErrClosed on misses.
		srv.Close()
		hitAfterClose, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
			return r.Request.Header.TransactionID == 7
		})
		if err != nil || hitAfterClose.Request.Header.TransactionID != 7 {
			t.Fatalf("post-Close WaitForRequest hit failed: (%+v, %v)", hitAfterClose, err)
		}
		if _, err := srv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return false }); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("post-Close WaitForRequest miss err = %v, want net.ErrClosed", err)
		}
	})
}

func TestExternalListenerCloseWakesWaitForRequestInSynctest(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.Listener = pipeLn
		srv.Start()
		defer srv.Close()

		errCh := make(chan error, 1)
		go func() {
			_, err := srv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return false })
			errCh <- err
		}()
		synctest.Wait()

		// Close the injected listener externally without calling srv.Close():
		// serve must record failServe and wake WaitForRequest with net.ErrClosed.
		_ = pipeLn.Close()
		synctest.Wait()

		if err := <-errCh; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("external listener close WaitForRequest err = %v, want net.ErrClosed", err)
		}
	})
}

func TestSetterOverflowPanicReleasesMutex(t *testing.T) {
	t.Parallel()

	srv := NewServer(t)
	srv.SetHoldingRegisters(0, 0x4321)

	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic on out-of-bounds range", name)
			}
		}()
		fn()
	}

	mustPanic("Server.SetCoils", func() { srv.SetCoils(65535, true, false) })
	mustPanic("Server.SetDiscreteInputs", func() { srv.SetDiscreteInputs(65535, true, false) })
	mustPanic("Server.SetHoldingRegisters", func() { srv.SetHoldingRegisters(65535, 1, 2) })
	mustPanic("Server.SetInputRegisters", func() { srv.SetInputRegisters(65535, 1, 2) })
	mustPanic("Unit.SetCoils", func() { srv.Unit(2).SetCoils(65535, true, false) })
	mustPanic("Unit.SetDiscreteInputs", func() { srv.Unit(2).SetDiscreteInputs(65535, true, false) })
	mustPanic("Unit.SetHoldingRegisters", func() { srv.Unit(2).SetHoldingRegisters(65535, 1, 2) })
	mustPanic("Unit.SetInputRegisters", func() { srv.Unit(2).SetInputRegisters(65535, 1, 2) })
	mustPanic("Server.SetDeviceIdentification(245)", func() {
		srv.SetDeviceIdentification(map[uint8]string{0x00: strings.Repeat("A", 245)})
	})

	// Failed Unit(2).Set* must not have detached Unit(2) from default table,
	// and Server mutex must remain unlocked for subsequent reads/writes/Close.
	if got := srv.Unit(2).HoldingRegisters(0, 1)[0]; got != 0x4321 {
		t.Fatalf("failed Unit(2).Set* detached Unit(2) from default table: got 0x%04X, want 0x4321", got)
	}
	srv.SetHoldingRegisters(65535, 0x9999)
	if got := srv.HoldingRegisters(65535, 1)[0]; got != 0x9999 {
		t.Fatalf("HoldingRegisters(65535, 1) = 0x%04X, want 0x9999", got)
	}
	srv.Close()
}

func TestDeviceIdentificationMaxObjectLenBoundary(t *testing.T) {
	t.Parallel()

	if MaxDeviceIDObjectLen != 244 {
		t.Fatalf("MaxDeviceIDObjectLen = %d, want 244 (MaxPDULength 253 - 9)", MaxDeviceIDObjectLen)
	}

	pipeLn := wiretest.NewPipeListener()
	srv := NewUnstartedServer(t)
	srv.Listener = pipeLn

	// 245 bytes must panic.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected SetDeviceIdentification with 245-byte value to panic")
			}
		}()
		srv.SetDeviceIdentification(map[uint8]string{
			0x00: strings.Repeat("X", 245),
		})
	}()

	// 244 bytes must succeed and fit inside a 253-byte PDU on both Basic and Specific reads.
	val244 := strings.Repeat("Z", 244)
	srv.SetDeviceIdentification(map[uint8]string{
		0x00: val244,
		0x01: "modbustest",
	})
	srv.Start()
	defer srv.Close()

	conn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	for _, tc := range []struct {
		name     string
		readCode uint8
	}{
		{name: "basic", readCode: ReadDevIDBasic},
		{name: "specific", readCode: ReadDevIDSpecific},
	} {
		reqWire, err := (Frame{
			Header:   MBAPHeader{TransactionID: 1, UnitID: 1},
			Function: FuncEncapsulatedInterface,
			Data:     []byte{MEIReadDeviceID, tc.readCode, 0x00},
		}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(reqWire); err != nil {
			t.Fatal(err)
		}
		resp, rawResp, err := ReadFrame(conn, MaxPDULength)
		if err != nil {
			t.Fatalf("%s ReadFrame failed on 244-byte object: %v", tc.name, err)
		}
		if resp.IsException() {
			t.Fatalf("%s returned exception: %+v", tc.name, resp)
		}
		if pduLen := 1 + len(resp.Data); pduLen != MaxPDULength || len(rawResp) != MaxADULength {
			t.Fatalf("%s pduLen=%d rawLen=%d, want 253 and 260", tc.name, pduLen, len(rawResp))
		}
		if gotVal := string(resp.Data[8:]); gotVal != val244 {
			t.Fatalf("%s object value len=%d, want 244", tc.name, len(gotVal))
		}
	}
}

func TestRequestsAndWaitForRequestArrivalOrderWithOutOfOrderHooks(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.Listener = pipeLn

		seq1Entered := make(chan struct{})
		releaseSeq1 := make(chan struct{})
		seq3Entered := make(chan struct{})
		releaseSeq3 := make(chan struct{})

		srv.SetOnRequest(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				close(seq1Entered)
				<-releaseSeq1
			case 3:
				close(seq3Entered)
				<-releaseSeq3
			}
		})
		srv.Start()
		defer srv.Close()

		conn1, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn1.Close()

		conn2, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn2.Close()

		// 1. Seq=1 enters OnRequest and pauses; Seq=2 arrives, finishes, and replies first;
		// then Seq=1 is released. Both Requests() and WaitForRequest must observe [1, 2].
		w1, _ := (Frame{
			Header:   MBAPHeader{TransactionID: 101, UnitID: 1},
			Function: FuncReadHoldingRegisters,
			Data:     u16Pair(0, 1),
		}).MarshalBinary()
		if _, err := conn1.Write(w1); err != nil {
			t.Fatal(err)
		}
		<-seq1Entered

		resp2 := exchangeModbusFrame(t, conn2, 102, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
		if resp2.Header.TransactionID != 102 {
			t.Fatalf("resp2 TxID = %d, want 102", resp2.Header.TransactionID)
		}

		close(releaseSeq1)
		resp1, _, err := ReadFrame(conn1, MaxPDULength)
		if err != nil || resp1.Header.TransactionID != 101 {
			t.Fatalf("resp1 = (%+v, %v), want TxID=101", resp1, err)
		}
		synctest.Wait()

		reqs := srv.Requests()
		if len(reqs) != 2 || reqs[0].Seq != 1 || reqs[1].Seq != 2 {
			t.Fatalf("Requests() Seqs = [%d, %d], want [1, 2] in arrival order", reqs[0].Seq, reqs[1].Seq)
		}
		firstMatch, err := srv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return true })
		if err != nil || firstMatch.Seq != 1 {
			t.Fatalf("WaitForRequest returned Seq=%d (err=%v), want Seq=1 in arrival order", firstMatch.Seq, err)
		}

		// 2. Active WaitForRequest waiting specifically for Seq=3 must still find Seq=3
		// when Seq=4 commits first and Seq=3 is subsequently inserted at an earlier index.
		waitSeq3 := make(chan RecordedRequest, 1)
		go func() {
			r, werr := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Seq == 3
			})
			if werr != nil {
				t.Errorf("WaitForRequest(Seq==3): %v", werr)
				return
			}
			waitSeq3 <- r
		}()
		synctest.Wait()

		w3, _ := (Frame{
			Header:   MBAPHeader{TransactionID: 103, UnitID: 1},
			Function: FuncReadHoldingRegisters,
			Data:     u16Pair(0, 1),
		}).MarshalBinary()
		if _, err := conn1.Write(w3); err != nil {
			t.Fatal(err)
		}
		<-seq3Entered

		_ = exchangeModbusFrame(t, conn2, 104, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
		close(releaseSeq3)
		if _, _, err := ReadFrame(conn1, MaxPDULength); err != nil {
			t.Fatal(err)
		}

		got3 := <-waitSeq3
		if got3.Seq != 3 || got3.Request.Header.TransactionID != 103 {
			t.Fatalf("active WaitForRequest(Seq==3) got %+v", got3)
		}
		all := srv.Requests()
		if len(all) != 4 || all[0].Seq != 1 || all[1].Seq != 2 || all[2].Seq != 3 || all[3].Seq != 4 {
			t.Fatalf("final Requests() order = [%d, %d, %d, %d], want [1, 2, 3, 4]",
				all[0].Seq, all[1].Seq, all[2].Seq, all[3].Seq)
		}
	})
}

type recordingTB struct {
	testing.TB
	mu   sync.Mutex
	errs []string
}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

func (r *recordingTB) reported() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.errs...)
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStandaloneOnRequestPanicLogsToDefaultLogger(t *testing.T) {
	origOut := log.Writer()
	var logBuf syncLogBuffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		srv := NewUnstartedServer(nil)
		srv.Listener = pipeLn
		srv.SetOnRequest(func(*Exchange) {
			panic("standalone-modbus-panic")
		})
		srv.Start()
		defer srv.Close()

		conn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		req, err := (Frame{
			Header:   MBAPHeader{TransactionID: 1, UnitID: 1},
			Function: FuncReadHoldingRegisters,
			Data:     []byte{0, 0, 0, 1},
		}).MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}
		if _, err := conn.Write(req); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if _, _, err := ReadFrame(conn, MaxPDULength); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after OnRequest panic, got %v", err)
		}
		_ = conn.Close()
		synctest.Wait()

		if got := logBuf.String(); !strings.Contains(got, "panic in OnRequest: standalone-modbus-panic") {
			t.Fatalf("default log output = %q, want panic message", got)
		}
	})
}

func TestWaitForRequestPrefersStoredRecordOverContextError(t *testing.T) {
	// Each iteration leaves both the record and the canceled context ready when
	// WaitForRequest selects; repeating covers select's random choice.
	for range 64 {
		srv := NewUnstartedServer(t)
		record := func(seq int) {
			srv.mu.Lock()
			defer srv.mu.Unlock()
			srv.core.recordCommitted(RecordedRequest{Seq: seq})
			srv.broadcastLocked()
		}
		record(1)
		ctx, cancel := context.WithCancel(t.Context())
		got, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			if r.Seq == 1 {
				record(2)
				cancel()
			}
			return r.Seq == 2
		})
		if err != nil || got.Seq != 2 {
			t.Fatalf("WaitForRequest = (Seq %d, %v), want the stored Seq 2", got.Seq, err)
		}
	}
}

func TestConnectionResetIsNotCountedAsRequest(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)

	dial := func() *net.TCPConn {
		t.Helper()
		conn, err := net.Dial("tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		return conn.(*net.TCPConn)
	}
	// reset sends a TCP RST and waits until the server has handled it.
	reset := func(conn *net.TCPConn) {
		t.Helper()
		if err := conn.SetLinger(0); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		deadline := time.Now().Add(5 * time.Second)
		for {
			srv.mu.Lock()
			open := len(srv.conns)
			srv.mu.Unlock()
			if open == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("server kept the reset connection")
			}
			time.Sleep(time.Millisecond)
		}
	}

	conn := dial()
	exchangeModbusFrame(t, conn, 1, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
	reset(conn)
	if got := srv.RequestCount(); got != 1 {
		t.Fatalf("RequestCount after one request and a reset = %d, want 1", got)
	}

	conn = dial()
	defer conn.Close()
	exchangeModbusFrame(t, conn, 2, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
	reqs := srv.Requests()
	if len(reqs) != 2 || reqs[1].Seq != 2 {
		t.Fatalf("Requests() = %+v, want 2 records ending at Seq 2", reqs)
	}
}

func TestHookResponseProtocolIDIsSent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		hook    func(*Exchange)
		wantPDU []byte
		wantReg uint16
	}{
		{
			name:    "default reply",
			hook:    func(ex *Exchange) { ex.Response.Header.ProtocolID = 7 },
			wantPDU: []byte{byte(FuncWriteSingleRegister), 0, 0, 0, 9},
			wantReg: 9,
		},
		{
			name: "ReplyPDU",
			hook: func(ex *Exchange) {
				ex.ReplyPDU(0x41, []byte{1})
				ex.Response.Header.ProtocolID = 7
			},
			wantPDU: []byte{0x41, 1},
		},
		{
			name: "ProtocolID before ReplyPDU",
			hook: func(ex *Exchange) {
				ex.Response.Header.ProtocolID = 7
				ex.ReplyPDU(0x41, []byte{1})
			},
			wantPDU: []byte{0x41, 1},
		},
		{
			name: "ReplyException",
			hook: func(ex *Exchange) {
				ex.ReplyException(ExceptionServerDeviceBusy)
				ex.Response.Header.ProtocolID = 7
			},
			wantPDU: []byte{byte(FuncWriteSingleRegister | ExceptionBit), byte(ExceptionServerDeviceBusy)},
		},
		{
			name: "ProtocolID before ReplyException",
			hook: func(ex *Exchange) {
				ex.Response.Header.ProtocolID = 7
				ex.ReplyException(ExceptionServerDeviceBusy)
			},
			wantPDU: []byte{byte(FuncWriteSingleRegister | ExceptionBit), byte(ExceptionServerDeviceBusy)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := NewServer(t)
			srv.SetOnRequest(func(ex *Exchange) {
				tc.hook(ex)
				ex.Response.Header.Length = 99 // always recomputed
			})
			conn, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			req, err := (Frame{
				Header:   MBAPHeader{TransactionID: 3, UnitID: 1},
				Function: FuncWriteSingleRegister,
				Data:     u16Pair(0, 9),
			}).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(req); err != nil {
				t.Fatal(err)
			}

			wantHdr := MBAPHeader{TransactionID: 3, ProtocolID: 7, Length: uint16(1 + len(tc.wantPDU)), UnitID: 1}
			want := append(wantHdr.Bytes(), tc.wantPDU...)
			got := make([]byte, len(want))
			if n, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read reply: n=%d err=%v", n, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("reply = % x, want % x", got, want)
			}
			if reg := srv.HoldingRegisters(0, 1)[0]; reg != tc.wantReg {
				t.Fatalf("register = %d, want %d", reg, tc.wantReg)
			}
			if rec := srv.Requests()[0]; rec.Response.Header != wantHdr {
				t.Fatalf("recorded header = %+v, want %+v", rec.Response.Header, wantHdr)
			}
		})
	}
}

func TestEmptyUnitSetDoesNotDetachFromDefaultTable(t *testing.T) {
	t.Parallel()

	srv := NewUnstartedServer(t)
	srv.SetCoils(0, true)
	srv.SetDiscreteInputs(0, true)
	srv.SetHoldingRegisters(0, 0x1234)
	srv.SetInputRegisters(0, 0x5678)

	u := srv.Unit(7)
	u.SetCoils(0)
	u.SetDiscreteInputs(0)
	u.SetHoldingRegisters(0)
	u.SetInputRegisters(0)

	if !u.Coils(0, 1)[0] {
		t.Fatal("empty Unit.SetCoils detached unit from default table")
	}
	if !u.DiscreteInputs(0, 1)[0] {
		t.Fatal("empty Unit.SetDiscreteInputs detached unit from default table")
	}
	if got := u.HoldingRegisters(0, 1)[0]; got != 0x1234 {
		t.Fatalf("empty Unit.SetHoldingRegisters detached unit: got 0x%04X, want 0x1234", got)
	}
	if got := u.InputRegisters(0, 1)[0]; got != 0x5678 {
		t.Fatalf("empty Unit.SetInputRegisters detached unit: got 0x%04X, want 0x5678", got)
	}

	// Non-empty write still isolates the unit table as documented.
	u.SetHoldingRegisters(0, 0x9999)
	if got := u.HoldingRegisters(0, 1)[0]; got != 0x9999 {
		t.Fatalf("unit holding reg = 0x%04X, want 0x9999", got)
	}
	if got := srv.HoldingRegisters(0, 1)[0]; got != 0x1234 {
		t.Fatalf("default holding reg = 0x%04X, want 0x1234", got)
	}
}

func TestStartMaxPDULengthValidationAndDevIDFloor(t *testing.T) {
	t.Parallel()

	for _, bad := range []int{-1, -100, 65535, 100000} {
		t.Run(fmt.Sprintf("panic_%d", bad), func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("MaxPDULength=%d: expected Start panic", bad)
				}
			}()
			srv := NewUnstartedServer(t)
			ln := wiretest.NewPipeListener()
			defer ln.Close()
			srv.Listener = ln
			srv.MaxPDULength = bad
			srv.Start()
		})
	}

	// Small valid MaxPDULength (5): inbound FC03 (5 bytes) accepted, FC10 (>5 bytes) rejected,
	// and DevID stream pagination clamps to 9-byte data floor instead of snapping back to 252.
	ln := wiretest.NewPipeListener()
	defer ln.Close()
	srv := NewUnstartedServer(t)
	srv.Listener = ln
	srv.MaxPDULength = 5
	srv.SetHoldingRegisters(0, 0xABCD)
	srv.SetDeviceIdentification(map[uint8]string{
		0x00: "A",
		0x01: "B",
		0x02: "C",
	})
	srv.Start()
	defer srv.Close()

	conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// FC03 has 5-byte PDU (1 func + 4 data), accepted under MaxPDULength=5.
	resp := exchangeModbusFrame(t, conn, 1, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
	if resp.IsException() || !bytes.Equal(resp.Data, []byte{2, 0xAB, 0xCD}) {
		t.Fatalf("FC03 under MaxPDULength=5 got %+v", resp)
	}

	// FC 0x2B / MEI 0x0E has 4-byte PDU (1 func + 3 data); response data budget clamps to 9 bytes:
	// 6-byte header + 1 object (3 bytes: id, len=1, "A") = 9 bytes, so object 0x01 paginates!
	devResp := exchangeModbusFrame(t, conn, 2, 1, FuncEncapsulatedInterface, []byte{MEIReadDeviceID, ReadDevIDBasic, 0x00})
	if devResp.IsException() {
		t.Fatalf("DevID under MaxPDULength=5 got exception %v", devResp.Exception())
	}
	if devResp.Data[3] != 0xFF || devResp.Data[4] != 0x01 || devResp.Data[5] != 1 {
		t.Fatalf("DevID under MaxPDULength=5 header = [More=0x%02X Next=0x%02X Count=%d], want [0xFF 0x01 1]",
			devResp.Data[3], devResp.Data[4], devResp.Data[5])
	}

	// Oversized inbound PDU (6 bytes: FC16 Mask Write has 1+6=7 bytes) closes connection.
	oversized, err := (Frame{
		Header:   MBAPHeader{TransactionID: 3, UnitID: 1},
		Function: FuncMaskWriteRegister,
		Data:     []byte{0, 0, 0, 0, 0, 0},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(oversized); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFrame(conn, MaxPDULength); !errors.Is(err, io.EOF) {
		t.Fatalf("oversized inbound PDU expected EOF, got %v", err)
	}
}

func TestReplyPDUEncodeOverflowRecordsDroppedAndZeroResponse(t *testing.T) {
	t.Parallel()

	ft := &recordingTB{TB: t}
	ln := wiretest.NewPipeListener()
	defer ln.Close()

	srv := NewUnstartedServer(ft)
	srv.Listener = ln
	srv.SetOnRequest(func(ex *Exchange) {
		// 65534 bytes of data overflows uint16 MBAP Length (2 + 65534 = 65536).
		ex.ReplyPDU(0x41, make([]byte, 65534))
	})
	srv.Start()
	defer srv.Close()

	conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	req, err := (Frame{
		Header:   MBAPHeader{TransactionID: 1, UnitID: 1},
		Function: FuncReadHoldingRegisters,
		Data:     u16Pair(0, 1),
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFrame(conn, MaxPDULength); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on ReplyPDU encode overflow, got %v", err)
	}

	reqs := srv.Requests()
	if len(reqs) != 1 {
		t.Fatalf("len(Requests) = %d, want 1", len(reqs))
	}
	r := reqs[0]
	if !r.Dropped {
		t.Fatalf("RecordedRequest.Dropped = false, want true on encode overflow")
	}
	if r.Response.Header != (MBAPHeader{}) || r.Response.Function != 0 || len(r.Response.Data) != 0 || r.Exception != ExceptionNone {
		t.Fatalf("RecordedRequest.Response = %+v (exc=%v), want zero Frame", r.Response, r.Exception)
	}
	errs := ft.reported()
	if len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "encode reply failed") {
		t.Fatalf("expected encode reply failed error on recordingTB, got %v", errs)
	}
}

func TestStartTLSMaxVersionLessThanMinVersionPanics(t *testing.T) {
	t.Parallel()

	defer func() {
		if recover() == nil {
			t.Fatal("expected Start panic when TLS MinVersion > MaxVersion")
		}
	}()
	ln := wiretest.NewPipeListener()
	defer ln.Close()
	srv := NewUnstartedServer(t)
	srv.Listener = ln
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS12,
	}
	srv.Start()
}

func TestReplyExceptionPreservesSubsequentResponseEditsAndSuppressesWrites(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		hook     func(*Exchange)
		wantFunc FunctionCode
		wantData []byte
	}{
		{
			name: "edit Data after ReplyException",
			hook: func(ex *Exchange) {
				ex.ReplyException(ExceptionServerDeviceBusy)
				ex.Response.Data = []byte{byte(ExceptionServerDeviceFailure), 0x42}
			},
			wantFunc: FuncWriteSingleRegister | ExceptionBit,
			wantData: []byte{byte(ExceptionServerDeviceFailure), 0x42},
		},
		{
			name: "edit Function and Data after ReplyException",
			hook: func(ex *Exchange) {
				ex.ReplyException(ExceptionServerDeviceBusy)
				ex.Response.Function = FuncReadHoldingRegisters
				ex.Response.Data = []byte{2, 0x12, 0x34}
			},
			wantFunc: FuncReadHoldingRegisters,
			wantData: []byte{2, 0x12, 0x34},
		},
		{
			name: "restore default echo after ReplyException still suppresses write",
			hook: func(ex *Exchange) {
				ex.ReplyException(ExceptionServerDeviceBusy)
				ex.Response.Function = ex.Request.Function
				ex.Response.Data = bytes.Clone(ex.Request.Data)
			},
			wantFunc: FuncWriteSingleRegister,
			wantData: u16Pair(0, 0x9999),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := NewServer(t)
			srv.SetHoldingRegisters(0, 0x1111)
			srv.SetOnRequest(tc.hook)

			conn, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			req, err := (Frame{
				Header:   MBAPHeader{TransactionID: 5, UnitID: 1},
				Function: FuncWriteSingleRegister,
				Data:     u16Pair(0, 0x9999),
			}).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(req); err != nil {
				t.Fatal(err)
			}
			resp, _, err := ReadFrame(conn, MaxPDULength)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Function != tc.wantFunc || !bytes.Equal(resp.Data, tc.wantData) {
				t.Fatalf("wire resp = (func=0x%02X, data=%x), want (0x%02X, %x)", resp.Function, resp.Data, tc.wantFunc, tc.wantData)
			}
			if got := srv.HoldingRegisters(0, 1)[0]; got != 0x1111 {
				t.Fatalf("holding register 0 = 0x%04X, want 0x1111 (write must remain suppressed)", got)
			}
			reqs := srv.Requests()
			if len(reqs) != 1 || reqs[0].Response.Function != tc.wantFunc || !bytes.Equal(reqs[0].Response.Data, tc.wantData) {
				t.Fatalf("recorded response = %+v, want (func=0x%02X, data=%x)", reqs, tc.wantFunc, tc.wantData)
			}
		})
	}
}
