package modbus_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/modbustest"
	"github.com/amikai/testkit/wiretest"
)

type mbTransportMode uint8

const (
	mbModePlain mbTransportMode = iota
	mbModeTLS
	mbModeMTLSOptional
	mbModeMTLSRequired
)

type mbHookMode uint8

const (
	mbHookNil mbHookMode = iota
	mbHookDelayAndTxIDShift
	mbHookRBACWriteGate
	mbHookDrop
	mbHookReplyException
	mbHookReplyPDU
	mbHookSendRaw
	mbHookCloseConn
)

type mbClientActor uint8

const (
	mbActorOperator mbClientActor = iota
	mbActorViewer
	mbActorNoRole
	mbActorAnonymous
)

type mbShadowTable struct {
	coils          map[uint16]bool
	discreteInputs map[uint16]bool
	holdingRegs    map[uint16]uint16
	inputRegs      map[uint16]uint16
}

func newMBShadowTable() *mbShadowTable {
	return &mbShadowTable{
		coils:          make(map[uint16]bool),
		discreteInputs: make(map[uint16]bool),
		holdingRegs:    make(map[uint16]uint16),
		inputRegs:      make(map[uint16]uint16),
	}
}

func (t *mbShadowTable) clear() {
	clear(t.coils)
	clear(t.discreteInputs)
	clear(t.holdingRegs)
	clear(t.inputRegs)
}

func mbRangeDefined[V any](m map[uint16]V, addr, qty uint16, strict bool) bool {
	if uint32(addr)+uint32(qty) > 65536 {
		return false
	}
	if !strict {
		return true
	}
	for i := range qty {
		if _, ok := m[addr+i]; !ok {
			return false
		}
	}
	return true
}

type modbusStateMachine struct {
	srv    *modbustest.Server
	ln     *wiretest.PipeListener
	pki    modbusRapidPKI
	mode   mbTransportMode
	maxPDU int
	conns  map[mbClientActor]net.Conn
	nextTx uint16

	defaultTbl   *mbShadowTable
	unitTbls     map[uint8]*mbShadowTable
	strict       bool
	allowedUnits map[uint8]bool // nil => all allowed
	deviceID     map[uint8]string

	serverDelay time.Duration
	hookMode    mbHookMode
	hookDelay   time.Duration

	expectedReqCount int
	expectedValidSeq []int
	lastValidSeq     int
}

var rapidModbusUnits = []uint8{0, 1, 2, 3, 247}

var rapidModbusAddrs = []uint16{0, 1, 2, 3, 15, 16, 100, 101, 65532, 65534, 65535}

func isModbusWriteFunc(fn modbustest.FunctionCode) bool {
	switch fn {
	case modbustest.FuncWriteSingleCoil,
		modbustest.FuncWriteSingleRegister,
		modbustest.FuncWriteMultipleCoils,
		modbustest.FuncWriteMultipleRegisters,
		modbustest.FuncMaskWriteRegister,
		modbustest.FuncReadWriteMultipleRegisters:
		return true
	default:
		return false
	}
}

func newModbusStateMachine(rt *rapid.T) *modbusStateMachine {
	pki := getRapidModbusPKI()
	mode := mbTransportMode(rapid.IntRange(0, 3).Draw(rt, "transportMode"))
	strict := rapid.Bool().Draw(rt, "initStrict")
	maxPDU := rapid.SampledFrom([]int{96, modbustest.MaxPDULength}).Draw(rt, "maxPDU")

	ln := wiretest.NewPipeListener()
	srv := modbustest.NewUnstartedServer()
	srv.Listener = ln
	srv.StrictAddressing = strict
	srv.MaxPDULength = maxPDU

	switch mode {
	case mbModeTLS:
		srv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{pki.serverCert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
		}
	case mbModeMTLSOptional:
		srv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{pki.serverCert},
			ClientCAs:              pki.clientCAPool,
			ClientAuth:             tls.VerifyClientCertIfGiven,
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
		}
	case mbModeMTLSRequired:
		srv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{pki.serverCert},
			ClientCAs:              pki.clientCAPool,
			ClientAuth:             tls.RequireAndVerifyClientCert,
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
		}
	}

	m := &modbusStateMachine{
		srv:        srv,
		ln:         ln,
		pki:        pki,
		mode:       mode,
		maxPDU:     maxPDU,
		conns:      make(map[mbClientActor]net.Conn),
		nextTx:     1,
		defaultTbl: newMBShadowTable(),
		unitTbls:   make(map[uint8]*mbShadowTable),
		strict:     strict,
	}

	// Seed initial mapped ranges so early strict-addressing reads & writes hit both valid and unmapped paths.
	initCoils := []bool{true, false, true, true, false, false, true, false, true, true}
	srv.SetCoils(0, initCoils...)
	for i, v := range initCoils {
		m.defaultTbl.coils[uint16(i)] = v
	}
	initDisc := []bool{false, true, true, false}
	srv.SetDiscreteInputs(0, initDisc...)
	for i, v := range initDisc {
		m.defaultTbl.discreteInputs[uint16(i)] = v
	}
	initHold := []uint16{0x1111, 0x2222, 0x3333, 0x4444}
	srv.SetHoldingRegisters(0, initHold...)
	for i, v := range initHold {
		m.defaultTbl.holdingRegs[uint16(i)] = v
	}
	initIn := []uint16{0xAAAA, 0xBBBB}
	srv.SetInputRegisters(0, initIn...)
	for i, v := range initIn {
		m.defaultTbl.inputRegs[uint16(i)] = v
	}

	srv.Start()
	return m
}

func (m *modbusStateMachine) closeAllConns() {
	for k, c := range m.conns {
		_ = c.Close()
		delete(m.conns, k)
	}
}

func (m *modbusStateMachine) teardown() {
	m.closeAllConns()
	m.srv.Close()
	_ = m.ln.Close()
}

func (m *modbusStateMachine) expectedRole(actor mbClientActor) string {
	if m.mode != mbModeMTLSOptional && m.mode != mbModeMTLSRequired {
		return ""
	}
	switch actor {
	case mbActorOperator:
		return "Operator"
	case mbActorViewer:
		return "Viewer"
	default:
		return ""
	}
}

func (m *modbusStateMachine) pickValidActor(rt *rapid.T) mbClientActor {
	switch m.mode {
	case mbModePlain, mbModeTLS:
		return mbActorAnonymous
	case mbModeMTLSOptional:
		return mbClientActor(rapid.IntRange(0, 3).Draw(rt, "actor"))
	default: // mbModeMTLSRequired
		return mbClientActor(rapid.IntRange(0, 2).Draw(rt, "actor"))
	}
}

func (m *modbusStateMachine) dialActor(rt *rapid.T, actor mbClientActor) net.Conn {
	raw, err := m.ln.DialContext(context.Background(), "tcp", m.srv.Addr)
	if err != nil {
		rt.Fatalf("DialContext: %v", err)
	}
	if m.mode == mbModePlain {
		return raw
	}
	cfg := &tls.Config{
		RootCAs:    m.pki.serverPool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
	}
	if m.mode == mbModeMTLSOptional || m.mode == mbModeMTLSRequired {
		switch actor {
		case mbActorOperator:
			cfg.Certificates = []tls.Certificate{m.pki.operatorCert}
		case mbActorViewer:
			cfg.Certificates = []tls.Certificate{m.pki.viewerCert}
		case mbActorNoRole:
			cfg.Certificates = []tls.Certificate{m.pki.noRoleCert}
		case mbActorAnonymous:
			// Present no client certificate (valid under VerifyClientCertIfGiven).
		}
	}
	tc := tls.Client(raw, cfg)
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		rt.Fatalf("TLS handshake for actor %d failed: %v", actor, err)
	}
	return tc
}

func (m *modbusStateMachine) acquireConn(rt *rapid.T, actor mbClientActor) (conn net.Conn, pooled bool) {
	if m.hookMode == mbHookDrop || m.hookMode == mbHookSendRaw || m.hookMode == mbHookCloseConn {
		return m.dialActor(rt, actor), false
	}
	if c, ok := m.conns[actor]; ok && c != nil {
		return c, true
	}
	c := m.dialActor(rt, actor)
	m.conns[actor] = c
	return c, true
}

func (m *modbusStateMachine) activeShadowTable(unitID uint8) *mbShadowTable {
	if tbl, ok := m.unitTbls[unitID]; ok {
		return tbl
	}
	return m.defaultTbl
}

func (m *modbusStateMachine) unitShadowForWrite(unitID uint8) *mbShadowTable {
	tbl, ok := m.unitTbls[unitID]
	if !ok {
		tbl = newMBShadowTable()
		m.unitTbls[unitID] = tbl
	}
	return tbl
}

func (m *modbusStateMachine) effectiveDeviceID() map[uint8]string {
	if m.deviceID != nil {
		return m.deviceID
	}
	return map[uint8]string{
		0x00: "testkit",
		0x01: "modbustest",
		0x02: "v1.0",
	}
}

func (m *modbusStateMachine) installActiveHook() {
	mode := m.hookMode
	delay := m.hookDelay
	if mode == mbHookNil {
		m.srv.SetOnRequest(nil)
		return
	}
	m.srv.SetOnRequest(func(ex *modbustest.Exchange) {
		ex.ProcessingDelay = delay
		switch mode {
		case mbHookDelayAndTxIDShift:
			ex.Response.Header.TransactionID = ex.Request.Header.TransactionID ^ 0x4000
		case mbHookRBACWriteGate:
			if isModbusWriteFunc(ex.Request.Function) && ex.ClientRole() != "Operator" {
				ex.ReplyException(modbustest.ExceptionIllegalFunction)
			}
		case mbHookDrop:
			ex.Drop()
		case mbHookReplyException:
			ex.ReplyException(modbustest.ExceptionServerDeviceBusy)
		case mbHookReplyPDU:
			ex.ReplyPDU(0x41, []byte{0xDE, 0xAD})
		case mbHookSendRaw:
			ex.SendRaw([]byte("MB-RAW!"))
		case mbHookCloseConn:
			ex.CloseConn = true
		}
	})
}

func (m *modbusStateMachine) MutateServerData(rt *rapid.T) {
	synctest.Wait()
	op := rapid.IntRange(0, 5).Draw(rt, "dataOp")
	useUnit := rapid.Bool().Draw(rt, "useUnit")
	unitID := rapid.SampledFrom([]uint8{1, 2, 3}).Draw(rt, "unitID")
	addr := rapid.SampledFrom([]uint16{0, 1, 2, 15, 100, 65532}).Draw(rt, "addr")

	switch op {
	case 0: // SetCoils
		n := rapid.IntRange(1, 4).Draw(rt, "n")
		vals := make([]bool, n)
		for i := range vals {
			vals[i] = rapid.Bool().Draw(rt, fmt.Sprintf("c_%d", i))
		}
		if useUnit {
			m.srv.Unit(unitID).SetCoils(addr, vals...)
			tbl := m.unitShadowForWrite(unitID)
			for i, v := range vals {
				tbl.coils[addr+uint16(i)] = v
			}
		} else {
			m.srv.SetCoils(addr, vals...)
			for i, v := range vals {
				m.defaultTbl.coils[addr+uint16(i)] = v
			}
		}

	case 1: // SetDiscreteInputs
		n := rapid.IntRange(1, 4).Draw(rt, "n")
		vals := make([]bool, n)
		for i := range vals {
			vals[i] = rapid.Bool().Draw(rt, fmt.Sprintf("d_%d", i))
		}
		if useUnit {
			m.srv.Unit(unitID).SetDiscreteInputs(addr, vals...)
			tbl := m.unitShadowForWrite(unitID)
			for i, v := range vals {
				tbl.discreteInputs[addr+uint16(i)] = v
			}
		} else {
			m.srv.SetDiscreteInputs(addr, vals...)
			for i, v := range vals {
				m.defaultTbl.discreteInputs[addr+uint16(i)] = v
			}
		}

	case 2: // SetHoldingRegisters
		n := rapid.IntRange(1, 4).Draw(rt, "n")
		vals := make([]uint16, n)
		for i := range vals {
			vals[i] = uint16(rapid.IntRange(0, 65535).Draw(rt, fmt.Sprintf("hr_%d", i)))
		}
		if useUnit {
			m.srv.Unit(unitID).SetHoldingRegisters(addr, vals...)
			tbl := m.unitShadowForWrite(unitID)
			for i, v := range vals {
				tbl.holdingRegs[addr+uint16(i)] = v
			}
		} else {
			m.srv.SetHoldingRegisters(addr, vals...)
			for i, v := range vals {
				m.defaultTbl.holdingRegs[addr+uint16(i)] = v
			}
		}

	case 3: // SetInputRegisters
		n := rapid.IntRange(1, 4).Draw(rt, "n")
		vals := make([]uint16, n)
		for i := range vals {
			vals[i] = uint16(rapid.IntRange(0, 65535).Draw(rt, fmt.Sprintf("ir_%d", i)))
		}
		if useUnit {
			m.srv.Unit(unitID).SetInputRegisters(addr, vals...)
			tbl := m.unitShadowForWrite(unitID)
			for i, v := range vals {
				tbl.inputRegs[addr+uint16(i)] = v
			}
		} else {
			m.srv.SetInputRegisters(addr, vals...)
			for i, v := range vals {
				m.defaultTbl.inputRegs[addr+uint16(i)] = v
			}
		}

	case 4: // Unit(u).Clear()
		m.srv.Unit(unitID).Clear()
		m.unitShadowForWrite(unitID).clear()

	default: // Server.ClearData()
		m.srv.ClearData()
		m.defaultTbl.clear()
		clear(m.unitTbls)
	}
}

func (m *modbusStateMachine) ConfigurePolicyAndDeviceID(rt *rapid.T) {
	synctest.Wait()
	strict := rapid.Bool().Draw(rt, "strict")
	m.srv.SetStrictAddressing(strict)
	m.strict = strict

	unitPolicy := rapid.IntRange(0, 3).Draw(rt, "unitPolicy")
	switch unitPolicy {
	case 0:
		m.srv.AllowAllUnits()
		m.allowedUnits = nil
	case 1:
		m.srv.SetAllowedUnits(1, 2)
		m.allowedUnits = map[uint8]bool{1: true, 2: true}
	case 2:
		m.srv.SetAllowedUnits(0, 1, 247)
		m.allowedUnits = map[uint8]bool{0: true, 1: true, 247: true}
	default:
		// Empty allowlist rejects every UnitID with 0x0B.
		m.srv.SetAllowedUnits()
		m.allowedUnits = map[uint8]bool{}
	}

	devChoice := rapid.IntRange(0, 2).Draw(rt, "devChoice")
	switch devChoice {
	case 0:
		m.srv.SetDeviceIdentification(nil)
		m.deviceID = nil
	case 1:
		objs := map[uint8]string{
			0x00: "Moxa",
			0x01: "ioThinx",
			0x02: "v2.4",
			0x03: "https://moxa.example",
		}
		m.srv.SetDeviceIdentification(objs)
		m.deviceID = maps.Clone(objs)
	default:
		// Size objects to fit inside single-object maxPDU while triggering multi-page MoreFollows=0xFF.
		objLen := min(m.maxPDU-12, 160)
		objs := map[uint8]string{
			0x00: "VendorX",
			0x01: "GatewayY",
			0x02: "v3.1",
			0x80: string(bytes.Repeat([]byte("X"), objLen)),
			0x81: string(bytes.Repeat([]byte("Y"), objLen)),
		}
		m.srv.SetDeviceIdentification(objs)
		m.deviceID = maps.Clone(objs)
	}
}

func (m *modbusStateMachine) ConfigureDelayAndHook(rt *rapid.T) {
	synctest.Wait()
	m.serverDelay = time.Duration(rapid.SampledFrom([]int{0, 2, 5}).Draw(rt, "srvDelayMs")) * time.Millisecond
	m.hookDelay = time.Duration(rapid.SampledFrom([]int{0, 3, 7}).Draw(rt, "hookDelayMs")) * time.Millisecond
	m.hookMode = mbHookMode(rapid.IntRange(0, 7).Draw(rt, "hookMode"))
	m.srv.SetDelay(m.serverDelay)
	m.installActiveHook()
}

func (m *modbusStateMachine) shadowEvaluate(unitID uint8, fn modbustest.FunctionCode, d []byte, mutate bool) (modbustest.ExceptionCode, []byte) {
	if m.allowedUnits != nil && !m.allowedUnits[unitID] {
		return modbustest.ExceptionGatewayTargetDeviceFailedToRespond, nil
	}
	if fn.IsException() {
		return modbustest.ExceptionIllegalFunction, nil
	}
	tbl := m.activeShadowTable(unitID)

	switch fn {
	case modbustest.FuncReadCoils, modbustest.FuncReadDiscreteInputs:
		if len(d) != 4 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		if qty < 1 || qty > modbustest.MaxReadCoils {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		src := tbl.coils
		if fn == modbustest.FuncReadDiscreteInputs {
			src = tbl.discreteInputs
		}
		if !mbRangeDefined(src, addr, qty, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		vals := make([]bool, qty)
		for i := range qty {
			vals[i] = src[addr+i]
		}
		packed := modbustest.PackCoils(vals)
		return modbustest.ExceptionNone, append([]byte{uint8(len(packed))}, packed...)

	case modbustest.FuncReadHoldingRegisters, modbustest.FuncReadInputRegisters:
		if len(d) != 4 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		if qty < 1 || qty > modbustest.MaxReadRegisters {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		src := tbl.holdingRegs
		if fn == modbustest.FuncReadInputRegisters {
			src = tbl.inputRegs
		}
		if !mbRangeDefined(src, addr, qty, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		vals := make([]uint16, qty)
		for i := range qty {
			vals[i] = src[addr+i]
		}
		packed := modbustest.PackRegisters(vals)
		return modbustest.ExceptionNone, append([]byte{uint8(len(packed))}, packed...)

	case modbustest.FuncWriteSingleCoil:
		if len(d) != 4 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		val := binary.BigEndian.Uint16(d[2:4])
		if val != modbustest.CoilOff && val != modbustest.CoilOn {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		if !mbRangeDefined(tbl.coils, addr, 1, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		if mutate {
			tbl.coils[addr] = (val == modbustest.CoilOn)
		}
		return modbustest.ExceptionNone, bytes.Clone(d)

	case modbustest.FuncWriteSingleRegister:
		if len(d) != 4 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		val := binary.BigEndian.Uint16(d[2:4])
		if !mbRangeDefined(tbl.holdingRegs, addr, 1, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		if mutate {
			tbl.holdingRegs[addr] = val
		}
		return modbustest.ExceptionNone, bytes.Clone(d)

	case modbustest.FuncWriteMultipleCoils:
		if len(d) < 5 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		bc := int(d[4])
		if qty < 1 || qty > modbustest.MaxWriteCoils || bc != int((qty+7)/8) || len(d) != 5+bc {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		if !mbRangeDefined(tbl.coils, addr, qty, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		if mutate {
			vals := modbustest.UnpackCoils(d[5:], int(qty))
			for i, v := range vals {
				tbl.coils[addr+uint16(i)] = v
			}
		}
		return modbustest.ExceptionNone, bytes.Clone(d[0:4])

	case modbustest.FuncWriteMultipleRegisters:
		if len(d) < 5 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		bc := int(d[4])
		if qty < 1 || qty > modbustest.MaxWriteRegisters || bc != int(qty)*2 || len(d) != 5+bc {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		if !mbRangeDefined(tbl.holdingRegs, addr, qty, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		if mutate {
			regs, _ := modbustest.UnpackRegisters(d[5:])
			for i, v := range regs {
				tbl.holdingRegs[addr+uint16(i)] = v
			}
		}
		return modbustest.ExceptionNone, bytes.Clone(d[0:4])

	case modbustest.FuncMaskWriteRegister:
		if len(d) != 6 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		andM := binary.BigEndian.Uint16(d[2:4])
		orM := binary.BigEndian.Uint16(d[4:6])
		if !mbRangeDefined(tbl.holdingRegs, addr, 1, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		if mutate {
			cur := tbl.holdingRegs[addr]
			tbl.holdingRegs[addr] = (cur & andM) | (orM &^ andM)
		}
		return modbustest.ExceptionNone, bytes.Clone(d)

	case modbustest.FuncReadWriteMultipleRegisters:
		if len(d) < 9 {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		rAddr := binary.BigEndian.Uint16(d[0:2])
		rQty := binary.BigEndian.Uint16(d[2:4])
		wAddr := binary.BigEndian.Uint16(d[4:6])
		wQty := binary.BigEndian.Uint16(d[6:8])
		wBytes := int(d[8])
		if rQty < 1 || rQty > modbustest.MaxReadRegisters ||
			wQty < 1 || wQty > modbustest.MaxReadWriteWriteRegisters ||
			wBytes != int(wQty)*2 || len(d) != 9+wBytes {
			return modbustest.ExceptionIllegalDataValue, nil
		}
		if !mbRangeDefined(tbl.holdingRegs, rAddr, rQty, m.strict) ||
			!mbRangeDefined(tbl.holdingRegs, wAddr, wQty, m.strict) {
			return modbustest.ExceptionIllegalDataAddress, nil
		}
		wRegs, _ := modbustest.UnpackRegisters(d[9:])
		if mutate {
			for i, v := range wRegs {
				tbl.holdingRegs[wAddr+uint16(i)] = v
			}
		}
		out := make([]uint16, rQty)
		for i := range rQty {
			a := rAddr + i
			if !mutate && a >= wAddr && uint32(a) < uint32(wAddr)+uint32(wQty) {
				out[i] = wRegs[a-wAddr]
			} else {
				out[i] = tbl.holdingRegs[a]
			}
		}
		packed := modbustest.PackRegisters(out)
		return modbustest.ExceptionNone, append([]byte{uint8(len(packed))}, packed...)

	default:
		return modbustest.ExceptionIllegalFunction, nil
	}
}

func (m *modbusStateMachine) ExecuteTransaction(rt *rapid.T) {
	actor := m.pickValidActor(rt)
	role := m.expectedRole(actor)
	unitID := rapid.SampledFrom(rapidModbusUnits).Draw(rt, "unitID")
	addr := rapid.SampledFrom(rapidModbusAddrs).Draw(rt, "addr")
	kind := rapid.IntRange(0, 10).Draw(rt, "fcKind")

	var fn modbustest.FunctionCode
	var data []byte

	switch kind {
	case 0: // ReadCoils (valid or invalid qty)
		fn = modbustest.FuncReadCoils
		qty := rapid.SampledFrom([]uint16{0, 1, 3, 10, 2001}).Draw(rt, "qty")
		if 1+int((qty+7)/8) > m.maxPDU-1 && qty <= modbustest.MaxReadCoils {
			qty = 10
		}
		data = putU16Pair(addr, qty)
	case 1: // ReadDiscreteInputs
		fn = modbustest.FuncReadDiscreteInputs
		qty := rapid.SampledFrom([]uint16{0, 1, 4, 2001}).Draw(rt, "qty")
		data = putU16Pair(addr, qty)
	case 2: // ReadHoldingRegisters
		fn = modbustest.FuncReadHoldingRegisters
		maxRegFit := uint16((m.maxPDU - 2) / 2)
		qty := rapid.SampledFrom([]uint16{0, 1, 2, 4, 126}).Draw(rt, "qty")
		if qty <= modbustest.MaxReadRegisters && qty > maxRegFit {
			qty = maxRegFit
		}
		data = putU16Pair(addr, qty)
	case 3: // ReadInputRegisters
		fn = modbustest.FuncReadInputRegisters
		qty := rapid.SampledFrom([]uint16{1, 2, 126}).Draw(rt, "qty")
		data = putU16Pair(addr, qty)
	case 4: // WriteSingleCoil (valid or invalid wire value)
		fn = modbustest.FuncWriteSingleCoil
		val := rapid.SampledFrom([]uint16{modbustest.CoilOff, modbustest.CoilOn, 0x0001}).Draw(rt, "coilVal")
		data = putU16Pair(addr, val)
	case 5: // WriteSingleRegister
		fn = modbustest.FuncWriteSingleRegister
		val := uint16(rapid.IntRange(0, 65535).Draw(rt, "regVal"))
		data = putU16Pair(addr, val)
	case 6: // WriteMultipleCoils
		fn = modbustest.FuncWriteMultipleCoils
		qty := uint16(rapid.IntRange(1, 12).Draw(rt, "qty"))
		vals := make([]bool, qty)
		for i := range vals {
			vals[i] = rapid.Bool().Draw(rt, fmt.Sprintf("wc_%d", i))
		}
		packed := modbustest.PackCoils(vals)
		badBC := rapid.Bool().Draw(rt, "badBC")
		bc := byte(len(packed))
		if badBC {
			bc++
		}
		data = append(putU16Pair(addr, qty), bc)
		data = append(data, packed...)
	case 7: // WriteMultipleRegisters
		fn = modbustest.FuncWriteMultipleRegisters
		qty := uint16(rapid.IntRange(1, 4).Draw(rt, "qty"))
		regs := make([]uint16, qty)
		for i := range regs {
			regs[i] = uint16(rapid.IntRange(0, 65535).Draw(rt, fmt.Sprintf("wr_%d", i)))
		}
		data = append(putU16Pair(addr, qty), byte(qty*2))
		data = append(data, modbustest.PackRegisters(regs)...)
	case 8: // MaskWriteRegister
		fn = modbustest.FuncMaskWriteRegister
		data = make([]byte, 6)
		binary.BigEndian.PutUint16(data[0:2], addr)
		binary.BigEndian.PutUint16(data[2:4], uint16(rapid.IntRange(0, 65535).Draw(rt, "andM")))
		binary.BigEndian.PutUint16(data[4:6], uint16(rapid.IntRange(0, 65535).Draw(rt, "orM")))
	case 9: // ReadWriteMultipleRegisters
		fn = modbustest.FuncReadWriteMultipleRegisters
		wAddr := addr
		if addr < 65534 && rapid.Bool().Draw(rt, "overlapShift") {
			wAddr = addr + 1
		}
		wRegs := []uint16{
			uint16(rapid.IntRange(0, 65535).Draw(rt, "rw0")),
			uint16(rapid.IntRange(0, 65535).Draw(rt, "rw1")),
		}
		data = make([]byte, 9+4)
		binary.BigEndian.PutUint16(data[0:2], addr)
		binary.BigEndian.PutUint16(data[2:4], 2)
		binary.BigEndian.PutUint16(data[4:6], wAddr)
		binary.BigEndian.PutUint16(data[6:8], 2)
		data[8] = 4
		copy(data[9:], modbustest.PackRegisters(wRegs))
	default: // Unknown or ExceptionBit-set function code
		fn = rapid.SampledFrom([]modbustest.FunctionCode{0x42, modbustest.FuncReadHoldingRegisters | modbustest.ExceptionBit}).Draw(rt, "badFn")
		data = []byte{0x00, 0x00}
	}

	m.nextTx++
	txID := m.nextTx
	wire := makeModbusReqWire(txID, unitID, fn, data)

	conn, pooled := m.acquireConn(rt, actor)
	if !pooled {
		defer conn.Close()
	}

	t0 := time.Now()
	m.expectedReqCount++
	seq := m.expectedReqCount
	m.expectedValidSeq = append(m.expectedValidSeq, seq)
	m.lastValidSeq = seq

	if _, err := conn.Write(wire); err != nil {
		rt.Fatalf("Write request: %v", err)
	}

	if m.hookMode == mbHookDrop {
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var b [1]byte
		n, rerr := conn.Read(b[:])
		_ = conn.SetReadDeadline(time.Time{})
		if n != 0 || !errors.Is(rerr, os.ErrDeadlineExceeded) {
			rt.Fatalf("Drop hook expected read timeout, got (%d, %v)", n, rerr)
		}
		return
	}

	wantDelay := m.serverDelay
	if m.hookMode != mbHookNil {
		wantDelay += m.hookDelay
	}

	if m.hookMode == mbHookSendRaw {
		buf := make([]byte, 7)
		if _, err := io.ReadFull(conn, buf); err != nil {
			rt.Fatalf("Read SendRaw: %v", err)
		}
		if string(buf) != "MB-RAW!" {
			rt.Fatalf("SendRaw = %q, want MB-RAW!", buf)
		}
		if got := time.Since(t0); got != wantDelay {
			rt.Fatalf("SendRaw virtual elapsed = %v, want %v", got, wantDelay)
		}
		return
	}

	resp, _, err := modbustest.ReadFrame(conn, m.maxPDU)
	if err != nil {
		rt.Fatalf("ReadFrame reply: %v", err)
	}
	if got := time.Since(t0); got != wantDelay {
		rt.Fatalf("virtual elapsed = %v, want %v", got, wantDelay)
	}

	if m.hookMode == mbHookCloseConn {
		var one [1]byte
		if n, rerr := conn.Read(one[:]); n != 0 || !errors.Is(rerr, io.EOF) {
			rt.Fatalf("CloseConn expected immediate EOF after reply, got (%d, %v)", n, rerr)
		}
	}

	wantTxID := txID
	if m.hookMode == mbHookDelayAndTxIDShift {
		wantTxID = txID ^ 0x4000
	}
	if resp.Header.TransactionID != wantTxID || resp.Header.UnitID != unitID {
		rt.Fatalf("reply header = %+v, want txID=%d unitID=%d", resp.Header, wantTxID, unitID)
	}

	switch m.hookMode {
	case mbHookReplyException:
		if !resp.IsException() || resp.Function != (fn.Base()|modbustest.ExceptionBit) || resp.Exception() != modbustest.ExceptionServerDeviceBusy {
			rt.Fatalf("hook ReplyException mismatch: %+v", resp)
		}
		return
	case mbHookReplyPDU:
		if resp.Function != 0x41 || !bytes.Equal(resp.Data, []byte{0xDE, 0xAD}) {
			rt.Fatalf("hook ReplyPDU mismatch: %+v", resp)
		}
		return
	case mbHookRBACWriteGate:
		if isModbusWriteFunc(fn) && role != "Operator" {
			if !resp.IsException() || resp.Exception() != modbustest.ExceptionIllegalFunction {
				rt.Fatalf("RBAC write gate for role %q got %+v, want IllegalFunction(0x01)", role, resp)
			}
			return
		}
	}

	// Default execution (including mbHookNil, mbHookDelayAndTxIDShift, mbHookCloseConn, or Operator under mbHookRBACWriteGate)
	wantExc, wantData := m.shadowEvaluate(unitID, fn, data, true)
	if wantExc != modbustest.ExceptionNone {
		if !resp.IsException() || resp.Function != (fn.Base()|modbustest.ExceptionBit) || resp.Exception() != wantExc {
			rt.Fatalf("exception mismatch on %v: got (%v, %v), want %v", fn, resp.Function, resp.Exception(), wantExc)
		}
		return
	}
	if resp.IsException() || resp.Function != fn || !bytes.Equal(resp.Data, wantData) {
		rt.Fatalf("data mismatch on %v:\ngot =(%v, %x)\nwant=(%v, %x)", fn, resp.Function, resp.Data, fn, wantData)
	}
}

func (m *modbusStateMachine) ExecuteDeviceIdentificationWalk(rt *rapid.T) {
	if m.hookMode == mbHookDrop || m.hookMode == mbHookSendRaw || m.hookMode == mbHookReplyPDU || m.hookMode == mbHookReplyException {
		return
	}
	actor := m.pickValidActor(rt)
	unitID := rapid.SampledFrom([]uint8{1, 2}).Draw(rt, "unitID")
	readCode := rapid.SampledFrom([]uint8{
		modbustest.ReadDevIDBasic,
		modbustest.ReadDevIDRegular,
		modbustest.ReadDevIDExtended,
		modbustest.ReadDevIDSpecific,
	}).Draw(rt, "readCode")

	conn, pooled := m.acquireConn(rt, actor)
	if !pooled {
		defer func() {
			if conn != nil {
				_ = conn.Close()
			}
		}()
	}

	sendMEI := func(objID uint8) modbustest.Frame {
		if conn == nil {
			conn = m.dialActor(rt, actor)
		}
		m.nextTx++
		wire := makeModbusReqWire(m.nextTx, unitID, modbustest.FuncEncapsulatedInterface, []byte{
			modbustest.MEIReadDeviceID,
			readCode,
			objID,
		})
		m.expectedReqCount++
		m.expectedValidSeq = append(m.expectedValidSeq, m.expectedReqCount)
		m.lastValidSeq = m.expectedReqCount
		if _, err := conn.Write(wire); err != nil {
			rt.Fatal(err)
		}
		resp, _, err := modbustest.ReadFrame(conn, m.maxPDU)
		if err != nil {
			rt.Fatal(err)
		}
		if m.hookMode == mbHookCloseConn {
			_ = conn.Close()
			conn = nil
		}
		return resp
	}

	if m.allowedUnits != nil && !m.allowedUnits[unitID] {
		resp := sendMEI(0x00)
		if resp.Exception() != modbustest.ExceptionGatewayTargetDeviceFailedToRespond {
			rt.Fatalf("unlisted unit MEI got %+v, want 0x0B", resp)
		}
		return
	}

	devMap := m.effectiveDeviceID()
	if readCode == modbustest.ReadDevIDSpecific {
		targetID := rapid.SampledFrom([]uint8{0x00, 0x01, 0x03, 0x80, 0xFE}).Draw(rt, "specObjID")
		resp := sendMEI(targetID)
		wantVal, exists := devMap[targetID]
		if !exists {
			if resp.Exception() != modbustest.ExceptionIllegalDataAddress {
				rt.Fatalf("missing specific DeviceID 0x%02X got %+v, want 0x02", targetID, resp)
			}
			return
		}
		if resp.IsException() || len(resp.Data) != 8+len(wantVal) || string(resp.Data[8:]) != wantVal {
			rt.Fatalf("specific DeviceID 0x%02X mismatch: %+v", targetID, resp)
		}
		return
	}

	var maxID uint8 = 0xFF
	switch readCode {
	case modbustest.ReadDevIDBasic:
		maxID = 0x02
	case modbustest.ReadDevIDRegular:
		maxID = 0x7F
	}
	wantObjs := make(map[uint8]string)
	for k, v := range devMap {
		if k <= maxID {
			wantObjs[k] = v
		}
	}

	gotObjs := make(map[uint8]string)
	nextID := uint8(0x00)
	for pages := range 16 {
		resp := sendMEI(nextID)
		if resp.IsException() {
			rt.Fatalf("unexpected MEI exception on page %d: %v", pages, resp.Exception())
		}
		d := resp.Data
		if len(d) < 6 || d[0] != modbustest.MEIReadDeviceID || d[1] != readCode {
			rt.Fatalf("malformed MEI header: %x", d)
		}
		more := d[3]
		next := d[4]
		num := int(d[5])
		off := 6
		for range num {
			oid := d[off]
			olen := int(d[off+1])
			gotObjs[oid] = string(d[off+2 : off+2+olen])
			off += 2 + olen
		}
		if off != len(d) {
			rt.Fatalf("trailing MEI bytes: off=%d len=%d", off, len(d))
		}
		if more == 0x00 {
			break
		}
		nextID = next
	}
	if !maps.Equal(gotObjs, wantObjs) {
		rt.Fatalf("paginated DeviceID(%d) = %v, want %v", readCode, gotObjs, wantObjs)
	}
}

func (m *modbusStateMachine) ConcurrentOutOfOrderHookBurst(rt *rapid.T) {
	synctest.Wait()
	prevMode := m.hookMode
	prevDelay := m.hookDelay
	defer func() {
		m.hookMode = prevMode
		m.hookDelay = prevDelay
		m.installActiveHook()
	}()

	actor := m.pickValidActor(rt)
	const n = 3
	baseSeq := m.expectedReqCount + 1
	entered := make([]chan struct{}, n)
	release := make(chan struct{})
	for i := range n {
		entered[i] = make(chan struct{})
	}
	stagger := []time.Duration{18 * time.Millisecond, 6 * time.Millisecond, 0}

	m.srv.SetOnRequest(func(ex *modbustest.Exchange) {
		idx := ex.Seq - baseSeq
		if idx >= 0 && idx < n {
			close(entered[idx])
			<-release
			time.Sleep(stagger[idx])
		}
	})

	// WaitForRequest for the earliest Seq while Seq+2 and Seq+1 commit ahead of it.
	waitCh := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		rec, err := m.srv.WaitForRequest(ctx, func(r modbustest.RecordedRequest) bool {
			return r.Seq == baseSeq
		})
		if err != nil {
			waitCh <- err
			return
		}
		if rec.Seq != baseSeq {
			waitCh <- fmt.Errorf("got Seq=%d, want %d", rec.Seq, baseSeq)
			return
		}
		waitCh <- nil
	}()

	var wg sync.WaitGroup
	errCh := make(chan error, n)
	for i := range n {
		c := m.dialActor(rt, actor)
		m.nextTx++
		reqWire := makeModbusReqWire(m.nextTx, 1, modbustest.FuncReadInputRegisters, putU16Pair(0, 1))
		m.expectedReqCount++
		m.expectedValidSeq = append(m.expectedValidSeq, m.expectedReqCount)
		m.lastValidSeq = m.expectedReqCount

		wg.Add(1)
		go func(c net.Conn, req []byte) {
			defer wg.Done()
			defer c.Close()
			if _, err := c.Write(req); err != nil {
				errCh <- err
				return
			}
			_, _, err := modbustest.ReadFrame(c, m.maxPDU)
			errCh <- err
		}(c, reqWire)
		<-entered[i]
	}

	close(release)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			rt.Fatalf("concurrent burst client failed: %v", err)
		}
	}
	if err := <-waitCh; err != nil {
		rt.Fatalf("WaitForRequest(baseSeq=%d) failed under out-of-order commits: %v", baseSeq, err)
	}
}

func (m *modbusStateMachine) InjectFramingOrTLSFault(rt *rapid.T) {
	faultKind := rapid.IntRange(0, 4).Draw(rt, "faultKind")

	if faultKind == 4 && m.mode == mbModeMTLSRequired {
		// Untrusted client cert must fail TLS handshake without incrementing RequestCount.
		raw, err := m.ln.DialContext(context.Background(), "tcp", m.srv.Addr)
		if err != nil {
			rt.Fatal(err)
		}
		tc := tls.Client(raw, &tls.Config{
			RootCAs:      m.pki.serverPool,
			Certificates: []tls.Certificate{m.pki.untrustedCert},
			ServerName:   "localhost",
			MinVersion:   tls.VersionTLS13,
		})
		_ = tc.Handshake()
		var b [1]byte
		_, rerr := tc.Read(b[:])
		_ = tc.Close()
		if rerr == nil {
			rt.Fatal("expected mTLS rejection for untrusted client certificate")
		}
		synctest.Wait()
		return
	}

	actor := m.pickValidActor(rt)
	c := m.dialActor(rt, actor)
	defer c.Close()

	switch faultKind {
	case 0: // Clean idle EOF at frame boundary -> must NOT increment RequestCount
		_ = c.Close()
		synctest.Wait()
		return
	case 1: // Truncated 4-byte partial MBAP header -> increments RequestCount, no RecordedRequest
		_, _ = c.Write([]byte{0x00, 0x01, 0x00, 0x00})
		_ = c.Close()
		m.expectedReqCount++
	case 2: // Invalid non-zero ProtocolID = 0x0001
		_, _ = c.Write([]byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x01, 0x03})
		m.expectedReqCount++
	default: // Oversized PDU > m.maxPDU
		overLen := uint16(1 + m.maxPDU + 1) // UnitID (1) + (maxPDU + 1)
		var hdr [7]byte
		binary.BigEndian.PutUint16(hdr[0:2], 99)
		binary.BigEndian.PutUint16(hdr[4:6], overLen)
		hdr[6] = 1
		_, _ = c.Write(hdr[:])
		m.expectedReqCount++
	}
	var one [1]byte
	_, _ = c.Read(one[:])
	synctest.Wait()
}

func (m *modbusStateMachine) ResetRequests(rt *rapid.T) {
	synctest.Wait()
	m.srv.ResetRequests()
	m.expectedValidSeq = nil
	m.lastValidSeq = 0
}

func (m *modbusStateMachine) Check(rt *rapid.T) {
	synctest.Wait()
	if got := m.srv.RequestCount(); got != m.expectedReqCount {
		rt.Fatalf("RequestCount() = %d, want %d", got, m.expectedReqCount)
	}
	reqs := m.srv.Requests()
	if len(reqs) != len(m.expectedValidSeq) || (len(m.expectedValidSeq) == 0 && reqs != nil) {
		rt.Fatalf("Requests() len = %d (nil=%v), want %d", len(reqs), reqs == nil, len(m.expectedValidSeq))
	}
	for i, r := range reqs {
		if r.Seq != m.expectedValidSeq[i] {
			rt.Fatalf("Requests()[%d].Seq = %d, want %d", i, r.Seq, m.expectedValidSeq[i])
		}
		if i > 0 && r.ReceivedAt.Before(reqs[i-1].ReceivedAt) {
			rt.Fatalf("Requests() arrival timestamp went backwards at %d", i)
		}
	}
	if m.lastValidSeq > 0 {
		target := m.lastValidSeq
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		defer cancel()
		rec, err := m.srv.WaitForRequest(ctx, func(r modbustest.RecordedRequest) bool {
			return r.Seq == target
		})
		if err != nil || rec.Seq != target {
			rt.Fatalf("WaitForRequest(Seq=%d) = (%+v, %v)", target, rec, err)
		}
	}

	// Spot-check default table and any isolated unit tables against shadow state.
	for _, a := range []uint16{0, 1, 2, 15, 100, 65532} {
		if got := m.srv.HoldingRegisters(a, 1)[0]; got != m.defaultTbl.holdingRegs[a] {
			rt.Fatalf("default HoldingRegister[%d] = %#x, want %#x", a, got, m.defaultTbl.holdingRegs[a])
		}
		if got := m.srv.Coils(a, 1)[0]; got != m.defaultTbl.coils[a] {
			rt.Fatalf("default Coil[%d] = %v, want %v", a, got, m.defaultTbl.coils[a])
		}
		for uid, utbl := range m.unitTbls {
			if got := m.srv.Unit(uid).HoldingRegisters(a, 1)[0]; got != utbl.holdingRegs[a] {
				rt.Fatalf("unit %d HoldingRegister[%d] = %#x, want %#x", uid, a, got, utbl.holdingRegs[a])
			}
			if got := m.srv.Unit(uid).Coils(a, 1)[0]; got != utbl.coils[a] {
				rt.Fatalf("unit %d Coil[%d] = %v, want %v", uid, a, got, utbl.coils[a])
			}
		}
	}
}

func runModbusStateMachineProp(rt *rapid.T) {
	rapid.SyncTest(rt, func(rt *rapid.T) {
		m := newModbusStateMachine(rt)
		defer m.teardown()
		rt.Repeat(rapid.StateMachineActions(m))
	})
}

func TestRapidModbusStateMachine(t *testing.T) {
	rapid.Check(t, runModbusStateMachineProp)
}

func FuzzRapidModbusStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runModbusStateMachineProp))
}
