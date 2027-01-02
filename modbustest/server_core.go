package modbustest

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/amikai/antlion/internal/tlstest"
)

// MaxDeviceIDObjectLen is the maximum single object value length (244 bytes)
// that fits inside a standard 253-byte Modbus Read Device Identification PDU
// (1-byte FunctionCode + 6-byte MEI header + 1-byte ObjectID + 1-byte ObjectLen).
const MaxDeviceIDObjectLen = MaxPDULength - 9

type exchangeAction uint8

const (
	actionDefault exchangeAction = iota
	actionDrop
	actionCustomPDU
	actionRaw
)

// Exchange represents an in-flight Modbus TCP transaction passed to
// [Server.SetOnRequest].
//
// Response holds the pre-computed default reply frame when OnRequest is entered.
// Calling [Exchange.Drop], [Exchange.ReplyException], [Exchange.ReplyPDU], or
// [Exchange.SendRaw] (or directly modifying Response.Function or Response.Data;
// Response.Data is compared by value with [bytes.Equal], so rewriting it to
// identical bytes does not suppress writes) overrides default handling and
// suppresses any register/coil write that the request would otherwise perform;
// among those four methods, the last call wins. Adjusting Delay, CloseConn, or
// Response.Header (for example, to inject a mismatched TransactionID) while
// keeping default handling still commits register writes atomically. The server
// sends Response.Header.TransactionID, ProtocolID, and UnitID as set, but
// always computes Length from Response.Data; use [Exchange.SendRaw] to send a
// wrong Length.
type Exchange struct {
	Seq        int                  // 1-based monotonic request sequence
	RemoteAddr netip.AddrPort       // unmapped client address and port
	TLS        *tls.ConnectionState // deep-copied TLS state, or nil on plaintext TCP
	Request    Frame                // decoded request frame
	RequestRaw []byte               // raw received wire bytes (MBAP header + PDU)
	Response   Frame                // reply frame to send unless overridden

	// Delay controls the close-aware wait before sending the reply. It is
	// pre-populated from [Server.SetDelay] (clamped to >= 0) before the hook
	// runs; the hook may overwrite, clear to 0, or adjust it (for example,
	// ex.Delay += d). Negative values clamp to 0. Ignored when Dropped.
	Delay time.Duration

	// CloseConn instructs the server to close the client TCP connection after
	// sending (or dropping) this transaction's reply.
	CloseConn bool

	action          exchangeAction
	rawResp         []byte
	defaultHeader   MBAPHeader
	defaultFunction FunctionCode
	defaultData     []byte
}

func verifiedClientRole(st *tls.ConnectionState) string {
	if st == nil || len(st.VerifiedChains) == 0 || len(st.VerifiedChains[0]) == 0 || st.VerifiedChains[0][0] == nil {
		return ""
	}
	role, _ := CertRole(st.VerifiedChains[0][0])
	return role
}

// ClientRole returns the Modbus/TCP Security Role OID string from the verified
// peer leaf certificate, or "" if the connection is plaintext, the client
// certificate was not verified (empty VerifiedChains), or the certificate
// carries no valid [RoleOID] extension.
func (e *Exchange) ClientRole() string {
	if e == nil {
		return ""
	}
	return verifiedClientRole(e.TLS)
}

// Drop suppresses the response frame and skips any register/coil mutation.
// The last call among Drop, [Exchange.ReplyException], [Exchange.ReplyPDU],
// and [Exchange.SendRaw] wins.
func (e *Exchange) Drop() {
	e.action = actionDrop
	e.rawResp = nil
}

// ReplyException overrides the response with a 2-byte Modbus exception PDU
// (Request.Function | [ExceptionBit], code) and skips any register/coil mutation.
// Subsequent direct edits to Response.Function or Response.Data are preserved
// while keeping writes suppressed. The last call among [Exchange.Drop],
// ReplyException, [Exchange.ReplyPDU], and [Exchange.SendRaw] wins.
func (e *Exchange) ReplyException(code ExceptionCode) {
	e.action = actionCustomPDU
	e.rawResp = nil
	protoID := e.Response.Header.ProtocolID
	e.Response = makeExceptionFrame(e.Response.Header, e.Request.Function, code)
	e.Response.Header.ProtocolID = protoID
}

// ReplyPDU overrides the response PDU function code and data payload and skips
// any register/coil mutation. The last call among [Exchange.Drop],
// [Exchange.ReplyException], ReplyPDU, and [Exchange.SendRaw] wins. If
// len(data) exceeds the uint16 MBAP framing limit (65533 bytes), encoding fails
// with [ErrFrameTooLarge], [Exchange.Delay] is skipped, no reply is written,
// the TCP connection is closed, and [RecordedRequest] records Dropped: true
// with a zero Response.
func (e *Exchange) ReplyPDU(fn FunctionCode, data []byte) {
	e.action = actionCustomPDU
	e.rawResp = nil
	e.Response.Function = fn
	e.Response.Data = bytes.Clone(data)
	if len(data) <= 65533 {
		e.Response.Header.Length = uint16(2 + len(data))
	}
}

// SendRaw overrides the response with arbitrary raw wire bytes (allowing
// malformed MBAP headers, short frames, or multiple pipelined frames) and skips
// any register/coil mutation. Calling SendRaw(nil) or SendRaw([]byte{}) writes
// 0 bytes, leaves the connection open unless [Exchange.CloseConn] is set, and
// records [RecordedRequest.Dropped] == false with a zero Response. Multi-frame
// payloads or bytes that fail [ParseFrame] likewise record a zero
// [RecordedRequest.Response]. The last call among [Exchange.Drop],
// [Exchange.ReplyException], [Exchange.ReplyPDU], and SendRaw wins.
func (e *Exchange) SendRaw(b []byte) {
	e.action = actionRaw
	e.rawResp = bytes.Clone(b)
}

// RecordedRequest captures a valid MBAP request handled by [Server]. Malformed
// frames increment [Server.RequestCount] without producing a RecordedRequest.
type RecordedRequest struct {
	Seq        int                  // 1-based monotonic sequence matching [Exchange.Seq]
	ReceivedAt time.Time            // UTC arrival time recorded by the server
	RemoteAddr netip.AddrPort       // unmapped client address and port
	TLS        *tls.ConnectionState // deep-copied TLS state, or nil on plaintext TCP
	Request    Frame                // decoded request frame (deep-copied Data)
	Raw        []byte               // full received wire bytes (MBAP header + PDU)
	Response   Frame                // final response frame (zero if Dropped, multi-frame SendRaw, or unparseable SendRaw)
	Exception  ExceptionCode        // non-zero if the response is a Modbus exception PDU
	Dropped    bool                 // true if [Exchange.Drop] or an encoding error suppressed the reply
}

// ClientRole returns the Modbus/TCP Security Role OID string from the verified
// peer leaf certificate, or "" if the connection is plaintext, the client
// certificate was not verified (empty VerifiedChains), or the certificate
// carries no valid [RoleOID] extension.
func (r RecordedRequest) ClientRole() string {
	return verifiedClientRole(r.TLS)
}

func cloneRecordedRequest(r RecordedRequest) RecordedRequest {
	r.TLS = tlstest.CloneConnectionState(r.TLS)
	r.Request = cloneFrame(r.Request)
	r.Raw = bytes.Clone(r.Raw)
	r.Response = cloneFrame(r.Response)
	return r
}

type modbusOrigRequest struct {
	seq        int
	receivedAt time.Time
	remoteAddr netip.AddrPort
	tls        *tls.ConnectionState
	request    Frame
	raw        []byte
}

type dataTable struct {
	coils          map[uint16]bool
	discreteInputs map[uint16]bool
	holdingRegs    map[uint16]uint16
	inputRegs      map[uint16]uint16
}

func (d *dataTable) clear() {
	d.coils = nil
	d.discreteInputs = nil
	d.holdingRegs = nil
	d.inputRegs = nil
}

func (d *dataTable) setCoils(addr uint16, vals []bool) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetCoils range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	if d.coils == nil {
		d.coils = make(map[uint16]bool, len(vals))
	}
	for i, v := range vals {
		d.coils[addr+uint16(i)] = v
	}
}

func (d *dataTable) getCoils(addr, qty uint16) []bool {
	if qty == 0 {
		return nil
	}
	if uint32(addr)+uint32(qty) > 65536 {
		panic(fmt.Sprintf("modbustest: Coils range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(qty)))
	}
	out := make([]bool, qty)
	for i := range qty {
		out[i] = d.coils[addr+i]
	}
	return out
}

func (d *dataTable) setDiscreteInputs(addr uint16, vals []bool) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetDiscreteInputs range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	if d.discreteInputs == nil {
		d.discreteInputs = make(map[uint16]bool, len(vals))
	}
	for i, v := range vals {
		d.discreteInputs[addr+uint16(i)] = v
	}
}

func (d *dataTable) getDiscreteInputs(addr, qty uint16) []bool {
	if qty == 0 {
		return nil
	}
	if uint32(addr)+uint32(qty) > 65536 {
		panic(fmt.Sprintf("modbustest: DiscreteInputs range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(qty)))
	}
	out := make([]bool, qty)
	for i := range qty {
		out[i] = d.discreteInputs[addr+i]
	}
	return out
}

func (d *dataTable) setHoldingRegisters(addr uint16, vals []uint16) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetHoldingRegisters range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	if d.holdingRegs == nil {
		d.holdingRegs = make(map[uint16]uint16, len(vals))
	}
	for i, v := range vals {
		d.holdingRegs[addr+uint16(i)] = v
	}
}

func (d *dataTable) getHoldingRegisters(addr, qty uint16) []uint16 {
	if qty == 0 {
		return nil
	}
	if uint32(addr)+uint32(qty) > 65536 {
		panic(fmt.Sprintf("modbustest: HoldingRegisters range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(qty)))
	}
	out := make([]uint16, qty)
	for i := range qty {
		out[i] = d.holdingRegs[addr+i]
	}
	return out
}

func (d *dataTable) setInputRegisters(addr uint16, vals []uint16) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetInputRegisters range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	if d.inputRegs == nil {
		d.inputRegs = make(map[uint16]uint16, len(vals))
	}
	for i, v := range vals {
		d.inputRegs[addr+uint16(i)] = v
	}
}

func (d *dataTable) getInputRegisters(addr, qty uint16) []uint16 {
	if qty == 0 {
		return nil
	}
	if uint32(addr)+uint32(qty) > 65536 {
		panic(fmt.Sprintf("modbustest: InputRegisters range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(qty)))
	}
	out := make([]uint16, qty)
	for i := range qty {
		out[i] = d.inputRegs[addr+i]
	}
	return out
}

func checkBoolRange(m map[uint16]bool, addr, qty uint16, strict bool) bool {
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

func checkRegRange(m map[uint16]uint16, addr, qty uint16, strict bool) bool {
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

type serverCore struct {
	defaultData      dataTable
	units            map[uint8]*dataTable
	allowedUnits     map[uint8]bool
	strictAddressing bool
	deviceID         map[uint8]string
	delay            time.Duration
	onRequest        func(*Exchange)
	maxPDU           int

	reqCount int
	reqGen   uint64
	requests []RecordedRequest
}

func defaultDeviceIdentification() map[uint8]string {
	return map[uint8]string{
		0x00: "antlion",
		0x01: "modbustest",
		0x02: "v1.0",
	}
}

func (c *serverCore) effectiveMaxPDU() int {
	if c.maxPDU <= 0 {
		return MaxPDULength
	}
	return min(c.maxPDU, 65534)
}

func (c *serverCore) effectiveDeviceID() map[uint8]string {
	if c.deviceID != nil {
		return c.deviceID
	}
	return defaultDeviceIdentification()
}

func (c *serverCore) setDeviceIdentification(objects map[uint8]string) {
	cp := make(map[uint8]string, len(objects))
	for id, val := range objects {
		if len(val) > MaxDeviceIDObjectLen {
			panic(fmt.Sprintf("modbustest: SetDeviceIdentification object 0x%02X length %d > %d", id, len(val), MaxDeviceIDObjectLen))
		}
		cp[id] = val
	}
	c.deviceID = cp
}

func (c *serverCore) unitTableForWrite(unitID uint8) *dataTable {
	if c.units == nil {
		c.units = make(map[uint8]*dataTable)
	}
	tbl, ok := c.units[unitID]
	if !ok {
		tbl = &dataTable{}
		c.units[unitID] = tbl
	}
	return tbl
}

func (c *serverCore) setUnitCoils(unitID uint8, addr uint16, vals []bool) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetCoils range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	c.unitTableForWrite(unitID).setCoils(addr, vals)
}

func (c *serverCore) setUnitDiscreteInputs(unitID uint8, addr uint16, vals []bool) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetDiscreteInputs range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	c.unitTableForWrite(unitID).setDiscreteInputs(addr, vals)
}

func (c *serverCore) setUnitHoldingRegisters(unitID uint8, addr uint16, vals []uint16) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetHoldingRegisters range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	c.unitTableForWrite(unitID).setHoldingRegisters(addr, vals)
}

func (c *serverCore) setUnitInputRegisters(unitID uint8, addr uint16, vals []uint16) {
	if len(vals) == 0 {
		return
	}
	if uint32(addr)+uint32(len(vals)) > 65536 {
		panic(fmt.Sprintf("modbustest: SetInputRegisters range [%d, %d) overflows 16-bit address space", addr, uint32(addr)+uint32(len(vals))))
	}
	c.unitTableForWrite(unitID).setInputRegisters(addr, vals)
}

func (c *serverCore) recordCommitted(rec RecordedRequest) {
	n := len(c.requests)
	if n == 0 || c.requests[n-1].Seq <= rec.Seq {
		c.requests = append(c.requests, rec)
		return
	}
	idx, _ := slices.BinarySearchFunc(c.requests, rec.Seq, func(elem RecordedRequest, target int) int {
		return cmp.Compare(elem.Seq, target)
	})
	c.requests = slices.Insert(c.requests, idx, rec)
}

func (c *serverCore) activeTable(unitID uint8) *dataTable {
	if tbl, ok := c.units[unitID]; ok {
		return tbl
	}
	return &c.defaultData
}

func (c *serverCore) setAllowedUnits(unitIDs []uint8) {
	m := make(map[uint8]bool, len(unitIDs))
	for _, id := range unitIDs {
		m[id] = true
	}
	c.allowedUnits = m
}

func (c *serverCore) allowAllUnits() {
	c.allowedUnits = nil
}

func (c *serverCore) requestsSnapshot() []RecordedRequest {
	if len(c.requests) == 0 {
		return nil
	}
	out := make([]RecordedRequest, len(c.requests))
	for i, r := range c.requests {
		out[i] = cloneRecordedRequest(r)
	}
	return out
}

func (c *serverCore) resetRequests() {
	c.requests = nil
	c.reqGen++
}

func makeExceptionFrame(reqHdr MBAPHeader, reqFn FunctionCode, code ExceptionCode) Frame {
	return Frame{
		Header: MBAPHeader{
			TransactionID: reqHdr.TransactionID,
			ProtocolID:    ProtocolIDModbus,
			Length:        3,
			UnitID:        reqHdr.UnitID,
		},
		Function: reqFn.Base() | ExceptionBit,
		Data:     []byte{byte(code)},
	}
}

func makeNormalFrame(reqHdr MBAPHeader, fn FunctionCode, data []byte) Frame {
	return Frame{
		Header: MBAPHeader{
			TransactionID: reqHdr.TransactionID,
			ProtocolID:    ProtocolIDModbus,
			Length:        uint16(2 + len(data)),
			UnitID:        reqHdr.UnitID,
		},
		Function: fn,
		Data:     data,
	}
}

// evaluateRequest executes req against c. When mutate is false (pre-hook
// preview), write operations validate and synthesize their response without
// mutating the underlying dataTable; for FC 0x17 preview, overlapped reads
// reflect the pending writes on a scratch map.
func (c *serverCore) evaluateRequest(req Frame, mutate bool) Frame {
	hdr := req.Header
	if c.allowedUnits != nil && !c.allowedUnits[hdr.UnitID] {
		return makeExceptionFrame(hdr, req.Function, ExceptionGatewayTargetDeviceFailedToRespond)
	}
	if req.Function.IsException() {
		return makeExceptionFrame(hdr, req.Function, ExceptionIllegalFunction)
	}

	tbl := c.activeTable(hdr.UnitID)
	strict := c.strictAddressing
	d := req.Data

	switch req.Function {
	case FuncReadCoils:
		if len(d) != 4 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		if qty < 1 || qty > MaxReadCoils {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkBoolRange(tbl.coils, addr, qty, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		packed := PackCoils(tbl.getCoils(addr, qty))
		respData := make([]byte, 1+len(packed))
		respData[0] = uint8(len(packed))
		copy(respData[1:], packed)
		return makeNormalFrame(hdr, req.Function, respData)

	case FuncReadDiscreteInputs:
		if len(d) != 4 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		if qty < 1 || qty > MaxReadCoils {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkBoolRange(tbl.discreteInputs, addr, qty, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		packed := PackCoils(tbl.getDiscreteInputs(addr, qty))
		respData := make([]byte, 1+len(packed))
		respData[0] = uint8(len(packed))
		copy(respData[1:], packed)
		return makeNormalFrame(hdr, req.Function, respData)

	case FuncReadHoldingRegisters:
		if len(d) != 4 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		if qty < 1 || qty > MaxReadRegisters {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkRegRange(tbl.holdingRegs, addr, qty, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		packed := PackRegisters(tbl.getHoldingRegisters(addr, qty))
		respData := make([]byte, 1+len(packed))
		respData[0] = uint8(len(packed))
		copy(respData[1:], packed)
		return makeNormalFrame(hdr, req.Function, respData)

	case FuncReadInputRegisters:
		if len(d) != 4 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		if qty < 1 || qty > MaxReadRegisters {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkRegRange(tbl.inputRegs, addr, qty, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		packed := PackRegisters(tbl.getInputRegisters(addr, qty))
		respData := make([]byte, 1+len(packed))
		respData[0] = uint8(len(packed))
		copy(respData[1:], packed)
		return makeNormalFrame(hdr, req.Function, respData)

	case FuncWriteSingleCoil:
		if len(d) != 4 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		val := binary.BigEndian.Uint16(d[2:4])
		if val != CoilOff && val != CoilOn {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkBoolRange(tbl.coils, addr, 1, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		if mutate {
			tbl.setCoils(addr, []bool{val == CoilOn})
		}
		return makeNormalFrame(hdr, req.Function, bytes.Clone(d))

	case FuncWriteSingleRegister:
		if len(d) != 4 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		val := binary.BigEndian.Uint16(d[2:4])
		if !checkRegRange(tbl.holdingRegs, addr, 1, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		if mutate {
			tbl.setHoldingRegisters(addr, []uint16{val})
		}
		return makeNormalFrame(hdr, req.Function, bytes.Clone(d))

	case FuncWriteMultipleCoils:
		if len(d) < 5 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		byteCount := int(d[4])
		wantBytes := int((qty + 7) / 8)
		if qty < 1 || qty > MaxWriteCoils || byteCount != wantBytes || len(d) != 5+byteCount {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkBoolRange(tbl.coils, addr, qty, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		if mutate {
			tbl.setCoils(addr, UnpackCoils(d[5:], int(qty)))
		}
		return makeNormalFrame(hdr, req.Function, bytes.Clone(d[0:4]))

	case FuncWriteMultipleRegisters:
		if len(d) < 5 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		qty := binary.BigEndian.Uint16(d[2:4])
		byteCount := int(d[4])
		if qty < 1 || qty > MaxWriteRegisters || byteCount != int(qty)*2 || len(d) != 5+byteCount {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkRegRange(tbl.holdingRegs, addr, qty, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		if mutate {
			regs, _ := UnpackRegisters(d[5:])
			tbl.setHoldingRegisters(addr, regs)
		}
		return makeNormalFrame(hdr, req.Function, bytes.Clone(d[0:4]))

	case FuncMaskWriteRegister:
		if len(d) != 6 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		addr := binary.BigEndian.Uint16(d[0:2])
		andMask := binary.BigEndian.Uint16(d[2:4])
		orMask := binary.BigEndian.Uint16(d[4:6])
		if !checkRegRange(tbl.holdingRegs, addr, 1, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		if mutate {
			cur := tbl.holdingRegs[addr]
			next := (cur & andMask) | (orMask &^ andMask)
			tbl.setHoldingRegisters(addr, []uint16{next})
		}
		return makeNormalFrame(hdr, req.Function, bytes.Clone(d))

	case FuncReadWriteMultipleRegisters:
		if len(d) < 9 {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		readAddr := binary.BigEndian.Uint16(d[0:2])
		readQty := binary.BigEndian.Uint16(d[2:4])
		writeAddr := binary.BigEndian.Uint16(d[4:6])
		writeQty := binary.BigEndian.Uint16(d[6:8])
		writeBytes := int(d[8])
		if readQty < 1 || readQty > MaxReadRegisters ||
			writeQty < 1 || writeQty > MaxReadWriteWriteRegisters ||
			writeBytes != int(writeQty)*2 || len(d) != 9+writeBytes {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataValue)
		}
		if !checkRegRange(tbl.holdingRegs, readAddr, readQty, strict) ||
			!checkRegRange(tbl.holdingRegs, writeAddr, writeQty, strict) {
			return makeExceptionFrame(hdr, req.Function, ExceptionIllegalDataAddress)
		}
		writeRegs, _ := UnpackRegisters(d[9:])
		var readOut []uint16
		if mutate {
			tbl.setHoldingRegisters(writeAddr, writeRegs)
			readOut = tbl.getHoldingRegisters(readAddr, readQty)
		} else {
			readOut = make([]uint16, readQty)
			for i := range readQty {
				a := readAddr + i
				if a >= writeAddr && uint32(a) < uint32(writeAddr)+uint32(writeQty) {
					readOut[i] = writeRegs[a-writeAddr]
				} else {
					readOut[i] = tbl.holdingRegs[a]
				}
			}
		}
		packed := PackRegisters(readOut)
		respData := make([]byte, 1+len(packed))
		respData[0] = uint8(len(packed))
		copy(respData[1:], packed)
		return makeNormalFrame(hdr, req.Function, respData)

	case FuncEncapsulatedInterface:
		return c.evaluateEncapsulatedInterface(hdr, d)

	default:
		return makeExceptionFrame(hdr, req.Function, ExceptionIllegalFunction)
	}
}

func (c *serverCore) evaluateEncapsulatedInterface(hdr MBAPHeader, d []byte) Frame {
	if len(d) < 1 {
		return makeExceptionFrame(hdr, FuncEncapsulatedInterface, ExceptionIllegalDataValue)
	}
	if d[0] != MEIReadDeviceID {
		return makeExceptionFrame(hdr, FuncEncapsulatedInterface, ExceptionIllegalFunction)
	}
	if len(d) != 3 {
		return makeExceptionFrame(hdr, FuncEncapsulatedInterface, ExceptionIllegalDataValue)
	}
	readCode := d[1]
	objID := d[2]

	devMap := c.effectiveDeviceID()
	conformity := deviceConformityLevel(devMap)

	switch readCode {
	case ReadDevIDSpecific:
		val, ok := devMap[objID]
		if !ok {
			return makeExceptionFrame(hdr, FuncEncapsulatedInterface, ExceptionIllegalDataAddress)
		}
		respData := make([]byte, 0, 8+len(val))
		respData = append(respData,
			MEIReadDeviceID,
			readCode,
			conformity,
			0x00, // MoreFollows = false
			0x00, // NextObjectID = 0
			0x01, // Number of objects = 1
			objID,
			uint8(len(val)),
		)
		respData = append(respData, val...)
		return makeNormalFrame(hdr, FuncEncapsulatedInterface, respData)

	case ReadDevIDBasic, ReadDevIDRegular, ReadDevIDExtended:
		var maxObjID uint8
		switch readCode {
		case ReadDevIDBasic:
			maxObjID = 0x02
		case ReadDevIDRegular:
			maxObjID = 0x7F
		default:
			maxObjID = 0xFF
		}

		keys := make([]uint8, 0, len(devMap))
		for k := range devMap {
			if k <= maxObjID {
				keys = append(keys, k)
			}
		}
		if len(keys) == 0 {
			return makeExceptionFrame(hdr, FuncEncapsulatedInterface, ExceptionIllegalDataAddress)
		}
		slices.Sort(keys)

		// Per V1.1b3 §6.21, if objID does not match any known object in the
		// requested category, restart from the beginning (object 0 / first key).
		startIdx := 0
		if idx, found := slices.BinarySearch(keys, objID); found {
			startIdx = idx
		}

		maxDataBytes := c.effectiveMaxPDU() - 1 // subtract 1-byte FunctionCode
		if maxDataBytes < 9 {
			maxDataBytes = 9
		}

		respData := make([]byte, 6, min(maxDataBytes, 64))
		respData[0] = MEIReadDeviceID
		respData[1] = readCode
		respData[2] = conformity
		respData[3] = 0x00
		respData[4] = 0x00

		count := 0
		for i := startIdx; i < len(keys); i++ {
			k := keys[i]
			val := devMap[k]
			entryLen := 2 + len(val)
			if count == 255 || (len(respData)+entryLen > maxDataBytes && count > 0) {
				respData[3] = 0xFF // MoreFollows
				respData[4] = k    // NextObjectID
				break
			}
			respData = append(respData, k, uint8(len(val)))
			respData = append(respData, val...)
			count++
		}
		respData[5] = uint8(count)
		return makeNormalFrame(hdr, FuncEncapsulatedInterface, respData)

	default:
		return makeExceptionFrame(hdr, FuncEncapsulatedInterface, ExceptionIllegalDataValue)
	}
}

func deviceConformityLevel(devMap map[uint8]string) uint8 {
	var hasRegular, hasExtended bool
	for k := range devMap {
		switch {
		case k >= 0x80:
			hasExtended = true
		case k >= 0x03:
			hasRegular = true
		}
	}
	switch {
	case hasExtended:
		return 0x83
	case hasRegular:
		return 0x82
	default:
		return 0x81
	}
}

type preparedModbus struct {
	orig      modbusOrigRequest
	ex        *Exchange
	baseDelay time.Duration
	onRequest func(*Exchange)
}

func (c *serverCore) prepare(seq int, arrivalNow time.Time, remoteAP netip.AddrPort, tlsState *tls.ConnectionState, req Frame, raw []byte) preparedModbus {
	hasHook := c.onRequest != nil
	origReq := req
	origRaw := raw
	if hasHook {
		origReq = cloneFrame(req)
		origRaw = bytes.Clone(raw)
	}

	orig := modbusOrigRequest{
		seq:        seq,
		receivedAt: arrivalNow.UTC(),
		remoteAddr: remoteAP,
		tls:        tlsState,
		request:    origReq,
		raw:        origRaw,
	}

	if !hasHook {
		return preparedModbus{
			orig:      orig,
			baseDelay: c.delay,
		}
	}

	previewResp := c.evaluateRequest(req, false)
	ex := &Exchange{
		Seq:             seq,
		RemoteAddr:      remoteAP,
		TLS:             tlstest.CloneConnectionState(tlsState),
		Request:         cloneFrame(req),
		RequestRaw:      bytes.Clone(raw),
		Response:        cloneFrame(previewResp),
		Delay:           max(c.delay, 0),
		defaultHeader:   previewResp.Header,
		defaultFunction: previewResp.Function,
		defaultData:     bytes.Clone(previewResp.Data),
	}
	return preparedModbus{
		orig:      orig,
		ex:        ex,
		baseDelay: c.delay,
		onRequest: c.onRequest,
	}
}

type modbusCommitResult struct {
	wire       []byte
	send       bool
	closeConn  bool
	totalDelay time.Duration
	encodeErr  error
	recorded   RecordedRequest
}

func hookOverrodePDU(ex *Exchange) bool {
	if ex.action != actionDefault {
		return true
	}
	return ex.Response.Function != ex.defaultFunction || !bytes.Equal(ex.Response.Data, ex.defaultData)
}

func (c *serverCore) commit(prep preparedModbus) modbusCommitResult {
	// Zero-hook fast path: execute atomically once under lock with minimal copies.
	if prep.ex == nil {
		resp := c.evaluateRequest(prep.orig.request, true)
		wire, err := resp.MarshalBinary()
		rec := RecordedRequest{
			Seq:        prep.orig.seq,
			ReceivedAt: prep.orig.receivedAt,
			RemoteAddr: prep.orig.remoteAddr,
			TLS:        prep.orig.tls,
			Request:    cloneFrame(prep.orig.request),
			Raw:        bytes.Clone(prep.orig.raw),
		}
		if err != nil {
			rec.Dropped = true
		} else {
			rec.Response = cloneFrame(resp)
			rec.Exception = resp.Exception()
		}
		c.recordCommitted(rec)
		return modbusCommitResult{
			wire:       wire,
			send:       err == nil,
			totalDelay: max(prep.baseDelay, 0),
			encodeErr:  err,
			recorded:   rec,
		}
	}

	ex := prep.ex
	rec := RecordedRequest{
		Seq:        prep.orig.seq,
		ReceivedAt: prep.orig.receivedAt,
		RemoteAddr: prep.orig.remoteAddr,
		TLS:        prep.orig.tls,
		Request:    prep.orig.request,
		Raw:        prep.orig.raw,
	}

	totalDelay := max(ex.Delay, 0)

	switch {
	case ex.action == actionDrop:
		rec.Dropped = true
		c.recordCommitted(rec)
		return modbusCommitResult{
			send:      false,
			closeConn: ex.CloseConn,
			recorded:  rec,
		}

	case ex.action == actionRaw:
		if parsed, err := ParseFrame(ex.rawResp); err == nil {
			rec.Response = cloneFrame(parsed)
			rec.Exception = parsed.Exception()
		}
		c.recordCommitted(rec)
		return modbusCommitResult{
			wire:       ex.rawResp,
			send:       true,
			closeConn:  ex.CloseConn,
			totalDelay: totalDelay,
			recorded:   rec,
		}

	case hookOverrodePDU(ex):
		finalResp := ex.Response
		wire, err := finalResp.marshalAnyProtocol()
		if err != nil {
			rec.Dropped = true
		} else {
			finalResp.Header.Length = uint16(2 + len(finalResp.Data))
			rec.Response = cloneFrame(finalResp)
			rec.Exception = finalResp.Exception()
		}
		c.recordCommitted(rec)
		return modbusCommitResult{
			wire:       wire,
			send:       err == nil,
			closeConn:  ex.CloseConn,
			totalDelay: totalDelay,
			encodeErr:  err,
			recorded:   rec,
		}

	default:
		// Execute atomically against live state and preserve any hook edits to
		// MBAP header fields (TransactionID, ProtocolID, UnitID).
		finalResp := c.evaluateRequest(prep.orig.request, true)
		if ex.Response.Header.TransactionID != ex.defaultHeader.TransactionID {
			finalResp.Header.TransactionID = ex.Response.Header.TransactionID
		}
		if ex.Response.Header.ProtocolID != ex.defaultHeader.ProtocolID {
			finalResp.Header.ProtocolID = ex.Response.Header.ProtocolID
		}
		if ex.Response.Header.UnitID != ex.defaultHeader.UnitID {
			finalResp.Header.UnitID = ex.Response.Header.UnitID
		}
		wire, err := finalResp.marshalAnyProtocol()
		if err != nil {
			rec.Dropped = true
		} else {
			rec.Response = cloneFrame(finalResp)
			rec.Exception = finalResp.Exception()
		}
		c.recordCommitted(rec)
		return modbusCommitResult{
			wire:       wire,
			send:       err == nil,
			closeConn:  ex.CloseConn,
			totalDelay: totalDelay,
			encodeErr:  err,
			recorded:   rec,
		}
	}
}

type modbusStepResult struct {
	seq        int
	discardErr error
	wire       []byte
	send       bool
	closeConn  bool
	delay      time.Duration
	encodeErr  error
	recorded   RecordedRequest
}

// step runs a single complete deterministic Sans-I/O transaction against c.
func (c *serverCore) step(arrivalNow time.Time, remoteAP netip.AddrPort, tlsState *tls.ConnectionState, raw []byte) modbusStepResult {
	c.reqCount++
	seq := c.reqCount

	req, err := ParseFrame(raw)
	if err != nil {
		return modbusStepResult{
			seq:        seq,
			discardErr: err,
			closeConn:  true,
		}
	}
	if 1+len(req.Data) > c.effectiveMaxPDU() {
		return modbusStepResult{
			seq:        seq,
			discardErr: ErrFrameTooLarge,
			closeConn:  true,
		}
	}

	prep := c.prepare(seq, arrivalNow, remoteAP, tlstest.CloneConnectionState(tlsState), req, raw)
	if prep.onRequest != nil {
		prep.onRequest(prep.ex)
	}
	res := c.commit(prep)
	return modbusStepResult{
		seq:       seq,
		wire:      res.wire,
		send:      res.send,
		closeConn: res.closeConn,
		delay:     res.totalDelay,
		encodeErr: res.encodeErr,
		recorded:  res.recorded,
	}
}
