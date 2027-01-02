package snmp_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosnmp/gosnmp"
	"pgregory.net/rapid"

	"github.com/amikai/antlion/snmptest"
	"github.com/amikai/antlion/wiretest"
)

const (
	v3BitAuth       byte = 0x01
	v3BitPriv       byte = 0x02
	v3BitReportable byte = 0x04

	usmOIDUnsupportedSecLevels = "1.3.6.1.6.3.15.1.1.1.0"
	usmOIDNotInTimeWindows     = "1.3.6.1.6.3.15.1.1.2.0"
	usmOIDUnknownUserNames     = "1.3.6.1.6.3.15.1.1.3.0"
	usmOIDUnknownEngineIDs     = "1.3.6.1.6.3.15.1.1.4.0"
	usmOIDWrongDigests         = "1.3.6.1.6.3.15.1.1.5.0"
	usmOIDDecryptionErrors     = "1.3.6.1.6.3.15.1.1.6.0"
)

type refEntry struct {
	oid      snmptest.OID
	val      snmptest.Value
	readOnly bool
}

type mibModelMachine struct {
	agent   *snmptest.Agent
	cliConn *wiretest.PacketConn
	entries []refEntry
	nextReq int32
	useSkip bool
}

func newMIBModelMachine() *mibModelMachine {
	srvConn, cliConn := wiretest.NewPacketPair(16101, 16102)
	agent := snmptest.NewUnstartedAgent(nil)
	agent.PacketConn = srvConn
	agent.SetReadCommunity(testReadCommunity)
	agent.SetWriteCommunity(testWriteCommunity)
	agent.Start()
	return &mibModelMachine{
		agent:   agent,
		cliConn: cliConn,
	}
}

func (m *mibModelMachine) teardown() {
	_ = m.cliConn.Close()
	m.agent.Close()
}

func (m *mibModelMachine) search(oid snmptest.OID) (int, bool) {
	return slices.BinarySearchFunc(m.entries, oid, func(e refEntry, target snmptest.OID) int {
		return e.oid.Compare(target)
	})
}

func (m *mibModelMachine) upsert(oid snmptest.OID, val snmptest.Value, readOnly bool) {
	entry := refEntry{
		oid:      oid.Clone(),
		val:      val.Clone(),
		readOnly: readOnly,
	}
	idx, found := m.search(oid)
	if found {
		m.entries[idx] = entry
		return
	}
	m.entries = slices.Insert(m.entries, idx, entry)
}

func (m *mibModelMachine) remove(oid snmptest.OID) {
	idx, found := m.search(oid)
	if !found {
		return
	}
	m.entries = slices.Delete(m.entries, idx, idx+1)
}

func (m *mibModelMachine) nextAfter(oid snmptest.OID) (refEntry, bool) {
	idx, found := m.search(oid)
	if found {
		idx++
	}
	if idx >= len(m.entries) {
		return refEntry{}, false
	}
	return m.entries[idx], true
}

func (m *mibModelMachine) nextVisibleV2(oid snmptest.OID) (refEntry, bool) {
	cur := oid
	for {
		next, ok := m.nextAfter(cur)
		if !ok {
			return refEntry{}, false
		}
		if !isExceptionType(next.val.Type()) {
			return next, true
		}
		cur = next.oid
	}
}

func (m *mibModelMachine) isNoSuchInstance(reqOID snmptest.OID) bool {
	if len(m.entries) == 0 || len(reqOID) == 0 {
		return false
	}
	for _, e := range m.entries {
		if len(reqOID) >= 2 && len(e.oid) == len(reqOID) && e.oid[:len(reqOID)-1].Equal(reqOID[:len(reqOID)-1]) {
			return true
		}
		if len(e.oid) == len(reqOID)+1 && e.oid.HasPrefix(reqOID) {
			return true
		}
		if len(e.oid) < len(reqOID) && reqOID.HasPrefix(e.oid) {
			return true
		}
	}
	return false
}

func isExceptionType(t snmptest.ValueType) bool {
	return t == snmptest.TypeNoSuchObject || t == snmptest.TypeNoSuchInstance || t == snmptest.TypeEndOfMibView
}

func drawSubtreeOID(rt *rapid.T, label string) snmptest.OID {
	switch rapid.IntRange(0, 5).Draw(rt, label+"_branch") {
	case 0:
		a := rapid.SampledFrom([]uint32{0, 1, 2, 10}).Draw(rt, label+"_d0")
		b := rapid.SampledFrom([]uint32{0, 1, 99}).Draw(rt, label+"_d1")
		return snmptest.OID{1, 3, 6, 1, 4, 1, 88888, a, b}
	case 1:
		first := uint32(rapid.IntRange(0, 2).Draw(rt, label+"_r0"))
		maxSecond := 39
		if first == 2 {
			maxSecond = 200
		}
		second := uint32(rapid.IntRange(0, maxSecond).Draw(rt, label+"_r1"))
		if rapid.Bool().Draw(rt, label+"_rExtra") {
			third := rapid.SampledFrom([]uint32{0, 1, 2, 10}).Draw(rt, label+"_r2")
			return snmptest.OID{first, second, third}
		}
		return snmptest.OID{first, second}
	default:
		depth := rapid.IntRange(1, 4).Draw(rt, label+"_depth")
		oid := make(snmptest.OID, 7, 7+depth)
		copy(oid, snmptest.OID{1, 3, 6, 1, 4, 1, 99999})
		for i := range depth {
			arc := rapid.SampledFrom([]uint32{0, 1, 2, 10}).Draw(rt, fmt.Sprintf("%s_a%d", label, i))
			oid = append(oid, arc)
		}
		return oid
	}
}

func (m *mibModelMachine) drawQueryOID(rt *rapid.T, label string) snmptest.OID {
	if len(m.entries) == 0 {
		return drawSubtreeOID(rt, label)
	}
	mode := rapid.IntRange(0, 6).Draw(rt, label+"_qmode")
	base := m.entries[rapid.IntRange(0, len(m.entries)-1).Draw(rt, label+"_qidx")].oid
	switch mode {
	case 0:
		return base.Clone()
	case 1:
		sib := base.Clone()
		delta := rapid.SampledFrom([]uint32{1, 2, 99}).Draw(rt, label+"_sib")
		sib[len(sib)-1] ^= delta
		if len(sib) == 2 && sib[0] < 2 && sib[1] >= 40 {
			sib[1] = (base[1] + 1) % 40
		}
		return sib
	case 2:
		if len(base) > 2 {
			return base[:len(base)-1].Clone()
		}
		return base.Clone()
	case 3:
		if len(base) > 3 {
			return base[:len(base)-2].Clone()
		}
		return drawSubtreeOID(rt, label)
	case 4:
		child := append(base.Clone(), rapid.SampledFrom([]uint32{0, 1, 5}).Draw(rt, label+"_desc"))
		if rapid.Bool().Draw(rt, label+"_desc2") {
			child = append(child, 0)
		}
		return child
	case 5:
		return snmptest.OID{2, 999999, 999999}
	default:
		return drawSubtreeOID(rt, label)
	}
}

func drawStandardValue(rt *rapid.T, label string) snmptest.Value {
	switch rapid.IntRange(0, 9).Draw(rt, label+"_vkind") {
	case 0:
		v := rapid.SampledFrom([]int32{math.MinInt32, -129, -128, -1, 0, 1, 127, 128, math.MaxInt32}).Draw(rt, label+"_int")
		if rapid.Bool().Draw(rt, label+"_intAny") {
			v = rapid.Int32().Draw(rt, label+"_intRand")
		}
		return snmptest.Integer(v)
	case 1:
		b := rapid.SliceOfN(rapid.Byte(), 0, 12).Draw(rt, label+"_oct")
		return snmptest.Bytes(b)
	case 2:
		return snmptest.OIDValue(drawSubtreeOID(rt, label+"_oidv"))
	case 3:
		return snmptest.IPv4(
			rapid.Byte().Draw(rt, label+"_ip0"),
			rapid.Byte().Draw(rt, label+"_ip1"),
			rapid.Byte().Draw(rt, label+"_ip2"),
			rapid.Byte().Draw(rt, label+"_ip3"),
		)
	case 4:
		return snmptest.Counter32(rapid.Uint32().Draw(rt, label+"_c32"))
	case 5:
		return snmptest.Gauge32(rapid.Uint32().Draw(rt, label+"_g32"))
	case 6:
		return snmptest.TimeTicks(rapid.Uint32().Draw(rt, label+"_tt"))
	case 7:
		return snmptest.Counter64(rapid.Uint64().Draw(rt, label+"_c64"))
	case 8:
		b := rapid.SliceOfN(rapid.Byte(), 1, 10).Draw(rt, label+"_opq")
		if b[0] == 0x9f {
			b[0] = 0x9e
		}
		return snmptest.Opaque(b)
	default:
		return snmptest.Null()
	}
}

func (m *mibModelMachine) exchange(rt *rapid.T, req snmptest.Packet) snmptest.Packet {
	m.nextReq++
	req.RequestID = m.nextReq
	wire, err := req.MarshalBinary()
	if err != nil {
		rt.Fatalf("MarshalBinary(%+v): %v", req, err)
	}
	if err := m.cliConn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		rt.Fatalf("SetDeadline: %v", err)
	}
	if _, err := m.cliConn.Write(wire); err != nil {
		rt.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 65536)
	n, err := m.cliConn.Read(buf)
	if err != nil {
		rt.Fatalf("Read response for %v: %v", req.PDUType, err)
	}
	resp, err := snmptest.ParsePacket(buf[:n])
	if err != nil {
		rt.Fatalf("ParsePacket: %v", err)
	}
	if resp.Version != req.Version || resp.Community != req.Community || resp.PDUType != snmptest.PDUGetResponse || resp.RequestID != req.RequestID {
		rt.Fatalf("response envelope mismatch: got %+v, req %+v", resp, req)
	}
	return resp
}

func (m *mibModelMachine) expectDropped(rt *rapid.T, req snmptest.Packet) {
	m.nextReq++
	req.RequestID = m.nextReq
	wire, err := req.MarshalBinary()
	if err != nil {
		rt.Fatalf("MarshalBinary(%+v): %v", req, err)
	}
	if _, err := m.cliConn.Write(wire); err != nil {
		rt.Fatalf("Write: %v", err)
	}
	synctest.Wait()
	if err := m.cliConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		rt.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := m.cliConn.Read(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		rt.Fatalf("expected request to be dropped, got %d bytes err=%v", n, err)
	}
	_ = m.cliConn.SetDeadline(time.Time{})
}

func assertVarBindsMatch(rt *rapid.T, label string, got, want []snmptest.VarBind) {
	if len(got) != len(want) {
		rt.Fatalf("%s: len(VarBinds) = %d, want %d\ngot=%+v\nwant=%+v", label, len(got), len(want), got, want)
	}
	for i := range want {
		if !got[i].OID.Equal(want[i].OID) {
			rt.Fatalf("%s: VarBind[%d].OID = %s, want %s", label, i, got[i].OID, want[i].OID)
		}
		if !got[i].Value.Equal(want[i].Value) {
			rt.Fatalf("%s: VarBind[%d].Value = (%v, %s), want (%v, %s)",
				label, i, got[i].Value.Type(), got[i].Value, want[i].Value.Type(), want[i].Value)
		}
	}
}

func (m *mibModelMachine) Set(rt *rapid.T) {
	var oid snmptest.OID
	if len(m.entries) > 0 && rapid.IntRange(0, 3).Draw(rt, "overwrite") == 0 {
		oid = m.entries[rapid.IntRange(0, len(m.entries)-1).Draw(rt, "idx")].oid.Clone()
	} else {
		oid = drawSubtreeOID(rt, "setOID")
	}
	var val snmptest.Value
	if rapid.IntRange(0, 9).Draw(rt, "excVal") == 0 {
		val = rapid.SampledFrom([]snmptest.Value{
			snmptest.NoSuchObject(),
			snmptest.NoSuchInstance(),
		}).Draw(rt, "exc")
	} else {
		val = drawStandardValue(rt, "setVal")
	}
	m.agent.SetOID(oid, val)
	m.upsert(oid, val, false)
}

func (m *mibModelMachine) SetReadOnly(rt *rapid.T) {
	var oid snmptest.OID
	if len(m.entries) > 0 && rapid.IntRange(0, 3).Draw(rt, "overwriteRO") == 0 {
		oid = m.entries[rapid.IntRange(0, len(m.entries)-1).Draw(rt, "idxRO")].oid.Clone()
	} else {
		oid = drawSubtreeOID(rt, "roOID")
	}
	val := drawStandardValue(rt, "roVal")
	m.agent.SetReadOnly(oid.String(), val)
	m.upsert(oid, val, true)
}

func (m *mibModelMachine) Delete(rt *rapid.T) {
	if len(m.entries) == 0 {
		if m.useSkip {
			rt.Skip("empty MIB")
		}
		oid := drawSubtreeOID(rt, "delAbsent")
		m.agent.Delete(oid.String())
		return
	}
	var oid snmptest.OID
	if rapid.IntRange(0, 3).Draw(rt, "delMiss") == 0 {
		oid = drawSubtreeOID(rt, "delOther")
	} else {
		oid = m.entries[rapid.IntRange(0, len(m.entries)-1).Draw(rt, "delIdx")].oid.Clone()
	}
	m.agent.Delete(oid.String())
	m.remove(oid)
}

// visibleInV1 reports whether an SNMPv1 client can see a stored value: SNMPv1
// has neither exception values nor Counter64 (RFC 3584 section 4.2.2).
func visibleInV1(typ snmptest.ValueType) bool {
	return !isExceptionType(typ) && typ != snmptest.TypeCounter64
}

func (m *mibModelMachine) GetV1(rt *rapid.T) {
	count := rapid.IntRange(0, 5).Draw(rt, "n")
	reqVars := make([]snmptest.VarBind, count)
	for i := range count {
		reqVars[i] = snmptest.VarBind{
			OID:   m.drawQueryOID(rt, fmt.Sprintf("gv1_%d", i)),
			Value: snmptest.Null(),
		}
	}
	comm := rapid.SampledFrom([]string{testReadCommunity, testWriteCommunity}).Draw(rt, "comm")
	resp := m.exchange(rt, snmptest.Packet{
		Version:   snmptest.Version1,
		Community: comm,
		PDUType:   snmptest.PDUGetRequest,
		VarBinds:  reqVars,
	})

	wantVars := make([]snmptest.VarBind, count)
	for i, vb := range reqVars {
		idx, found := m.search(vb.OID)
		if !found || !visibleInV1(m.entries[idx].val.Type()) {
			if resp.ErrorStatus != snmptest.ErrNoSuchName || resp.ErrorIndex != int32(i+1) {
				rt.Fatalf("GetV1 missing at %d: got (%v, %d), want (noSuchName, %d)",
					i+1, resp.ErrorStatus, resp.ErrorIndex, i+1)
			}
			assertVarBindsMatch(rt, "GetV1 error varbinds", resp.VarBinds, reqVars)
			return
		}
		wantVars[i] = snmptest.VarBind{OID: vb.OID.Clone(), Value: m.entries[idx].val.Clone()}
	}
	if resp.ErrorStatus != snmptest.ErrNoError || resp.ErrorIndex != 0 {
		rt.Fatalf("GetV1 unexpected error: (%v, %d)", resp.ErrorStatus, resp.ErrorIndex)
	}
	assertVarBindsMatch(rt, "GetV1", resp.VarBinds, wantVars)
}

func (m *mibModelMachine) GetV2c(rt *rapid.T) {
	count := rapid.IntRange(0, 5).Draw(rt, "n")
	reqVars := make([]snmptest.VarBind, count)
	for i := range count {
		reqVars[i] = snmptest.VarBind{
			OID:   m.drawQueryOID(rt, fmt.Sprintf("gv2_%d", i)),
			Value: snmptest.Null(),
		}
	}
	comm := rapid.SampledFrom([]string{testReadCommunity, testWriteCommunity}).Draw(rt, "comm")
	resp := m.exchange(rt, snmptest.Packet{
		Version:   snmptest.Version2c,
		Community: comm,
		PDUType:   snmptest.PDUGetRequest,
		VarBinds:  reqVars,
	})

	if resp.ErrorStatus != snmptest.ErrNoError || resp.ErrorIndex != 0 {
		rt.Fatalf("GetV2c status = (%v, %d), want (noError, 0)", resp.ErrorStatus, resp.ErrorIndex)
	}
	wantVars := make([]snmptest.VarBind, count)
	for i, vb := range reqVars {
		idx, found := m.search(vb.OID)
		switch {
		case found:
			wantVars[i] = snmptest.VarBind{OID: vb.OID.Clone(), Value: m.entries[idx].val.Clone()}
		case m.isNoSuchInstance(vb.OID):
			wantVars[i] = snmptest.VarBind{OID: vb.OID.Clone(), Value: snmptest.NoSuchInstance()}
		default:
			wantVars[i] = snmptest.VarBind{OID: vb.OID.Clone(), Value: snmptest.NoSuchObject()}
		}
	}
	assertVarBindsMatch(rt, "GetV2c", resp.VarBinds, wantVars)
}

func (m *mibModelMachine) GetNextV1(rt *rapid.T) {
	count := rapid.IntRange(0, 5).Draw(rt, "n")
	reqVars := make([]snmptest.VarBind, count)
	for i := range count {
		reqVars[i] = snmptest.VarBind{
			OID:   m.drawQueryOID(rt, fmt.Sprintf("gnv1_%d", i)),
			Value: snmptest.Null(),
		}
	}
	resp := m.exchange(rt, snmptest.Packet{
		Version:   snmptest.Version1,
		Community: testReadCommunity,
		PDUType:   snmptest.PDUGetNextRequest,
		VarBinds:  reqVars,
	})

	wantVars := make([]snmptest.VarBind, count)
	for i, vb := range reqVars {
		next, ok := m.nextAfter(vb.OID)
		for ok && !visibleInV1(next.val.Type()) {
			next, ok = m.nextAfter(next.oid)
		}
		if !ok {
			if resp.ErrorStatus != snmptest.ErrNoSuchName || resp.ErrorIndex != int32(i+1) {
				rt.Fatalf("GetNextV1 end at %d: got (%v, %d), want (noSuchName, %d)",
					i+1, resp.ErrorStatus, resp.ErrorIndex, i+1)
			}
			assertVarBindsMatch(rt, "GetNextV1 error varbinds", resp.VarBinds, reqVars)
			return
		}
		wantVars[i] = snmptest.VarBind{OID: next.oid.Clone(), Value: next.val.Clone()}
	}
	if resp.ErrorStatus != snmptest.ErrNoError || resp.ErrorIndex != 0 {
		rt.Fatalf("GetNextV1 unexpected error: (%v, %d)", resp.ErrorStatus, resp.ErrorIndex)
	}
	assertVarBindsMatch(rt, "GetNextV1", resp.VarBinds, wantVars)
}

func (m *mibModelMachine) GetNextV2c(rt *rapid.T) {
	count := rapid.IntRange(0, 5).Draw(rt, "n")
	reqVars := make([]snmptest.VarBind, count)
	for i := range count {
		reqVars[i] = snmptest.VarBind{
			OID:   m.drawQueryOID(rt, fmt.Sprintf("gnv2_%d", i)),
			Value: snmptest.Null(),
		}
	}
	resp := m.exchange(rt, snmptest.Packet{
		Version:   snmptest.Version2c,
		Community: testReadCommunity,
		PDUType:   snmptest.PDUGetNextRequest,
		VarBinds:  reqVars,
	})
	if resp.ErrorStatus != snmptest.ErrNoError || resp.ErrorIndex != 0 {
		rt.Fatalf("GetNextV2c status = (%v, %d), want (noError, 0)", resp.ErrorStatus, resp.ErrorIndex)
	}
	wantVars := make([]snmptest.VarBind, count)
	for i, vb := range reqVars {
		if next, ok := m.nextVisibleV2(vb.OID); ok {
			wantVars[i] = snmptest.VarBind{OID: next.oid.Clone(), Value: next.val.Clone()}
		} else {
			wantVars[i] = snmptest.VarBind{OID: vb.OID.Clone(), Value: snmptest.EndOfMibView()}
		}
	}
	assertVarBindsMatch(rt, "GetNextV2c", resp.VarBinds, wantVars)
}

func (m *mibModelMachine) GetBulk(rt *rapid.T) {
	count := rapid.IntRange(0, 5).Draw(rt, "n")
	reqVars := make([]snmptest.VarBind, count)
	for i := range count {
		reqVars[i] = snmptest.VarBind{
			OID:   m.drawQueryOID(rt, fmt.Sprintf("gb_%d", i)),
			Value: snmptest.Null(),
		}
	}
	nonRep := int32(rapid.IntRange(-1, 6).Draw(rt, "nonRep"))
	maxRep := int32(rapid.IntRange(-1, 7).Draw(rt, "maxRep"))

	if rapid.IntRange(0, 9).Draw(rt, "v1Bulk") == 0 {
		m.expectDropped(rt, snmptest.Packet{
			Version:        snmptest.Version1,
			Community:      testReadCommunity,
			PDUType:        snmptest.PDUGetBulkRequest,
			NonRepeaters:   nonRep,
			MaxRepetitions: maxRep,
			VarBinds:       reqVars,
		})
		return
	}

	resp := m.exchange(rt, snmptest.Packet{
		Version:        snmptest.Version2c,
		Community:      testReadCommunity,
		PDUType:        snmptest.PDUGetBulkRequest,
		NonRepeaters:   nonRep,
		MaxRepetitions: maxRep,
		VarBinds:       reqVars,
	})
	if resp.ErrorStatus != snmptest.ErrNoError || resp.ErrorIndex != 0 {
		rt.Fatalf("GetBulk status = (%v, %d), want (noError, 0)", resp.ErrorStatus, resp.ErrorIndex)
	}

	n := min(max(int(nonRep), 0), len(reqVars))
	reps := max(int(maxRep), 0)
	r := len(reqVars) - n

	var want []snmptest.VarBind
	for i := range n {
		if next, ok := m.nextVisibleV2(reqVars[i].OID); ok {
			want = append(want, snmptest.VarBind{OID: next.oid.Clone(), Value: next.val.Clone()})
		} else {
			want = append(want, snmptest.VarBind{OID: reqVars[i].OID.Clone(), Value: snmptest.EndOfMibView()})
		}
	}
	if r > 0 && reps > 0 {
		cursors := make([]snmptest.OID, r)
		for j := range r {
			cursors[j] = reqVars[n+j].OID.Clone()
		}
		ended := make([]bool, r)
		for range reps {
			allEnded := true
			for j := range r {
				if ended[j] {
					want = append(want, snmptest.VarBind{OID: cursors[j].Clone(), Value: snmptest.EndOfMibView()})
					continue
				}
				if next, ok := m.nextVisibleV2(cursors[j]); ok {
					cursors[j] = next.oid.Clone()
					want = append(want, snmptest.VarBind{OID: next.oid.Clone(), Value: next.val.Clone()})
					allEnded = false
				} else {
					ended[j] = true
					want = append(want, snmptest.VarBind{OID: cursors[j].Clone(), Value: snmptest.EndOfMibView()})
				}
			}
			if allEnded {
				break
			}
		}
	}
	assertVarBindsMatch(rt, "GetBulk", resp.VarBinds, want)
}

func (m *mibModelMachine) AtomicSet(rt *rapid.T) {
	ver := rapid.SampledFrom([]snmptest.Version{snmptest.Version1, snmptest.Version2c}).Draw(rt, "ver")
	comm := rapid.SampledFrom([]string{
		testWriteCommunity,
		testWriteCommunity,
		testWriteCommunity,
		testReadCommunity,
		"unauthorized",
	}).Draw(rt, "comm")

	count := rapid.IntRange(1, 5).Draw(rt, "n")
	vbs := make([]snmptest.VarBind, count)
	for i := range count {
		var oid snmptest.OID
		if len(m.entries) > 0 && rapid.IntRange(0, 2).Draw(rt, fmt.Sprintf("pickExisting_%d", i)) < 2 {
			oid = m.entries[rapid.IntRange(0, len(m.entries)-1).Draw(rt, fmt.Sprintf("eidx_%d", i))].oid.Clone()
		} else {
			oid = drawSubtreeOID(rt, fmt.Sprintf("setoid_%d", i))
		}

		var val snmptest.Value
		if rapid.IntRange(0, 9).Draw(rt, fmt.Sprintf("badType_%d", i)) == 0 {
			val = rapid.SampledFrom([]snmptest.Value{
				snmptest.NoSuchObject(),
				snmptest.NoSuchInstance(),
				snmptest.EndOfMibView(),
			}).Draw(rt, fmt.Sprintf("exc_%d", i))
		} else {
			val = drawStandardValue(rt, fmt.Sprintf("setv_%d", i))
		}
		vbs[i] = snmptest.VarBind{OID: oid, Value: val}
	}

	req := snmptest.Packet{
		Version:   ver,
		Community: comm,
		PDUType:   snmptest.PDUSetRequest,
		VarBinds:  vbs,
	}

	v1Counter64 := ver == snmptest.Version1 && slices.ContainsFunc(vbs, func(vb snmptest.VarBind) bool {
		return vb.Value.Type() == snmptest.TypeCounter64
	})
	if comm != testWriteCommunity || v1Counter64 {
		m.expectDropped(rt, req)
		return
	}

	var wantStatus snmptest.ErrorStatus
	var wantIdx int32
	for i, vb := range vbs {
		idx, found := m.search(vb.OID)
		readOnly := found && m.entries[idx].readOnly
		if isExceptionType(vb.Value.Type()) || (vb.Value.Type() == snmptest.TypeNull && !readOnly) {
			if ver == snmptest.Version1 {
				wantStatus = snmptest.ErrBadValue
			} else {
				wantStatus = snmptest.ErrWrongType
			}
			wantIdx = int32(i + 1)
			break
		}
		if readOnly {
			if ver == snmptest.Version1 {
				wantStatus = snmptest.ErrReadOnly
			} else {
				wantStatus = snmptest.ErrNotWritable
			}
			wantIdx = int32(i + 1)
			break
		}
	}

	resp := m.exchange(rt, req)
	if resp.ErrorStatus != wantStatus || resp.ErrorIndex != wantIdx {
		rt.Fatalf("AtomicSet(%v): got (%v, %d), want (%v, %d)",
			ver, resp.ErrorStatus, resp.ErrorIndex, wantStatus, wantIdx)
	}
	assertVarBindsMatch(rt, "AtomicSet echoed varbinds", resp.VarBinds, vbs)

	if wantStatus != snmptest.ErrNoError {
		for _, vb := range vbs {
			idx, found := m.search(vb.OID)
			gotVal, gotOK := m.agent.Get(vb.OID.String())
			if gotOK != found {
				rt.Fatalf("AtomicSet rollback presence mismatch for %s: agent=%v model=%v", vb.OID, gotOK, found)
			}
			if found && !gotVal.Equal(m.entries[idx].val) {
				rt.Fatalf("AtomicSet rollback value mutated for %s: agent=%v model=%v", vb.OID, gotVal, m.entries[idx].val)
			}
		}
		return
	}

	for _, vb := range vbs {
		m.upsert(vb.OID, vb.Value, false)
	}
}

func (m *mibModelMachine) Check(rt *rapid.T) {
	synctest.Wait()
	for _, e := range m.entries {
		got, ok := m.agent.Get(e.oid.String())
		if !ok {
			rt.Fatalf("Check: OID %s missing from Agent", e.oid)
		}
		if !got.Equal(e.val) {
			rt.Fatalf("Check: OID %s = (%v, %s), want (%v, %s)", e.oid, got.Type(), got, e.val.Type(), e.val)
		}
	}
	cursor := snmptest.OID{0, 0}
	var walked []refEntry
	if val, ok := m.agent.Get("0.0"); ok && !isExceptionType(val.Type()) {
		walked = append(walked, refEntry{oid: snmptest.OID{0, 0}, val: val})
	}
	var wantWalked []refEntry
	for _, e := range m.entries {
		if !isExceptionType(e.val.Type()) {
			wantWalked = append(wantWalked, e)
		}
	}
	for {
		resp := m.exchange(rt, snmptest.Packet{
			Version:   snmptest.Version2c,
			Community: testReadCommunity,
			PDUType:   snmptest.PDUGetNextRequest,
			VarBinds:  []snmptest.VarBind{{OID: cursor, Value: snmptest.Null()}},
		})
		vb := resp.VarBinds[0]
		if vb.Value.Type() == snmptest.TypeEndOfMibView {
			break
		}
		walked = append(walked, refEntry{oid: vb.OID, val: vb.Value})
		cursor = vb.OID
		if len(walked) > len(wantWalked)+1 {
			rt.Fatalf("Check: Agent walk exceeded model length %d", len(wantWalked))
		}
	}
	if len(walked) != len(wantWalked) {
		rt.Fatalf("Check: walked %d entries, want %d", len(walked), len(wantWalked))
	}
	for i := range wantWalked {
		if !walked[i].oid.Equal(wantWalked[i].oid) || !walked[i].val.Equal(wantWalked[i].val) {
			rt.Fatalf("Check: walk[%d] = (%s, %v), want (%s, %v)",
				i, walked[i].oid, walked[i].val, wantWalked[i].oid, wantWalked[i].val)
		}
	}
}

func runMIBStateMachineProp(useSkip bool) func(*rapid.T) {
	return func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newMIBModelMachine()
			m.useSkip = useSkip
			defer m.teardown()
			rt.Repeat(rapid.StateMachineActions(m))
		})
	}
}

func TestRapidMIBStateMachine(t *testing.T) {
	rapid.Check(t, runMIBStateMachineProp(true))
}

func FuzzRapidMIBStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runMIBStateMachineProp(false)))
}

type testKulKey struct {
	proto    snmptest.AuthProtocol
	pass     string
	engineID string
}

type testPrivKulKey struct {
	authProto snmptest.AuthProtocol
	privProto snmptest.PrivProtocol
	pass      string
	engineID  string
}

var (
	testKulCache     sync.Map
	testPrivKulCache sync.Map
)

func refHashSpec(proto snmptest.AuthProtocol) (func() hash.Hash, int) {
	switch proto {
	case snmptest.AuthMD5:
		return md5.New, 12
	case snmptest.AuthSHA1:
		return sha1.New, 12
	case snmptest.AuthSHA224:
		return sha256.New224, 16
	case snmptest.AuthSHA256:
		return sha256.New, 24
	case snmptest.AuthSHA384:
		return sha512.New384, 32
	case snmptest.AuthSHA512:
		return sha512.New, 48
	default:
		return nil, 0
	}
}

func refLocalizedKey(proto snmptest.AuthProtocol, pass string, engineID []byte) []byte {
	key := testKulKey{proto: proto, pass: pass, engineID: string(engineID)}
	if v, ok := testKulCache.Load(key); ok {
		return v.([]byte)
	}
	newH, _ := refHashSpec(proto)
	h := newH()
	pw := []byte(pass)
	const expand = 1 << 20
	var chunk [64]byte
	pos := 0
	for n := 0; n < expand; n += len(chunk) {
		for i := range chunk {
			chunk[i] = pw[pos]
			pos++
			if pos == len(pw) {
				pos = 0
			}
		}
		h.Write(chunk[:])
	}
	ku := h.Sum(nil)

	lh := newH()
	lh.Write(ku)
	lh.Write(engineID)
	lh.Write(ku)
	kul := lh.Sum(nil)
	testKulCache.Store(key, kul)
	return kul
}

func refPrivKey(authProto snmptest.AuthProtocol, privProto snmptest.PrivProtocol, pass string, engineID []byte) []byte {
	var keyLen int
	switch privProto {
	case snmptest.PrivDES, snmptest.PrivAES128:
		keyLen = 16
	case snmptest.PrivAES192, snmptest.PrivAES192C:
		keyLen = 24
	case snmptest.PrivAES256, snmptest.PrivAES256C:
		keyLen = 32
	default:
		return nil
	}
	base := refLocalizedKey(authProto, pass, engineID)
	if len(base) >= keyLen {
		return bytes.Clone(base[:keyLen])
	}
	ck := testPrivKulKey{authProto: authProto, privProto: privProto, pass: pass, engineID: string(engineID)}
	if v, ok := testPrivKulCache.Load(ck); ok {
		return v.([]byte)
	}
	ext := bytes.Clone(base)
	switch privProto {
	case snmptest.PrivAES192, snmptest.PrivAES256:
		newH, _ := refHashSpec(authProto)
		for len(ext) < keyLen {
			h := newH()
			h.Write(ext)
			ext = append(ext, h.Sum(nil)...)
		}
	case snmptest.PrivAES192C, snmptest.PrivAES256C:
		prev := base
		for len(ext) < keyLen {
			next := refLocalizedKey(authProto, string(prev), engineID)
			ext = append(ext, next...)
			prev = next
		}
	}
	out := bytes.Clone(ext[:keyLen])
	testPrivKulCache.Store(ck, out)
	return out
}

func berLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n <= 0xff:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}

func berTLV(tag byte, body []byte) []byte {
	lenBytes := berLen(len(body))
	out := make([]byte, 0, 1+len(lenBytes)+len(body))
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, body...)
	return out
}

func berInt32(v int32) []byte {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], uint32(v))
	i := 0
	for i < 3 && ((tmp[i] == 0x00 && tmp[i+1]&0x80 == 0) || (tmp[i] == 0xff && tmp[i+1]&0x80 != 0)) {
		i++
	}
	return berTLV(0x02, tmp[i:])
}

func extractPlainScopedPDU(rt *rapid.T, pkt snmptest.Packet) []byte {
	plain := pkt.Clone()
	plain.Version = snmptest.Version3
	plain.V3 = &snmptest.V3Header{
		MsgID:           1,
		MaxSize:         65507,
		SecurityModel:   3,
		ContextEngineID: pkt.V3.ContextEngineID,
		ContextName:     pkt.V3.ContextName,
	}
	raw, err := plain.MarshalBinary()
	if err != nil {
		rt.Fatalf("MarshalBinary plain v3: %v", err)
	}
	pos := 1
	if raw[pos]&0x80 != 0 {
		pos += 1 + int(raw[pos]&0x7f)
	} else {
		pos++
	}
	for range 3 {
		pos++
		var l int
		if raw[pos]&0x80 != 0 {
			nb := int(raw[pos] & 0x7f)
			pos++
			for range nb {
				l = (l << 8) | int(raw[pos])
				pos++
			}
		} else {
			l = int(raw[pos])
			pos++
		}
		pos += l
	}
	return bytes.Clone(raw[pos:])
}

type rawV3Spec struct {
	msgID      int32
	flags      byte
	engineID   []byte
	boots      int32
	engTime    int32
	userName   string
	authProto  snmptest.AuthProtocol
	authPass   string
	macMode    int
	privProto  snmptest.PrivProtocol
	privPass   string
	privTamper int
	scopedPDU  []byte
	salt       uint64
}

func buildRawV3Message(spec rawV3Spec) []byte {
	var msgDataTLV []byte
	var privParams []byte

	wantEncrypt := (spec.flags&v3BitPriv != 0 && spec.privTamper != 3) || (spec.flags&v3BitPriv == 0 && spec.privTamper == 4)
	if wantEncrypt {
		saltBytes := make([]byte, 8)
		if spec.privProto == snmptest.PrivDES {
			binary.BigEndian.PutUint32(saltBytes[0:4], uint32(spec.boots))
			binary.BigEndian.PutUint32(saltBytes[4:8], uint32(spec.salt))
		} else {
			binary.BigEndian.PutUint64(saltBytes, spec.salt)
		}
		privParams = bytes.Clone(saltBytes)

		var ciphertext []byte
		if spec.privProto != snmptest.PrivNone && spec.authProto != snmptest.AuthNone && len(spec.engineID) > 0 {
			privKul := refPrivKey(spec.authProto, spec.privProto, spec.privPass, spec.engineID)
			switch spec.privProto {
			case snmptest.PrivDES:
				block, _ := des.NewCipher(privKul[:8])
				var iv [8]byte
				for i := range iv {
					iv[i] = privKul[8+i] ^ saltBytes[i]
				}
				padLen := len(spec.scopedPDU)
				if rem := padLen % 8; rem != 0 || padLen == 0 {
					padLen += 8 - rem
				}
				padded := make([]byte, padLen)
				copy(padded, spec.scopedPDU)
				ciphertext = make([]byte, padLen)
				cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(ciphertext, padded)
			case snmptest.PrivAES128, snmptest.PrivAES192, snmptest.PrivAES256, snmptest.PrivAES192C, snmptest.PrivAES256C:
				block, _ := aes.NewCipher(privKul)
				var iv [16]byte
				binary.BigEndian.PutUint32(iv[0:4], uint32(spec.boots))
				binary.BigEndian.PutUint32(iv[4:8], uint32(spec.engTime))
				copy(iv[8:16], saltBytes)
				ciphertext = make([]byte, len(spec.scopedPDU))
				cipher.NewCFBEncrypter(block, iv[:]).XORKeyStream(ciphertext, spec.scopedPDU)
			}
		} else {
			ciphertext = []byte{1, 2, 3, 4, 5, 6, 7, 8}
		}

		switch spec.privTamper {
		case 1:
			privParams = saltBytes[:4]
		case 2:
			privParams[0] ^= 0xff
		case 5:
			if spec.privProto == snmptest.PrivDES {
				ciphertext = ciphertext[:7]
			} else {
				ciphertext = nil
			}
		}
		msgDataTLV = berTLV(0x04, ciphertext)
	} else {
		msgDataTLV = spec.scopedPDU
	}

	var authParams []byte
	_, digestLen := refHashSpec(spec.authProto)
	if spec.flags&v3BitAuth != 0 && digestLen > 0 {
		if spec.macMode == 2 {
			authParams = make([]byte, digestLen-1)
		} else {
			authParams = make([]byte, digestLen)
		}
	}

	var globalBody []byte
	globalBody = append(globalBody, berInt32(spec.msgID)...)
	globalBody = append(globalBody, berInt32(65507)...)
	globalBody = append(globalBody, berTLV(0x04, []byte{spec.flags})...)
	globalBody = append(globalBody, berInt32(3)...)
	globalTLV := berTLV(0x30, globalBody)

	var usmBody []byte
	usmBody = append(usmBody, berTLV(0x04, spec.engineID)...)
	usmBody = append(usmBody, berInt32(spec.boots)...)
	usmBody = append(usmBody, berInt32(spec.engTime)...)
	usmBody = append(usmBody, berTLV(0x04, []byte(spec.userName))...)
	authTLV := berTLV(0x04, authParams)
	authRelInUSMBody := len(usmBody) + (len(authTLV) - len(authParams))
	usmBody = append(usmBody, authTLV...)
	usmBody = append(usmBody, berTLV(0x04, privParams)...)

	usmSeq := berTLV(0x30, usmBody)
	authRelInUSMSeq := (len(usmSeq) - len(usmBody)) + authRelInUSMBody
	secParamsTLV := berTLV(0x04, usmSeq)
	authRelInSecParams := (len(secParamsTLV) - len(usmSeq)) + authRelInUSMSeq

	var msgBody []byte
	msgBody = append(msgBody, berInt32(3)...)
	msgBody = append(msgBody, globalTLV...)
	secParamsOff := len(msgBody)
	msgBody = append(msgBody, secParamsTLV...)
	msgBody = append(msgBody, msgDataTLV...)

	raw := berTLV(0x30, msgBody)
	authOffset := (len(raw) - len(msgBody)) + secParamsOff + authRelInSecParams

	if spec.flags&v3BitAuth != 0 && digestLen > 0 && len(authParams) == digestLen && len(spec.engineID) > 0 {
		newH, _ := refHashSpec(spec.authProto)
		authKul := refLocalizedKey(spec.authProto, spec.authPass, spec.engineID)
		mac := hmac.New(newH, authKul)
		mac.Write(raw[:authOffset])
		mac.Write(make([]byte, digestLen))
		mac.Write(raw[authOffset+digestLen:])
		sum := mac.Sum(nil)[:digestLen]
		if spec.macMode == 1 {
			sum[0] ^= 0x80
		}
		copy(raw[authOffset:authOffset+digestLen], sum)
	}
	return raw
}

func readTLVField(b []byte, pos int) (tag byte, content []byte, next int) {
	tag = b[pos]
	pos++
	var length int
	if b[pos]&0x80 != 0 {
		nb := int(b[pos] & 0x7f)
		pos++
		for range nb {
			length = (length << 8) | int(b[pos])
			pos++
		}
	} else {
		length = int(b[pos])
		pos++
	}
	return tag, b[pos : pos+length], pos + length
}

func decodeBERInt32Test(b []byte) int32 {
	var v int64
	if len(b) > 0 && b[0]&0x80 != 0 {
		v = -1
	}
	for _, c := range b {
		v = (v << 8) | int64(c)
	}
	return int32(v)
}

func verifyAndDecodeRawV3Reply(rt *rapid.T, raw []byte, user *snmptest.V3User) snmptest.Packet {
	plain, err := snmptest.ParsePacket(raw)
	if err == nil {
		if plain.V3.Flags&v3BitAuth != 0 {
			if user == nil || user.AuthProtocol == snmptest.AuthNone {
				rt.Fatalf("authenticated reply received without auth user: %+v", plain)
			}
			verifyRawV3MAC(rt, raw, *user, plain.V3.AuthParams)
		}
		return plain
	}
	if !errors.Is(err, snmptest.ErrEncryptedPDU) {
		rt.Fatalf("ParsePacket v3 reply failed: %v", err)
	}
	if user == nil || user.PrivProtocol == snmptest.PrivNone {
		rt.Fatalf("encrypted reply received for non-priv user: %v", user)
	}

	_, top, _ := readTLVField(raw, 0)
	_, _, off := readTLVField(top, 0)
	_, globalBytes, off := readTLVField(top, off)
	_, secParams, off := readTLVField(top, off)
	msgTag, cipherBytes, _ := readTLVField(top, off)
	if msgTag != 0x04 {
		rt.Fatalf("encrypted msgData tag = 0x%02x, want 0x04", msgTag)
	}

	_, msgIDB, goff := readTLVField(globalBytes, 0)
	_, maxSzB, goff := readTLVField(globalBytes, goff)
	_, flagsB, _ := readTLVField(globalBytes, goff)

	_, usmBytes, _ := readTLVField(secParams, 0)
	_, engID, uoff := readTLVField(usmBytes, 0)
	_, bootsB, uoff := readTLVField(usmBytes, uoff)
	_, timeB, uoff := readTLVField(usmBytes, uoff)
	_, uNameB, uoff := readTLVField(usmBytes, uoff)
	_, authParams, uoff := readTLVField(usmBytes, uoff)
	_, privParams, _ := readTLVField(usmBytes, uoff)

	verifyRawV3MAC(rt, raw, *user, authParams)

	boots := decodeBERInt32Test(bootsB)
	engTime := decodeBERInt32Test(timeB)
	privKul := refPrivKey(user.AuthProtocol, user.PrivProtocol, user.PrivPass, engID)
	var decrypted []byte
	switch user.PrivProtocol {
	case snmptest.PrivDES:
		block, _ := des.NewCipher(privKul[:8])
		var iv [8]byte
		for i := range iv {
			iv[i] = privKul[8+i] ^ privParams[i]
		}
		decrypted = make([]byte, len(cipherBytes))
		cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(decrypted, cipherBytes)
		_, scopedContent, scopedEnd := readTLVField(decrypted, 0)
		_ = scopedContent
		decrypted = decrypted[:scopedEnd]
	case snmptest.PrivAES128, snmptest.PrivAES192, snmptest.PrivAES256, snmptest.PrivAES192C, snmptest.PrivAES256C:
		block, _ := aes.NewCipher(privKul)
		var iv [16]byte
		binary.BigEndian.PutUint32(iv[0:4], uint32(boots))
		binary.BigEndian.PutUint32(iv[4:8], uint32(engTime))
		copy(iv[8:16], privParams)
		decrypted = make([]byte, len(cipherBytes))
		cipher.NewCFBDecrypter(block, iv[:]).XORKeyStream(decrypted, cipherBytes)
	}

	plainWire := buildRawV3Message(rawV3Spec{
		msgID:     decodeBERInt32Test(msgIDB),
		flags:     0,
		engineID:  engID,
		boots:     boots,
		engTime:   engTime,
		userName:  string(uNameB),
		scopedPDU: decrypted,
	})
	decoded, derr := snmptest.ParsePacket(plainWire)
	if derr != nil {
		rt.Fatalf("ParsePacket decrypted ScopedPDU failed: %v", derr)
	}
	decoded.V3.MaxSize = decodeBERInt32Test(maxSzB)
	decoded.V3.Flags = flagsB[0]
	decoded.V3.AuthParams = bytes.Clone(authParams)
	decoded.V3.PrivParams = bytes.Clone(privParams)
	return decoded
}

func verifyRawV3MAC(rt *rapid.T, raw []byte, user snmptest.V3User, gotMAC []byte) {
	newH, digestLen := refHashSpec(user.AuthProtocol)
	if len(gotMAC) != digestLen {
		rt.Fatalf("reply MAC len = %d, want %d", len(gotMAC), digestLen)
	}
	idx := bytes.Index(raw, gotMAC)
	if idx < 0 {
		rt.Fatalf("reply MAC %x not found in wire packet", gotMAC)
	}
	zeroed := bytes.Clone(raw)
	clear(zeroed[idx : idx+digestLen])
	authKul := refLocalizedKey(user.AuthProtocol, user.AuthPass, user.EngineID)
	mac := hmac.New(newH, authKul)
	mac.Write(zeroed)
	wantMAC := mac.Sum(nil)[:digestLen]
	if subtle.ConstantTimeCompare(gotMAC, wantMAC) != 1 {
		rt.Fatalf("reply HMAC mismatch: got %x, want %x", gotMAC, wantMAC)
	}
}

func runV3USMInvariantsProp(rt *rapid.T) {
	rapid.SyncTest(rt, func(rt *rapid.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16201, 16202)
		defer cliConn.Close()

		agentEngineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x72, 0x61, 0x70, 0x69, 0x64}
		wrongEngineID := []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 0x77, 0x72, 0x6f, 0x6e, 0x67}

		agent := snmptest.NewUnstartedAgent(nil)
		agent.PacketConn = srvConn
		agent.SetEngineID(agentEngineID)
		agentBoots := int32(rapid.IntRange(1, 10).Draw(rt, "initBoots"))
		agent.SetEngineBoots(agentBoots)
		agent.Set(oidSysDescr, snmptest.OctetString("usm-target"))

		authProtos := []snmptest.AuthProtocol{
			snmptest.AuthMD5,
			snmptest.AuthSHA1,
			snmptest.AuthSHA224,
			snmptest.AuthSHA256,
			snmptest.AuthSHA384,
			snmptest.AuthSHA512,
		}
		privProtos := []snmptest.PrivProtocol{
			snmptest.PrivNone,
			snmptest.PrivDES,
			snmptest.PrivAES128,
			snmptest.PrivAES192,
			snmptest.PrivAES256,
			snmptest.PrivAES192C,
			snmptest.PrivAES256C,
		}

		ap := rapid.SampledFrom(authProtos).Draw(rt, "authProto")
		var registered []snmptest.V3User
		noAuthUser := snmptest.V3User{Name: "u-noauth", EngineID: agentEngineID}
		agent.SetUser(noAuthUser)
		registered = append(registered, noAuthUser)

		for _, pp := range privProtos {
			u := snmptest.V3User{
				Name:         fmt.Sprintf("u-%s-%s", ap, pp),
				AuthProtocol: ap,
				AuthPass:     "rapid-auth-secret",
				PrivProtocol: pp,
				PrivPass:     "rapid-priv-secret",
				EngineID:     agentEngineID,
			}
			if pp == snmptest.PrivNone {
				u.PrivPass = ""
			}
			agent.SetUser(u)
			registered = append(registered, u)
		}

		agent.Start()
		defer agent.Close()

		scopedGet := extractPlainScopedPDU(rt, snmptest.Packet{
			Version:   snmptest.Version3,
			PDUType:   snmptest.PDUGetRequest,
			RequestID: 77,
			VarBinds:  []snmptest.VarBind{{OID: snmptest.MustParseOID(oidSysDescr), Value: snmptest.Null()}},
			V3:        &snmptest.V3Header{ContextEngineID: agentEngineID},
		})

		counts := make(map[string]uint32)
		var elapsedSec int32
		var saltSeq uint64

		steps := rapid.IntRange(18, 32).Draw(rt, "steps")
		for step := range steps {
			prefix := fmt.Sprintf("s%d_", step)
			if adv := rapid.SampledFrom([]int32{0, 0, 1, 50, 150, 151, 200}).Draw(rt, prefix+"sleep"); adv > 0 {
				time.Sleep(time.Duration(adv) * time.Second)
				elapsedSec += adv
			}
			if rapid.IntRange(0, 14).Draw(rt, prefix+"latchCheck") == 0 {
				agentBoots = math.MaxInt32
				agent.SetEngineBoots(agentBoots)
			} else if agentBoots == math.MaxInt32 {
				agentBoots = 2
				agent.SetEngineBoots(agentBoots)
			}

			var user snmptest.V3User
			hasUser := true
			userName := ""
			if rapid.IntRange(0, 7).Draw(rt, prefix+"unknownUser") == 0 {
				hasUser = false
				userName = "ghost-user"
			} else {
				user = registered[rapid.IntRange(0, len(registered)-1).Draw(rt, prefix+"userIdx")]
				userName = user.Name
			}

			var reqEngineID []byte
			switch rapid.IntRange(0, 7).Draw(rt, prefix+"engMode") {
			case 0:
				reqEngineID = nil
			case 1:
				reqEngineID = wrongEngineID
			default:
				reqEngineID = agentEngineID
			}

			var flagAuth, flagPriv bool
			if hasUser && rapid.IntRange(0, 3).Draw(rt, prefix+"alignFlags") < 3 {
				flagAuth = user.AuthProtocol != snmptest.AuthNone
				flagPriv = user.PrivProtocol != snmptest.PrivNone
				if flagPriv && rapid.IntRange(0, 3).Draw(rt, prefix+"probeNoPriv") == 0 {
					flagPriv = false
				}
			} else {
				flagAuth = rapid.Bool().Draw(rt, prefix+"fAuth")
				flagPriv = rapid.Bool().Draw(rt, prefix+"fPriv")
			}
			reportable := rapid.IntRange(0, 4).Draw(rt, prefix+"rep") != 0

			var flags byte
			if flagAuth {
				flags |= v3BitAuth
			}
			if flagPriv {
				flags |= v3BitPriv
			}
			if reportable {
				flags |= v3BitReportable
			}

			macMode := rapid.SampledFrom([]int{0, 0, 0, 1, 2}).Draw(rt, prefix+"mac")
			bootsDelta := rapid.SampledFrom([]int32{0, 0, 0, 1, -1}).Draw(rt, prefix+"bDelta")
			timeDelta := rapid.SampledFrom([]int32{0, 0, -150, 150, -75, 75, -151, 151, -300, 300}).Draw(rt, prefix+"tDelta")
			privTamper := rapid.SampledFrom([]int{0, 0, 0, 1, 2, 3, 4, 5}).Draw(rt, prefix+"pTamper")

			reqBoots := agentBoots + bootsDelta
			reqTime := elapsedSec + timeDelta
			saltSeq++

			signProto := user.AuthProtocol
			signPass := user.AuthPass
			if !hasUser || signProto == snmptest.AuthNone {
				signProto = snmptest.AuthSHA256
				signPass = "fallback-auth"
			}
			encPrivProto := user.PrivProtocol
			encPrivPass := user.PrivPass
			if !hasUser || encPrivProto == snmptest.PrivNone {
				encPrivProto = snmptest.PrivAES128
				encPrivPass = "fallback-priv"
			}

			wire := buildRawV3Message(rawV3Spec{
				msgID:      int32(1000 + step),
				flags:      flags,
				engineID:   reqEngineID,
				boots:      reqBoots,
				engTime:    reqTime,
				userName:   userName,
				authProto:  signProto,
				authPass:   signPass,
				macMode:    macMode,
				privProto:  encPrivProto,
				privPass:   encPrivPass,
				privTamper: privTamper,
				scopedPDU:  scopedGet,
				salt:       saltSeq,
			})

			wantReportOID := ""
			wantReportAuth := false
			switch {
			case len(reqEngineID) == 0 || !bytes.Equal(reqEngineID, agentEngineID):
				wantReportOID = usmOIDUnknownEngineIDs
			case !hasUser:
				wantReportOID = usmOIDUnknownUserNames
			case (flagPriv && !flagAuth) ||
				(flagAuth && user.AuthProtocol == snmptest.AuthNone) ||
				(flagPriv && user.PrivProtocol == snmptest.PrivNone) ||
				(!flagAuth && !flagPriv && user.AuthProtocol != snmptest.AuthNone):
				wantReportOID = usmOIDUnsupportedSecLevels
			case flagAuth && macMode != 0:
				wantReportOID = usmOIDWrongDigests
			case flagAuth && (agentBoots == math.MaxInt32 || reqBoots < 0 || reqTime < 0 || reqBoots != agentBoots || timeDelta < -150 || timeDelta > 150):
				wantReportOID = usmOIDNotInTimeWindows
				wantReportAuth = true
			case user.PrivProtocol != snmptest.PrivNone && !flagPriv:
				wantReportOID = usmOIDUnsupportedSecLevels
			case flagPriv && (privTamper == 1 || privTamper == 2 || privTamper == 3 || privTamper == 5):
				wantReportOID = usmOIDDecryptionErrors
			case !flagPriv && privTamper == 4:
				wantReportOID = usmOIDDecryptionErrors
			}

			if wantReportOID != "" {
				counts[wantReportOID]++
			}

			prevReqCount := len(agent.Requests())
			if err := cliConn.SetDeadline(time.Time{}); err != nil {
				rt.Fatalf("clear SetDeadline: %v", err)
			}
			if _, err := cliConn.Write(wire); err != nil {
				rt.Fatalf("Write step %d: %v", step, err)
			}
			synctest.Wait()

			reqs := agent.Requests()
			if len(reqs) != prevReqCount+1 {
				rt.Fatalf("step %d: recorded requests = %d, want %d", step, len(reqs), prevReqCount+1)
			}
			rec := reqs[len(reqs)-1]
			wantAuthed := wantReportOID == ""
			wantDiscovery := wantReportOID == usmOIDUnknownEngineIDs && len(reqEngineID) == 0
			if rec.Authenticated != wantAuthed || rec.IsDiscovery != wantDiscovery {
				rt.Fatalf("step %d: RecordedRequest Auth/Disc = (%v, %v), want (%v, %v) for report=%q",
					step, rec.Authenticated, rec.IsDiscovery, wantAuthed, wantDiscovery, wantReportOID)
			}

			if wantReportOID != "" && !reportable {
				if err := cliConn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
					rt.Fatalf("SetReadDeadline: %v", err)
				}
				elapsedSec += 0
				buf := make([]byte, 2048)
				if n, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
					rt.Fatalf("step %d: non-reportable failure (%s) emitted %d-byte reply (err=%v)", step, wantReportOID, n, err)
				}
				time.Sleep(980 * time.Millisecond)
				elapsedSec++
				continue
			}

			if err := cliConn.SetDeadline(time.Now().Add(time.Second)); err != nil {
				rt.Fatalf("SetDeadline: %v", err)
			}
			buf := make([]byte, 65536)
			n, err := cliConn.Read(buf)
			if err != nil {
				rt.Fatalf("step %d: Read reply (wantReport=%q): %v", step, wantReportOID, err)
			}

			if wantReportOID != "" {
				var verifyUser *snmptest.V3User
				if wantReportAuth {
					uCopy := user
					verifyUser = &uCopy
				}
				rep := verifyAndDecodeRawV3Reply(rt, buf[:n], verifyUser)
				if rep.PDUType != snmptest.PDUReport || len(rep.VarBinds) != 1 {
					rt.Fatalf("step %d: expected Report(%s), got %+v", step, wantReportOID, rep)
				}
				if rep.VarBinds[0].OID.String() != wantReportOID {
					rt.Fatalf("step %d: Report OID = %s, want %s", step, rep.VarBinds[0].OID, wantReportOID)
				}
				gotCnt, ok := rep.VarBinds[0].Value.Uint32()
				if !ok || gotCnt != counts[wantReportOID] {
					rt.Fatalf("step %d: Report(%s) counter = (%d, %v), want %d",
						step, wantReportOID, gotCnt, ok, counts[wantReportOID])
				}
				wantFlags := byte(0)
				if wantReportAuth {
					wantFlags = v3BitAuth
				}
				if rep.V3.Flags != wantFlags || !bytes.Equal(rep.V3.EngineID, agentEngineID) ||
					rep.V3.EngineBoots != agentBoots || rep.V3.EngineTime != elapsedSec {
					rt.Fatalf("step %d: Report header = %+v, want flags=0x%02x boots=%d time=%d",
						step, rep.V3, wantFlags, agentBoots, elapsedSec)
				}
				continue
			}

			uCopy := user
			resp := verifyAndDecodeRawV3Reply(rt, buf[:n], &uCopy)
			if resp.PDUType != snmptest.PDUGetResponse || len(resp.VarBinds) != 1 || resp.VarBinds[0].Value.String() != "usm-target" {
				rt.Fatalf("step %d: expected valid GetResponse, got %+v", step, resp)
			}
			wantRespFlags := flags & (v3BitAuth | v3BitPriv)
			if resp.V3.Flags != wantRespFlags {
				rt.Fatalf("step %d: response flags = 0x%02x, want 0x%02x", step, resp.V3.Flags, wantRespFlags)
			}
		}
	})
}

func TestRapidV3USMInvariants(t *testing.T) {
	rapid.Check(t, runV3USMInvariantsProp)
}

func FuzzRapidV3USMInvariants(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runV3USMInvariantsProp))
}

func valueToGoSNMPPDU(oid string, v snmptest.Value) gosnmp.SnmpPDU {
	switch v.Type() {
	case snmptest.TypeInteger:
		iv, _ := v.Int32()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Integer, Value: int(iv)}
	case snmptest.TypeOctetString:
		b, _ := v.Bytes()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.OctetString, Value: b}
	case snmptest.TypeObjectIdentifier:
		ov, _ := v.OID()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.ObjectIdentifier, Value: "." + ov.String()}
	case snmptest.TypeIPAddress:
		ip, _ := v.IP()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.IPAddress, Value: ip.String()}
	case snmptest.TypeCounter32:
		uv, _ := v.Uint32()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Counter32, Value: uint(uv)}
	case snmptest.TypeGauge32:
		uv, _ := v.Uint32()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Gauge32, Value: uint(uv)}
	case snmptest.TypeTimeTicks:
		uv, _ := v.Uint32()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.TimeTicks, Value: uv}
	case snmptest.TypeCounter64:
		uv, _ := v.Uint64()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Counter64, Value: uv}
	case snmptest.TypeOpaque:
		b, _ := v.Bytes()
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Opaque, Value: b}
	case snmptest.TypeNull:
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.Null, Value: nil}
	case snmptest.TypeNoSuchObject:
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchObject, Value: nil}
	case snmptest.TypeNoSuchInstance:
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.NoSuchInstance, Value: nil}
	case snmptest.TypeEndOfMibView:
		return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView, Value: nil}
	default:
		panic(fmt.Sprintf("unsupported ValueType %v", v.Type()))
	}
}

func assertGoSNMPVariableEquals(rt *rapid.T, label string, got gosnmp.SnmpPDU, wantOID snmptest.OID, wantVal snmptest.Value) {
	if trimDot(got.Name) != wantOID.String() {
		rt.Fatalf("%s: OID = %q, want %q", label, trimDot(got.Name), wantOID.String())
	}
	switch wantVal.Type() {
	case snmptest.TypeInteger:
		want, _ := wantVal.Int32()
		if got.Type != gosnmp.Integer || got.Value != int(want) {
			rt.Fatalf("%s: Integer = (%v, %#v), want %d", label, got.Type, got.Value, want)
		}
	case snmptest.TypeOctetString:
		want, _ := wantVal.Bytes()
		gotB, ok := got.Value.([]byte)
		if got.Type != gosnmp.OctetString || !ok || !bytes.Equal(gotB, want) {
			rt.Fatalf("%s: OctetString = (%v, %x), want %x", label, got.Type, got.Value, want)
		}
	case snmptest.TypeObjectIdentifier:
		want, _ := wantVal.OID()
		gotS, ok := got.Value.(string)
		if got.Type != gosnmp.ObjectIdentifier || !ok || trimDot(gotS) != want.String() {
			rt.Fatalf("%s: OIDValue = (%v, %#v), want %s", label, got.Type, got.Value, want)
		}
	case snmptest.TypeIPAddress:
		want, _ := wantVal.IP()
		if got.Type != gosnmp.IPAddress || got.Value != want.String() {
			rt.Fatalf("%s: IPAddress = (%v, %#v), want %s", label, got.Type, got.Value, want)
		}
	case snmptest.TypeCounter32:
		want, _ := wantVal.Uint32()
		if got.Type != gosnmp.Counter32 || got.Value != uint(want) {
			rt.Fatalf("%s: Counter32 = (%v, %#v), want %d", label, got.Type, got.Value, want)
		}
	case snmptest.TypeGauge32:
		want, _ := wantVal.Uint32()
		if got.Type != gosnmp.Gauge32 || got.Value != uint(want) {
			rt.Fatalf("%s: Gauge32 = (%v, %#v), want %d", label, got.Type, got.Value, want)
		}
	case snmptest.TypeTimeTicks:
		want, _ := wantVal.Uint32()
		if got.Type != gosnmp.TimeTicks || got.Value != want {
			rt.Fatalf("%s: TimeTicks = (%v, %#v), want %d", label, got.Type, got.Value, want)
		}
	case snmptest.TypeCounter64:
		want, _ := wantVal.Uint64()
		if got.Type != gosnmp.Counter64 || got.Value != want {
			rt.Fatalf("%s: Counter64 = (%v, %#v), want %d", label, got.Type, got.Value, want)
		}
	case snmptest.TypeOpaque:
		want, _ := wantVal.Bytes()
		gotB, ok := got.Value.([]byte)
		if got.Type != gosnmp.Opaque || !ok || !bytes.Equal(gotB, want) {
			rt.Fatalf("%s: Opaque = (%v, %x), want %x", label, got.Type, got.Value, want)
		}
	case snmptest.TypeNull:
		if got.Type != gosnmp.Null || got.Value != nil {
			rt.Fatalf("%s: Null = (%v, %#v), want (Null, nil)", label, got.Type, got.Value)
		}
	case snmptest.TypeNoSuchObject:
		if got.Type != gosnmp.NoSuchObject {
			rt.Fatalf("%s: type = %v, want NoSuchObject", label, got.Type)
		}
	case snmptest.TypeNoSuchInstance:
		if got.Type != gosnmp.NoSuchInstance {
			rt.Fatalf("%s: type = %v, want NoSuchInstance", label, got.Type)
		}
	case snmptest.TypeEndOfMibView:
		if got.Type != gosnmp.EndOfMibView {
			rt.Fatalf("%s: type = %v, want EndOfMibView", label, got.Type)
		}
	default:
		rt.Fatalf("%s: unhandled ValueType %v", label, wantVal.Type())
	}
}

func drawAllTypesBatch(rt *rapid.T, basePrefix snmptest.OID) []refEntry {
	constructors := []func(*rapid.T, int) snmptest.Value{
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.Integer(rapid.Int32().Draw(rt, "v_int"))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			sz := rapid.SampledFrom([]int{0, 1, 5, 135}).Draw(rt, "v_oct_len")
			return snmptest.Bytes(rapid.SliceOfN(rapid.Byte(), sz, sz).Draw(rt, "v_oct"))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.OIDValue(drawSubtreeOID(rt, "v_oid"))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.IPAddress(netip.AddrFrom4([4]byte{
				rapid.Byte().Draw(rt, "ip0"),
				rapid.Byte().Draw(rt, "ip1"),
				rapid.Byte().Draw(rt, "ip2"),
				rapid.Byte().Draw(rt, "ip3"),
			}))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.Counter32(rapid.Uint32().Draw(rt, "v_c32"))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.Gauge32(rapid.Uint32().Draw(rt, "v_g32"))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.TimeTicks(rapid.Uint32().Draw(rt, "v_tt"))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.Counter64(rapid.Uint64().Draw(rt, "v_c64"))
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			b := rapid.SliceOfN(rapid.Byte(), 1, 16).Draw(rt, "v_opq")
			if b[0] == 0x9f {
				b[0] = 0x9e
			}
			return snmptest.Opaque(b)
		},
		func(rt *rapid.T, _ int) snmptest.Value {
			return snmptest.Null()
		},
	}

	seen := make(map[string]refEntry)
	for idx, fn := range constructors {
		col := uint32(idx + 1)
		row := rapid.SampledFrom([]uint32{0, 1, 2, 10, 25}).Draw(rt, fmt.Sprintf("row_%d", idx))
		oid := append(basePrefix.Clone(), col, row)
		seen[oid.String()] = refEntry{oid: oid, val: fn(rt, idx)}
	}
	extra := rapid.IntRange(0, 4).Draw(rt, "extra")
	for i := range extra {
		col := uint32(rapid.IntRange(1, 12).Draw(rt, fmt.Sprintf("ecol_%d", i)))
		row := rapid.SampledFrom([]uint32{0, 1, 2, 3, 10, 20}).Draw(rt, fmt.Sprintf("erow_%d", i))
		oid := append(basePrefix.Clone(), col, row)
		seen[oid.String()] = refEntry{oid: oid, val: drawStandardValue(rt, fmt.Sprintf("eval_%d", i))}
	}

	out := make([]refEntry, 0, len(seen))
	for _, e := range seen {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b refEntry) int {
		return a.oid.Compare(b.oid)
	})
	return out
}

func TestRapidGosnmpInterop(t *testing.T) {
	t.Run("ber_wire_codec_parity", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			tree := drawAllTypesBatch(rt, snmptest.OID{1, 3, 6, 1, 4, 1, 77777})
			vbs := make([]snmptest.VarBind, 0, len(tree)+3)
			for _, e := range tree {
				vbs = append(vbs, snmptest.VarBind{OID: e.oid, Value: e.val})
			}
			if rapid.Bool().Draw(rt, "withExceptions") {
				vbs = append(vbs,
					snmptest.VarBind{OID: snmptest.OID{1, 3, 6, 1, 4, 1, 77777, 99, 0}, Value: snmptest.NoSuchObject()},
					snmptest.VarBind{OID: snmptest.OID{1, 3, 6, 1, 4, 1, 77777, 1, 99}, Value: snmptest.NoSuchInstance()},
					snmptest.VarBind{OID: snmptest.OID{2, 999, 0}, Value: snmptest.EndOfMibView()},
				)
			}

			comm := string(rapid.SliceOfN(rapid.ByteRange('a', 'z'), 1, 10).Draw(rt, "comm"))
			reqID := int32(rapid.IntRange(1, math.MaxInt32).Draw(rt, "reqID"))
			pkt := snmptest.Packet{
				Version:   snmptest.Version2c,
				Community: comm,
				PDUType:   snmptest.PDUGetResponse,
				RequestID: reqID,
				VarBinds:  vbs,
			}

			wire, err := pkt.MarshalBinary()
			if err != nil {
				rt.Fatalf("snmptest.MarshalBinary: %v", err)
			}
			codec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: comm}
			gpkt, err := codec.SnmpDecodePacket(wire)
			if err != nil {
				rt.Fatalf("gosnmp.SnmpDecodePacket: %v", err)
			}
			if gpkt.Version != gosnmp.Version2c || gpkt.Community != comm ||
				gpkt.PDUType != gosnmp.GetResponse || int32(gpkt.RequestID) != reqID {
				rt.Fatalf("gosnmp header mismatch: %+v", gpkt)
			}
			if len(gpkt.Variables) != len(vbs) {
				rt.Fatalf("len(gpkt.Variables) = %d, want %d", len(gpkt.Variables), len(vbs))
			}
			for i, vb := range vbs {
				assertGoSNMPVariableEquals(rt, fmt.Sprintf("snmptest->gosnmp[%d]", i), gpkt.Variables[i], vb.OID, vb.Value)
			}

			gpdus := make([]gosnmp.SnmpPDU, len(vbs))
			for i, vb := range vbs {
				gpdus[i] = valueToGoSNMPPDU("."+vb.OID.String(), vb.Value)
			}
			gwire, err := codec.SnmpEncodePacket(gosnmp.GetResponse, gpdus, 0, 0)
			if err != nil {
				rt.Fatalf("gosnmp.SnmpEncodePacket: %v", err)
			}
			spkt, err := snmptest.ParsePacket(gwire)
			if err != nil {
				rt.Fatalf("snmptest.ParsePacket(gosnmp wire): %v", err)
			}
			if spkt.Version != snmptest.Version2c || spkt.Community != comm || spkt.PDUType != snmptest.PDUGetResponse {
				rt.Fatalf("snmptest decoded gosnmp header mismatch: %+v", spkt)
			}
			assertVarBindsMatch(rt, "gosnmp->snmptest", spkt.VarBinds, vbs)
		})
	})

	t.Run("live_agent_v2c_and_v3_interop", func(t *testing.T) {
		agent := snmptest.NewAgent(t)
		agent.SetCommunity(testWriteCommunity)

		users := []struct {
			user  snmptest.V3User
			flags gosnmp.SnmpV3MsgFlags
			usm   *gosnmp.UsmSecurityParameters
		}{
			{
				user:  snmptest.V3User{Name: "rapid-none"},
				flags: gosnmp.NoAuthNoPriv,
				usm:   &gosnmp.UsmSecurityParameters{UserName: "rapid-none"},
			},
			{
				user: snmptest.V3User{
					Name:         "rapid-sha256",
					AuthProtocol: snmptest.AuthSHA256,
					AuthPass:     testAuthPass,
				},
				flags: gosnmp.AuthNoPriv,
				usm: &gosnmp.UsmSecurityParameters{
					UserName:                 "rapid-sha256",
					AuthenticationProtocol:   gosnmp.SHA256,
					AuthenticationPassphrase: testAuthPass,
				},
			},
			{
				user: snmptest.V3User{
					Name:         "rapid-md5-des",
					AuthProtocol: snmptest.AuthMD5,
					AuthPass:     testAuthPass,
					PrivProtocol: snmptest.PrivDES,
					PrivPass:     testPrivPass,
				},
				flags: gosnmp.AuthPriv,
				usm: &gosnmp.UsmSecurityParameters{
					UserName:                 "rapid-md5-des",
					AuthenticationProtocol:   gosnmp.MD5,
					AuthenticationPassphrase: testAuthPass,
					PrivacyProtocol:          gosnmp.DES,
					PrivacyPassphrase:        testPrivPass,
				},
			},
			{
				user: snmptest.V3User{
					Name:         "rapid-sha512-aes",
					AuthProtocol: snmptest.AuthSHA512,
					AuthPass:     testAuthPass,
					PrivProtocol: snmptest.PrivAES128,
					PrivPass:     testPrivPass,
				},
				flags: gosnmp.AuthPriv,
				usm: &gosnmp.UsmSecurityParameters{
					UserName:                 "rapid-sha512-aes",
					AuthenticationProtocol:   gosnmp.SHA512,
					AuthenticationPassphrase: testAuthPass,
					PrivacyProtocol:          gosnmp.AES,
					PrivacyPassphrase:        testPrivPass,
				},
			},
			{
				user: snmptest.V3User{
					Name:         "rapid-sha1-aes256",
					AuthProtocol: snmptest.AuthSHA1,
					AuthPass:     testAuthPass,
					PrivProtocol: snmptest.PrivAES256,
					PrivPass:     testPrivPass,
				},
				flags: gosnmp.AuthPriv,
				usm: &gosnmp.UsmSecurityParameters{
					UserName:                 "rapid-sha1-aes256",
					AuthenticationProtocol:   gosnmp.SHA,
					AuthenticationPassphrase: testAuthPass,
					PrivacyProtocol:          gosnmp.AES256,
					PrivacyPassphrase:        testPrivPass,
				},
			},
			{
				user: snmptest.V3User{
					Name:         "rapid-sha1-aes256c",
					AuthProtocol: snmptest.AuthSHA1,
					AuthPass:     testAuthPass,
					PrivProtocol: snmptest.PrivAES256C,
					PrivPass:     testPrivPass,
				},
				flags: gosnmp.AuthPriv,
				usm: &gosnmp.UsmSecurityParameters{
					UserName:                 "rapid-sha1-aes256c",
					AuthenticationProtocol:   gosnmp.SHA,
					AuthenticationPassphrase: testAuthPass,
					PrivacyProtocol:          gosnmp.AES256C,
					PrivacyPassphrase:        testPrivPass,
				},
			},
		}

		clients := make([]*gosnmp.GoSNMP, 0, 1+len(users))
		clients = append(clients, newV2cClient(t, agent, testWriteCommunity))
		for _, u := range users {
			agent.SetUser(u.user)
			clients = append(clients, newV3Client(t, agent.Host(), agent.Port(), u.flags, u.usm, 2*time.Second, 0))
		}

		rootPrefix := snmptest.OID{1, 3, 6, 1, 4, 1, 77777}
		rootStr := rootPrefix.String()

		rapid.Check(t, func(rt *rapid.T) {
			tree := drawAllTypesBatch(rt, rootPrefix)
			for _, e := range tree {
				agent.SetOID(e.oid, e.val)
			}
			defer func() {
				for _, e := range tree {
					agent.Delete(e.oid.String())
				}
			}()

			cli := clients[rapid.IntRange(0, len(clients)-1).Draw(rt, "clientIdx")]

			missingSibling := append(tree[0].oid[:len(tree[0].oid)-1].Clone(), 9999)
			missingObject := snmptest.OID{1, 3, 6, 1, 4, 1, 66666, 1, 0}
			queryOIDs := make([]string, 0, len(tree)+2)
			for _, e := range tree {
				queryOIDs = append(queryOIDs, e.oid.String())
			}
			queryOIDs = append(queryOIDs, missingSibling.String(), missingObject.String())

			gotPkt, err := cli.Get(queryOIDs)
			if err != nil {
				rt.Fatalf("gosnmp Get error: %v", err)
			}
			if gotPkt.Error != gosnmp.NoError || len(gotPkt.Variables) != len(queryOIDs) {
				rt.Fatalf("gosnmp Get = (err=%v, vars=%d), want (NoError, %d)", gotPkt.Error, len(gotPkt.Variables), len(queryOIDs))
			}
			for i, e := range tree {
				assertGoSNMPVariableEquals(rt, fmt.Sprintf("live Get[%d]", i), gotPkt.Variables[i], e.oid, e.val)
			}
			assertGoSNMPVariableEquals(rt, "live NoSuchInstance", gotPkt.Variables[len(tree)], missingSibling, snmptest.NoSuchInstance())
			assertGoSNMPVariableEquals(rt, "live NoSuchObject", gotPkt.Variables[len(tree)+1], missingObject, snmptest.NoSuchObject())

			cli.MaxRepetitions = uint32(rapid.IntRange(2, 6).Draw(rt, "maxRep"))
			walked, err := cli.BulkWalkAll(rootStr)
			if err != nil {
				rt.Fatalf("gosnmp BulkWalkAll error: %v", err)
			}
			if len(walked) != len(tree) {
				rt.Fatalf("BulkWalkAll len = %d, want %d", len(walked), len(tree))
			}
			for i, e := range tree {
				assertGoSNMPVariableEquals(rt, fmt.Sprintf("BulkWalkAll[%d]", i), walked[i], e.oid, e.val)
			}

			// 3. Set random Value types via gosnmp (excluding raw Opaque, which gosnmp.Set rejects client-side)
			// and read back via both Agent.Get and gosnmp.Get.
			target := tree[rapid.IntRange(0, len(tree)-1).Draw(rt, "setTarget")]
			newVal := drawStandardValue(rt, "newSetVal")
			if newVal.Type() == snmptest.TypeOpaque {
				b, _ := newVal.Bytes()
				newVal = snmptest.Bytes(b)
			}
			setResp, err := cli.Set([]gosnmp.SnmpPDU{valueToGoSNMPPDU(target.oid.String(), newVal)})
			if newVal.Type() == snmptest.TypeNull {
				if err != nil || setResp.Error != gosnmp.WrongType {
					rt.Fatalf("gosnmp Set(Null) = (%+v, %v), want WrongType", setResp, err)
				}
				newVal = target.val
			} else if err != nil || setResp.Error != gosnmp.NoError {
				rt.Fatalf("gosnmp Set(%v) = (%+v, %v)", newVal.Type(), setResp, err)
			}
			stored, ok := agent.Get(target.oid.String())
			if !ok || !stored.Equal(newVal) {
				rt.Fatalf("Agent.Get after gosnmp Set = (%v, %v), want %v", stored, ok, newVal)
			}
			verifyGet, err := cli.Get([]string{target.oid.String()})
			if err != nil || len(verifyGet.Variables) != 1 {
				rt.Fatalf("gosnmp Get after Set: (%+v, %v)", verifyGet, err)
			}
			assertGoSNMPVariableEquals(rt, "Get after Set", verifyGet.Variables[0], target.oid, newVal)
		})
	})
}
