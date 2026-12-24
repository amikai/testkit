package snmp_test

import (
	"fmt"
	"math"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/snmptest"
	"github.com/amikai/testkit/wiretest"
)

type metaSNMPTB interface {
	Helper()
	Fatalf(string, ...any)
}

func TestMetamorphicSNMPGetBulkUnrollsToIterativeGetNext(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		srvConn, cliConn := wiretest.NewPacketPair(16201, 16202)
		agent := snmptest.NewUnstartedAgent(nil)
		agent.Conn = srvConn
		agent.SetReadCommunity(testReadCommunity)
		agent.Start()
		defer func() {
			_ = cliConn.Close()
			agent.Close()
		}()

		entryCount := rapid.IntRange(0, 25).Draw(rt, "entryCount")
		populatedOIDs := make([]snmptest.OID, 0, entryCount)
		for i := range entryCount {
			oid := metaDrawSNMPMIBOID(rt, fmt.Sprintf("mib_%d", i))
			val := metaDrawSNMPMIBValue(rt, fmt.Sprintf("val_%d", i))
			agent.SetOID(oid, val)
			populatedOIDs = append(populatedOIDs, oid)
		}

		reqCount := rapid.IntRange(1, 6).Draw(rt, "reqCount")
		reqOIDs := make([]snmptest.OID, reqCount)
		reqVarBinds := make([]snmptest.VarBind, reqCount)
		for i := range reqCount {
			oid := metaDrawSNMPQueryOID(rt, populatedOIDs, fmt.Sprintf("req_%d", i))
			reqOIDs[i] = oid
			reqVarBinds[i] = snmptest.VarBind{OID: oid.Clone(), Value: snmptest.Null()}
		}

		nonRepeaters := int32(rapid.IntRange(0, 8).Draw(rt, "nonRepeaters"))
		maxRepetitions := int32(rapid.IntRange(0, 8).Draw(rt, "maxRepetitions"))

		var nextReqID int32 = 100
		sendPDU := func(pkt snmptest.Packet) snmptest.Packet {
			nextReqID++
			pkt.Version = snmptest.Version2c
			pkt.Community = testReadCommunity
			pkt.RequestID = nextReqID
			return metaExchangeSNMP(rt, cliConn, pkt)
		}

		bulkResp := sendPDU(snmptest.Packet{
			PDUType:        snmptest.PDUGetBulkRequest,
			NonRepeaters:   nonRepeaters,
			MaxRepetitions: maxRepetitions,
			VarBinds:       reqVarBinds,
		})
		if bulkResp.ErrorStatus != snmptest.ErrNoError || bulkResp.ErrorIndex != 0 {
			rt.Fatalf("GetBulk returned unexpected error: status=%v index=%d", bulkResp.ErrorStatus, bulkResp.ErrorIndex)
		}

		n := min(max(int(nonRepeaters), 0), len(reqOIDs))
		r := len(reqOIDs) - n
		m := max(int(maxRepetitions), 0)

		var unrolled []snmptest.VarBind
		for i := range n {
			gnResp := sendPDU(snmptest.Packet{
				PDUType:  snmptest.PDUGetNextRequest,
				VarBinds: []snmptest.VarBind{{OID: reqOIDs[i].Clone(), Value: snmptest.Null()}},
			})
			if gnResp.ErrorStatus != snmptest.ErrNoError || len(gnResp.VarBinds) != 1 {
				rt.Fatalf("non-repeater[%d] GetNext failed: %+v", i, gnResp)
			}
			unrolled = append(unrolled, gnResp.VarBinds[0])
		}

		if r > 0 && m > 0 {
			cursors := make([]snmptest.OID, r)
			for j := range r {
				cursors[j] = reqOIDs[n+j].Clone()
			}
			ended := make([]bool, r)

			for range m {
				row := make([]snmptest.VarBind, r)
				allEnded := true
				for j := range r {
					if ended[j] {
						row[j] = snmptest.VarBind{
							OID:   cursors[j].Clone(),
							Value: snmptest.EndOfMibView(),
						}
						continue
					}
					gnResp := sendPDU(snmptest.Packet{
						PDUType:  snmptest.PDUGetNextRequest,
						VarBinds: []snmptest.VarBind{{OID: cursors[j].Clone(), Value: snmptest.Null()}},
					})
					if gnResp.ErrorStatus != snmptest.ErrNoError || len(gnResp.VarBinds) != 1 {
						rt.Fatalf("repeater[%d] GetNext failed: %+v", j, gnResp)
					}
					vb := gnResp.VarBinds[0]
					row[j] = vb
					cursors[j] = vb.OID.Clone()
					if vb.Value.Type() == snmptest.TypeEndOfMibView {
						ended[j] = true
					} else {
						allEnded = false
					}
				}
				unrolled = append(unrolled, row...)
				if allEnded {
					break
				}
			}
		}

		unrolledWire, err := snmptest.MarshalPacket(snmptest.Packet{
			Version:   snmptest.Version2c,
			Community: testReadCommunity,
			PDUType:   snmptest.PDUGetResponse,
			RequestID: bulkResp.RequestID,
			VarBinds:  unrolled,
		})
		if err != nil {
			rt.Fatalf("MarshalPacket(unrolled): %v", err)
		}

		if len(unrolledWire) < 8192 {
			metaAssertEqualVarBinds(rt, bulkResp.VarBinds, unrolled)
		}
	})
}

func metaExchangeSNMP(tb metaSNMPTB, cliConn *wiretest.PacketConn, req snmptest.Packet) snmptest.Packet {
	tb.Helper()
	wire, err := snmptest.MarshalPacket(req)
	if err != nil {
		tb.Fatalf("MarshalPacket: %v", err)
	}
	if err := cliConn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		tb.Fatalf("SetDeadline: %v", err)
	}
	if _, err := cliConn.Write(wire); err != nil {
		tb.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 65536)
	n, err := cliConn.Read(buf)
	if err != nil {
		tb.Fatalf("Read: %v", err)
	}
	resp, err := snmptest.UnmarshalPacket(buf[:n])
	if err != nil {
		tb.Fatalf("UnmarshalPacket: %v", err)
	}
	if resp.PDUType != snmptest.PDUGetResponse || resp.RequestID != req.RequestID {
		tb.Fatalf("unexpected response envelope: got %+v, req %+v", resp, req)
	}
	return resp
}

func metaDrawSNMPMIBOID(rt *rapid.T, label string) snmptest.OID {
	switch rapid.IntRange(0, 4).Draw(rt, label+"_tree") {
	case 0:
		second := uint32(rapid.IntRange(0, 39).Draw(rt, label+"_a1"))
		third := uint32(rapid.IntRange(0, 5).Draw(rt, label+"_a2"))
		return snmptest.OID{0, second, third}
	case 1:
		leaf := uint32(rapid.IntRange(1, 9).Draw(rt, label+"_sys"))
		return snmptest.OID{1, 3, 6, 1, 2, 1, 1, leaf, 0}
	case 2:
		col := uint32(rapid.IntRange(1, 4).Draw(rt, label+"_c1"))
		row := uint32(rapid.IntRange(1, 12).Draw(rt, label+"_r1"))
		return snmptest.OID{1, 3, 6, 1, 4, 1, 88888, col, row}
	case 3:
		tbl := uint32(rapid.IntRange(1, 3).Draw(rt, label+"_t2"))
		idx := uint32(rapid.IntRange(0, 20).Draw(rt, label+"_i2"))
		sub := uint32(rapid.IntRange(0, 3).Draw(rt, label+"_s2"))
		return snmptest.OID{1, 3, 6, 1, 4, 1, 99999, tbl, idx, sub}
	default:
		branch := uint32(rapid.IntRange(100, 500).Draw(rt, label+"_b3"))
		inst := uint32(rapid.IntRange(0, 5).Draw(rt, label+"_n3"))
		return snmptest.OID{2, branch, inst}
	}
}

func metaDrawSNMPQueryOID(rt *rapid.T, populated []snmptest.OID, label string) snmptest.OID {
	if len(populated) == 0 {
		return metaDrawSNMPMIBOID(rt, label)
	}
	base := populated[rapid.IntRange(0, len(populated)-1).Draw(rt, label+"_pick")]
	switch rapid.IntRange(0, 5).Draw(rt, label+"_qmode") {
	case 0:
		return base.Clone()
	case 1:
		if len(base) > 2 {
			return base[:len(base)-1].Clone()
		}
		return snmptest.OID{0, 0}
	case 2:
		return append(base.Clone(), 0)
	case 3:
		next := base.Clone()
		next[len(next)-1]++
		if len(next) == 2 && next[0] < 2 && next[1] >= 40 {
			next[1] = 39
		}
		return next
	case 4:
		return snmptest.OID{2, 999999, 999999}
	default:
		return metaDrawSNMPMIBOID(rt, label+"_fresh")
	}
}

func metaDrawSNMPMIBValue(rt *rapid.T, label string) snmptest.Value {
	switch rapid.IntRange(0, 6).Draw(rt, label+"_vtype") {
	case 0:
		v := rapid.SampledFrom([]int32{math.MinInt32, -100, -1, 0, 1, 42, math.MaxInt32}).Draw(rt, label+"_i32")
		if rapid.Bool().Draw(rt, label+"_i32any") {
			v = rapid.Int32().Draw(rt, label+"_i32r")
		}
		return snmptest.Integer(v)
	case 1:
		raw := rapid.SliceOfN(rapid.Byte(), 0, 32).Draw(rt, label+"_oct")
		return snmptest.Bytes(raw)
	case 2:
		return snmptest.OIDValue(metaDrawSNMPMIBOID(rt, label+"_oid"))
	case 3:
		return snmptest.Counter32(rapid.Uint32().Draw(rt, label+"_c32"))
	case 4:
		return snmptest.Counter64(rapid.Uint64().Draw(rt, label+"_c64"))
	case 5:
		return snmptest.IPv4(
			rapid.Byte().Draw(rt, label+"_ip0"),
			rapid.Byte().Draw(rt, label+"_ip1"),
			rapid.Byte().Draw(rt, label+"_ip2"),
			rapid.Byte().Draw(rt, label+"_ip3"),
		)
	default:
		return snmptest.TimeTicks(rapid.Uint32().Draw(rt, label+"_tt"))
	}
}

func metaAssertEqualVarBinds(tb metaSNMPTB, got, want []snmptest.VarBind) {
	tb.Helper()
	if len(got) != len(want) {
		tb.Fatalf("VarBind count mismatch: GetBulk=%d IterativeGetNext=%d\ngot:  %+v\nwant: %+v",
			len(got), len(want), got, want)
	}
	for i := range got {
		if !got[i].OID.Equal(want[i].OID) || !got[i].Value.Equal(want[i].Value) {
			tb.Fatalf("VarBind[%d] mismatch:\nGetBulk:          OID=%s Type=%s Val=%s\nIterativeGetNext: OID=%s Type=%s Val=%s",
				i,
				got[i].OID, got[i].Value.Type(), got[i].Value,
				want[i].OID, want[i].Value.Type(), want[i].Value)
		}
	}
}
