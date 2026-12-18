package dst_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"math/big"
	"math/rand/v2"
	"net"
	"net/smtp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/ntptest"
	"github.com/amikai/testkit/radiustest"
	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/snmptest"
	"github.com/amikai/testkit/syslogtest"
	"github.com/amikai/testkit/test/internal/dstnet"
	"github.com/amikai/testkit/wiretest"
)

func silenceStdLog(t testing.TB) {
	t.Helper()
	prev := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prev) })
}

// ============================================================================
// 1. SNMPv2c/v3 Multi-Client Chaos & Time-Window DST
// ============================================================================

type snmpSimResult struct {
	trace      []string
	mibSummary string
	stats      dstnet.PacketStats
}

type snmpClientState struct {
	id          int
	ep          *dstnet.PacketEndpoint
	v3          bool
	priv        bool
	user        snmptest.V3User
	engineID    []byte
	engineBoots int32
	engineTime  int32
	syncAt      time.Time
	nextID      int32
	pairVal     int32
	oidA        snmptest.OID
	oidB        snmptest.OID
	pendingID   int32
	pendingKind string
	pendingWire []byte
	pendingDest net.Addr
	deadline    time.Time
	timeWinHits int
}

func (c *snmpClientState) currentEngineTime(now time.Time) int32 {
	if c.syncAt.IsZero() {
		return c.engineTime
	}
	delta := int32(now.Sub(c.syncAt) / time.Second)
	if delta < 0 {
		delta = 0
	}
	return c.engineTime + delta
}

func runSNMPDST(t *testing.T, seed uint64, steps int) snmpSimResult {
	t.Helper()
	var res snmpSimResult

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		ctrl := rand.New(rand.NewPCG(seed, 0x5161))

		hub := dstnet.NewPacketHub(seed, dstnet.LinkConfig{
			MinDelay:     2 * time.Millisecond,
			MaxDelay:     35 * time.Millisecond,
			DropRate:     0.14,
			DupRate:      0.18,
			TruncateRate: 0.10,
			CorruptRate:  0.12,
			MaxTruncate:  20,
			QueueCap:     128,
		})
		defer hub.Close()

		authUser := snmptest.V3User{
			Name:         "ops-auth",
			AuthProtocol: snmptest.AuthSHA256,
			AuthPass:     "authpass-sha256-ok",
		}
		privUser := snmptest.V3User{
			Name:         "ops-priv",
			AuthProtocol: snmptest.AuthSHA256,
			AuthPass:     "authpass-sha256-ok",
			PrivProtocol: snmptest.PrivAES128,
			PrivPass:     "privpass-aes128-ok",
		}

		oidSysDescr := "1.3.6.1.2.1.1.1.0"
		oidReadOnly := "1.3.6.1.2.1.1.2.0"

		agentConn := hub.Bind(16100)
		agent := snmptest.NewUnstartedAgent()
		agent.Conn = agentConn
		agent.Set(oidSysDescr, snmptest.OctetString("dst-router"))
		agent.SetReadOnly(oidReadOnly, snmptest.ObjectID("1.3.6.1.4.1.8072.3.2.10"))
		agent.SetUser(authUser)
		agent.SetUser(privUser)

		trapConn := hub.Bind(16200)
		trapRecv := snmptest.NewUnstartedTrapReceiver()
		trapRecv.Conn = trapConn
		trapRecv.SetUser(authUser)
		trapRecv.SetUser(privUser)

		clients := make([]*snmpClientState, 4)
		for i := range clients {
			// Separate v2c and v3 OID subtrees by multi-byte BER sub-identifiers so a
			// 1-bit wire flip on an unauthenticated v2c packet cannot alias a v3 OID.
			subtree := "20.10"
			if i >= 2 {
				subtree = "99999.88888"
			}
			oidAStr := fmt.Sprintf("1.3.6.1.4.1.55555.%s.%d.1.0", subtree, i+1)
			oidBStr := fmt.Sprintf("1.3.6.1.4.1.55555.%s.%d.2.0", subtree, i+1)
			agent.Set(oidAStr, snmptest.Integer(0))
			agent.Set(oidBStr, snmptest.Integer(0))

			cs := &snmpClientState{
				id:     i,
				ep:     hub.Bind(20000 + i),
				nextID: int32((i + 1) * 1000),
				oidA:   snmptest.MustParseOID(oidAStr),
				oidB:   snmptest.MustParseOID(oidBStr),
			}
			switch i {
			case 2:
				cs.v3 = true
				cs.user = authUser
			case 3:
				cs.v3 = true
				cs.priv = true
				cs.user = privUser
			}
			clients[i] = cs
		}

		agent.Start()
		trapRecv.Start()

		agentAddr := agentConn.LocalAddr()
		trapAddr := trapConn.LocalAddr()
		oidSys := snmptest.MustParseOID(oidSysDescr)
		oidRO := snmptest.MustParseOID(oidReadOnly)
		oidUpTime := snmptest.MustParseOID("1.3.6.1.2.1.1.3.0")
		oidTrap := snmptest.MustParseOID("1.3.6.1.6.3.1.1.4.1.0")

		buildClientPacket := func(c *snmpClientState, pduType snmptest.PDUType, vbs []snmptest.VarBind, dest net.Addr) ([]byte, int32, string) {
			c.nextID++
			reqID := c.nextID
			if !c.v3 {
				comm := "public"
				if pduType == snmptest.PDUSetRequest {
					comm = "private"
				}
				pkt := snmptest.Packet{
					Version:   snmptest.Version2c,
					Community: comm,
					PDUType:   pduType,
					RequestID: reqID,
					VarBinds:  vbs,
				}
				if pduType == snmptest.PDUGetBulkRequest {
					pkt.MaxRepetitions = 3
				}
				wire, err := snmptest.MarshalPacket(pkt)
				if err != nil {
					t.Fatalf("MarshalPacket v2c: %v", err)
				}
				return wire, reqID, string(pduType.String())
			}

			if len(c.engineID) == 0 {
				pkt := snmptest.Packet{
					Version:   snmptest.Version3,
					PDUType:   snmptest.PDUGetRequest,
					RequestID: reqID,
					V3: &snmptest.V3Header{
						MsgID: reqID,
						Flags: dstV3FlagReportable,
					},
				}
				wire, err := encodeDeterministicV3(pkt, nil, 0)
				if err != nil {
					t.Fatalf("encode discovery: %v", err)
				}
				return wire, reqID, "v3-discover"
			}

			flags := dstV3FlagAuth | dstV3FlagReportable
			if c.priv {
				flags |= dstV3FlagPriv
			}
			if pduType == snmptest.PDUTrapV2 {
				flags &^= dstV3FlagReportable
			}
			pkt := snmptest.Packet{
				Version:   snmptest.Version3,
				PDUType:   pduType,
				RequestID: reqID,
				VarBinds:  vbs,
				V3: &snmptest.V3Header{
					MsgID:       reqID,
					Flags:       flags,
					EngineID:    bytes.Clone(c.engineID),
					EngineBoots: c.engineBoots,
					EngineTime:  c.currentEngineTime(time.Now()),
					UserName:    c.user.Name,
				},
			}
			wire, err := encodeDeterministicV3(pkt, &c.user, ctrl.Uint64())
			if err != nil {
				t.Fatalf("encodeDeterministicV3: %v", err)
			}
			_ = dest
			return wire, reqID, pduType.String()
		}

		issueNewOp := func(c *snmpClientState) {
			dest := agentAddr
			var pduType snmptest.PDUType
			var vbs []snmptest.VarBind
			kindPick := ctrl.IntN(6)
			switch kindPick {
			case 0: // Get
				pduType = snmptest.PDUGetRequest
				vbs = []snmptest.VarBind{{OID: oidSys, Value: snmptest.Null()}, {OID: c.oidA, Value: snmptest.Null()}}
			case 1: // GetNext / GetBulk
				if ctrl.IntN(2) == 0 {
					pduType = snmptest.PDUGetNextRequest
					vbs = []snmptest.VarBind{{OID: oidSys, Value: snmptest.Null()}}
				} else {
					pduType = snmptest.PDUGetBulkRequest
					vbs = []snmptest.VarBind{{OID: oidSys, Value: snmptest.Null()}}
				}
			case 2, 3: // Atomic valid 2-OID SET: oidA and oidB set to identical new value
				c.pairVal++
				v := snmptest.Integer(c.pairVal)
				pduType = snmptest.PDUSetRequest
				vbs = []snmptest.VarBind{{OID: c.oidA, Value: v}, {OID: c.oidB, Value: v}}
			case 4: // Atomic rollback 2-OID SET: oidA paired with read-only OID must NOT mutate oidA!
				pduType = snmptest.PDUSetRequest
				vbs = []snmptest.VarBind{
					{OID: c.oidA, Value: snmptest.Integer(999999)},
					{OID: oidRO, Value: snmptest.ObjectID("1.3.6.1.4.1.9999.1")},
				}
			case 5: // InformRequest to TrapReceiver (for v2c; v3 talks to Agent engineID so v2c sends Informs & v2c Traps)
				if !c.v3 {
					dest = trapAddr
					pduType = snmptest.PDUInformRequest
					vbs = []snmptest.VarBind{
						{OID: oidUpTime, Value: snmptest.TimeTicks(uint32(c.nextID))},
						{OID: oidTrap, Value: snmptest.ObjectID("1.3.6.1.6.3.1.1.5.3")},
					}
				} else {
					pduType = snmptest.PDUGetRequest
					vbs = []snmptest.VarBind{{OID: c.oidA, Value: snmptest.Null()}, {OID: c.oidB, Value: snmptest.Null()}}
				}
			}

			wire, reqID, kind := buildClientPacket(c, pduType, vbs, dest)
			if pduType == snmptest.PDUSetRequest && len(vbs) == 2 && vbs[1].OID.Equal(oidRO) && kind != "v3-discover" {
				kind = "SetRollback"
			}
			c.pendingID = reqID
			c.pendingKind = kind
			c.pendingWire = wire
			c.pendingDest = dest
			c.deadline = time.Now().Add(45 * time.Millisecond)
			if _, err := c.ep.WriteTo(wire, dest); err != nil {
				t.Fatalf("client %d WriteTo: %v", c.id, err)
			}
		}

		drainReplies := func(c *snmpClientState) {
			buf := make([]byte, 4096)
			for {
				n, _, ok := c.ep.TryReadFrom(buf)
				if !ok {
					return
				}
				var resp snmptest.Packet
				var err error
				if !c.v3 {
					resp, err = snmptest.UnmarshalPacket(buf[:n])
				} else {
					var u *snmptest.V3User
					if len(c.engineID) > 0 {
						u = &c.user
					}
					resp, err = decodeAndVerifyV3(buf[:n], u)
				}
				if err != nil {
					// Corrupted or truncated packet safely rejected.
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|bad-pkt", time.Since(epoch).Milliseconds(), c.id))
					continue
				}

				if c.v3 && resp.PDUType == snmptest.PDUReport && len(resp.VarBinds) > 0 {
					repOID := resp.VarBinds[0].OID
					if repOID.Equal(oidReportUnknownEngine) && resp.V3 != nil {
						// Per RFC 3414 §3.2.7a, unauthenticated engine discovery updates
						// EngineID (recovering from any earlier bit-flipped discovery reply)
						// without updating authenticated EngineTime synchronization.
						c.engineID = bytes.Clone(resp.V3.EngineID)
						if c.engineBoots == 0 {
							c.engineBoots = resp.V3.EngineBoots
						}
						if resp.V3.MsgID == c.pendingID {
							c.pendingID = 0
						}
						res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|discovered|boots=%d",
							time.Since(epoch).Milliseconds(), c.id, c.engineBoots))
						continue
					}
					if repOID.Equal(oidReportNotInTimeWin) && resp.V3 != nil && resp.V3.Flags&dstV3FlagAuth != 0 {
						c.engineBoots = resp.V3.EngineBoots
						c.engineTime = resp.V3.EngineTime
						c.syncAt = time.Now()
						c.timeWinHits++
						c.pendingID = 0
						res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|notInTimeWindow|et=%d",
							time.Since(epoch).Milliseconds(), c.id, c.engineTime))
						continue
					}
					// Other USM error reports (e.g. usmStatsWrongDigests / decryptionErrors
					// from an in-flight bit flip) indicate USM rejected the corrupted request.
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|usm-report:%s",
						time.Since(epoch).Milliseconds(), c.id, repOID))
					continue
				}

				matchID := resp.RequestID
				if c.v3 && resp.V3 != nil && matchID == 0 {
					matchID = resp.V3.MsgID
				}
				if matchID == c.pendingID {
					if c.v3 && c.pendingKind == "SetRollback" && resp.ErrorStatus == snmptest.ErrNoError {
						t.Fatalf("v3 client %d read-only SET unexpectedly succeeded", c.id)
					}
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|ok:%s|err=%s",
						time.Since(epoch).Milliseconds(), c.id, c.pendingKind, resp.ErrorStatus))
					c.pendingID = 0
				}
			}
		}

		// Ensure v3 clients complete initial discovery before clock jump, while under chaos.
		jumpedClock := false
		jumpStep := steps / 2

		for step := range steps {
			if step == jumpStep && !jumpedClock {
				jumpedClock = true
				// Force discovery on any undiscovered v3 client before jumping >150s.
				hub.HealAll()
				for _, c := range clients {
					if c.v3 && len(c.engineID) == 0 {
						c.engineID = agent.EngineID()
						c.engineBoots = 1
						c.engineTime = int32(time.Since(epoch) / time.Second)
						c.syncAt = time.Now()
					}
				}
				// Advance virtual clock by 185s (> 150s RFC 3414 timeliness window)
				// while intentionally freezing client syncAt to simulate client clock skew!
				frozenTime := time.Now()
				time.Sleep(185 * time.Second)
				synctest.Wait()
				for _, c := range clients {
					if c.v3 {
						c.syncAt = frozenTime.Add(185 * time.Second) // keeps client sending stale EngineTime!
						c.pendingID = 0
					}
				}
			}

			// Randomly inject or heal asymmetric partitions.
			if ctrl.IntN(4) == 0 {
				if ctrl.IntN(3) == 0 {
					hub.HealAll()
				} else {
					victim := clients[ctrl.IntN(len(clients))]
					if ctrl.IntN(2) == 0 {
						hub.SetPartition(victim.ep.LocalAddr(), agentAddr, true)
					} else {
						hub.SetPartition(agentAddr, victim.ep.LocalAddr(), true)
					}
				}
			}

			// Also emit an unacknowledged TrapV2 periodically under chaos.
			if step%4 == 0 {
				trapPkt := snmptest.Packet{
					Version:   snmptest.Version2c,
					Community: "public",
					PDUType:   snmptest.PDUTrapV2,
					RequestID: int32(90000 + step),
					VarBinds: []snmptest.VarBind{
						{OID: oidUpTime, Value: snmptest.TimeTicks(uint32(step * 10))},
						{OID: oidTrap, Value: snmptest.ObjectID("1.3.6.1.6.3.1.1.5.4")},
					},
				}
				if rawTrap, err := snmptest.MarshalPacket(trapPkt); err == nil {
					_, _ = clients[0].ep.WriteTo(rawTrap, trapAddr)
				}
			}

			for _, c := range clients {
				drainReplies(c)
				if c.pendingID == 0 {
					issueNewOp(c)
				} else if !time.Now().Before(c.deadline) {
					// Retry in-flight request on timeout.
					c.deadline = time.Now().Add(45 * time.Millisecond)
					if _, err := c.ep.WriteTo(c.pendingWire, c.pendingDest); err != nil {
						t.Fatalf("retry WriteTo: %v", err)
					}
				}
			}

			time.Sleep(12 * time.Millisecond)
			synctest.Wait()

			// Check MIB two-phase SET atomicity invariant after every settled tick for
			// HMAC-authenticated SNMPv3 USM clients (unauthenticated v2c BER has no MAC
			// against 1-bit OID flips in flight; v2c atomicity is verified post-heal).
			for _, c := range clients {
				if !c.v3 {
					continue
				}
				vA, okA := agent.Get(c.oidA.String())
				vB, okB := agent.Get(c.oidB.String())
				if !okA || !okB || vA.String() != vB.String() {
					t.Fatalf("v3 atomic SET invariant violated for client %d: oidA=%v oidB=%v", c.id, vA, vB)
				}
			}
		}

		// Healing & convergence phase: clear partitions and packet faults, then
		// verify every client converges (including v3 time-window resync + Inform ACK).
		hub.HealAll()
		hub.SetConfig(dstnet.LinkConfig{
			MinDelay: 2 * time.Millisecond,
			MaxDelay: 5 * time.Millisecond,
		})
		time.Sleep(80 * time.Millisecond)
		synctest.Wait()

		for _, c := range clients {
			drainReplies(c)
			c.pendingID = 0
			c.pairVal += 10
			finalVal := snmptest.Integer(c.pairVal)

			// Converge with retry loop (handles discovery or usmStatsNotInTimeWindows Report automatically).
			converged := false
			for range 6 {
				wire, reqID, _ := buildClientPacket(c, snmptest.PDUSetRequest, []snmptest.VarBind{
					{OID: c.oidA, Value: finalVal},
					{OID: c.oidB, Value: finalVal},
				}, agentAddr)
				c.pendingID = reqID
				c.pendingKind = "FinalSet"
				if _, err := c.ep.WriteTo(wire, agentAddr); err != nil {
					t.Fatalf("final WriteTo: %v", err)
				}
				time.Sleep(20 * time.Millisecond)
				synctest.Wait()
				drainReplies(c)
				vA, _ := agent.Get(c.oidA.String())
				vB, _ := agent.Get(c.oidB.String())
				if vA.String() == finalVal.String() && vB.String() == finalVal.String() {
					converged = true
					break
				}
			}
			if !converged {
				t.Fatalf("client %d (v3=%v priv=%v) failed to converge after partition heal", c.id, c.v3, c.priv)
			}
			// Verify post-heal two-phase SET rollback on both v2c and v3 clients:
			// pairing oidA with read-only oidRO must fail without mutating oidA.
			rbWire, rbID, _ := buildClientPacket(c, snmptest.PDUSetRequest, []snmptest.VarBind{
				{OID: c.oidA, Value: snmptest.Integer(777777)},
				{OID: oidRO, Value: snmptest.ObjectID("1.3.6.1.4.1.9999.1")},
			}, agentAddr)
			c.pendingID = rbID
			c.pendingKind = "SetRollback"
			if _, err := c.ep.WriteTo(rbWire, agentAddr); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
			synctest.Wait()
			drainReplies(c)
			if vA, _ := agent.Get(c.oidA.String()); vA.String() != finalVal.String() {
				t.Fatalf("client %d two-phase SET rollback failed: oidA mutated to %s, want %s", c.id, vA, finalVal)
			}
			if c.v3 && c.timeWinHits == 0 {
				t.Fatalf("v3 client %d did not exercise usmStatsNotInTimeWindows resynchronization", c.id)
			}
		}

		// Verify TrapReceiver Inform convergence after heal.
		informPkt := snmptest.Packet{
			Version:   snmptest.Version2c,
			Community: "public",
			PDUType:   snmptest.PDUInformRequest,
			RequestID: 777777,
			VarBinds: []snmptest.VarBind{
				{OID: oidUpTime, Value: snmptest.TimeTicks(500)},
				{OID: oidTrap, Value: snmptest.ObjectID("1.3.6.1.6.3.1.1.5.1")},
			},
		}
		informWire, err := snmptest.MarshalPacket(informPkt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := clients[0].ep.WriteTo(informWire, trapAddr); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		buf := make([]byte, 2048)
		gotInformACK := false
		for {
			n, _, ok := clients[0].ep.TryReadFrom(buf)
			if !ok {
				break
			}
			if ack, uerr := snmptest.UnmarshalPacket(buf[:n]); uerr == nil && ack.PDUType == snmptest.PDUGetResponse && ack.RequestID == 777777 {
				gotInformACK = true
			}
		}
		if !gotInformACK {
			t.Fatal("missing InformRequest GetResponse ACK after heal")
		}

		var mibParts []string
		for _, c := range clients {
			vA, _ := agent.Get(c.oidA.String())
			vB, _ := agent.Get(c.oidB.String())
			mibParts = append(mibParts, fmt.Sprintf("c%d=%s/%s(tw=%d)", c.id, vA.String(), vB.String(), c.timeWinHits))
		}
		res.mibSummary = strings.Join(mibParts, ";")
		res.stats = hub.Stats()

		// Clean teardown in 0 virtual nanoseconds.
		closeStart := time.Now()
		agent.Close()
		trapRecv.Close()
		_ = hub.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("SNMP Close waited %v virtual time, want 0", d)
		}
	})

	return res
}

func checkSNMPChaosSeed(t *testing.T, seed uint64, steps int) {
	t.Helper()
	r1 := runSNMPDST(t, seed, steps)
	r2 := runSNMPDST(t, seed, steps)
	if r1.stats != r2.stats {
		t.Fatalf("seed %d SNMP PacketStats diverged:\nrun1=%+v\nrun2=%+v", seed, r1.stats, r2.stats)
	}
	if r1.mibSummary != r2.mibSummary {
		t.Fatalf("seed %d SNMP MIB diverged: %q vs %q", seed, r1.mibSummary, r2.mibSummary)
	}
	if !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d SNMP trace diverged (len %d vs %d)", seed, len(r1.trace), len(r2.trace))
	}
}

func TestDSTSNMPChaos(t *testing.T) {
	silenceStdLog(t)

	t.Run("SeedReplayAndChaosRapid", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			seed := rapid.Uint64().Draw(rt, "seed")
			steps := rapid.IntRange(14, 24).Draw(rt, "steps")
			checkSNMPChaosSeed(t, seed, steps)
		})
	})

	t.Run("ConcurrentClientGoroutines", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			hub := dstnet.NewPacketHub(9001, dstnet.LinkConfig{
				MinDelay:     2 * time.Millisecond,
				MaxDelay:     25 * time.Millisecond,
				DropRate:     0.15,
				DupRate:      0.15,
				TruncateRate: 0.08,
				CorruptRate:  0.10,
			})
			defer hub.Close()

			agent := snmptest.NewUnstartedAgent()
			agent.Conn = hub.Bind(16100)
			agent.Set("1.3.6.1.2.1.1.1.0", snmptest.OctetString("concurrent-snmp"))
			agent.Start()
			defer agent.Close()

			var wg sync.WaitGroup
			for cid := range 4 {
				ep := hub.Connect(20100+cid, 16100)
				oid := fmt.Sprintf("1.3.6.1.4.1.55555.99.%d.%d.0", 1000+cid*7777, 2000+cid*9999)
				agent.Set(oid, snmptest.Integer(0))
				wg.Add(1)
				go func(cid int, ep *dstnet.PacketEndpoint, oidStr string) {
					defer wg.Done()
					parsedOID := snmptest.MustParseOID(oidStr)
					buf := make([]byte, 2048)
					for iter := 1; iter <= 5; iter++ {
						reqID := int32(cid*100 + iter)
						wire, _ := snmptest.MarshalPacket(snmptest.Packet{
							Version:   snmptest.Version2c,
							Community: "private",
							PDUType:   snmptest.PDUSetRequest,
							RequestID: reqID,
							VarBinds:  []snmptest.VarBind{{OID: parsedOID, Value: snmptest.Integer(int32(iter))}},
						})
						for attempt := range 8 {
							_, _ = ep.Write(wire)
							_ = ep.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
							n, err := ep.Read(buf)
							if err != nil {
								if attempt == 4 {
									hub.SetConfig(dstnet.LinkConfig{MinDelay: 2 * time.Millisecond, MaxDelay: 5 * time.Millisecond})
								}
								continue
							}
							if resp, uerr := snmptest.UnmarshalPacket(buf[:n]); uerr == nil && resp.RequestID == reqID {
								break
							}
						}
					}
				}(cid, ep, oid)
			}
			wg.Wait()
			for cid := range 4 {
				v, ok := agent.Get(fmt.Sprintf("1.3.6.1.4.1.55555.99.%d.%d.0", 1000+cid*7777, 2000+cid*9999))
				if !ok || v.String() != "5" {
					t.Fatalf("concurrent client %d final OID = (%v, %v), want 5", cid, v, ok)
				}
			}
		})
	})
}

func FuzzDSTSNMPChaos(f *testing.F) {
	f.Add(uint64(1), uint8(16))
	f.Add(uint64(20261218), uint8(20))
	f.Add(uint64(20261236), uint8('ä'))
	f.Fuzz(func(t *testing.T, seed uint64, rawSteps uint8) {
		silenceStdLog(t)
		steps := 12 + int(rawSteps%12)
		checkSNMPChaosSeed(t, seed, steps)
	})
}

// ============================================================================
// 2. RADIUS Multi-Client Auth/Challenge/Accounting DST
// ============================================================================

type radiusSentReq struct {
	id         uint8
	code       radiustest.Code
	reqAuth    [16]byte
	wire       []byte
	sentMA     bool
	ms         *dstMSCHAPv2
	isOTPStage int // 1 = waiting Access-Challenge, 2 = waiting Access-Accept
	deadline   time.Time
}

type radiusClientMachine struct {
	id         int
	kind       string // "pap", "chap", "mschapv2", "otp-acct"
	ep         *dstnet.PacketEndpoint
	rng        *rand.Rand
	nextID     uint8
	inFlight   map[uint8]*radiusSentReq
	activeID   uint8
	hasActive  bool
	otpState   []byte
	completed  int
	verifiedOK int
}

type radiusSimResult struct {
	trace []string
	stats dstnet.PacketStats
}

func runRADIUSDST(t *testing.T, seed uint64, steps int) radiusSimResult {
	t.Helper()
	var res radiusSimResult

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		ctrl := rand.New(rand.NewPCG(seed, 0x1812))
		const secret = "dst-radius-shared-secret"

		hub := dstnet.NewPacketHub(seed, dstnet.LinkConfig{
			MinDelay:     2 * time.Millisecond,
			MaxDelay:     35 * time.Millisecond,
			DropRate:     0.14,
			DupRate:      0.18,
			TruncateRate: 0.10,
			CorruptRate:  0.12,
			MaxTruncate:  24,
			QueueCap:     128,
		})
		defer hub.Close()

		srvConn := hub.Bind(18120)
		srv := radiustest.NewUnstartedServer(secret)
		srv.Conn = srvConn
		srv.SetUser("pap-alice", "pap-s3cret", radiustest.StringAttr(radiustest.AttrFilterID, "pap-ok"))
		srv.SetUser("chap-bob", "chap-s3cret", radiustest.StringAttr(radiustest.AttrFilterID, "chap-ok"))
		srv.SetUser(`CORP\ms-carol`, "ms-s3cret-99", radiustest.StringAttr(radiustest.AttrFilterID, "ms-ok"))
		srv.SetUser("otp-dave", "otp-pin", radiustest.StringAttr(radiustest.AttrFilterID, "otp-ok"))

		srv.SetOnPacket(func(ex *radiustest.Exchange) {
			if ex.Request.Code == radiustest.CodeAccessRequest && ex.UserName == "otp-dave" && ex.Authenticated {
				state, hasState := ex.Request.Get(radiustest.AttrState)
				if !hasState {
					ex.Challenge([]byte("otp-token-1"), radiustest.StringAttr(radiustest.AttrReplyMessage, "send-otp"))
				} else if string(state) == "otp-token-1" {
					ex.Accept(radiustest.StringAttr(radiustest.AttrFilterID, "otp-verified"))
				} else {
					ex.Reject()
				}
			}
		})
		srv.Start()
		srvAddr := srvConn.LocalAddr()

		requireMA := false
		kinds := []string{"pap", "chap", "mschapv2", "otp-acct"}
		clients := make([]*radiusClientMachine, len(kinds))
		for i, k := range kinds {
			clients[i] = &radiusClientMachine{
				id:       i,
				kind:     k,
				ep:       hub.Bind(21000 + i),
				rng:      rand.New(rand.NewPCG(seed, uint64(0x900+i))),
				inFlight: make(map[uint8]*radiusSentReq),
			}
		}

		papPass := "pap-s3cret"

		sendNew := func(c *radiusClientMachine, forceMA bool) {
			c.nextID++
			id := c.nextID
			reqAuth := drawBytes16(c.rng)
			withMA := forceMA || requireMA || c.rng.IntN(2) == 0
			code := radiustest.CodeAccessRequest
			var attrs []radiustest.Attribute
			var msPtr *dstMSCHAPv2
			otpStage := 0

			switch c.kind {
			case "pap":
				enc, err := radiustest.EncryptUserPassword(papPass, reqAuth, secret)
				if err != nil {
					t.Fatal(err)
				}
				attrs = []radiustest.Attribute{
					radiustest.StringAttr(radiustest.AttrUserName, "pap-alice"),
					{Type: radiustest.AttrUserPassword, Value: enc},
					radiustest.StringAttr(radiustest.AttrProxyState, fmt.Sprintf("ps-pap-%d", id)),
				}

			case "chap":
				chal := drawBytes16(c.rng)
				chapID := byte(id)
				h := md5.New()
				h.Write([]byte{chapID})
				h.Write([]byte("chap-s3cret"))
				h.Write(chal[:])
				chapVal := append([]byte{chapID}, h.Sum(nil)...)
				attrs = []radiustest.Attribute{
					radiustest.StringAttr(radiustest.AttrUserName, "chap-bob"),
					{Type: radiustest.AttrCHAPChallenge, Value: chal[:]},
					{Type: radiustest.AttrCHAPPassword, Value: chapVal},
				}

			case "mschapv2":
				ms := dstMSCHAPv2{
					user:          `CORP\ms-carol`,
					pass:          "ms-s3cret-99",
					ident:         byte(id),
					authChallenge: drawBytes16(c.rng),
					peerChallenge: drawBytes16(c.rng),
				}
				msPtr = &ms
				attrs = append([]radiustest.Attribute{
					radiustest.StringAttr(radiustest.AttrUserName, ms.user),
				}, ms.attrs()...)

			case "otp-acct":
				if len(c.otpState) > 0 {
					enc, _ := radiustest.EncryptUserPassword("otp-pin", reqAuth, secret)
					attrs = []radiustest.Attribute{
						radiustest.StringAttr(radiustest.AttrUserName, "otp-dave"),
						{Type: radiustest.AttrUserPassword, Value: enc},
						{Type: radiustest.AttrState, Value: bytes.Clone(c.otpState)},
					}
					otpStage = 2
				} else if c.completed%2 == 0 {
					enc, _ := radiustest.EncryptUserPassword("otp-pin", reqAuth, secret)
					attrs = []radiustest.Attribute{
						radiustest.StringAttr(radiustest.AttrUserName, "otp-dave"),
						{Type: radiustest.AttrUserPassword, Value: enc},
					}
					otpStage = 1
				} else {
					code = radiustest.CodeAccountingRequest
					attrs = []radiustest.Attribute{
						radiustest.StringAttr(radiustest.AttrUserName, "otp-dave"),
						radiustest.Uint32Attr(radiustest.AttrAcctStatusType, 1),
						radiustest.StringAttr(radiustest.AttrAcctSessionID, fmt.Sprintf("sess-%d", id)),
					}
				}
			}

			wire, actualAuth, err := buildRadiusRequest(code, id, reqAuth, secret, attrs, withMA)
			if err != nil {
				t.Fatalf("buildRadiusRequest: %v", err)
			}
			sr := &radiusSentReq{
				id:         id,
				code:       code,
				reqAuth:    actualAuth,
				wire:       wire,
				sentMA:     withMA,
				ms:         msPtr,
				isOTPStage: otpStage,
				deadline:   time.Now().Add(45 * time.Millisecond),
			}
			c.inFlight[id] = sr
			c.activeID = id
			c.hasActive = true
			if _, err := c.ep.WriteTo(wire, srvAddr); err != nil {
				t.Fatalf("RADIUS WriteTo: %v", err)
			}
		}

		drainRadius := func(c *radiusClientMachine) {
			buf := make([]byte, 4096)
			for {
				n, _, ok := c.ep.TryReadFrom(buf)
				if !ok {
					return
				}
				if n < 2 {
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|short", time.Since(epoch).Milliseconds(), c.id))
					continue
				}
				respID := buf[1]
				sent, ok := c.inFlight[respID]
				if !ok {
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|unknown-id", time.Since(epoch).Milliseconds(), c.id))
					continue
				}
				needMA := sent.code == radiustest.CodeAccessRequest && sent.sentMA
				pkt, verr := verifyRadiusReply(buf[:n], respID, sent.reqAuth, secret, needMA)
				if verr != nil {
					// Corrupted or truncated reply safely rejected by authenticator check!
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|corrupt-reject", time.Since(epoch).Milliseconds(), c.id))
					continue
				}
				c.verifiedOK++
				if sent.ms != nil && pkt.Code == radiustest.CodeAccessAccept {
					if err := sent.ms.verifySuccess(pkt); err != nil {
						if sent.sentMA {
							t.Fatalf("MS-CHAPv2 mutual auth failed despite Message-Authenticator: %v", err)
						}
						// Without Message-Authenticator on Access-Request, a 1-bit flip in
						// MS-CHAP2-Response.Ident is uncovered by NT-Response; client rejects
						// the mismatched MS-CHAP2-Success and retries.
						res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|ms-ident-corrupt", time.Since(epoch).Milliseconds(), c.id))
						continue
					}
				}
				if sent.isOTPStage == 1 {
					if pkt.Code == radiustest.CodeAccessChallenge {
						st, ok := pkt.Get(radiustest.AttrState)
						if !ok || string(st) != "otp-token-1" {
							if sent.sentMA {
								t.Fatalf("unexpected Challenge State with MA: %q", st)
							}
							continue
						}
						c.otpState = bytes.Clone(st)
					} else if sent.sentMA {
						// With Message-Authenticator, request integrity is protected by HMAC-MD5.
						t.Fatalf("expected Access-Challenge for stage 1 with MA, got %v", pkt.Code)
					} else {
						// Without Message-Authenticator, a 1-bit wire flip in attributes
						// can alter password or attribute type codes per RFC 2865.
						continue
					}
				} else if sent.isOTPStage == 2 {
					if pkt.Code == radiustest.CodeAccessAccept {
						c.otpState = nil
					} else if sent.sentMA {
						t.Fatalf("expected Access-Accept for stage 2 OTP with MA, got %v", pkt.Code)
					} else {
						continue
					}
				}
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|id=%d|code=%s",
					time.Since(epoch).Milliseconds(), c.id, respID, pkt.Code))
				if c.hasActive && c.activeID == respID {
					c.hasActive = false
					c.completed++
				}
			}
		}

		for step := range steps {
			if step%4 == 1 {
				requireMA = !requireMA
				srv.SetRequireMessageAuthenticator(requireMA)
			}
			if step == steps/2 {
				papPass = "pap-rotated-pw"
				srv.SetUser("pap-alice", papPass, radiustest.StringAttr(radiustest.AttrFilterID, "pap-rotated"))
				clients[0].hasActive = false
			}
			if ctrl.IntN(4) == 0 {
				if ctrl.IntN(3) == 0 {
					hub.HealAll()
				} else {
					v := clients[ctrl.IntN(len(clients))]
					hub.SetPartition(v.ep.LocalAddr(), srvAddr, ctrl.IntN(2) == 0)
				}
			}

			for _, c := range clients {
				drainRadius(c)
				if !c.hasActive {
					sendNew(c, false)
				} else if sr := c.inFlight[c.activeID]; !time.Now().Before(sr.deadline) {
					if requireMA && !sr.sentMA && sr.code == radiustest.CodeAccessRequest {
						// Server toggled RequireMessageAuthenticator on; re-issue signed request.
						sendNew(c, true)
					} else {
						sr.deadline = time.Now().Add(45 * time.Millisecond)
						_, _ = c.ep.WriteTo(sr.wire, srvAddr)
					}
				}
			}

			time.Sleep(12 * time.Millisecond)
			synctest.Wait()
		}

		// Heal and verify all 4 authentication/accounting flows converge cleanly.
		hub.HealAll()
		hub.SetConfig(dstnet.LinkConfig{
			MinDelay: 2 * time.Millisecond,
			MaxDelay: 5 * time.Millisecond,
		})
		srv.SetRequireMessageAuthenticator(true)
		requireMA = true
		time.Sleep(80 * time.Millisecond)
		synctest.Wait()

		for _, c := range clients {
			drainRadius(c)
			c.hasActive = false
			c.otpState = nil
			needed := 1
			if c.kind == "otp-acct" {
				needed = 2 // Challenge -> Accept
				c.completed = 0
			}
			for range needed {
				sendNew(c, true)
				time.Sleep(20 * time.Millisecond)
				synctest.Wait()
				drainRadius(c)
				if c.hasActive {
					t.Fatalf("RADIUS client %s failed to converge after heal", c.kind)
				}
			}
			if c.verifiedOK == 0 {
				t.Fatalf("RADIUS client %s verified 0 replies", c.kind)
			}
		}

		res.stats = hub.Stats()
		closeStart := time.Now()
		srv.Close()
		_ = hub.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("RADIUS Close waited %v, want 0", d)
		}
	})

	return res
}

func checkRADIUSChaosSeed(t *testing.T, seed uint64, steps int) {
	t.Helper()
	r1 := runRADIUSDST(t, seed, steps)
	r2 := runRADIUSDST(t, seed, steps)
	if r1.stats != r2.stats {
		t.Fatalf("seed %d RADIUS PacketStats diverged:\nrun1=%+v\nrun2=%+v", seed, r1.stats, r2.stats)
	}
	if !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d RADIUS trace diverged (len %d vs %d)", seed, len(r1.trace), len(r2.trace))
	}
}

func TestDSTRADIUSChaos(t *testing.T) {
	silenceStdLog(t)

	rapid.Check(t, func(rt *rapid.T) {
		seed := rapid.Uint64().Draw(rt, "seed")
		steps := rapid.IntRange(14, 24).Draw(rt, "steps")
		checkRADIUSChaosSeed(t, seed, steps)
	})
}

func FuzzDSTRADIUSChaos(f *testing.F) {
	f.Add(uint64(7), uint8(16))
	f.Add(uint64(987654321), uint8(20))
	f.Fuzz(func(t *testing.T, seed uint64, rawSteps uint8) {
		silenceStdLog(t)
		steps := 12 + int(rawSteps%12)
		checkRADIUSChaosSeed(t, seed, steps)
	})
}

// ============================================================================
// 3. NTP & Syslog UDP Multi-Client Chaos DST
// ============================================================================

type ntpSyslogSimResult struct {
	trace       []string
	syslogCount int
	stats       dstnet.PacketStats
}

func runNTPAndSyslogUDPDST(t *testing.T, seed uint64, steps int) ntpSyslogSimResult {
	t.Helper()
	var res ntpSyslogSimResult

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		ctrl := rand.New(rand.NewPCG(seed, 0x01230514))

		hub := dstnet.NewPacketHub(seed, dstnet.LinkConfig{
			MinDelay:     2 * time.Millisecond,
			MaxDelay:     40 * time.Millisecond,
			DropRate:     0.12,
			DupRate:      0.20,
			TruncateRate: 0.12,
			CorruptRate:  0.10,
			MaxTruncate:  30,
			QueueCap:     128,
		})
		defer hub.Close()

		ntpConn := hub.Bind(12300)
		ntpSrv := ntptest.NewUnstartedServer()
		ntpSrv.Conn = ntpConn
		activeOffset := 3 * time.Second
		ntpSrv.SetOffset(activeOffset)
		ntpSrv.SetOnPacket(func(ex *ntptest.Exchange) {
			if ex.Seq%5 == 2 {
				ex.Kiss("RATE")
			}
		})
		ntpSrv.Start()
		ntpAddr := ntpConn.LocalAddr()

		sysConn := hub.Bind(51400)
		sysSrv := syslogtest.NewUnstartedServer()
		sysSrv.PacketConn = sysConn
		sysSrv.Start()
		sysAddr := sysConn.LocalAddr()

		type ntpClient struct {
			id      int
			ep      *dstnet.PacketEndpoint
			pending ntptest.Timestamp
			wire    []byte
			dl      time.Time
			kodSeen int
			syncOK  int
		}

		ntpClients := make([]*ntpClient, 3)
		for i := range ntpClients {
			ntpClients[i] = &ntpClient{
				id: i,
				ep: hub.Bind(22000 + i),
			}
		}
		sysEmitters := []*dstnet.PacketEndpoint{
			hub.Bind(22100),
			hub.Bind(22101),
		}

		sendNTP := func(c *ntpClient, nonce int) {
			t1 := time.Now().UTC().Add(time.Duration(c.id*100+nonce) * time.Microsecond)
			ts := ntptest.TimestampFromTime(t1)
			pkt := ntptest.Packet{
				Version:      4,
				Mode:         ntptest.ModeClient,
				Poll:         4,
				TransmitTime: ts,
			}
			wire, err := pkt.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			c.pending = ts
			c.wire = wire
			c.dl = time.Now().Add(50 * time.Millisecond)
			_, _ = c.ep.WriteTo(wire, ntpAddr)
		}

		buf := make([]byte, 512)
		for step := range steps {
			if step == steps/2 {
				activeOffset = -45 * time.Second
				ntpSrv.SetOffset(activeOffset)
			}
			if ctrl.IntN(4) == 0 {
				if ctrl.IntN(3) == 0 {
					hub.HealAll()
				} else {
					c := ntpClients[ctrl.IntN(len(ntpClients))]
					hub.SetPartition(c.ep.LocalAddr(), ntpAddr, true)
					hub.SetPartition(sysEmitters[0].LocalAddr(), sysAddr, ctrl.IntN(2) == 0)
				}
			}

			// Concurrent UDP syslog emitters (RFC 5424 & RFC 3164).
			msg5424 := fmt.Sprintf("<165>1 2026-12-18T18:00:00Z host1 app 100 ID%d - chaos-event-%d", step, step)
			msg3164 := fmt.Sprintf("<34>Oct 11 22:14:15 host2 su: 'su root' step=%d", step)
			_, _ = sysEmitters[0].WriteTo([]byte(msg5424), sysAddr)
			_, _ = sysEmitters[1].WriteTo([]byte(msg3164), sysAddr)

			for _, c := range ntpClients {
				for {
					n, _, ok := c.ep.TryReadFrom(buf)
					if !ok {
						break
					}
					resp, perr := ntptest.ParsePacket(buf[:n])
					if perr != nil || resp.Mode != ntptest.ModeServer || resp.OriginTime != c.pending {
						res.trace = append(res.trace, fmt.Sprintf("t=%d|ntp=%d|discard", time.Since(epoch).Milliseconds(), c.id))
						continue
					}
					if resp.Stratum == 0 && resp.ReferenceID.String() == "RATE" {
						c.kodSeen++
						res.trace = append(res.trace, fmt.Sprintf("t=%d|ntp=%d|KOD:RATE", time.Since(epoch).Milliseconds(), c.id))
						c.pending = 0
						continue
					}
					c.syncOK++
					res.trace = append(res.trace, fmt.Sprintf("t=%d|ntp=%d|stratum=%d", time.Since(epoch).Milliseconds(), c.id, resp.Stratum))
					c.pending = 0
				}

				if c.pending == 0 {
					sendNTP(c, step+1)
				} else if !time.Now().Before(c.dl) {
					c.dl = time.Now().Add(50 * time.Millisecond)
					_, _ = c.ep.WriteTo(c.wire, ntpAddr)
				}
			}

			time.Sleep(15 * time.Millisecond)
			synctest.Wait()
		}

		// Heal network, disable Kiss-o'-Death hook, and verify exact clock offset convergence + intact syslog UDP capture.
		hub.HealAll()
		hub.SetConfig(dstnet.LinkConfig{
			MinDelay: 3 * time.Millisecond,
			MaxDelay: 3 * time.Millisecond,
		})
		ntpSrv.SetOnPacket(nil)
		time.Sleep(90 * time.Millisecond)
		synctest.Wait()

		for _, c := range ntpClients {
			// Drain stale in-flight replies.
			for {
				if _, _, ok := c.ep.TryReadFrom(buf); !ok {
					break
				}
			}
			t1 := time.Now().UTC()
			sendNTP(c, 999)
			_ = c.ep.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			n, _, err := c.ep.ReadFrom(buf)
			if err != nil {
				t.Fatalf("healed NTP client %d ReadFrom: %v", c.id, err)
			}
			resp, err := ntptest.ParsePacket(buf[:n])
			if err != nil || resp.OriginTime != c.pending || resp.Stratum != 1 {
				t.Fatalf("healed NTP client %d bad reply: (%+v, %v)", c.id, resp, err)
			}
			t2 := resp.ReceiveTime.Time(t1)
			measuredOffset := t2.Sub(t1.Add(3 * time.Millisecond))
			if diff := measuredOffset - activeOffset; diff < -5*time.Millisecond || diff > 5*time.Millisecond {
				t.Fatalf("healed NTP offset = %v, want %v (diff=%v)", measuredOffset, activeOffset, diff)
			}
		}

		finalTag := "POST_HEAL_FINAL"
		_, err := sysEmitters[0].WriteTo([]byte("<165>1 2026-12-18T18:30:00Z host1 app 100 "+finalTag+" - converged"), sysAddr)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
		synctest.Wait()

		msgs := sysSrv.Messages()
		foundFinal := false
		for i, m := range msgs {
			if m.Seq != i+1 {
				t.Fatalf("syslog UDP Seq[%d] = %d, want %d", i, m.Seq, i+1)
			}
			if m.ParseErr == nil && m.MsgID == finalTag && m.Msg == "converged" {
				foundFinal = true
			}
		}
		if !foundFinal {
			t.Fatal("post-heal UDP syslog message not captured cleanly")
		}

		res.syslogCount = len(msgs)
		res.stats = hub.Stats()

		closeStart := time.Now()
		ntpSrv.Close()
		sysSrv.Close()
		_ = hub.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("NTP/Syslog Close waited %v, want 0", d)
		}
	})

	return res
}

func TestDSTNTPAndSyslogUDPChaos(t *testing.T) {
	silenceStdLog(t)

	rapid.Check(t, func(rt *rapid.T) {
		seed := rapid.Uint64().Draw(rt, "seed")
		steps := rapid.IntRange(12, 22).Draw(rt, "steps")

		r1 := runNTPAndSyslogUDPDST(t, seed, steps)
		r2 := runNTPAndSyslogUDPDST(t, seed, steps)

		if r1.stats != r2.stats || r1.syslogCount != r2.syslogCount {
			rt.Fatalf("seed %d NTP/Syslog stats diverged:\nrun1=(%d, %+v)\nrun2=(%d, %+v)",
				seed, r1.syslogCount, r1.stats, r2.syslogCount, r2.stats)
		}
		if !slices.Equal(r1.trace, r2.trace) {
			rt.Fatalf("seed %d NTP/Syslog trace diverged", seed)
		}
	})
}

// ============================================================================
// 4. Stream Protocols Multi-Client Chaos DST (SMTP + Syslog TCP + NETCONF SSH)
// ============================================================================

var (
	fixedTLSOnce sync.Once
	fixedTLSCert tls.Certificate
	fixedTLSPool *x509.CertPool
)

func deterministicLoopbackTLS() (tls.Certificate, *x509.CertPool) {
	fixedTLSOnce.Do(func() {
		var keySeed [ed25519.SeedSize]byte
		binary.LittleEndian.PutUint64(keySeed[0:8], 0x4453545F544C5331)
		priv := ed25519.NewKeyFromSeed(keySeed[:])
		pub := priv.Public().(ed25519.PublicKey)

		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		// Ed25519 X.509 signing ignores rand reader and produces a fixed-length deterministic signature.
		der, err := x509.CreateCertificate(bytes.NewReader(make([]byte, 64)), tmpl, tmpl, pub, priv)
		if err != nil {
			panic(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		fixedTLSCert = tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        leaf,
		}
		fixedTLSPool = x509.NewCertPool()
		fixedTLSPool.AddCert(leaf)
	})
	return fixedTLSCert, fixedTLSPool
}

type pcgReader struct {
	rng *rand.Rand
}

func (r *pcgReader) Read(p []byte) (int, error) {
	for i := 0; i < len(p); i += 8 {
		v := r.rng.Uint64()
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		copy(p[i:], b[:])
	}
	return len(p), nil
}

type dstNCSession struct {
	id      uint32
	sshCli  *ssh.Client
	ch      ssh.Channel
	r       *bufio.Reader
	chunked bool
	msgSeq  int
}

func (s *dstNCSession) close() {
	if s.ch != nil {
		_ = s.ch.Close()
	}
	if s.sshCli != nil {
		_ = s.sshCli.Close()
	}
}

func (s *dstNCSession) writeFrame(msg string) error {
	if !s.chunked {
		_, err := io.WriteString(s.ch, msg+"]]>]]>")
		return err
	}
	_, err := fmt.Fprintf(s.ch, "\n#%d\n%s\n##\n", len(msg), msg)
	return err
}

func (s *dstNCSession) readFrame() (string, error) {
	if !s.chunked {
		var buf []byte
		for {
			b, err := s.r.ReadByte()
			if err != nil {
				return "", err
			}
			buf = append(buf, b)
			if bytes.HasSuffix(buf, []byte("]]>]]>")) {
				return string(buf[:len(buf)-6]), nil
			}
		}
	}
	var out []byte
	for {
		hdr, err := s.r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if hdr != "\n" {
			return "", fmt.Errorf("bad chunk prefix %q", hdr)
		}
		hdr, err = s.r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if hdr == "##\n" {
			return string(out), nil
		}
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(hdr, "#"), "\n"))
		if err != nil {
			return "", err
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(s.r, chunk); err != nil {
			return "", err
		}
		out = append(out, chunk...)
	}
}

func (s *dstNCSession) callRPC(opXML string) (ok bool, data string, rpcErr bool, wireErr error) {
	const ncNS = "urn:ietf:params:xml:ns:netconf:base:1.0"
	const notifNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	s.msgSeq++
	mid := strconv.Itoa(s.msgSeq)
	frame := `<rpc xmlns="` + ncNS + `" message-id="` + mid + `">` + opXML + `</rpc>`
	if err := s.writeFrame(frame); err != nil {
		return false, "", false, err
	}
	for {
		raw, err := s.readFrame()
		if err != nil {
			return false, "", false, err
		}
		var root struct {
			XMLName xml.Name
			OK      *struct{} `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 ok"`
			Data    *struct {
				Inner string `xml:",innerxml"`
			} `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 data"`
			Errors []struct {
				Tag string `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 error-tag"`
			} `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 rpc-error"`
		}
		if err := xml.Unmarshal([]byte(raw), &root); err != nil {
			return false, "", false, err
		}
		if root.XMLName.Space == notifNS && root.XMLName.Local == "notification" {
			continue
		}
		if len(root.Errors) > 0 {
			return false, "", true, nil
		}
		var inner string
		if root.Data != nil {
			inner = root.Data.Inner
		}
		return root.OK != nil || root.Data != nil, inner, false, nil
	}
}

func openDSTNetconf(ln *dstnet.SeededStreamListener, srv *netconftest.Server, capURI string, rng *rand.Rand) (*dstNCSession, error) {
	const ncNS = "urn:ietf:params:xml:ns:netconf:base:1.0"
	rawConn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		return nil, err
	}
	cfg := srv.ClientConfig("admin", "admin")
	cfg.Rand = &pcgReader{rng: rng}
	sc, chans, reqs, err := ssh.NewClientConn(rawConn, srv.Addr, cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	sshCli := ssh.NewClient(sc, chans, reqs)
	ch, chReqs, err := sshCli.OpenChannel("session", nil)
	if err != nil {
		_ = sshCli.Close()
		return nil, err
	}
	go ssh.DiscardRequests(chReqs)
	if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); err != nil || !ok {
		_ = ch.Close()
		_ = sshCli.Close()
		return nil, fmt.Errorf("subsystem failed: ok=%v err=%v", ok, err)
	}
	sess := &dstNCSession{
		sshCli: sshCli,
		ch:     ch,
		r:      bufio.NewReader(ch),
	}
	rawHello, err := sess.readFrame()
	if err != nil {
		sess.close()
		return nil, err
	}
	var h struct {
		SessionID uint32 `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 session-id"`
	}
	if err := xml.Unmarshal([]byte(rawHello), &h); err != nil || h.SessionID == 0 {
		sess.close()
		return nil, fmt.Errorf("bad server hello: %v", err)
	}
	sess.id = h.SessionID
	if err := sess.writeFrame(`<hello xmlns="` + ncNS + `"><capabilities><capability>` + capURI + `</capability></capabilities></hello>`); err != nil {
		sess.close()
		return nil, err
	}
	sess.chunked = capURI == netconftest.CapBase11
	return sess, nil
}

type streamSimResult struct {
	trace      []string
	smtpStats  [2]dstnet.StreamStats
	sysStats   dstnet.StreamStats
	ncStats    dstnet.StreamStats
	finalNCXML string
}

func runStreamProtocolsDST(t *testing.T, seed uint64, rounds int) streamSimResult {
	t.Helper()
	var res streamSimResult
	cert, pool := deterministicLoopbackTLS()

	synctest.Test(t, func(t *testing.T) {
		ctrl := rand.New(rand.NewPCG(seed, 0x7C9))

		sh := dstnet.NewStreamHub(seed, dstnet.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          5 * time.Millisecond,
			MaxJitter:         3 * time.Millisecond,
			MinSegment:        7,
			MaxSegment:        64,
			DisconnectRate:    0.45,
			MinDisconnectByte: 40,
			MaxDisconnectByte: 900,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		})
		defer sh.Close()

		// 1. SMTP Plaintext & STARTTLS servers
		// Multi-kilobyte DATA payloads (>4096-byte bufio.Writer / TLS record) end past
		// inbound byte 6000, so MaxDisconnectByte=4500 injects disconnects across greeting,
		// STARTTLS, AUTH, envelope commands, and multi-segment DATA before the final ".\r\n".
		smtpChaosCfg := dstnet.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          4 * time.Millisecond,
			MaxJitter:         2 * time.Millisecond,
			MinSegment:        16,
			MaxSegment:        128,
			DisconnectRate:    0.45,
			MinDisconnectByte: 30,
			MaxDisconnectByte: 4500,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		}
		lnSMTPPlain := sh.Listen("smtp-plain")
		lnSMTPPlain.SetConfig(smtpChaosCfg)
		smtpPlain := smtptest.NewUnstartedServer()
		smtpPlain.Listener = lnSMTPPlain
		smtpPlain.Start()
		defer smtpPlain.Close()

		lnSMTPTLS := sh.Listen("smtp-starttls")
		lnSMTPTLS.SetConfig(smtpChaosCfg)
		smtpTLS := smtptest.NewUnstartedServer()
		smtpTLS.Listener = lnSMTPTLS
		smtpTLS.TLS = &tls.Config{
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519},
		}
		smtpTLS.SetUser("mailer", "s3cret")
		smtpTLS.Start()
		defer smtpTLS.Close()

		// 2. Syslog TCP server (mixed RFC 6587 octet-counting & non-transparent)
		lnSysTCP := sh.Listen("syslog-tcp")
		sysTCP := syslogtest.NewUnstartedServer()
		sysTCP.Listener = lnSysTCP
		sysTCP.Start()
		defer sysTCP.Close()

		// 3. NETCONF SSH server (base:1.0 & base:1.1)
		// Use higher byte thresholds for SSH handshake + mid-RPC disconnect chaos.
		lnNC := sh.Listen("netconf-ssh")
		lnNC.SetConfig(dstnet.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          2 * time.Millisecond,
			MaxJitter:         time.Millisecond,
			MinSegment:        64,
			MaxSegment:        256,
			DisconnectRate:    0.40,
			MinDisconnectByte: 1800,
			MaxDisconnectByte: 4200,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		})
		ncSrv := netconftest.NewUnstartedServer()
		ncSrv.Listener = lnNC
		ncSrv.SetConfig(netconftest.Running, `<cfg xmlns="urn:dst"><ver>0</ver></cfg>`)
		ncSrv.Start()
		defer ncSrv.Close()

		var ackPlain, ackTLS []string
		var openNCSessions []*dstNCSession

		attemptSMTP := func(useTLS bool, tag string) bool {
			ln := lnSMTPPlain
			srv := smtpPlain
			if useTLS {
				ln = lnSMTPTLS
				srv = smtpTLS
			}
			conn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
			if err != nil {
				return false
			}
			defer conn.Close()

			cli, err := smtp.NewClient(conn, "localhost")
			if err != nil {
				return false
			}
			if useTLS {
				tlsCfg := &tls.Config{
					RootCAs:          pool,
					ServerName:       "localhost",
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519},
					Rand:             &pcgReader{rng: ctrl},
				}
				if err := cli.StartTLS(tlsCfg); err != nil {
					return false
				}
				if err := cli.Auth(smtp.PlainAuth("", "mailer", "s3cret", "localhost")); err != nil {
					return false
				}
			}
			if err := cli.Mail("sender@example.com"); err != nil {
				return false
			}
			if err := cli.Rcpt("rcpt@example.com"); err != nil {
				return false
			}
			wc, err := cli.Data()
			if err != nil {
				return false
			}
			body := fmt.Sprintf("Subject: %s\r\n\r\nLine1-%s\r\n.dot-stuffed-%s\r\n%s",
				tag, tag, tag, strings.Repeat("payload-segment-line-0123456789abcdef\r\n", 150))
			if _, err := io.WriteString(wc, body); err != nil {
				return false
			}
			// 250 reply after "." is observed iff wc.Close() returns nil!
			if err := wc.Close(); err != nil {
				return false
			}
			_ = cli.Quit()
			return true
		}

		attemptSyslogStream := func(round int) int {
			conn, err := lnSysTCP.DialContext(context.Background(), "tcp", sysTCP.Addr)
			if err != nil {
				return 0
			}
			defer conn.Close()

			sent := 0
			for j := range 3 {
				msg := fmt.Sprintf("<165>1 2026-12-18T19:00:00Z node%d app 10 R%dF%d - stream-log-%d-%d", round, round, j, round, j)
				var frame string
				switch (round + j) % 3 {
				case 0: // RFC 6587 octet-counting
					frame = fmt.Sprintf("%d %s", len(msg), msg)
				case 1: // non-transparent LF
					frame = msg + "\n"
				default: // non-transparent CRLF
					frame = msg + "\r\n"
				}
				if _, err := io.WriteString(conn, frame); err != nil {
					break
				}
				sent++
			}
			return sent
		}

		for r := range rounds {
			// A) SMTP Plaintext & STARTTLS deliveries under fragmentation & mid-DATA disconnects/resets
			plainTag := fmt.Sprintf("plain-r%d", r)
			okPlain := attemptSMTP(false, plainTag)
			synctest.Wait()
			if okPlain {
				ackPlain = append(ackPlain, plainTag)
			}

			tlsTag := fmt.Sprintf("tls-r%d", r)
			okTLS := attemptSMTP(true, tlsTag)
			synctest.Wait()
			if okTLS {
				ackTLS = append(ackTLS, tlsTag)
			}

			// B) Syslog TCP mixed framing
			sysSent := attemptSyslogStream(r)
			synctest.Wait()

			// C) NETCONF SSH base:1.0 & base:1.1 competing sessions
			capURI := netconftest.CapBase11
			if r%2 == 1 {
				capURI = netconftest.CapBase10
			}
			ncStatus := "dial-fail"
			if sess, err := openDSTNetconf(lnNC, ncSrv, capURI, ctrl); err == nil {
				openNCSessions = append(openNCSessions, sess)
				ncStatus = "opened"
				_, _, _, _ = sess.callRPC(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/>`)
				_ = ncSrv.Notify(fmt.Sprintf(`<ev xmlns="urn:dst"><r>%d</r></ev>`, r))

				// Compete for candidate lock, edit candidate via copy-config, optionally commit or leave dirty on disconnect.
				if ok, _, _, werr := sess.callRPC(`<lock><target><candidate/></target></lock>`); werr == nil && ok {
					cfgXML := fmt.Sprintf(`<cfg xmlns="urn:dst"><ver>%d</ver></cfg>`, r+1)
					_, _, _, werr = sess.callRPC(`<copy-config><target><candidate/></target><source><config>` + cfgXML + `</config></source></copy-config>`)
					if werr == nil && ctrl.IntN(2) == 0 {
						if okC, _, _, cerr := sess.callRPC(`<commit/>`); cerr == nil && okC {
							ncStatus = "committed"
						}
						_, _, _, _ = sess.callRPC(`<unlock><target><candidate/></target></unlock>`)
					} else {
						// Disconnect or kill-session while holding candidate lock!
						if len(openNCSessions) >= 2 && ctrl.IntN(2) == 0 {
							killer := openNCSessions[0]
							if killer.id != sess.id {
								_, _, _, _ = killer.callRPC(fmt.Sprintf(`<kill-session><session-id>%d</session-id></kill-session>`, sess.id))
							}
						}
						sess.close()
						openNCSessions = openNCSessions[:len(openNCSessions)-1]
						ncStatus = "aborted-with-lock"
					}
				}
			}
			synctest.Wait()

			res.trace = append(res.trace, fmt.Sprintf("r=%d|p=%v|t=%v|sys=%d|nc=%s",
				r, okPlain, okTLS, sysSent, ncStatus))
		}

		// Close all remaining chaotic NETCONF sessions so every dead/aborted session releases locks.
		for _, s := range openNCSessions {
			s.close()
		}
		openNCSessions = nil
		time.Sleep(30 * time.Millisecond)
		synctest.Wait()

		// INVARIANT 1: SMTP Transaction Atomicity!
		// Every message in srv.Messages() MUST correspond 1-to-1 to a transaction where client received 250!
		checkSMTPAtomicity := func(name string, srv *smtptest.Server, acked []string, wantTLS bool) {
			msgs := srv.Messages()
			if len(msgs) != len(acked) {
				t.Fatalf("%s SMTP atomicity violated: server recorded %d messages, client received 250 for %d (%v)",
					name, len(msgs), len(acked), acked)
			}
			for i, m := range msgs {
				tag := acked[i]
				if !strings.Contains(string(m.Data), "Subject: "+tag+"\r\n") || !strings.Contains(string(m.Data), "\r\n.dot-stuffed-"+tag+"\r\n") {
					t.Fatalf("%s message[%d] corrupted or mismatched tag %q: %q", name, i, tag, string(m.Data))
				}
				if wantTLS && (m.TLS == nil || m.AuthUser != "mailer") {
					t.Fatalf("%s message[%d] missing TLS/AuthUser metadata: %+v", name, i, m)
				}
			}
		}
		checkSMTPAtomicity("Plaintext", smtpPlain, ackPlain, false)
		checkSMTPAtomicity("STARTTLS", smtpTLS, ackTLS, true)

		// Heal all stream listeners (keep small MaxSegment fragmentation, disable DisconnectRate)
		// and prove recovery convergence on all 3 services!
		healedCfg := dstnet.StreamConfig{
			MinDelay:       time.Millisecond,
			MaxDelay:       2 * time.Millisecond,
			MinSegment:     24,
			MaxSegment:     96,
			DisconnectRate: 0,
			Direction:      wiretest.DirInbound,
		}
		sh.SetConfig(healedCfg)

		// Healed SMTP delivery
		if !attemptSMTP(false, "plain-healed") || !attemptSMTP(true, "tls-healed") {
			t.Fatal("healed SMTP deliveries failed")
		}
		synctest.Wait()
		ackPlain = append(ackPlain, "plain-healed")
		ackTLS = append(ackTLS, "tls-healed")
		checkSMTPAtomicity("Plaintext-postheal", smtpPlain, ackPlain, false)
		checkSMTPAtomicity("STARTTLS-postheal", smtpTLS, ackTLS, true)

		// INVARIANT 2: NETCONF Lock & Candidate Safety!
		// Zero locks remain held by dead sessions, candidate matches running, and a fresh healthy session
		// can lock both running and candidate, edit candidate, commit, unlock, and read back consistent config!
		if ncSrv.Config(netconftest.Candidate) != ncSrv.Config(netconftest.Running) {
			t.Fatalf("dirty candidate leaked after chaotic session disconnects: cand=%q run=%q",
				ncSrv.Config(netconftest.Candidate), ncSrv.Config(netconftest.Running))
		}
		healthyNC, err := openDSTNetconf(lnNC, ncSrv, netconftest.CapBase11, ctrl)
		if err != nil {
			t.Fatalf("open healthy NETCONF session: %v", err)
		}
		for _, op := range []string{
			`<lock><target><running/></target></lock>`,
			`<lock><target><candidate/></target></lock>`,
			`<copy-config><target><candidate/></target><source><config><cfg xmlns="urn:dst"><ver>999</ver></cfg></config></source></copy-config>`,
			`<commit/>`,
			`<unlock><target><candidate/></target></unlock>`,
			`<unlock><target><running/></target></unlock>`,
		} {
			if ok, _, rpcErr, werr := healthyNC.callRPC(op); !ok || rpcErr || werr != nil {
				t.Fatalf("healthy NETCONF op %s failed: ok=%v rpcErr=%v werr=%v", op, ok, rpcErr, werr)
			}
		}
		_, gotXML, rpcErr, werr := healthyNC.callRPC(`<get-config><source><running/></source></get-config>`)
		if rpcErr || werr != nil || gotXML != `<cfg xmlns="urn:dst"><ver>999</ver></cfg>` {
			t.Fatalf("healthy NETCONF get-config = (%q, rpcErr=%v, werr=%v)", gotXML, rpcErr, werr)
		}
		healthyNC.close()
		synctest.Wait()
		res.finalNCXML = gotXML

		// INVARIANT 3: Syslog TCP Framing (strictly monotonic Seq + post-heal mixed octet-counting & non-transparent frames intact)
		sysVerifyConn, err := lnSysTCP.DialContext(context.Background(), "tcp", sysTCP.Addr)
		if err != nil {
			t.Fatalf("dial healed syslog TCP: %v", err)
		}
		m1 := "<165>1 2026-12-18T20:00:00Z host app 1 HEAL_OCTET - exact-octet-frame"
		m2 := "<165>1 2026-12-18T20:00:01Z host app 1 HEAL_DELIM - exact-delim-frame"
		if _, err := fmt.Fprintf(sysVerifyConn, "%d %s%s\n", len(m1), m1, m2); err != nil {
			t.Fatalf("write healed syslog TCP: %v", err)
		}
		_ = sysVerifyConn.Close()
		time.Sleep(40 * time.Millisecond)
		synctest.Wait()

		sysMsgs := sysTCP.Messages()
		var sawOctet, sawDelim bool
		for i, m := range sysMsgs {
			if m.Seq != i+1 {
				t.Fatalf("Syslog TCP Seq[%d] = %d, want %d", i, m.Seq, i+1)
			}
			if m.MsgID == "HEAL_OCTET" && m.ParseErr == nil && m.Framing == syslogtest.FramingOctetCounting && m.Msg == "exact-octet-frame" {
				sawOctet = true
			}
			if m.MsgID == "HEAL_DELIM" && m.ParseErr == nil && m.Framing == syslogtest.FramingNonTransparent && m.Msg == "exact-delim-frame" {
				sawDelim = true
			}
		}
		if !sawOctet || !sawDelim {
			t.Fatalf("healed Syslog TCP mixed framing missing frames: sawOctet=%v sawDelim=%v", sawOctet, sawDelim)
		}

		res.smtpStats = [2]dstnet.StreamStats{lnSMTPPlain.Stats(), lnSMTPTLS.Stats()}
		res.sysStats = lnSysTCP.Stats()
		res.ncStats = lnNC.Stats()

		// Clean shutdown in 0 virtual ns.
		closeStart := time.Now()
		smtpPlain.Close()
		smtpTLS.Close()
		sysTCP.Close()
		ncSrv.Close()
		_ = sh.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("Stream servers Close waited %v, want 0", d)
		}
	})

	return res
}

func checkStreamChaosSeed(t *testing.T, seed uint64, rounds int) {
	t.Helper()
	r1 := runStreamProtocolsDST(t, seed, rounds)
	r2 := runStreamProtocolsDST(t, seed, rounds)
	if r1.smtpStats != r2.smtpStats || r1.sysStats != r2.sysStats || r1.ncStats != r2.ncStats {
		t.Fatalf("seed %d StreamStats diverged:\nrun1=%+v\nrun2=%+v", seed, r1, r2)
	}
	if r1.finalNCXML != r2.finalNCXML || !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d Stream trace diverged:\nrun1=%v\nrun2=%v", seed, r1.trace, r2.trace)
	}
}

func TestDSTStreamProtocolsChaos(t *testing.T) {
	silenceStdLog(t)

	rapid.Check(t, func(rt *rapid.T) {
		seed := rapid.Uint64().Draw(rt, "seed")
		rounds := rapid.IntRange(2, 4).Draw(rt, "rounds")
		checkStreamChaosSeed(t, seed, rounds)
	})
}

func FuzzDSTStreamProtocolsChaos(f *testing.F) {
	f.Add(uint64(42), uint8(5))
	f.Add(uint64(144), uint8(1))
	f.Add(uint64(1337), uint8(6))
	f.Fuzz(func(t *testing.T, seed uint64, rawRounds uint8) {
		silenceStdLog(t)
		rounds := 4 + int(rawRounds%4)
		checkStreamChaosSeed(t, seed, rounds)
	})
}
