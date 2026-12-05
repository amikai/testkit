// Package snmptest provides in-process SNMPv1, SNMPv2c, and SNMPv3 test doubles
// (Agent and TrapReceiver) and an ASN.1 BER wire codec using only the Go
// standard library.
//
// # Quick start
//
// Start a loopback SNMP agent bound to a test and populate MIB values:
//
//	agent := snmptest.NewTestAgent(t)
//	agent.Set("1.3.6.1.2.1.1.1.0", snmptest.OctetString("edge-router-1"))
//	agent.SetReadOnly("1.3.6.1.2.1.1.2.0", snmptest.ObjectID("1.3.6.1.4.1.8072.3.2.10"))
//	agent.SetFunc("1.3.6.1.2.1.1.3.0", func() snmptest.Value {
//		return snmptest.TimeTicks(12345)
//	})
//	// Query agent.Addr (or agent.Host() and agent.Port()) with community "public".
//
// Use SetReadCommunity and SetWriteCommunity to split community access, and
// Requests or WaitForRequest to inspect received requests.
//
// Configure an SNMPv3 USM user:
//
//	agent.SetUser(snmptest.V3User{
//		Name:         "ops",
//		AuthProtocol: snmptest.AuthSHA256,
//		AuthPass:     "authpass123",
//		PrivProtocol: snmptest.PrivAES128,
//		PrivPass:     "privpass123",
//	})
//
// Capture SNMP traps and informs with TrapReceiver:
//
//	recv := snmptest.NewTestTrapReceiver(t)
//	// Configure your application to emit traps or informs to recv.Addr.
//	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
//	defer cancel()
//	trap, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
//		return tr.TrapOID.String() == "1.3.6.1.6.3.1.1.5.3"
//	})
//
// # Fault injection
//
// Inject response delays or script per-packet errors, drops, and raw replies
// with Agent.SetDelay and Agent.SetOnPacket:
//
//	agent.SetDelay(20 * time.Millisecond)
//	agent.SetOnPacket(func(ex *snmptest.Exchange) {
//		switch ex.Seq {
//		case 1:
//			ex.Drop()
//		case 2:
//			ex.SetError(snmptest.ErrGenErr, 1)
//		default:
//			ex.Delay = 50 * time.Millisecond
//		}
//	})
//
// A dropped request, raw response, or non-zero error status skips SET mutations.
// Use TrapReceiver.SetOnTrap to drop, delay, or alter SNMPv2c/v3 Inform ACKs.
//
// # Scope
//
// Agent serves Get, GetNext, GetBulk, and atomic two-phase Set over UDP for
// SNMPv1 (RFC 1157), SNMPv2c (RFC 3416), and SNMPv3 USM (RFC 3412, RFC 3414,
// RFC 3826, RFC 7860) with MD5, SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512
// authentication and DES and AES-128 privacy. Agent handles SNMPv3 engineID
// discovery and timeliness Report PDUs automatically.
//
// TrapReceiver captures SNMPv1 traps (mapping TrapOID per RFC 3584), SNMPv2c
// traps and informs, and SNMPv3 traps and informs, and sends Inform ACKs
// automatically. Malformed datagrams and failed SNMPv3 trap authentications are
// recorded with Raw and ParseErr populated.
//
// MIB file parsing, VACM view-based access control, AES-192/256 (Blumenthal),
// and SNMP over TCP/DTLS are out of scope.
//
// # Concurrency and synctest
//
// OnPacket and OnTrap hooks run concurrently across per-packet goroutines.
// Hooks must not block, call Close, or retain the exchange pointer after
// returning.
//
// NewAgent, NewTestAgent, NewTrapReceiver, NewTestTrapReceiver, and Start with
// a nil Conn bind real UDP sockets and must not be used inside a
// testing/synctest bubble. For deterministic virtual-clock tests, construct an
// unstarted Agent or TrapReceiver and assign an endpoint from
// wiretest.NewPacketPair to Conn inside the bubble before calling Start. Wrap
// Conn with wiretest.WrapPacketConn to inject deterministic delay, jitter,
// drops, or datagram truncation.
package snmptest
