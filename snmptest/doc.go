// Package snmptest provides in-process SNMPv1, SNMPv2c, and SNMPv3 test doubles
// ([Agent] and [TrapReceiver]) and an ASN.1 BER wire codec using only the Go
// standard library.
//
// Use [NewAgent] and [NewTrapReceiver] in tests, or [NewUnstartedAgent] and
// [NewUnstartedTrapReceiver] to configure fields before [Agent.Start] or
// [TrapReceiver.Start].
//
// # Scope
//
// [Agent] serves Get, GetNext, GetBulk, and atomic two-phase Set over UDP for
// SNMPv1 (RFC 1157), SNMPv2c (RFC 3416), and SNMPv3 USM (RFC 3412, RFC 3414,
// RFC 3826, RFC 7860) with MD5, SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512
// authentication and DES, AES-128, AES-192, and AES-256 privacy (both
// Blumenthal and Reeder/Cisco key-extension variants). [Agent] handles SNMPv3
// engineID discovery and timeliness Report PDUs automatically. If a response
// exceeds the UDP limit or the client's msgMaxSize, GetBulk returns fewer
// variable bindings and every other request gets [ErrTooBig].
//
// [Agent] is more lenient than a real agent in some places. A SET may create an
// object or change the type of its value. SNMPv3 requests are answered for any
// contextEngineID and contextName, and for a msgID or msgMaxSize outside the
// range in RFC 3412 section 6; a msgMaxSize from 1 to 483 counts as 484. A
// message with privacy but no authentication gets a Report, where RFC 3412
// section 7.2 discards it.
//
// [TrapReceiver] captures SNMPv1 traps (mapping [Trap.TrapOID] per RFC 3584),
// SNMPv2c traps and informs, and SNMPv3 traps and informs, and acknowledges
// informs automatically. An SNMPv3 inform without the reportable flag is
// acknowledged with the engine ID it carries, even if that is not
// [TrapReceiver.EngineID]. Malformed datagrams and failed SNMPv3 trap
// authentications are recorded with [Trap.Raw] and [Trap.ParseErr] populated. A
// reportable SNMPv3 message for another engine that cannot be decrypted counts
// as an inform that needs discovery: it gets a Report and is not recorded.
//
// [TrapReceiver] remembers the engine boots and engine time of every SNMPv3
// sender. An authenticated trap is recorded with [ErrNotInTimeWindow] if its
// boots went down or its time is more than 150 seconds behind, as RFC 3414
// section 3.2 requires. A trap that carries [TrapReceiver.EngineID] is checked
// against the receiver's own clock, but only if it has the reportable flag. The
// time of the sender must therefore advance with the
// clock, also inside a synctest bubble. [TrapReceiver.Reset] does not forget the
// senders.
//
// MIB file parsing, VACM view-based access control, and SNMP over TCP or DTLS
// are out of scope.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct an [Agent] or [TrapReceiver]
// with [NewUnstartedAgent] or [NewUnstartedTrapReceiver] and assign a UDP
// endpoint from wiretest.NewNet (via MustListenPacket) or
// wiretest.NewPacketPair (optionally wrapped with wiretest.WrapPacketConn) to
// [Agent.Conn] or [TrapReceiver.Conn] before calling [Agent.Start] or
// [TrapReceiver.Start].
package snmptest
