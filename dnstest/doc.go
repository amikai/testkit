// Package dnstest provides an in-process DNS server (RFC 1035 / RFC 3596 /
// RFC 2782 / RFC 6891 / RFC 7858) over UDP, TCP, and DNS-over-TLS (DoT) for
// testing DNS clients and resolvers.
//
// Use [NewTestServer] in tests (which binds UDP and TCP on the same loopback
// port so UDP-to-TCP truncation fallback works out of the box),
// [NewTestUDPServer], [NewTestTCPServer], or [NewTestTLSServer] for a single
// transport, and [NewUnstartedServer] to configure [Server.PacketConn],
// [Server.Listener], [Server.TLS], records, delays, or hooks before calling
// [Server.Start].
//
// # Supported DNS Surface
//
//   - Record types: A, AAAA, CNAME, PTR, NS, TXT, MX, SRV, SOA, and EDNS0 OPT.
//   - Zone semantics: case-insensitive FQDN matching, CNAME chaining (up to 8
//     hops), NODATA (NOERROR with empty answer) when a name exists for other
//     types, and NXDOMAIN when a name does not exist.
//   - Truncation & framing: UDP 512-byte (or EDNS0 / [Server.SetUDPSizeLimit])
//     truncation setting TC=1, RFC 1035 §4.2.2 2-byte length-prefixed TCP/DoT
//     framing, and safe DNS name-compression decoding with pointer-loop guards.
//   - Fault injection: [Server.SetDelay], [Server.SetUDPSizeLimit], and
//     [Server.SetOnQuery] ([Exchange.Drop], [Exchange.SendRaw],
//     [Exchange.SetRCode], [Exchange.Delay]).
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer], bind endpoints from wiretest.NewNet (via MustListenPacket
// and MustListen) or point-to-point endpoints (wiretest.NewPacketPair,
// wiretest.NewPipeListener, wiretest.WrapPacketConn, wiretest.WrapListener) to
// [Server.PacketConn] and [Server.Listener], and call [Server.Start].
// [Server.Resolver] automatically routes queries over virtual transports that
// implement DialContext, and can be wired into wiretest.Net.SetResolver for
// end-to-end virtual name resolution.
package dnstest
