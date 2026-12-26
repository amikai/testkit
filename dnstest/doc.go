// Package dnstest provides an in-process DNS server (RFC 1035 / RFC 3596 /
// RFC 2782 / RFC 6891 / RFC 7858 / RFC 8484 / RFC 8659 / RFC 9460) over UDP,
// TCP, DNS-over-TLS (DoT), and DNS-over-HTTPS (DoH) for testing DNS clients and
// resolvers.
//
// Use [NewServer] in tests (which binds UDP and TCP on the same loopback
// port so UDP-to-TCP truncation fallback works out of the box),
// [NewUDPServer], [NewTCPServer], [NewTLSServer],
// [NewMTLSServer], or [NewDoHServer] for a single transport, and
// [NewUnstartedServer] to configure [Server.PacketConn], [Server.Listener],
// [Server.TLS], [Server.DoH], [Server.DoHPath], records, delays, or hooks
// before calling [Server.Start].
//
// # Supported DNS Surface
//
//   - Record types: A, AAAA, CNAME, PTR, NS, TXT, MX, SRV, SOA, CAA, SVCB,
//     HTTPS, and EDNS0 OPT. A query with an EDNS version other than 0 gets
//     BADVERS.
//   - Zone semantics: case-insensitive FQDN matching, CNAME chaining (up to 8
//     hops), NODATA (NOERROR with empty answer) when a name exists for other
//     types or only has names below it (RFC 8020 §3.1), and NXDOMAIN when a
//     name does not exist.
//   - Transports & framing: UDP 512-byte (or EDNS0 / [Server.SetUDPSizeLimit])
//     truncation setting TC=1, RFC 1035 §4.2.2 2-byte length-prefixed TCP/DoT
//     framing, RFC 8484 DNS-over-HTTPS GET/POST over HTTP/2 and HTTP/1.1, and
//     safe DNS name-compression decoding with pointer-loop guards.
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
// [Server.Resolver] and [Server.HTTPClient] automatically route queries over
// virtual transports that implement DialContext, and [Server.Resolver] can be
// wired into wiretest.Net.SetResolver for end-to-end virtual name resolution.
package dnstest
