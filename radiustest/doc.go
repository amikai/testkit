// Package radiustest provides an in-process RADIUS UDP server test double and
// wire codec for testing RADIUS authentication and accounting clients.
//
// Use [NewTestServer] in tests, [NewServer] without a [testing.TB], and
// [NewUnstartedServer] to configure fields before [Server.Start]. [Server] does
// not record requests. Inspect them in the hook set by [Server.SetOnPacket],
// and use [Server.RequestCount] for totals.
//
// # Scope
//
// [Server] handles RADIUS over UDP for Access-Request (RFC 2865 PAP, CHAP,
// Proxy-State, and Vendor-Specific attributes), MS-CHAPv2 (RFC 2548 and
// RFC 2759 Microsoft VSA 311 sub-attributes 11, 25, and 26), Accounting-Request
// (RFC 2866), and Message-Authenticator verification and response signing
// (RFC 3579 and draft-ietf-radext-deprecating-radius). EAP, CoA and Disconnect
// (RFC 5176), and RadSec (TCP and TLS) are out of scope.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer] and assign an endpoint from wiretest.NewPacketPair to
// [Server.Conn] before calling [Server.Start]. Wrap [Server.Conn] with
// wiretest.WrapPacketConn to inject deterministic delay, jitter, drops, or
// truncation.
package radiustest
