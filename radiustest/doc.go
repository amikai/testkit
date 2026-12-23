// Package radiustest provides an in-process RADIUS server test double and wire
// codec over UDP, TCP (RFC 6613), and RadSec TLS (RFC 6614) for testing RADIUS
// authentication, accounting, and dynamic authorization (CoA / Disconnect)
// clients.
//
// Use [NewServer], [NewTCPServer], [NewTLSServer], or [NewMTLSServer] in tests,
// or [NewUnstartedServer] to configure
// [Server.Conn], [Server.Listener], [Server.TLS], [Server.Secret],
// [Server.RequireMessageAuthenticator], users, or runtime controls before
// [Server.Start]. Verified requests are recorded for inspection
// via [Server.Requests], [Server.ResetRequests], and [Server.WaitForRequest]
// (including [RecordedRequest.TLS] on RadSec connections), while
// [Server.RequestCount] counts all received packets/frames (including discarded
// packets). Use [Server.SetOnPacket] to inspect or mutate individual replies.
//
// # Scope
//
// [Server] handles RADIUS over UDP, TCP, and RadSec TLS (default shared secret
// [DefaultRadSecSecret] "radsec") for Access-Request (RFC 2865 PAP, CHAP,
// Proxy-State, and Vendor-Specific attributes), MS-CHAPv2 (RFC 2548 and
// RFC 2759 Microsoft VSA 311 sub-attributes 11, 25, and 26), Accounting-Request
// (RFC 2866), Status-Server keepalives (RFC 5997 / RFC 6614 §2.4), Dynamic
// Authorization CoA-Request and Disconnect-Request (RFC 5176, including
// Error-Cause NAKs), and Message-Authenticator verification and response
// signing (RFC 3579 and draft-ietf-radext-deprecating-radius). EAP is out of
// scope.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer], set [Server.Secret] (required unless [Server.TLS] is
// non-nil, which defaults empty [Server.Secret] to [DefaultRadSecSecret]), and
// assign a UDP endpoint from wiretest.NewNet (via MustListenPacket) or
// wiretest.NewPacketPair (optionally wrapped with wiretest.WrapPacketConn) to
// [Server.Conn], or assign a stream listener from wiretest.NewNet (via
// MustListen) or wiretest.NewPipeListener (optionally wrapped with
// wiretest.WrapListener) to [Server.Listener] (with optional [Server.TLS] for
// RadSec) before calling [Server.Start]. [Server.Dial] and [Server.DialTLS]
// automatically route through virtual endpoints that implement DialContext.
package radiustest
