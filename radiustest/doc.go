// Package radiustest provides an in-process RADIUS UDP server test double and
// wire codec for testing RADIUS authentication and accounting clients.
//
// # Quick start
//
// Start a loopback test server bound to a test and register a user:
//
//	srv := radiustest.NewTestServer(t, "testing123")
//	srv.SetUser("alice", "secret",
//		radiustest.StringAttr(radiustest.AttrFilterID, "admins"),
//		radiustest.StringAttr(radiustest.AttrReplyMessage, "welcome"),
//	)
//	// Send RADIUS UDP packets to srv.Addr using shared secret "testing123".
//
// Enforce Message-Authenticator on Access-Request packets (Blast-RADIUS):
//
//	srv.SetRequireMessageAuthenticator(true)
//
// Inject latency or script per-packet faults with SetDelay and SetOnPacket:
//
//	srv.SetDelay(20 * time.Millisecond)
//	srv.SetOnPacket(func(ex *radiustest.Exchange) {
//		switch ex.Seq {
//		case 1:
//			ex.Drop()
//		case 2:
//			ex.Challenge([]byte("state-1"),
//				radiustest.StringAttr(radiustest.AttrReplyMessage, "enter OTP"),
//			)
//		default:
//			ex.ResponseSecret = "wrong-secret"
//		}
//	})
//
// # Scope
//
// Server implements RADIUS over UDP for Access-Request (RFC 2865 PAP, CHAP,
// Proxy-State, and Vendor-Specific attributes), MS-CHAPv2 (RFC 2548 and
// RFC 2759 Microsoft VSA 311 sub-attributes 11, 25, and 26), Accounting-Request
// (RFC 2866), and Message-Authenticator verification and response signing
// (RFC 3579 and draft-ietf-radext-deprecating-radius). SetUser matches the full
// User-Name attribute; MS-CHAPv2 strips any leading DOMAIN\ prefix when hashing
// per RFC 2759 §8.2. EAP, CoA and Disconnect (RFC 5176), and RadSec (TCP/TLS)
// are out of scope.
//
// # Concurrency and synctest
//
// OnPacket hooks run concurrently across per-packet goroutines. Hooks must not
// block, call Server.Close, or retain *Exchange after returning.
//
// NewServer and NewTestServer bind real UDP sockets and must not be used inside
// a testing/synctest bubble. For deterministic virtual-clock tests, construct a
// server with NewUnstartedServer and assign an endpoint from
// wiretest.NewPacketPair to Conn inside the bubble before calling Start. Wrap
// Conn with wiretest.WrapPacketConn to inject deterministic delay, jitter,
// drops, or datagram truncation.
package radiustest
