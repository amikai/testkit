// Package ntptest provides an in-process NTPv4 server-mode test double and
// 48-byte wire header codec for testing NTP and SNTP clients.
//
// # Quick start
//
// Start a loopback test server bound to a test and inject a clock offset:
//
//	srv := ntptest.NewTestServer(t)
//	srv.SetOffset(5 * time.Second)
//	// Dial srv.Addr from your NTP client under test.
//
// Jump the server clock to a specific instant such as the 2036 era rollover:
//
//	srv.SetTime(time.Date(2036, 2, 7, 6, 28, 16, 0, time.UTC))
//
// Simulate asymmetric network latency (client sees offset +(a-b)/2 and RTT a+b):
//
//	srv.SetNetworkDelay(100*time.Millisecond, 20*time.Millisecond)
//
// Script per-packet behavior with SetOnPacket:
//
//	srv.SetOnPacket(func(ex *ntptest.Exchange) {
//		switch ex.Seq {
//		case 1:
//			ex.Drop()
//		case 2:
//			ex.Kiss("RATE")
//		default:
//			ex.Response.Stratum = 2
//		}
//	})
//
// # Scope
//
// Server handles RFC 5905 Mode 3 client requests for NTP versions 1 through 4
// and replies with Mode 4 48-byte server packets. Bytes after the 48-byte
// header remain in Exchange.RequestRaw and are never reflected in replies
// (RFC 7822 §4). Symmetric, broadcast, control (Mode 6), private (Mode 7), and
// cryptographic authentication modes are not implemented.
//
// # Concurrency and synctest
//
// OnPacket hooks run concurrently across per-packet goroutines; hooks must not
// block or call Server.Close. Mutating Exchange.Response.TransmitTime directly
// without Exchange.ProcessingDelay skips the wait and only tests client
// subtraction formulas (client RTT can shrink or become negative).
//
// NewServer and NewTestServer bind real UDP sockets and must not be used inside
// a testing/synctest bubble. For deterministic virtual-clock tests, construct a
// server with NewUnstartedServer and assign an endpoint from
// wiretest.NewPacketPair to Conn inside the bubble before calling Start. Wrap
// Conn with wiretest.WrapPacketConn to inject deterministic delay, jitter,
// drops, or datagram truncation.
package ntptest
