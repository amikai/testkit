// Package ntptest provides an in-process NTPv4 server-mode test double and
// 48-byte wire header codec for testing NTP and SNTP clients.
//
// Use [NewTestServer] in tests, [NewServer] without a [testing.TB], and
// [NewUnstartedServer] to configure fields before [Server.Start]. [Server] does
// not record requests. Inspect them in the hook set by [Server.SetOnPacket],
// and use [Server.RequestCount] for totals.
//
// # Scope
//
// [Server] handles RFC 5905 Mode 3 client requests for NTP versions 1 through 4
// and replies with Mode 4 48-byte server packets. Other modes and versions are
// discarded without a reply. Trailing bytes after the 48-byte header remain in
// [Exchange.RequestRaw] and are never reflected in replies (RFC 7822 §4).
// Symmetric, broadcast, control (Mode 6), private (Mode 7), and cryptographic
// authentication modes are out of scope.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer] and assign an endpoint from wiretest.NewPacketPair to
// [Server.Conn] before calling [Server.Start]. Wrap [Server.Conn] with
// wiretest.WrapPacketConn to inject deterministic delay, jitter, drops, or
// truncation.
package ntptest
