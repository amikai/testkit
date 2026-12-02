// Package ntptest provides an in-process NTPv4 server-mode test double and
// 48-byte wire header codec for testing NTP and SNTP clients.
//
// # Scope
//
// Server implements RFC 5905 server mode (Mode 3 client requests answered with
// Mode 4 server responses) for NTP versions 2–4, plus synthetic Mode 3 NTPv1
// packets (historical RFC 1059 VN1 packets with Mode 0 are not supported). It
// does not implement symmetric active/passive, broadcast, control (Mode 6),
// private (Mode 7), or cryptographic authentication protocols.
//
// Supported protocol behaviors include:
//   - RFC 5905 §7.4 Kiss-o'-Death responses with configurable ASCII kiss codes.
//   - RFC 7822 extension field framing validation for NTPv4 packets (with
//     stricter {4, 20, 24}-byte NTPv4 legacy MAC lengths, and 4–24 byte
//     4-byte-aligned legacy MAC handling for NTP versions 1–3). Server replies
//     never echo extension fields (RFC 7822 §4).
//   - RFC 8633 handling of Mode 6/7 rejection and client origin timestamp echo.
//   - RFC 9109 source-port routing (replies are sent to the request's source
//     address and port).
//
// # Deterministic Testing with testing/synctest
//
// Real UDP sockets created by NewServer, NewTestServer, or Start (with a nil
// Conn) block in Go's netpoller and must not be used inside a testing/synctest
// bubble. Use NewMemoryTestServer (passing the inner *testing.T from
// synctest.Test's callback) or NewMemoryPacketConnPair for deterministic
// virtual-clock tests inside synctest.Test.
package ntptest
