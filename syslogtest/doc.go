// Package syslogtest provides an in-process syslog collector test double and
// RFC 5424 / RFC 3164 message parser for testing application syslog output.
//
// # Quick start
//
// Start a loopback UDP, TCP, or TLS collector bound to a test and wait for a
// matching message:
//
//	srv := syslogtest.NewTestUDPServer(t)
//	// Configure your application to emit syslog messages to srv.Addr.
//	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
//	defer cancel()
//	msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
//		return m.MsgID == "AUTH_LOGIN"
//	})
//	if err != nil {
//		t.Fatal(err)
//	}
//	if msg.ParseErr != nil {
//		t.Fatalf("malformed syslog %q: %v", msg.Raw, msg.ParseErr)
//	}
//
// Use NewTestTCPServer for RFC 6587 streams (octet-counting and
// non-transparent framing) and NewTestTLSServer for RFC 5425 TLS streams with
// an ephemeral loopback certificate exposed via ClientTLSConfig and Certificate.
//
// # Wire preservation and scope
//
// Server strips only transport framing bytes (RFC 6587 octet-count prefixes and
// non-transparent LF, CRLF, or NUL delimiters). Message.Raw holds the deframed
// wire bytes (including any trailing newline on UDP/unixgram or octet-counted
// streams, and any UTF-8 BOM). Message.Msg holds the decoded message body with
// a leading RFC 5424 UTF-8 BOM removed (recorded in Message.HasBOM). Because
// Go's log/syslog appends a trailing newline on all transports, the same log
// call produces "hello\n" over UDP and "hello" over non-transparent TCP.
//
// Datagram transports (UDP, unixgram, or injected PacketConn) read into a
// 64 KiB buffer and skip empty zero-length datagrams (such as Perl Sys::Syslog
// UDP probes). Stream transports (TCP, TLS, or injected Listener) auto-detect
// RFC 6587 framing per message up to 1 MiB.
//
// ParseMessage decodes RFC 5424 and RFC 3164 messages, including Go standard
// library log/syslog variants. RFC 3164 timestamps carry no year or timezone
// and decode into year 0000 UTC; compare Month, Day, and Clock against the
// sender's wall clock, or use Message.ReceivedAt for capture time. Complete
// frames that fail parsing are still recorded with Raw and ParseErr populated
// so tests can inspect malformed output.
//
// Because syslog is one-way and defines no collector-to-originator response,
// Server does not inject protocol replies or connection faults. RELP, DTLS
// (RFC 6012), RFC 5848 (syslog-sign), and RFC 3195 (BEEP) are out of scope.
//
// # Concurrency and synctest
//
// SetOnMessage hooks run serialized one at a time after the message has been
// recorded and waiters have been notified. Across multiple concurrent TCP/TLS
// connections, hook invocations are serialized but not strictly ordered by
// Message.Seq, and replacing the hook applies to future captures. Hooks must
// return promptly and must not call Server.Close or t.Fatal. Reset clears
// recorded messages and resets Count to 0 while Message.Seq continues
// increasing monotonically from Start; packets already in flight may arrive
// after Reset.
//
// NewUDPServer, NewTCPServer, NewTLSServer, their NewTest*Server variants, and
// Start with no injected endpoint bind real OS sockets and must not be used
// inside a testing/synctest bubble. For deterministic virtual-clock tests,
// create the server with NewUnstartedServer and assign a wiretest.NewPacketPair
// endpoint to PacketConn or a wiretest.NewPipeListener to Listener inside the
// bubble before calling Start. Wrap them with wiretest.WrapPacketConn or
// wiretest.WrapListener to inject deterministic network faults.
package syslogtest
