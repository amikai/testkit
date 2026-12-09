// Package syslogtest provides an in-process syslog collector test double and
// RFC 5424 and RFC 3164 message parser for testing application syslog output.
//
// # Wire preservation and scope
//
// [Server] strips only transport framing bytes (RFC 6587 octet-count prefixes
// and non-transparent LF, CRLF, or NUL delimiters) and preserves the deframed
// wire bytes in [Message.Raw]. Because Go's [log/syslog] appends a trailing
// newline on every transport, the same log call yields "hello\n" over UDP and
// "hello" over non-transparent TCP.
//
// Datagram transports (UDP, unixgram, or an injected [net.PacketConn]) read
// into a 64 KiB buffer and ignore empty zero-length datagrams such as Perl
// Sys::Syslog UDP probes. Stream transports (TCP, TLS, or an injected
// [net.Listener]) detect RFC 6587 framing per message up to 1 MiB. Complete
// frames that fail parsing are still recorded with [Message.Raw] and
// [Message.ParseErr] populated.
//
// [ParseMessage] decodes RFC 5424 and RFC 3164 messages, including Go standard
// library [log/syslog] variants. Because RFC 3164 timestamps carry no year or
// timezone, they decode into year 0000 UTC.
//
// Syslog is one-way, so [Server] does not inject protocol replies or connection
// faults. RELP, DTLS (RFC 6012), RFC 5848 (syslog-sign), and RFC 3195 (BEEP)
// are out of scope.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, construct a [Server] with
// [NewUnstartedServer] and assign an endpoint from
// [github.com/amikai/testkit/wiretest.NewPacketPair] to [Server.PacketConn] or
// a [github.com/amikai/testkit/wiretest.PipeListener] from
// [github.com/amikai/testkit/wiretest.NewPipeListener] to [Server.Listener]
// before calling [Server.Start]. Wrap them with
// [github.com/amikai/testkit/wiretest.WrapPacketConn] or
// [github.com/amikai/testkit/wiretest.WrapListener] to inject deterministic
// network faults.
package syslogtest
