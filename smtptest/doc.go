// Package smtptest provides an in-process SMTP server test double for testing
// SMTP clients.
//
// Use [NewTestServer], [NewTestSTARTTLSServer], [NewTestTLSServer], or
// [NewTestMTLSServer] in tests, [NewServer], [NewSTARTTLSServer],
// [NewTLSServer], or [NewMTLSServer] without a [testing.TB], and
// [NewUnstartedServer] to configure [Server.Listener], [Server.TLS],
// [Server.Hostname], [Server.MaxMessageSize], or [Server.RequireTLS] before
// [Server.Start] or [Server.StartTLS].
//
// # Scope
//
// [Server] implements RFC 5321 commands (greeting, EHLO, HELO, MAIL including
// the null reverse-path, RCPT, DATA, RSET, NOOP, QUIT, VRFY returning 252, and
// HELP) plus CHUNKING (BDAT, RFC 3030), and advertises PIPELINING (RFC 2920),
// SIZE (RFC 1870), 8BITMIME (RFC 6152), SMTPUTF8 (RFC 6531), CHUNKING
// (RFC 3030), STARTTLS (RFC 3207), and AUTH (RFC 4954). EXPN, TURN, ETRN,
// SEND, SOML, and SAML return 502.
//
// Framing is strict. A bare CR or LF in command lines or DATA bodies closes
// the connection to guard against SMTP smuggling and surface client line-ending
// bugs. Command lines are limited to 512 octets, plus 26 for MAIL SIZE=, 500
// for MAIL AUTH=, and 10 for MAIL SMTPUTF8. Longer lines return 500 and leave
// the session open. A DATA line over 1000 octets or a message larger than
// [Server.MaxMessageSize] (default 10 MiB, enforced across both DATA and BDAT)
// is drained and rejected with 554 or 552. BDAT transfers exact octet counts
// without dot-stuffing or DATA line-length limits and cannot be mixed with DATA
// in the same transaction. A transaction accepts at most 1000 recipients, and
// further RCPT commands return "452 4.5.3 Too many recipients".
//
// BINARYMIME (RFC 3030), ENHANCEDSTATUSCODES, DSN (RFC 3461), LMTP, relaying,
// XOAUTH2, and SCRAM are out of scope. [Server] does not parse message headers
// or MIME. Use [net/mail] on [Message.Data].
//
// # TLS and authentication
//
// [Server] supports plaintext (port 25 style), STARTTLS (RFC 3207, port 587
// style), and implicit TLS (RFC 8314, port 465 style). Because
// [net/smtp.SendMail] upgrades to STARTTLS automatically and verifies
// certificates against system roots, use a plaintext server with
// [net/smtp.SendMail], or drive [net/smtp.Client] directly with
// [Server.ClientTLSConfig] against a STARTTLS server.
//
// After STARTTLS, the server discards plaintext session state (EHLO identity
// and authentication), waits for a new EHLO without sending a second greeting,
// and stops advertising STARTTLS. Plaintext already buffered behind STARTTLS
// gets "554 5.5.1" and closes the connection (CVE-2011-0411). Later plaintext
// bytes are read as TLS handshake data and fail the handshake.
//
// While users are registered, STARTTLS servers advertise and accept AUTH only
// after STARTTLS ("504 5.5.4" before TLS), and plaintext servers allow AUTH in
// cleartext. Under GODEBUG=fips140=only, CRAM-MD5 is omitted and selecting it
// returns 504.
//
// # Failure transcripts
//
// Servers created by [NewTestServer], [NewTestSTARTTLSServer],
// [NewTestTLSServer], or [NewTestMTLSServer] record per-connection SMTP
// transcripts (up to the 32 most recent connections, 64 KiB each) and log them
// via t.Logf when cleanup runs on a failed test. Passing tests do not log transcripts. Cleanups run in reverse
// registration order after parallel subtests finish, so a failure reported by a
// cleanup registered before the server was created comes too late to trigger
// transcript output.
//
// Transcripts redact AUTH payloads, MAIL AUTH= values, message bodies (both
// DATA and BDAT chunks), [Exchange.SendRaw] bytes, and unknown or unimplemented
// commands. After an AUTH exchange fails, an AUTH or DATA command is rejected,
// a BDAT command has invalid syntax, or a command or message line exceeds the
// length limit, subsequent client lines on that connection log only their byte
// count and subsequent replies log only their status code.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer], assign a listener from wiretest.NewNet (via MustListen)
// or wiretest.NewPipeListener (optionally wrapped with wiretest.WrapListener)
// to [Server.Listener] before calling [Server.Start] or [Server.StartTLS], and
// dial through wiretest.Net.DialContext or the listener's DialContext method.
// For implicit TLS, wrap the dialed connection with [crypto/tls.Client] and
// [Server.ClientTLSConfig]. A server from [NewUnstartedServer] has no test
// bound to it and records no transcripts.
package smtptest
