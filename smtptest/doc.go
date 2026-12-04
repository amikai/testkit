// Package smtptest provides an in-process SMTP server test double for testing
// SMTP clients such as application mailers, net/smtp, and third-party mail
// libraries.
//
// # Quick start
//
// Start a loopback server bound to a test, point the client at srv.Addr, and
// wait for the message:
//
//	srv := smtptest.NewTestServer(t)
//	srv.SetUser("alice", "s3cret")
//	auth := smtp.PlainAuth("", "alice", "s3cret", "127.0.0.1")
//	err := smtp.SendMail(srv.Addr, auth, "alice@example.com", []string{"bob@example.com"}, body)
//	if err != nil {
//		t.Fatal(err)
//	}
//	msgs, err := srv.Wait(t.Context(), 1)
//	if err != nil {
//		t.Fatal(err)
//	}
//	// msgs[0].From, msgs[0].To, and msgs[0].Data hold the envelope and content.
//
// Message.Data holds the dot-unstuffed content with CRLF line endings and
// without the terminating "." line.
//
// # TLS modes
//
// Three constructor pairs cover the common deployments:
//
//	NewTestServer          plaintext; STARTTLS not advertised (port 25 style)
//	NewTestSTARTTLSServer  plaintext with STARTTLS (RFC 3207, port 587 style)
//	NewTestTLSServer       implicit TLS from the first byte (RFC 8314, port 465 style)
//
// TLS servers generate an ephemeral self-signed certificate valid for
// 127.0.0.1, ::1, and localhost. Pass ClientTLSConfig to the client, for
// example to smtp.Client.StartTLS or tls.Dial. smtp.SendMail upgrades to
// STARTTLS whenever the server advertises it and verifies the certificate
// against the system roots, so use NewTestServer with smtp.SendMail, or drive
// smtp.Client directly against a STARTTLS server.
//
// After STARTTLS the server discards everything learned over plaintext (EHLO
// identity and authentication) and waits for a new EHLO without sending a
// second greeting. STARTTLS is not advertised again. If plaintext is already
// buffered behind STARTTLS when the server processes it, the server replies
// "554 5.5.1" and closes the connection (CVE-2011-0411). Bytes that arrive
// later are read as TLS handshake data, so the handshake fails and the
// connection closes.
//
// # Policy
//
// SetUser registers credentials for AUTH PLAIN (RFC 4616), LOGIN, and
// CRAM-MD5 (RFC 2195). AUTH is advertised only while at least one user is
// registered. When FIPS 140-3 mode is enforced (GODEBUG=fips140=only),
// CRAM-MD5 is not advertised and selecting it returns 504. Plaintext AUTH is
// allowed by default because net/smtp permits PLAIN on localhost; call
// SetRequireTLS(true) to reject commands other than EHLO, HELO, NOOP, RSET,
// STARTTLS, and QUIT with 530 before TLS and to hide AUTH until TLS is
// active. SetRequireAuth(true) rejects MAIL with 530 until the session
// authenticates. MaxMessageSize sets the SIZE limit (default 10 MiB).
//
// # Fault injection
//
// SetOnExchange installs a hook that sees these replies before they are sent:
// the greeting (StageGreeting), each command reply (StageCommand), each AUTH
// continuation reply (StageAuth), and the final reply after DATA
// (StageDataEnd). Exchange.Reply holds the default reply. The hook may:
//
//   - Replace it with Respond. A 4xx or 5xx reply vetoes the command, so a
//     rejected RCPT is not added and a rejected end of data records nothing.
//     A 421 reply closes the connection after it is sent.
//   - Set Delay to postpone the reply. Close interrupts the delay.
//   - Call Disconnect to close the connection without replying.
//   - Call SendRaw to write malformed bytes and then close the connection.
//
// A positive reply the command does not expect (for example 354 to NOOP, or
// 250 to a DATA command that failed validation) is sent and then the
// connection closes, because client and server no longer agree on the state.
// AUTH credentials are redacted from Exchange.Line and Exchange.Arg.
//
// Some replies are sent without consulting the hook: the 500 or 554 for a
// bare CR or LF, the 500 for an over-long command line or AUTH continuation
// line, and the 554 for plaintext pipelined behind STARTTLS. An over-long
// message line or an oversized message is still reported through the
// StageDataEnd exchange.
//
// # Protocol scope
//
// The server implements RFC 5321: greeting, EHLO, HELO, MAIL (including the
// null reverse-path), RCPT, DATA, RSET, NOOP, QUIT, VRFY (always 252), and
// HELP. EHLO advertises SIZE (RFC 1870), 8BITMIME (RFC 6152), STARTTLS
// (RFC 3207), and AUTH (RFC 4954). Replies are flushed one at a time, so
// pipelining clients work but PIPELINING is not advertised. EXPN, TURN, ETRN,
// BDAT, SEND, SOML, and SAML return 502.
//
// Framing is strict. A bare CR or LF closes the connection (a defense against
// SMTP smuggling that also surfaces client line-ending bugs). Command lines
// are limited to 512 octets, plus 26 for a MAIL SIZE= parameter and 500 for
// a MAIL AUTH= parameter; longer lines get 500 and the session continues. A message line over 1000
// octets, or a message over MaxMessageSize, is drained and rejected with 554
// or 552. A transaction accepts at most 1000 recipients; each further RCPT
// gets "452 4.5.3 Too many recipients".
//
// PIPELINING, SMTPUTF8, ENHANCEDSTATUSCODES, CHUNKING/BDAT (RFC 3030), DSN
// (RFC 3461), LMTP, relaying, XOAUTH2, and SCRAM are out of scope. The server
// does not parse message headers or MIME; use net/mail on Message.Data.
//
// # Concurrency and synctest
//
// Hooks run synchronously on the connection's goroutine and concurrently
// across connections, outside Server's locks. Hooks must not block, call
// Server.Close, or call t.Fatal. Under a NewTest* constructor a hook panic is
// reported via t.Errorf and closes the connection. Reset clears recorded
// messages while Message.Seq keeps increasing from Start.
//
// The New* constructors and Start with no Listener bind real OS sockets and
// must not be used inside a testing/synctest bubble. For deterministic
// virtual-clock tests, create the server and an in-memory net.Listener inside
// the bubble with NewUnstartedServer before calling Start or StartTLS.
package smtptest
