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
// registered. The AUTH rules make a client bug fail the test instead of
// passing unnoticed:
//
//   - While at least one user is registered, MAIL from a session that has
//     not authenticated gets "530 5.7.0 Authentication required". A MAIL
//     AUTH= parameter does not count. Deleting the last user lifts the
//     requirement at the next MAIL.
//   - On a STARTTLS server, AUTH is advertised and accepted only after
//     STARTTLS. AUTH before STARTTLS gets "504 5.5.4 Must issue a STARTTLS
//     command first", so a client that skips STARTTLS fails instead of
//     authenticating in cleartext. The server cannot stop a client from
//     sending an initial response on the AUTH line itself; that response is
//     rejected and the transcript redacts it. An implicit-TLS server needs
//     no STARTTLS, but AUTH still requires EHLO, and MAIL requires EHLO or
//     HELO.
//   - A plaintext server without TLS offers AUTH in cleartext, because
//     net/smtp permits PLAIN on localhost.
//
// When FIPS 140-3 mode is enforced (GODEBUG=fips140=only), CRAM-MD5 is not
// advertised and selecting it returns 504. SetRequireTLS(true) rejects
// commands other than EHLO, HELO, NOOP, RSET, STARTTLS, and QUIT with 530
// before TLS, and EHLO does not advertise AUTH until TLS is active. For AUTH,
// only the 503 replies for an open mail transaction and an authenticated
// session come before that check.
// MaxMessageSize sets the SIZE limit (default 10 MiB).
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
// AUTH credentials are redacted from Exchange.Line and Exchange.Arg. Replies
// set with Respond appear in the failure transcript as sent, so do not echo
// credentials or Exchange.Data in them.
//
// Some replies are sent without consulting the hook: the 500 or 554 for a
// bare CR or LF, the 500 for an over-long command line or AUTH continuation
// line, and the 554 for plaintext pipelined behind STARTTLS. An over-long
// message line or an oversized message is still reported through the
// StageDataEnd exchange.
//
// # Failure transcript
//
// A server created by a NewTest* constructor records an SMTP transcript of
// each connection: "C:" lines for client commands, "S:" lines for replies as
// sent, and bracketed events such as TLS handshakes, framing errors, hook
// disconnects, and the connection closing. Commands after STARTTLS appear in
// plaintext. If the test has failed when the constructor's cleanup runs, the
// cleanup closes the server and logs each transcript with t.Logf:
//
//	smtptest: transcript of connection 1 from 127.0.0.1:50961:
//	S: 220 localhost ESMTP smtptest ready
//	C: EHLO localhost
//	S: 250-localhost greets localhost
//	S: 250-SIZE 10485760
//	S: 250-8BITMIME
//	S: 250 STARTTLS
//	C: AUTH PLAIN <redacted>
//	S: 504 5.5.4 Must issue a STARTTLS command first
//	...
//
// A passing test does not log transcripts, though the server may still log
// connection events such as a failed TLS handshake with t.Logf. AUTH initial
// responses and continuation lines are replaced with "<redacted>", and an
// AUTH command keeps only a known mechanism name. In a MAIL line, the value
// after every AUTH=, wherever it appears, is masked through the next space
// or tab. Message content appears only as a line and byte count, SendRaw
// bytes as a byte count, and unrecognized and unimplemented commands as
// their length. Envelope addresses, EHLO names, and other command arguments
// are visible. Non-printable bytes are escaped. The server keeps the
// transcripts of the 32 most recent connections, up to 64 KiB each.
//
// After an AUTH exchange ends without success, a command line starting with
// AUTH or DATA (after any leading whitespace, whatever follows, such as
// " DATA" or "DATA\t") is rejected, or a
// command or message line is too long, the transcript logs every later
// client line on that connection only as its length, for example "C: [12
// bytes, redacted after rejected AUTH]". A client that misses the rejection keeps sending
// credentials or message content, and those lines can parse as commands.
// Later replies are logged as their code only, for example "S: 250 [text
// redacted]", because reply text such as the EHLO greeting can echo client
// input. The reply that starts the quarantine is logged in full.
//
// For a server created in a parent test, the cleanup runs after the parallel
// subtests finish. Cleanups run in reverse order of registration, so a
// failure reported by a cleanup registered before the server was created
// comes too late to log the transcript.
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
// Server.Close, call t.Fatal, or retain *Exchange after returning. Under a
// NewTest* constructor a hook panic is reported via t.Errorf and closes the
// connection. Reset clears recorded messages while Message.Seq keeps increasing
// from Start.
//
// The New* constructors and Start with no Listener bind real OS sockets and
// must not be used inside a testing/synctest bubble. For deterministic
// virtual-clock tests, create a wiretest.PipeListener and a server inside the
// bubble and dial with the listener's DialContext:
//
//	synctest.Test(t, func(t *testing.T) {
//		ln := wiretest.NewPipeListener()
//		srv := smtptest.NewUnstartedServer()
//		srv.Listener = ln
//		srv.Start()
//		defer srv.Close()
//
//		conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
//		if err != nil {
//			t.Fatal(err)
//		}
//		c, err := smtp.NewClient(conn, "localhost")
//		// ...
//	})
//
// Wrap the listener with wiretest.WrapListener to inject deterministic stream
// delay, segmentation, or mid-connection disconnects. Pass ln.DialContext to
// clients that take a dial function. For implicit TLS the dialed connection is
// raw, so wrap it with tls.Client and srv.ClientTLSConfig(). A server from
// NewUnstartedServer has no test bound to it and records no transcript.
package smtptest
