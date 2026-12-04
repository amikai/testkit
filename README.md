# testkit

`testkit` provides zero-dependency Go test doubles for network protocols.

## Install

```sh
go get github.com/amikai/testkit/ntptest
go get github.com/amikai/testkit/radiustest
go get github.com/amikai/testkit/smtptest
go get github.com/amikai/testkit/syslogtest
```

## ntptest

Start an in-process NTP server on a loopback UDP port and shift its clock offset.

```go
func TestNTPClientOffset(t *testing.T) {
	srv := ntptest.NewTestServer(t)
	srv.SetOffset(5 * time.Second)
	// Point your NTP client at srv.Addr and assert it measures +5s.
}
```

Use `srv.SetTime` to jump to a specific instant such as the 2036 era rollover. Use `srv.SetNetworkDelay(toServer, toClient)` to inject symmetric or asymmetric one-way propagation delays.

### Fault injection

Use `SetOnPacket` to drop packets, send Kiss-o'-Death replies, mutate header fields, or add server processing delay.

```go
srv.SetOnPacket(func(ex *ntptest.Exchange) {
	switch ex.Seq {
	case 1:
		ex.Drop()
	case 2:
		ex.Kiss("RATE")
	default:
		ex.Response.Stratum = 2
	}
})
```

Hooks run concurrently across per-packet goroutines. Do not block or call `srv.Close()` inside a hook.

### Protocol scope

`ntptest.Server` answers RFC 5905 Mode 3 client requests for NTP versions 1 through 4 with 48-byte Mode 4 server packets. Bytes after the 48-byte header remain available in `Exchange.RequestRaw` and are never echoed in replies (RFC 7822 §4). Symmetric, broadcast, control (Mode 6), private (Mode 7), and cryptographic authentication modes are out of scope.

`NewServer` and `NewTestServer` bind real UDP sockets and must not run inside a `testing/synctest` bubble. Construct a server with `NewUnstartedServer` and assign an in-memory `net.PacketConn` to `Server.Conn` before calling `Start` for deterministic virtual-clock tests.

## radiustest

Start an in-process RADIUS UDP server with a shared secret and register test users with reply attributes.

```go
func TestRADIUSClientAuth(t *testing.T) {
	srv := radiustest.NewTestServer(t, "testing123")
	srv.SetUser("alice", "s3cr3t",
		radiustest.StringAttr(radiustest.AttrFilterID, "admins"),
		radiustest.StringAttr(radiustest.AttrReplyMessage, "welcome"),
	)
	// Point your RADIUS client at srv.Addr with shared secret "testing123".
}
```

Use `SetRequireMessageAuthenticator(true)` to discard `Access-Request` packets that lack a valid `Message-Authenticator` attribute. Use `SetDelay` to add response latency.

### Fault injection

Use `SetOnPacket` to drop requests, send `Access-Challenge` replies, override responses, emit raw bytes, simulate a shared-secret mismatch via `ResponseSecret`, or add per-packet processing delay.

```go
srv.SetOnPacket(func(ex *radiustest.Exchange) {
	switch ex.Seq {
	case 1:
		ex.Drop()
	case 2:
		ex.Challenge([]byte("otp-1"),
			radiustest.StringAttr(radiustest.AttrReplyMessage, "enter code"),
		)
	default:
		ex.ResponseSecret = "wrong-secret"
	}
})
```

Hooks run concurrently across per-packet goroutines. Do not block, call `srv.Close()`, or retain `*Exchange` inside a hook.

### Protocol scope

`radiustest.Server` handles UDP `Access-Request` packets (RFC 2865 PAP, CHAP, `Proxy-State`, and Vendor-Specific attributes; RFC 2548 and RFC 2759 MS-CHAPv2 including `MS-CHAP2-Success`), `Accounting-Request` packets (RFC 2866), and `Message-Authenticator` verification and response signing (RFC 3579 and `draft-ietf-radext-deprecating-radius`). EAP, CoA and Disconnect (RFC 5176), and RadSec (TCP/TLS) are out of scope.

`NewServer` and `NewTestServer` bind real UDP sockets and must not run inside a `testing/synctest` bubble. Construct a server with `NewUnstartedServer` and assign an in-memory `net.PacketConn` to `Server.Conn` before calling `Start` for deterministic virtual-clock tests.

## smtptest

Start an in-process SMTP server, send mail with your client, and assert on the captured envelope and content without `time.Sleep`.

```go
func TestSignupEmail(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetUser("alice", "s3cret")
	// Configure your mailer with srv.Addr and PLAIN credentials alice:s3cret.

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msg, err := srv.WaitFor(ctx, func(m smtptest.Message) bool {
		return slices.Contains(m.To, "bob@example.com")
	})
	if err != nil {
		t.Fatal(err)
	}
	if msg.AuthUser != "alice" || !bytes.Contains(msg.Data, []byte("Subject: Welcome")) {
		t.Fatalf("unexpected message: %+v", msg)
	}
}
```

`Message.Data` holds the dot-unstuffed content with CRLF line endings. `Message.From`, `Message.To`, `Message.MailParams`, `Message.AuthUser`, and `Message.TLS` record the envelope and session.

### TLS modes

Use `NewTestServer` for plaintext without STARTTLS, `NewTestSTARTTLSServer` for plaintext with STARTTLS (RFC 3207), and `NewTestTLSServer` for implicit TLS from the first byte (RFC 8314, "smtps"). TLS servers use an ephemeral loopback certificate. Pass `srv.ClientTLSConfig()` to `smtp.Client.StartTLS` or `tls.Dial`. `smtp.SendMail` upgrades whenever STARTTLS is advertised and verifies against the system roots, so pair it with `NewTestServer`.

If plaintext is already buffered behind STARTTLS when the server processes it, the server replies `554 5.5.1` and closes the connection (CVE-2011-0411). Bytes that arrive later are read as TLS handshake data, so the handshake fails and the connection closes.

Use `SetRequireTLS(true)` to reject commands before STARTTLS with 530 and hide AUTH until TLS is active. Use `SetRequireAuth(true)` to reject MAIL until the client authenticates. AUTH supports PLAIN, LOGIN, and CRAM-MD5 and is advertised only while at least one user is registered. Set `MaxMessageSize` before `Start` to change the 10 MiB SIZE limit.

### Fault injection

Use `SetOnExchange` to replace any reply, delay it, drop the connection, or write raw bytes. The hook sees the greeting, command replies, AUTH continuation replies, and the final reply after DATA, except the framing replies listed below.

```go
srv.SetOnExchange(func(ex *smtptest.Exchange) {
	switch {
	case ex.Stage == smtptest.StageGreeting && ex.ConnID == 1:
		ex.Respond(421, "4.3.2 Service not available")
	case ex.Verb == "RCPT" && strings.Contains(ex.Arg, "<gone@"):
		ex.Respond(550, "5.1.1 Mailbox unavailable")
	case ex.Stage == smtptest.StageDataEnd:
		ex.Delay = 2 * time.Second
	case ex.Verb == "QUIT":
		ex.Disconnect()
	}
})
```

A 4xx or 5xx reply vetoes the command: a rejected RCPT is not added, and a rejected end of data records nothing. A 421 reply closes the connection after it is sent. `SendRaw` writes malformed bytes and then closes the connection. The hook is not consulted for framing errors (a bare CR or LF), over-long command and AUTH continuation lines, or the STARTTLS pipelining rejection; an over-long message line or an oversized message is still reported through `StageDataEnd`. Hooks run synchronously per connection and concurrently across connections. Do not block, call `srv.Close()`, or retain `*Exchange` inside a hook.

### Protocol scope

`smtptest.Server` implements RFC 5321 (EHLO, HELO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, VRFY, HELP) with SIZE (RFC 1870), 8BITMIME (RFC 6152), STARTTLS (RFC 3207), and AUTH (RFC 4954) with PLAIN (RFC 4616), LOGIN, and CRAM-MD5 (RFC 2195). Framing is strict: a bare CR or LF closes the connection, command lines are limited to 512 octets (plus 26 for a MAIL `SIZE=` parameter and 500 for a MAIL `AUTH=` parameter), and message lines to 1000 octets. A transaction accepts at most 1000 recipients; each further RCPT gets `452 4.5.3`. PIPELINING, SMTPUTF8, ENHANCEDSTATUSCODES, CHUNKING/BDAT (RFC 3030), DSN (RFC 3461), LMTP, relaying, XOAUTH2, and SCRAM are out of scope.

The `New*` constructors bind real TCP sockets and must not run inside a `testing/synctest` bubble. Construct a server with `NewUnstartedServer` and assign an in-memory `net.Listener` to `Server.Listener` before calling `Start` or `StartTLS` for deterministic virtual-clock tests.

## syslogtest

Start an in-process syslog collector over UDP (RFC 5426), TCP (RFC 6587), or TLS (RFC 5425) and wait for application log messages without `time.Sleep`.

```go
func TestAppAuditLog(t *testing.T) {
	srv := syslogtest.NewTestUDPServer(t)
	// Configure your application to send syslog messages to srv.Addr.

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
		return m.MsgID == "AUTH_LOGIN"
	})
	if err != nil {
		t.Fatal(err)
	}
	if msg.ParseErr != nil {
		t.Fatalf("malformed syslog %q: %v", msg.Raw, msg.ParseErr)
	}
}
```

Use `NewTestTCPServer` for RFC 6587 streams (auto-detecting octet-counting and LF/CRLF/NUL non-transparent framing per message) and `NewTestTLSServer` for RFC 5425 TLS with an ephemeral loopback certificate exposed via `ClientTLSConfig()` and `Certificate()`. Inject a custom `PacketConn` or `Listener` (such as a Unix domain socket or an in-memory `testing/synctest` endpoint) via `NewUnstartedServer`.

Only transport framing bytes are stripped. `Message.Raw` holds the deframed wire bytes (up to 64 KiB per datagram or 1 MiB per stream frame), and `Message.Msg` holds the decoded payload with a leading RFC 5424 UTF-8 BOM removed (flagged in `Message.HasBOM`). `ParseMessage` decodes RFC 5424 and RFC 3164 messages (including Go `log/syslog` variants) and records malformed frames with `ParseErr` populated instead of discarding them. RELP, DTLS (RFC 6012), RFC 5848 (syslog-sign), RFC 3195 (BEEP), and connection fault injection are out of scope.

## Testing

Run the unit suite (including `syslogtest` interop tests against Go `log/syslog` and installed `python3`, `perl`, and `openssl` binaries, and `smtptest` interop tests against installed `python3` and `curl` binaries on Unix) with the race detector:

```sh
go test -race ./...
```

On macOS, run the live `/usr/bin/sntp` interop test suite (binds `0.0.0.0:123` and filters non-loopback packets):

```sh
NTPTEST_SNTP=1 go test -v -race -run TestMacOSSNTPInterop ./ntptest
```
