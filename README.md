# testkit

`testkit` provides zero-dependency Go test doubles for network protocols.

## Install

```sh
go get github.com/amikai/testkit/ntptest
go get github.com/amikai/testkit/radiustest
go get github.com/amikai/testkit/smtptest
go get github.com/amikai/testkit/snmptest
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

### AUTH rules

AUTH supports PLAIN, LOGIN, and CRAM-MD5 and is advertised only while at least one user is registered. The rules make a client bug fail the test instead of passing unnoticed:

- While at least one user is registered, MAIL from a session that has not authenticated gets `530 5.7.0 Authentication required`. A MAIL `AUTH=` parameter does not count. Deleting the last user lifts the requirement at the next MAIL.
- On a STARTTLS server, AUTH is advertised and accepted only after STARTTLS. AUTH before STARTTLS gets `504 5.5.4 Must issue a STARTTLS command first`, so a client that skips STARTTLS fails instead of authenticating in cleartext. The server cannot stop a client from sending an initial response on the AUTH line itself; that response is rejected and the transcript redacts it. An implicit-TLS server needs no STARTTLS, but AUTH still requires EHLO, and MAIL requires EHLO or HELO.
- A plaintext server without TLS offers AUTH in cleartext, because `net/smtp` permits PLAIN on localhost.

Use `SetRequireTLS(true)` to reject commands other than EHLO, HELO, NOOP, RSET, STARTTLS, and QUIT with 530 before STARTTLS. EHLO does not advertise AUTH until TLS is active. For AUTH, only the 503 replies for an open mail transaction and an authenticated session come before that check. Set `MaxMessageSize` before `Start` to change the 10 MiB SIZE limit.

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

A 4xx or 5xx reply vetoes the command: a rejected RCPT is not added, and a rejected end of data records nothing. A 421 reply closes the connection after it is sent. `SendRaw` writes malformed bytes and then closes the connection. The hook is not consulted for framing errors (a bare CR or LF), over-long command and AUTH continuation lines, or the STARTTLS pipelining rejection; an over-long message line or an oversized message is still reported through `StageDataEnd`. Hooks run synchronously per connection and concurrently across connections. Do not block, call `srv.Close()`, or retain `*Exchange` inside a hook. Replies set with `Respond` appear in the failure transcript as sent, so do not echo credentials or `ex.Data` in them.

### Failure transcript

A server from `NewTestServer`, `NewTestSTARTTLSServer`, or `NewTestTLSServer` records each connection's SMTP exchange. If the test has failed when the server's cleanup runs, the cleanup logs the transcripts with `t.Logf`:

```text
smtptest: transcript of connection 1 from 127.0.0.1:50961:
S: 220 localhost ESMTP smtptest ready
C: EHLO localhost
S: 250-localhost greets localhost
S: 250-SIZE 10485760
S: 250-8BITMIME
S: 250 STARTTLS
C: AUTH PLAIN <redacted>
S: 504 5.5.4 Must issue a STARTTLS command first
```

A passing test does not log transcripts, though the server may still log connection events such as a failed TLS handshake with `t.Logf`. The transcript shows commands after STARTTLS in plaintext and records events such as TLS handshakes, framing errors, and hook disconnects. AUTH payloads and continuation lines are replaced with `<redacted>`. In a MAIL line, the value after every `AUTH=`, wherever it appears, is masked through the next space or tab. Message content appears only as a line and byte count, `SendRaw` bytes as a byte count, and unrecognized and unimplemented commands as their length. After an AUTH exchange ends without success, a command line starting with AUTH or DATA after any leading whitespace (whatever follows, such as `DATA<TAB>`) is rejected, or a command or message line is too long, every later client line on that connection is logged only as its length, such as `C: [12 bytes, redacted after rejected AUTH]`, because a client that misses the rejection keeps sending credentials or message content that can parse as commands. Later replies are logged as their code only, such as `S: 250 [text redacted]`, because reply text such as the EHLO greeting can echo client input. The reply that starts the quarantine is logged in full. Envelope addresses, EHLO names, and other command arguments are visible. The server keeps the transcripts of the 32 most recent connections, up to 64 KiB each. For a server created in a parent test, the transcript is logged after its parallel subtests finish.

### Protocol scope

`smtptest.Server` implements RFC 5321 (EHLO, HELO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, VRFY, HELP) with SIZE (RFC 1870), 8BITMIME (RFC 6152), STARTTLS (RFC 3207), and AUTH (RFC 4954) with PLAIN (RFC 4616), LOGIN, and CRAM-MD5 (RFC 2195). Framing is strict: a bare CR or LF closes the connection, command lines are limited to 512 octets (plus 26 for a MAIL `SIZE=` parameter and 500 for a MAIL `AUTH=` parameter), and message lines to 1000 octets. A transaction accepts at most 1000 recipients; each further RCPT gets `452 4.5.3`. PIPELINING, SMTPUTF8, ENHANCEDSTATUSCODES, CHUNKING/BDAT (RFC 3030), DSN (RFC 3461), LMTP, relaying, XOAUTH2, and SCRAM are out of scope.

The `New*` constructors bind real TCP sockets and must not run inside a `testing/synctest` bubble. For deterministic virtual-clock tests, create a `PipeListener` and a server inside the bubble, and dial with the listener's `DialContext`:

```go
synctest.Test(t, func(t *testing.T) {
	ln := smtptest.NewPipeListener()
	srv := smtptest.NewUnstartedServer()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	conn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	c, err := smtp.NewClient(conn, "localhost")
	// ...
})
```

`PipeListener.Accept` and `DialContext` wait only on channels, so the bubble's fake clock advances while they block. Pass `ln.DialContext` to clients that take a dial function. For implicit TLS the dialed connection is raw; wrap it with `tls.Client` and `srv.ClientTLSConfig()`. Servers from `NewUnstartedServer` record no transcript.

### Client interop

The `test/smtp/` suite tests plaintext, STARTTLS, implicit TLS, and rejected-command replies through the Go clients `github.com/wneessen/go-mail`, `github.com/emersion/go-smtp`, `gopkg.in/gomail.v2`, and `github.com/xhit/go-simple-mail/v2` and through Python `smtplib`, curl, swaks, msmtp, and Ruby `net/smtp`. Because `test/` is a separate Go module (`cd test && go test ./smtp`), projects that import testkit never download third-party clients and the root module requires only the Go toolchain. Missing CLI clients skip locally and fail when `CI` is set to anything other than empty, `false`, or `0`. The Ruby test requires `net-smtp` 0.3.1 or later (Ubuntu 24.04 ships 0.3.4) and treats an older version as missing.

## snmptest

Start an in-process SNMP agent or trap receiver on a loopback UDP port to test SNMPv1, SNMPv2c, and SNMPv3 clients.

```go
func TestSNMPClient(t *testing.T) {
	agent := snmptest.NewTestAgent(t)
	agent.SetReadOnly("1.3.6.1.2.1.1.1.0", snmptest.OctetString("edge-router-1"))
	agent.Set("1.3.6.1.2.1.1.5.0", snmptest.OctetString("router-01"))
	agent.SetUser(snmptest.V3User{
		Name:         "ops",
		AuthProtocol: snmptest.AuthSHA256,
		AuthPass:     "authpass123",
		PrivProtocol: snmptest.PrivAES128,
		PrivPass:     "privpass123",
	})
	// Point your SNMP client at agent.Addr (or agent.Host() and agent.Port()).

	recv := snmptest.NewTestTrapReceiver(t)
	// Configure your application to emit traps or informs to recv.Addr.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	trap, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
		return tr.TrapOID.String() == "1.3.6.1.6.3.1.1.5.3"
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = trap
}
```

Use `SetFunc` for dynamic MIB values, `SetReadCommunity` and `SetWriteCommunity` to split community access, and `Requests` or `WaitForRequest` to inspect received requests. `TrapReceiver` acknowledges SNMPv2c and SNMPv3 Inform requests automatically and records malformed datagrams or failed SNMPv3 trap authentications with `ParseErr` populated.

### Fault injection

Use `Agent.SetOnPacket` to drop requests, inject SNMP error statuses, return raw bytes, or add per-packet delay on top of `Agent.SetDelay`.

```go
agent.SetOnPacket(func(ex *snmptest.Exchange) {
	switch ex.Seq {
	case 1:
		ex.Drop()
	case 2:
		ex.SetError(snmptest.ErrNoAccess, 1)
	default:
		ex.Delay = 50 * time.Millisecond
	}
})
```

A dropped request, raw response, or non-zero error status skips SET mutations. Use `TrapReceiver.SetOnTrap` to drop, delay, or replace SNMPv2c and SNMPv3 Inform acknowledgments. Hooks run concurrently across per-packet goroutines. Do not block, call `Close()`, or retain `*Exchange` or `*TrapExchange` inside a hook.

### Protocol scope

`snmptest.Agent` serves `Get`, `GetNext`, `GetBulk`, and atomic two-phase `Set` over UDP for SNMPv1 (RFC 1157), SNMPv2c (RFC 3416), and SNMPv3 USM (RFC 3412, RFC 3414, RFC 3826, and RFC 7860) with MD5, SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512 authentication and DES and AES-128 privacy. It handles SNMPv3 engine discovery and timeliness Report PDUs automatically. `snmptest.TrapReceiver` captures SNMPv1 traps (mapping `TrapOID` per RFC 3584), SNMPv2c traps and informs, and SNMPv3 traps and informs. MIB file parsing, VACM view-based access control, AES-192, AES-256, and SNMP over TCP or DTLS are out of scope.

`NewAgent`, `NewTestAgent`, `NewTrapReceiver`, and `NewTestTrapReceiver` bind real UDP sockets and must not run inside a `testing/synctest` bubble. Construct an agent or trap receiver with `NewUnstartedAgent` or `NewUnstartedTrapReceiver` and assign an in-memory `net.PacketConn` to `Conn` before calling `Start` for deterministic virtual-clock tests.

### Client interop

The `test/snmp/` suite exercises SNMPv1, SNMPv2c, and SNMPv3 agent and trap receiver flows against `github.com/gosnmp/gosnmp` and the Net-SNMP CLI tools (`snmpget`, `snmpwalk`, `snmpbulkwalk`, `snmpset`, `snmptrap`, and `snmpinform`). Missing CLI binaries skip locally and fail when `CI` is set to anything other than empty, `false`, or `0`. The `snmpget` SHA-256 check also skips locally on older Net-SNMP builds without SHA-2 support (such as macOS Net-SNMP 5.6) and fails when `CI` is set.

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

Run the hermetic root suite (including `syslogtest` interop against Go `log/syslog` on Unix) with only the Go toolchain and the race detector:

```sh
go test -race ./...
```

Run the external-client interop suite in `test/` (`./ntp`, `./radius`, `./smtp`, `./snmp`, `./syslog`) against third-party Go clients (`github.com/beevik/ntp`, `layeh.com/radius`, `github.com/RackSec/srslog`, `github.com/crewjam/rfc5424`, `github.com/gosnmp/gosnmp`, `github.com/wneessen/go-mail`, `github.com/emersion/go-smtp`, `gopkg.in/gomail.v2`, and `github.com/xhit/go-simple-mail/v2`) and installed CLI binaries (`chronyd`, `radclient`, `radtest`, `snmpget`, `snmpwalk`, `snmpbulkwalk`, `snmpset`, `snmptrap`, `snmpinform`, `util-linux` `logger`, `loggen`, `python3`, `curl`, `swaks`, `msmtp`, `ruby`, `perl`, and `openssl` on Unix):

```sh
cd test && go test -race ./...
```

Missing CLI clients skip locally and fail when `CI` is set to anything other than empty, `false`, or `0`. `TestUtilLinuxLoggerInterop` checks `logger --version` for `util-linux` and treats BSD `logger` on macOS as missing. On Debian and Ubuntu, `TestMSMTPInterop` and `TestChronyInterop` require unloading the `msmtp` and `chronyd` AppArmor profiles because both distro profiles block nested `t.TempDir()` paths. On macOS, run the live `/usr/bin/sntp` interop test suite (binds `0.0.0.0:123` and filters non-loopback packets):

```sh
cd test && NTPTEST_SNTP=1 go test -v -race -run TestMacOSSNTPInterop ./ntp
```
