# testkit

`testkit` provides zero-dependency Go test doubles for network protocols.

## Install

```sh
go get github.com/amikai/testkit/ntptest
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

Run the unit suite (including `syslogtest` interop tests against Go `log/syslog` and installed `python3`, `perl`, and `openssl` binaries on Unix) with the race detector:

```sh
go test -race ./...
```

On macOS, run the live `/usr/bin/sntp` interop test suite (binds `0.0.0.0:123` and filters non-loopback packets):

```sh
NTPTEST_SNTP=1 go test -v -race -run TestMacOSSNTPInterop ./ntptest
```
