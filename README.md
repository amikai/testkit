# testkit

[![go.dev reference](https://img.shields.io/badge/go.dev-reference-007d9c?logo=go&logoColor=white&style=flat-square)](https://pkg.go.dev/github.com/amikai/testkit)
[![Latest Release](https://img.shields.io/github/v/release/amikai/testkit?style=flat-square)](https://github.com/amikai/testkit/releases/latest)
[![Build Status](https://github.com/amikai/testkit/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/amikai/testkit/actions/workflows/main.yml)

Zero-dependency Go test doubles for network protocols, in the style of `net/http/httptest`.

## Packages

| Package | Protocol | Highlights |
| --- | --- | --- |
| [`ntptest`](./ntptest) | NTP v1–v4 (UDP) | Clock offset / time jump, propagation delay, Kiss-o'-Death, packet fault hooks |
| [`radiustest`](./radiustest) | RADIUS (UDP) | PAP, CHAP, MS-CHAPv2, Accounting, `Message-Authenticator`, challenge & fault hooks |
| [`smtptest`](./smtptest) | SMTP / ESMTP | Plaintext, STARTTLS, implicit TLS, PLAIN/LOGIN/CRAM-MD5 AUTH, failure transcripts, `WaitFor` |
| [`snmptest`](./snmptest) | SNMP v1/v2c/v3 (UDP) | Agent (`Get`/`GetNext`/`GetBulk`/`Set`) & trap/inform receiver, USM auth/priv, fault hooks |
| [`syslogtest`](./syslogtest) | Syslog (UDP/TCP/TLS) | RFC 5424 & RFC 3164 collector, auto-framing, `WaitFor`, preserves `ParseErr` on malformed frames |
| [`wiretest`](./wiretest) | Virtual net (UDP/TCP) | In-memory `PacketConn` & `PipeListener`, deterministic delay, jitter, drop, MTU, and disconnect faults for `testing/synctest` |

## Quick start

### ntptest

```go
srv := ntptest.NewTestServer(t)
srv.SetOffset(5 * time.Second)
// Point your NTP client at srv.Addr and assert it measures +5s.
```

### radiustest

```go
srv := radiustest.NewTestServer(t, "testing123")
srv.SetUser("alice", "s3cr3t",
	radiustest.StringAttr(radiustest.AttrFilterID, "admins"),
)
// Point your RADIUS client at srv.Addr with shared secret "testing123".
```

### smtptest

```go
srv := smtptest.NewTestServer(t) // or NewTestSTARTTLSServer / NewTestTLSServer
srv.SetUser("alice", "s3cret")
// Send mail via srv.Addr, then wait without time.Sleep:

msg, err := srv.WaitFor(ctx, func(m smtptest.Message) bool {
	return slices.Contains(m.To, "bob@example.com")
})
```

### snmptest

```go
agent := snmptest.NewTestAgent(t)
agent.Set("1.3.6.1.2.1.1.5.0", snmptest.OctetString("router-01"))
agent.SetUser(snmptest.V3User{
	Name:         "ops",
	AuthProtocol: snmptest.AuthSHA256,
	AuthPass:     "authpass123",
	PrivProtocol: snmptest.PrivAES128,
	PrivPass:     "privpass123",
})

recv := snmptest.NewTestTrapReceiver(t)
trap, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
	return tr.TrapOID.String() == "1.3.6.1.6.3.1.1.5.3"
})
```

### syslogtest

```go
srv := syslogtest.NewTestUDPServer(t) // or NewTestTCPServer / NewTestTLSServer
msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
	return m.MsgID == "AUTH_LOGIN"
})
```

### wiretest

```go
synctest.Test(t, func(t *testing.T) {
	srvConn, cliConn := wiretest.NewPacketPair(12301, 12302)
	defer cliConn.Close()

	srv := ntptest.NewUnstartedServer()
	srv.Conn = wiretest.WrapPacketConn(srvConn, wiretest.PacketFault{
		DropFirst: 1,
		Delay:     50 * time.Millisecond,
		Direction: wiretest.Inbound,
	})
	srv.Start()
	defer srv.Close()

	// Stream protocols use wiretest.NewPipeListener and wiretest.WrapListener.
	pipe := wiretest.NewPipeListener()
	ln := wiretest.WrapListener(pipe, wiretest.StreamFault{
		Delay:      20 * time.Millisecond,
		MaxSegment: 8,
	})
	defer ln.Close()
})
```

## Design notes

- **Zero dependencies**: the root module uses only the Go standard library.
- **Automatic cleanup**: `NewTest*` constructors bind loopback ports and register `t.Cleanup`.
- **Fault injection**: use `SetOnPacket` / `SetOnExchange` to drop packets, add latency, override replies, or send raw bytes.
- **`testing/synctest` ready.** Use `NewUnstarted*` with `wiretest.NewPacketPair` or `wiretest.NewPipeListener` for virtual-clock tests. Wrap them with `wiretest.WrapPacketConn` or `wiretest.WrapListener` to inject deterministic network faults.

See each package's GoDoc (`go doc github.com/amikai/testkit/<pkg>`) for full API details, protocol scope, and hook rules.

## Testing

```sh
go test -race ./...              # hermetic suite (Go stdlib only)
cd test && go test -race ./...   # third-party Go client & CLI interop suite
```
