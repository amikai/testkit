# testkit

[![go.dev reference](https://img.shields.io/badge/go.dev-reference-007d9c?logo=go&logoColor=white&style=flat-square)](https://pkg.go.dev/github.com/amikai/testkit)
[![Latest Release](https://img.shields.io/github/v/release/amikai/testkit?style=flat-square)](https://github.com/amikai/testkit/releases/latest)
[![Build Status](https://github.com/amikai/testkit/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/amikai/testkit/actions/workflows/main.yml)

Go test doubles for network protocols, in the style of `net/http/httptest`, depending only on the standard library and `golang.org/x`.

## Packages

| Package | Protocol | Highlights |
| --- | --- | --- |
| [`dnstest`](./dnstest) | DNS (UDP/TCP/DoT/DoH) | Dual UDP+TCP on one port for `TC=1` fallback, DoT & RFC 8484 DoH (`HTTPClient()`), mTLS (`NewMTLSServer`, `IssueClientCert`), `CertPool()`, `TLS` state recording, A/AAAA/CNAME/PTR/NS/TXT/MX/SRV/SOA/CAA/SVCB/HTTPS/EDNS0, `Resolver()`, fault hooks, `WaitForQuery` |
| [`modbustest`](./modbustest) | Modbus TCP / MBAPS | MBAP framing over TCP & TLS 1.2+ / mTLS (`NewMTLSServer`, `IssueClientCert`, `IssueClientCertWithRole`, `CertRole` for Role OID `1.3.6.1.4.1.50316.802.1`), `TLS` state recording, FC `0x01`–`0x06`/`0x0F`/`0x10`/`0x16`/`0x17` & MEI `0x2B`/`0x0E` Device ID, `SetStrictAddressing`, per-`Unit` gateway tables & `SetAllowedUnits`, 32/64-bit `WordOrder` codecs, fault hooks, `WaitForRequest` |
| [`netconftest`](./netconftest) | NETCONF over SSH | base:1.0 & 1.1 framing, running/candidate/startup datastores, confirmed commit & rollback, locks, notifications, RPC handler & fault hooks, `WaitForRPC` |
| [`ntptest`](./ntptest) | NTP v1–v4 (UDP) | Clock offset / time jump, propagation delay, symmetric key auth (MD5/SHA-1/SHA-2/AES-CMAC) & crypto-NAK, Kiss-o'-Death, packet fault hooks, `WaitForRequest` |
| [`radiustest`](./radiustest) | RADIUS (UDP/TCP/RadSec TLS) | PAP, CHAP, MS-CHAPv2, Accounting, RFC 5176 CoA & Disconnect (`Error-Cause`), RFC 6614 RadSec TLS/mTLS & TCP (`DialTLS()`, `IssueClientCert`), `TLS` state recording, `Status-Server`, `Message-Authenticator`, challenge & fault hooks, `WaitForRequest` |
| [`restconftest`](./restconftest) | RESTCONF (HTTP/HTTPS) | RFC 8040 & RFC 8527 NMDA datastores, CRUD & POST child creation (`SetListKeys`), plain PATCH & RFC 8072 YANG Patch (JSON/XML), SSE event streams (`Notify`), `content`/`depth`/`fields` queries, ETag/`If-Match`/`If-None-Match`, Basic/Bearer & RFC 8040 §2.5 mTLS client-cert auth (`SetClientCertUser`), `CertPool()`, `TLS` state recording, RPC operations, external `http.Handler` hook (`SetHandler` / `DefaultHandler`), `WaitForRequest` |
| [`smtptest`](./smtptest) | SMTP / ESMTP | Plaintext, STARTTLS, implicit TLS & mTLS (`NewMTLSServer`, `IssueClientCert`), `CertPool()`, `TLS` state recording, `PIPELINING`, `8BITMIME`, `SMTPUTF8`, `CHUNKING`/`BDAT`, PLAIN/LOGIN/CRAM-MD5 AUTH, failure transcripts, `WaitFor` |
| [`snmptest`](./snmptest) | SNMP v1/v2c/v3 (UDP) | Agent (`Get`/`GetNext`/`GetBulk`/`Set`, `WaitForRequest`) & trap/inform receiver (`WaitFor`), USM auth (MD5/SHA-1/SHA-2) & priv (DES/AES-128/192/256 Blumenthal & Reeder), fault hooks |
| [`sshtest`](./sshtest) | SSH CLI device | Canned output per line, CLI modes with prompts & enable password, shell & exec with exit status, echo control, command hook & faults (delay, drop, raw or chunked output, connection cut), `Commands` / `WaitForCommand` |
| [`syslogtest`](./syslogtest) | Syslog (UDP/TCP/TLS) | RFC 5424 & RFC 3164 collector, TLS & mTLS (`NewMTLSServer`, `IssueClientCert`), `CertPool()`, `Message.TLS` recording, auto-framing, `WaitFor`, preserves `ParseErr` on malformed frames |
| [`tacacstest`](./tacacstest) | TACACS+ (TCP/TLS 1.3) | RFC 8907 & RFC 9887 TLS 1.3 & mTLS (`ClientTLSConfig()`, `NewMTLSServer`, `IssueClientCert`), `TLS` state recording, MD5 obfuscation, single-connect, Authen (ASCII/PAP/CHAP/Enable), Author, Acct, `SetOnRequest`, `Requests` / `WaitForRequest` |
| [`wiretest`](./wiretest) | Virtual net (UDP/TCP) | `Net` multi-endpoint switch (`DialContext`, `SetResolver`, per-link `SetLinkPacketConfig`/`SetLinkStreamConfig`, `Hold`/`Release`, `SetPartition`, `Isolate`/`Rejoin`, partial `Heal` & `HealAll`), `PacketConn` & `PipeListener`, seeded faults for `testing/synctest` |

## Quick start

### dnstest

```go
srv := dnstest.NewServer(t) // UDP + TCP on the same port; or NewTLSServer for DoT
srv.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
srv.AddRecord(dnstest.RecordTXT("api.example.com", 60, "v=test1"))

addrs, err := srv.Resolver().LookupHost(ctx, "api.example.com")
```

### modbustest

```go
srv := modbustest.NewServer(t) // or NewTLSServer / NewMTLSServer for MBAPS
regs := modbustest.Float32Registers(modbustest.BigEndian, 24.5)
srv.SetHoldingRegisters(100, regs[:]...)
// Point your Modbus TCP client at srv.Addr, then:

req, err := srv.WaitForRequest(ctx, func(r modbustest.RecordedRequest) bool {
	return r.Request.Function == modbustest.FuncWriteMultipleRegisters
})
```

### netconftest

```go
srv := netconftest.NewServer(t)
srv.SetUser("admin", "admin")
srv.SetConfig(netconftest.Running, `<system xmlns="urn:example:sys"><hostname>r1</hostname></system>`)
// Dial srv.Addr over SSH with srv.ClientConfig("admin", "admin"), then:

rpc, err := srv.WaitForRPC(ctx, func(r netconftest.RPC) bool {
	return r.Operation == "edit-config"
})
```

### ntptest

```go
srv := ntptest.NewServer(t)
srv.SetOffset(5 * time.Second)
// Point your NTP client at srv.Addr and assert it measures +5s.
```

### radiustest

```go
srv := radiustest.NewServer(t, "testing123")
srv.SetUser("alice", "s3cr3t",
	radiustest.StringAttr(radiustest.AttrFilterID, "admins"),
)
// Point your RADIUS client at srv.Addr with shared secret "testing123".
```

### restconftest

```go
srv := restconftest.NewTLSServer(t) // or NewServer for plaintext HTTP
srv.SetToken("secret-token")
srv.SetResource("ietf-interfaces:interfaces/interface=eth0", []byte(`{"name":"eth0","enabled":true}`))

client := srv.Client() // trusts the generated loopback certificate
// Send requests to srv.URL + "/restconf/data/...", then:
req, err := srv.WaitForRequest(ctx, func(r restconftest.RecordedRequest) bool {
	return r.Method == "PATCH"
})
```

### smtptest

```go
srv := smtptest.NewServer(t) // or NewSTARTTLSServer / NewTLSServer
srv.SetUser("alice", "s3cret")
// Send mail via srv.Addr, then wait without time.Sleep:

msg, err := srv.WaitFor(ctx, func(m smtptest.Message) bool {
	return slices.Contains(m.To, "bob@example.com")
})
```

### snmptest

```go
agent := snmptest.NewAgent(t)
agent.Set("1.3.6.1.2.1.1.5.0", snmptest.OctetString("router-01"))
agent.SetUser(snmptest.V3User{
	Name:         "ops",
	AuthProtocol: snmptest.AuthSHA256,
	AuthPass:     "authpass123",
	PrivProtocol: snmptest.PrivAES128,
	PrivPass:     "privpass123",
})

recv := snmptest.NewTrapReceiver(t)
trap, err := recv.WaitFor(ctx, func(tr snmptest.Trap) bool {
	return tr.TrapOID.String() == "1.3.6.1.6.3.1.1.5.3"
})
```

### sshtest

```go
srv := sshtest.NewServer(t)
srv.SetModes([]sshtest.Mode{
	{Name: "exec", Prompt: "r1>", Next: map[string]string{"enable": "privileged"}},
	{Name: "privileged", Prompt: "r1#", Password: "s3cret",
		Next: map[string]string{"configure terminal": "config"}},
	{Name: "config", Prompt: "r1(config)#", Next: map[string]string{"end": "privileged"}},
})
srv.SetUser("admin", "admin")
srv.SetOutput("show version", "Version 17.9")
// Point your SSH CLI client at srv.Addr, then:

cmd, err := srv.WaitForCommand(ctx, func(c sshtest.Command) bool {
	return c.Mode == "config" && c.Line == "hostname r2"
})
```

### syslogtest

```go
srv := syslogtest.NewUDPServer(t) // or NewTCPServer / NewTLSServer
msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
	return m.MsgID == "AUTH_LOGIN"
})
```

### tacacstest

```go
srv := tacacstest.NewServer(t, "testing123") // or NewTLSServer(t) for RFC 9887 TLS 1.3
srv.SetUser("alice", "s3cr3t", "service=shell", "cmd=show", "priv-lvl=15")
srv.SetEnablePassword("enablepw")
// Point your TACACS+ client at srv.Addr with shared secret "testing123", then:

req, err := srv.WaitForRequest(ctx, func(r tacacstest.RecordedRequest) bool {
	return r.User == "alice" && r.Authenticated
})
```

### wiretest

Use `SetLinkPacketConfig` or `SetLinkStreamConfig` to inject faults on one path.
`Hold` stalls traffic until `Release` or `ReleaseAll`. Each released UDP packet
starts its full flight delay at release time. `Heal` and `HealAll` clear
partitions and isolations while leaving holds in place.

[Follow a UDP packet through the switch and a three-agent SNMP failover test](docs/wiretest-gray-failure-flow.svg).

```go
synctest.Test(t, func(t *testing.T) {
	vnet := wiretest.NewNet(42)
	defer vnet.Close()
	vnet.SetPacketConfig(wiretest.PacketConfig{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
	vnet.SetStreamConfig(wiretest.StreamConfig{MinDelay: 2 * time.Millisecond, MaxSegment: 32})

	dns := dnstest.NewUnstartedServer(t)
	dns.PacketConn = vnet.MustListenPacket("udp", "127.0.0.1:5300")
	dns.Listener = vnet.MustListen("tcp", "127.0.0.1:5300")
	dns.Start()
	vnet.SetResolver(dns.Resolver())

	tr := &http.Transport{DialContext: vnet.DialContext}
	defer tr.CloseIdleConnections()
	vnet.Isolate(dns.Listener.Addr())
	vnet.HealAll()

	srvConn, cliConn := wiretest.NewPacketPair(12301, 12302)
	defer cliConn.Close()
	pconn := wiretest.WrapPacketConn(srvConn, wiretest.PacketFault{DropFirst: 1, Delay: 50 * time.Millisecond})
	defer pconn.Close()

	ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{Delay: 20 * time.Millisecond, MaxSegment: 8})
	defer ln.Close()
})
```

## Design notes

- **Minimal dependencies**: the root module uses only the Go standard library and `golang.org/x` (`x/crypto/ssh` for `netconftest` and `sshtest`).
- **YANG schema boundary**: `restconftest` and `netconftest` do not bundle a YANG parser or promise full YANG schema validation. `testkit` owns transport (TCP/TLS/mTLS/SSH/`wiretest`/`testing/synctest`), protocol framing and auth, request recording (`WaitForRequest` / `WaitForRPC`), and fault injection. Bring an external YANG parser (such as `freeconf/yang`, `goyang`, or a custom tool) in your test module and attach it via `restconftest.Server.SetHandler` (with `Server.DefaultHandler` for partial delegation) or `netconftest.Server.SetOnRPC`.
- **Automatic cleanup**: `New*(t, ...)` constructors bind loopback ports and register `t.Cleanup` (use `NewUnstarted*(t)` when you need to configure startup fields, and pass `nil` to run outside a `testing.TB`).
- **Fault injection**: use `SetOnPacket` / `SetOnQuery` / `SetOnRequest` / `SetOnExchange` / `SetOnRPC` / `SetOnCommand` to drop packets, add latency, override replies, or send raw bytes.
- **`testing/synctest` ready**: attach `NewUnstarted*` servers to `wiretest.NewNet` for multi-endpoint TCP and UDP routing, partitions (`SetPartition`, `Isolate`, `Rejoin`, `HealAll`), and seeded faults, or use `NewPacketPair`, `NewPipeListener`, `WrapPacketConn`, and `WrapListener` for point-to-point links.

## Bugs found

Upstream bugs in third-party clients, either caught while testing against `testkit` or found during client audits and covered with `testkit` regression tests, are tracked in [`BUGS_FOUND.txt`](./BUGS_FOUND.txt). The dedicated regression tests are in [`test/upstream`](./test/upstream); the ones for bugs that are still open are skipped unless `TESTKIT_UPSTREAM_BUGS` is set.
