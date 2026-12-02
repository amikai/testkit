# testkit

`testkit` provides zero-dependency Go test doubles for network protocols.

## Install

```sh
go get github.com/amikai/testkit/ntptest
```

## Quick start

Start an in-process NTP server on a loopback UDP port and shift its clock offset.

```go
func TestNTPClientOffset(t *testing.T) {
	srv := ntptest.NewTestServer(t)
	srv.SetOffset(5 * time.Second)
	// Point your NTP client at srv.Addr and assert it measures +5s.
}
```

Use `srv.SetTime` to jump to a specific instant such as the 2036 era rollover. Use `srv.SetNetworkDelay(toServer, toClient)` to inject symmetric or asymmetric one-way propagation delays.

## Fault injection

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

## Protocol scope

`ntptest.Server` answers RFC 5905 Mode 3 client requests for NTP versions 1 through 4 with 48-byte Mode 4 server packets. Bytes after the 48-byte header remain available in `Exchange.RequestRaw` and are never echoed in replies (RFC 7822 §4). Symmetric, broadcast, control (Mode 6), private (Mode 7), and cryptographic authentication modes are out of scope.

`NewServer` and `NewTestServer` bind real UDP sockets and must not run inside a `testing/synctest` bubble. Construct a server with `NewUnstartedServer` and assign an in-memory `net.PacketConn` to `Server.Conn` before calling `Start` for deterministic virtual-clock tests.

## Testing

Run the unit suite with the race detector:

```sh
go test -race ./...
```

On macOS, run the live `/usr/bin/sntp` interop test suite (binds `0.0.0.0:123` and filters non-loopback packets):

```sh
NTPTEST_SNTP=1 go test -v -race -run TestMacOSSNTPInterop ./ntptest
```
