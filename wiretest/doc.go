// Package wiretest provides in-memory network transports, a multi-endpoint
// virtual network switch, and deterministic fault wrappers for network tests,
// including [testing/synctest] virtual-clock tests.
//
// # Architecture
//
// The package organizes virtual networking into three composable components.
//
// Point-to-point transports replace OS sockets with channel-based and
// timer-based equivalents that block durably under [testing/synctest].
// [PacketConn] pairs two UDP datagram endpoints, while [PipeConn] and
// [PipeListener] pair buffered full-duplex byte streams with half-close, TCP
// reset, and read-buffer backpressure.
//
// Fault wrappers wrap any [net.PacketConn], [net.Conn], or [net.Listener] to
// inject deterministic delay, jitter, packet drops, truncation, stream
// segmentation, and mid-connection disconnects. See [FaultPacketConn],
// [FaultConn], and [FaultListener]. Delay waits block synchronously on
// bubble-local timers without reordering traffic. Random faults draw from
// independent inbound and outbound [math/rand/v2] PCG streams seeded by Seed,
// and [FaultListener] derives distinct streams per accepted connection.
//
// [Net] routes multi-endpoint IPv4 and IPv6 TCP and UDP traffic by virtual
// host:port address. [Net.Listen] binds [StreamListener] endpoints that assign
// seeded per-connection [StreamFault] values. [Net.ListenPacket] binds
// [PacketEndpoint] sockets scheduled through an in-flight delivery heap that
// models latency, packet reordering, loss, duplication, truncation, and
// single-bit corruption. A [Net] seed gives each client the same faults even
// when clients dial concurrently, if they use distinct host IPs or fixed local
// ports through [Net.DialFromContext]. [Net.Dial], [Net.DialContext], and
// [Net.DialFromContext] connect standard library and third-party dialers over
// the same virtual address table, and [Net.SetResolver] resolves non-literal
// host names (for example through a virtual DNS server hosted on the same
// [Net]) before dialing. [Net.SetLinkPacketConfig] and
// [Net.SetLinkStreamConfig] apply per-path gray-failure impairments that
// override switch-wide defaults. [Net.Hold], [Net.Release], and
// [Net.ReleaseAll] stall directed links and flush buffered UDP datagrams and
// TCP writes in bursts, while [Net.SetPartition], [Net.Isolate], [Net.Rejoin],
// [Net.Heal], and [Net.HealAll] apply and selectively or globally clear
// blackhole partitions across UDP packets, pending TCP dials, and established
// TCP streams.
//
// # Bubble creation rules
//
// Every transport, [Net] switch, and fault wrapper also runs outside a bubble
// with real timers. When you run inside [testing/synctest], create each
// transport, [Net], and fault wrapper inside the [testing/synctest.Test]
// callback that drives it, and call [Net.Close] before the callback returns.
// Internal channels, timers, and the lazy UDP delivery scheduler bind to the
// bubble that creates them. Crossing a bubble boundary panics under
// [testing/synctest].
//
// Package initialization warms Go's pure-Go [net.Resolver] configuration
// outside any bubble so PreferGo resolvers work across multiple
// [testing/synctest] bubbles.
//
// [FaultConn] outbound [StreamFault.Delay] sleeps on a bubble timer inside
// [FaultConn.Write]. If a protocol holds a [sync.Mutex] across Write while
// another goroutine acquires that mutex, the contended mutex stalls the
// [testing/synctest] clock. Locking a [sync.Mutex] is intentionally not durably
// blocking because a mutex is not bound to a bubble and may be unlocked from
// outside it. For example, [golang.org/x/crypto/ssh] handshakeTransport hits
// this lock pattern during its handshake. Enable outbound delay on a
// [FaultConn] with [FaultConn.SetFault] after the handshake settles, or use
// [DirInbound] instead.
package wiretest
