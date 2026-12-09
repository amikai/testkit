// Package wiretest provides in-memory network transports and deterministic
// fault wrappers for network tests, including [testing/synctest] virtual-clock
// tests.
//
// # Architecture
//
// The package has two composable layers. In-memory transports ([PacketConn] for
// datagrams, [PipeConn] and [PipeListener] for buffered full-duplex streams)
// replace OS sockets with channel- and timer-based equivalents that block
// durably under [testing/synctest]. Fault wrappers ([FaultPacketConn],
// [FaultConn], and [FaultListener]) wrap any [net.PacketConn], [net.Conn], or
// [net.Listener] to inject deterministic delay, jitter, drops, truncation,
// stream segmentation, and mid-connection disconnects.
//
// Delay waits block synchronously on bubble-local timers without reordering
// traffic. Random faults (Jitter and DropRate) draw from independent inbound
// and outbound [math/rand/v2] PCG streams seeded with Seed, and [FaultListener]
// derives distinct streams per accepted connection.
//
// # Bubble creation rules
//
// Transports and fault wrappers also work outside a bubble with real timers.
// When used inside a [testing/synctest] bubble, create every transport and
// fault wrapper inside the [testing/synctest.Test] callback that uses it.
// Internal channels and timers bind to the bubble that creates them, and
// crossing a bubble boundary panics under [testing/synctest].
package wiretest
