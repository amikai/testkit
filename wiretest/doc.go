// Package wiretest provides in-memory transports and deterministic fault
// wrappers for testing/synctest network tests.
//
// # Virtual transports
//
// NewPacketPair and NewPacketPairWithAddrs return connected PacketConn
// endpoints that implement net.PacketConn and net.Conn. Each endpoint buffers
// up to 64 datagrams in a ring buffer and signals peers through channels and
// timers rather than OS sockets.
//
// NewPipeListener returns a net.Listener whose Accept and DialContext methods
// pair callers over buffered, full-duplex PipeConn streams, and NewPipePair
// creates a connected pair directly. Each direction starts with a
// DefaultPipeBufferSize (64 KiB) read buffer, supports TCP-style CloseRead,
// CloseWrite, and abrupt Reset (delivering syscall.ECONNRESET and discarding
// unread peer bytes), and exposes SetReadBufferSize to tune backpressure
// dynamically. Writes buffer up to the peer's read buffer limit before blocking
// durably inside a testing/synctest bubble, so synchronous echo peers and
// write-before-read loops work without deadlocking even with
// StreamFault.MaxSegment enabled, provided unread bytes in flight fit within
// the peer's read buffer (DefaultPipeBufferSize by default, or unlimited via
// SetReadBufferSize(-1)).
//
// # Bubble creation rules
//
// Create every PacketConn, PipeConn, PipeListener, FaultPacketConn, FaultConn,
// and FaultListener inside the synctest.Test callback that uses it. Internal
// channels and timers bind to the bubble that creates them, and crossing a
// bubble boundary panics under testing/synctest.
//
// # Deterministic fault injection
//
// WrapPacketConn, WrapConn, and WrapListener inject delay, jitter, drops,
// datagram truncation, stream segmentation, and mid-connection disconnects.
// Delay waits block the caller synchronously using bubble-local timers that
// wake immediately on Close or deadline changes, do not reorder packets, and
// apply once per enabled direction (DirBoth applies to both reads and writes).
// Concurrent calls in the same direction (Read, Write, ReadFrom, WriteTo) are
// serialized without guaranteeing strict FIFO order.
//
// SetFault replaces the active fault configuration and resets fault counters
// without waking an active delay wait. Call SetFault between operations; if
// called concurrently with an in-flight operation, active writes do not
// re-evaluate their captured delay, drop, truncation, or chunk size, active or
// buffered reads do not retroactively re-segment or re-delay already-read
// bytes, and completed transfers count toward the active fault's disconnect
// threshold. Close on FaultConn, FaultPacketConn, and FaultListener closes the
// underlying resource at most once and returns that cached result on
// subsequent calls, including after an injected disconnect.
//
// When a read deadline interrupts an inbound delay, FaultConn and
// FaultPacketConn retain the already-read data (and any trailing io.EOF on
// FaultConn) together with its delivery timestamp so a subsequent Read or
// ReadFrom delivers it after the remaining delay expires. Injected
// DisconnectAfter and DisconnectAfterBytes thresholds terminate the connection
// with ErrDisconnected rather than net.ErrClosed.
//
// Jitter and DropRate draw from independent inbound and outbound math/rand/v2
// PCG generators seeded with Seed, so per-direction delay and drop sequences
// remain deterministic under concurrent full-duplex reads and writes.
// WrapListener gives each accepted connection an independent byte counter and
// distinct PCG streams derived from Seed and the connection sequence number.
//
// # Datagram example
//
//	synctest.Test(t, func(t *testing.T) {
//		srv, cli := wiretest.NewPacketPair(5140, 5141)
//		defer srv.Close()
//		defer cli.Close()
//
//		faulty := wiretest.WrapPacketConn(cli, wiretest.PacketFault{
//			Delay:     25 * time.Millisecond,
//			Jitter:    10 * time.Millisecond,
//			DropFirst: 1,
//			Direction: wiretest.DirOutbound,
//			Seed:      42,
//		})
//		_, _ = faulty.WriteTo([]byte("dropped"), srv.LocalAddr())
//		_, _ = faulty.WriteTo([]byte("delivered"), srv.LocalAddr())
//	})
//
// # Stream listener example
//
//	synctest.Test(t, func(t *testing.T) {
//		ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
//			Delay:      15 * time.Millisecond,
//			MaxSegment: 8,
//			Seed:       7,
//		})
//		defer ln.Close()
//
//		go func() {
//			conn, err := ln.Accept()
//			if err != nil {
//				return
//			}
//			defer conn.Close()
//			_, _ = conn.Write([]byte("hello from wiretest"))
//		}()
//
//		cli, err := ln.DialContext(t.Context(), "tcp", ln.Addr().String())
//		if err != nil {
//			t.Fatal(err)
//		}
//		defer cli.Close()
//	})
package wiretest
