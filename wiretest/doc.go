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
// pair callers over net.Pipe. Because it never binds a real port, all blocking
// stays durable inside a testing/synctest bubble.
//
// # Bubble creation rules
//
// Create every PacketConn, PipeListener, FaultPacketConn, FaultConn, and
// FaultListener inside the synctest.Test callback that uses it. Internal
// channels and timers bind to the bubble that creates them, and crossing a
// bubble boundary panics under testing/synctest.
//
// # Deterministic fault injection
//
// WrapPacketConn, WrapConn, and WrapListener inject delay, jitter, drops,
// MTU truncation, stream segmentation, and mid-connection disconnects. Delay
// waits use bubble-local timers that wake immediately on Close or deadline
// changes, so virtual time advances deterministically without real sleeping.
//
// Jitter and DropRate draw from a math/rand/v2 PCG generator seeded with Seed.
// Repeating a test with the same Seed reproduces the same delays and drop
// sequence. WrapListener gives each accepted connection an independent byte
// counter and the derived seed Seed + seq, where seq starts at 0 for the first
// accepted connection.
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
//			Direction: wiretest.Outbound,
//			Seed:      42,
//		})
//		_, _ = faulty.WriteTo([]byte("dropped"), srv.LocalAddr())
//		_, _ = faulty.WriteTo([]byte("delivered"), srv.LocalAddr())
//	})
//
// # Stream listener example
//
//	synctest.Test(t, func(t *testing.T) {
//		pipe := wiretest.NewPipeListener()
//		ln := wiretest.WrapListener(pipe, wiretest.StreamFault{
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
//		cli, err := pipe.DialContext(t.Context(), "tcp", ln.Addr().String())
//		if err != nil {
//			t.Fatal(err)
//		}
//		defer cli.Close()
//	})
package wiretest
