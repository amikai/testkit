package wiretest_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestNetPerLinkPacketAndStreamGrayFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(20261224)
		defer vnet.Close()

		cliA := vnet.MustListenPacket("udp", "10.0.0.1:41001")
		cliA2 := vnet.MustListenPacket("udp", "10.0.0.1:41002")
		cliB := vnet.MustListenPacket("udp", "10.0.0.2:41001")
		srvPrimary := vnet.MustListenPacket("udp", "10.0.1.1:5300")
		srvPrimaryAlt := vnet.MustListenPacket("udp", "10.0.1.1:5301")
		srvSecondary := vnet.MustListenPacket("udp", "10.0.1.2:5300")

		hostA := &net.IPAddr{IP: net.ParseIP("10.0.0.1")}
		hostPrimary := &net.IPAddr{IP: net.ParseIP("10.0.1.1")}

		// Verify 4-tier specificity precedence:
		// 1. exact (cliA -> srvPrimary): 5ms delay, QueueCap=2
		// 2. endpoint -> host (cliA -> hostPrimary): 20ms delay
		// 3. host -> endpoint (hostA -> srvPrimary): 40ms delay
		// 4. host -> host (hostA -> hostPrimary): 100% drop
		vnet.SetLinkPacketConfig(hostA, hostPrimary, wiretest.PacketConfig{DropRate: 1.0})
		vnet.SetLinkPacketConfig(hostA, srvPrimary.LocalAddr(), wiretest.PacketConfig{MinDelay: 40 * time.Millisecond, MaxDelay: 40 * time.Millisecond})
		vnet.SetLinkPacketConfig(cliA.LocalAddr(), hostPrimary, wiretest.PacketConfig{MinDelay: 20 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
		vnet.SetLinkPacketConfig(cliA.LocalAddr(), srvPrimary.LocalAddr(), wiretest.PacketConfig{
			MinDelay: 5 * time.Millisecond,
			MaxDelay: 5 * time.Millisecond,
			QueueCap: 2,
		})

		for i := range 3 {
			if _, err := cliA.WriteTo([]byte{byte('a' + i)}, srvPrimary.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(5 * time.Millisecond)
		synctest.Wait()
		var buf [32]byte
		var gotExact []byte
		for {
			n, _, ok := srvPrimary.TryReadFrom(buf[:])
			if !ok {
				break
			}
			gotExact = append(gotExact, buf[:n]...)
		}
		if string(gotExact) != "ab" || vnet.PacketStats().QueueDropped != 1 {
			t.Fatalf("exact link QueueCap=2 got=%q queueDropped=%d, want ab and 1", gotExact, vnet.PacketStats().QueueDropped)
		}

		// Tier 2 (endpoint -> host): cliA -> srvPrimaryAlt arrives at 20ms.
		_, _ = cliA.WriteTo([]byte("ep-to-host"), srvPrimaryAlt.LocalAddr())
		time.Sleep(15 * time.Millisecond)
		synctest.Wait()
		if _, _, ok := srvPrimaryAlt.TryReadFrom(buf[:]); ok {
			t.Fatal("ep-to-host packet arrived before 20ms")
		}
		time.Sleep(5 * time.Millisecond)
		synctest.Wait()
		if n, _, ok := srvPrimaryAlt.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "ep-to-host" {
			t.Fatalf("ep-to-host read = (%q, %v)", buf[:n], ok)
		}

		// Tier 3 (host -> endpoint): cliA2 -> srvPrimary arrives at 40ms.
		_, _ = cliA2.WriteTo([]byte("host-to-ep"), srvPrimary.LocalAddr())
		time.Sleep(35 * time.Millisecond)
		synctest.Wait()
		if _, _, ok := srvPrimary.TryReadFrom(buf[:]); ok {
			t.Fatal("host-to-ep packet arrived before 40ms")
		}
		time.Sleep(5 * time.Millisecond)
		synctest.Wait()
		if n, _, ok := srvPrimary.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "host-to-ep" {
			t.Fatalf("host-to-ep read = (%q, %v)", buf[:n], ok)
		}

		// Tier 4 (host -> host): cliA2 -> srvPrimaryAlt drops 100%, while differential
		// observer cliB -> srvPrimaryAlt and cliA -> srvSecondary remain 0ms healthy.
		_, _ = cliA2.WriteTo([]byte("dropped"), srvPrimaryAlt.LocalAddr())
		_, _ = cliB.WriteTo([]byte("observer-ok"), srvPrimaryAlt.LocalAddr())
		_, _ = cliA.WriteTo([]byte("failover-ok"), srvSecondary.LocalAddr())
		synctest.Wait()
		if n, _, ok := srvPrimaryAlt.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "observer-ok" {
			t.Fatalf("differential observer read = (%q, %v), want observer-ok", buf[:n], ok)
		}
		if _, _, ok := srvPrimaryAlt.TryReadFrom(buf[:]); ok {
			t.Fatal("expected cliA2 -> srvPrimaryAlt packet to drop")
		}
		if n, _, ok := srvSecondary.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "failover-ok" {
			t.Fatalf("secondary failover read = (%q, %v), want failover-ok", buf[:n], ok)
		}

		vnet.ClearLinkPacketConfig(hostA, hostPrimary)
		_, _ = cliA2.WriteTo([]byte("restored"), srvPrimaryAlt.LocalAddr())
		synctest.Wait()
		if n, _, ok := srvPrimaryAlt.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "restored" {
			t.Fatalf("after ClearLinkPacketConfig read = (%q, %v), want restored", buf[:n], ok)
		}

		// TCP per-link StreamConfig: degrade hostA -> tcpPrimary while observer and secondary stay clean.
		tcpPrimary := vnet.MustListen("tcp", "10.0.1.1:8080")
		tcpSecondary := vnet.MustListen("tcp", "10.0.1.2:8080")
		var wg sync.WaitGroup
		serve := func(ln *wiretest.StreamListener, reply string) {
			wg.Go(func() {
				for {
					sc, err := ln.Accept()
					if err != nil {
						return
					}
					wg.Go(func() {
						defer sc.Close()
						_, _ = io.WriteString(sc, reply)
					})
				}
			})
		}
		serve(tcpPrimary, "primary-stream-payload")
		serve(tcpSecondary, "secondary-stream-payload")

		vnet.SetLinkStreamConfig(hostA, tcpPrimary.Addr(), wiretest.StreamConfig{
			MinDelay:          30 * time.Millisecond,
			MaxDelay:          30 * time.Millisecond,
			MinSegment:        3,
			MaxSegment:        3,
			DisconnectRate:    1.0,
			MinDisconnectByte: 6,
			MaxDisconnectByte: 6,
			ResetRate:         1.0,
			Direction:         wiretest.DirOutbound,
			ReadBufferSize:    32,
		})

		startObs := time.Now()
		obsConn, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.2:0", tcpPrimary.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		obsData, err := io.ReadAll(obsConn)
		_ = obsConn.Close()
		if err != nil || string(obsData) != "primary-stream-payload" || time.Since(startObs) != 0 {
			t.Fatalf("observer TCP = (%q, %v, elapsed=%v)", obsData, err, time.Since(startObs))
		}

		degStart := time.Now()
		degConn, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", tcpPrimary.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		degData, degErr := io.ReadAll(degConn)
		_ = degConn.Close()
		if !errors.Is(degErr, syscall.ECONNRESET) || time.Since(degStart) < 60*time.Millisecond {
			t.Fatalf("degraded TCP = (%q, err=%v, elapsed=%v), want ECONNRESET after >=60ms", degData, degErr, time.Since(degStart))
		}

		failStart := time.Now()
		secConn, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", tcpSecondary.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		secData, err := io.ReadAll(secConn)
		_ = secConn.Close()
		if err != nil || string(secData) != "secondary-stream-payload" || time.Since(failStart) != 0 {
			t.Fatalf("failover TCP = (%q, %v, elapsed=%v)", secData, err, time.Since(failStart))
		}

		// SetLinkStreamConfig and ClearLinkStreamConfig apply to future accepted
		// connections without mutating already-accepted connections.
		vnet.ClearLinkStreamConfig(hostA, tcpPrimary.Addr())
		echoLn := vnet.MustListen("tcp", "10.0.1.1:8081")
		echoSrvCh := make(chan net.Conn, 2)
		wg.Go(func() {
			for {
				sc, err := echoLn.Accept()
				if err != nil {
					return
				}
				echoSrvCh <- sc
			}
		})
		existingCli, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", echoLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		existingSrv := <-echoSrvCh

		vnet.SetLinkStreamConfig(existingCli.LocalAddr(), echoLn.Addr(), wiretest.StreamConfig{
			MinDelay:  time.Second,
			MaxDelay:  time.Second,
			Direction: wiretest.DirOutbound,
		})
		existWriteStart := time.Now()
		if _, err := io.WriteString(existingSrv, "fast"); err != nil {
			t.Fatal(err)
		}
		var existBuf [4]byte
		if _, err := io.ReadFull(existingCli, existBuf[:]); err != nil || string(existBuf[:]) != "fast" {
			t.Fatalf("existing conn read = (%q, %v)", existBuf, err)
		}
		if elapsed := time.Since(existWriteStart); elapsed != 0 {
			t.Fatalf("existing conn write took %v after SetLinkStreamConfig, want 0", elapsed)
		}
		_ = existingCli.Close()
		_ = existingSrv.Close()

		vnet.SetLinkStreamConfig(hostA, echoLn.Addr(), wiretest.StreamConfig{
			MinDelay:  250 * time.Millisecond,
			MaxDelay:  250 * time.Millisecond,
			Direction: wiretest.DirOutbound,
		})
		futureCli, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", echoLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		futureSrv := <-echoSrvCh
		vnet.ClearLinkStreamConfig(hostA, echoLn.Addr())
		futureWriteStart := time.Now()
		wg.Go(func() { _, _ = io.WriteString(futureSrv, "slow") })
		if _, err := io.ReadFull(futureCli, existBuf[:]); err != nil || string(existBuf[:]) != "slow" {
			t.Fatalf("future conn read = (%q, %v)", existBuf, err)
		}
		if elapsed := time.Since(futureWriteStart); elapsed != 250*time.Millisecond {
			t.Fatalf("future conn write took %v, want 250ms", elapsed)
		}
		_ = futureCli.Close()
		_ = futureSrv.Close()
		_ = echoLn.Close()

		cleanConn, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", tcpPrimary.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cleanData, err := io.ReadAll(cleanConn)
		_ = cleanConn.Close()
		if err != nil || string(cleanData) != "primary-stream-payload" {
			t.Fatalf("restored TCP = (%q, %v)", cleanData, err)
		}

		_ = vnet.Close()
		wg.Wait()
	})
}

func TestNetHoldReleaseMicroburstAndStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(9901)
		defer vnet.Close()

		cli := vnet.MustListenPacket("udp", "127.0.0.1:42001")
		srv := vnet.MustListenPacket("udp", "127.0.0.1:42002")

		// 1. Zero-delay UDP Hold buffers packets without delivering, then Release
		// flushes all packets synchronously in FIFO order and wakes blocked ReadFrom.
		vnet.Hold(cli.LocalAddr(), srv.LocalAddr())
		for i := range 3 {
			if _, err := cli.WriteTo([]byte(fmt.Sprintf("pkt-%d", i)), srv.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := srv.WriteTo([]byte("reverse-open"), cli.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		var revBuf [32]byte
		if n, _, ok := cli.TryReadFrom(revBuf[:]); !ok || string(revBuf[:n]) != "reverse-open" {
			t.Fatalf("reverse direction blocked under directional Hold: (%q, %v)", revBuf[:n], ok)
		}
		if got := vnet.HeldPackets(); got != 3 {
			t.Fatalf("HeldPackets() = %d, want 3", got)
		}

		firstRead := make(chan string, 1)
		go func() {
			var b [32]byte
			n, _, err := srv.ReadFrom(b[:])
			if err != nil {
				firstRead <- "err:" + err.Error()
				return
			}
			firstRead <- string(b[:n])
		}()
		synctest.Wait()

		rel := vnet.Release(cli.LocalAddr(), srv.LocalAddr())
		if rel != 3 || vnet.HeldPackets() != 0 {
			t.Fatalf("Release() = %d, HeldPackets() = %d, want (3, 0)", rel, vnet.HeldPackets())
		}
		synctest.Wait()
		if got := <-firstRead; got != "pkt-0" {
			t.Fatalf("woken ReadFrom got %q, want pkt-0", got)
		}
		for _, want := range []string{"pkt-1", "pkt-2"} {
			var b [32]byte
			n, _, ok := srv.TryReadFrom(b[:])
			if !ok || string(b[:n]) != want {
				t.Fatalf("burst TryReadFrom = (%q, %v), want %q", b[:n], ok, want)
			}
		}

		// 2. Partition takes precedence over Hold before WriteTo and at Release time,
		// counting every discarded held datagram (including duplicates) in Partitioned.
		vnet.SetLinkPacketConfig(cli.LocalAddr(), srv.LocalAddr(), wiretest.PacketConfig{
			DupRate: 1.0,
		})
		vnet.Hold(cli.LocalAddr(), srv.LocalAddr())
		_, _ = cli.WriteTo([]byte("held-dup-then-isolated"), srv.LocalAddr())
		if vnet.HeldPackets() != 2 {
			t.Fatalf("HeldPackets() with DupRate=1 = %d, want 2", vnet.HeldPackets())
		}
		vnet.Isolate(srv.LocalAddr())
		_, _ = cli.WriteTo([]byte("sent-while-isolated"), srv.LocalAddr())
		if vnet.HeldPackets() != 2 {
			t.Fatalf("isolated send should drop, HeldPackets() = %d", vnet.HeldPackets())
		}
		if relPart := vnet.ReleaseAll(); relPart != 0 {
			t.Fatalf("ReleaseAll onto isolated link scheduled %d packets, want 0", relPart)
		}
		if _, _, ok := srv.TryReadFrom(revBuf[:]); ok {
			t.Fatal("held packet leaked across active isolation on ReleaseAll")
		}
		if pst := vnet.PacketStats(); pst.Held != 5 || pst.Released != 3 || pst.Partitioned != 3 {
			t.Fatalf("PacketStats after isolated ReleaseAll = %+v, want Held=5 Released=3 Partitioned=3", pst)
		}
		vnet.ClearLinkPacketConfig(cli.LocalAddr(), srv.LocalAddr())
		vnet.Rejoin(srv.LocalAddr())

		// 3. Delayed packets released via ReleaseAll start/preempt the scheduler at release time.
		vnet.SetLinkPacketConfig(cli.LocalAddr(), srv.LocalAddr(), wiretest.PacketConfig{
			MinDelay: 25 * time.Millisecond,
			MaxDelay: 25 * time.Millisecond,
			DupRate:  1.0,
		})
		vnet.Hold(cli.LocalAddr(), srv.LocalAddr())
		_, _ = cli.WriteTo([]byte("delayed-dup"), srv.LocalAddr())
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		if vnet.HeldPackets() != 2 || vnet.InFlightPackets() != 0 {
			t.Fatalf("held with DupRate=1: held=%d inflight=%d, want (2, 0)", vnet.HeldPackets(), vnet.InFlightPackets())
		}
		if got := vnet.ReleaseAll(); got != 2 {
			t.Fatalf("ReleaseAll() = %d, want 2", got)
		}
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		if _, _, ok := srv.TryReadFrom(revBuf[:]); ok {
			t.Fatal("delayed held packet delivered before post-release flight delay")
		}
		time.Sleep(5 * time.Millisecond)
		synctest.Wait()
		if n, _, ok := srv.TryReadFrom(revBuf[:]); !ok || string(revBuf[:n]) != "delayed-dup" {
			t.Fatalf("post-release original delivery = (%q, %v)", revBuf[:n], ok)
		}
		time.Sleep(25 * time.Millisecond)
		synctest.Wait()
		if n, _, ok := srv.TryReadFrom(revBuf[:]); !ok || string(revBuf[:n]) != "delayed-dup" {
			t.Fatalf("post-release duplicate delivery = (%q, %v)", revBuf[:n], ok)
		}

		// 4. TCP Hold stalls new dials and coalesces stream writes until Release.
		ln := vnet.MustListen("tcp", "127.0.0.1:42080")
		accepted := make(chan net.Conn, 2)
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				sc, err := ln.Accept()
				if err != nil {
					return
				}
				accepted <- sc
			}
		})

		c1, err := vnet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s1 := <-accepted

		vnet.Hold(c1.LocalAddr(), ln.Addr())
		_, _ = io.WriteString(c1, "frame-1|")
		_, _ = io.WriteString(c1, "frame-2|")
		_, _ = io.WriteString(c1, "frame-3")

		_ = s1.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		var tbuf [64]byte
		if _, rerr := s1.Read(tbuf[:]); !errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("held TCP Read err = %v, want os.ErrDeadlineExceeded", rerr)
		}
		_ = s1.SetReadDeadline(time.Time{})

		// Healing a reverse partition must resume only the server-to-client
		// half. The independently held client writes still need Release.
		vnet.SetPartition(ln.Addr(), c1.LocalAddr(), true)
		if _, err := io.WriteString(s1, "reply"); err != nil {
			t.Fatal(err)
		}
		_ = c1.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		if _, err := c1.Read(tbuf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("reverse partition read = %v, want timeout", err)
		}
		vnet.HealAll()
		_ = c1.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		if n, err := c1.Read(tbuf[:]); err != nil || string(tbuf[:n]) != "reply" {
			t.Fatalf("reverse read after HealAll = (%q, %v)", tbuf[:n], err)
		}
		_ = s1.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		if _, err := s1.Read(tbuf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("forward read after HealAll = %v, want timeout under Hold", err)
		}
		_ = s1.SetReadDeadline(time.Time{})

		cliHost9 := &net.IPAddr{IP: net.ParseIP("127.0.0.9")}
		vnet.Hold(cliHost9, ln.Addr())

		// A dial timing out solely under Hold increments StreamStats.Held, not Partitioned.
		heldDialCtx, heldDialCancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		_, heldDialErr := vnet.DialFromContext(heldDialCtx, "tcp", "127.0.0.9:0", ln.Addr().String())
		heldDialCancel()
		if !errors.Is(heldDialErr, context.DeadlineExceeded) {
			t.Fatalf("held DialFromContext err = %v, want DeadlineExceeded", heldDialErr)
		}
		if nst, lst := vnet.StreamStats(), ln.Stats(); nst.Held != 1 || nst.Partitioned != 0 || lst.Held != 1 || lst.Partitioned != 0 {
			t.Fatalf("held dial timeout stats: net=%+v ln=%+v, want Held=1 Partitioned=0", nst, lst)
		}

		// When both Hold and Partition are active, Partition takes precedence.
		vnet.SetPartition(cliHost9, ln.Addr(), true)
		partDialCtx, partDialCancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		_, partDialErr := vnet.DialFromContext(partDialCtx, "tcp", "127.0.0.9:0", ln.Addr().String())
		partDialCancel()
		if !errors.Is(partDialErr, context.DeadlineExceeded) {
			t.Fatalf("partitioned+held DialFromContext err = %v, want DeadlineExceeded", partDialErr)
		}
		if nst, lst := vnet.StreamStats(), ln.Stats(); nst.Held != 1 || nst.Partitioned != 1 || lst.Held != 1 || lst.Partitioned != 1 {
			t.Fatalf("partitioned+held dial timeout stats: net=%+v ln=%+v, want Held=1 Partitioned=1", nst, lst)
		}
		vnet.SetPartition(cliHost9, ln.Addr(), false)

		dialRes := make(chan net.Conn, 1)
		wg.Go(func() {
			c2, derr := vnet.DialFromContext(context.Background(), "tcp", "127.0.0.9:0", ln.Addr().String())
			if derr == nil {
				dialRes <- c2
			}
		})
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()
		select {
		case <-dialRes:
			t.Fatal("stalled TCP dial completed before Release")
		default:
		}

		vnet.Release(c1.LocalAddr(), ln.Addr())
		vnet.Release(cliHost9, ln.Addr())
		synctest.Wait()

		tn, err := s1.Read(tbuf[:])
		if err != nil || string(tbuf[:tn]) != "frame-1|frame-2|frame-3" {
			t.Fatalf("coalesced TCP burst after Release = (%q, %v)", tbuf[:tn], err)
		}
		c2 := <-dialRes
		s2 := <-accepted
		_ = c1.Close()
		_ = s1.Close()
		_ = c2.Close()
		_ = s2.Close()

		_ = vnet.Close()
		wg.Wait()
	})
}

func TestNetPartialHealAndValidationPanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(77)
		defer vnet.Close()

		cli := vnet.MustListenPacket("udp", "10.0.0.10:43000")
		primaryUDP := vnet.MustListenPacket("udp", "10.0.1.1:16100")
		secondaryUDP := vnet.MustListenPacket("udp", "10.0.1.2:16100")

		primaryTCP := vnet.MustListen("tcp", "10.0.1.1:5020")
		secondaryTCP := vnet.MustListen("tcp", "10.0.1.2:5020")
		var wg sync.WaitGroup
		for _, ln := range []*wiretest.StreamListener{primaryTCP, secondaryTCP} {
			wg.Go(func() {
				for {
					sc, err := ln.Accept()
					if err != nil {
						return
					}
					_, _ = io.WriteString(sc, ln.Addr().String())
					_ = sc.Close()
				}
			})
		}

		primaryHost := &net.IPAddr{IP: net.ParseIP("10.0.1.1")}
		secondaryHost := &net.IPAddr{IP: net.ParseIP("10.0.1.2")}
		vnet.Isolate(primaryHost)
		vnet.SetPartition(cli.LocalAddr(), secondaryUDP.LocalAddr(), true)
		vnet.Isolate(secondaryTCP.Addr())
		vnet.Hold(secondaryUDP.LocalAddr(), cli.LocalAddr())
		_, _ = secondaryUDP.WriteTo([]byte("queued-from-secondary"), cli.LocalAddr())

		var buf [64]byte
		// Zero-argument Heal() is a documented no-op: partitions, isolations, and holds remain active.
		vnet.Heal()
		_, _ = cli.WriteTo([]byte("still-isolated"), primaryUDP.LocalAddr())
		synctest.Wait()
		if _, _, ok := primaryUDP.TryReadFrom(buf[:]); ok {
			t.Fatal("zero-arg Heal() cleared isolation on primaryUDP")
		}
		if vnet.HeldPackets() != 1 {
			t.Fatalf("empty Heal released held packets: %d", vnet.HeldPackets())
		}

		// Targeted Heal(secondaryHost) clears partitions and isolations on secondaryHost
		// while preserving independent Hold rules until explicit Release.
		vnet.Heal(secondaryHost)
		synctest.Wait()

		if vnet.HeldPackets() != 1 {
			t.Fatalf("Heal(secondaryHost) released independent Hold: HeldPackets=%d, want 1", vnet.HeldPackets())
		}
		if _, _, ok := cli.TryReadFrom(buf[:]); ok {
			t.Fatal("held packet delivered by Heal(secondaryHost) before Release")
		}
		if rel := vnet.Release(secondaryUDP.LocalAddr(), cli.LocalAddr()); rel != 1 {
			t.Fatalf("Release() = %d, want 1", rel)
		}
		synctest.Wait()
		if n, _, ok := cli.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "queued-from-secondary" {
			t.Fatalf("Release() did not flush held packet: (%q, %v)", buf[:n], ok)
		}
		_, _ = cli.WriteTo([]byte("to-primary"), primaryUDP.LocalAddr())
		_, _ = cli.WriteTo([]byte("to-secondary"), secondaryUDP.LocalAddr())
		synctest.Wait()
		if _, _, ok := primaryUDP.TryReadFrom(buf[:]); ok {
			t.Fatal("primaryUDP received traffic despite remaining isolated after partial Heal")
		}
		if n, _, ok := secondaryUDP.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "to-secondary" {
			t.Fatalf("secondaryUDP read = (%q, %v), want to-secondary", buf[:n], ok)
		}

		pCtx, pCancel := context.WithTimeout(t.Context(), 15*time.Millisecond)
		_, pErr := vnet.DialContext(pCtx, "tcp", primaryTCP.Addr().String())
		pCancel()
		if !errors.Is(pErr, context.DeadlineExceeded) {
			t.Fatalf("Dial primaryTCP err = %v, want DeadlineExceeded", pErr)
		}

		sConn, err := vnet.Dial("tcp", secondaryTCP.Addr().String())
		if err != nil {
			t.Fatalf("Dial healed secondaryTCP: %v", err)
		}
		sBody, _ := io.ReadAll(sConn)
		_ = sConn.Close()
		if string(sBody) != secondaryTCP.Addr().String() {
			t.Fatalf("secondaryTCP body = %q, want %q", sBody, secondaryTCP.Addr().String())
		}

		validAddr := cli.LocalAddr()
		for _, fn := range []func(){
			func() { vnet.SetLinkPacketConfig(nil, validAddr, wiretest.PacketConfig{}) },
			func() { vnet.SetLinkPacketConfig(validAddr, validAddr, wiretest.PacketConfig{DropRate: 2}) },
			func() { vnet.ClearLinkPacketConfig(validAddr, nil) },
			func() { vnet.SetLinkStreamConfig(nil, validAddr, wiretest.StreamConfig{}) },
			func() { vnet.SetLinkStreamConfig(validAddr, validAddr, wiretest.StreamConfig{DisconnectRate: -1}) },
			func() { vnet.ClearLinkStreamConfig(validAddr, nil) },
			func() { vnet.Hold(nil, validAddr) },
			func() { vnet.Release(validAddr, nil) },
			func() { vnet.Heal(validAddr, nil) },
		} {
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("expected panic on invalid argument")
					}
				}()
				fn()
			}()
		}

		// HealAll() clears remaining isolations (primaryHost) while also preserving active Hold rules.
		vnet.Hold(cli.LocalAddr(), secondaryUDP.LocalAddr())
		_, _ = cli.WriteTo([]byte("discard-on-close"), secondaryUDP.LocalAddr())
		vnet.HealAll()
		if vnet.HeldPackets() != 1 {
			t.Fatalf("HealAll released independent Hold: HeldPackets=%d, want 1", vnet.HeldPackets())
		}
		_, _ = cli.WriteTo([]byte("primary-after-heal-all"), primaryUDP.LocalAddr())
		synctest.Wait()
		if n, _, ok := primaryUDP.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "primary-after-heal-all" {
			t.Fatalf("primaryUDP after HealAll = (%q, %v)", buf[:n], ok)
		}
		_ = vnet.Close()
		wg.Wait()
		if vnet.HeldPackets() != 0 || vnet.ReleaseAll() != 0 {
			t.Fatalf("after Close HeldPackets=%d", vnet.HeldPackets())
		}
	})
}

func TestNetLinkImpairmentHoldAndPartialHealDeterminism(t *testing.T) {
	runOnce := func(seed uint64) (wiretest.PacketStats, []string) {
		var stats wiretest.PacketStats
		var trace []string
		synctest.Test(t, func(t *testing.T) {
			epoch := time.Now()
			rng := rand.New(rand.NewPCG(seed, 0xCA05))
			vnet := wiretest.NewNet(seed)
			defer vnet.Close()

			eps := []*wiretest.PacketEndpoint{
				vnet.MustListenPacket("udp", "10.0.0.1:5001"),
				vnet.MustListenPacket("udp", "10.0.0.2:5002"),
				vnet.MustListenPacket("udp", "10.0.0.3:5003"),
			}
			var buf [64]byte

			for step := range 32 {
				src := eps[rng.IntN(len(eps))]
				dst := eps[(rng.IntN(len(eps)-1)+1+slices.Index(eps, src))%len(eps)]
				switch rng.IntN(7) {
				case 0:
					vnet.SetLinkPacketConfig(src.LocalAddr(), dst.LocalAddr(), wiretest.PacketConfig{
						MinDelay: time.Duration(rng.IntN(5)) * time.Millisecond,
						MaxDelay: time.Duration(5+rng.IntN(15)) * time.Millisecond,
						DropRate: 0.2,
						DupRate:  0.25,
					})
				case 1:
					vnet.ClearLinkPacketConfig(src.LocalAddr(), dst.LocalAddr())
				case 2:
					vnet.Hold(src.LocalAddr(), dst.LocalAddr())
				case 3:
					rel := vnet.Release(src.LocalAddr(), dst.LocalAddr())
					trace = append(trace, fmt.Sprintf("s=%d|rel=%d", step, rel))
				case 4:
					vnet.SetPartition(src.LocalAddr(), dst.LocalAddr(), rng.IntN(2) == 0)
				case 5:
					vnet.Heal(dst.LocalAddr())
				case 6:
					vnet.HealAll()
				}
				_, _ = src.WriteTo([]byte(fmt.Sprintf("m-%d", step)), dst.LocalAddr())
				time.Sleep(4 * time.Millisecond)
				synctest.Wait()
				for i, ep := range eps {
					for {
						n, from, ok := ep.TryReadFrom(buf[:])
						if !ok {
							break
						}
						trace = append(trace, fmt.Sprintf("t=%d|ep=%d|from=%s|msg=%s",
							time.Since(epoch).Milliseconds(), i, from.String(), buf[:n]))
					}
				}
			}
			vnet.HealAll()
			vnet.ReleaseAll()
			time.Sleep(40 * time.Millisecond)
			synctest.Wait()
			for i, ep := range eps {
				for {
					n, from, ok := ep.TryReadFrom(buf[:])
					if !ok {
						break
					}
					trace = append(trace, fmt.Sprintf("drain=%d|from=%s|msg=%s", i, from.String(), buf[:n]))
				}
			}
			stats = vnet.PacketStats()
		})
		return stats, trace
	}

	for i := range uint64(16) {
		seed := 0x517CC1B727220A95*i + 99
		s1, tr1 := runOnce(seed)
		s2, tr2 := runOnce(seed)
		if s1 != s2 || !slices.Equal(tr1, tr2) {
			t.Fatalf("seed %d diverged:\ns1=%+v\ns2=%+v", seed, s1, s2)
		}
	}
}

func TestNetQueueCapAtDelivery(t *testing.T) {
	for _, tc := range []struct {
		name          string
		linkCap       int
		wantDelivered uint64
	}{
		{"global", 0, 1},
		{"explicit link override", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := wiretest.NewNet(1)
				defer n.Close()
				src := n.MustListenPacket("udp", "10.0.0.1:8001")
				dst := n.MustListenPacket("udp", "10.0.0.2:8002")
				n.SetPacketConfig(wiretest.PacketConfig{MinDelay: time.Second, QueueCap: 2})
				if tc.linkCap != 0 {
					n.SetLinkPacketConfig(src.LocalAddr(), dst.LocalAddr(), wiretest.PacketConfig{MinDelay: time.Second, QueueCap: tc.linkCap})
				}
				for range 2 {
					if _, err := src.WriteTo([]byte("x"), dst.LocalAddr()); err != nil {
						t.Fatal(err)
					}
				}
				n.ClearLinkPacketConfig(src.LocalAddr(), dst.LocalAddr())
				n.SetPacketConfig(wiretest.PacketConfig{QueueCap: 1})
				time.Sleep(time.Second)
				synctest.Wait()
				if st := n.PacketStats(); st.Delivered != tc.wantDelivered || st.QueueDropped != 2-tc.wantDelivered {
					t.Fatalf("stats = %+v, want %d delivered", st, tc.wantDelivered)
				}
			})
		})
	}
}

func TestNetCanceledDialDoesNotCountAsTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()
		ln := n.MustListen("tcp", "10.0.0.2:8080")
		host := &net.IPAddr{IP: net.ParseIP("10.0.0.1")}
		n.Hold(host, ln.Addr())
		for _, partition := range []bool{false, true} {
			n.SetPartition(host, ln.Addr(), partition)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				_, err := n.DialFromContext(ctx, "tcp", "10.0.0.1:0", ln.Addr().String())
				done <- err
			}()
			synctest.Wait()
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("dial error = %v, want context.Canceled", err)
			}
			if ns, ls := n.StreamStats(), ln.Stats(); ns.Held != 0 || ns.Partitioned != 0 || ls.Held != 0 || ls.Partitioned != 0 {
				t.Errorf("partition=%t: canceled dial counted as timeout: net=%+v listener=%+v", partition, ns, ls)
			}
		}
	})
}

func TestNetPendingDialKeepsStreamConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()
		ln := n.MustListen("tcp", "10.0.0.2:8080")
		host := &net.IPAddr{IP: net.ParseIP("10.0.0.1")}
		n.SetLinkStreamConfig(host, ln.Addr(), wiretest.StreamConfig{ReadBufferSize: 1, MinDelay: time.Second})
		var client net.Conn
		var dialErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			client, dialErr = n.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", ln.Addr().String())
		}()
		synctest.Wait() // The pipe exists and the dial is waiting for Accept.
		n.ClearLinkStreamConfig(host, ln.Addr())
		server, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		<-done
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		defer client.Close()
		if err := client.SetWriteDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if written, err := client.Write([]byte("ab")); written != 1 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("write = (%d, %v), want one byte before timeout", written, err)
		}
		if got := ln.Faults()[0].Delay; got != time.Second {
			t.Fatalf("delay = %v, want dial-time delay of 1s", got)
		}
	})
}

func TestNetReleaseRemovesOnlyCoveredHolds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(42)
		defer n.Close()
		a := n.MustListenPacket("udp", "10.0.0.1:8001")
		b := n.MustListenPacket("udp", "10.0.0.1:8002")
		dst := n.MustListenPacket("udp", "10.0.0.2:8003")
		host := &net.IPAddr{IP: net.ParseIP("10.0.0.1")}
		to := dst.LocalAddr()
		send := func(src *wiretest.PacketEndpoint, msg string) {
			t.Helper()
			if _, err := src.WriteTo([]byte(msg), to); err != nil {
				t.Fatal(err)
			}
		}
		check := func(released, wantReleased, held int, messages ...string) {
			t.Helper()
			if released != wantReleased || n.HeldPackets() != held {
				t.Fatalf("released=%d held=%d, want %d and %d", released, n.HeldPackets(), wantReleased, held)
			}
			var buf [16]byte
			for _, want := range messages {
				size, _, ok := dst.TryReadFrom(buf[:])
				if !ok || string(buf[:size]) != want {
					t.Fatalf("got %q, want %q", buf[:size], want)
				}
			}
			if size, _, ok := dst.TryReadFrom(buf[:]); ok {
				t.Fatalf("unexpected packet %q", buf[:size])
			}
		}
		n.Hold(a.LocalAddr(), to)
		n.Hold(b.LocalAddr(), to)
		send(a, "a1")
		send(b, "b1")
		send(a, "a2")
		send(b, "b2")
		check(n.Release(a.LocalAddr(), to), 2, 2, "a1", "a2")
		send(a, "a3")
		check(n.Release(a.LocalAddr(), to), 0, 2, "a3")
		check(n.Release(host, to), 2, 0, "b1", "b2")
		check(n.ReleaseAll(), 0, 0)

		// A narrower release must respect a second, host-wide rule.
		n.Hold(host, &net.UDPAddr{IP: net.ParseIP("10.0.0.2")})
		n.Hold(a.LocalAddr(), to)
		send(a, "a4")
		check(n.Release(a.LocalAddr(), to), 0, 1)
		check(n.ReleaseAll(), 1, 0, "a4")
		send(b, "b3")
		check(n.ReleaseAll(), 0, 0, "b3")
		if stats := n.PacketStats(); stats.Held != 5 || stats.Released != 5 || stats.Delivered != 7 {
			t.Fatalf("unexpected packet accounting: %+v", stats)
		}
	})
}

func TestNetRejoinKeepsPartitions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		a := vnet.MustListenPacket("udp", "10.0.0.1:1000")
		b := vnet.MustListenPacket("udp", "10.0.0.2:2000")

		delivered := func(from, to *wiretest.PacketEndpoint) bool {
			t.Helper()
			if _, err := from.WriteTo([]byte("x"), to.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			_, _, ok := to.TryReadFrom(make([]byte, 1))
			return ok
		}

		vnet.SetPartition(a.LocalAddr(), b.LocalAddr(), true)
		vnet.Isolate(b.LocalAddr())
		if delivered(b, a) {
			t.Error("isolated endpoint sent a datagram")
		}
		vnet.Rejoin(b.LocalAddr())
		if !delivered(b, a) {
			t.Error("rejoined endpoint cannot send")
		}
		if delivered(a, b) {
			t.Error("Rejoin cleared a SetPartition rule")
		}
	})
}

func TestNetDialTCPBlockedWhileParkedOnAccept(t *testing.T) {
	cliTCP := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 42001}

	type blockCase struct {
		name            string
		block           func(vnet *wiretest.Net, ln *wiretest.StreamListener)
		unblock         func(vnet *wiretest.Net, ln *wiretest.StreamListener)
		wantHeld        uint64
		wantPartitioned uint64
	}
	cases := []blockCase{
		{
			name:            "Hold",
			block:           func(vnet *wiretest.Net, ln *wiretest.StreamListener) { vnet.Hold(cliTCP, ln.Addr()) },
			unblock:         func(vnet *wiretest.Net, ln *wiretest.StreamListener) { vnet.Release(cliTCP, ln.Addr()) },
			wantHeld:        1,
			wantPartitioned: 0,
		},
		{
			name:            "Partition",
			block:           func(vnet *wiretest.Net, ln *wiretest.StreamListener) { vnet.SetPartition(cliTCP, ln.Addr(), true) },
			unblock:         func(vnet *wiretest.Net, ln *wiretest.StreamListener) { vnet.SetPartition(cliTCP, ln.Addr(), false) },
			wantHeld:        0,
			wantPartitioned: 1,
		},
		{
			name:            "Isolate",
			block:           func(vnet *wiretest.Net, ln *wiretest.StreamListener) { vnet.Isolate(ln.Addr()) },
			unblock:         func(vnet *wiretest.Net, ln *wiretest.StreamListener) { vnet.Rejoin(ln.Addr()) },
			wantHeld:        0,
			wantPartitioned: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/TimeoutWhileBlocked", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(21)
				defer vnet.Close()

				ln := vnet.MustListen("tcp", "10.0.0.2:8080")

				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				defer cancel()

				type dialRes struct {
					conn net.Conn
					err  error
				}
				dialDone := make(chan dialRes, 1)
				start := time.Now()
				go func() {
					c, err := vnet.DialFromContext(ctx, "tcp", cliTCP.String(), "10.0.0.2:8080")
					dialDone <- dialRes{conn: c, err: err}
				}()

				synctest.Wait()

				tc.block(vnet, ln)

				acceptDone := make(chan dialRes, 1)
				go func() {
					c, err := ln.Accept()
					acceptDone <- dialRes{conn: c, err: err}
				}()

				res := <-dialDone
				if res.conn != nil {
					_ = res.conn.Close()
					t.Fatalf("DialFromContext succeeded while link was blocked (%s)", tc.name)
				}
				if !errors.Is(res.err, context.DeadlineExceeded) {
					t.Fatalf("DialFromContext err = %v, want context.DeadlineExceeded", res.err)
				}
				if elapsed := time.Since(start); elapsed != 50*time.Millisecond {
					t.Fatalf("DialFromContext elapsed = %v, want 50ms", elapsed)
				}

				_ = ln.Close()
				ares := <-acceptDone
				if ares.conn != nil {
					_ = ares.conn.Close()
					t.Fatalf("Accept succeeded while link was blocked (%s)", tc.name)
				}
				if !errors.Is(ares.err, net.ErrClosed) {
					t.Fatalf("Accept err after Close = %v, want net.ErrClosed", ares.err)
				}

				stats := vnet.StreamStats()
				if stats.Held != tc.wantHeld || stats.Partitioned != tc.wantPartitioned || stats.Dialed != 0 || stats.Accepted != 0 {
					t.Fatalf("StreamStats = %+v, want Held=%d Partitioned=%d Dialed=0 Accepted=0", stats, tc.wantHeld, tc.wantPartitioned)
				}
			})
		})

		t.Run(tc.name+"/UnblockSucceeds", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(22)
				defer vnet.Close()

				ln := vnet.MustListen("tcp", "10.0.0.2:8080")

				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()

				type dialRes struct {
					conn net.Conn
					err  error
				}
				dialDone := make(chan dialRes, 1)
				start := time.Now()
				go func() {
					c, err := vnet.DialFromContext(ctx, "tcp", cliTCP.String(), "10.0.0.2:8080")
					dialDone <- dialRes{conn: c, err: err}
				}()

				synctest.Wait()

				tc.block(vnet, ln)

				acceptDone := make(chan dialRes, 1)
				go func() {
					c, err := ln.Accept()
					acceptDone <- dialRes{conn: c, err: err}
				}()

				time.Sleep(30 * time.Millisecond)
				synctest.Wait()

				select {
				case res := <-dialDone:
					if res.conn != nil {
						_ = res.conn.Close()
					}
					t.Fatalf("DialFromContext returned early while blocked: err=%v", res.err)
				case ares := <-acceptDone:
					if ares.conn != nil {
						_ = ares.conn.Close()
					}
					t.Fatalf("Accept returned early while blocked: err=%v", ares.err)
				default:
				}

				tc.unblock(vnet, ln)

				dres := <-dialDone
				ares := <-acceptDone
				if dres.err != nil || ares.err != nil {
					t.Fatalf("post-unblock dial/accept errs = (%v, %v), want (nil, nil)", dres.err, ares.err)
				}
				defer dres.conn.Close()
				defer ares.conn.Close()
				if elapsed := time.Since(start); elapsed != 30*time.Millisecond {
					t.Fatalf("handshake completed at %v, want 30ms", elapsed)
				}

				if _, err := dres.conn.Write([]byte("hi")); err != nil {
					t.Fatalf("client Write: %v", err)
				}
				buf := make([]byte, 2)
				if _, err := io.ReadFull(ares.conn, buf); err != nil || string(buf) != "hi" {
					t.Fatalf("server ReadFull = (%q, %v), want (\"hi\", nil)", buf, err)
				}
				stats := vnet.StreamStats()
				if stats.Dialed != 1 || stats.Accepted != 1 || stats.Held != 0 || stats.Partitioned != 0 {
					t.Fatalf("StreamStats = %+v, want Dialed=1 Accepted=1 Held=0 Partitioned=0", stats)
				}
			})
		})
	}
}

func TestNetIsolationTimingInFlightUDPAndStagedTCP(t *testing.T) {
	t.Run("InFlightUDP", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(31)
			defer vnet.Close()

			cli := vnet.MustListenPacket("udp", "10.0.0.1:44001")
			srv := vnet.MustListenPacket("udp", "10.0.0.2:44002")
			vnet.SetPacketConfig(wiretest.PacketConfig{
				MinDelay: 50 * time.Millisecond,
				MaxDelay: 50 * time.Millisecond,
			})

			if _, err := cli.WriteTo([]byte("in-flight-iso"), srv.LocalAddr()); err != nil {
				t.Fatalf("WriteTo in-flight-iso: %v", err)
			}
			vnet.Isolate(srv.LocalAddr())
			if _, err := cli.WriteTo([]byte("dropped-iso"), srv.LocalAddr()); err != nil {
				t.Fatalf("WriteTo dropped-iso: %v", err)
			}
			if got := vnet.InFlightPackets(); got != 1 {
				t.Fatalf("InFlightPackets = %d, want 1", got)
			}

			time.Sleep(50 * time.Millisecond)
			synctest.Wait()

			var buf [32]byte
			if n, _, ok := srv.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "in-flight-iso" {
				t.Fatalf("TryReadFrom after Isolate = (%q, %v), want (\"in-flight-iso\", true)", buf[:n], ok)
			}
			if n, _, ok := srv.TryReadFrom(buf[:]); ok {
				t.Fatalf("unexpected second datagram %q delivered while isolated", buf[:n])
			}

			vnet.Rejoin(srv.LocalAddr())
			if _, err := cli.WriteTo([]byte("in-flight-part"), srv.LocalAddr()); err != nil {
				t.Fatalf("WriteTo in-flight-part: %v", err)
			}
			vnet.SetPartition(cli.LocalAddr(), srv.LocalAddr(), true)
			if _, err := cli.WriteTo([]byte("dropped-part"), srv.LocalAddr()); err != nil {
				t.Fatalf("WriteTo dropped-part: %v", err)
			}

			time.Sleep(50 * time.Millisecond)
			synctest.Wait()

			if n, _, ok := srv.TryReadFrom(buf[:]); !ok || string(buf[:n]) != "in-flight-part" {
				t.Fatalf("TryReadFrom after SetPartition = (%q, %v), want (\"in-flight-part\", true)", buf[:n], ok)
			}
			if n, _, ok := srv.TryReadFrom(buf[:]); ok {
				t.Fatalf("unexpected second datagram %q delivered while partitioned", buf[:n])
			}
			if st := vnet.PacketStats(); st.Delivered != 2 || st.Partitioned != 2 {
				t.Fatalf("PacketStats = %+v, want Delivered=2 Partitioned=2", st)
			}
		})
	})

	t.Run("StagedTCP", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(32)
			defer vnet.Close()

			vnet.SetStreamConfig(wiretest.StreamConfig{
				MinDelay:  50 * time.Millisecond,
				MaxDelay:  50 * time.Millisecond,
				Direction: wiretest.DirInbound,
			})
			ln := vnet.MustListen("tcp", "10.0.0.2:8090")

			srvCh := make(chan net.Conn, 1)
			go func() {
				sc, err := ln.Accept()
				if err == nil {
					srvCh <- sc
				}
			}()

			cli, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", ln.Addr().String())
			if err != nil {
				t.Fatalf("DialFromContext: %v", err)
			}
			defer cli.Close()
			srv := <-srvCh
			defer srv.Close()

			if _, err := io.WriteString(cli, "first"); err != nil {
				t.Fatalf("cli.Write first: %v", err)
			}

			start := time.Now()
			if err := srv.SetReadDeadline(start.Add(10 * time.Millisecond)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			buf := make([]byte, 16)
			if n, err := srv.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("staging Read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
			if err := srv.SetReadDeadline(time.Time{}); err != nil {
				t.Fatalf("clear SetReadDeadline: %v", err)
			}

			vnet.Isolate(ln.Addr())
			if _, err := io.WriteString(cli, "second"); err != nil {
				t.Fatalf("cli.Write second: %v", err)
			}

			n, err := srv.Read(buf)
			if err != nil || string(buf[:n]) != "first" {
				t.Fatalf("staged Read after Isolate = (%q, %v), want (\"first\", nil)", buf[:n], err)
			}
			if elapsed := time.Since(start); elapsed != 50*time.Millisecond {
				t.Fatalf("staged Read elapsed = %v, want 50ms", elapsed)
			}

			if err := srv.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Fatalf("SetReadDeadline while isolated: %v", err)
			}
			if n, err := srv.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("Read while isolated = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
			if err := srv.SetReadDeadline(time.Time{}); err != nil {
				t.Fatalf("clear SetReadDeadline before Rejoin: %v", err)
			}

			rejoinAt := time.Now()
			vnet.Rejoin(ln.Addr())
			n, err = srv.Read(buf)
			if err != nil || string(buf[:n]) != "second" {
				t.Fatalf("Read after Rejoin = (%q, %v), want (\"second\", nil)", buf[:n], err)
			}
			if elapsed := time.Since(rejoinAt); elapsed != 50*time.Millisecond {
				t.Fatalf("Read after Rejoin elapsed = %v, want 50ms", elapsed)
			}
		})
	})
}

func TestNetDialTCPCancelBeforeAcceptSkipsCanceledDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()

		ln := n.MustListen("tcp", "10.0.0.2:8080")
		dial := func(ctx context.Context, local string) <-chan error {
			done := make(chan error, 1)
			go func() {
				c, err := n.DialFromContext(ctx, "tcp", local, ln.Addr().String())
				if c != nil {
					_ = c.Close()
				}
				done <- err
			}()
			synctest.Wait()
			return done
		}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := dial(ctx, "10.0.0.1:40001")
		const live = "10.0.0.1:40002"
		second := dial(t.Context(), live)

		cancel()
		srv, err := ln.Accept()
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		defer srv.Close()
		_ = ln.Close()

		a, b := <-first, <-second
		if srv.RemoteAddr().String() != live || !errors.Is(a, context.Canceled) || b != nil {
			t.Fatalf("accepted %v, canceled dial err=%v, live dial err=%v", srv.RemoteAddr(), a, b)
		}
	})
}

func TestNetDialTCPHoldAfterTimeoutDoesNotCountHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()

		l := vnet.MustListen("tcp", "10.0.0.2:80")
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()

		done := make(chan error, 1)
		time.AfterFunc(time.Millisecond, func() {
			_, err := vnet.DialContext(ctx, "tcp", l.Addr().String())
			done <- err
		})

		<-ctx.Done()
		vnet.Hold(&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, l.Addr())

		dErr := <-done
		if !errors.Is(dErr, context.DeadlineExceeded) || l.Stats().Held != 0 || vnet.StreamStats().Held != 0 {
			t.Fatalf("dial err=%v, ln stats=%+v, net stats=%+v, want DeadlineExceeded and Held=0", dErr, l.Stats(), vnet.StreamStats())
		}
	})
}

type observedStreamStatsContext struct {
	context.Context
	n *wiretest.Net
}

func (c observedStreamStatsContext) Err() error {
	err := c.Context.Err()
	if err != nil {
		_ = c.n.StreamStats()
	}
	return err
}

func TestNetDialTCPCancelThenHoldNoDeadlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()

		ln := n.MustListen("tcp", "10.0.0.2:8080")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		done := make(chan error, 1)
		go func() {
			_, err := n.DialContext(observedStreamStatsContext{Context: ctx, n: n}, "tcp", ln.Addr().String())
			done <- err
		}()
		synctest.Wait()

		cancel()
		n.Hold(&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, ln.Addr())

		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("DialContext err = %v, want context.Canceled", err)
		}
	})
}

func TestNetDialTCPRebindAfterDeadlineCreditsOriginalListener(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()

		const address = "10.0.0.2:8080"
		old := n.MustListen("tcp", address)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		done := make(chan error, 1)
		time.AfterFunc(time.Millisecond, func() {
			_, err := n.DialContext(ctx, "tcp", address)
			done <- err
		})
		time.AfterFunc(2*time.Millisecond, func() {
			n.Hold(&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, old.Addr())
		})

		<-ctx.Done()
		if err := old.Close(); err != nil {
			t.Fatalf("old.Close: %v", err)
		}
		fresh := n.MustListen("tcp", address)

		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext err = %v, want context.DeadlineExceeded", err)
		}
		if old.Stats().Held != 1 || fresh.Stats().Held != 0 || n.StreamStats().Held != 1 {
			t.Fatalf("Held original=%d replacement=%d net=%d, want 1/0/1", old.Stats().Held, fresh.Stats().Held, n.StreamStats().Held)
		}
	})
}

func TestNetDialTCPHoldBeforeDialIsolateAfterTimeoutKeepsHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()

		ln := n.MustListen("tcp", "10.0.0.2:80")
		n.Hold(&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, ln.Addr())

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		done := make(chan error, 1)
		time.AfterFunc(time.Millisecond, func() {
			_, err := n.DialContext(ctx, "tcp", ln.Addr().String())
			done <- err
		})

		<-ctx.Done()
		n.Isolate(ln.Addr())

		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext err = %v, want context.DeadlineExceeded", err)
		}
		if got := n.StreamStats(); got.Held != 1 || got.Partitioned != 0 {
			t.Fatalf("StreamStats Held=%d Partitioned=%d, want 1/0", got.Held, got.Partitioned)
		}
		if got := ln.Stats(); got.Held != 1 || got.Partitioned != 0 {
			t.Fatalf("ln.Stats Held=%d Partitioned=%d, want 1/0", got.Held, got.Partitioned)
		}
	})
}

func TestNetDialTCPHoldBeforeDialReleaseAfterTimeoutKeepsHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := wiretest.NewNet(1)
		defer n.Close()

		ln := n.MustListen("tcp", "10.0.0.2:80")
		n.Hold(&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, ln.Addr())

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		done := make(chan error, 1)
		time.AfterFunc(time.Millisecond, func() {
			_, err := n.DialContext(ctx, "tcp", ln.Addr().String())
			done <- err
		})

		<-ctx.Done()
		n.ReleaseAll()

		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("DialContext err = %v, want context.DeadlineExceeded", err)
		}
		if got := n.StreamStats(); got.Held != 1 || got.Partitioned != 0 {
			t.Fatalf("StreamStats Held=%d Partitioned=%d, want 1/0", got.Held, got.Partitioned)
		}
		if got := ln.Stats(); got.Held != 1 || got.Partitioned != 0 {
			t.Fatalf("ln.Stats Held=%d Partitioned=%d, want 1/0", got.Held, got.Partitioned)
		}
	})
}

// Let the test trigger a deadline immediately after closing the listener or Net,
// without advancing virtual time and letting the dialer finish first.
type dialEndContext struct{ context.Context }

func (c dialEndContext) Err() error { return context.Cause(c.Context) }

func TestNetDialTCPCloseBeforeContextEnds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		closeNet bool
		cause    error
		want     error
	}{
		{"ListenerThenCancel", false, context.Canceled, syscall.ECONNREFUSED},
		{"ListenerThenDeadline", false, context.DeadlineExceeded, syscall.ECONNREFUSED},
		{"NetThenCancel", true, context.Canceled, net.ErrClosed},
		{"NetThenDeadline", true, context.DeadlineExceeded, net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := wiretest.NewNet(1)
				defer n.Close()
				ln := n.MustListen("tcp", "10.0.0.2:80")
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				done := make(chan error, 1)
				go func() {
					_, err := n.DialContext(dialEndContext{ctx}, "tcp", ln.Addr().String())
					done <- err
				}()
				synctest.Wait()

				n.Hold(&net.IPAddr{IP: net.ParseIP("127.0.0.1")}, ln.Addr())
				if tc.closeNet {
					if err := n.Close(); err != nil {
						t.Fatal(err)
					}
				} else {
					if err := ln.Close(); err != nil {
						t.Fatal(err)
					}
					n.ReleaseAll()
				}
				cancel(tc.cause)

				if err := <-done; !errors.Is(err, tc.want) {
					t.Errorf("dial error = %v, want %v", err, tc.want)
				}
				if ns, ls := n.StreamStats(), ln.Stats(); ns.Held != 0 || ls.Held != 0 {
					t.Errorf("closed dial counted as held: net=%+v listener=%+v", ns, ls)
				}
			})
		})
	}
}

func TestNetDialTCPDeadlineBeforeNetClose(t *testing.T) {
	for _, phase := range []string{"BeforeQueue", "WaitingForAccept"} {
		for _, kind := range []string{"Hold", "Partition"} {
			t.Run(phase+"/"+kind, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					n := wiretest.NewNet(1)
					defer n.Close()
					ln := n.MustListen("tcp", "10.0.0.2:80")
					from := &net.IPAddr{IP: net.ParseIP("127.0.0.1")}
					block := func() {
						if kind == "Hold" {
							n.Hold(from, ln.Addr())
						} else {
							n.SetPartition(from, ln.Addr(), true)
						}
					}
					if phase == "BeforeQueue" {
						block()
					}
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					defer cancel()
					done := make(chan error, 1)
					time.AfterFunc(time.Millisecond, func() {
						_, err := n.DialContext(ctx, "tcp", ln.Addr().String())
						done <- err
					})
					if phase == "WaitingForAccept" {
						time.AfterFunc(2*time.Millisecond, block)
					}

					<-ctx.Done()
					if err := n.Close(); err != nil {
						t.Fatal(err)
					}
					if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("dial error = %v, want DeadlineExceeded", err)
					}
					want := wiretest.StreamStats{Held: 1}
					if kind == "Partition" {
						want = wiretest.StreamStats{Partitioned: 1}
					}
					if ns, ls := n.StreamStats(), ln.Stats(); ns != want || ls != want {
						t.Errorf("net=%+v listener=%+v, want both %+v", ns, ls, want)
					}
				})
			})
		}
	}
}

// dialNetPair returns the two ends of one TCP connection between 10.0.0.1 and
// 10.0.0.2 on a new Net.
func dialNetPair(t *testing.T, cfg wiretest.StreamConfig) (vnet *wiretest.Net, srv, cli *wiretest.PipeConn) {
	t.Helper()
	vnet = wiretest.NewNet(1)
	t.Cleanup(func() { _ = vnet.Close() })
	vnet.SetStreamConfig(cfg)
	ln := vnet.MustListen("tcp", "10.0.0.2:80")
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			t.Errorf("Accept: %v", err)
		}
		accepted <- c
	}()
	c, err := vnet.DialFromContext(t.Context(), "tcp", "10.0.0.1:0", "10.0.0.2:80")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	return vnet, (<-accepted).(*wiretest.PipeConn), c.(*wiretest.PipeConn)
}

// checkConnErrs sets a deadline a second ahead and checks what a one-byte Read
// and Write on c report. A nil wantWrite means that Write only buffers.
func checkConnErrs(t *testing.T, step string, c net.Conn, wantRead, wantWrite error) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte("x")); !errors.Is(err, wantWrite) {
		t.Errorf("%s: Write err = %v, want %v", step, err, wantWrite)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, wantRead) {
		t.Errorf("%s: Read err = %v, want %v", step, err, wantRead)
	}
}

func TestNetOneWayBlockGatesPeerSignalsByDirection(t *testing.T) {
	timeout := os.ErrDeadlineExceeded
	type outcome struct{ read, write error }
	for _, tc := range []struct {
		name            string
		fromPeer, reset bool
		blocked, opened outcome
	}{
		{"peer Reset cannot arrive", true, true, outcome{timeout, nil}, outcome{syscall.ECONNRESET, syscall.ECONNRESET}},
		{"peer Close cannot arrive", true, false, outcome{timeout, nil}, outcome{io.EOF, io.ErrClosedPipe}},
		{"peer Reset arrives", false, true, outcome{syscall.ECONNRESET, syscall.ECONNRESET}, outcome{syscall.ECONNRESET, syscall.ECONNRESET}},
		{"peer Close arrives", false, false, outcome{io.EOF, nil}, outcome{io.EOF, io.ErrClosedPipe}},
	} {
		for _, rule := range []string{"Hold", "SetPartition"} {
			t.Run(tc.name+"/"+rule, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					vnet, srv, cli := dialNetPair(t, wiretest.StreamConfig{})
					from, to := cli.LocalAddr(), srv.LocalAddr()
					if tc.fromPeer {
						from, to = to, from
					}
					if rule == "Hold" {
						vnet.Hold(from, to)
					} else {
						vnet.SetPartition(from, to, true)
					}
					if tc.reset {
						_ = srv.Reset()
					} else {
						_ = srv.Close()
					}
					checkConnErrs(t, "blocked", cli, tc.blocked.read, tc.blocked.write)
					vnet.ReleaseAll()
					vnet.HealAll()
					checkConnErrs(t, "opened", cli, tc.opened.read, tc.opened.write)
				})
			})
		}
	}
}

func TestNetOneWayHoldWakesFullWriter(t *testing.T) {
	startFullWrite := func(cli net.Conn) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := cli.Write([]byte("12345678"))
			done <- err
		}()
		synctest.Wait()
		return done
	}
	stillBlocked := func(t *testing.T, step string, done <-chan error) {
		t.Helper()
		// The sleep returns only if the writer waits without spinning.
		time.Sleep(time.Second)
		select {
		case err := <-done:
			t.Fatalf("%s: Write returned early: %v", step, err)
		default:
		}
	}
	cfg := wiretest.StreamConfig{ReadBufferSize: 4}

	t.Run("reset after a hidden CloseRead", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet, srv, cli := dialNetPair(t, cfg)
			vnet.Hold(cli.LocalAddr(), srv.LocalAddr())
			done := startFullWrite(cli)
			_ = srv.CloseRead()
			stillBlocked(t, "after CloseRead", done)
			_ = srv.Reset()
			synctest.Wait()
			select {
			case err := <-done:
				if !errors.Is(err, syscall.ECONNRESET) {
					t.Fatalf("Write err = %v, want ECONNRESET", err)
				}
			default:
				t.Fatal("Reset did not wake the writer")
			}
		})
	})

	t.Run("close hidden until release", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet, srv, cli := dialNetPair(t, cfg)
			vnet.Hold(srv.LocalAddr(), cli.LocalAddr())
			done := startFullWrite(cli)
			_ = srv.Close()
			stillBlocked(t, "after Close", done)
			// A rule for another host must not free buffer space.
			vnet.Isolate(&net.IPAddr{IP: net.IPv4(10, 9, 9, 9)})
			stillBlocked(t, "after an unrelated rule", done)
			vnet.ReleaseAll()
			if err := <-done; !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("Write err = %v, want io.ErrClosedPipe", err)
			}
		})
	})
}

func TestNetPartitionKeepsObservedPeerSignals(t *testing.T) {
	isolate := func(vnet *wiretest.Net, c net.Conn) { vnet.Isolate(c.LocalAddr()) }

	t.Run("EOF and closed pipe", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet, srv, cli := dialNetPair(t, wiretest.StreamConfig{})
			_ = srv.Close()
			checkConnErrs(t, "open", cli, io.EOF, io.ErrClosedPipe)
			isolate(vnet, cli)
			checkConnErrs(t, "isolated", cli, io.EOF, io.ErrClosedPipe)
		})
	})

	for _, observer := range []string{"Read", "Write"} {
		t.Run("reset seen by "+observer, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet, srv, cli := dialNetPair(t, wiretest.StreamConfig{})
				_ = srv.Reset()
				var err error
				if observer == "Read" {
					_, err = cli.Read(make([]byte, 1))
				} else {
					_, err = cli.Write([]byte("x"))
				}
				if !errors.Is(err, syscall.ECONNRESET) {
					t.Fatalf("%s err = %v, want ECONNRESET", observer, err)
				}
				isolate(vnet, cli)
				checkConnErrs(t, "isolated", cli, syscall.ECONNRESET, syscall.ECONNRESET)
			})
		})
	}

	t.Run("reset after observed EOF stays hidden", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet, srv, cli := dialNetPair(t, wiretest.StreamConfig{})
			_ = srv.CloseWrite()
			if _, err := cli.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("Read err = %v, want io.EOF", err)
			}
			isolate(vnet, cli)
			_ = srv.Reset()
			checkConnErrs(t, "isolated", cli, io.EOF, nil)
			vnet.HealAll()
			checkConnErrs(t, "healed", cli, syscall.ECONNRESET, syscall.ECONNRESET)
		})
	})

	t.Run("unread signals stay hidden", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet, srv, cli := dialNetPair(t, wiretest.StreamConfig{})
			_ = srv.Reset()
			isolate(vnet, cli)
			checkConnErrs(t, "isolated", cli, os.ErrDeadlineExceeded, nil)
		})
	})
}

func TestNetBlockHidesRefusalFromPendingDial(t *testing.T) {
	type dialResult struct {
		conn net.Conn
		err  error
	}
	startDial := func(ctx context.Context, vnet *wiretest.Net, ln *wiretest.StreamListener) <-chan dialResult {
		done := make(chan dialResult, 1)
		go func() {
			c, err := vnet.DialFromContext(ctx, "tcp", "10.0.0.1:0", ln.Addr().String())
			done <- dialResult{c, err}
		}()
		synctest.Wait()
		return done
	}
	cliHost := &net.IPAddr{IP: net.IPv4(10, 0, 0, 1)}

	for _, tc := range []struct {
		name  string
		block func(vnet *wiretest.Net, srv net.Addr)
	}{
		{"Isolate", func(vnet *wiretest.Net, srv net.Addr) { vnet.Isolate(srv) }},
		{"SetPartition", func(vnet *wiretest.Net, srv net.Addr) { vnet.SetPartition(srv, cliHost, true) }},
		{"Hold", func(vnet *wiretest.Net, srv net.Addr) { vnet.Hold(cliHost, srv) }},
	} {
		t.Run(tc.name+"/does not count a cancel", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(1)
				defer vnet.Close()
				ln := vnet.MustListen("tcp", "10.0.0.2:80")
				ctx, cancel := context.WithCancel(t.Context())
				dialed := startDial(ctx, vnet, ln)
				tc.block(vnet, ln.Addr())
				cancel()
				if got := <-dialed; !errors.Is(got.err, context.Canceled) {
					t.Fatalf("dial err = %v, want context.Canceled", got.err)
				}
				if got := vnet.StreamStats(); got != (wiretest.StreamStats{}) {
					t.Errorf("Net stats = %+v, want zero", got)
				}
			})
		})

		t.Run(tc.name+"/hides a refusal", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(1)
				defer vnet.Close()
				ln := vnet.MustListen("tcp", "10.0.0.2:80")
				dialed := startDial(t.Context(), vnet, ln)
				tc.block(vnet, ln.Addr())
				_ = ln.Close()
				synctest.Wait()
				select {
				case got := <-dialed:
					t.Fatalf("dial returned across a blocked path: %+v", got)
				default:
				}
				vnet.HealAll()
				vnet.ReleaseAll()
				if got := <-dialed; !errors.Is(got.err, syscall.ECONNREFUSED) {
					t.Fatalf("dial err = %v, want ECONNREFUSED", got.err)
				}
			})
		})
	}

	t.Run("rule after the close sets the timeout reason", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.0.2:80")
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			dialed := startDial(ctx, vnet, ln)
			vnet.Hold(cliHost, ln.Addr())
			_ = ln.Close()
			fresh := vnet.MustListen("tcp", "10.0.0.2:80")
			synctest.Wait() // The dial waits again before the next rule.
			vnet.Isolate(ln.Addr())
			if got := <-dialed; !errors.Is(got.err, context.DeadlineExceeded) {
				t.Fatalf("dial err = %v, want context.DeadlineExceeded", got.err)
			}
			want := wiretest.StreamStats{Partitioned: 1}
			if got := vnet.StreamStats(); got != want {
				t.Errorf("Net stats = %+v, want %+v", got, want)
			}
			if got := ln.Stats(); got != want {
				t.Errorf("closed listener stats = %+v, want %+v", got, want)
			}
			if got := fresh.Stats(); got != (wiretest.StreamStats{}) {
				t.Errorf("new listener stats = %+v, want zero", got)
			}
		})
	})

	t.Run("Net.Close wakes a dial waiting for refusal", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.0.2:80")
			dialed := startDial(t.Context(), vnet, ln)
			vnet.Isolate(ln.Addr())
			_ = ln.Close()
			synctest.Wait()
			if err := vnet.Close(); err != nil {
				t.Fatalf("Net.Close: %v", err)
			}
			if got := <-dialed; !errors.Is(got.err, net.ErrClosed) {
				t.Fatalf("dial err = %v, want net.ErrClosed", got.err)
			}
		})
	})

	t.Run("unrelated rule keeps the dial order", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()
			ln := vnet.MustListen("tcp", "10.0.0.2:80")
			dials := make([]<-chan dialResult, 4)
			for i := range dials {
				dials[i] = startDial(t.Context(), vnet, ln)
			}
			vnet.Isolate(&net.IPAddr{IP: net.IPv4(10, 9, 9, 9)})
			vnet.HealAll()
			synctest.Wait()
			for i, dialed := range dials {
				srv, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer srv.Close()
				got := <-dialed
				if got.err != nil {
					t.Fatal(got.err)
				}
				defer got.conn.Close()
				if a, b := srv.RemoteAddr().String(), got.conn.LocalAddr().String(); a != b {
					t.Fatalf("Accept %d took %s, want %s", i, a, b)
				}
			}
		})
	})
}
