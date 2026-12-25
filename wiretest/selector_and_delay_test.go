package wiretest_test

import (
	"math"
	"net"
	"testing"
	"testing/synctest"

	"github.com/amikai/testkit/wiretest"
)

type rawStringAddr string

func (rawStringAddr) Network() string  { return "custom" }
func (a rawStringAddr) String() string { return string(a) }

func TestNetIPv6UnspecifiedSelectors(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()

		ep := vnet.MustListenPacket("udp6", "[::]:5353")
		cli := vnet.MustListenPacket("udp6", "[::1]:0")
		ep4 := vnet.MustListenPacket("udp4", "0.0.0.0:5353")
		cli4 := vnet.MustListenPacket("udp4", "127.0.0.1:0")

		delivered := func(from, to *wiretest.PacketEndpoint) bool {
			t.Helper()
			if _, err := from.WriteTo([]byte("x"), to.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			_, _, ok := to.TryReadFrom(make([]byte, 1))
			return ok
		}

		vnet.Isolate(&net.UDPAddr{IP: net.IPv6unspecified, Port: 5353})
		if delivered(cli, ep) {
			t.Fatal("Isolate([::]:5353) via *net.UDPAddr failed to block IPv6 traffic")
		}
		if !delivered(cli4, ep4) {
			t.Fatal("Isolate([::]:5353) unexpectedly blocked IPv4 127.0.0.1:5353")
		}

		vnet.Rejoin(rawStringAddr("[::]:5353"))
		if !delivered(cli, ep) {
			t.Fatal("Rejoin([::]:5353) via string net.Addr failed to restore IPv6 traffic")
		}

		vnet.Hold(cli.LocalAddr(), &net.TCPAddr{IP: net.IPv6unspecified, Port: 5353})
		if delivered(cli, ep) {
			t.Fatal("Hold([::]:5353) did not hold IPv6 datagram")
		}
		if got := vnet.Release(cli.LocalAddr(), rawStringAddr("[::]:5353")); got != 1 {
			t.Fatalf("Release([::]:5353) = %d, want 1", got)
		}
		if _, _, ok := ep.TryReadFrom(make([]byte, 1)); !ok {
			t.Fatal("released IPv6 datagram was not delivered")
		}

		// Generic "udp" and "tcp" networks preserve IPv6 unspecified bindings so
		// selectors match the bound [::1] endpoint.
		epGen := vnet.MustListenPacket("udp", "[::]:5354")
		if epGen.LocalAddr().String() != "[::1]:5354" {
			t.Fatalf("udp [::]:5354 bound %v, want [::1]:5354", epGen.LocalAddr())
		}
		vnet.Isolate(&net.UDPAddr{IP: net.IPv6unspecified, Port: 5354})
		if delivered(cli, epGen) {
			t.Fatal("Isolate([::]:5354) failed to block generic udp [::]:5354 listener")
		}
		vnet.Rejoin(rawStringAddr("[::]:5354"))
		if !delivered(cli, epGen) {
			t.Fatal("Rejoin([::]:5354) failed to restore generic udp [::]:5354 listener")
		}

		lnGen := vnet.MustListen("tcp", "[::]:5355")
		if lnGen.Addr().String() != "[::1]:5355" {
			t.Fatalf("tcp [::]:5355 bound %v, want [::1]:5355", lnGen.Addr())
		}
		accepted := make(chan error, 1)
		go func() {
			sc, err := lnGen.Accept()
			if sc != nil {
				_ = sc.Close()
			}
			accepted <- err
		}()
		cc, err := vnet.Dial("tcp", "[::]:5355")
		if err != nil {
			t.Fatalf("Dial(tcp, [::]:5355) failed: %v", err)
		}
		_ = cc.Close()
		if err := <-accepted; err != nil {
			t.Fatalf("Accept on tcp [::]:5355 failed: %v", err)
		}
	})
}

func TestNetMaxInt64DelayAndJitterSpans(t *testing.T) {
	t.Parallel()
	vnet := wiretest.NewNet(7)
	defer vnet.Close()

	vnet.SetPacketConfig(wiretest.PacketConfig{MinDelay: 0, MaxDelay: math.MaxInt64})
	ep := vnet.MustListenPacket("udp4", "127.0.0.1:9001")
	cli := vnet.MustListenPacket("udp4", "127.0.0.1:0")
	if _, err := cli.WriteTo([]byte("ok"), ep.LocalAddr()); err != nil {
		t.Fatalf("WriteTo with MaxDelay=MaxInt64 failed: %v", err)
	}

	vnet.SetStreamConfig(wiretest.StreamConfig{
		MinDelay:  0,
		MaxDelay:  math.MaxInt64,
		MaxJitter: math.MaxInt64,
	})
	ln := vnet.MustListen("tcp4", "127.0.0.1:9002")
	accepted := make(chan error, 1)
	go func() {
		srvConn, err := ln.Accept()
		if srvConn != nil {
			_ = srvConn.Close()
		}
		accepted <- err
	}()
	c, err := vnet.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	_ = c.Close()
	if err := <-accepted; err != nil {
		t.Fatalf("Accept with MaxDelay/MaxJitter=MaxInt64 failed: %v", err)
	}
}
