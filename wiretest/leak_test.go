package wiretest

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/leaktest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestBlockedFaultStreamsAndPacketsCloseNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	acceptLn := NewPipeListener()
	dialLn := NewPipeListener()

	srvRaw, cliRaw := NewPipePair()
	if _, err := cliRaw.Write([]byte("inbound-stream")); err != nil {
		t.Fatalf("cliRaw.Write: %v", err)
	}
	fc := WrapConn(srvRaw, StreamFault{Delay: time.Hour, Direction: DirBoth})

	srvPC, cliPC := NewPacketPair(19000, 19001)
	if _, err := cliPC.WriteTo([]byte("inbound-packet"), srvPC.LocalAddr()); err != nil {
		t.Fatalf("cliPC.WriteTo: %v", err)
	}
	fpc := WrapPacketConn(srvPC, PacketFault{Delay: time.Hour, Direction: DirBoth})

	ops := []func() error{
		func() error {
			_, err := acceptLn.Accept()
			return err
		},
		func() error {
			_, err := acceptLn.Accept()
			return err
		},
		func() error {
			_, err := dialLn.DialContext(context.Background(), "pipe", "localhost:0")
			return err
		},
		func() error {
			_, err := dialLn.DialContext(context.Background(), "pipe", "localhost:0")
			return err
		},
		func() error {
			var buf [32]byte
			_, err := fc.Read(buf[:])
			return err
		},
		func() error {
			var buf [32]byte
			_, err := fc.Read(buf[:])
			return err
		},
		func() error {
			_, err := fc.Write([]byte("outbound-stream-1"))
			return err
		},
		func() error {
			_, err := fc.Write([]byte("outbound-stream-2"))
			return err
		},
		func() error {
			var buf [32]byte
			_, _, err := fpc.ReadFrom(buf[:])
			return err
		},
		func() error {
			var buf [32]byte
			_, _, err := fpc.ReadFrom(buf[:])
			return err
		},
		func() error {
			_, err := fpc.WriteTo([]byte("outbound-packet-1"), cliPC.LocalAddr())
			return err
		},
		func() error {
			_, err := fpc.WriteTo([]byte("outbound-packet-2"), cliPC.LocalAddr())
			return err
		},
	}

	started := make(chan struct{}, len(ops))
	errs := make(chan error, len(ops))
	var wg sync.WaitGroup
	for _, op := range ops {
		wg.Go(func() {
			started <- struct{}{}
			errs <- op()
		})
	}

	for range len(ops) {
		<-started
	}
	for range 16 {
		runtime.Gosched()
	}

	_ = acceptLn.Close()
	_ = dialLn.Close()
	_ = fc.Close()
	_ = cliRaw.Close()
	_ = fpc.Close()
	_ = cliPC.Close()

	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked operation err = %v, want net.ErrClosed", err)
		}
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestNetBlockedOperationsCloseNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	vnet := NewNet(4242)
	vnet.SetPacketConfig(PacketConfig{
		MinDelay: time.Hour,
		MaxDelay: time.Hour,
	})
	vnet.SetStreamConfig(StreamConfig{
		MinDelay:       time.Hour,
		MaxDelay:       time.Hour,
		ReadBufferSize: 16,
	})

	udpA := vnet.MustListenPacket("udp", "127.0.0.1:19100")
	udpB := vnet.MustListenPacket("udp", "127.0.0.1:19101")
	if _, err := udpA.WriteTo([]byte("in-flight-1h"), udpB.LocalAddr()); err != nil {
		t.Fatalf("udpA.WriteTo: %v", err)
	}

	acceptLn := vnet.MustListen("tcp", "127.0.0.1:19200")
	unacceptedLn := vnet.MustListen("tcp", "127.0.0.1:19201")
	partLn := vnet.MustListen("tcp", "127.0.0.1:19202")
	activeLn := vnet.MustListen("tcp", "127.0.0.1:19203")

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		sc, err := activeLn.Accept()
		if err == nil {
			srvConnCh <- sc
		}
	}()
	cliConn, err := vnet.Dial("tcp", activeLn.Addr().String())
	if err != nil {
		t.Fatalf("Dial activeLn: %v", err)
	}
	srvConn := <-srvConnCh
	if _, err := cliConn.Write([]byte("inbound-10")); err != nil {
		t.Fatalf("cliConn.Write: %v", err)
	}

	vnet.Isolate(partLn.Addr(), true)
	vnet.Isolate(activeLn.Addr(), true)

	ops := []func() error{
		func() error {
			var buf [32]byte
			_, _, err := udpB.ReadFrom(buf[:])
			return err
		},
		func() error {
			_, err := acceptLn.Accept()
			return err
		},
		func() error {
			_, err := vnet.DialContext(context.Background(), "tcp", unacceptedLn.Addr().String())
			return err
		},
		func() error {
			_, err := vnet.DialContext(context.Background(), "tcp", partLn.Addr().String())
			return err
		},
		func() error {
			var buf [32]byte
			_, err := srvConn.Read(buf[:])
			return err
		},
		func() error {
			_, err := srvConn.Write([]byte("outbound-1h-delay"))
			return err
		},
		func() error {
			var buf [32]byte
			_, err := cliConn.Read(buf[:])
			return err
		},
		func() error {
			var payload [64]byte
			_, err := cliConn.Write(payload[:])
			return err
		},
	}

	started := make(chan struct{}, len(ops))
	errs := make(chan error, len(ops))
	var wg sync.WaitGroup
	for _, op := range ops {
		wg.Go(func() {
			started <- struct{}{}
			errs <- op()
		})
	}

	for range len(ops) {
		<-started
	}
	for range 16 {
		runtime.Gosched()
	}

	if err := vnet.Close(); err != nil {
		t.Fatalf("vnet.Close: %v", err)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("blocked operation returned nil error after Net.Close")
		}
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}
