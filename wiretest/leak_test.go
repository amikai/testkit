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
