package wire_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/dtls/v3"

	"github.com/amikai/testkit/wiretest"
)

func dtlsPSKOptions() []dtls.Option {
	return []dtls.Option{
		dtls.WithPSK(func([]byte) ([]byte, error) {
			return []byte{0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89}, nil
		}),
		dtls.WithPSKIdentityHint([]byte("testkit-wiretest")),
		dtls.WithCipherSuites(dtls.TLS_PSK_WITH_AES_128_GCM_SHA256),
		dtls.WithFlightInterval(100 * time.Millisecond),
		dtls.WithReplayProtectionWindow(64),
	}
}

func handshakeDTLSPair(
	t *testing.T,
	ctx context.Context,
	srvPC, cliPC *wiretest.PacketEndpoint,
) (srvConn, cliConn *dtls.Conn) {
	t.Helper()

	baseOpts := dtlsPSKOptions()
	srvOpts := make([]dtls.ServerOption, len(baseOpts))
	cliOpts := make([]dtls.ClientOption, len(baseOpts))
	for i, opt := range baseOpts {
		srvOpts[i] = opt
		cliOpts[i] = opt
	}

	var err error
	srvConn, err = dtls.ServerWithOptions(srvPC, cliPC.LocalAddr(), srvOpts...)
	if err != nil {
		t.Fatalf("dtls.ServerWithOptions: %v", err)
	}
	cliConn, err = dtls.ClientWithOptions(cliPC, srvPC.LocalAddr(), cliOpts...)
	if err != nil {
		_ = srvConn.Close()
		t.Fatalf("dtls.ClientWithOptions: %v", err)
	}

	srvErr := make(chan error, 1)
	cliErr := make(chan error, 1)
	go func() { srvErr <- srvConn.HandshakeContext(ctx) }()
	go func() { cliErr <- cliConn.HandshakeContext(ctx) }()

	if err := <-srvErr; err != nil {
		_ = cliConn.Close()
		_ = srvConn.Close()
		t.Fatalf("server DTLS handshake: %v", err)
	}
	if err := <-cliErr; err != nil {
		_ = cliConn.Close()
		_ = srvConn.Close()
		t.Fatalf("client DTLS handshake: %v", err)
	}
	return srvConn, cliConn
}

func TestDTLSOverWiretestNetReorderingAndLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(20260701)
		defer vnet.Close()
		vnet.SetPacketConfig(wiretest.PacketConfig{
			MinDelay: 10 * time.Millisecond,
			MaxDelay: 60 * time.Millisecond,
			DropRate: 0.25,
			DupRate:  0.15,
		})

		srvPC := vnet.MustListenPacket("udp", "10.1.0.1:4433")
		defer srvPC.Close()
		cliPC := vnet.MustListenPacket("udp", "10.1.0.2:50000")
		defer cliPC.Close()

		hsCtx, hsCancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer hsCancel()
		srvConn, cliConn := handshakeDTLSPair(t, hsCtx, srvPC, cliPC)
		defer srvConn.Close()
		defer cliConn.Close()

		echoDone := make(chan struct{})
		go func() {
			defer close(echoDone)
			buf := make([]byte, 2048)
			for {
				n, err := srvConn.Read(buf)
				if err != nil {
					return
				}
				if _, err := srvConn.Write(buf[:n]); err != nil {
					return
				}
			}
		}()

		const total = 24
		msgs := make([]string, total)
		pending := make(map[string]bool, total)
		for i := range total {
			msgs[i] = fmt.Sprintf("dtls-wiretest-msg-%02d", i)
			pending[msgs[i]] = true
		}

		got := make([]byte, 2048)
		for attempt := 0; attempt < 20 && len(pending) > 0; attempt++ {
			for _, msg := range msgs {
				if !pending[msg] {
					continue
				}
				if _, err := cliConn.Write([]byte(msg)); err != nil {
					t.Fatalf("attempt %d Write(%q): %v", attempt, msg, err)
				}
			}
			deadline := time.Now().Add(250 * time.Millisecond)
			for len(pending) > 0 {
				_ = cliConn.SetReadDeadline(deadline)
				n, err := cliConn.Read(got)
				if err != nil {
					var ne interface{ Timeout() bool }
					if errors.As(err, &ne) && ne.Timeout() {
						break
					}
					t.Fatalf("attempt %d Read: %v", attempt, err)
				}
				delete(pending, string(got[:n]))
			}
		}
		if len(pending) > 0 {
			t.Fatalf("unacknowledged DTLS messages after retries: %v", pending)
		}

		_ = cliConn.Close()
		_ = srvConn.Close()
		<-echoDone

		stats := vnet.PacketStats()
		if stats.Dropped == 0 {
			t.Fatalf("expected packet drops under DropRate=0.25, stats=%+v", stats)
		}
		if stats.Reordered == 0 {
			t.Fatalf("expected packet reordering under jittered delay, stats=%+v", stats)
		}
		if stats.Duplicated == 0 {
			t.Fatalf("expected packet duplication under DupRate=0.15, stats=%+v", stats)
		}
	})
}

func TestDTLSOverWiretestNetCorruptionAndTruncation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(20260702)
		defer vnet.Close()
		vnet.SetPacketConfig(wiretest.PacketConfig{
			MinDelay: 5 * time.Millisecond,
			MaxDelay: 15 * time.Millisecond,
		})

		srvPC := vnet.MustListenPacket("udp", "10.2.0.1:4433")
		defer srvPC.Close()
		cliPC := vnet.MustListenPacket("udp", "10.2.0.2:50001")
		defer cliPC.Close()

		hsCtx, hsCancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer hsCancel()
		srvConn, cliConn := handshakeDTLSPair(t, hsCtx, srvPC, cliPC)
		defer srvConn.Close()
		defer cliConn.Close()

		vnet.SetLinkPacketConfig(cliPC.LocalAddr(), srvPC.LocalAddr(), wiretest.PacketConfig{
			MinDelay:     5 * time.Millisecond,
			MaxDelay:     15 * time.Millisecond,
			CorruptRate:  0.25,
			TruncateRate: 0.25,
			MaxTruncate:  16,
		})

		received := make(chan []byte, 64)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			buf := make([]byte, 2048)
			for {
				n, err := srvConn.Read(buf)
				if err != nil {
					return
				}
				received <- bytes.Clone(buf[:n])
			}
		}()

		const total = 32
		valid := make(map[uint32][]byte, total)
		for seq := range uint32(total) {
			msg := make([]byte, 4+32)
			binary.BigEndian.PutUint32(msg[:4], seq)
			for j := 4; j < len(msg); j++ {
				msg[j] = byte((int(seq)*31 + j*7) & 0xff)
			}
			valid[seq] = msg
			if _, err := cliConn.Write(msg); err != nil {
				t.Fatalf("Write(seq=%d): %v", seq, err)
			}
		}

		time.Sleep(20 * time.Millisecond)
		synctest.Wait()

		vnet.ClearLinkPacketConfig(cliPC.LocalAddr(), srvPC.LocalAddr())
		sentinel := []byte("sentinel-after-corruption")
		if _, err := cliConn.Write(sentinel); err != nil {
			t.Fatalf("Write(sentinel): %v", err)
		}

		deadline := time.After(5 * time.Second)
		gotClean := 0
		sawSentinel := false
		for !sawSentinel {
			select {
			case msg := <-received:
				if bytes.Equal(msg, sentinel) {
					sawSentinel = true
					continue
				}
				if len(msg) < 4 {
					t.Fatalf("corrupted short DTLS payload leaked to application: %x", msg)
				}
				seq := binary.BigEndian.Uint32(msg[:4])
				want, ok := valid[seq]
				if !ok || !bytes.Equal(msg, want) {
					t.Fatalf("corrupted DTLS payload leaked for seq=%d: got=%x want=%x", seq, msg, want)
				}
				gotClean++
			case <-deadline:
				t.Fatal("timed out waiting for DTLS sentinel after clearing faults")
			}
		}

		_ = cliConn.Close()
		_ = srvConn.Close()
		<-readDone

		if gotClean == 0 {
			t.Fatal("expected at least one intact datagram during corruption window")
		}
		stats := vnet.PacketStats()
		if stats.Corrupted == 0 || stats.Truncated == 0 {
			t.Fatalf("expected both corrupted and truncated datagrams, stats=%+v", stats)
		}
	})
}

func TestDTLSOverWiretestNetHoldReleaseMicroburst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(20260703)
		defer vnet.Close()
		vnet.SetPacketConfig(wiretest.PacketConfig{
			MinDelay: 5 * time.Millisecond,
			MaxDelay: 15 * time.Millisecond,
		})

		srvPC := vnet.MustListenPacket("udp", "10.3.0.1:4433")
		defer srvPC.Close()
		cliPC := vnet.MustListenPacket("udp", "10.3.0.2:50002")
		defer cliPC.Close()

		hsCtx, hsCancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer hsCancel()
		srvConn, cliConn := handshakeDTLSPair(t, hsCtx, srvPC, cliPC)
		defer srvConn.Close()
		defer cliConn.Close()

		received := make(chan string, 16)
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			buf := make([]byte, 2048)
			for {
				n, err := srvConn.Read(buf)
				if err != nil {
					return
				}
				received <- string(buf[:n])
			}
		}()

		vnet.Hold(cliPC.LocalAddr(), srvPC.LocalAddr())

		const burst = 8
		want := make(map[string]bool, burst)
		for i := range burst {
			msg := fmt.Sprintf("burst-dtls-%02d", i)
			want[msg] = true
			if _, err := cliConn.Write([]byte(msg)); err != nil {
				t.Fatalf("Write(%q): %v", msg, err)
			}
		}
		time.Sleep(50 * time.Millisecond)
		synctest.Wait()

		if held := vnet.HeldPackets(); held != burst {
			t.Fatalf("HeldPackets() = %d, want %d", held, burst)
		}
		if len(received) != 0 {
			t.Fatalf("server received %d datagrams while link was held", len(received))
		}

		if released := vnet.Release(cliPC.LocalAddr(), srvPC.LocalAddr()); released != burst {
			t.Fatalf("Release() = %d, want %d", released, burst)
		}
		if held := vnet.HeldPackets(); held != 0 {
			t.Fatalf("HeldPackets() after Release = %d, want 0", held)
		}

		deadline := time.After(5 * time.Second)
		for len(want) > 0 {
			select {
			case got := <-received:
				if !want[got] {
					t.Fatalf("unexpected or duplicate DTLS datagram: %q", got)
				}
				delete(want, got)
			case <-deadline:
				t.Fatalf("timed out waiting for released DTLS burst; remaining=%v", want)
			}
		}

		_ = cliConn.Close()
		_ = srvConn.Close()
		<-readDone
	})
}
