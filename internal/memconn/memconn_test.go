package memconn

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestNewPairWithAddrsNilPanics(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 10001}
	for _, tc := range []struct {
		name     string
		srv, cli *net.UDPAddr
	}{
		{"nil srv", nil, addr},
		{"nil cli", addr, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("expected panic")
				}
			}()
			NewPairWithAddrs(tc.srv, tc.cli)
		})
	}
}

func TestBackpressureAndRingWrapFIFO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, cli := NewPair(20001, 20002)
		defer srv.Close()
		defer cli.Close()

		encodeSeq := func(seq uint32) []byte {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], seq)
			return b[:]
		}

		// Fill queue to capacity, then drain half so head moves past 0, then refill
		// to capacity so writes wrap around the ring buffer.
		for i := range uint32(queueCap) {
			if _, err := cli.Write(encodeSeq(i)); err != nil {
				t.Fatalf("write %d: %v", i, err)
			}
		}
		buf := make([]byte, 4)
		for i := range uint32(queueCap / 2) {
			if _, err := srv.Read(buf); err != nil {
				t.Fatalf("read %d: %v", i, err)
			}
			if got := binary.BigEndian.Uint32(buf); got != i {
				t.Fatalf("read %d = %d, want %d", i, got, i)
			}
		}
		for i := uint32(queueCap); i < uint32(queueCap+queueCap/2); i++ {
			if _, err := cli.Write(encodeSeq(i)); err != nil {
				t.Fatalf("wrap write %d: %v", i, err)
			}
		}

		// Next write must block because the wrapped queue is full (queueCap items).
		nextSeq := uint32(queueCap + queueCap/2)
		writeDone := make(chan error, 1)
		go func() {
			_, err := cli.Write(encodeSeq(nextSeq))
			writeDone <- err
		}()
		synctest.Wait()
		select {
		case err := <-writeDone:
			t.Fatalf("write returned while queue full: %v", err)
		default:
		}

		// Reading one item must unblock the waiting writer and preserve FIFO order.
		if _, err := srv.Read(buf); err != nil {
			t.Fatalf("unblock read: %v", err)
		}
		if got := binary.BigEndian.Uint32(buf); got != uint32(queueCap/2) {
			t.Fatalf("unblock read = %d, want %d", got, queueCap/2)
		}
		if err := <-writeDone; err != nil {
			t.Fatalf("unblocked write: %v", err)
		}

		for want := uint32(queueCap/2) + 1; want <= nextSeq; want++ {
			if _, err := srv.Read(buf); err != nil {
				t.Fatalf("drain read %d: %v", want, err)
			}
			if got := binary.BigEndian.Uint32(buf); got != want {
				t.Fatalf("drain read = %d, want %d", got, want)
			}
		}
	})
}

func TestCloseWakesBlockedReaderAndWriter(t *testing.T) {
	t.Run("peer close wakes full-queue writer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := NewPair(20003, 20004)
			defer cli.Close()

			for range queueCap {
				if _, err := cli.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
			}

			type writeRes struct {
				n   int
				err error
			}
			resCh := make(chan writeRes, 1)
			go func() {
				n, err := cli.Write([]byte("drop-me"))
				resCh <- writeRes{n, err}
			}()
			synctest.Wait()

			srv.Close()
			res := <-resCh
			if res.err != nil || res.n != len("drop-me") {
				t.Fatalf("blocked write on peer close = (%d, %v), want (%d, nil)", res.n, res.err, len("drop-me"))
			}

			// Subsequent write to already-closed peer also drops silently.
			if n, err := cli.Write([]byte("after")); err != nil || n != len("after") {
				t.Fatalf("write after peer close = (%d, %v), want (%d, nil)", n, err, len("after"))
			}
		})
	})

	t.Run("self close wakes blocked reader and writer with ErrClosed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := NewPair(20005, 20006)
			defer cli.Close()

			readErr := make(chan error, 1)
			go func() {
				_, _, err := srv.ReadFrom(make([]byte, 16))
				readErr <- err
			}()
			synctest.Wait()

			srv.Close()
			if err := <-readErr; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("blocked read after self close = %v, want net.ErrClosed", err)
			}
			if _, err := srv.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after self close = %v, want net.ErrClosed", err)
			}
		})

		synctest.Test(t, func(t *testing.T) {
			srv, cli := NewPair(20007, 20008)
			defer srv.Close()

			for range queueCap {
				if _, err := cli.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			writeErr := make(chan error, 1)
			go func() {
				_, err := cli.Write([]byte("blocked"))
				writeErr <- err
			}()
			synctest.Wait()

			cli.Close()
			if err := <-writeErr; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("blocked write after self close = %v, want net.ErrClosed", err)
			}
		})
	})
}

func TestDeadlinesAndClear(t *testing.T) {
	t.Run("write deadline expires while blocked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := NewPair(20009, 20010)
			defer srv.Close()
			defer cli.Close()

			for range queueCap {
				if _, err := cli.Write([]byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			if err := cli.SetWriteDeadline(start.Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			_, err := cli.Write([]byte("timeout"))
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("blocked write err = %v, want os.ErrDeadlineExceeded", err)
			}
			if got := time.Since(start); got != 2*time.Second {
				t.Fatalf("elapsed = %v, want 2s", got)
			}
		})
	})

	t.Run("SetDeadline zero clears active deadline during wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := NewPair(20011, 20012)
			defer srv.Close()
			defer cli.Close()

			if err := srv.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			readCh := make(chan string, 1)
			errCh := make(chan error, 1)
			go func() {
				buf := make([]byte, 32)
				n, err := srv.Read(buf)
				if err != nil {
					errCh <- err
					return
				}
				readCh <- string(buf[:n])
			}()
			synctest.Wait()

			// Clear deadline before it fires, advance past the original deadline, then deliver.
			if err := srv.SetDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Second)
			if _, err := cli.Write([]byte("still-alive")); err != nil {
				t.Fatal(err)
			}

			select {
			case err := <-errCh:
				t.Fatalf("read failed after clearing deadline: %v", err)
			case got := <-readCh:
				if got != "still-alive" {
					t.Fatalf("read = %q, want %q", got, "still-alive")
				}
			}
		})
	})

	t.Run("past deadline beats queued data", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv, cli := NewPair(20013, 20014)
			defer srv.Close()
			defer cli.Close()

			if _, err := cli.Write([]byte("queued")); err != nil {
				t.Fatal(err)
			}
			if err := srv.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := srv.Read(make([]byte, 16)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("read with past deadline = %v, want os.ErrDeadlineExceeded", err)
			}
		})
	})
}

func TestShortReadTruncationAndZoneCopy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvAddr := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 20015, Zone: "en0"}
		cliAddr := &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 20016, Zone: "en1"}
		srv, cli := NewPairWithAddrs(srvAddr, cliAddr)
		defer srv.Close()
		defer cli.Close()

		if _, err := cli.Write([]byte("abcdefgh")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 3)
		n, from, err := srv.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if n != 3 || !bytes.Equal(buf, []byte("abc")) {
			t.Fatalf("ReadFrom = (%d, %q), want (3, %q)", n, buf, "abc")
		}
		udpFrom, ok := from.(*net.UDPAddr)
		if !ok || udpFrom.Zone != "en1" || udpFrom.Port != 20016 || !udpFrom.IP.Equal(cliAddr.IP) {
			t.Fatalf("from = %#v, want %#v", from, cliAddr)
		}
	})
}
