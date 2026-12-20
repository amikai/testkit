package dnstest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestAbruptDisconnectAndCloseInterruptsDelayedQueriesNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	// 1. Abrupt TLS handshake failure over PipeListener leaves zero leaked goroutines.
	tlsLn := wiretest.NewPipeListener()
	tlsSrv := NewUnstartedServer()
	tlsSrv.t = t
	tlsSrv.Listener = tlsLn
	tlsSrv.TLS = &tls.Config{}
	tlsSrv.Start()

	for i := range 3 {
		rawConn, dialErr := tlsLn.DialContext(t.Context(), "tcp", tlsSrv.Addr)
		if dialErr != nil {
			t.Fatalf("tlsLn.DialContext %d: %v", i, dialErr)
		}
		if i == 1 {
			_, _ = rawConn.Write([]byte("not-a-tls-client-hello"))
		}
		_ = rawConn.Close()
	}
	tlsSrv.Close()

	// 2. Dual UDP + TCP server with partial frames, abrupt resets, blocked WaitForQuery,
	// and in-flight 1-hour delayed UDP and TCP queries interrupted by Close().
	srvUDP, cliUDP := wiretest.NewPacketPair(53010, 53011)
	tcpLn := wiretest.NewPipeListener()

	srv := NewUnstartedServer()
	srv.t = t
	srv.PacketConn = srvUDP
	srv.Listener = tcpLn
	srv.AddRecord(RecordA("leak.example.com", "192.0.2.50", 60))

	entered := make(chan struct{}, 8)
	srv.SetOnQuery(func(ex *Exchange) {
		ex.Delay = time.Hour
		entered <- struct{}{}
	})
	srv.Start()

	for i, payload := range [][]byte{
		nil,
		{0x00},
		{0x00, 0x00},
		{0x00, 0x40, 0x12, 0x34, 0x00},
	} {
		c, dialErr := tcpLn.DialContext(t.Context(), "tcp", srv.Addr)
		if dialErr != nil {
			t.Fatalf("partial dial %d: %v", i, dialErr)
		}
		if len(payload) > 0 {
			_, _ = c.Write(payload)
		}
		if i == 3 {
			if rc, ok := c.(interface{ Reset() error }); ok {
				_ = rc.Reset()
				continue
			}
		}
		_ = c.Close()
	}

	qWire, err := MarshalMessage(Message{
		Header:    Header{ID: 0x77, Opcode: OpcodeQuery},
		Questions: []Question{{Name: "leak.example.com.", Type: TypeA, Class: ClassIN}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for range 4 {
		if _, err := cliUDP.WriteTo(qWire, srvUDP.LocalAddr()); err != nil {
			t.Fatalf("cliUDP.WriteTo: %v", err)
		}
	}

	var openConns []io.Closer
	for range 4 {
		c, dialErr := tcpLn.DialContext(t.Context(), "tcp", srv.Addr)
		if dialErr != nil {
			t.Fatalf("tcpLn.DialContext: %v", dialErr)
		}
		if err := writeTCPFrame(c, qWire); err != nil {
			t.Fatalf("writeTCPFrame: %v", err)
		}
		openConns = append(openConns, c)
	}

	for range 8 {
		<-entered
	}

	var waiterWG sync.WaitGroup
	waiterReady := make(chan struct{}, 2)
	for range 2 {
		waiterWG.Add(1)
		go func() {
			defer waiterWG.Done()
			waiterReady <- struct{}{}
			_, werr := srv.WaitForQuery(context.Background(), func(RecordedQuery) bool { return false })
			if werr == nil {
				t.Errorf("WaitForQuery unexpectedly succeeded on Close")
			}
		}()
	}
	for range 2 {
		<-waiterReady
	}

	srv.Close()
	waiterWG.Wait()
	_ = cliUDP.Close()
	for _, c := range openConns {
		_ = c.Close()
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestDNSAllocationBombsBounded(t *testing.T) {
	const runs = 50

	t.Run("tcp_oversized_length_header_65535_eof", func(t *testing.T) {
		payload := []byte{0xFF, 0xFF}
		if _, err := readTCPFrame(bytes.NewReader(payload)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("readTCPFrame err = %v, want io.ErrUnexpectedEOF", err)
		}

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			if _, err := readTCPFrame(bytes.NewReader(payload)); err == nil {
				t.Fatal("readTCPFrame unexpectedly succeeded")
			}
		}
		runtime.ReadMemStats(&after)

		bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
		if bytesPerOp > 8192 {
			t.Fatalf("readTCPFrame 65535-byte header allocated %d bytes/op, want <= 8192", bytesPerOp)
		}
	})

	t.Run("wire_header_section_and_rdlen_bombs", func(t *testing.T) {
		qdBomb := make([]byte, dnsHeaderSize)
		binary.BigEndian.PutUint16(qdBomb[4:6], 0xFFFF)

		anBomb := make([]byte, dnsHeaderSize)
		binary.BigEndian.PutUint16(anBomb[6:8], 0xFFFF)

		nsBomb := make([]byte, dnsHeaderSize)
		binary.BigEndian.PutUint16(nsBomb[8:10], 0xFFFF)

		arBomb := make([]byte, dnsHeaderSize)
		binary.BigEndian.PutUint16(arBomb[10:12], 0xFFFF)

		rdLenBomb := make([]byte, dnsHeaderSize+11)
		binary.BigEndian.PutUint16(rdLenBomb[6:8], 1)
		rdLenBomb[12] = 0 // root "."
		binary.BigEndian.PutUint16(rdLenBomb[13:15], uint16(TypeTXT))
		binary.BigEndian.PutUint16(rdLenBomb[15:17], uint16(ClassIN))
		binary.BigEndian.PutUint16(rdLenBomb[21:23], 0xFFFF) // RDLENGTH = 65535

		bombs := []struct {
			name string
			wire []byte
		}{
			{name: "qdcount_65535", wire: qdBomb},
			{name: "ancount_65535", wire: anBomb},
			{name: "nscount_65535", wire: nsBomb},
			{name: "arcount_65535", wire: arBomb},
			{name: "rdlength_65535", wire: rdLenBomb},
		}

		for _, tc := range bombs {
			if _, err := ParseMessage(tc.wire); !errors.Is(err, ErrTruncatedPacket) {
				t.Fatalf("%s: ParseMessage err = %v, want ErrTruncatedPacket", tc.name, err)
			}

			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range runs {
				if _, err := ParseMessage(tc.wire); err == nil {
					t.Fatalf("%s: ParseMessage unexpectedly succeeded", tc.name)
				}
			}
			runtime.ReadMemStats(&after)

			bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
			if bytesPerOp > 4096 {
				t.Fatalf("%s: bytesPerOp = %d, want <= 4096", tc.name, bytesPerOp)
			}
		}
	})
}
