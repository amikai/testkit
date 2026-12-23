package modbustest

import (
	"bytes"
	"context"
	"crypto/tls"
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

func TestAbruptDisconnectAndCloseInterruptsDelayedRequestsNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	// 1. Abrupt TLS handshake failures (immediate close, plaintext bytes, and
	// missing client cert against mTLS server) leak zero goroutines.
	tlsLn := wiretest.NewPipeListener()
	tlsSrv := NewUnstartedServer()
	tlsSrv.t = t
	tlsSrv.Listener = tlsLn
	tlsSrv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	tlsSrv.Start()

	for i := range 4 {
		rawConn, err := tlsLn.DialContext(t.Context(), "tcp", tlsSrv.Addr)
		if err != nil {
			t.Fatalf("tlsLn.DialContext %d: %v", i, err)
		}
		switch i {
		case 1:
			_, _ = rawConn.Write([]byte("not-a-tls-handshake"))
			_ = rawConn.Close()
		case 2:
			noCertCfg := tlsSrv.ClientTLSConfig()
			noCertCfg.Certificates = nil
			tc := tls.Client(rawConn, noCertCfg)
			_ = tc.Handshake()
			_ = tc.Close()
		default:
			_ = rawConn.Close()
		}
	}
	tlsSrv.Close()

	// 2. Plain TCP server with partial MBAP headers, mid-PDU TCP RST, blocked
	// WaitForRequest callers, and 30-minute delayed responses interrupted by Close().
	tcpLn := wiretest.NewPipeListener()
	srv := NewUnstartedServer()
	srv.t = t
	srv.Listener = tcpLn
	srv.SetHoldingRegisters(0, 42)
	srv.SetDelay(30 * time.Minute)

	entered := make(chan struct{}, 6)
	srv.SetOnRequest(func(ex *Exchange) {
		if ex.Request.Header.TransactionID >= 500 {
			ex.ProcessingDelay = 30 * time.Minute
			entered <- struct{}{}
		}
	})
	srv.Start()

	claimed := MBAPHeader{TransactionID: 1, ProtocolID: 0, Length: 40, UnitID: 1}.Encode()
	for i, payload := range [][]byte{
		nil,
		{0x00, 0x01, 0x00},
		claimed[:6],
		append(claimed[:], 0x03, 0x00),
	} {
		c, err := tcpLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("partial dial %d: %v", i, err)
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

	var openConns []io.Closer
	for i := range 6 {
		c, err := tcpLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("delayed dial %d: %v", i, err)
		}
		reqWire, err := EncodeFrame(Frame{
			Header:   MBAPHeader{TransactionID: uint16(500 + i), UnitID: 1},
			Function: FuncReadHoldingRegisters,
			Data:     []byte{0x00, 0x00, 0x00, 0x01},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(reqWire); err != nil {
			t.Fatalf("delayed Write %d: %v", i, err)
		}
		openConns = append(openConns, c)
	}

	for range 6 {
		<-entered
	}

	var waiterWG sync.WaitGroup
	waiterReady := make(chan struct{}, 2)
	for range 2 {
		waiterWG.Add(1)
		go func() {
			defer waiterWG.Done()
			waiterReady <- struct{}{}
			_, werr := srv.WaitForRequest(context.Background(), func(RecordedRequest) bool { return false })
			if werr == nil {
				t.Errorf("WaitForRequest unexpectedly succeeded on Close")
			}
		}()
	}
	for range 2 {
		<-waiterReady
	}

	srv.Close()
	waiterWG.Wait()
	for _, c := range openConns {
		_ = c.Close()
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestModbusAllocationBombsBounded(t *testing.T) {
	const runs = 50

	for _, tc := range []struct {
		name   string
		length uint16
		maxPDU int
	}{
		{name: "length_65535_default_cap", length: 65535, maxPDU: MaxPDULength},
		{name: "length_65535_raised_cap", length: 65535, maxPDU: 65534},
	} {
		hdr := MBAPHeader{
			TransactionID: 0x1234,
			ProtocolID:    ProtocolIDModbus,
			Length:        tc.length,
			UnitID:        1,
		}
		wire := hdr.Encode()
		if _, _, err := ReadFrame(bytes.NewReader(wire[:]), tc.maxPDU); err == nil {
			t.Fatalf("%s: ReadFrame unexpectedly succeeded", tc.name)
		}
		if tc.maxPDU == MaxPDULength {
			if _, _, err := ReadFrame(bytes.NewReader(wire[:]), tc.maxPDU); !errors.Is(err, ErrFrameTooLarge) {
				t.Fatalf("%s: err = %v, want ErrFrameTooLarge", tc.name, err)
			}
		} else {
			if _, _, err := ReadFrame(bytes.NewReader(wire[:]), tc.maxPDU); !errors.Is(err, ErrTruncatedFrame) {
				t.Fatalf("%s: err = %v, want ErrTruncatedFrame", tc.name, err)
			}
		}

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range runs {
			_, _, _ = ReadFrame(bytes.NewReader(wire[:]), tc.maxPDU)
		}
		runtime.ReadMemStats(&after)

		bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
		if bytesPerOp > 8192 {
			t.Fatalf("%s: ReadFrame allocated %d bytes/op, want <= 8192", tc.name, bytesPerOp)
		}
	}
}
