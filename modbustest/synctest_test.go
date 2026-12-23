package modbustest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestSynctestServerDelayTimeoutAndZeroVirtualClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		defer pipeLn.Close()

		srv := NewUnstartedServer()
		srv.Listener = pipeLn
		srv.SetHoldingRegisters(0, 0x4242)
		srv.SetDelay(4 * time.Second)
		srv.SetOnRequest(func(ex *Exchange) {
			if ex.Request.Header.TransactionID == 1 {
				ex.ProcessingDelay = 3 * time.Second
			} else {
				ex.ProcessingDelay = time.Hour
			}
		})
		srv.Start()
		defer srv.Close()

		conn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		// 1. Virtual clock latency = SetDelay (4s) + ProcessingDelay (3s) = 7s exact.
		start := time.Now()
		resp := exchangeModbusFrame(t, conn, 1, 1, FuncReadHoldingRegisters, u16Pair(0, 1))
		if d := time.Since(start); d != 7*time.Second {
			t.Fatalf("virtual latency = %v, want 7s", d)
		}
		if regs, _ := UnpackRegisters(resp.Data[1:]); regs[0] != 0x4242 {
			t.Fatalf("unexpected registers: %v", regs)
		}

		// 2. WaitForRequest timeout advances exact virtual deadline.
		waitStart := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		if _, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool { return r.Seq == 999 }); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WaitForRequest err = %v, want context.DeadlineExceeded", err)
		}
		if d := time.Since(waitStart); d != 12*time.Second {
			t.Fatalf("WaitForRequest timeout elapsed = %v, want 12s", d)
		}

		// 3. Second request sleeps 1h; Close() cancels it in 0 virtual time.
		w2, _ := EncodeFrame(Frame{
			Header:   MBAPHeader{TransactionID: 2, UnitID: 1},
			Function: FuncReadHoldingRegisters,
			Data:     u16Pair(0, 1),
		})
		if _, err := conn.Write(w2); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		closeStart := time.Now()
		srv.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("Server.Close waited %v virtual time, want 0", d)
		}
	})
}

type pcgRandReader struct {
	mu  sync.Mutex
	rng *rand.Rand
}

func (r *pcgRandReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := 0; i < len(p); i += 8 {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], r.rng.Uint64())
		copy(p[i:], b[:])
	}
	return len(p), nil
}

func deterministicEd25519LoopbackCert() (tls.Certificate, *x509.CertPool) {
	var seed [ed25519.SeedSize]byte
	binary.LittleEndian.PutUint64(seed[0:8], 0x4D4F44425553544C)
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(bytes.NewReader(make([]byte, 64)), tmpl, tmpl, pub, priv)
	if err != nil {
		panic(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, pool
}

type modbusDSTResult struct {
	trace    []string
	reqCount int
	netStats wiretest.StreamStats
}

func runModbusNetChaos(t *testing.T, seed uint64, steps int) modbusDSTResult {
	t.Helper()
	var out modbusDSTResult
	cert, pool := deterministicEd25519LoopbackCert()

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		vnet := wiretest.NewNet(seed)
		defer vnet.Close()
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          4 * time.Millisecond,
			MaxJitter:         2 * time.Millisecond,
			MinSegment:        1,
			MaxSegment:        40,
			DisconnectRate:    0.38,
			MinDisconnectByte: 3,
			MaxDisconnectByte: 240,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		})

		tcpLn := vnet.MustListen("tcp", "127.0.0.1:5020")
		tcpSrv := NewUnstartedServer()
		tcpSrv.Listener = tcpLn

		tlsLn := vnet.MustListen("tcp", "127.0.0.1:8020")
		tlsSrvRng := rand.New(rand.NewPCG(seed, 0x0802))
		tlsSrv := NewUnstartedServer()
		tlsSrv.Listener = tlsLn
		tlsSrv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519},
			Rand:                   &pcgRandReader{rng: tlsSrvRng},
		}

		tcpSrv.Start()
		tlsSrv.Start()

		type dstClient struct {
			id     int
			useTLS bool
			unitID uint8
			rng    *rand.Rand
			conn   net.Conn
			txID   uint16
			gen    uint64
		}

		clients := make([]*dstClient, 4)
		for i := range clients {
			clients[i] = &dstClient{
				id:     i,
				useTLS: i%2 == 1,
				unitID: uint8(1 + i%2),
				rng:    rand.New(rand.NewPCG(seed, uint64(0x502+i))),
				txID:   uint16((i + 1) * 1000),
			}
		}

		resetConn := func(c *dstClient) {
			if c.conn != nil {
				_ = c.conn.Close()
				c.conn = nil
			}
		}

		ensureConn := func(c *dstClient) (net.Conn, bool) {
			if c.conn != nil {
				return c.conn, true
			}
			if !c.useTLS {
				raw, err := vnet.DialContext(context.Background(), "tcp", tcpSrv.Addr)
				if err != nil {
					return nil, false
				}
				c.conn = raw
				return raw, true
			}
			raw, err := vnet.DialContext(context.Background(), "tcp", tlsSrv.Addr)
			if err != nil {
				return nil, false
			}
			_ = raw.SetDeadline(time.Now().Add(250 * time.Millisecond))
			tc := tls.Client(raw, &tls.Config{
				RootCAs:          pool,
				ServerName:       "localhost",
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
				Rand:             &pcgRandReader{rng: c.rng},
			})
			if err := tc.Handshake(); err != nil {
				_ = raw.Close()
				return nil, false
			}
			_ = raw.SetDeadline(time.Time{})
			c.conn = tc
			return tc, true
		}

		doExchange := func(c *dstClient, fn FunctionCode, data []byte) (Frame, bool) {
			conn, ok := ensureConn(c)
			if !ok {
				out.trace = append(out.trace, fmt.Sprintf("t=%d|c=%d|dial-fail", time.Since(epoch).Milliseconds(), c.id))
				return Frame{}, false
			}
			c.txID++
			tx := c.txID
			wire, err := EncodeFrame(Frame{
				Header:   MBAPHeader{TransactionID: tx, UnitID: c.unitID},
				Function: fn,
				Data:     data,
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := conn.Write(wire); err != nil {
				resetConn(c)
				return Frame{}, false
			}
			resp, _, err := ReadFrame(conn, MaxPDULength)
			_ = conn.SetDeadline(time.Time{})
			if err != nil {
				resetConn(c)
				return Frame{}, false
			}
			if resp.Header.TransactionID != tx || resp.Header.UnitID != c.unitID {
				t.Fatalf("TransactionID/UnitID desync on client %d: got %+v, want tx=%d unit=%d",
					c.id, resp.Header, tx, c.unitID)
			}
			return resp, true
		}

		// Each client owns an 8-register slot [base..base+7] storing two mirrored
		// 64-bit generation values: [gen, ^gen]. A torn multi-register write would
		// break a ^ b == 0xFFFFFFFFFFFFFFFF!
		checkNoTornWrites := func() {
			for _, srv := range []*Server{tcpSrv, tlsSrv} {
				for cid := range 4 {
					base := uint16(cid * 8)
					regs := srv.HoldingRegisters(base, 8)
					v1 := DecodeUint64(BigEndian, [4]uint16{regs[0], regs[1], regs[2], regs[3]})
					v2 := DecodeUint64(BigEndian, [4]uint16{regs[4], regs[5], regs[6], regs[7]})
					if v1 != 0 && v1^v2 != ^uint64(0) {
						t.Fatalf("torn multi-register write detected for client %d: v1=%#x v2=%#x", cid, v1, v2)
					}
				}
			}
		}

		for range steps {
			for _, c := range clients {
				base := uint16(c.id * 8)
				c.gen++
				r1 := Uint64Registers(BigEndian, c.gen)
				r2 := Uint64Registers(BigEndian, ^c.gen)
				pair := []uint16{r1[0], r1[1], r1[2], r1[3], r2[0], r2[1], r2[2], r2[3]}

				if c.rng.IntN(2) == 0 {
					payload := append(u16Pair(base, 8), 16)
					payload = append(payload, PackRegisters(pair)...)
					if resp, ok := doExchange(c, FuncWriteMultipleRegisters, payload); ok {
						if resp.IsException() {
							t.Fatalf("unexpected FC 0x10 exception: %+v", resp)
						}
						out.trace = append(out.trace, fmt.Sprintf("t=%d|c=%d|w10|gen=%d", time.Since(epoch).Milliseconds(), c.id, c.gen))
					}
				} else {
					rw := make([]byte, 9+16)
					binary.BigEndian.PutUint16(rw[0:2], base)
					binary.BigEndian.PutUint16(rw[2:4], 8)
					binary.BigEndian.PutUint16(rw[4:6], base)
					binary.BigEndian.PutUint16(rw[6:8], 8)
					rw[8] = 16
					copy(rw[9:], PackRegisters(pair))
					if resp, ok := doExchange(c, FuncReadWriteMultipleRegisters, rw); ok {
						gotRegs, err := UnpackRegisters(resp.Data[1:])
						if err != nil || !slices.Equal(gotRegs, pair) {
							t.Fatalf("FC 0x17 read-after-write mismatch: got %#x want %#x", gotRegs, pair)
						}
						out.trace = append(out.trace, fmt.Sprintf("t=%d|c=%d|rw17|gen=%d", time.Since(epoch).Milliseconds(), c.id, c.gen))
					}
				}
			}
			time.Sleep(8 * time.Millisecond)
			synctest.Wait()
			checkNoTornWrites()
		}

		// Heal network and verify convergence across all 4 clients.
		for _, c := range clients {
			resetConn(c)
		}
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:   time.Millisecond,
			MaxDelay:   2 * time.Millisecond,
			MinSegment: 16,
			MaxSegment: 96,
			Direction:  wiretest.DirInbound,
		})
		time.Sleep(20 * time.Millisecond)
		synctest.Wait()

		for _, c := range clients {
			base := uint16(c.id * 8)
			finalGen := uint64(0x9000 + c.id)
			r1 := Uint64Registers(BigEndian, finalGen)
			r2 := Uint64Registers(BigEndian, ^finalGen)
			pair := []uint16{r1[0], r1[1], r1[2], r1[3], r2[0], r2[1], r2[2], r2[3]}
			payload := append(u16Pair(base, 8), 16)
			payload = append(payload, PackRegisters(pair)...)
			if resp, ok := doExchange(c, FuncWriteMultipleRegisters, payload); !ok || resp.IsException() {
				t.Fatalf("healed client %d write failed: ok=%v resp=%+v", c.id, ok, resp)
			}
			readResp, ok := doExchange(c, FuncReadHoldingRegisters, u16Pair(base, 8))
			if !ok || readResp.IsException() {
				t.Fatalf("healed client %d read failed: ok=%v resp=%+v", c.id, ok, readResp)
			}
			gotRegs, _ := UnpackRegisters(readResp.Data[1:])
			if !slices.Equal(gotRegs, pair) {
				t.Fatalf("healed client %d registers = %#x, want %#x", c.id, gotRegs, pair)
			}
			resetConn(c)
		}
		synctest.Wait()
		checkNoTornWrites()

		out.reqCount = tcpSrv.RequestCount() + tlsSrv.RequestCount()
		out.netStats = vnet.StreamStats()

		closeStart := time.Now()
		tcpSrv.Close()
		tlsSrv.Close()
		_ = vnet.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("Close waited %v virtual time, want 0", d)
		}
	})

	return out
}

func checkModbusNetChaosSeed(t *testing.T, seed uint64, steps int) {
	t.Helper()
	r1 := runModbusNetChaos(t, seed, steps)
	r2 := runModbusNetChaos(t, seed, steps)
	if r1.reqCount != r2.reqCount || r1.netStats != r2.netStats || !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d Modbus synctest chaos diverged:\nrun1=(%d, %+v, len=%d)\nrun2=(%d, %+v, len=%d)",
			seed, r1.reqCount, r1.netStats, len(r1.trace), r2.reqCount, r2.netStats, len(r2.trace))
	}
}

func TestSynctestModbusDeterministicNetChaos(t *testing.T) {
	t.Parallel()
	for _, seed := range []uint64{1, 42, 20261223, 0x5020802} {
		checkModbusNetChaosSeed(t, seed, 12)
	}
}

func FuzzSynctestModbusDeterministicNetChaos(f *testing.F) {
	f.Add(uint64(1), uint8(10))
	f.Add(uint64(20261223), uint8(14))
	f.Fuzz(func(t *testing.T, seed uint64, rawSteps uint8) {
		steps := 8 + int(rawSteps%8)
		checkModbusNetChaosSeed(t, seed, steps)
	})
}
