package dst_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	gridx "github.com/grid-x/modbus"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/modbustest"
	"github.com/amikai/testkit/wiretest"
)

type modbusDSTPKI struct {
	serverCert   tls.Certificate
	serverPool   *x509.CertPool
	clientCAPool *x509.CertPool
	operatorCert tls.Certificate
	viewerCert   tls.Certificate
}

var (
	fixedModbusPKIOnce sync.Once
	fixedModbusPKIMat  modbusDSTPKI
)

// deterministicModbusPKI builds fixed Ed25519 server and Role-OID client
// certificates so MBAPS mTLS 1.3 handshakes produce byte-identical wire
// lengths across repeated DST runs of the same seed.
func deterministicModbusPKI() modbusDSTPKI {
	fixedModbusPKIOnce.Do(func() {
		srvCert, srvPool := deterministicLoopbackTLS()
		notBefore := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
		notAfter := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

		var caSeed [ed25519.SeedSize]byte
		binary.LittleEndian.PutUint64(caSeed[0:8], 0x4D424150535F4341)
		caPriv := ed25519.NewKeyFromSeed(caSeed[:])
		caPub := caPriv.Public().(ed25519.PublicKey)

		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(50316),
			Subject:               pkix.Name{CommonName: "dst-mbaps-client-ca"},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(bytes.NewReader(make([]byte, 64)), caTmpl, caTmpl, caPub, caPriv)
		if err != nil {
			panic(err)
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			panic(err)
		}
		caPool := x509.NewCertPool()
		caPool.AddCert(caCert)

		mintRoleCert := func(seedTag uint64, serial int64, cn, role string) tls.Certificate {
			var kSeed [ed25519.SeedSize]byte
			binary.LittleEndian.PutUint64(kSeed[0:8], seedTag)
			priv := ed25519.NewKeyFromSeed(kSeed[:])
			pub := priv.Public().(ed25519.PublicKey)

			roleDER, err := asn1.MarshalWithParams(role, "utf8")
			if err != nil {
				panic(err)
			}
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(serial),
				Subject:      pkix.Name{CommonName: cn},
				NotBefore:    notBefore,
				NotAfter:     notAfter,
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				ExtraExtensions: []pkix.Extension{
					{Id: modbustest.RoleOID, Value: roleDER},
				},
				BasicConstraintsValid: true,
			}
			der, err := x509.CreateCertificate(bytes.NewReader(make([]byte, 64)), tmpl, caCert, pub, caPriv)
			if err != nil {
				panic(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				panic(err)
			}
			return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
		}

		fixedModbusPKIMat = modbusDSTPKI{
			serverCert:   srvCert,
			serverPool:   srvPool,
			clientCAPool: caPool,
			operatorCert: mintRoleCert(0x4D425F4F50455231, 8021, "dst-operator", "Operator"),
			viewerCert:   mintRoleCert(0x4D425F5649455732, 8022, "dst-viewer", "Viewer"),
		}
	})
	return fixedModbusPKIMat
}

const modbusDSTGenMagic uint16 = 0x4D42

func encodeModbusDSTGenRegs(gen int) [4]uint16 {
	g := uint32(gen)
	u64 := (uint64(modbusDSTGenMagic) << 48) |
		(uint64(g&0xFFFF) << 32) |
		(uint64((g^0x5A5A)&0xFFFF) << 16) |
		uint64((g*31+7)&0xFFFF)
	return modbustest.Uint64Registers(modbustest.BigEndianWordSwap, u64)
}

func decodeModbusDSTGenRegs(regs []uint16) (gen int, ok bool) {
	if len(regs) != 4 {
		return 0, false
	}
	u64 := modbustest.DecodeUint64(modbustest.BigEndianWordSwap, [4]uint16{regs[0], regs[1], regs[2], regs[3]})
	magic := uint16(u64 >> 48)
	g := uint32((u64 >> 32) & 0xFFFF)
	chk1 := uint32((u64 >> 16) & 0xFFFF)
	chk2 := uint32(u64 & 0xFFFF)
	if magic != modbusDSTGenMagic || chk1 != ((g^0x5A5A)&0xFFFF) || chk2 != ((g*31+7)&0xFFFF) {
		return 0, false
	}
	return int(g), true
}

func isDSTModbusWrite(fn modbustest.FunctionCode) bool {
	switch fn {
	case modbustest.FuncWriteSingleCoil,
		modbustest.FuncWriteSingleRegister,
		modbustest.FuncWriteMultipleCoils,
		modbustest.FuncWriteMultipleRegisters,
		modbustest.FuncMaskWriteRegister,
		modbustest.FuncReadWriteMultipleRegisters:
		return true
	default:
		return false
	}
}

type modbusSimResult struct {
	trace        []string
	reqCount     int
	tableSummary string
	netStats     wiretest.StreamStats
	tcpStats     wiretest.StreamStats
	mtlsStats    wiretest.StreamStats
}

type modbusDSTClient struct {
	id         int
	kind       int // 0=raw TCP, 1=grid-x TCP, 2=mTLS Operator, 3=mTLS Viewer
	rng        *rand.Rand
	conn       net.Conn
	gxHandler  *gridx.TCPClientHandler
	gxClient   gridx.Client
	nextTxID   uint16
	maskSeq    int
	maxSeenGen int
	verifiedOK int
	reconnects int
}

func (c *modbusDSTClient) resetConn() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	if c.gxHandler != nil {
		_ = c.gxHandler.Close()
		c.gxHandler = nil
		c.gxClient = nil
	}
}

func dstModbusU16Pair(a, b uint16) []byte {
	var out [4]byte
	binary.BigEndian.PutUint16(out[0:2], a)
	binary.BigEndian.PutUint16(out[2:4], b)
	return out[:]
}

func verifyModbusServerInvariants(t *testing.T, label string, srv *modbustest.Server, expectMTLS bool) {
	t.Helper()
	reqs := srv.Requests()
	for i, r := range reqs {
		if i > 0 {
			if r.Seq <= reqs[i-1].Seq {
				t.Fatalf("%s Requests() non-monotonic Seq at %d: %d <= %d", label, i, r.Seq, reqs[i-1].Seq)
			}
			if r.ReceivedAt.Before(reqs[i-1].ReceivedAt) {
				t.Fatalf("%s Requests() timestamp regression at %d", label, i)
			}
		}
		role := r.ClientRole()
		if !expectMTLS {
			if role != "" {
				t.Fatalf("%s plaintext request had non-empty ClientRole %q", label, role)
			}
			continue
		}
		if role != "Operator" && role != "Viewer" {
			t.Fatalf("%s mTLS request Seq=%d had unexpected ClientRole %q", label, r.Seq, role)
		}
		if role == "Viewer" && isDSTModbusWrite(r.Request.Function) && r.Exception != modbustest.ExceptionIllegalFunction {
			t.Fatalf("%s Viewer write Seq=%d was not rejected with IllegalFunction: exc=%v", label, r.Seq, r.Exception)
		}
	}
}

func runModbusDST(t *testing.T, seed uint64, steps int) modbusSimResult {
	t.Helper()
	var res modbusSimResult
	pki := deterministicModbusPKI()

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()

		vnet := wiretest.NewNet(seed)
		defer vnet.Close()
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          4 * time.Millisecond,
			MaxJitter:         2 * time.Millisecond,
			MinSegment:        1,
			MaxSegment:        48,
			DisconnectRate:    0.35,
			MinDisconnectByte: 3,
			MaxDisconnectByte: 340,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		})

		tcpLn := vnet.MustListen("tcp", "127.0.0.1:5020")
		tcpSrv := modbustest.NewUnstartedServer(t)
		tcpSrv.Listener = tcpLn
		tcpSrv.SetAllowedUnits(1, 2)

		mtlsLn := vnet.MustListen("tcp", "127.0.0.1:8802")
		mtlsSrvRng := rand.New(rand.NewPCG(seed, 0x8802))
		mtlsSrv := modbustest.NewUnstartedServer(t)
		mtlsSrv.Listener = mtlsLn
		mtlsSrv.SetAllowedUnits(1, 2)
		mtlsSrv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{pki.serverCert},
			ClientCAs:              pki.clientCAPool,
			ClientAuth:             tls.RequireAndVerifyClientCert,
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519},
			Rand:                   &pcgReader{rng: mtlsSrvRng},
		}
		mtlsSrv.SetOnRequest(func(ex *modbustest.Exchange) {
			if isDSTModbusWrite(ex.Request.Function) && ex.ClientRole() != "Operator" {
				ex.ReplyException(modbustest.ExceptionIllegalFunction)
			}
		})

		// Address layout:
		//   Holding [0..3]: atomic 64-bit generation token (never written by clients)
		//   Holding [500]:  Viewer RBAC canary register (must remain 0xBEEF forever)
		//   Holding [100 + cid*10 ..]: per-client FC 0x17 scratch registers
		//   Holding [1000 + cid*1000 ..]: per-attempt FC 0x16 scratch registers
		//   Unit(2) Holding [0]: isolated gateway register (0x2200 + gen)
		const viewerGuardAddr uint16 = 500
		const viewerGuardCanary uint16 = 0xBEEF

		activeGen := 1
		healed := false
		extBanner := string(bytes.Repeat([]byte("M"), 180))
		extSuffix := "-" + strings.Repeat("Z", 110)
		tcpSrv.SetHoldingRegisters(viewerGuardAddr, viewerGuardCanary)
		mtlsSrv.SetHoldingRegisters(viewerGuardAddr, viewerGuardCanary)
		applyGeneration := func(gen int) {
			genWords := encodeModbusDSTGenRegs(gen)
			devObjs := map[uint8]string{
				0x00: "testkit",
				0x01: "modbustest-dst",
				0x02: fmt.Sprintf("gen-%d", gen),
				0x80: extBanner,
				0x81: fmt.Sprintf("ext-gen-%d%s", gen, extSuffix),
			}
			for _, s := range []*modbustest.Server{tcpSrv, mtlsSrv} {
				s.SetHoldingRegisters(0, genWords[:]...)
				s.SetInputRegisters(0, uint16(0x7000+gen), uint16(0x8000+gen))
				s.SetDiscreteInputs(0, gen%2 == 1, gen%3 == 0, true, false)
				s.Unit(2).SetHoldingRegisters(0, uint16(0x2200+gen))
				s.SetDeviceIdentification(devObjs)
			}
		}
		applyGeneration(activeGen)

		tcpSrv.Start()
		mtlsSrv.Start()

		clients := make([]*modbusDSTClient, 4)
		for i := range clients {
			clients[i] = &modbusDSTClient{
				id:       i,
				kind:     i,
				rng:      rand.New(rand.NewPCG(seed, uint64(0x0502+i))),
				nextTxID: uint16((i + 1) * 1000),
			}
		}

		ensureRawOrMTLS := func(c *modbusDSTClient) (net.Conn, bool) {
			if c.conn != nil {
				return c.conn, true
			}
			c.reconnects++
			if c.kind == 0 {
				raw, err := vnet.DialContext(context.Background(), "tcp", tcpSrv.Addr)
				if err != nil {
					return nil, false
				}
				c.conn = raw
				return raw, true
			}
			raw, err := vnet.DialContext(context.Background(), "tcp", mtlsSrv.Addr)
			if err != nil {
				return nil, false
			}
			_ = raw.SetDeadline(time.Now().Add(250 * time.Millisecond))
			cliCert := pki.operatorCert
			if c.kind == 3 {
				cliCert = pki.viewerCert
			}
			tc := tls.Client(raw, &tls.Config{
				RootCAs:          pki.serverPool,
				Certificates:     []tls.Certificate{cliCert},
				ServerName:       "localhost",
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
				Rand:             &pcgReader{rng: c.rng},
			})
			if err := tc.Handshake(); err != nil {
				_ = raw.Close()
				return nil, false
			}
			_ = raw.SetDeadline(time.Time{})
			c.conn = tc
			return tc, true
		}

		ensureGridX := func(c *modbusDSTClient) (gridx.Client, *gridx.TCPClientHandler, bool) {
			if c.gxClient != nil && c.gxHandler != nil {
				return c.gxClient, c.gxHandler, true
			}
			c.reconnects++
			h := gridx.NewTCPClientHandler(tcpSrv.Addr, gridx.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
				return vnet.DialContext(ctx, network, addr)
			}))
			h.Timeout = 200 * time.Millisecond
			h.IdleTimeout = -1
			h.SlaveID = 1
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			err := h.Connect(ctx)
			cancel()
			if err != nil {
				_ = h.Close()
				return nil, nil, false
			}
			c.gxHandler = h
			c.gxClient = gridx.NewClient(h)
			return c.gxClient, h, true
		}

		exchangeRaw := func(c *modbusDSTClient, conn net.Conn, unitID uint8, fn modbustest.FunctionCode, data []byte) (modbustest.Frame, bool) {
			c.nextTxID++
			txID := c.nextTxID
			wire, err := (modbustest.Frame{
				Header:   modbustest.MBAPHeader{TransactionID: txID, UnitID: unitID},
				Function: fn,
				Data:     data,
			}).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := conn.Write(wire); err != nil {
				c.resetConn()
				return modbustest.Frame{}, false
			}
			resp, _, err := modbustest.ReadFrame(conn, modbustest.MaxPDULength)
			_ = conn.SetDeadline(time.Time{})
			if err != nil {
				c.resetConn()
				return modbustest.Frame{}, false
			}
			if resp.Header.TransactionID != txID || resp.Header.UnitID != unitID || resp.Function.Base() != fn {
				t.Fatalf("corrupted MBAP reply on client %d: got %+v for txID=%d unit=%d fn=%v",
					c.id, resp, txID, unitID, fn)
			}
			return resp, true
		}

		recordSeenGen := func(c *modbusDSTClient, seen int) {
			if seen < 1 || seen > activeGen {
				t.Fatalf("client %d observed impossible generation %d (activeGen=%d)", c.id, seen, activeGen)
			}
			if healed && seen != activeGen {
				t.Fatalf("healed client %d observed stale generation %d, want %d", c.id, seen, activeGen)
			}
			if seen > c.maxSeenGen {
				c.maxSeenGen = seen
			}
		}

		runClientOp := func(c *modbusDSTClient, opKind int) bool {
			scratchBase := uint16(100 + c.id*10)

			// Client 1 uses the real third-party grid-x/modbus client stack.
			if c.kind == 1 {
				cli, h, ok := ensureGridX(c)
				if !ok {
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=1|dial-fail", time.Since(epoch).Milliseconds()))
					return false
				}
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
				h.SetSlave(1)

				switch opKind {
				case 0: // Atomic 64-bit generation read via grid-x ReadHoldingRegisters
					raw, err := cli.ReadHoldingRegisters(ctx, 0, 4)
					if err != nil {
						c.resetConn()
						return false
					}
					regs, err := modbustest.UnpackRegisters(raw)
					if err != nil {
						t.Fatalf("grid-x returned odd register bytes: %v", err)
					}
					seenGen, valid := decodeModbusDSTGenRegs(regs)
					if !valid {
						t.Fatalf("torn 64-bit generation registers via grid-x: %#x", regs)
					}
					recordSeenGen(c, seenGen)
					c.verifiedOK++
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=1|gx-gen=%d", time.Since(epoch).Milliseconds(), seenGen))
					return true

				case 1: // Basic + multi-page Extended ReadDeviceIdentification
					basic, err := cli.ReadDeviceIdentification(ctx, gridx.ReadDeviceIDCodeBasic)
					if err != nil {
						c.resetConn()
						return false
					}
					rev := string(basic[0x02])
					seenGen, err := strconv.Atoi(strings.TrimPrefix(rev, "gen-"))
					if err != nil {
						t.Fatalf("invalid Basic DeviceID revision %q: %v", rev, err)
					}
					recordSeenGen(c, seenGen)
					ext, err := cli.ReadDeviceIdentification(ctx, gridx.ReadDeviceIDCodeExtended)
					if err != nil {
						c.resetConn()
						return false
					}
					ext81 := string(ext[0x81])
					if string(ext[0x80]) != extBanner || !strings.HasPrefix(ext81, "ext-gen-") || !strings.HasSuffix(ext81, extSuffix) {
						t.Fatalf("corrupted paginated Extended DeviceID via grid-x: len80=%d val81=%q", len(ext[0x80]), ext81)
					}
					extGen, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(ext81, "ext-gen-"), extSuffix))
					if err != nil {
						t.Fatalf("invalid Extended DeviceID generation %q: %v", ext81, err)
					}
					recordSeenGen(c, extGen)
					c.verifiedOK++
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=1|gx-devid=%d", time.Since(epoch).Milliseconds(), seenGen))
					return true

				case 2: // WriteMultipleCoils + ReadCoils roundtrip on scratch coils
					pattern := []bool{true, false, true, true, false, true, false, false, true}
					if _, err := cli.WriteMultipleCoils(ctx, scratchBase, uint16(len(pattern)), modbustest.PackCoils(pattern)); err != nil {
						c.resetConn()
						return false
					}
					gotBytes, err := cli.ReadCoils(ctx, scratchBase, uint16(len(pattern)))
					if err != nil {
						c.resetConn()
						return false
					}
					if !slices.Equal(modbustest.UnpackCoils(gotBytes, len(pattern)), pattern) {
						t.Fatalf("grid-x coils mismatch: got %x", gotBytes)
					}
					c.verifiedOK++
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=1|gx-coils-ok", time.Since(epoch).Milliseconds()))
					return true

				default: // Multi-unit Unit(2) read + unlisted Unit(9) 0x0B exception
					h.SetSlave(2)
					u2Bytes, err := cli.ReadHoldingRegisters(ctx, 0, 1)
					if err != nil {
						c.resetConn()
						return false
					}
					u2Regs, _ := modbustest.UnpackRegisters(u2Bytes)
					seenGen := int(u2Regs[0]) - 0x2200
					recordSeenGen(c, seenGen)

					h.SetSlave(9)
					_, err = cli.ReadHoldingRegisters(ctx, 0, 1)
					var mbErr *gridx.Error
					if !errors.As(err, &mbErr) {
						c.resetConn()
						return false
					}
					if mbErr.ExceptionCode != byte(modbustest.ExceptionGatewayTargetDeviceFailedToRespond) {
						t.Fatalf("grid-x unlisted unit exception = 0x%02X, want 0x0B", mbErr.ExceptionCode)
					}
					c.verifiedOK++
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=1|gx-unit2=%d", time.Since(epoch).Milliseconds(), seenGen))
					return true
				}
			}

			conn, ok := ensureRawOrMTLS(c)
			if !ok {
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|dial-fail", time.Since(epoch).Milliseconds(), c.id))
				return false
			}

			switch opKind {
			case 0: // Atomic 64-bit 4-register generation read (FC 0x03)
				resp, ok := exchangeRaw(c, conn, 1, modbustest.FuncReadHoldingRegisters, dstModbusU16Pair(0, 4))
				if !ok {
					return false
				}
				if resp.IsException() || len(resp.Data) != 9 {
					t.Fatalf("client %d FC 0x03 generation read failed: %+v", c.id, resp)
				}
				regs, err := modbustest.UnpackRegisters(resp.Data[1:])
				if err != nil {
					t.Fatal(err)
				}
				seenGen, valid := decodeModbusDSTGenRegs(regs)
				if !valid {
					t.Fatalf("client %d observed torn 64-bit generation registers: %#x", c.id, regs)
				}
				recordSeenGen(c, seenGen)
				c.verifiedOK++
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|gen=%d", time.Since(epoch).Milliseconds(), c.id, seenGen))
				return true

			case 1: // Role-dependent write: Viewer must be rejected (0x01) without mutating canary; others run atomic FC 0x17
				if c.kind == 3 {
					resp, ok := exchangeRaw(c, conn, 1, modbustest.FuncWriteSingleRegister, dstModbusU16Pair(viewerGuardAddr, 0xDEAD))
					if got := mtlsSrv.HoldingRegisters(viewerGuardAddr, 1)[0]; got != viewerGuardCanary {
						t.Fatalf("Viewer write mutated guard register to %#x (replyDelivered=%v)", got, ok)
					}
					if !ok {
						return false
					}
					if !resp.IsException() || resp.Exception() != modbustest.ExceptionIllegalFunction {
						t.Fatalf("Viewer write was not rejected with IllegalFunction: %+v", resp)
					}
					c.verifiedOK++
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=3|rbac-deny-ok", time.Since(epoch).Milliseconds()))
					return true
				}

				w0 := uint16(0x3000 + c.nextTxID)
				w1 := uint16(0x4000 + c.nextTxID)
				payload := make([]byte, 9+4)
				binary.BigEndian.PutUint16(payload[0:2], scratchBase)
				binary.BigEndian.PutUint16(payload[2:4], 2)
				binary.BigEndian.PutUint16(payload[4:6], scratchBase)
				binary.BigEndian.PutUint16(payload[6:8], 2)
				payload[8] = 4
				copy(payload[9:], modbustest.PackRegisters([]uint16{w0, w1}))

				resp, ok := exchangeRaw(c, conn, 1, modbustest.FuncReadWriteMultipleRegisters, payload)
				if !ok {
					return false
				}
				if resp.IsException() {
					t.Fatalf("client %d FC 0x17 unexpected exception: %v", c.id, resp.Exception())
				}
				gotRegs, err := modbustest.UnpackRegisters(resp.Data[1:])
				if err != nil || !slices.Equal(gotRegs, []uint16{w0, w1}) {
					t.Fatalf("client %d FC 0x17 atomic write-before-read mismatch: got %#x, want [%#x %#x]", c.id, gotRegs, w0, w1)
				}
				c.verifiedOK++
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|rw17-ok", time.Since(epoch).Milliseconds(), c.id))
				return true

			case 2: // Viewer reads InputRegisters; Operator/TCP executes MaskWriteRegister (FC 0x16)
				if c.kind == 3 {
					resp, ok := exchangeRaw(c, conn, 1, modbustest.FuncReadInputRegisters, dstModbusU16Pair(0, 2))
					if !ok {
						return false
					}
					if resp.IsException() {
						t.Fatalf("Viewer FC 0x04 exception: %v", resp.Exception())
					}
					regs, _ := modbustest.UnpackRegisters(resp.Data[1:])
					g0 := int(regs[0]) - 0x7000
					g1 := int(regs[1]) - 0x8000
					if g0 != g1 {
						t.Fatalf("torn input register pair: %#x", regs)
					}
					recordSeenGen(c, g0)
					c.verifiedOK++
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=3|inreg-gen=%d", time.Since(epoch).Milliseconds(), g0))
					return true
				}

				maskAddr := uint16(1000 + c.id*1000 + c.maskSeq)
				c.maskSeq++
				seedVal := uint16(0x0012)
				if _, ok := exchangeRaw(c, conn, 1, modbustest.FuncWriteSingleRegister, dstModbusU16Pair(maskAddr, seedVal)); !ok {
					return false
				}
				mData := make([]byte, 6)
				binary.BigEndian.PutUint16(mData[0:2], maskAddr)
				binary.BigEndian.PutUint16(mData[2:4], 0x00F2)
				binary.BigEndian.PutUint16(mData[4:6], 0x0025)
				if resp, ok := exchangeRaw(c, conn, 1, modbustest.FuncMaskWriteRegister, mData); !ok || resp.IsException() {
					return false
				}
				verifyResp, ok := exchangeRaw(c, conn, 1, modbustest.FuncReadHoldingRegisters, dstModbusU16Pair(maskAddr, 1))
				if !ok {
					return false
				}
				got, _ := modbustest.UnpackRegisters(verifyResp.Data[1:])
				if len(got) != 1 || got[0] != 0x0017 {
					t.Fatalf("client %d FC 0x16 result = %#x, want 0x0017", c.id, got)
				}
				c.verifiedOK++
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|mask16-ok", time.Since(epoch).Milliseconds(), c.id))
				return true

			default: // Isolated Unit(2) gateway read + unlisted Unit(77) 0x0B exception
				u2Resp, ok := exchangeRaw(c, conn, 2, modbustest.FuncReadHoldingRegisters, dstModbusU16Pair(0, 1))
				if !ok {
					return false
				}
				if u2Resp.IsException() {
					t.Fatalf("client %d Unit(2) read exception: %v", c.id, u2Resp.Exception())
				}
				u2Regs, _ := modbustest.UnpackRegisters(u2Resp.Data[1:])
				recordSeenGen(c, int(u2Regs[0])-0x2200)

				badResp, ok := exchangeRaw(c, conn, 77, modbustest.FuncReadHoldingRegisters, dstModbusU16Pair(0, 1))
				if !ok {
					return false
				}
				if badResp.Exception() != modbustest.ExceptionGatewayTargetDeviceFailedToRespond {
					t.Fatalf("client %d unlisted Unit(77) got %+v, want 0x0B", c.id, badResp)
				}
				c.verifiedOK++
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|unit2-ok", time.Since(epoch).Milliseconds(), c.id))
				return true
			}
		}

		for step := range steps {
			if step%4 == 2 {
				activeGen++
				applyGeneration(activeGen)
			}
			for _, c := range clients {
				op := c.rng.IntN(4)
				_ = runClientOp(c, op)
			}
			time.Sleep(10 * time.Millisecond)
			synctest.Wait()
		}

		// Heal the virtual stream switch and assert full convergence across all 4 clients.
		for _, c := range clients {
			c.resetConn()
		}
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:       time.Millisecond,
			MaxDelay:       2 * time.Millisecond,
			MinSegment:     16,
			MaxSegment:     96,
			DisconnectRate: 0,
			Direction:      wiretest.DirInbound,
		})
		activeGen += 10
		applyGeneration(activeGen)
		time.Sleep(30 * time.Millisecond)
		synctest.Wait()
		healed = true

		for _, c := range clients {
			for op := range 4 {
				if !runClientOp(c, op) {
					t.Fatalf("healed Modbus client %d (kind=%d) failed op %d", c.id, c.kind, op)
				}
			}
			if c.maxSeenGen != activeGen {
				t.Fatalf("healed Modbus client %d converged to gen %d, want %d", c.id, c.maxSeenGen, activeGen)
			}
			c.resetConn()
		}
		synctest.Wait()

		if got := mtlsSrv.HoldingRegisters(viewerGuardAddr, 1)[0]; got != viewerGuardCanary {
			t.Fatalf("mTLS Viewer guard register corrupted: %#x", got)
		}
		verifyModbusServerInvariants(t, "tcpSrv", tcpSrv, false)
		verifyModbusServerInvariants(t, "mtlsSrv", mtlsSrv, true)

		res.reqCount = tcpSrv.RequestCount() + mtlsSrv.RequestCount()
		res.tableSummary = fmt.Sprintf("tcp=%x|u2=%x|mtls=%x|mu2=%x",
			tcpSrv.HoldingRegisters(0, 4),
			tcpSrv.Unit(2).HoldingRegisters(0, 1),
			mtlsSrv.HoldingRegisters(0, 4),
			mtlsSrv.Unit(2).HoldingRegisters(0, 1),
		)
		res.netStats = vnet.StreamStats()
		res.tcpStats = tcpLn.Stats()
		res.mtlsStats = mtlsLn.Stats()

		closeStart := time.Now()
		tcpSrv.Close()
		mtlsSrv.Close()
		_ = vnet.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("Modbus Close waited %v virtual time, want 0", d)
		}
	})

	return res
}

func checkModbusChaosSeed(t *testing.T, seed uint64, steps int) {
	t.Helper()
	r1 := runModbusDST(t, seed, steps)
	r2 := runModbusDST(t, seed, steps)
	if r1.reqCount != r2.reqCount || r1.tableSummary != r2.tableSummary ||
		r1.netStats != r2.netStats || r1.tcpStats != r2.tcpStats || r1.mtlsStats != r2.mtlsStats {
		t.Fatalf("seed %d Modbus DST stats diverged:\nrun1=(%d, %s, %+v, %+v, %+v)\nrun2=(%d, %s, %+v, %+v, %+v)",
			seed, r1.reqCount, r1.tableSummary, r1.netStats, r1.tcpStats, r1.mtlsStats,
			r2.reqCount, r2.tableSummary, r2.netStats, r2.tcpStats, r2.mtlsStats)
	}
	if !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d Modbus DST trace diverged (len %d vs %d)", seed, len(r1.trace), len(r2.trace))
	}
}

func TestDSTModbusChaos(t *testing.T) {
	silenceStdLog(t)

	t.Run("SeedReplayAndChaosRapid", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			seed := rapid.Uint64().Draw(rt, "seed")
			steps := rapid.IntRange(10, 18).Draw(rt, "steps")
			checkModbusChaosSeed(t, seed, steps)
		})
	})

	t.Run("ConcurrentClientGoroutinesOutOfOrderHooks", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewStreamListener(20261223, wiretest.StreamConfig{
				MinDelay:          time.Millisecond,
				MaxDelay:          3 * time.Millisecond,
				MinSegment:        1,
				MaxSegment:        24,
				DisconnectRate:    0.28,
				MinDisconnectByte: 4,
				MaxDisconnectByte: 96,
				ResetRate:         0.50,
				Direction:         wiretest.DirInbound,
			})
			defer ln.Close()

			srv := modbustest.NewUnstartedServer(t)
			srv.Listener = ln
			srv.SetOnRequest(func(ex *modbustest.Exchange) {
				// Sleep inside OnRequest in inverse arrival modulus so concurrent
				// transactions commit out of order while Requests() stays arrival-ordered.
				time.Sleep(time.Duration(4-(ex.Seq%4)) * 2 * time.Millisecond)
			})
			srv.Start()
			defer srv.Close()

			var wg sync.WaitGroup
			for cid := range 4 {
				wg.Add(1)
				go func(cid int) {
					defer wg.Done()
					regAddr := uint16(cid * 4)
					for iter := 1; iter <= 4; iter++ {
						wantVal := uint16(cid*100 + iter)
						succeeded := false
						for attempt := range 8 {
							if attempt == 4 {
								ln.SetConfig(wiretest.StreamConfig{
									MinDelay:   time.Millisecond,
									MaxDelay:   2 * time.Millisecond,
									MinSegment: 8,
									MaxSegment: 64,
									Direction:  wiretest.DirInbound,
								})
							}
							c, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
							if err != nil {
								continue
							}
							_ = c.SetDeadline(time.Now().Add(150 * time.Millisecond))
							txBase := uint16(cid*1000 + iter*10 + attempt)

							wWire, _ := (modbustest.Frame{
								Header:   modbustest.MBAPHeader{TransactionID: txBase, UnitID: 1},
								Function: modbustest.FuncWriteSingleRegister,
								Data:     dstModbusU16Pair(regAddr, wantVal),
							}).MarshalBinary()
							if _, err := c.Write(wWire); err != nil {
								_ = c.Close()
								continue
							}
							if _, _, err := modbustest.ReadFrame(c, modbustest.MaxPDULength); err != nil {
								_ = c.Close()
								continue
							}

							rWire, _ := (modbustest.Frame{
								Header:   modbustest.MBAPHeader{TransactionID: txBase + 1, UnitID: 1},
								Function: modbustest.FuncReadHoldingRegisters,
								Data:     dstModbusU16Pair(regAddr, 1),
							}).MarshalBinary()
							if _, err := c.Write(rWire); err != nil {
								_ = c.Close()
								continue
							}
							rf, _, err := modbustest.ReadFrame(c, modbustest.MaxPDULength)
							_ = c.Close()
							if err != nil || rf.IsException() {
								continue
							}
							regs, err := modbustest.UnpackRegisters(rf.Data[1:])
							if err == nil && len(regs) == 1 && regs[0] == wantVal {
								succeeded = true
								break
							}
						}
						if !succeeded {
							t.Errorf("concurrent Modbus client %d iter %d failed to converge", cid, iter)
							return
						}
					}
				}(cid)
			}
			wg.Wait()
			synctest.Wait()

			reqs := srv.Requests()
			if len(reqs) < 32 {
				t.Fatalf("expected at least 32 committed requests, got %d", len(reqs))
			}
			for i := 1; i < len(reqs); i++ {
				if reqs[i].Seq <= reqs[i-1].Seq {
					t.Fatalf("Requests() out of arrival order under concurrent out-of-order hooks: index %d Seq %d <= %d",
						i, reqs[i].Seq, reqs[i-1].Seq)
				}
			}
			lastSeq := reqs[len(reqs)-1].Seq
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
			defer cancel()
			if rec, err := srv.WaitForRequest(ctx, func(r modbustest.RecordedRequest) bool { return r.Seq == lastSeq }); err != nil || rec.Seq != lastSeq {
				t.Fatalf("WaitForRequest(lastSeq=%d) = (%+v, %v)", lastSeq, rec, err)
			}
		})
	})
}

func FuzzDSTModbusChaos(f *testing.F) {
	f.Add(uint64(1), uint8(12))
	f.Add(uint64(20261223), uint8(15))
	f.Add(uint64(0x05028802), uint8(16))
	f.Add(uint64(20261066), uint8(7))
	f.Fuzz(func(t *testing.T, seed uint64, rawSteps uint8) {
		silenceStdLog(t)
		steps := 10 + int(rawSteps%10)
		checkModbusChaosSeed(t, seed, steps)
	})
}
