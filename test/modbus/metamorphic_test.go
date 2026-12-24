package modbus_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/modbustest"
	"github.com/amikai/testkit/wiretest"
)

type modbusRapidPKI struct {
	serverCert    tls.Certificate
	serverPool    *x509.CertPool
	clientCAPool  *x509.CertPool
	operatorCert  tls.Certificate
	viewerCert    tls.Certificate
	noRoleCert    tls.Certificate
	untrustedCert tls.Certificate
}

var (
	rapidModbusPKIOnce sync.Once
	rapidModbusPKIMat  modbusRapidPKI
)

func getRapidModbusPKI() modbusRapidPKI {
	rapidModbusPKIOnce.Do(func() {
		notBefore := time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
		notAfter := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)

		// 1. Server certificate
		srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		srvTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(502),
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    notBefore,
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &srvKey.PublicKey, srvKey)
		if err != nil {
			panic(err)
		}
		srvLeaf, err := x509.ParseCertificate(srvDER)
		if err != nil {
			panic(err)
		}
		srvPool := x509.NewCertPool()
		srvPool.AddCert(srvLeaf)

		// 2. Trusted Client CA
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(802),
			Subject:               pkix.Name{CommonName: "modbustest rapid client CA"},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			panic(err)
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			panic(err)
		}
		clientCAPool := x509.NewCertPool()
		clientCAPool.AddCert(caCert)

		mintClient := func(parent *x509.Certificate, signer *ecdsa.PrivateKey, serial int64, cn, role string) tls.Certificate {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				panic(err)
			}
			var exts []pkix.Extension
			if role != "" {
				val, err := asn1.MarshalWithParams(role, "utf8")
				if err != nil {
					panic(err)
				}
				exts = append(exts, pkix.Extension{Id: modbustest.RoleOID, Value: val})
			}
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(serial),
				Subject:               pkix.Name{CommonName: cn},
				NotBefore:             notBefore,
				NotAfter:              notAfter,
				KeyUsage:              x509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				ExtraExtensions:       exts,
				BasicConstraintsValid: true,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
			if err != nil {
				panic(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				panic(err)
			}
			return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
		}

		// 3. Untrusted third-party CA + rogue "Operator" cert
		rogueCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		rogueCADER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &rogueCAKey.PublicKey, rogueCAKey)
		if err != nil {
			panic(err)
		}
		rogueCACert, err := x509.ParseCertificate(rogueCADER)
		if err != nil {
			panic(err)
		}

		rapidModbusPKIMat = modbusRapidPKI{
			serverCert:    tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey, Leaf: srvLeaf},
			serverPool:    srvPool,
			clientCAPool:  clientCAPool,
			operatorCert:  mintClient(caCert, caKey, 1001, "operator-client", "Operator"),
			viewerCert:    mintClient(caCert, caKey, 1002, "viewer-client", "Viewer"),
			noRoleCert:    mintClient(caCert, caKey, 1003, "plain-client", ""),
			untrustedCert: mintClient(rogueCACert, rogueCAKey, 9999, "rogue-operator", "Operator"),
		}
	})
	return rapidModbusPKIMat
}

func makeModbusReqWire(txID uint16, unitID uint8, fn modbustest.FunctionCode, data []byte) []byte {
	w, err := modbustest.EncodeFrame(modbustest.Frame{
		Header:   modbustest.MBAPHeader{TransactionID: txID, UnitID: unitID},
		Function: fn,
		Data:     data,
	})
	if err != nil {
		panic(err)
	}
	return w
}

func putU16Pair(a, b uint16) []byte {
	var out [4]byte
	binary.BigEndian.PutUint16(out[0:2], a)
	binary.BigEndian.PutUint16(out[2:4], b)
	return out[:]
}

// TestMetamorphicModbusStreamSegmentationAndPipelining verifies that a
// pipelined TCP stream spanning all Modbus V1.1b3 function families (reads,
// writes, MaskWriteRegister, ReadWriteMultipleRegisters, MEI Device ID, and
// in-band Modbus exception replies) produces byte-for-byte identical response
// frames and server table state under coalesced writes, 1-byte extreme
// fragmentation, and random segment sizes.
func TestMetamorphicModbusStreamSegmentationAndPipelining(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			randSeg := rapid.IntRange(2, 37).Draw(rt, "randSeg")
			baseReg := uint16(rapid.IntRange(0, 50000).Draw(rt, "baseReg"))
			v0 := uint16(rapid.IntRange(0, 65535).Draw(rt, "v0"))
			v1 := uint16(rapid.IntRange(0, 65535).Draw(rt, "v1"))
			andMask := uint16(rapid.IntRange(0, 65535).Draw(rt, "andMask"))
			orMask := uint16(rapid.IntRange(0, 65535).Draw(rt, "orMask"))

			// Construct a 12-frame pipelined stream mixing valid writes, reads,
			// multi-unit switches, and in-band Modbus exceptions (which must not
			// drop or desynchronize the TCP stream).
			w10 := append(putU16Pair(baseReg, 2), 4)
			w10 = append(w10, modbustest.PackRegisters([]uint16{v0, v1})...)

			w0F := append(putU16Pair(baseReg, 10), 2)
			w0F = append(w0F, modbustest.PackCoils([]bool{true, false, true, true, false, false, true, false, true, true})...)

			w16 := make([]byte, 6)
			binary.BigEndian.PutUint16(w16[0:2], baseReg)
			binary.BigEndian.PutUint16(w16[2:4], andMask)
			binary.BigEndian.PutUint16(w16[4:6], orMask)

			w17 := make([]byte, 9+4)
			binary.BigEndian.PutUint16(w17[0:2], baseReg) // read [baseReg, baseReg+3)
			binary.BigEndian.PutUint16(w17[2:4], 3)
			binary.BigEndian.PutUint16(w17[4:6], baseReg+1) // write [baseReg+1, baseReg+3)
			binary.BigEndian.PutUint16(w17[6:8], 2)
			w17[8] = 4
			copy(w17[9:], modbustest.PackRegisters([]uint16{v1 ^ 0x1111, v0 ^ 0x2222}))

			frames := [][]byte{
				makeModbusReqWire(1, 1, modbustest.FuncWriteMultipleRegisters, w10),
				makeModbusReqWire(2, 1, modbustest.FuncWriteMultipleCoils, w0F),
				makeModbusReqWire(3, 1, modbustest.FuncReadCoils, putU16Pair(baseReg, 10)),
				makeModbusReqWire(4, 1, modbustest.FuncReadDiscreteInputs, putU16Pair(0, 5)),
				makeModbusReqWire(5, 1, modbustest.FuncMaskWriteRegister, w16),
				makeModbusReqWire(6, 1, modbustest.FuncReadWriteMultipleRegisters, w17),
				makeModbusReqWire(7, 1, modbustest.FuncReadHoldingRegisters, putU16Pair(baseReg, 3)),
				makeModbusReqWire(8, 1, modbustest.FuncReadInputRegisters, putU16Pair(0, 2)),
				makeModbusReqWire(9, 2, modbustest.FuncWriteSingleRegister, putU16Pair(baseReg, 0x7777)),
				makeModbusReqWire(10, 99, modbustest.FuncReadHoldingRegisters, putU16Pair(baseReg, 1)), // 0x0B exception
				makeModbusReqWire(11, 1, modbustest.FuncWriteSingleCoil, putU16Pair(baseReg, 0x1234)),  // 0x03 exception
				makeModbusReqWire(12, 1, modbustest.FuncEncapsulatedInterface, []byte{modbustest.MEIReadDeviceID, modbustest.ReadDevIDBasic, 0x00}),
			}
			pipeline := bytes.Join(frames, nil)

			runPipeline := func(fault wiretest.StreamFault, byteByByte bool) ([][]byte, []uint16, []uint16, int) {
				rawLn := wiretest.NewPipeListener()
				var ln net.Listener = rawLn
				dialFn := rawLn.DialContext
				if fault != (wiretest.StreamFault{}) {
					fln := wiretest.WrapListener(rawLn, fault)
					ln = fln
					dialFn = fln.DialContext
				}

				srv := modbustest.NewUnstartedServer(nil)
				srv.Listener = ln
				srv.SetDiscreteInputs(0, true, false, true, false, true)
				srv.SetInputRegisters(0, 0xCAFE, 0xBABE)
				srv.Unit(2).SetHoldingRegisters(baseReg, 0x0001)
				srv.SetAllowedUnits(1, 2)
				srv.Start()
				defer srv.Close()

				conn, err := dialFn(context.Background(), "tcp", srv.Addr)
				if err != nil {
					rt.Fatalf("DialContext: %v", err)
				}
				defer conn.Close()

				werrCh := make(chan error, 1)
				go func() {
					if !byteByByte {
						_, err := conn.Write(pipeline)
						werrCh <- err
						return
					}
					for i := range pipeline {
						if _, err := conn.Write(pipeline[i : i+1]); err != nil {
							werrCh <- err
							return
						}
					}
					werrCh <- nil
				}()

				replies := make([][]byte, len(frames))
				for i := range frames {
					_, raw, err := modbustest.ReadFrame(conn, modbustest.MaxPDULength)
					if err != nil {
						rt.Fatalf("ReadFrame[%d]: %v", i, err)
					}
					replies[i] = raw
				}
				if werr := <-werrCh; werr != nil {
					rt.Fatalf("pipeline write failed: %v", werr)
				}
				return replies, srv.HoldingRegisters(baseReg, 3), srv.Unit(2).HoldingRegisters(baseReg, 1), srv.RequestCount()
			}

			baseOut, baseU1, baseU2, baseCnt := runPipeline(wiretest.StreamFault{}, false)
			oneOut, oneU1, oneU2, oneCnt := runPipeline(wiretest.StreamFault{
				MaxSegment: 1,
				Direction:  wiretest.DirBoth,
			}, true)
			randOut, randU1, randU2, randCnt := runPipeline(wiretest.StreamFault{
				MaxSegment: randSeg,
				Delay:      time.Millisecond,
				Direction:  wiretest.DirBoth,
			}, false)

			if baseCnt != len(frames) || oneCnt != baseCnt || randCnt != baseCnt {
				rt.Fatalf("RequestCount mismatch: base=%d one=%d rand=%d", baseCnt, oneCnt, randCnt)
			}
			if !reflect.DeepEqual(baseOut, oneOut) || !reflect.DeepEqual(baseOut, randOut) {
				rt.Fatalf("pipelined wire responses diverged across stream segmentations")
			}
			if !slices.Equal(baseU1, oneU1) || !slices.Equal(baseU1, randU1) ||
				!slices.Equal(baseU2, oneU2) || !slices.Equal(baseU2, randU2) {
				rt.Fatalf("final table state diverged across stream segmentations")
			}
		})
	})
}

// TestMetamorphicModbusPlainTCPVsTLS12VsTLS13MTLS verifies that executing an
// identical Modbus workload over plaintext TCP, MBAPS TLS 1.2, and MBAPS
// Mutual-TLS 1.3 (with RoleOID) produces identical PDU responses and final
// data-table state while preserving transport-specific ClientRole metadata.
func TestMetamorphicModbusPlainTCPVsTLS12VsTLS13MTLS(t *testing.T) {
	pki := getRapidModbusPKI()

	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			strict := rapid.Bool().Draw(rt, "strict")
			opCount := rapid.IntRange(5, 10).Draw(rt, "opCount")

			type opSpec struct {
				kind   int
				unitID uint8
				addr   uint16
				val    uint16
			}
			ops := make([]opSpec, opCount)
			for i := range ops {
				ops[i] = opSpec{
					kind:   rapid.IntRange(0, 5).Draw(rt, fmt.Sprintf("kind_%d", i)),
					unitID: uint8(rapid.SampledFrom([]int{1, 2, 7}).Draw(rt, fmt.Sprintf("unit_%d", i))),
					addr:   uint16(rapid.SampledFrom([]int{0, 1, 2, 50}).Draw(rt, fmt.Sprintf("addr_%d", i))),
					val:    uint16(rapid.IntRange(0, 65535).Draw(rt, fmt.Sprintf("val_%d", i))),
				}
			}

			runTransport := func(mode int) ([][]byte, []uint16, []bool, string) {
				ln := wiretest.NewPipeListener()
				srv := modbustest.NewUnstartedServer(nil)
				srv.Listener = ln
				srv.SetStrictAddressing(strict)
				srv.SetCoils(0, true, false, true, true)
				srv.SetHoldingRegisters(0, 0x1000, 0x2000, 0x3000)
				srv.Unit(2).SetHoldingRegisters(0, 0xAAAA, 0xBBBB, 0xCCCC)
				srv.SetAllowedUnits(1, 2)

				switch mode {
				case 1: // TLS 1.2 server-only
					srv.TLS = &tls.Config{
						Certificates:           []tls.Certificate{pki.serverCert},
						SessionTicketsDisabled: true,
						MinVersion:             tls.VersionTLS12,
						MaxVersion:             tls.VersionTLS12,
					}
				case 2: // mTLS 1.3 with RoleOID
					srv.TLS = &tls.Config{
						Certificates:           []tls.Certificate{pki.serverCert},
						ClientCAs:              pki.clientCAPool,
						ClientAuth:             tls.RequireAndVerifyClientCert,
						SessionTicketsDisabled: true,
						MinVersion:             tls.VersionTLS13,
						MaxVersion:             tls.VersionTLS13,
					}
				}
				srv.Start()
				defer srv.Close()

				raw, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
				if err != nil {
					rt.Fatal(err)
				}
				var conn net.Conn = raw
				if mode == 1 {
					tc := tls.Client(raw, &tls.Config{
						RootCAs:    pki.serverPool,
						ServerName: "localhost",
						MinVersion: tls.VersionTLS12,
						MaxVersion: tls.VersionTLS12,
					})
					if err := tc.Handshake(); err != nil {
						_ = raw.Close()
						rt.Fatal(err)
					}
					conn = tc
				} else if mode == 2 {
					tc := tls.Client(raw, &tls.Config{
						RootCAs:      pki.serverPool,
						Certificates: []tls.Certificate{pki.operatorCert},
						ServerName:   "localhost",
						MinVersion:   tls.VersionTLS13,
						MaxVersion:   tls.VersionTLS13,
					})
					if err := tc.Handshake(); err != nil {
						_ = raw.Close()
						rt.Fatal(err)
					}
					conn = tc
				}
				defer conn.Close()

				var replies [][]byte
				for idx, op := range ops {
					txID := uint16(100 + idx)
					var reqWire []byte
					switch op.kind {
					case 0:
						reqWire = makeModbusReqWire(txID, op.unitID, modbustest.FuncReadHoldingRegisters, putU16Pair(op.addr, 2))
					case 1:
						reqWire = makeModbusReqWire(txID, op.unitID, modbustest.FuncWriteSingleRegister, putU16Pair(op.addr, op.val))
					case 2:
						coilWire := modbustest.CoilOff
						if op.val&1 != 0 {
							coilWire = modbustest.CoilOn
						}
						reqWire = makeModbusReqWire(txID, op.unitID, modbustest.FuncWriteSingleCoil, putU16Pair(op.addr, coilWire))
					case 3:
						reqWire = makeModbusReqWire(txID, op.unitID, modbustest.FuncReadCoils, putU16Pair(op.addr, 2))
					case 4:
						mData := make([]byte, 6)
						binary.BigEndian.PutUint16(mData[0:2], op.addr)
						binary.BigEndian.PutUint16(mData[2:4], op.val)
						binary.BigEndian.PutUint16(mData[4:6], ^op.val)
						reqWire = makeModbusReqWire(txID, op.unitID, modbustest.FuncMaskWriteRegister, mData)
					default:
						reqWire = makeModbusReqWire(txID, op.unitID, modbustest.FuncEncapsulatedInterface,
							[]byte{modbustest.MEIReadDeviceID, modbustest.ReadDevIDBasic, 0x00})
					}
					if _, err := conn.Write(reqWire); err != nil {
						rt.Fatal(err)
					}
					_, respRaw, err := modbustest.ReadFrame(conn, modbustest.MaxPDULength)
					if err != nil {
						rt.Fatal(err)
					}
					replies = append(replies, respRaw)
				}
				reqs := srv.Requests()
				role := reqs[0].ClientRole()
				return replies, srv.HoldingRegisters(0, 3), srv.Coils(0, 4), role
			}

			tcpRep, tcpRegs, tcpCoils, tcpRole := runTransport(0)
			tls12Rep, tls12Regs, tls12Coils, tls12Role := runTransport(1)
			mtls13Rep, mtls13Regs, mtls13Coils, mtls13Role := runTransport(2)

			if tcpRole != "" || tls12Role != "" || mtls13Role != "Operator" {
				rt.Fatalf("unexpected roles: tcp=%q tls12=%q mtls13=%q", tcpRole, tls12Role, mtls13Role)
			}
			if !reflect.DeepEqual(tcpRep, tls12Rep) || !reflect.DeepEqual(tcpRep, mtls13Rep) {
				rt.Fatalf("Modbus replies diverged across TCP / TLS 1.2 / mTLS 1.3")
			}
			if !slices.Equal(tcpRegs, tls12Regs) || !slices.Equal(tcpRegs, mtls13Regs) ||
				!slices.Equal(tcpCoils, tls12Coils) || !slices.Equal(tcpCoils, mtls13Coils) {
				rt.Fatalf("final tables diverged across TCP / TLS 1.2 / mTLS 1.3")
			}
		})
	})
}

// TestMetamorphicModbusRangeDecompositionAndCompositeEquivalence verifies that:
//  1. Bulk WriteMultipleRegisters / WriteMultipleCoils + bulk Read produces the
//     exact same unpacked values and server state as arbitrarily partitioned
//     sub-range writes (0x06/0x10, 0x05/0x0F) and sub-range reads (0x03, 0x01).
//  2. FC 0x16 MaskWriteRegister and FC 0x17 ReadWriteMultipleRegisters with
//     overlapping ranges are observationally equivalent to their two-step
//     sequential decompositions.
func TestMetamorphicModbusRangeDecompositionAndCompositeEquivalence(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			baseAddr := uint16(rapid.IntRange(10, 40000).Draw(rt, "baseAddr"))
			regCount := rapid.IntRange(4, 32).Draw(rt, "regCount")
			coilCount := rapid.IntRange(5, 45).Draw(rt, "coilCount")
			regWriteSplit := rapid.IntRange(1, regCount-1).Draw(rt, "regWriteSplit")
			regReadSplit := rapid.IntRange(1, regCount-1).Draw(rt, "regReadSplit")
			coilWriteSplit := rapid.IntRange(1, coilCount-1).Draw(rt, "coilWriteSplit")
			coilReadSplit := rapid.IntRange(1, coilCount-1).Draw(rt, "coilReadSplit")

			regs := make([]uint16, regCount)
			for i := range regs {
				regs[i] = uint16(rapid.IntRange(0, 65535).Draw(rt, fmt.Sprintf("r_%d", i)))
			}
			coils := make([]bool, coilCount)
			for i := range coils {
				coils[i] = rapid.Bool().Draw(rt, fmt.Sprintf("c_%d", i))
			}

			andMask := uint16(rapid.IntRange(0, 65535).Draw(rt, "andMask"))
			orMask := uint16(rapid.IntRange(0, 65535).Draw(rt, "orMask"))
			rwOffset := uint16(rapid.IntRange(0, regCount-3).Draw(rt, "rwOffset"))
			rwNew := []uint16{
				uint16(rapid.IntRange(0, 65535).Draw(rt, "rw0")),
				uint16(rapid.IntRange(0, 65535).Draw(rt, "rw1")),
			}

			xchg := func(conn net.Conn, txID uint16, fn modbustest.FunctionCode, data []byte) modbustest.Frame {
				if _, err := conn.Write(makeModbusReqWire(txID, 1, fn, data)); err != nil {
					rt.Fatal(err)
				}
				f, _, err := modbustest.ReadFrame(conn, modbustest.MaxPDULength)
				if err != nil {
					rt.Fatal(err)
				}
				if f.IsException() {
					rt.Fatalf("unexpected exception %v on %v", f.Exception(), fn)
				}
				return f
			}

			// World A: Atomic bulk operations + native FC 0x16 & FC 0x17.
			lnA := wiretest.NewPipeListener()
			srvA := modbustest.NewUnstartedServer(nil)
			srvA.Listener = lnA
			srvA.Start()
			defer srvA.Close()
			cA, err := lnA.DialContext(context.Background(), "tcp", srvA.Addr)
			if err != nil {
				rt.Fatal(err)
			}
			defer cA.Close()

			w10All := append(putU16Pair(baseAddr, uint16(regCount)), byte(regCount*2))
			w10All = append(w10All, modbustest.PackRegisters(regs)...)
			xchg(cA, 1, modbustest.FuncWriteMultipleRegisters, w10All)

			pCoilsAll := modbustest.PackCoils(coils)
			w0FAll := append(putU16Pair(baseAddr, uint16(coilCount)), byte(len(pCoilsAll)))
			w0FAll = append(w0FAll, pCoilsAll...)
			xchg(cA, 2, modbustest.FuncWriteMultipleCoils, w0FAll)

			r03All := xchg(cA, 3, modbustest.FuncReadHoldingRegisters, putU16Pair(baseAddr, uint16(regCount)))
			gotRegsA, err := modbustest.UnpackRegisters(r03All.Data[1:])
			if err != nil {
				rt.Fatal(err)
			}
			r01All := xchg(cA, 4, modbustest.FuncReadCoils, putU16Pair(baseAddr, uint16(coilCount)))
			gotCoilsA := modbustest.UnpackCoils(r01All.Data[1:], coilCount)

			// Native FC 0x16 & overlapping FC 0x17
			m16 := make([]byte, 6)
			binary.BigEndian.PutUint16(m16[0:2], baseAddr)
			binary.BigEndian.PutUint16(m16[2:4], andMask)
			binary.BigEndian.PutUint16(m16[4:6], orMask)
			xchg(cA, 5, modbustest.FuncMaskWriteRegister, m16)

			m17 := make([]byte, 9+4)
			binary.BigEndian.PutUint16(m17[0:2], baseAddr)
			binary.BigEndian.PutUint16(m17[2:4], uint16(regCount))
			binary.BigEndian.PutUint16(m17[4:6], baseAddr+rwOffset)
			binary.BigEndian.PutUint16(m17[6:8], 2)
			m17[8] = 4
			copy(m17[9:], modbustest.PackRegisters(rwNew))
			r17A := xchg(cA, 6, modbustest.FuncReadWriteMultipleRegisters, m17)
			gotRWA, _ := modbustest.UnpackRegisters(r17A.Data[1:])

			// World B: Partitioned sub-range writes/reads + sequential decompositions.
			lnB := wiretest.NewPipeListener()
			srvB := modbustest.NewUnstartedServer(nil)
			srvB.Listener = lnB
			srvB.Start()
			defer srvB.Close()
			cB, err := lnB.DialContext(context.Background(), "tcp", srvB.Addr)
			if err != nil {
				rt.Fatal(err)
			}
			defer cB.Close()

			tx := uint16(10)
			writeRegSlice := func(off int, sub []uint16) {
				tx++
				if len(sub) == 1 {
					xchg(cB, tx, modbustest.FuncWriteSingleRegister, putU16Pair(baseAddr+uint16(off), sub[0]))
					return
				}
				p := append(putU16Pair(baseAddr+uint16(off), uint16(len(sub))), byte(len(sub)*2))
				p = append(p, modbustest.PackRegisters(sub)...)
				xchg(cB, tx, modbustest.FuncWriteMultipleRegisters, p)
			}
			writeRegSlice(0, regs[:regWriteSplit])
			writeRegSlice(regWriteSplit, regs[regWriteSplit:])

			writeCoilSlice := func(off int, sub []bool) {
				tx++
				if len(sub) == 1 {
					w := modbustest.CoilOff
					if sub[0] {
						w = modbustest.CoilOn
					}
					xchg(cB, tx, modbustest.FuncWriteSingleCoil, putU16Pair(baseAddr+uint16(off), w))
					return
				}
				pc := modbustest.PackCoils(sub)
				p := append(putU16Pair(baseAddr+uint16(off), uint16(len(sub))), byte(len(pc)))
				p = append(p, pc...)
				xchg(cB, tx, modbustest.FuncWriteMultipleCoils, p)
			}
			writeCoilSlice(0, coils[:coilWriteSplit])
			writeCoilSlice(coilWriteSplit, coils[coilWriteSplit:])

			tx++
			r03Lo := xchg(cB, tx, modbustest.FuncReadHoldingRegisters, putU16Pair(baseAddr, uint16(regReadSplit)))
			tx++
			r03Hi := xchg(cB, tx, modbustest.FuncReadHoldingRegisters, putU16Pair(baseAddr+uint16(regReadSplit), uint16(regCount-regReadSplit)))
			loRegs, _ := modbustest.UnpackRegisters(r03Lo.Data[1:])
			hiRegs, _ := modbustest.UnpackRegisters(r03Hi.Data[1:])
			gotRegsB := append(loRegs, hiRegs...)

			tx++
			r01Lo := xchg(cB, tx, modbustest.FuncReadCoils, putU16Pair(baseAddr, uint16(coilReadSplit)))
			tx++
			r01Hi := xchg(cB, tx, modbustest.FuncReadCoils, putU16Pair(baseAddr+uint16(coilReadSplit), uint16(coilCount-coilReadSplit)))
			gotCoilsB := append(
				modbustest.UnpackCoils(r01Lo.Data[1:], coilReadSplit),
				modbustest.UnpackCoils(r01Hi.Data[1:], coilCount-coilReadSplit)...,
			)

			// Decomposed FC 0x16: Read -> compute mask -> WriteSingleRegister
			tx++
			curF := xchg(cB, tx, modbustest.FuncReadHoldingRegisters, putU16Pair(baseAddr, 1))
			curWords, _ := modbustest.UnpackRegisters(curF.Data[1:])
			maskedVal := (curWords[0] & andMask) | (orMask &^ andMask)
			tx++
			xchg(cB, tx, modbustest.FuncWriteSingleRegister, putU16Pair(baseAddr, maskedVal))

			// Decomposed FC 0x17: WriteMultipleRegisters -> ReadHoldingRegisters
			writeRegSlice(int(rwOffset), rwNew)
			tx++
			rAfterWrite := xchg(cB, tx, modbustest.FuncReadHoldingRegisters, putU16Pair(baseAddr, uint16(regCount)))
			gotRWB, _ := modbustest.UnpackRegisters(rAfterWrite.Data[1:])

			if !slices.Equal(gotRegsA, gotRegsB) || !slices.Equal(gotCoilsA, gotCoilsB) || !slices.Equal(gotRWA, gotRWB) {
				rt.Fatalf("decomposed reads/composites diverged:\nregsA=%v regsB=%v\ncoilsA=%v coilsB=%v\nrwA=%v rwB=%v",
					gotRegsA, gotRegsB, gotCoilsA, gotCoilsB, gotRWA, gotRWB)
			}
			if !slices.Equal(srvA.HoldingRegisters(baseAddr, uint16(regCount)), srvB.HoldingRegisters(baseAddr, uint16(regCount))) ||
				!slices.Equal(srvA.Coils(baseAddr, uint16(coilCount)), srvB.Coils(baseAddr, uint16(coilCount))) {
				rt.Fatalf("final server state diverged between bulk/composite and decomposed executions")
			}
		})
	})
}

// TestMetamorphicModbusOutOfOrderHookArrivalInvariance verifies that executing
// K concurrent commuting requests across separate connections produces the
// exact same arrival-ordered Requests() sequence regardless of how OnRequest
// hook completion delays reorder their commits.
func TestMetamorphicModbusOutOfOrderHookArrivalInvariance(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			const k = 4
			vals := make([]uint16, k)
			delays := make([]time.Duration, k)
			for i := range k {
				vals[i] = uint16(rapid.IntRange(1, 65535).Draw(rt, fmt.Sprintf("val_%d", i)))
				delays[i] = time.Duration(rapid.IntRange(0, 25).Draw(rt, fmt.Sprintf("delayMs_%d", i))) * time.Millisecond
			}

			runSchedule := func(hookDelays []time.Duration) ([]modbustest.RecordedRequest, []uint16) {
				ln := wiretest.NewPipeListener()
				srv := modbustest.NewUnstartedServer(nil)
				srv.Listener = ln

				entered := make([]chan struct{}, k)
				release := make([]chan struct{}, k)
				for i := range k {
					entered[i] = make(chan struct{})
					release[i] = make(chan struct{})
				}

				srv.SetOnRequest(func(ex *modbustest.Exchange) {
					idx := ex.Seq - 1
					close(entered[idx])
					<-release[idx]
					time.Sleep(hookDelays[idx])
				})
				srv.Start()
				defer srv.Close()

				conns := make([]net.Conn, k)
				done := make(chan error, k)
				for i := range k {
					c, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
					if err != nil {
						rt.Fatal(err)
					}
					conns[i] = c
					defer c.Close()

					// Send request i and wait until its Seq=i+1 arrival is assigned
					// and OnRequest is entered before sending request i+1.
					req := makeModbusReqWire(uint16(100+i), 1, modbustest.FuncWriteSingleRegister, putU16Pair(uint16(i), vals[i]))
					go func(c net.Conn, req []byte) {
						if _, err := c.Write(req); err != nil {
							done <- err
							return
						}
						_, _, err := modbustest.ReadFrame(c, modbustest.MaxPDULength)
						done <- err
					}(c, req)
					<-entered[i]
				}

				// Release all K in-flight hooks simultaneously so they commit out of order.
				for i := range k {
					close(release[i])
				}
				for range k {
					if err := <-done; err != nil {
						rt.Fatal(err)
					}
				}
				return srv.Requests(), srv.HoldingRegisters(0, k)
			}

			zeroReqs, zeroRegs := runSchedule(make([]time.Duration, k))
			permReqs, permRegs := runSchedule(delays)

			if !slices.Equal(zeroRegs, permRegs) {
				rt.Fatalf("disjoint register state diverged: zero=%v perm=%v", zeroRegs, permRegs)
			}
			if len(zeroReqs) != k || len(permReqs) != k {
				rt.Fatalf("recorded count mismatch: %d vs %d", len(zeroReqs), len(permReqs))
			}
			for i := range k {
				if zeroReqs[i].Seq != i+1 || permReqs[i].Seq != i+1 {
					rt.Fatalf("Requests()[%d] Seq = (%d, %d), want %d", i, zeroReqs[i].Seq, permReqs[i].Seq, i+1)
				}
				if !bytes.Equal(zeroReqs[i].Raw, permReqs[i].Raw) ||
					zeroReqs[i].Response.Header != permReqs[i].Response.Header ||
					zeroReqs[i].Response.Function != permReqs[i].Response.Function ||
					!bytes.Equal(zeroReqs[i].Response.Data, permReqs[i].Response.Data) {
					rt.Fatalf("Requests()[%d] record diverged under out-of-order hook completion", i)
				}
			}
		})
	})
}
