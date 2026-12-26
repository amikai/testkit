package dst_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

type dnsSimResult struct {
	trace       []string
	queryCount  int
	pktStats    wiretest.PacketStats
	streamStats wiretest.StreamStats
	tcpStats    wiretest.StreamStats
	tlsStats    wiretest.StreamStats
}

type dnsClientMachine struct {
	id          int
	useDoT      bool
	ep          *wiretest.PacketEndpoint
	rng         *rand.Rand
	nextID      uint16
	pendingID   uint16
	pendingQ    dnstest.Question
	pendingWire []byte
	deadline    time.Time
	maxSeenGen  int
	tcpRetries  int
	verifiedOK  int
}

func writeDSTTCPDNS(w io.Writer, wire []byte) error {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(wire)))
	_, err := w.Write(append(hdr[:], wire...))
	return err
}

func readDSTTCPDNS(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func parseTXTGenerationPair(recs []dnstest.Record) (gen int, ok bool) {
	if len(recs) != 2 {
		return 0, false
	}
	var g0, g1 int
	var saw0, saw1 bool
	for _, r := range recs {
		if r.Type != dnstest.TypeTXT || len(r.Data) < 2 {
			return 0, false
		}
		l := int(r.Data[0])
		if 1+l != len(r.Data) {
			return 0, false
		}
		s := string(r.Data[1:])
		if after, found := strings.CutPrefix(s, "gen-a="); found {
			v, err := strconv.Atoi(after)
			if err != nil {
				return 0, false
			}
			g0 = v
			saw0 = true
		} else if after, found := strings.CutPrefix(s, "gen-b="); found {
			v, err := strconv.Atoi(after)
			if err != nil {
				return 0, false
			}
			g1 = v
			saw1 = true
		}
	}
	if !saw0 || !saw1 || g0 != g1 {
		return 0, false
	}
	return g0, true
}

func verifyAtomicStreamDNSReply(t *testing.T, q dnstest.Question, resp dnstest.Message) (int, bool) {
	t.Helper()
	if resp.Header.Truncated {
		t.Fatalf("stream DNS reply unexpectedly truncated for %+v", q)
	}
	if resp.Header.RCode != dnstest.RCodeNoError {
		t.Fatalf("stream DNS reply RCode = %d for %+v, want NOERROR", resp.Header.RCode, q)
	}
	switch q.Type {
	case dnstest.TypeTXT:
		gen, ok := parseTXTGenerationPair(resp.Answers)
		if !ok {
			t.Fatalf("torn or invalid atomic TXT RRset on stream reply: %+v", resp.Answers)
		}
		return gen, true
	case dnstest.TypeA:
		if len(resp.Answers) != 2 || resp.Answers[0].Type != dnstest.TypeCNAME ||
			resp.Answers[1].Type != dnstest.TypeA || len(resp.Answers[1].Data) != 4 ||
			resp.Answers[1].Data[0] != 192 || resp.Answers[1].Data[1] != 0 || resp.Answers[1].Data[2] != 2 {
			t.Fatalf("torn or incomplete CNAME+A chain on stream reply: %+v", resp.Answers)
		}
		return int(resp.Answers[1].Data[3]), true
	}
	return 0, false
}

func runDNSDST(t *testing.T, seed uint64, steps int) dnsSimResult {
	t.Helper()
	var res dnsSimResult
	cert, pool := deterministicLoopbackTLS()

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		ctrl := rand.New(rand.NewPCG(seed, 0x0053))

		vnet := wiretest.NewNet(seed)
		defer vnet.Close()
		vnet.SetPacketConfig(wiretest.PacketConfig{
			MinDelay:     2 * time.Millisecond,
			MaxDelay:     35 * time.Millisecond,
			DropRate:     0.14,
			DupRate:      0.18,
			TruncateRate: 0.10,
			CorruptRate:  0.10,
			MaxTruncate:  20,
			QueueCap:     128,
		})
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          4 * time.Millisecond,
			MaxJitter:         2 * time.Millisecond,
			MinSegment:        1,
			MaxSegment:        48,
			DisconnectRate:    0.35,
			MinDisconnectByte: 3,
			MaxDisconnectByte: 600,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		})

		udpConn := vnet.MustListenPacket("udp", "127.0.0.1:5300")
		tcpLn := vnet.MustListen("tcp", "127.0.0.1:5300")
		dualSrv := dnstest.NewUnstartedServer(t)
		dualSrv.PacketConn = udpConn
		dualSrv.Listener = tcpLn

		tlsLn := vnet.MustListen("tcp", "127.0.0.1:5853")
		dotSrv := dnstest.NewUnstartedServer(t)
		dotSrv.Listener = tlsLn
		dotSrv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519},
		}

		activeGen := 1
		applyZoneGeneration := func(gen int) {
			ip := fmt.Sprintf("192.0.2.%d", gen)
			tagA := fmt.Sprintf("gen-a=%d", gen)
			tagB := fmt.Sprintf("gen-b=%d", gen)
			filler := strings.Repeat("pad-", 12)
			for _, s := range []*dnstest.Server{dualSrv, dotSrv} {
				s.SetRecords("www.example.com", dnstest.RecordCNAME("www.example.com", "api.example.com", 60))
				s.SetRecords("api.example.com", dnstest.RecordA("api.example.com", ip, 60))
				s.SetRecords("txt.example.com",
					dnstest.RecordTXT("txt.example.com", 60, tagA),
					dnstest.RecordTXT("txt.example.com", 60, tagB),
				)
				s.SetRecords("svc.example.com", dnstest.RecordTXT("svc.example.com", 60, filler))
			}
		}
		applyZoneGeneration(activeGen)

		dualSrv.Start()
		dotSrv.Start()
		udpAddr := udpConn.LocalAddr()
		if dualSrv.Addr != "127.0.0.1:5300" || udpAddr.String() != dualSrv.Addr {
			t.Fatalf("dualSrv UDP/TCP address mismatch: udp=%v tcp/addr=%s", udpAddr, dualSrv.Addr)
		}

		clients := make([]*dnsClientMachine, 4)
		for i := range clients {
			clients[i] = &dnsClientMachine{
				id:     i,
				useDoT: i%2 == 1,
				ep:     vnet.MustListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", 25000+i)),
				rng:    rand.New(rand.NewPCG(seed, uint64(0x5300+i))),
				nextID: uint16((i + 1) * 1000),
			}
		}

		tryStreamFallback := func(c *dnsClientMachine, q dnstest.Question) bool {
			c.tcpRetries++
			c.nextID++
			reqID := c.nextID
			qWire, err := (dnstest.Message{
				Header:    dnstest.Header{ID: reqID, Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
				Questions: []dnstest.Question{q},
			}).MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}

			var conn net.Conn
			if !c.useDoT {
				raw, err := vnet.DialContext(context.Background(), "tcp", dualSrv.Addr)
				if err != nil {
					return false
				}
				_ = raw.SetDeadline(time.Now().Add(250 * time.Millisecond))
				conn = raw
			} else {
				raw, err := vnet.DialContext(context.Background(), "tcp", dotSrv.Addr)
				if err != nil {
					return false
				}
				_ = raw.SetDeadline(time.Now().Add(250 * time.Millisecond))
				tlsCli := tls.Client(raw, &tls.Config{
					RootCAs:          pool,
					ServerName:       "localhost",
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519},
					Rand:             &pcgReader{rng: c.rng},
				})
				if err := tlsCli.Handshake(); err != nil {
					_ = raw.Close()
					return false
				}
				conn = tlsCli
			}
			defer conn.Close()

			if err := writeDSTTCPDNS(conn, qWire); err != nil {
				return false
			}
			respWire, err := readDSTTCPDNS(conn)
			if err != nil {
				return false
			}
			resp, err := dnstest.ParseMessage(respWire)
			if err != nil || resp.Header.ID != reqID {
				t.Fatalf("corrupted stream DNS frame (useDoT=%v): err=%v id=%d want=%d", c.useDoT, err, resp.Header.ID, reqID)
			}
			if gen, ok := verifyAtomicStreamDNSReply(t, q, resp); ok && gen > c.maxSeenGen {
				c.maxSeenGen = gen
			}
			c.verifiedOK++
			res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|stream-ok|dot=%v|qt=%d",
				time.Since(epoch).Milliseconds(), c.id, c.useDoT, q.Type))
			return true
		}

		issueUDP := func(c *dnsClientMachine) {
			c.nextID++
			reqID := c.nextID
			q := dnstest.Question{Name: "www.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}
			if c.rng.IntN(2) == 0 {
				q = dnstest.Question{Name: "txt.example.com.", Type: dnstest.TypeTXT, Class: dnstest.ClassIN}
			}
			msg := dnstest.Message{
				Header:    dnstest.Header{ID: reqID, Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
				Questions: []dnstest.Question{q},
			}
			if c.rng.IntN(3) == 0 {
				msg.Additionals = []dnstest.Record{{Name: ".", Type: dnstest.TypeOPT, Class: dnstest.Class(1232)}}
			}
			wire, err := msg.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			c.pendingID = reqID
			c.pendingQ = q
			c.pendingWire = wire
			c.deadline = time.Now().Add(45 * time.Millisecond)
			if _, err := c.ep.WriteTo(wire, udpAddr); err != nil {
				t.Fatalf("client %d UDP WriteTo: %v", c.id, err)
			}
		}

		drainUDP := func(c *dnsClientMachine) {
			buf := make([]byte, 4096)
			for {
				n, _, ok := c.ep.TryReadFrom(buf)
				if !ok {
					return
				}
				resp, err := dnstest.ParseMessage(buf[:n])
				if err != nil || !resp.Header.Response || resp.Header.ID != c.pendingID {
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|udp-discard",
						time.Since(epoch).Milliseconds(), c.id))
					continue
				}
				if resp.Header.Truncated {
					res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|tc1-fallback",
						time.Since(epoch).Milliseconds(), c.id))
					if tryStreamFallback(c, c.pendingQ) {
						c.pendingID = 0
					}
					continue
				}
				if c.pendingQ.Type == dnstest.TypeTXT {
					if gen, valid := parseTXTGenerationPair(resp.Answers); valid {
						if gen > c.maxSeenGen {
							c.maxSeenGen = gen
						}
						c.verifiedOK++
						c.pendingID = 0
						res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|udp-txt-gen=%d",
							time.Since(epoch).Milliseconds(), c.id, gen))
					}
					continue
				}
				if len(resp.Answers) == 2 && resp.Answers[0].Type == dnstest.TypeCNAME &&
					resp.Answers[1].Type == dnstest.TypeA && len(resp.Answers[1].Data) == 4 &&
					resp.Answers[1].Data[0] == 192 && resp.Answers[1].Data[1] == 0 && resp.Answers[1].Data[2] == 2 {
					gen := int(resp.Answers[1].Data[3])
					if gen >= 1 && gen <= activeGen {
						if gen > c.maxSeenGen {
							c.maxSeenGen = gen
						}
						c.verifiedOK++
						c.pendingID = 0
						res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|udp-cname-gen=%d",
							time.Since(epoch).Milliseconds(), c.id, gen))
					}
				}
			}
		}

		limits := []int{36, 512, 0, 40}
		for step := range steps {
			if step%3 == 1 {
				activeGen++
				applyZoneGeneration(activeGen)
			}
			dualSrv.SetUDPSizeLimit(limits[step%len(limits)])

			if ctrl.IntN(4) == 0 {
				if ctrl.IntN(3) == 0 {
					vnet.HealAll()
				} else {
					victim := clients[ctrl.IntN(len(clients))]
					vnet.SetPartition(victim.ep.LocalAddr(), udpAddr, ctrl.IntN(2) == 0)
				}
			}

			for _, c := range clients {
				drainUDP(c)
				if c.pendingID == 0 {
					issueUDP(c)
				} else if !time.Now().Before(c.deadline) {
					if ctrl.IntN(2) == 0 && tryStreamFallback(c, c.pendingQ) {
						c.pendingID = 0
					} else {
						c.deadline = time.Now().Add(45 * time.Millisecond)
						_, _ = c.ep.WriteTo(c.pendingWire, udpAddr)
					}
				}
			}

			time.Sleep(12 * time.Millisecond)
			synctest.Wait()
		}

		vnet.HealAll()
		vnet.SetPacketConfig(wiretest.PacketConfig{
			MinDelay: 2 * time.Millisecond,
			MaxDelay: 4 * time.Millisecond,
		})
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:       time.Millisecond,
			MaxDelay:       2 * time.Millisecond,
			MinSegment:     16,
			MaxSegment:     96,
			DisconnectRate: 0,
			Direction:      wiretest.DirInbound,
		})
		activeGen += 10
		applyZoneGeneration(activeGen)
		dualSrv.SetUDPSizeLimit(36)
		time.Sleep(80 * time.Millisecond)
		synctest.Wait()

		for _, c := range clients {
			drainUDP(c)
			c.pendingID = 0
			for _, qt := range []dnstest.Type{dnstest.TypeTXT, dnstest.TypeA} {
				q := dnstest.Question{Name: "txt.example.com.", Type: dnstest.TypeTXT, Class: dnstest.ClassIN}
				if qt == dnstest.TypeA {
					q = dnstest.Question{Name: "www.example.com.", Type: dnstest.TypeA, Class: dnstest.ClassIN}
				}
				c.nextID++
				w, _ := (dnstest.Message{
					Header:    dnstest.Header{ID: c.nextID, Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
					Questions: []dnstest.Question{q},
				}).MarshalBinary()
				if _, err := c.ep.WriteTo(w, udpAddr); err != nil {
					t.Fatal(err)
				}
				time.Sleep(15 * time.Millisecond)
				synctest.Wait()

				buf := make([]byte, 512)
				n, _, ok := c.ep.TryReadFrom(buf)
				if !ok {
					t.Fatalf("healed client %d did not receive UDP TC=1 reply", c.id)
				}
				uResp, err := dnstest.ParseMessage(buf[:n])
				if err != nil || !uResp.Header.Truncated {
					t.Fatalf("healed client %d expected TC=1 UDP reply, got (%+v, %v)", c.id, uResp, err)
				}
				if !tryStreamFallback(c, q) {
					t.Fatalf("healed client %d (DoT=%v) stream fallback failed", c.id, c.useDoT)
				}
			}
			if c.maxSeenGen != activeGen {
				t.Fatalf("client %d converged to gen %d, want %d", c.id, c.maxSeenGen, activeGen)
			}
		}

		res.queryCount = len(dualSrv.Queries()) + len(dotSrv.Queries())
		res.pktStats = vnet.PacketStats()
		res.streamStats = vnet.StreamStats()
		res.tcpStats = tcpLn.Stats()
		res.tlsStats = tlsLn.Stats()

		closeStart := time.Now()
		dualSrv.Close()
		dotSrv.Close()
		_ = vnet.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("DNS Close waited %v virtual time, want 0", d)
		}
	})

	return res
}

func checkDNSChaosSeed(t *testing.T, seed uint64, steps int) {
	t.Helper()
	r1 := runDNSDST(t, seed, steps)
	r2 := runDNSDST(t, seed, steps)
	if r1.pktStats != r2.pktStats || r1.streamStats != r2.streamStats || r1.tcpStats != r2.tcpStats || r1.tlsStats != r2.tlsStats || r1.queryCount != r2.queryCount {
		t.Fatalf("seed %d DNS stats diverged:\nrun1=(%d, %+v, %+v, %+v, %+v)\nrun2=(%d, %+v, %+v, %+v, %+v)",
			seed, r1.queryCount, r1.pktStats, r1.streamStats, r1.tcpStats, r1.tlsStats,
			r2.queryCount, r2.pktStats, r2.streamStats, r2.tcpStats, r2.tlsStats)
	}
	if !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d DNS trace diverged (len %d vs %d)", seed, len(r1.trace), len(r2.trace))
	}
}

func TestDSTDNSChaos(t *testing.T) {
	silenceStdLog(t)

	t.Run("SeedReplayAndChaosRapid", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			seed := rapid.Uint64().Draw(rt, "seed")
			steps := rapid.IntRange(12, 22).Draw(rt, "steps")
			checkDNSChaosSeed(t, seed, steps)
		})
	})

	t.Run("ConcurrentClientGoroutinesTC1Fallback", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(20261220)
			defer vnet.Close()
			vnet.SetPacketConfig(wiretest.PacketConfig{
				MinDelay:     2 * time.Millisecond,
				MaxDelay:     20 * time.Millisecond,
				DropRate:     0.15,
				DupRate:      0.15,
				TruncateRate: 0.08,
				CorruptRate:  0.08,
			})
			vnet.SetStreamConfig(wiretest.StreamConfig{
				MinDelay:          time.Millisecond,
				MaxDelay:          4 * time.Millisecond,
				MinSegment:        1,
				MaxSegment:        24,
				DisconnectRate:    0.25,
				MinDisconnectByte: 3,
				MaxDisconnectByte: 80,
				ResetRate:         0.50,
				Direction:         wiretest.DirInbound,
			})

			udpConn := vnet.MustListenPacket("udp", "127.0.0.1:5300")
			tcpLn := vnet.MustListen("tcp", "127.0.0.1:5300")

			srv := dnstest.NewUnstartedServer(t)
			srv.PacketConn = udpConn
			srv.Listener = tcpLn
			srv.SetRecords("txt.example.com",
				dnstest.RecordTXT("txt.example.com", 60, "gen-a=77"),
				dnstest.RecordTXT("txt.example.com", 60, "gen-b=77"),
			)
			srv.SetUDPSizeLimit(32)
			srv.Start()
			defer srv.Close()

			var wg sync.WaitGroup
			for cid := range 4 {
				ep, err := vnet.DialFromContext(context.Background(), "udp", fmt.Sprintf("127.0.0.1:%d", 25100+cid), srv.Addr)
				if err != nil {
					t.Fatalf("DialFromContext client %d: %v", cid, err)
				}
				wg.Add(1)
				go func(cid int, ep net.Conn) {
					defer wg.Done()
					defer ep.Close()
					buf := make([]byte, 1024)
					q := dnstest.Question{Name: "txt.example.com.", Type: dnstest.TypeTXT, Class: dnstest.ClassIN}

					for iter := 1; iter <= 5; iter++ {
						reqID := uint16(cid*100 + iter)
						qWire, _ := (dnstest.Message{
							Header:    dnstest.Header{ID: reqID, Opcode: dnstest.OpcodeQuery, RecursionDesired: true},
							Questions: []dnstest.Question{q},
						}).MarshalBinary()
						resolved := false
						for attempt := range 8 {
							if attempt == 4 {
								vnet.SetPacketConfig(wiretest.PacketConfig{MinDelay: 2 * time.Millisecond, MaxDelay: 4 * time.Millisecond})
								vnet.SetStreamConfig(wiretest.StreamConfig{
									MinDelay:   time.Millisecond,
									MaxDelay:   2 * time.Millisecond,
									MinSegment: 8,
									MaxSegment: 64,
									Direction:  wiretest.DirInbound,
								})
							}
							_, _ = ep.Write(qWire)
							_ = ep.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
							n, err := ep.Read(buf)
							if err != nil {
								continue
							}
							uResp, perr := dnstest.ParseMessage(buf[:n])
							if perr != nil || uResp.Header.ID != reqID || !uResp.Header.Truncated {
								continue
							}

							c, derr := vnet.DialContext(context.Background(), "tcp", srv.Addr)
							if derr != nil {
								continue
							}
							_ = c.SetDeadline(time.Now().Add(150 * time.Millisecond))
							werr := writeDSTTCPDNS(c, qWire)
							var rawTCP []byte
							if werr == nil {
								rawTCP, werr = readDSTTCPDNS(c)
							}
							_ = c.Close()
							if werr != nil {
								continue
							}
							tResp, terr := dnstest.ParseMessage(rawTCP)
							if terr == nil && tResp.Header.ID == reqID {
								if gen, ok := parseTXTGenerationPair(tResp.Answers); ok && gen == 77 {
									resolved = true
									break
								}
							}
						}
						if !resolved {
							t.Errorf("concurrent client %d iter %d failed to resolve via TC=1 fallback", cid, iter)
							return
						}
					}
				}(cid, ep)
			}
			wg.Wait()
		})
	})

	t.Run("StdlibResolverTC1FallbackAndHTTPKeepAliveIsolateFailover", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(20261221)
			defer vnet.Close()
			vnet.SetPacketConfig(wiretest.PacketConfig{
				MinDelay: 2 * time.Millisecond,
				MaxDelay: 4 * time.Millisecond,
			})
			vnet.SetStreamConfig(wiretest.StreamConfig{
				MinDelay:   time.Millisecond,
				MaxDelay:   2 * time.Millisecond,
				MinSegment: 5,
				MaxSegment: 24,
				Direction:  wiretest.DirInbound,
			})

			dnsUDP := vnet.MustListenPacket("udp", "127.0.0.1:5300")
			dnsTCP := vnet.MustListen("tcp", "127.0.0.1:5300")
			dnsSrv := dnstest.NewUnstartedServer(t)
			dnsSrv.PacketConn = dnsUDP
			dnsSrv.Listener = dnsTCP
			dnsSrv.SetUDPSizeLimit(36)
			dnsSrv.SetRecords("restconf.internal.test", dnstest.RecordCNAME("restconf.internal.test", "vip.internal.test", 60))
			dnsSrv.SetRecords("vip.internal.test", dnstest.RecordA("vip.internal.test", "127.0.0.1", 60))
			dnsSrv.SetRecords("endpoints.internal.test",
				dnstest.RecordTXT("endpoints.internal.test", 60, "primary=127.0.0.1:8001"),
				dnstest.RecordTXT("endpoints.internal.test", 60, "backup=127.0.0.1:8002"),
			)
			dnsSrv.Start()

			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return vnet.DialContext(ctx, network, dnsSrv.Addr)
				},
			}

			lookupCtx, cancelLookup := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancelLookup()
			addrs, err := resolver.LookupHost(lookupCtx, "restconf.internal.test")
			if err != nil || !slices.Contains(addrs, "127.0.0.1") {
				t.Fatalf("LookupHost = (%v, %v), want 127.0.0.1", addrs, err)
			}
			txts, err := resolver.LookupTXT(lookupCtx, "endpoints.internal.test")
			if err != nil || !slices.Contains(txts, "primary=127.0.0.1:8001") || !slices.Contains(txts, "backup=127.0.0.1:8002") {
				t.Fatalf("LookupTXT = (%v, %v), want primary and backup endpoints", txts, err)
			}

			var sawUDPTrunc, sawTCPFull bool
			for _, q := range dnsSrv.Queries() {
				if q.Network == "udp" && q.Truncated {
					sawUDPTrunc = true
				}
				if q.Network == "tcp" && !q.Truncated {
					sawTCPFull = true
				}
			}
			if !sawUDPTrunc || !sawTCPFull || dnsTCP.Stats().Accepted == 0 {
				t.Fatalf("expected TC=1 UDP truncation and TCP fallback on %s: sawUDPTrunc=%v sawTCPFull=%v tcpAccepted=%d",
					dnsSrv.Addr, sawUDPTrunc, sawTCPFull, dnsTCP.Stats().Accepted)
			}

			primaryLn := vnet.MustListen("tcp", "127.0.0.1:8001")
			primarySrv := restconftest.NewUnstartedServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
				_, _ = w.Write([]byte(`{"role":"primary"}`))
			}))
			primarySrv.Listener = primaryLn
			primarySrv.SetToken("failover-tok")
			primarySrv.Start()

			backupLn := vnet.MustListen("tcp", "127.0.0.1:8002")
			backupSrv := restconftest.NewUnstartedServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
				_, _ = w.Write([]byte(`{"role":"backup"}`))
			}))
			backupSrv.Listener = backupLn
			backupSrv.SetToken("failover-tok")
			backupSrv.Start()

			tr := &http.Transport{
				DialContext:           vnet.DialContext,
				MaxIdleConnsPerHost:   4,
				ResponseHeaderTimeout: 150 * time.Millisecond,
			}
			httpCli := &http.Client{
				Transport: tr,
				Timeout:   300 * time.Millisecond,
			}

			fetchEndpoint := func(baseURL string) (string, error) {
				req, err := http.NewRequest(http.MethodGet, baseURL+"/restconf/data/ietf-system:system", nil)
				if err != nil {
					return "", err
				}
				req.Header.Set("Authorization", "Bearer failover-tok")
				req.Header.Set("Accept", restconftest.MediaTypeJSON)
				resp, err := httpCli.Do(req)
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					return "", err
				}
				if resp.StatusCode != http.StatusOK {
					return "", fmt.Errorf("unexpected status %d: %s", resp.StatusCode, string(body))
				}
				return string(body), nil
			}
			fetchWithFailover := func() (string, error) {
				if body, err := fetchEndpoint(primarySrv.URL); err == nil {
					return body, nil
				}
				return fetchEndpoint(backupSrv.URL)
			}

			for i := range 2 {
				got, err := fetchWithFailover()
				if err != nil || got != `{"role":"primary"}` {
					t.Fatalf("warm keep-alive fetch[%d] = (%q, %v), want primary", i, got, err)
				}
				synctest.Wait()
			}
			if primaryLn.Stats().Accepted != 1 || len(primarySrv.Requests()) != 2 {
				t.Fatalf("expected 2 requests on 1 pooled keep-alive conn, got accepted=%d reqs=%d",
					primaryLn.Stats().Accepted, len(primarySrv.Requests()))
			}

			vnet.Isolate(primaryLn.Addr())
			failoverStart := time.Now()
			gotFailover, err := fetchWithFailover()
			if err != nil || gotFailover != `{"role":"backup"}` {
				t.Fatalf("failover fetch = (%q, %v), want backup", gotFailover, err)
			}
			if elapsed := time.Since(failoverStart); elapsed < 150*time.Millisecond {
				t.Fatalf("blackholed keep-alive connection failed too early (%v), want >= 150ms ResponseHeaderTimeout", elapsed)
			}
			if primaryLn.Stats().Accepted != 1 || backupLn.Stats().Accepted != 1 {
				t.Fatalf("listener accepted counts during isolate = (primary=%d, backup=%d), want (1, 1)",
					primaryLn.Stats().Accepted, backupLn.Stats().Accepted)
			}

			vnet.HealAll()
			gotRecovered, err := fetchWithFailover()
			if err != nil || gotRecovered != `{"role":"primary"}` {
				t.Fatalf("recovered fetch = (%q, %v), want primary", gotRecovered, err)
			}
			if primaryLn.Stats().Accepted != 2 {
				t.Fatalf("recovered primary Accepted = %d, want 2", primaryLn.Stats().Accepted)
			}

			tr.CloseIdleConnections()
			primarySrv.Close()
			backupSrv.Close()
			dnsSrv.Close()
			_ = vnet.Close()
			synctest.Wait()
		})
	})
}

func FuzzDSTDNSChaos(f *testing.F) {
	f.Add(uint64(1), uint8(14))
	f.Add(uint64(20261220), uint8(18))
	f.Add(uint64(99887766), uint8(20))
	f.Fuzz(func(t *testing.T, seed uint64, rawSteps uint8) {
		silenceStdLog(t)
		steps := 12 + int(rawSteps%12)
		checkDNSChaosSeed(t, seed, steps)
	})
}
