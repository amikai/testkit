package dst_test

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/tacacstest"
	"github.com/amikai/testkit/wiretest"
)

type tacacsSimResult struct {
	trace    []string
	reqCount int
	netStats wiretest.StreamStats
	tcpStats wiretest.StreamStats
	tlsStats wiretest.StreamStats
}

type tacacsDSTClient struct {
	id         int
	useTLS     bool
	rng        *rand.Rand
	conn       net.Conn
	nextSID    uint32
	maxSeenGen int
	verifiedOK int
	reconnects int
}

func (c *tacacsDSTClient) resetConn() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func parseTACACSGenArgs(args []string) (gen int, ok bool) {
	if len(args) != 3 {
		return 0, false
	}
	var gA, gB int
	var sawA, sawB, sawPriv bool
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "gen-a="):
			v, err := strconv.Atoi(strings.TrimPrefix(a, "gen-a="))
			if err != nil {
				return 0, false
			}
			gA = v
			sawA = true
		case strings.HasPrefix(a, "gen-b="):
			v, err := strconv.Atoi(strings.TrimPrefix(a, "gen-b="))
			if err != nil {
				return 0, false
			}
			gB = v
			sawB = true
		case a == "priv-lvl=15":
			sawPriv = true
		}
	}
	if !sawA || !sawB || !sawPriv || gA != gB {
		return 0, false
	}
	return gA, true
}

func runTACACSDST(t *testing.T, seed uint64, steps int) tacacsSimResult {
	t.Helper()
	var res tacacsSimResult
	cert, pool := deterministicLoopbackTLS()

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		const tcpSecret = "dst-tacacs-secret"

		vnet := wiretest.NewNet(seed)
		defer vnet.Close()
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          4 * time.Millisecond,
			MaxJitter:         2 * time.Millisecond,
			MinSegment:        1,
			MaxSegment:        48,
			DisconnectRate:    0.38,
			MinDisconnectByte: 4,
			MaxDisconnectByte: 420,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		})

		tcpLn := vnet.MustListen("tcp", "127.0.0.1:4900")
		tcpSrv := tacacstest.NewUnstartedServer(t)
		tcpSrv.Listener = tcpLn
		tcpSrv.Secret = tcpSecret

		tlsLn := vnet.MustListen("tcp", "127.0.0.1:4949")
		tlsSrvRng := rand.New(rand.NewPCG(seed, 0x9887))
		tlsSrv := tacacstest.NewUnstartedServer(t)
		tlsSrv.Listener = tlsLn
		tlsSrv.AllowUnencrypted = true
		tlsSrv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519},
			Rand:                   &pcgReader{rng: tlsSrvRng},
		}

		activeGen := 1
		applyGeneration := func(gen int) {
			pw := fmt.Sprintf("pw-g%d", gen)
			en := fmt.Sprintf("en-g%d", gen)
			argA := fmt.Sprintf("gen-a=%d", gen)
			argB := fmt.Sprintf("gen-b=%d", gen)
			for _, s := range []*tacacstest.Server{tcpSrv, tlsSrv} {
				s.SetUser("ops", pw, argA, argB, "priv-lvl=15")
				s.SetEnablePassword(en)
			}
		}
		applyGeneration(activeGen)

		tcpSrv.Start()
		tlsSrv.Start()

		clients := make([]*tacacsDSTClient, 4)
		for i := range clients {
			clients[i] = &tacacsDSTClient{
				id:      i,
				useTLS:  i%2 == 1,
				rng:     rand.New(rand.NewPCG(seed, uint64(0x0049+i))),
				nextSID: uint32((i + 1) * 10000),
			}
		}

		ensureConn := func(c *tacacsDSTClient) (net.Conn, bool) {
			if c.conn != nil {
				return c.conn, true
			}
			c.reconnects++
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

		exchange := func(c *tacacsDSTClient, conn net.Conn, hdr tacacstest.Header, body []byte) (tacacstest.Header, []byte, bool) {
			secret := tcpSecret
			hdr.Flags |= tacacstest.FlagSingleConnect
			if c.useTLS {
				secret = ""
				hdr.Flags |= tacacstest.FlagUnencrypted
			}
			wire, err := tacacstest.MarshalPacket(hdr, secret, body)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := conn.Write(wire); err != nil {
				c.resetConn()
				return tacacstest.Header{}, nil, false
			}
			rh, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
			_ = conn.SetDeadline(time.Time{})
			if err != nil {
				c.resetConn()
				return tacacstest.Header{}, nil, false
			}
			if rh.SessionID != hdr.SessionID || rh.SeqNo != hdr.SeqNo+1 || rh.Type != hdr.Type {
				t.Fatalf("corrupted TACACS+ reply header on client %d (tls=%v): got %+v for req %+v",
					c.id, c.useTLS, rh, hdr)
			}
			if c.useTLS && rh.Flags&tacacstest.FlagUnencrypted == 0 {
				t.Fatalf("TLS 1.3 reply missing FlagUnencrypted: %+v", rh)
			}
			return rh, tacacstest.CryptBody(rh, secret, frame[tacacstest.HeaderLength:]), true
		}

		ver0 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)
		ver1 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne)

		runClientOp := func(c *tacacsDSTClient, opKind int, gen int) bool {
			conn, ok := ensureConn(c)
			if !ok {
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|dial-fail", time.Since(epoch).Milliseconds(), c.id))
				return false
			}
			curPW := fmt.Sprintf("pw-g%d", gen)
			curEN := fmt.Sprintf("en-g%d", gen)

			switch opKind {
			case 0: // Multiplexed 2-session ASCII login + Enable interleaved on one connection
				c.nextSID += 2
				sidLogin, sidEnable := c.nextSID-1, c.nextSID
				bLogin1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin}).MarshalBinary()
				_, rb1, ok := exchange(c, conn, tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 1, SessionID: sidLogin}, bLogin1)
				if !ok {
					return false
				}
				if rep, err := tacacstest.ParseAuthenReply(rb1); err != nil || rep.Status != tacacstest.AuthenStatusGetUser {
					t.Fatalf("ASCII GetUser corrupted: (%+v, %v)", rep, err)
				}

				bEn1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceEnable, User: "ops"}).MarshalBinary()
				_, rbEn1, ok := exchange(c, conn, tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 1, SessionID: sidEnable}, bEn1)
				if !ok {
					return false
				}
				if rep, err := tacacstest.ParseAuthenReply(rbEn1); err != nil || rep.Status != tacacstest.AuthenStatusGetPass {
					t.Fatalf("Enable GetPass corrupted: (%+v, %v)", rep, err)
				}

				bLogin2, _ := (tacacstest.AuthenContinue{UserMsg: "ops"}).MarshalBinary()
				_, rb2, ok := exchange(c, conn, tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 3, SessionID: sidLogin}, bLogin2)
				if !ok {
					return false
				}
				if rep, err := tacacstest.ParseAuthenReply(rb2); err != nil || rep.Status != tacacstest.AuthenStatusGetPass {
					t.Fatalf("ASCII GetPass corrupted: (%+v, %v)", rep, err)
				}

				bEn2, _ := (tacacstest.AuthenContinue{UserMsg: curEN}).MarshalBinary()
				_, rbEn2, ok := exchange(c, conn, tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 3, SessionID: sidEnable}, bEn2)
				if !ok {
					return false
				}
				if rep, err := tacacstest.ParseAuthenReply(rbEn2); err != nil || rep.Status != tacacstest.AuthenStatusPass {
					t.Fatalf("Enable final status = (%+v, %v), want Pass", rep, err)
				}

				bLogin3, _ := (tacacstest.AuthenContinue{UserMsg: curPW}).MarshalBinary()
				_, rb3, ok := exchange(c, conn, tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 5, SessionID: sidLogin}, bLogin3)
				if !ok {
					return false
				}
				if rep, err := tacacstest.ParseAuthenReply(rb3); err != nil || rep.Status != tacacstest.AuthenStatusPass {
					t.Fatalf("ASCII final status = (%+v, %v), want Pass", rep, err)
				}
				c.verifiedOK += 2
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|mux-ascii-ok|gen=%d", time.Since(epoch).Milliseconds(), c.id, gen))
				return true

			case 1: // CHAP authentication
				c.nextSID++
				pppID := byte(c.nextSID)
				chal := []byte(fmt.Sprintf("dst-chal-%d", c.nextSID))
				sum := md5.Sum(append(append([]byte{pppID}, curPW...), chal...))
				chapPayload := append(append([]byte{pppID}, chal...), sum[:]...)
				body, _ := (tacacstest.AuthenStart{
					Action:  tacacstest.AuthenActionLogin,
					Type:    tacacstest.AuthenTypeCHAP,
					Service: tacacstest.AuthenServiceLogin,
					User:    "ops",
					Data:    chapPayload,
				}).MarshalBinary()
				_, rb, ok := exchange(c, conn, tacacstest.Header{Version: ver1, Type: tacacstest.TypeAuthentication, SeqNo: 1, SessionID: c.nextSID}, body)
				if !ok {
					return false
				}
				if rep, err := tacacstest.ParseAuthenReply(rb); err != nil || rep.Status != tacacstest.AuthenStatusPass {
					t.Fatalf("CHAP reply = (%+v, %v), want Pass", rep, err)
				}
				c.verifiedOK++
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|chap-ok|gen=%d", time.Since(epoch).Milliseconds(), c.id, gen))
				return true

			case 2: // Authorization verifying atomic user generation AV-pairs
				c.nextSID++
				body, _ := (tacacstest.AuthorRequest{
					AuthenMethod:  0x06,
					PrivLevel:     15,
					AuthenType:    tacacstest.AuthenTypeASCII,
					AuthenService: tacacstest.AuthenServiceLogin,
					User:          "ops",
					Args:          []string{"service=shell"},
				}).MarshalBinary()
				_, rb, ok := exchange(c, conn, tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthorization, SeqNo: 1, SessionID: c.nextSID}, body)
				if !ok {
					return false
				}
				resp, err := tacacstest.ParseAuthorResponse(rb)
				if err != nil || resp.Status != tacacstest.AuthorStatusPassAdd {
					t.Fatalf("Author reply = (%+v, %v), want PassAdd", resp, err)
				}
				seenGen, valid := parseTACACSGenArgs(resp.Args)
				if !valid || seenGen < 1 || seenGen > activeGen {
					t.Fatalf("torn or invalid AuthorResponse.Args: %v (activeGen=%d)", resp.Args, activeGen)
				}
				if seenGen > c.maxSeenGen {
					c.maxSeenGen = seenGen
				}
				c.verifiedOK++
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|author-gen=%d", time.Since(epoch).Milliseconds(), c.id, seenGen))
				return true

			default: // Accounting Start / Stop
				c.nextSID++
				flag := tacacstest.AcctFlagStart
				if c.nextSID%2 == 1 {
					flag = tacacstest.AcctFlagStop
				}
				body, _ := (tacacstest.AcctRequest{
					Flags: flag,
					User:  "ops",
					Args:  []string{fmt.Sprintf("task_id=%d", c.nextSID)},
				}).MarshalBinary()
				_, rb, ok := exchange(c, conn, tacacstest.Header{Version: ver0, Type: tacacstest.TypeAccounting, SeqNo: 1, SessionID: c.nextSID}, body)
				if !ok {
					return false
				}
				if rep, err := tacacstest.ParseAcctReply(rb); err != nil || rep.Status != tacacstest.AcctStatusSuccess {
					t.Fatalf("Acct reply = (%+v, %v), want Success", rep, err)
				}
				c.verifiedOK++
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|acct-ok", time.Since(epoch).Milliseconds(), c.id))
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
				_ = runClientOp(c, op, activeGen)
			}
			time.Sleep(10 * time.Millisecond)
			synctest.Wait()
		}

		// Heal the stream network and verify full AAA convergence across all 4 clients.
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

		for _, c := range clients {
			for op := range 4 {
				if !runClientOp(c, op, activeGen) {
					t.Fatalf("healed TACACS+ client %d (tls=%v) failed op %d", c.id, c.useTLS, op)
				}
			}
			if c.maxSeenGen != activeGen {
				t.Fatalf("healed TACACS+ client %d converged to gen %d, want %d", c.id, c.maxSeenGen, activeGen)
			}
			c.resetConn()
		}
		synctest.Wait()

		res.reqCount = tcpSrv.RequestCount() + tlsSrv.RequestCount()
		res.netStats = vnet.StreamStats()
		res.tcpStats = tcpLn.Stats()
		res.tlsStats = tlsLn.Stats()

		closeStart := time.Now()
		tcpSrv.Close()
		tlsSrv.Close()
		_ = vnet.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("TACACS+ Close waited %v virtual time, want 0", d)
		}
	})

	return res
}

func checkTACACSChaosSeed(t *testing.T, seed uint64, steps int) {
	t.Helper()
	r1 := runTACACSDST(t, seed, steps)
	r2 := runTACACSDST(t, seed, steps)
	if r1.reqCount != r2.reqCount || r1.netStats != r2.netStats || r1.tcpStats != r2.tcpStats || r1.tlsStats != r2.tlsStats {
		t.Fatalf("seed %d TACACS+ stats diverged:\nrun1=(%d, %+v, %+v, %+v)\nrun2=(%d, %+v, %+v, %+v)",
			seed, r1.reqCount, r1.netStats, r1.tcpStats, r1.tlsStats,
			r2.reqCount, r2.netStats, r2.tcpStats, r2.tlsStats)
	}
	if !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d TACACS+ trace diverged (len %d vs %d)", seed, len(r1.trace), len(r2.trace))
	}
}

func TestDSTTACACSChaos(t *testing.T) {
	silenceStdLog(t)

	t.Run("SeedReplayAndChaosRapid", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			seed := rapid.Uint64().Draw(rt, "seed")
			steps := rapid.IntRange(10, 18).Draw(rt, "steps")
			checkTACACSChaosSeed(t, seed, steps)
		})
	})

	t.Run("ConcurrentClientGoroutinesSingleConnect", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const secret = "concurrent-tacacs-key"
			ln := wiretest.NewStreamListener(20261220, wiretest.StreamConfig{
				MinDelay:          time.Millisecond,
				MaxDelay:          3 * time.Millisecond,
				MinSegment:        1,
				MaxSegment:        24,
				DisconnectRate:    0.30,
				MinDisconnectByte: 5,
				MaxDisconnectByte: 120,
				ResetRate:         0.50,
				Direction:         wiretest.DirInbound,
			})
			defer ln.Close()

			srv := tacacstest.NewUnstartedServer(t)
			srv.Listener = ln
			srv.Secret = secret
			srv.SetUser("ops", "s3cr3t", "gen-a=99", "gen-b=99", "priv-lvl=15")
			srv.Start()
			defer srv.Close()

			ver0 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)
			var wg sync.WaitGroup
			for cid := range 4 {
				wg.Add(1)
				go func(cid int) {
					defer wg.Done()
					for iter := 1; iter <= 4; iter++ {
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
							sid := uint32(cid*1000 + iter*10 + attempt)

							b1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin, User: "ops"}).MarshalBinary()
							w1, _ := tacacstest.MarshalPacket(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: tacacstest.FlagSingleConnect, SessionID: sid}, secret, b1)
							if _, err := c.Write(w1); err != nil {
								_ = c.Close()
								continue
							}
							if _, _, err := tacacstest.ReadPacketFrame(c, tacacstest.MaxBodyLength); err != nil {
								_ = c.Close()
								continue
							}

							b2, _ := (tacacstest.AuthenContinue{UserMsg: "s3cr3t"}).MarshalBinary()
							w2, _ := tacacstest.MarshalPacket(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 3, Flags: tacacstest.FlagSingleConnect, SessionID: sid}, secret, b2)
							if _, err := c.Write(w2); err != nil {
								_ = c.Close()
								continue
							}
							rh2, frame, err := tacacstest.ReadPacketFrame(c, tacacstest.MaxBodyLength)
							if err != nil {
								_ = c.Close()
								continue
							}
							rep2, err := tacacstest.ParseAuthenReply(tacacstest.CryptBody(rh2, secret, frame[tacacstest.HeaderLength:]))
							if err != nil || rep2.Status != tacacstest.AuthenStatusPass {
								_ = c.Close()
								t.Errorf("client %d unexpected AuthenReply: (%+v, %v)", cid, rep2, err)
								return
							}

							// Follow up with Authorization on the same Single-Connect socket.
							ab, _ := (tacacstest.AuthorRequest{User: "ops", Args: []string{"service=shell"}}).MarshalBinary()
							aw, _ := tacacstest.MarshalPacket(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthorization, SeqNo: 1, Flags: tacacstest.FlagSingleConnect, SessionID: sid + 50000}, secret, ab)
							if _, err := c.Write(aw); err != nil {
								_ = c.Close()
								continue
							}
							rah, frame, err := tacacstest.ReadPacketFrame(c, tacacstest.MaxBodyLength)
							_ = c.Close()
							if err != nil {
								continue
							}
							aresp, err := tacacstest.ParseAuthorResponse(tacacstest.CryptBody(rah, secret, frame[tacacstest.HeaderLength:]))
							if err == nil && aresp.Status == tacacstest.AuthorStatusPassAdd {
								if g, ok := parseTACACSGenArgs(aresp.Args); ok && g == 99 {
									succeeded = true
									break
								}
							}
						}
						if !succeeded {
							t.Errorf("concurrent TACACS+ client %d iter %d failed to complete Single-Connect AAA", cid, iter)
							return
						}
					}
				}(cid)
			}
			wg.Wait()
		})
	})
}

func FuzzDSTTACACSChaos(f *testing.F) {
	f.Add(uint64(1), uint8(12))
	f.Add(uint64(20261220), uint8(15))
	f.Add(uint64(0x89079887), uint8(16))
	f.Fuzz(func(t *testing.T, seed uint64, rawSteps uint8) {
		silenceStdLog(t)
		steps := 10 + int(rawSteps%10)
		checkTACACSChaosSeed(t, seed, steps)
	})
}
