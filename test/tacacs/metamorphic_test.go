package tacacs_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"fmt"
	"net"
	"reflect"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/tacacstest"
	"github.com/amikai/testkit/wiretest"
)

type decodedTACACSFrame struct {
	hdr  tacacstest.Header
	body []byte
}

// TestMetamorphicTACACSStreamSegmentationAndPipelining verifies that a
// pipelined Single-Connect stream carrying ASCII multi-step, PAP, CHAP,
// Authorization, and Accounting packets produces byte-for-byte identical
// deobfuscated replies under coalesced writes, 1-byte extreme fragmentation,
// and random prime chunk sizes.
func TestMetamorphicTACACSStreamSegmentationAndPipelining(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			const secret = "meta-seg-secret"
			randSeg := rapid.IntRange(2, 31).Draw(rt, "randSeg")
			pw := rapid.SampledFrom([]string{"pw-alpha", "s3cr3t-long-pass", "x"}).Draw(rt, "pw")
			chal := []byte(rapid.SampledFrom([]string{"c", "challenge-16byte", "xyz"}).Draw(rt, "chal"))

			ver0 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)
			ver1 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne)
			flags := tacacstest.FlagSingleConnect

			var frames [][]byte
			mustFrame := func(h tacacstest.Header, b []byte) {
				w, err := tacacstest.MarshalPacket(h, secret, b)
				if err != nil {
					rt.Fatal(err)
				}
				frames = append(frames, w)
			}

			// Session 10: 3-step ASCII login (empty user -> "alice" -> pw).
			s10Start, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin}).MarshalBinary()
			mustFrame(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: 10}, s10Start)
			s10User, _ := (tacacstest.AuthenContinue{UserMsg: "alice"}).MarshalBinary()
			mustFrame(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 3, Flags: flags, SessionID: 10}, s10User)
			s10Pass, _ := (tacacstest.AuthenContinue{UserMsg: pw}).MarshalBinary()
			mustFrame(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 5, Flags: flags, SessionID: 10}, s10Pass)

			// Session 20: PAP login.
			s20Body, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypePAP, Service: tacacstest.AuthenServiceLogin, User: "alice", Data: []byte(pw)}).MarshalBinary()
			mustFrame(tacacstest.Header{Version: ver1, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: 20}, s20Body)

			// Session 30: CHAP login.
			sum := md5.Sum(append(append([]byte{0x09}, pw...), chal...))
			chapBytes := append(append([]byte{0x09}, chal...), sum[:]...)
			s30Body, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeCHAP, Service: tacacstest.AuthenServiceLogin, User: "alice", Data: chapBytes}).MarshalBinary()
			mustFrame(tacacstest.Header{Version: ver1, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: 30}, s30Body)

			// Session 40: Authorization.
			s40Body, _ := (tacacstest.AuthorRequest{User: "alice", Args: []string{"service=shell", "cmd=show"}}).MarshalBinary()
			mustFrame(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthorization, SeqNo: 1, Flags: flags, SessionID: 40}, s40Body)

			// Session 50: Accounting.
			s50Body, _ := (tacacstest.AcctRequest{Flags: tacacstest.AcctFlagStart, User: "alice", Args: []string{"task_id=50"}}).MarshalBinary()
			mustFrame(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAccounting, SeqNo: 1, Flags: flags, SessionID: 50}, s50Body)

			pipeline := bytes.Join(frames, nil)

			runWithFault := func(fault wiretest.StreamFault, byteByByteWrite bool) ([]decodedTACACSFrame, int) {
				rawLn := wiretest.NewPipeListener()
				var ln net.Listener = rawLn
				var dial func(context.Context, string, string) (net.Conn, error) = rawLn.DialContext
				if fault != (wiretest.StreamFault{}) {
					fln := wiretest.WrapListener(rawLn, fault)
					ln = fln
					dial = fln.DialContext
				}

				srv := tacacstest.NewUnstartedServer(nil)
				srv.Listener = ln
				srv.Secret = secret
				srv.SetUser("alice", pw, "service=shell", "priv-lvl=15")
				srv.Start()
				defer srv.Close()

				conn, err := dial(context.Background(), "tcp", srv.Addr)
				if err != nil {
					rt.Fatalf("DialContext: %v", err)
				}
				defer conn.Close()

				writeErrCh := make(chan error, 1)
				go func() {
					if !byteByByteWrite {
						_, err := conn.Write(pipeline)
						writeErrCh <- err
						return
					}
					for i := range pipeline {
						if _, err := conn.Write(pipeline[i : i+1]); err != nil {
							writeErrCh <- err
							return
						}
					}
					writeErrCh <- nil
				}()

				out := make([]decodedTACACSFrame, len(frames))
				for i := range frames {
					rh, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
					if err != nil {
						rt.Fatalf("read reply[%d]: %v", i, err)
					}
					out[i] = decodedTACACSFrame{
						hdr:  rh,
						body: tacacstest.CryptBody(rh, secret, frame[tacacstest.HeaderLength:]),
					}
				}
				if werr := <-writeErrCh; werr != nil {
					rt.Fatalf("pipeline write failed: %v", werr)
				}
				return out, srv.RequestCount()
			}

			baseOut, baseCnt := runWithFault(wiretest.StreamFault{}, false)
			oneByteOut, oneByteCnt := runWithFault(wiretest.StreamFault{
				MaxSegment: 1,
				Direction:  wiretest.DirBoth,
			}, true)
			randSegOut, randSegCnt := runWithFault(wiretest.StreamFault{
				MaxSegment: randSeg,
				Delay:      time.Millisecond,
				Direction:  wiretest.DirBoth,
			}, false)

			if baseCnt != len(frames) || oneByteCnt != baseCnt || randSegCnt != baseCnt {
				rt.Fatalf("RequestCount mismatch: base=%d oneByte=%d randSeg=%d", baseCnt, oneByteCnt, randSegCnt)
			}
			if !reflect.DeepEqual(baseOut, oneByteOut) {
				rt.Fatalf("1-byte stream segmentation diverged from coalesced pipeline")
			}
			if !reflect.DeepEqual(baseOut, randSegOut) {
				rt.Fatalf("random %d-byte segmentation diverged from coalesced pipeline", randSeg)
			}
		})
	})
}

// TestMetamorphicTACACSTCPMD5VsTLS13UnencryptedEquivalence verifies that the
// exact same AAA workload produces identical protocol decisions and payloads
// over RFC 8907 MD5-obfuscated TCP and RFC 9887 FlagUnencrypted TLS 1.3.
func TestMetamorphicTACACSTCPMD5VsTLS13UnencryptedEquivalence(t *testing.T) {
	cert, pool := getRapidTACACSTLS()

	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			alicePW := rapid.SampledFrom([]string{"alice-1", "alice-2"}).Draw(rt, "alicePW")
			enablePW := rapid.SampledFrom([]string{"en-1", "en-2"}).Draw(rt, "enablePW")
			priv := uint8(rapid.IntRange(1, 15).Draw(rt, "priv"))

			type opSpec struct {
				kind int
				user string
				good bool
			}
			opCount := rapid.IntRange(4, 8).Draw(rt, "opCount")
			ops := make([]opSpec, opCount)
			for i := range ops {
				ops[i] = opSpec{
					kind: rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("kind_%d", i)),
					user: rapid.SampledFrom([]string{"alice", "missing"}).Draw(rt, fmt.Sprintf("user_%d", i)),
					good: rapid.Bool().Draw(rt, fmt.Sprintf("good_%d", i)),
				}
			}

			runWorkload := func(useTLS bool) [][]byte {
				ln := wiretest.NewPipeListener()
				srv := tacacstest.NewUnstartedServer(nil)
				srv.Listener = ln
				secret := "tcp-md5-key"
				baseFlags := tacacstest.FlagSingleConnect
				if useTLS {
					secret = ""
					baseFlags |= tacacstest.FlagUnencrypted
					srv.AllowUnencrypted = true
					srv.TLS = &tls.Config{
						Certificates:           []tls.Certificate{cert},
						SessionTicketsDisabled: true,
						MinVersion:             tls.VersionTLS13,
					}
				} else {
					srv.Secret = secret
				}
				srv.SetUser("alice", alicePW, "service=shell", fmt.Sprintf("priv-lvl=%d", priv))
				srv.SetEnablePassword(enablePW)
				srv.Start()
				defer srv.Close()

				raw, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
				if err != nil {
					rt.Fatal(err)
				}
				var conn net.Conn = raw
				if useTLS {
					tc := tls.Client(raw, &tls.Config{
						RootCAs:    pool,
						ServerName: "localhost",
						MinVersion: tls.VersionTLS13,
					})
					if err := tc.Handshake(); err != nil {
						_ = raw.Close()
						rt.Fatal(err)
					}
					conn = tc
				}
				defer conn.Close()

				xchg := func(h tacacstest.Header, body []byte) []byte {
					w, err := tacacstest.MarshalPacket(h, secret, body)
					if err != nil {
						rt.Fatal(err)
					}
					if _, err := conn.Write(w); err != nil {
						rt.Fatal(err)
					}
					rh, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
					if err != nil {
						rt.Fatal(err)
					}
					return tacacstest.CryptBody(rh, secret, frame[tacacstest.HeaderLength:])
				}

				ver0 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)
				ver1 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne)
				var replies [][]byte

				for idx, op := range ops {
					sid := uint32(100 + idx)
					pw := "wrong"
					if op.good {
						pw = alicePW
					}
					switch op.kind {
					case 0: // ASCII login
						b1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin, User: op.user}).MarshalBinary()
						replies = append(replies, xchg(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: baseFlags, SessionID: sid}, b1))
						b2, _ := (tacacstest.AuthenContinue{UserMsg: pw}).MarshalBinary()
						replies = append(replies, xchg(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 3, Flags: baseFlags, SessionID: sid}, b2))
					case 1: // Enable
						epw := "bad-en"
						if op.good {
							epw = enablePW
						}
						b1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceEnable, User: op.user}).MarshalBinary()
						replies = append(replies, xchg(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: baseFlags, SessionID: sid}, b1))
						b2, _ := (tacacstest.AuthenContinue{UserMsg: epw}).MarshalBinary()
						replies = append(replies, xchg(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthentication, SeqNo: 3, Flags: baseFlags, SessionID: sid}, b2))
					case 2: // PAP
						b1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypePAP, Service: tacacstest.AuthenServiceLogin, User: op.user, Data: []byte(pw)}).MarshalBinary()
						replies = append(replies, xchg(tacacstest.Header{Version: ver1, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: baseFlags, SessionID: sid}, b1))
					case 3: // Authorization
						b1, _ := (tacacstest.AuthorRequest{User: op.user, Args: []string{"service=shell"}}).MarshalBinary()
						replies = append(replies, xchg(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAuthorization, SeqNo: 1, Flags: baseFlags, SessionID: sid}, b1))
					default: // Accounting
						b1, _ := (tacacstest.AcctRequest{Flags: tacacstest.AcctFlagStop, User: op.user, Args: []string{"task_id=1"}}).MarshalBinary()
						replies = append(replies, xchg(tacacstest.Header{Version: ver0, Type: tacacstest.TypeAccounting, SeqNo: 1, Flags: baseFlags, SessionID: sid}, b1))
					}
				}
				return replies
			}

			tcpReplies := runWorkload(false)
			tlsReplies := runWorkload(true)
			if !reflect.DeepEqual(tcpReplies, tlsReplies) {
				rt.Fatalf("TCP MD5 vs TLS 1.3 unencrypted AAA replies diverged:\ntcp=%x\ntls=%x", tcpReplies, tlsReplies)
			}
		})
	})
}

// TestMetamorphicTACACSMultiplexedInterleavingInvariance verifies that
// interleaving multiple multi-step ASCII sessions in arbitrary topological
// order on a single multiplexed connection produces identical per-session
// replies as executing each session isolated on its own connection.
func TestMetamorphicTACACSMultiplexedInterleavingInvariance(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			const secret = "interleave-secret"
			ver := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)

			type packetStep struct {
				seq  uint8
				body []byte
			}
			const numSessions = 3
			sessions := make([][]packetStep, numSessions)
			for s := range numSessions {
				prefill := rapid.Bool().Draw(rt, fmt.Sprintf("prefill_%d", s))
				user := rapid.SampledFrom([]string{"alice", "bob", "unknown"}).Draw(rt, fmt.Sprintf("user_%d", s))
				pw := rapid.SampledFrom([]string{"pw-a", "pw-b", "wrong"}).Draw(rt, fmt.Sprintf("pw_%d", s))
				if prefill {
					b1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin, User: user}).MarshalBinary()
					b2, _ := (tacacstest.AuthenContinue{UserMsg: pw}).MarshalBinary()
					sessions[s] = []packetStep{{1, b1}, {3, b2}}
				} else {
					b1, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin}).MarshalBinary()
					b2, _ := (tacacstest.AuthenContinue{UserMsg: user}).MarshalBinary()
					b3, _ := (tacacstest.AuthenContinue{UserMsg: pw}).MarshalBinary()
					sessions[s] = []packetStep{{1, b1}, {3, b2}, {5, b3}}
				}
			}

			ln := wiretest.NewPipeListener()
			srv := tacacstest.NewUnstartedServer(nil)
			srv.Listener = ln
			srv.Secret = secret
			srv.SetUser("alice", "pw-a")
			srv.SetUser("bob", "pw-b")
			srv.Start()
			defer srv.Close()

			sendStep := func(conn net.Conn, sid uint32, st packetStep) tacacstest.AuthenReply {
				w, err := tacacstest.MarshalPacket(tacacstest.Header{
					Version:   ver,
					Type:      tacacstest.TypeAuthentication,
					SeqNo:     st.seq,
					Flags:     tacacstest.FlagSingleConnect,
					SessionID: sid,
				}, secret, st.body)
				if err != nil {
					rt.Fatal(err)
				}
				if _, err := conn.Write(w); err != nil {
					rt.Fatal(err)
				}
				rh, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
				if err != nil {
					rt.Fatal(err)
				}
				rep, err := tacacstest.ParseAuthenReply(tacacstest.CryptBody(rh, secret, frame[tacacstest.HeaderLength:]))
				if err != nil {
					rt.Fatal(err)
				}
				return rep
			}

			// 1. Sequential isolated execution on separate connections.
			isolated := make([][]tacacstest.AuthenReply, numSessions)
			for s := range numSessions {
				c, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
				if err != nil {
					rt.Fatal(err)
				}
				for _, st := range sessions[s] {
					isolated[s] = append(isolated[s], sendStep(c, uint32(10+s), st))
				}
				_ = c.Close()
			}

			// 2. Randomized interleaved execution on a single multiplexed connection.
			muxConn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
			if err != nil {
				rt.Fatal(err)
			}
			defer muxConn.Close()

			cursors := make([]int, numSessions)
			interleaved := make([][]tacacstest.AuthenReply, numSessions)
			for {
				var ready []int
				for s := range numSessions {
					if cursors[s] < len(sessions[s]) {
						ready = append(ready, s)
					}
				}
				if len(ready) == 0 {
					break
				}
				pick := ready[rapid.IntRange(0, len(ready)-1).Draw(rt, "pickSess")]
				st := sessions[pick][cursors[pick]]
				cursors[pick]++
				interleaved[pick] = append(interleaved[pick], sendStep(muxConn, uint32(100+pick), st))
			}

			if !reflect.DeepEqual(isolated, interleaved) {
				rt.Fatalf("multiplexed interleaving altered per-session replies:\nisolated=%+v\ninterleaved=%+v",
					isolated, interleaved)
			}
		})
	})
}
