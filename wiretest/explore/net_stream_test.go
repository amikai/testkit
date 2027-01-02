package explore_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/dnstest"
	"github.com/amikai/antlion/internal/leaktest"
	"github.com/amikai/antlion/wiretest"
	"github.com/amikai/antlion/wiretest/explore"
)

func TestDNSTestUDPToTCPFallbackRetryOnlySecondFault(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	buildQuery := func(txID uint16) []byte {
		msg := dnstest.Message{
			Header: dnstest.Header{
				ID:               txID,
				RecursionDesired: true,
			},
			Questions: []dnstest.Question{{
				Name:  "svc.example.test.",
				Type:  dnstest.TypeA,
				Class: dnstest.ClassIN,
			}},
		}
		wire, err := msg.MarshalBinary()
		if err != nil {
			panic(err)
		}
		return wire
	}

	queryUDP := func(ctx context.Context, dial *wiretest.Host, addr string, wire []byte) (dnstest.Message, error) {
		conn, err := dial.DialContext(ctx, "udp", addr)
		if err != nil {
			return dnstest.Message{}, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := conn.Write(wire); err != nil {
			return dnstest.Message{}, err
		}
		var buf [512]byte
		n, err := conn.Read(buf[:])
		if err != nil {
			return dnstest.Message{}, err
		}
		msg, err := dnstest.ParseMessage(buf[:n])
		if err != nil {
			return dnstest.Message{}, err
		}
		if msg.Header.Truncated || len(msg.Answers) == 0 {
			return dnstest.Message{}, errors.New("truncated or empty UDP answer")
		}
		return msg, nil
	}

	queryTCP := func(ctx context.Context, dial *wiretest.Host, addr string, wire []byte) (dnstest.Message, error) {
		conn, err := dial.DialContext(ctx, "tcp", addr)
		if err != nil {
			return dnstest.Message{}, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(100 * time.Millisecond))

		var frame []byte
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(wire)))
		frame = append(frame, wire...)
		if _, err := conn.Write(frame); err != nil {
			return dnstest.Message{}, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return dnstest.Message{}, err
		}
		respBuf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
		if _, err := io.ReadFull(conn, respBuf); err != nil {
			return dnstest.Message{}, err
		}
		return dnstest.ParseMessage(respBuf)
	}

	runDNS := func(x *explore.T, tcpAttempts int) {
		vnet := wiretest.NewNet(1)
		x.Cleanup(func() { _ = vnet.Close() })

		udpConn := vnet.MustListenPacket("udp", "10.0.0.53:53")
		tcpLn := vnet.MustListen("tcp", "10.0.0.53:53")

		x.HookPackets(vnet,
			explore.WithPacketServers(udpConn.LocalAddr()),
			explore.WithPacketFaults(explore.PacketDrop(), explore.PacketTruncate(8)),
		)
		x.HookAccept(vnet,
			explore.WithAcceptFaults(explore.AcceptReset()),
		)

		srv := dnstest.NewUnstartedServer(x)
		srv.PacketConn = udpConn
		srv.Listener = tcpLn
		srv.SetRecords("svc.example.test.", dnstest.RecordA("svc.example.test.", "10.0.0.99", 60))
		srv.Start()

		tcpRecovered := x.Goal("dns-tcp-fallback-after-reset")
		dial := vnet.NewHost("10.0.0.10")
		wire := buildQuery(0x4242)

		msg, err := queryUDP(x.Context(), dial, srv.Addr, wire)
		if err != nil {
			for attempt := range tcpAttempts {
				msg, err = queryTCP(x.Context(), dial, srv.Addr, wire)
				if err == nil {
					if attempt > 0 {
						tcpRecovered.Reach()
					}
					break
				}
			}
		}
		if err != nil {
			x.Fatalf("DNS lookup failed: %v", err)
		}
		if len(msg.Answers) != 1 || net.IP(msg.Answers[0].Data).String() != "10.0.0.99" {
			x.Fatalf("unexpected DNS answers: %+v", msg.Answers)
		}
	}

	_, err := explore.Check(t, func(x *explore.T) {
		runDNS(x, 1)
	})
	var expErr *explore.Error
	if !errors.As(err, &expErr) {
		t.Fatalf("DNS 1-attempt TCP fallback err = %v, want *explore.Error", err)
	}
	failPlan := expErr.Failures[0].Plan
	if failPlan.Len() != 2 {
		t.Fatalf("failPlan = %s, want 2-fault UDP + TCP fallback plan", failPlan)
	}
	wantTCPStep := explore.Step{Site: "tcp:10.0.0.10->10.0.0.53:53", At: 1, Action: "reset"}
	if !slices.Contains(failPlan.Steps(), wantTCPStep) {
		t.Fatalf("failPlan = %s, want retry-only tcp accept reset step %+v", failPlan, wantTCPStep)
	}

	rep := explore.Run(t, func(x *explore.T) {
		runDNS(x, 2)
	})
	if rep.Sometimes["dns-tcp-fallback-after-reset"].TrueCount == 0 {
		t.Fatalf("expected dns-tcp-fallback-after-reset goal to be reached: %+v", rep.Sometimes)
	}
}

func TestCustomBatchServerCatchesInjectedTwoFaultRetryBug(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	runBatchScenario := func(x *explore.T, preserveIDOnSecondFault bool) {
		vnet := wiretest.NewNet(1)
		x.Cleanup(func() { _ = vnet.Close() })

		ln := vnet.MustListen("tcp", "10.0.0.20:9000")
		x.Cleanup(func() { _ = ln.Close() })

		var (
			docs    []string
			seenIDs = make(map[string]bool)
		)

		type rpcReq struct {
			conn    *wiretest.StreamConn
			line    string
			replyCh chan string
		}
		reqCh := make(chan rpcReq)
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			for req := range reqCh {
				fields := strings.Fields(req.line)
				if len(fields) != 2 {
					req.replyCh <- "ERR\n"
					continue
				}
				cmd, id := fields[0], fields[1]
				switch cmd {
				case "INSERT":
					op := x.BeginOp("op:insert")
					if op.FailBefore() {
						req.replyCh <- ""
						continue
					}
					if !seenIDs[id] {
						seenIDs[id] = true
						docs = append(docs, id)
					}
					if op.FailAfter() {
						req.conn.DropNext(wiretest.DirOutbound, wiretest.DropReset)
					}
					req.replyCh <- "OK\n"

				case "CHECK":
					if x.Op("op:check", explore.ReadOnly()) == explore.OpFailBefore {
						req.replyCh <- ""
						continue
					}
					if seenIDs[id] {
						req.replyCh <- "FOUND\n"
					} else {
						req.replyCh <- "MISSING\n"
					}
				}
			}
		}()

		acceptDone := make(chan struct{})
		go func() {
			defer close(acceptDone)
			defer close(reqCh)
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				sc := conn.(*wiretest.StreamConn)
				scanner := bufio.NewScanner(sc)
				for scanner.Scan() {
					replyCh := make(chan string, 1)
					reqCh <- rpcReq{conn: sc, line: scanner.Text(), replyCh: replyCh}
					resp := <-replyCh
					if resp == "" {
						_ = sc.Close()
						break
					}
					if _, wErr := sc.Write([]byte(resp)); wErr != nil {
						_ = sc.Close()
						break
					}
				}
				_ = sc.Close()
			}
		}()
		x.Cleanup(func() {
			_ = ln.Close()
			<-acceptDone
			<-srvDone
		})

		dialFn := x.WrapDialContext(
			vnet.NewHost("10.0.0.10").DialContext,
			"client:dial",
			explore.WithDialFaults(explore.DialRefused(), explore.DialTimeout()),
		)

		callRPC := func(line string) (string, error) {
			conn, err := dialFn(x.Context(), "tcp", "10.0.0.20:9000")
			if err != nil {
				return "", err
			}
			defer conn.Close()
			if _, err := conn.Write([]byte(line + "\n")); err != nil {
				return "", err
			}
			r := bufio.NewReader(conn)
			resp, err := r.ReadString('\n')
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(resp), nil
		}

		docID := "order-100"
		succeeded := false
		needReconcile := false

		for attempt := range 4 {
			if needReconcile {
				chk, cErr := callRPC("CHECK " + docID)
				if cErr == nil {
					if chk == "FOUND" {
						succeeded = true
						break
					}
					needReconcile = false
				} else if !preserveIDOnSecondFault {
					docID = fmt.Sprintf("order-100-fallback-%d", attempt)
					needReconcile = false
				} else {
					continue
				}
			}

			resp, err := callRPC("INSERT " + docID)
			if err == nil && resp == "OK" {
				succeeded = true
				break
			}
			needReconcile = true
		}

		if !succeeded {
			x.Fatal("batch client failed to complete insert")
		}
		if len(docs) != 1 {
			x.Fatalf("duplicate documents inserted: %v (want exactly 1)", docs)
		}
	}

	explore.Run(t, func(x *explore.T) {
		runBatchScenario(x, false)
	}, explore.WithMaxFaults(1))

	_, err := explore.Check(t, func(x *explore.T) {
		runBatchScenario(x, false)
	}, explore.WithMaxFaults(2))
	var expErr *explore.Error
	if !errors.As(err, &expErr) {
		t.Fatalf("expected 2-fault bug caught, got err=%v", err)
	}
	f := expErr.Failures[0]
	if f.Plan.Len() != 2 {
		t.Fatalf("counterexample plan = %s, want 2-fault plan\n%s", f.Plan, expErr)
	}

	repReplay, errReplay := explore.Check(t, func(x *explore.T) {
		runBatchScenario(x, false)
	}, explore.WithReplay(f.Plan))
	if errReplay == nil || repReplay.Runs != 1 {
		t.Fatalf("WithReplay(%s) = (runs=%d, err=%v), want 1 failing run", f.Plan, repReplay.Runs, errReplay)
	}

	explore.Run(t, func(x *explore.T) {
		runBatchScenario(x, true)
	}, explore.WithMaxFaults(2))
}

func TestPacketAcceptStreamAndDialFaultVariants(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	t.Run("udp_packet_variants_and_custom_site", func(t *testing.T) {
		rep := explore.Run(t, func(x *explore.T) {
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			srv := vnet.MustListenPacket("udp", "10.0.0.2:7000")
			cli := vnet.MustListenPacket("udp", "10.0.0.1:40001")
			x.Cleanup(func() {
				_ = cli.Close()
				_ = srv.Close()
			})

			x.HookPackets(vnet,
				explore.WithPacketFilter(func(info wiretest.PacketInfo) bool {
					return info.To.Port() == 7000
				}),
				explore.WithPacketSite(func(wiretest.PacketInfo) (string, bool) {
					return "udp:req", true
				}),
				explore.WithPacketFaults(
					explore.PacketDelay(5*time.Millisecond),
					explore.PacketCorrupt(0, 0xff),
					explore.PacketDuplicate(2*time.Millisecond),
					explore.PacketHold(),
					explore.PacketCustom("replace-ping", func(wiretest.PacketInfo) wiretest.PacketAction {
						return wiretest.PacketAction{}.Replace([]byte("ALT!"))
					}),
				),
			)

			if _, err := cli.WriteTo([]byte("PING"), srv.LocalAddr()); err != nil {
				x.Fatalf("WriteTo: %v", err)
			}
			stopRelease := make(chan struct{})
			releaseDone := make(chan struct{})
			go func() {
				defer close(releaseDone)
				select {
				case <-time.After(10 * time.Millisecond):
					vnet.ReleaseAll()
				case <-stopRelease:
				}
			}()

			var buf [16]byte
			_ = srv.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, _, err := srv.ReadFrom(buf[:])
			close(stopRelease)
			<-releaseDone
			if err != nil || n == 0 {
				x.Fatalf("ReadFrom = (%d, %v)", n, err)
			}
		}, explore.WithMaxFaults(1))

		if rep.FaultPlans != 5 {
			t.Fatalf("UDP FaultPlans = %d, want 5", rep.FaultPlans)
		}
	})

	t.Run("accept_variants_with_filter_and_custom_site", func(t *testing.T) {
		rep := explore.Run(t, func(x *explore.T) {
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			ln := vnet.MustListen("tcp", "10.0.0.2:8080")
			x.Cleanup(func() { _ = ln.Close() })

			x.HookAccept(vnet,
				explore.WithAcceptFilter(func(info wiretest.ConnInfo) bool {
					return info.ServerAddr.String() == "10.0.0.2:8080" && info.Seq == 1
				}),
				explore.WithAcceptSite(func(wiretest.ConnInfo) (string, bool) {
					return "tcp:accept", true
				}),
				explore.WithAcceptFaults(
					explore.AcceptClose(),
					explore.AcceptDropInbound(wiretest.DropClose),
					explore.AcceptCutAfterBytes(wiretest.DirOutbound, 2, true),
					explore.AcceptStall(wiretest.DirOutbound),
					explore.AcceptCustom("custom-rst", func(info wiretest.ConnInfo) {
						_ = info.Conn.Reset()
					}),
				),
			)

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(25 * time.Millisecond))
				var in [4]byte
				if _, err := conn.Read(in[:]); err != nil {
					return
				}
				_, _ = conn.Write([]byte("PONG"))
			}()

			conn, err := vnet.DialContext(x.Context(), "tcp", "10.0.0.2:8080")
			if err == nil {
				_ = conn.SetDeadline(time.Now().Add(25 * time.Millisecond))
				_, _ = conn.Write([]byte("PING"))
				var out [4]byte
				_, _ = io.ReadFull(conn, out[:])
				_ = conn.Close()
			}
			<-srvDone
		}, explore.WithMaxFaults(1))

		if rep.FaultPlans != 5 {
			t.Fatalf("Accept FaultPlans = %d, want 5", rep.FaultPlans)
		}
	})

	t.Run("wrap_conn_read_write_faults_and_wrap_dial_context", func(t *testing.T) {
		customErr := errors.New("custom stream failure")
		customDialErr := errors.New("custom dial failure")
		var seenPlans []string

		rep := explore.Run(t, func(x *explore.T) {
			seenPlans = append(seenPlans, x.Plan().String())
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			ln := vnet.MustListen("tcp", "10.0.0.2:9100")
			x.Cleanup(func() { _ = ln.Close() })

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				sc, err := ln.Accept()
				if err != nil {
					return
				}
				defer sc.Close()
				_ = sc.SetDeadline(time.Now().Add(30 * time.Millisecond))
				var req [6]byte
				if _, err := io.ReadFull(sc, req[:]); err != nil {
					return
				}
				_, _ = sc.Write([]byte("ANSWER"))
			}()

			dial := x.WrapDialContext(
				vnet.NewHost("10.0.0.10").DialContext,
				"cli:dial",
				explore.WithDialFilter(func(info explore.DialInfo) bool {
					return info.Address == "10.0.0.2:9100"
				}),
				explore.WithDialFaults(
					explore.DialRefused(),
					explore.DialTimeout(),
					explore.DialCustom("custom", func(context.Context, explore.DialInfo) error {
						return customDialErr
					}),
				),
				explore.WithDialStreamOptions(
					explore.WithTransferFilter(func(info explore.TransferInfo) bool {
						return info.BufLen > 0
					}),
					explore.WithWriteFaults(
						explore.TransferClose(),
						explore.TransferDropSilent(),
						explore.TransferPartialReset(2),
						explore.TransferStall(),
						explore.TransferFail("boom", customErr),
						explore.TransferCustom("custom-write", func(c net.Conn, _ []byte, _ wiretest.Direction) (int, error) {
							_ = c.Close()
							return 0, wiretest.ErrDisconnected
						}),
					),
					explore.WithReadFaults(
						explore.TransferReset(),
					),
				),
			)

			rawConn, err := dial(x.Context(), "tcp", "10.0.0.2:9100")
			if err != nil {
				if steps := x.Plan().Steps(); len(steps) == 1 && steps[0].Site == "cli:dial" && steps[0].At == 1 {
					switch steps[0].Action {
					case "refused":
						if !errors.Is(err, syscall.ECONNREFUSED) {
							x.Fatalf("DialRefused err = %v, want ECONNREFUSED", err)
						}
					case "timeout":
						var ne net.Error
						if !errors.As(err, &ne) || !ne.Timeout() ||
							!errors.Is(err, context.DeadlineExceeded) ||
							!errors.Is(err, os.ErrDeadlineExceeded) {
							x.Fatalf("DialTimeout err = %v, want timeout matching DeadlineExceeded", err)
						}
					case "custom":
						if !errors.Is(err, customDialErr) {
							x.Fatalf("DialCustom err = %v, want customDialErr", err)
						}
					}
				}
				_ = ln.Close()
				<-srvDone
				return
			}

			ec := rawConn.(*explore.Conn)
			if ec.NetConn() == nil || ec.LocalAddr() == nil || ec.RemoteAddr() == nil {
				x.Fatal("WrapConn returned nil NetConn or address")
			}
			if _, ok := vnet.ConnInfo(ec); !ok {
				x.Fatal("vnet.ConnInfo(*explore.Conn) = false, want true via NetConn unwrap")
			}
			if err := ec.SetKeepAlive(true); err != nil {
				x.Fatalf("SetKeepAlive: %v", err)
			}
			if err := ec.SetKeepAlivePeriod(5 * time.Second); err != nil {
				x.Fatalf("SetKeepAlivePeriod: %v", err)
			}
			if err := ec.SetKeepAliveConfig(net.KeepAliveConfig{Enable: false}); err != nil {
				x.Fatalf("SetKeepAliveConfig: %v", err)
			}
			if err := ec.SetLinger(0); err != nil {
				x.Fatalf("SetLinger: %v", err)
			}

			_ = ec.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			_ = ec.SetWriteDeadline(time.Now().Add(30 * time.Millisecond))
			_ = ec.SetDeadline(time.Now().Add(30 * time.Millisecond))

			if _, wErr := ec.Write([]byte("HELLO!")); wErr == nil {
				var resp [6]byte
				_, _ = io.ReadFull(ec, resp[:])
				_ = ec.CloseWrite()
				_ = ec.CloseRead()
			}
			_ = ec.Close()
			_ = ln.Close()
			<-srvDone
		}, explore.WithMaxFaults(1))

		if rep.FaultPlans != 10 {
			t.Fatalf("FaultPlans = %d, want 10 (seen: %v)", rep.FaultPlans, seenPlans)
		}
		// Verify writeSite stayed "cli:dial:conn" even with WithReadFaults enabled.
		wantWrite := explore.MustPlan(explore.Step{Site: "cli:dial:conn", At: 1, Action: "close"}).String()
		if !slices.Contains(seenPlans, wantWrite) {
			t.Fatalf("seenPlans %v missing stable write site %s", seenPlans, wantWrite)
		}
		wantRead := explore.MustPlan(explore.Step{Site: "cli:dial:conn:read", At: 1, Action: "reset"}).String()
		if !slices.Contains(seenPlans, wantRead) {
			t.Fatalf("seenPlans %v missing read site %s", seenPlans, wantRead)
		}
	})
}

func TestWrapDialContextOptionsAndUDPPassthrough(t *testing.T) {
	t.Run("skips_wrapping_udp_packet_conn_for_stream_options", func(t *testing.T) {
		explore.Run(t, func(x *explore.T) {
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			srv := vnet.MustListenPacket("udp", "10.0.0.2:5300")
			x.Cleanup(func() { _ = srv.Close() })

			dial := x.WrapDialContext(
				vnet.NewHost("10.0.0.10").DialContext,
				"udp:dial",
				explore.WithDialFaults(), // 0 args disables dial faults
				explore.WithDialStreamOptions(explore.WithWriteFaults(explore.TransferReset())),
			)
			conn, err := dial(x.Context(), "udp", "10.0.0.2:5300")
			if err != nil {
				x.Fatalf("udp dial: %v", err)
			}
			defer conn.Close()
			if _, ok := conn.(net.PacketConn); !ok {
				x.Fatalf("UDP dial returned %T, want net.PacketConn preserved", conn)
			}
		}, explore.WithAllowNoFaults())
	})

	t.Run("zero_arg_with_dial_faults_and_custom_sites", func(t *testing.T) {
		var seen []string
		rep := explore.Run(t, func(x *explore.T) {
			seen = append(seen, x.Plan().String())
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			ln := vnet.MustListen("tcp", "10.0.0.2:9200")
			x.Cleanup(func() { _ = ln.Close() })
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}()

			dial := x.WrapDialContext(
				vnet.NewHost("10.0.0.10").DialContext,
				"base",
				explore.WithDialFaults(),
				explore.WithDialSite(func(info explore.DialInfo) (string, bool) {
					return "dial:" + info.Address, true
				}),
				explore.WithDialStreamOptions(
					explore.WithTransferSite(func(info explore.TransferInfo) (string, bool) {
						return fmt.Sprintf("tx:%s", string(info.Data)), true
					}),
					explore.WithWriteFaults(explore.TransferReset()),
				),
			)
			c, err := dial(x.Context(), "tcp", "10.0.0.2:9200")
			if err != nil {
				x.Fatalf("dial: %v", err)
			}
			_, _ = c.Write([]byte("PING"))
			_ = c.Close()
		}, explore.WithMaxFaults(1))
		wantTX := explore.MustPlan(explore.Step{Site: "tx:PING", At: 1, Action: "reset"}).String()
		if rep.FaultPlans != 1 || !slices.Contains(seen, wantTX) {
			t.Fatalf("seen=%v FaultPlans=%d, want only %s", seen, rep.FaultPlans, wantTX)
		}
	})
}

func TestDuplicateHookPacketsAndHookAcceptPanic(t *testing.T) {
	t.Run("duplicate_hook_packets", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })
			x.HookPackets(vnet)
			x.HookPackets(vnet)
		}, explore.WithMaxFaults(0))
		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailurePanic || !strings.Contains(expErr.Failures[0].Message, "HookPackets already registered") {
			t.Fatalf("err = %v, want panic for duplicate HookPackets", err)
		}
	})

	t.Run("duplicate_hook_accept", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })
			x.HookAccept(vnet)
			x.HookAccept(vnet)
		}, explore.WithMaxFaults(0))
		var expErr *explore.Error
		if !errors.As(err, &expErr) || expErr.Failures[0].Kind != explore.FailurePanic || !strings.Contains(expErr.Failures[0].Message, "HookAccept already registered") {
			t.Fatalf("err = %v, want panic for duplicate HookAccept", err)
		}
	})

	t.Run("concurrent_hook_packets_and_hook_accept_on_same_net", func(t *testing.T) {
		rep := explore.Run(t, func(x *explore.T) {
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			udpSrv := vnet.MustListenPacket("udp", "10.0.1.1:9000")
			tcpLn := vnet.MustListen("tcp", "10.0.1.1:9001")

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				x.HookPackets(vnet, explore.WithPacketServers(udpSrv.LocalAddr()))
			}()
			go func() {
				defer wg.Done()
				x.HookAccept(vnet, explore.WithAcceptFaults(explore.AcceptClose()))
			}()
			wg.Wait()

			udpCli, err := vnet.DialFromContext(x.Context(), "udp", "10.0.0.10:0", udpSrv.LocalAddr().String())
			if err != nil {
				x.Fatalf("udp dial: %v", err)
			}
			x.Cleanup(func() { _ = udpCli.Close() })
			if _, err := udpCli.Write([]byte("hi")); err != nil {
				x.Fatalf("udp write: %v", err)
			}

			acceptDone := make(chan struct{})
			go func() {
				defer close(acceptDone)
				c, err := tcpLn.Accept()
				if err == nil {
					_ = c.Close()
				}
			}()
			tcpCli, err := vnet.DialFromContext(x.Context(), "tcp", "10.0.0.10:0", tcpLn.Addr().String())
			if err == nil {
				_ = tcpCli.Close()
			}
			<-acceptDone
		}, explore.WithMaxFaults(1))

		if rep.DiscoveredPlans < 2 {
			t.Fatalf("DiscoveredPlans = %d, want at least 2 (UDP + TCP accept)", rep.DiscoveredPlans)
		}
	})
}

func TestTransferPartialResetFallsBackToCloseWhenResetUnsupported(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	t.Run("write_partial_reset_on_net_pipe_closes_connection", func(t *testing.T) {
		explore.Replay(t, explore.MustPlan(explore.Step{Site: "pipe:write", At: 1, Action: "partial-reset:2"}), func(x *explore.T) {
			c1, c2 := net.Pipe()
			x.Cleanup(func() {
				_ = c1.Close()
				_ = c2.Close()
			})
			ec := x.WrapConn(c1, "pipe:write", explore.WithWriteFaults(explore.TransferPartialReset(2)))

			peerCh := make(chan []byte, 1)
			go func() {
				data, _ := io.ReadAll(c2)
				peerCh <- data
			}()

			n, err := ec.Write([]byte("ABCDEF"))
			if n != 2 || !errors.Is(err, syscall.ECONNRESET) {
				x.Fatalf("first Write = (%d, %v), want (2, ECONNRESET)", n, err)
			}
			if _, err2 := ec.Write([]byte("XY")); err2 == nil {
				x.Fatal("expected error on Write after partial-reset")
			}
			got := <-peerCh
			if string(got) != "AB" {
				x.Fatalf("peer received %q, want %q", string(got), "AB")
			}
		})
	})

	t.Run("read_zero_partial_reset_on_net_pipe_closes_connection", func(t *testing.T) {
		explore.Replay(t, explore.MustPlan(explore.Step{Site: "pipe:read:read", At: 1, Action: "partial-reset:0"}), func(x *explore.T) {
			c1, c2 := net.Pipe()
			x.Cleanup(func() {
				_ = c1.Close()
				_ = c2.Close()
			})
			ec := x.WrapConn(c1, "pipe:read",
				explore.WithWriteFaults(),
				explore.WithReadFaults(explore.TransferPartialReset(0)),
			)

			var buf [8]byte
			n, err := ec.Read(buf[:])
			if n != 0 || !errors.Is(err, syscall.ECONNRESET) {
				x.Fatalf("first Read = (%d, %v), want (0, ECONNRESET)", n, err)
			}
			if _, wErr := c2.Write([]byte("PING")); !errors.Is(wErr, io.ErrClosedPipe) {
				x.Fatalf("peer Write after partial-reset = %v, want io.ErrClosedPipe", wErr)
			}
		})
	})
}

func TestConnSurfaceIsPureNetConnPlusTCPForwarding(t *testing.T) {
	connType := reflect.TypeFor[*explore.Conn]()
	for _, banned := range []string{"FaultConn", "Reset", "Fail", "Stall", "DropNext", "SetReadBufferSize"} {
		if _, ok := connType.MethodByName(banned); ok {
			t.Errorf("*explore.Conn unexpectedly exposes wiretest control method %s", banned)
		}
	}
	for _, want := range []string{"NetConn", "CloseRead", "CloseWrite", "SetLinger", "SetKeepAlive", "SetKeepAlivePeriod", "SetKeepAliveConfig"} {
		if _, ok := connType.MethodByName(want); !ok {
			t.Errorf("*explore.Conn missing expected method %s", want)
		}
	}

	explore.Replay(t, explore.Plan{}, func(x *explore.T) {
		p1, p2 := net.Pipe()
		x.Cleanup(func() {
			_ = p1.Close()
			_ = p2.Close()
		})
		ec := x.WrapConn(p1, "plain", explore.WithWriteFaults())
		for name, err := range map[string]error{
			"CloseRead":          ec.CloseRead(),
			"CloseWrite":         ec.CloseWrite(),
			"SetLinger":          ec.SetLinger(0),
			"SetKeepAlive":       ec.SetKeepAlive(true),
			"SetKeepAlivePeriod": ec.SetKeepAlivePeriod(time.Second),
			"SetKeepAliveConfig": ec.SetKeepAliveConfig(net.KeepAliveConfig{}),
		} {
			if !errors.Is(err, errors.ErrUnsupported) {
				x.Fatalf("%s on net.Pipe = %v, want errors.ErrUnsupported", name, err)
			}
		}
	})
}

func TestWithPacketServersBracketsIPv6Hosts(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	var executedPlans []string
	explore.Run(t, func(x *explore.T) {
		executedPlans = append(executedPlans, x.Plan().String())
		vnet := wiretest.NewNet(1)
		x.Cleanup(func() { _ = vnet.Close() })

		srv := vnet.MustListenPacket("udp", "[2001:db8::53]:5353")
		x.Cleanup(func() { _ = srv.Close() })
		x.HookPackets(vnet, explore.WithPacketServers(srv.LocalAddr()))

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			var buf [16]byte
			_ = srv.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
			n, addr, err := srv.ReadFrom(buf[:])
			if err != nil || n == 0 {
				return
			}
			_, _ = srv.WriteTo([]byte("PONG"), addr)
		}()

		cli, err := vnet.NewHost("2001:db8::10").DialContext(x.Context(), "udp", "[2001:db8::53]:5353")
		if err != nil {
			x.Fatalf("DialContext: %v", err)
		}
		_ = cli.SetDeadline(time.Now().Add(25 * time.Millisecond))
		_, _ = cli.Write([]byte("PING"))
		var out [16]byte
		_, _ = cli.Read(out[:])
		_ = cli.Close()
		<-srvDone
	}, explore.WithMaxFaults(1))

	for _, want := range []explore.Plan{
		explore.MustPlan(explore.Step{Site: "udp:[2001:db8::10]->[2001:db8::53]:5353", At: 1, Action: "drop"}),
		explore.MustPlan(explore.Step{Site: "udp:[2001:db8::53]:5353->[2001:db8::10]", At: 1, Action: "drop"}),
	} {
		if !slices.Contains(executedPlans, want.String()) {
			t.Fatalf("executedPlans %v missing bracketed IPv6 site %s", executedPlans, want)
		}
	}
}

func TestWrapConnFaultAttributionSkipsWiretestSubpackages(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	_, err := explore.Check(t, func(x *explore.T) {
		c1, c2 := net.Pipe()
		x.Cleanup(func() {
			_ = c1.Close()
			_ = c2.Close()
		})
		ec := x.WrapConn(c1, "out", explore.WithWriteFaults(explore.TransferReset()))
		fc := wiretest.WrapConn(ec, wiretest.StreamFault{MaxSegment: 4})
		if _, wErr := fc.Write([]byte("HELLO")); wErr != nil {
			x.Fatalf("write failed: %v", wErr)
		}
	}, explore.WithReplay(explore.MustPlan(explore.Step{Site: "out", At: 1, Action: "reset"})))

	var expErr *explore.Error
	if !errors.As(err, &expErr) || len(expErr.Failures) == 0 || len(expErr.Failures[0].Injected) == 0 {
		t.Fatalf("Check err = %v, want *explore.Error with injected point event", err)
	}
	ev := expErr.Failures[0].Injected[0]
	if !strings.HasSuffix(ev.File, "net_stream_test.go") {
		t.Fatalf("injected fault attributed to %s:%d (%s), want net_stream_test.go", ev.File, ev.Line, ev.Func)
	}
	if strings.HasPrefix(ev.Func, "github.com/amikai/antlion/wiretest.") ||
		strings.HasPrefix(ev.Func, "github.com/amikai/antlion/wiretest/internal/") {
		t.Fatalf("injected fault blamed internal wiretest frame %q", ev.Func)
	}
}

func TestWithPacketServersUnspecifiedAndZonedIPv6(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	runUDPExchange := func(t *testing.T, serverAddrs []net.Addr, bindAddr, clientHost, targetAddr string) []string {
		t.Helper()
		var executedPlans []string
		explore.Run(t, func(x *explore.T) {
			executedPlans = append(executedPlans, x.Plan().String())
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			srv := vnet.MustListenPacket("udp", bindAddr)
			x.Cleanup(func() { _ = srv.Close() })
			x.HookPackets(vnet, explore.WithPacketServers(serverAddrs...))

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				var buf [16]byte
				_ = srv.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
				n, addr, err := srv.ReadFrom(buf[:])
				if err != nil || n == 0 {
					return
				}
				_, _ = srv.WriteTo([]byte("PONG"), addr)
			}()

			cli, err := vnet.NewHost(clientHost).DialContext(x.Context(), "udp", targetAddr)
			if err != nil {
				x.Fatalf("DialContext: %v", err)
			}
			_ = cli.SetDeadline(time.Now().Add(25 * time.Millisecond))
			_, _ = cli.Write([]byte("PING"))
			var out [16]byte
			_, _ = cli.Read(out[:])
			_ = cli.Close()
			<-srvDone
		}, explore.WithMaxFaults(1))
		return executedPlans
	}

	t.Run("unspecified_ipv4_matches_ipv4_only", func(t *testing.T) {
		v4Plans := runUDPExchange(
			t,
			[]net.Addr{&net.UDPAddr{IP: net.IPv4zero, Port: 5353}},
			"10.0.0.2:5353",
			"10.0.0.10",
			"10.0.0.2:5353",
		)
		for _, want := range []explore.Plan{
			explore.MustPlan(explore.Step{Site: "udp:10.0.0.10->10.0.0.2:5353", At: 1, Action: "drop"}),
			explore.MustPlan(explore.Step{Site: "udp:10.0.0.2:5353->10.0.0.10", At: 1, Action: "drop"}),
		} {
			if !slices.Contains(v4Plans, want.String()) {
				t.Fatalf("v4Plans %v missing %s", v4Plans, want)
			}
		}

		v6Plans := runUDPExchange(
			t,
			[]net.Addr{&net.UDPAddr{IP: net.IPv4zero, Port: 5353}},
			"[2001:db8::2]:5353",
			"2001:db8::10",
			"[2001:db8::2]:5353",
		)
		unexpectedV6 := explore.MustPlan(explore.Step{Site: "udp:[2001:db8::10]->[2001:db8::2]:5353", At: 1, Action: "drop"}).String()
		if slices.Contains(v6Plans, unexpectedV6) {
			t.Fatalf("0.0.0.0:5353 unexpectedly matched IPv6 server: %v", v6Plans)
		}
	})

	t.Run("unspecified_ipv6_matches_ipv4_and_ipv6", func(t *testing.T) {
		anyAddr := []net.Addr{&net.UDPAddr{IP: net.IPv6unspecified, Port: 5353}}

		v4Plans := runUDPExchange(t, anyAddr, "10.0.0.2:5353", "10.0.0.10", "10.0.0.2:5353")
		for _, want := range []explore.Plan{
			explore.MustPlan(explore.Step{Site: "udp:10.0.0.10->10.0.0.2:5353", At: 1, Action: "drop"}),
			explore.MustPlan(explore.Step{Site: "udp:10.0.0.2:5353->10.0.0.10", At: 1, Action: "drop"}),
		} {
			if !slices.Contains(v4Plans, want.String()) {
				t.Fatalf("v4Plans %v missing %s", v4Plans, want)
			}
		}

		v6Plans := runUDPExchange(t, anyAddr, "[2001:db8::2]:5353", "2001:db8::10", "[2001:db8::2]:5353")
		for _, want := range []explore.Plan{
			explore.MustPlan(explore.Step{Site: "udp:[2001:db8::10]->[2001:db8::2]:5353", At: 1, Action: "drop"}),
			explore.MustPlan(explore.Step{Site: "udp:[2001:db8::2]:5353->[2001:db8::10]", At: 1, Action: "drop"}),
		} {
			if !slices.Contains(v6Plans, want.String()) {
				t.Fatalf("v6Plans %v missing %s", v6Plans, want)
			}
		}
	})

	t.Run("zoned_ipv6_server_strips_zone", func(t *testing.T) {
		zoned := []net.Addr{&net.UDPAddr{IP: net.ParseIP("fe80::53"), Port: 5353, Zone: "eth0"}}
		plans := runUDPExchange(t, zoned, "[fe80::53]:5353", "fe80::10", "[fe80::53]:5353")
		for _, want := range []explore.Plan{
			explore.MustPlan(explore.Step{Site: "udp:[fe80::10]->[fe80::53]:5353", At: 1, Action: "drop"}),
			explore.MustPlan(explore.Step{Site: "udp:[fe80::53]:5353->[fe80::10]", At: 1, Action: "drop"}),
		} {
			if !slices.Contains(plans, want.String()) {
				t.Fatalf("zoned IPv6 plans %v missing %s", plans, want)
			}
		}
	})
}

func TestWrapConnPR141Regressions(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	t.Run("reset_and_partial_reset_close_faultconn_wrapping_net_pipe", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			plan     explore.Plan
			fault    explore.TransferFault
			wantPeer string
		}{
			{
				name:     "reset",
				plan:     explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "reset"}),
				fault:    explore.TransferReset(),
				wantPeer: "",
			},
			{
				name:     "partial_reset",
				plan:     explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "partial-reset:2"}),
				fault:    explore.TransferPartialReset(2),
				wantPeer: "AB",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				explore.Replay(t, tc.plan, func(x *explore.T) {
					a, b := net.Pipe()
					x.Cleanup(func() {
						_ = a.Close()
						_ = b.Close()
					})
					fc := wiretest.WrapConn(a, wiretest.StreamFault{})
					ec := x.WrapConn(fc, "s", explore.WithWriteFaults(tc.fault))

					type peerResult struct {
						data []byte
						err  error
					}
					peerCh := make(chan peerResult, 1)
					go func() {
						_ = b.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
						got, err := io.ReadAll(b)
						peerCh <- peerResult{data: got, err: err}
					}()

					if _, err := ec.Write([]byte("ABCD")); !errors.Is(err, syscall.ECONNRESET) {
						x.Fatalf("Write err = %v, want ECONNRESET", err)
					}
					res := <-peerCh
					if res.err != nil {
						x.Fatalf("peer ReadAll err = %v, want nil (got %q)", res.err, string(res.data))
					}
					if string(res.data) != tc.wantPeer {
						x.Fatalf("peer got %q, want %q", string(res.data), tc.wantPeer)
					}
				})
			})
		}
	})

	t.Run("read_drop_silent_on_idle_timeout_fails_replay_as_unfired", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			a, b := net.Pipe()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			ec := x.WrapConn(a, "s",
				explore.WithWriteFaults(),
				explore.WithReadFaults(explore.TransferDropSilent()),
			)
			_ = ec.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			var buf [8]byte
			n, rErr := ec.Read(buf[:])
			if n != 0 || !errors.Is(rErr, os.ErrDeadlineExceeded) {
				x.Fatalf("idle Read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, rErr)
			}
		}, explore.WithReplay(explore.MustPlan(explore.Step{Site: "s:read", At: 1, Action: "drop-silent"})))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureReplay {
			t.Fatalf("Check err = %v, want FailureReplay for unconsumed read drop-silent", err)
		}

		// Positive control: when bytes arrive, drop-silent discards the first
		// chunk, credits the replay step, and returns the subsequent chunk.
		explore.Replay(t, explore.MustPlan(explore.Step{Site: "s:read", At: 1, Action: "drop-silent"}), func(x *explore.T) {
			a, b := wiretest.NewPipePair()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			ec := x.WrapConn(a, "s",
				explore.WithWriteFaults(),
				explore.WithReadFaults(explore.TransferDropSilent()),
			)
			go func() {
				_, _ = b.Write([]byte("DROP"))
				_, _ = b.Write([]byte("KEEP"))
			}()
			var buf [4]byte
			n, rErr := ec.Read(buf[:])
			if rErr != nil || string(buf[:n]) != "KEEP" {
				x.Fatalf("Read after drop-silent = (%q, %v), want (\"KEEP\", nil)", buf[:n], rErr)
			}
		})
	})

	t.Run("write_after_close_preserves_error_and_does_not_credit_drop_silent", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			a, b := net.Pipe()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			ec := x.WrapConn(a, "s", explore.WithWriteFaults(explore.TransferDropSilent()))
			if err := ec.Close(); err != nil {
				x.Fatalf("Close: %v", err)
			}
			n, wErr := ec.Write([]byte("x"))
			if n != 0 || wErr == nil {
				x.Fatalf("Write after Close = (%d, %v), want (0, non-nil error)", n, wErr)
			}
		}, explore.WithReplay(explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "drop-silent"})))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureReplay {
			t.Fatalf("Check err = %v, want FailureReplay when Write runs after Close", err)
		}
	})

	t.Run("stall_is_scoped_to_selected_transfer_and_preserves_healthy_retry", func(t *testing.T) {
		explore.Replay(t, explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "stall"}), func(x *explore.T) {
			a, b := wiretest.NewPipePair()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			ec := x.WrapConn(a, "s", explore.WithWriteFaults(explore.TransferStall()))
			if err := ec.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
				x.Fatalf("SetWriteDeadline: %v", err)
			}
			n, err := ec.Write([]byte("first"))
			if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				x.Fatalf("first stalled Write = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}

			// Renew deadline and retry: s@2 must pass and deliver to the peer.
			if err := ec.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
				x.Fatalf("renew SetWriteDeadline: %v", err)
			}
			peerCh := make(chan string, 1)
			go func() {
				var buf [16]byte
				rn, rErr := b.Read(buf[:])
				if rErr != nil {
					peerCh <- "ERR:" + rErr.Error()
					return
				}
				peerCh <- string(buf[:rn])
			}()

			n, err = ec.Write([]byte("retry"))
			if n != 5 || err != nil {
				x.Fatalf("healthy retry Write = (%d, %v), want (5, nil)", n, err)
			}
			if got := <-peerCh; got != "retry" {
				x.Fatalf("peer read %q, want %q", got, "retry")
			}
		})

		// Pre-existing StreamConn.Stall state on the underlying connection must
		// remain intact after explore's TransferStall finishes.
		explore.Replay(t, explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "stall"}), func(x *explore.T) {
			a, b := wiretest.NewPipePair()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			a.Stall(wiretest.DirOutbound, true)
			ec := x.WrapConn(a, "s", explore.WithWriteFaults(explore.TransferStall()))

			_ = ec.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			if n, err := ec.Write([]byte("first")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				x.Fatalf("s@1 stall Write = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}

			// s@2 passes through to a, which must still be stalled by the caller's gate.
			_ = ec.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			if n, err := ec.Write([]byte("still-stalled")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				x.Fatalf("s@2 with caller Stall armed = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
		})
	})

	t.Run("stall_without_deadline_unblocks_on_iteration_context_cancel", func(t *testing.T) {
		explore.Replay(t, explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "stall"}), func(x *explore.T) {
			a, b := wiretest.NewPipePair()
			// Registered first (runs last in LIFO) so cleanup joins the writer
			// before closing the underlying pipe.
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			ec := x.WrapConn(a, "s", explore.WithWriteFaults(explore.TransferStall()))

			errCh := make(chan error, 1)
			go func() {
				_, wErr := ec.Write([]byte("blocked"))
				errCh <- wErr
			}()
			x.Cleanup(func() {
				if wErr := <-errCh; !errors.Is(wErr, context.Canceled) {
					x.Errorf("stalled Write after context cancel = %v, want context.Canceled", wErr)
				}
			})

			time.Sleep(10 * time.Millisecond)
		})
	})

	t.Run("deferred_read_drop_silent_preserves_trace_order", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			a, b := wiretest.NewPipePair()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			ec := x.WrapConn(a, "s",
				explore.WithWriteFaults(),
				explore.WithReadFaults(explore.TransferDropSilent()),
			)

			readDone := make(chan string, 1)
			go func() {
				var buf [4]byte
				rn, rErr := ec.Read(buf[:])
				if rErr != nil {
					readDone <- "ERR:" + rErr.Error()
					return
				}
				readDone <- string(buf[:rn])
			}()

			time.Sleep(time.Second)
			_ = x.Point("later", "fail")

			if _, wErr := b.Write([]byte("DROP")); wErr != nil {
				x.Fatalf("write DROP: %v", wErr)
			}
			if _, wErr := b.Write([]byte("KEEP")); wErr != nil {
				x.Fatalf("write KEEP: %v", wErr)
			}
			if got := <-readDone; got != "KEEP" {
				x.Fatalf("Read after drop-silent = %q, want %q", got, "KEEP")
			}
			x.Fatalf("inspect trace order")
		}, explore.WithReplay(explore.MustPlan(explore.Step{Site: "s:read", At: 1, Action: "drop-silent"})))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 {
			t.Fatalf("Check err = %v, want single FailureAssertion", err)
		}
		f := expErr.Failures[0]
		if f.Kind != explore.FailureAssertion || f.Message != "inspect trace order" {
			t.Fatalf("failure = (%s, %q), want (%s, %q)", f.Kind, f.Message, explore.FailureAssertion, "inspect trace order")
		}
		trace := f.Trace
		if len(trace) != 2 {
			t.Fatalf("Trace len = %d (%v), want 2", len(trace), trace)
		}
		if trace[0].Seq != 1 || trace[0].Site != "s:read" || trace[0].Action != "drop-silent" {
			t.Fatalf("Trace[0] = %+v, want Seq=1 Site=s:read Action=drop-silent", trace[0])
		}
		if trace[1].Seq != 2 || trace[1].Site != "later" || trace[1].Action != "pass" {
			t.Fatalf("Trace[1] = %+v, want Seq=2 Site=later Action=pass", trace[1])
		}
		if trace[0].Elapsed >= trace[1].Elapsed {
			t.Fatalf("Trace elapsed out of order: %v >= %v", trace[0].Elapsed, trace[1].Elapsed)
		}
	})

	t.Run("half_close_unblocks_matching_stall_and_preserves_other_direction", func(t *testing.T) {
		t.Run("close_write", func(t *testing.T) {
			explore.Replay(t, explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "stall"}), func(x *explore.T) {
				a, b := wiretest.NewPipePair()
				x.Cleanup(func() {
					_ = a.Close()
					_ = b.Close()
				})
				ec := x.WrapConn(a, "s", explore.WithWriteFaults(explore.TransferStall()))

				errCh := make(chan error, 1)
				go func() {
					_, wErr := ec.Write([]byte("blocked"))
					errCh <- wErr
				}()
				synctest.Wait()

				if err := ec.CloseWrite(); err != nil {
					x.Fatalf("CloseWrite: %v", err)
				}
				if wErr := <-errCh; !errors.Is(wErr, net.ErrClosed) {
					x.Fatalf("stalled Write after CloseWrite = %v, want net.ErrClosed", wErr)
				}

				// Read direction must remain usable after CloseWrite.
				go func() {
					_, _ = b.Write([]byte("still-open"))
				}()
				var buf [16]byte
				n, rErr := ec.Read(buf[:])
				if rErr != nil || string(buf[:n]) != "still-open" {
					x.Fatalf("Read after CloseWrite = (%q, %v), want (\"still-open\", nil)", buf[:n], rErr)
				}
			})
		})

		t.Run("close_read", func(t *testing.T) {
			explore.Replay(t, explore.MustPlan(explore.Step{Site: "s:read", At: 1, Action: "stall"}), func(x *explore.T) {
				a, b := wiretest.NewPipePair()
				x.Cleanup(func() {
					_ = a.Close()
					_ = b.Close()
				})
				ec := x.WrapConn(a, "s",
					explore.WithWriteFaults(),
					explore.WithReadFaults(explore.TransferStall()),
				)

				errCh := make(chan error, 1)
				go func() {
					var buf [8]byte
					_, rErr := ec.Read(buf[:])
					errCh <- rErr
				}()
				synctest.Wait()

				if err := ec.CloseRead(); err != nil {
					x.Fatalf("CloseRead: %v", err)
				}
				if rErr := <-errCh; !errors.Is(rErr, net.ErrClosed) {
					x.Fatalf("stalled Read after CloseRead = %v, want net.ErrClosed", rErr)
				}

				// Write direction must remain usable after CloseRead.
				peerCh := make(chan string, 1)
				go func() {
					var buf [16]byte
					n, err := b.Read(buf[:])
					if err != nil {
						peerCh <- "ERR:" + err.Error()
						return
					}
					peerCh <- string(buf[:n])
				}()
				if n, wErr := ec.Write([]byte("still-open")); wErr != nil || n != 10 {
					x.Fatalf("Write after CloseRead = (%d, %v), want (10, nil)", n, wErr)
				}
				if got := <-peerCh; got != "still-open" {
					x.Fatalf("peer Read after CloseRead = %q, want %q", got, "still-open")
				}
			})
		})
	})

	t.Run("rejected_deadline_does_not_overwrite_stall_timeout", func(t *testing.T) {
		explore.Replay(t, explore.MustPlan(explore.Step{Site: "s", At: 1, Action: "stall"}), func(x *explore.T) {
			a, b := net.Pipe()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			fc := wiretest.WrapConn(rejectWriteDeadlineConn{Conn: a}, wiretest.StreamFault{})
			ec := x.WrapConn(fc, "s", explore.WithWriteFaults(explore.TransferStall()))

			if err := ec.SetDeadline(time.Now().Add(time.Second)); err != nil {
				x.Fatalf("SetDeadline(+1s): %v", err)
			}
			if err := ec.SetWriteDeadline(time.Now().Add(10 * time.Millisecond)); !errors.Is(err, errors.ErrUnsupported) {
				x.Fatalf("SetWriteDeadline(+10ms) err = %v, want errors.ErrUnsupported", err)
			}

			start := time.Now()
			n, err := ec.Write([]byte("x"))
			elapsed := time.Since(start)
			if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				x.Fatalf("stalled Write = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, err)
			}
			if elapsed < time.Second {
				x.Fatalf("stalled Write elapsed = %v, want >= 1s (rejected 10ms deadline must not apply)", elapsed)
			}
		})
	})
}

type rejectWriteDeadlineConn struct {
	net.Conn
}

func (rejectWriteDeadlineConn) SetWriteDeadline(time.Time) error {
	return errors.ErrUnsupported
}

func TestWithDialSitePropagationAndMultipleStreamOptions(t *testing.T) {
	t.Run("with_dial_site_propagates_to_filter_faults_and_stream_options", func(t *testing.T) {
		var seenPlans []string
		var filterSites []string
		var transferFilterSites []string

		rep := explore.Run(t, func(x *explore.T) {
			seenPlans = append(seenPlans, x.Plan().String())
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			ln := vnet.MustListen("tcp", "10.0.0.2:9300")
			x.Cleanup(func() { _ = ln.Close() })
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				var buf [16]byte
				n, err := c.Read(buf[:])
				if err == nil && n > 0 {
					_, _ = c.Write([]byte("PONG"))
				}
			}()

			classifyCalls := 0
			dial := x.WrapDialContext(
				vnet.NewHost("10.0.0.10").DialContext,
				"base",
				explore.WithDialSite(func(info explore.DialInfo) (string, bool) {
					classifyCalls++
					return "dial:" + info.Address, true
				}),
				explore.WithDialFilter(func(info explore.DialInfo) bool {
					if x.Plan().IsBaseline() {
						filterSites = append(filterSites, info.Site)
					}
					return true
				}),
				explore.WithDialStreamOptions(
					explore.WithWriteFaults(explore.TransferReset()),
				),
				explore.WithDialStreamOptions(
					explore.WithReadFaults(explore.TransferReset()),
					explore.WithTransferFilter(func(info explore.TransferInfo) bool {
						if x.Plan().IsBaseline() {
							transferFilterSites = append(transferFilterSites, info.Site)
						}
						return true
					}),
				),
			)

			c, err := dial(x.Context(), "tcp", "10.0.0.2:9300")
			if err != nil {
				return
			}
			defer c.Close()
			if classifyCalls != 1 {
				x.Fatalf("classifyCalls = %d, want 1", classifyCalls)
			}
			if _, err := c.Write([]byte("PING")); err != nil {
				return
			}
			var resp [16]byte
			_, _ = c.Read(resp[:])
		}, explore.WithMaxFaults(1))

		wantDial := explore.MustPlan(explore.DialStep("dial:10.0.0.2:9300", 1, explore.DialRefused())).String()
		wantWrite := explore.MustPlan(explore.DialWriteStep("dial:10.0.0.2:9300", 1, explore.TransferReset())).String()
		wantRead := explore.MustPlan(explore.DialReadStep("dial:10.0.0.2:9300", 1, explore.TransferReset())).String()
		if rep.FaultPlans != 3 {
			t.Fatalf("FaultPlans = %d, want 3 (seen=%v)", rep.FaultPlans, seenPlans)
		}
		for _, want := range []string{wantDial, wantWrite, wantRead} {
			if !slices.Contains(seenPlans, want) {
				t.Fatalf("seenPlans %v missing %s", seenPlans, want)
			}
		}
		if !slices.Equal(filterSites, []string{"dial:10.0.0.2:9300"}) {
			t.Fatalf("filterSites = %v, want [dial:10.0.0.2:9300]", filterSites)
		}
		if !slices.Equal(transferFilterSites, []string{"dial:10.0.0.2:9300:conn", "dial:10.0.0.2:9300:conn:read"}) {
			t.Fatalf("transferFilterSites = %v, want [dial:10.0.0.2:9300:conn dial:10.0.0.2:9300:conn:read]", transferFilterSites)
		}
	})

	t.Run("with_dial_site_false_or_empty_skips_both_dial_and_stream_wrapping", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			site string
			ok   bool
		}{
			{name: "ok_false", site: "ignored", ok: false},
			{name: "empty_site", site: "", ok: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rep, err := explore.Check(t, func(x *explore.T) {
					vnet := wiretest.NewNet(1)
					x.Cleanup(func() { _ = vnet.Close() })

					ln := vnet.MustListen("tcp", "10.0.0.2:9301")
					x.Cleanup(func() { _ = ln.Close() })
					go func() {
						if c, err := ln.Accept(); err == nil {
							defer c.Close()
							_, _ = io.Copy(io.Discard, c)
						}
					}()

					classifyCalls := 0
					dial := x.WrapDialContext(
						vnet.NewHost("10.0.0.10").DialContext,
						"base",
						explore.WithDialSite(func(explore.DialInfo) (string, bool) {
							classifyCalls++
							return tc.site, tc.ok
						}),
						explore.WithDialStreamOptions(explore.WithWriteFaults(explore.TransferReset())),
					)
					c, err := dial(x.Context(), "tcp", "10.0.0.2:9301")
					if err != nil {
						x.Fatalf("dial: %v", err)
					}
					defer c.Close()
					if classifyCalls != 1 {
						x.Fatalf("classifyCalls = %d, want 1", classifyCalls)
					}
					if _, wrapped := c.(*explore.Conn); wrapped {
						x.Fatalf("conn wrapped as *explore.Conn despite WithDialSite returning (%q, %v)", tc.site, tc.ok)
					}
					if _, err := c.Write([]byte("PING")); err != nil {
						x.Fatalf("Write: %v", err)
					}
				}, explore.WithMaxFaults(1), explore.WithAllowNoFaults())
				if err != nil {
					t.Fatalf("Check err = %v", err)
				}
				if rep.FaultPlans != 0 {
					t.Fatalf("FaultPlans = %d, want 0 when WithDialSite skips dial", rep.FaultPlans)
				}
			})
		}
	})

	t.Run("with_dial_site_runs_when_dial_faults_disabled", func(t *testing.T) {
		var seen []string
		rep := explore.Run(t, func(x *explore.T) {
			seen = append(seen, x.Plan().String())
			vnet := wiretest.NewNet(1)
			x.Cleanup(func() { _ = vnet.Close() })

			ln := vnet.MustListen("tcp", "10.0.0.2:9302")
			x.Cleanup(func() { _ = ln.Close() })
			go func() {
				if c, err := ln.Accept(); err == nil {
					defer c.Close()
					_, _ = io.Copy(io.Discard, c)
				}
			}()

			dial := x.WrapDialContext(
				vnet.NewHost("10.0.0.10").DialContext,
				"base",
				explore.WithDialFaults(),
				explore.WithDialSite(func(info explore.DialInfo) (string, bool) {
					return "logical:primary", true
				}),
				explore.WithDialStreamOptions(explore.WithWriteFaults(explore.TransferReset())),
			)
			c, err := dial(x.Context(), "tcp", "10.0.0.2:9302")
			if err != nil {
				x.Fatalf("dial: %v", err)
			}
			_, _ = c.Write([]byte("PING"))
			_ = c.Close()
		}, explore.WithMaxFaults(1))

		want := explore.MustPlan(explore.DialWriteStep("logical:primary", 1, explore.TransferReset())).String()
		if rep.FaultPlans != 1 || !slices.Equal(seen, []string{"[]", want}) {
			t.Fatalf("seen=%v FaultPlans=%d, want [\"[]\" %s] and 1", seen, rep.FaultPlans, want)
		}
	})

	t.Run("precanceled_context_short_circuits_before_site_filter_fault_and_dial", func(t *testing.T) {
		var siteCalls, filterCalls, dialCalls int
		rep, err := explore.Check(t, func(x *explore.T) {
			dial := x.WrapDialContext(
				func(context.Context, string, string) (net.Conn, error) {
					dialCalls++
					return nil, errors.New("dial should not run")
				},
				"dial:canceled",
				explore.WithDialSite(func(explore.DialInfo) (string, bool) {
					siteCalls++
					return "classified", true
				}),
				explore.WithDialFilter(func(explore.DialInfo) bool {
					filterCalls++
					return true
				}),
			)
			ctx, cancel := context.WithCancel(x.Context())
			cancel()
			conn, dErr := dial(ctx, "tcp", "10.0.0.2:9303")
			if conn != nil || !errors.Is(dErr, context.Canceled) {
				x.Fatalf("dial(canceled) = (%v, %v), want (nil, context.Canceled)", conn, dErr)
			}
		}, explore.WithAllowNoFaults())
		if err != nil {
			t.Fatalf("Check err = %v", err)
		}
		if rep.FaultPlans != 0 || siteCalls != 0 || filterCalls != 0 || dialCalls != 0 {
			t.Fatalf("FaultPlans=%d siteCalls=%d filterCalls=%d dialCalls=%d, want all 0",
				rep.FaultPlans, siteCalls, filterCalls, dialCalls)
		}
	})
}

type dataWithEOFConn struct {
	net.Conn
	payload []byte
	read    bool
	closed  bool
}

func (c *dataWithEOFConn) Read(p []byte) (int, error) {
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.read {
		return 0, io.EOF
	}
	c.read = true
	n := copy(p, c.payload)
	return n, io.EOF
}

func (c *dataWithEOFConn) Close() error {
	c.closed = true
	return c.Conn.Close()
}

func TestTransferPartialResetInboundEOFAndDataWithEOF(t *testing.T) {
	base := leaktest.Snapshot()
	defer func() {
		if leaked := leaktest.Check(base); leaked != "" {
			t.Fatalf("leaked goroutines:\n%s", leaked)
		}
	}()

	t.Run("clean_peer_eof_refunds_replay_and_does_not_reset", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			vnet := wiretest.NewNet(0)
			x.Cleanup(func() { _ = vnet.Close() })
			ln := vnet.MustListen("tcp", "10.0.0.1:8181")
			x.Cleanup(func() { _ = ln.Close() })

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				c, lErr := ln.Accept()
				if lErr != nil {
					return
				}
				_ = c.Close()
			}()

			raw, dErr := vnet.DialContext(x.Context(), "tcp", "10.0.0.1:8181")
			if dErr != nil {
				x.Fatal(dErr)
			}
			ec := x.WrapConn(raw, "s",
				explore.WithWriteFaults(),
				explore.WithReadFaults(explore.TransferPartialReset(4)),
			)
			defer ec.Close()

			var buf [8]byte
			n, rErr := ec.Read(buf[:])
			if n != 0 || !errors.Is(rErr, io.EOF) {
				x.Fatalf("Read on peer FIN = (%d, %v), want (0, io.EOF)", n, rErr)
			}
			<-srvDone
		}, explore.WithReplay(explore.MustPlan(explore.ReadStep("s", 1, explore.TransferPartialReset(4)))))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureReplay {
			t.Fatalf("Check err = %v, want FailureReplay for unfired read partial-reset on clean EOF", err)
		}
	})

	t.Run("idle_deadline_refunds_replay_and_preserves_open_conn", func(t *testing.T) {
		_, err := explore.Check(t, func(x *explore.T) {
			a, b := wiretest.NewPipePair()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			ec := x.WrapConn(a, "s",
				explore.WithWriteFaults(),
				explore.WithReadFaults(explore.TransferPartialReset(4)),
			)
			_ = ec.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			var buf [8]byte
			n, rErr := ec.Read(buf[:])
			if n != 0 || !errors.Is(rErr, os.ErrDeadlineExceeded) {
				x.Fatalf("idle Read = (%d, %v), want (0, os.ErrDeadlineExceeded)", n, rErr)
			}

			// Connection must still be usable because partial-reset was refunded.
			_ = ec.SetReadDeadline(time.Now().Add(time.Second))
			go func() {
				_, _ = b.Write([]byte("OK"))
			}()
			n, rErr = ec.Read(buf[:])
			if rErr != nil || string(buf[:n]) != "OK" {
				x.Fatalf("subsequent Read after refunded partial-reset = (%q, %v), want (\"OK\", nil)", buf[:n], rErr)
			}
		}, explore.WithReplay(explore.MustPlan(explore.ReadStep("s", 1, explore.TransferPartialReset(4)))))

		var expErr *explore.Error
		if !errors.As(err, &expErr) || len(expErr.Failures) != 1 || expErr.Failures[0].Kind != explore.FailureReplay {
			t.Fatalf("Check err = %v, want FailureReplay for unfired read partial-reset on timeout", err)
		}
	})

	t.Run("data_and_eof_in_same_read_commits_and_returns_econnreset", func(t *testing.T) {
		explore.Replay(t, explore.MustPlan(explore.ReadStep("s", 1, explore.TransferPartialReset(8))), func(x *explore.T) {
			a, b := net.Pipe()
			x.Cleanup(func() {
				_ = a.Close()
				_ = b.Close()
			})
			raw := &dataWithEOFConn{Conn: a, payload: []byte("HELLO")}
			ec := x.WrapConn(raw, "s",
				explore.WithWriteFaults(),
				explore.WithReadFaults(explore.TransferPartialReset(8)),
			)

			data, rErr := io.ReadAll(ec)
			if string(data) != "HELLO" || !errors.Is(rErr, syscall.ECONNRESET) {
				x.Fatalf("io.ReadAll = (%q, %v), want (\"HELLO\", ECONNRESET)", string(data), rErr)
			}
			if !raw.closed {
				x.Fatal("expected underlying conn to be closed/reset after partial-reset on (n>0, io.EOF)")
			}
		})
	})
}
