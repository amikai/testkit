package ntptest

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestSansIOCoreHasNoIOOrClockDependencies(t *testing.T) {
	t.Parallel()

	coreFiles := []string{
		"auth.go",
		"packet.go",
		"server_core.go",
	}

	forbiddenImports := map[string]bool{
		"crypto/rand": true,
		"net":         true,
		"context":     true,
		"os":          true,
		"io":          true,
		"log":         true,
		"testing":     true,
		"sync":        true,
		"github.com/amikai/testkit/internal/lock": true,
	}

	forbiddenTimeCalls := map[string]bool{
		"Now":       true,
		"Since":     true,
		"Until":     true,
		"Sleep":     true,
		"After":     true,
		"AfterFunc": true,
		"NewTimer":  true,
		"NewTicker": true,
		"Tick":      true,
	}

	fset := token.NewFileSet()
	for _, filename := range coreFiles {
		file, err := parser.ParseFile(fset, filename, nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", filename, err)
		}

		timeAliases := map[string]bool{}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: unquote import %s: %v", filename, imp.Path.Value, err)
			}
			if forbiddenImports[path] {
				t.Errorf("%s imports forbidden package %q", filename, path)
			}
			if path == "time" {
				if imp.Name != nil {
					timeAliases[imp.Name.Name] = true
				} else {
					timeAliases["time"] = true
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if timeAliases[ident.Name] && forbiddenTimeCalls[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls wall-clock/timer function %s.%s", filename, pos.Line, ident.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestServerCoreSansIOStep(t *testing.T) {
	t.Parallel()

	t1 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	peer := netip.MustParseAddrPort("192.0.2.10:12345")
	reqPkt := Packet{
		Version:      4,
		Mode:         ModeClient,
		Poll:         6,
		TransmitTime: TimestampFromTime(t1),
	}
	reqWire, err := reqPkt.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("offset_and_processing_delay", func(t *testing.T) {
		core := &serverCore{
			offset:        2 * time.Second,
			toServerDelay: 30 * time.Millisecond,
			toClientDelay: 10 * time.Millisecond,
			onPacket: func(ex *Exchange) {
				ex.Delay = 25 * time.Millisecond
			},
		}

		res := core.step(t1, peer, reqWire)
		if !res.send || res.encodeErr != nil || res.discardErr != nil {
			t.Fatalf("unexpected step result: %+v", res)
		}
		if res.toServerDelay != 30*time.Millisecond || res.processingDelay != 25*time.Millisecond || res.toClientDelay != 10*time.Millisecond {
			t.Fatalf("unexpected delays: %+v", res)
		}
		resp, err := ParsePacket(res.wire)
		if err != nil {
			t.Fatalf("ParsePacket(resp): %v", err)
		}
		if resp.Mode != ModeServer || resp.Version != 4 || resp.OriginTime != reqPkt.TransmitTime {
			t.Fatalf("unexpected response header: %+v", resp)
		}
		wantT2 := nonZeroWireTimestamp(t1.Add(30*time.Millisecond + 2*time.Second))
		wantT3 := nonZeroWireTimestamp(t1.Add(30*time.Millisecond + 2*time.Second + 25*time.Millisecond))
		if resp.ReceiveTime != wantT2 || resp.TransmitTime != wantT3 {
			t.Fatalf("timestamps = (t2=%x, t3=%x), want (%x, %x)", resp.ReceiveTime, resp.TransmitTime, wantT2, wantT3)
		}
	})

	t.Run("kiss_drop_sendraw_and_discard", func(t *testing.T) {
		core := &serverCore{}
		bad := core.step(t1, peer, []byte{0x01, 0x02})
		if bad.send || bad.discardErr == nil || bad.seq != 1 {
			t.Fatalf("expected short packet discard, got %+v", bad)
		}

		core.onPacket = func(ex *Exchange) { ex.Kiss("RATE") }
		kissRes := core.step(t1, peer, reqWire)
		if !kissRes.send || kissRes.encodeErr != nil {
			t.Fatalf("kiss step failed: %+v", kissRes)
		}
		kissPkt, err := ParsePacket(kissRes.wire)
		if err != nil || kissPkt.Stratum != 0 || kissPkt.Leap != LeapAlarm || kissPkt.ReferenceID != kissCode("RATE") {
			t.Fatalf("unexpected Kiss packet: (%+v, %v)", kissPkt, err)
		}

		core.onPacket = func(ex *Exchange) { ex.Drop() }
		dropRes := core.step(t1, peer, reqWire)
		if dropRes.send {
			t.Fatalf("expected drop, got %+v", dropRes)
		}

		core.onPacket = func(ex *Exchange) { ex.SendRaw([]byte("ntp-raw")) }
		rawRes := core.step(t1, peer, reqWire)
		if !rawRes.send || !bytes.Equal(rawRes.wire, []byte("ntp-raw")) {
			t.Fatalf("expected SendRaw, got %+v", rawRes)
		}

		reqs := core.requestsSnapshot()
		if len(reqs) != 3 {
			t.Fatalf("len(requestsSnapshot) = %d, want 3 (seqs 2..4)", len(reqs))
		}
		if reqs[0].Seq != 2 || reqs[0].Response.ReferenceID != kissCode("RATE") || !reqs[1].Dropped || reqs[2].Response != (Packet{}) {
			t.Fatalf("unexpected core recorded requests: %+v", reqs)
		}
		core.resetRequests()
		if core.requestsSnapshot() != nil || core.reqGen != 1 {
			t.Fatalf("resetRequests left snapshot=%v reqGen=%d", core.requestsSnapshot(), core.reqGen)
		}
	})
}

func TestSynctestCloseCancelsDelayedUnmarshalableReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(12311, 12312)
		defer cliConn.Close()

		srv := NewUnstartedServer(t)
		srv.Conn = srvConn
		hookRan := make(chan struct{})
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Delay = 10 * time.Second
			ex.Response.Version = 9 // invalid wire header, fails MarshalBinary if reached
			close(hookRan)
		})
		srv.Start()

		reqWire, err := (Packet{Version: 4, Mode: ModeClient, TransmitTime: 1}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cliConn.Write(reqWire); err != nil {
			t.Fatal(err)
		}
		<-hookRan
		synctest.Wait()
		closeStart := time.Now()
		srv.Close()
		if elapsed := time.Since(closeStart); elapsed != 0 {
			t.Fatalf("Close waited %v instead of canceling Delay immediately", elapsed)
		}
	})
}
