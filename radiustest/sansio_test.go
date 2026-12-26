package radiustest

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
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

func makeSignedAccessRequest(t *testing.T, pkt Packet, secret string, withMA bool) []byte {
	t.Helper()
	if withMA {
		pkt.Set(Attribute{Type: AttrMessageAuthenticator, Value: make([]byte, 16)})
	}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if withMA {
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(wire)
		sum := mac.Sum(nil)
		// Message-Authenticator is the last attribute because pkt.Set appended it.
		copy(wire[len(wire)-16:], sum)
	}
	return wire
}

func makeSignedAccountingRequest(t *testing.T, pkt Packet, secret string) []byte {
	t.Helper()
	pkt.Code = CodeAccountingRequest
	pkt.Authenticator = [16]byte{}
	wire, err := pkt.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(acct): %v", err)
	}
	h := md5.New()
	h.Write(wire)
	h.Write([]byte(secret))
	copy(wire[4:20], h.Sum(nil))
	return wire
}

func verifySignedResponse(t *testing.T, wire []byte, reqAuth [16]byte, secret string, wantMA bool) Packet {
	t.Helper()
	resp, err := ParsePacket(wire)
	if err != nil {
		t.Fatalf("ParsePacket(response): %v", err)
	}
	h := md5.New()
	h.Write(wire[:4])
	h.Write(reqAuth[:])
	h.Write(wire[20:])
	h.Write([]byte(secret))
	if !bytes.Equal(wire[4:20], h.Sum(nil)) {
		t.Fatalf("invalid Response Authenticator")
	}

	gotMA, hasMA := resp.Get(AttrMessageAuthenticator)
	if hasMA != wantMA {
		t.Fatalf("hasMessageAuthenticator = %v, want %v", hasMA, wantMA)
	}
	if wantMA {
		zeroed := append([]byte(nil), wire...)
		copy(zeroed[4:20], reqAuth[:])
		off := HeaderSize
		found := false
		for off+2 <= len(zeroed) {
			aLen := int(zeroed[off+1])
			if AttrType(zeroed[off]) == AttrMessageAuthenticator && aLen == 18 {
				clear(zeroed[off+2 : off+18])
				found = true
				break
			}
			off += aLen
		}
		if !found {
			t.Fatalf("Message-Authenticator TLV not found in wire")
		}
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(zeroed)
		if !bytes.Equal(gotMA, mac.Sum(nil)) {
			t.Fatalf("invalid response Message-Authenticator")
		}
	}
	return resp
}

func TestServerCoreSansIOStep(t *testing.T) {
	t.Parallel()

	const secret = "testing123"
	peer := netip.MustParseAddrPort("192.0.2.10:18120")
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	newCore := func() *serverCore {
		c := &serverCore{secret: secret, delay: 15 * time.Millisecond}
		c.setUser("alice", "s3cr3t", []Attribute{StringAttr(AttrReplyMessage, "welcome")})
		return c
	}

	t.Run("pap_accept_and_reject", func(t *testing.T) {
		core := newCore()
		encOK, err := EncryptUserPassword("s3cr3t", reqAuth, secret)
		if err != nil {
			t.Fatal(err)
		}
		rawOK := makeSignedAccessRequest(t, Packet{
			Code:          CodeAccessRequest,
			Identifier:    7,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encOK},
				{Type: AttrProxyState, Value: []byte("ps-1")},
			},
		}, secret, true)

		res := core.step(peer, rawOK)
		if !res.send || res.encodeErr != nil || res.discardErr != nil {
			t.Fatalf("unexpected step result: %+v", res)
		}
		if res.delay != 15*time.Millisecond || res.seq != 1 || !res.exchange.Authenticated || res.exchange.AuthMethod != AuthPAP {
			t.Fatalf("unexpected exchange metadata: seq=%d delay=%v ex=%+v", res.seq, res.delay, res.exchange)
		}
		resp := verifySignedResponse(t, res.wire, reqAuth, secret, true)
		if resp.Code != CodeAccessAccept {
			t.Fatalf("resp.Code = %v, want Access-Accept", resp.Code)
		}
		if msg, _ := resp.GetString(AttrReplyMessage); msg != "welcome" {
			t.Fatalf("Reply-Message = %q, want welcome", msg)
		}
		if ps := resp.GetAll(AttrProxyState); len(ps) != 1 || string(ps[0]) != "ps-1" {
			t.Fatalf("Proxy-State = %q, want [ps-1]", ps)
		}

		encBad, _ := EncryptUserPassword("wrong", reqAuth, secret)
		rawBad := makeSignedAccessRequest(t, Packet{
			Code:          CodeAccessRequest,
			Identifier:    8,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encBad},
			},
		}, secret, false)
		resBad := core.step(peer, rawBad)
		if !resBad.send || resBad.exchange.Authenticated {
			t.Fatalf("expected reject, got %+v", resBad)
		}
		respBad := verifySignedResponse(t, resBad.wire, reqAuth, secret, false)
		if respBad.Code != CodeAccessReject {
			t.Fatalf("respBad.Code = %v, want Access-Reject", respBad.Code)
		}
	})

	t.Run("require_message_auth_and_hooks", func(t *testing.T) {
		core := newCore()
		core.requireMessageAuth = true
		encOK, _ := EncryptUserPassword("s3cr3t", reqAuth, secret)
		unsigned := makeSignedAccessRequest(t, Packet{
			Code:          CodeAccessRequest,
			Identifier:    9,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encOK},
			},
		}, secret, false)

		res := core.step(peer, unsigned)
		if res.send || res.discardErr == nil || res.seq != 1 {
			t.Fatalf("expected missing MA discard, got %+v", res)
		}

		signed := makeSignedAccessRequest(t, Packet{
			Code:          CodeAccessRequest,
			Identifier:    10,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encOK},
			},
		}, secret, true)
		core.onPacket = func(ex *Exchange) {
			ex.Delay = 20 * time.Millisecond
			ex.Challenge([]byte("state-1"), StringAttr(AttrReplyMessage, "otp"))
		}
		res = core.step(peer, signed)
		if !res.send || res.delay != 35*time.Millisecond || res.encodeErr != nil {
			t.Fatalf("unexpected Challenge step: %+v", res)
		}
		resp := verifySignedResponse(t, res.wire, reqAuth, secret, true)
		if resp.Code != CodeAccessChallenge {
			t.Fatalf("resp.Code = %v, want Access-Challenge", resp.Code)
		}
		if st, ok := resp.Get(AttrState); !ok || string(st) != "state-1" {
			t.Fatalf("State = (%q, %v), want state-1", st, ok)
		}
	})

	t.Run("delay_saturates_on_overflow", func(t *testing.T) {
		got := radiusResponseDelay(&Exchange{Delay: 10 * time.Millisecond}, time.Duration(math.MaxInt64))
		if got != time.Duration(math.MaxInt64) {
			t.Fatalf("radiusResponseDelay overflow = %v, want MaxInt64", got)
		}
	})

	t.Run("stepAt_stream_and_requests_snapshot", func(t *testing.T) {
		core := newCore()
		core.onPacket = func(ex *Exchange) {
			ex.Seq = 999
			ex.RemoteAddr = netip.AddrPort{}
			ex.Network = "mutated"
			ex.AuthMethod = AuthCHAP
			ex.UserName = "mutated"
			ex.Authenticated = false
		}
		encOK, err := EncryptUserPassword("s3cr3t", reqAuth, secret)
		if err != nil {
			t.Fatal(err)
		}
		signed := makeSignedAccessRequest(t, Packet{
			Code:          CodeAccessRequest,
			Identifier:    11,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encOK},
			},
		}, secret, true)

		cst := time.FixedZone("CST", 8*3600)
		now := time.Date(2026, 7, 1, 9, 30, 0, 0, cst)
		res := core.stepAt(now, peer, "tls", signed)
		if !res.send || res.encodeErr != nil {
			t.Fatalf("stepAt failed: %+v", res)
		}

		reqs := core.requestsSnapshot()
		if len(reqs) != 1 {
			t.Fatalf("len(requestsSnapshot) = %d, want 1", len(reqs))
		}
		got := reqs[0]
		if got.Seq != 1 || !got.ReceivedAt.Equal(now.UTC()) || got.ReceivedAt.Location() != time.UTC ||
			got.RemoteAddr != peer || got.Network != "tls" || got.AuthMethod != AuthPAP ||
			got.UserName != "alice" || !got.Authenticated || got.ResponseCode != CodeAccessAccept {
			t.Fatalf("stepAt RecordedRequest = %+v", got)
		}

		core.resetRequests()
		if core.requestsSnapshot() != nil || core.reqGen != 1 {
			t.Fatalf("resetRequests left snapshot=%v reqGen=%d", core.requestsSnapshot(), core.reqGen)
		}
	})
}

func TestSynctestCloseCancelsDelayedUnsignableReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(18121, 18122)
		defer cliConn.Close()

		const secret = "testing123"
		srv := NewUnstartedServer(t)
		srv.Secret = secret
		srv.Conn = srvConn
		srv.SetUser("alice", "s3cr3t")

		hookRan := make(chan struct{})
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Delay = 10 * time.Second
			// Attribute value > 253 bytes makes SignResponse fail if reached.
			ex.Response.Add(Attribute{Type: AttrReplyMessage, Value: make([]byte, 300)})
			close(hookRan)
		})
		srv.Start()

		reqAuth := [16]byte{1, 2, 3, 4}
		enc, err := EncryptUserPassword("s3cr3t", reqAuth, secret)
		if err != nil {
			t.Fatal(err)
		}
		wire := makeSignedAccessRequest(t, Packet{
			Code:          CodeAccessRequest,
			Identifier:    1,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: enc},
			},
		}, secret, true)

		if _, err := cliConn.Write(wire); err != nil {
			t.Fatal(err)
		}
		<-hookRan
		synctest.Wait()
		srv.Close()
	})
}
