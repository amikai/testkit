package radiustest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func exchangeUDP(t testing.TB, addr string, wire []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, MaxPacketLength)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return append([]byte(nil), buf[:n]...)
}

func verifyResponseWire(t testing.TB, respWire []byte, reqAuth [16]byte, secret string, expectMA bool) Packet {
	t.Helper()
	p, err := ParsePacket(respWire)
	if err != nil {
		t.Fatalf("ParsePacket(resp): %v", err)
	}
	h := md5.New()
	h.Write(respWire[:4])
	h.Write(reqAuth[:])
	h.Write(respWire[HeaderSize:])
	h.Write([]byte(secret))
	if !bytes.Equal(respWire[4:20], h.Sum(nil)) {
		t.Fatalf("Response Authenticator mismatch")
	}

	_, hasMA := p.Get(AttrMessageAuthenticator)
	if expectMA != hasMA {
		t.Fatalf("has Message-Authenticator = %v, want %v", hasMA, expectMA)
	}
	if expectMA {
		if len(p.Attributes) == 0 || p.Attributes[0].Type != AttrMessageAuthenticator {
			t.Fatalf("Message-Authenticator must be first attribute, got %+v", p.Attributes)
		}
		check := append([]byte(nil), respWire...)
		copy(check[4:20], reqAuth[:])
		clear(check[HeaderSize+2 : HeaderSize+18])
		mac := hmac.New(md5.New, []byte(secret))
		mac.Write(check)
		if !bytes.Equal(respWire[HeaderSize+2:HeaderSize+18], mac.Sum(nil)) {
			t.Fatal("Response Message-Authenticator invalid")
		}
	}
	return p
}

func buildPAPWire(t testing.TB, id uint8, reqAuth [16]byte, secret, user, pass string, extra ...Attribute) []byte {
	t.Helper()
	enc, err := EncryptUserPassword(pass, reqAuth, secret)
	if err != nil {
		t.Fatalf("EncryptUserPassword: %v", err)
	}
	attrs := []Attribute{
		StringAttr(AttrUserName, user),
		{Type: AttrUserPassword, Value: enc},
	}
	attrs = append(attrs, extra...)
	wire, err := (Packet{
		Code:          CodeAccessRequest,
		Identifier:    id,
		Authenticator: reqAuth,
		Attributes:    attrs,
	}).MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return wire
}

func startMemServer(t *testing.T, secret string) (*Server, *wiretest.PacketConn) {
	t.Helper()
	srvConn, cliConn := wiretest.NewPacketPair(18121, 18122)
	srv := NewUnstartedServer(t)
	srv.Secret = secret
	srv.Conn = srvConn
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		_ = cliConn.Close()
	})
	return srv, cliConn
}

func TestEndToEndPAPReplyAttributesProxyStateAndUserMutations(t *testing.T) {
	const secret = "testing123"
	srv := NewServer(t, secret)

	replyBuf := []byte("admins")
	srv.SetUser("alice", "s3cr3t",
		Attribute{Type: AttrFilterID, Value: replyBuf},
		StringAttr(AttrReplyMessage, "welcome"),
		VSA(9, VendorAttribute{Type: 1, Value: []byte("role=ops")}),
	)
	replyBuf[0] = 'X'

	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	wire := buildPAPWire(t, 10, reqAuth, secret, "alice", "s3cr3t",
		StringAttr(AttrProxyState, "proxy-a"),
		StringAttr(AttrProxyState, "proxy-b"),
	)
	respWire := exchangeUDP(t, srv.Addr, wire)
	resp := verifyResponseWire(t, respWire, reqAuth, secret, false)

	if resp.Code != CodeAccessAccept || resp.Identifier != 10 {
		t.Fatalf("resp = %v id=%d, want Access-Accept id=10", resp.Code, resp.Identifier)
	}
	if v, ok := resp.GetString(AttrFilterID); !ok || v != "admins" {
		t.Fatalf("Filter-Id = %q (%v), want admins", v, ok)
	}
	if v, ok := resp.GetString(AttrReplyMessage); !ok || v != "welcome" {
		t.Fatalf("Reply-Message = %q (%v), want welcome", v, ok)
	}
	if v, ok := resp.GetVSA(9, 1); !ok || string(v) != "role=ops" {
		t.Fatalf("VSA(9,1) = %q (%v), want role=ops", v, ok)
	}
	states := resp.GetAll(AttrProxyState)
	if len(states) != 2 || string(states[0]) != "proxy-a" || string(states[1]) != "proxy-b" {
		t.Fatalf("Proxy-State = %q, want [proxy-a proxy-b]", states)
	}

	badWire := buildPAPWire(t, 11, reqAuth, secret, "alice", "wrong", StringAttr(AttrProxyState, "p1"))
	badResp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, badWire), reqAuth, secret, false)
	if badResp.Code != CodeAccessReject {
		t.Fatalf("wrong pw code = %v, want Access-Reject", badResp.Code)
	}
	if _, ok := badResp.Get(AttrFilterID); ok {
		t.Fatal("reject should not carry user reply attributes")
	}
	if ps, ok := badResp.GetString(AttrProxyState); !ok || ps != "p1" {
		t.Fatalf("reject Proxy-State = %q (%v), want p1", ps, ok)
	}

	srv.SetUser("bob", "pw")
	bobPSWire := buildPAPWire(t, 13, reqAuth, secret, "bob", "pw",
		StringAttr(AttrProxyState, "ps1"),
		StringAttr(AttrProxyState, "ps2"),
	)
	bobPSResp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, bobPSWire), reqAuth, secret, false)
	if bobPSResp.Code != CodeAccessAccept || len(bobPSResp.GetAll(AttrProxyState)) != 2 {
		t.Fatalf("0-reply-attr + 2 Proxy-State accept = %+v", bobPSResp)
	}
	srv.DeleteUser("alice")
	delResp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, wire), reqAuth, secret, false)
	if delResp.Code != CodeAccessReject {
		t.Fatalf("after DeleteUser code = %v, want Access-Reject", delResp.Code)
	}
	srv.ClearUsers()
	bobWire := buildPAPWire(t, 12, reqAuth, secret, "bob", "pw")
	bobResp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, bobWire), reqAuth, secret, false)
	if bobResp.Code != CodeAccessReject {
		t.Fatalf("after ClearUsers code = %v, want Access-Reject", bobResp.Code)
	}
}

func TestEndToEndCHAPAndMSCHAPv2(t *testing.T) {
	const secret = "radius-secret"
	srv := NewServer(t, secret)
	srv.SetUser("User", "clientPass", StringAttr(AttrReplyMessage, "authed"))

	reqAuth := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}
	chapChall := []byte("0123456789abcdef")
	h := md5.New()
	h.Write([]byte{0x07})
	h.Write([]byte("clientPass"))
	h.Write(chapChall)
	chapVal := append([]byte{0x07}, h.Sum(nil)...)
	chapWire, _ := (Packet{
		Code:          CodeAccessRequest,
		Identifier:    20,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "User"),
			{Type: AttrCHAPPassword, Value: chapVal},
			{Type: AttrCHAPChallenge, Value: chapChall},
		},
	}).MarshalBinary()

	chapResp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, chapWire), reqAuth, secret, false)
	if chapResp.Code != CodeAccessAccept {
		t.Fatalf("CHAP code = %v, want Access-Accept", chapResp.Code)
	}

	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	authCh := mustHex("5b5d7c7d7b3f2f3e3c2c602132262628")
	peerCh := mustHex("21402324255e262a28295f2b3a337c7e")
	ntResp := mustHex("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
	msResp := make([]byte, 50)
	msResp[0] = 0x05
	copy(msResp[2:18], peerCh)
	copy(msResp[26:50], ntResp)

	msWire, _ := (Packet{
		Code:          CodeAccessRequest,
		Identifier:    21,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "User"),
			VSA(VendorMicrosoft,
				VendorAttribute{Type: msAttrCHAPChallenge, Value: authCh},
				VendorAttribute{Type: msAttrCHAP2Response, Value: msResp},
			),
		},
	}).MarshalBinary()

	msReply := verifyResponseWire(t, exchangeUDP(t, srv.Addr, msWire), reqAuth, secret, false)
	if msReply.Code != CodeAccessAccept {
		t.Fatalf("MS-CHAPv2 code = %v, want Access-Accept", msReply.Code)
	}
	successVal, ok := msReply.GetVSA(VendorMicrosoft, msAttrCHAP2Success)
	if !ok {
		t.Fatal("missing MS-CHAP2-Success VSA in Access-Accept")
	}
	const wantSuccess = "S=407A5589115FD0D6209F510FE9C04566932CDA56"
	if len(successVal) != 1+len(wantSuccess) || successVal[0] != 0x05 || string(successVal[1:]) != wantSuccess {
		t.Fatalf("MS-CHAP2-Success = ident=%#x str=%q", successVal[0], successVal[1:])
	}
}

func TestAccountingAndRequireMessageAuthenticator(t *testing.T) {
	const secret = "blast-secret"
	srv := NewServer(t, secret)
	srv.SetUser("alice", "pw")
	srv.SetRequireMessageAuthenticator(true)

	reqAuth := [16]byte{0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	noMA := buildPAPWire(t, 1, reqAuth, secret, "alice", "pw")
	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(noMA); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, MaxPacketLength)
	if _, err := conn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected timeout for missing MA, got err=%v", err)
	}

	enc, _ := EncryptUserPassword("pw", reqAuth, secret)
	withMA := signAccessRequestMA(t, Packet{
		Code:          CodeAccessRequest,
		Identifier:    2,
		Authenticator: reqAuth,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			{Type: AttrUserPassword, Value: enc},
			{Type: AttrMessageAuthenticator, Value: make([]byte, 16)},
		},
	}, secret)
	resp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, withMA), reqAuth, secret, true)
	if resp.Code != CodeAccessAccept || resp.Identifier != 2 {
		t.Fatalf("resp = %v id=%d, want Access-Accept id=2", resp.Code, resp.Identifier)
	}

	acctPkt := Packet{
		Code:       CodeAccountingRequest,
		Identifier: 3,
		Attributes: []Attribute{
			Uint32Attr(AttrAcctStatusType, 1),
			StringAttr(AttrAcctSessionID, "acct-42"),
			StringAttr(AttrProxyState, "acct-ps"),
		},
	}
	acctWire := signAccountingRequest(t, acctPkt, secret)
	var acctAuth [16]byte
	copy(acctAuth[:], acctWire[4:20])
	acctResp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, acctWire), acctAuth, secret, false)
	if acctResp.Code != CodeAccountingResponse || acctResp.Identifier != 3 {
		t.Fatalf("acctResp = %v id=%d, want Accounting-Response id=3", acctResp.Code, acctResp.Identifier)
	}
	if ps, ok := acctResp.GetString(AttrProxyState); !ok || ps != "acct-ps" {
		t.Fatalf("Accounting-Response Proxy-State = %q (%v), want acct-ps", ps, ok)
	}

	acctMAPkt := Packet{
		Code:       CodeAccountingRequest,
		Identifier: 4,
		Attributes: []Attribute{
			Uint32Attr(AttrAcctStatusType, 1),
			StringAttr(AttrAcctSessionID, "acct-43"),
			{Type: AttrMessageAuthenticator, Value: make([]byte, 16)},
		},
	}
	acctMAWire := signAccountingRequestMA(t, acctMAPkt, secret)
	var acctMAAuth [16]byte
	copy(acctMAAuth[:], acctMAWire[4:20])
	acctMAResp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, acctMAWire), acctMAAuth, secret, true)
	if acctMAResp.Code != CodeAccountingResponse || acctMAResp.Identifier != 4 {
		t.Fatalf("acctMAResp = %v id=%d, want Accounting-Response id=4", acctMAResp.Code, acctMAResp.Identifier)
	}
}

func TestOnPacketOverridesAndFaultInjection(t *testing.T) {
	const secret = "hook-secret"
	srv := NewServer(t, secret)
	reqAuth := [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	srv.SetOnPacket(func(ex *Exchange) {
		switch ex.Seq {
		case 1:
			ex.Accept(StringAttr(AttrReplyMessage, "ignored"))
			ex.Drop()
		case 2:
			ex.Drop()
			ex.Challenge([]byte("otp-state"), StringAttr(AttrReplyMessage, "OTP?"))
		case 3:
			if ex.UserName == "bob" && ex.Password == "magic" {
				ex.Accept(StringAttr(AttrReplyMessage, "hook-ok"))
			}
		case 4:
			ex.Reject(StringAttr(AttrReplyMessage, "blocked"))
		case 5:
			ex.SendRaw([]byte("not-a-radius-packet"))
		case 6:
			ex.Accept()
			ex.ResponseSecret = "mismatched-secret"
		case 7:
			ex.Challenge(nil, StringAttr(AttrReplyMessage, "stateless-challenge"))
		case 8:
			ex.Challenge([]byte("only-state"))
		}
	})

	wire := buildPAPWire(t, 1, reqAuth, secret, "bob", "magic", StringAttr(AttrProxyState, "ps-hook"))

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("write seq 1: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	buf := make([]byte, MaxPacketLength)
	if _, err := conn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("seq 1 expected timeout, got %v", err)
	}

	r2 := verifyResponseWire(t, exchangeUDP(t, srv.Addr, wire), reqAuth, secret, false)
	if r2.Code != CodeAccessChallenge {
		t.Fatalf("seq 2 code = %v, want Access-Challenge", r2.Code)
	}
	if st, ok := r2.Get(AttrState); !ok || string(st) != "otp-state" {
		t.Fatalf("seq 2 State = %q (%v), want otp-state", st, ok)
	}
	if ps, ok := r2.GetString(AttrProxyState); !ok || ps != "ps-hook" {
		t.Fatalf("seq 2 Proxy-State = %q (%v), want ps-hook", ps, ok)
	}

	r3 := verifyResponseWire(t, exchangeUDP(t, srv.Addr, wire), reqAuth, secret, false)
	if r3.Code != CodeAccessAccept {
		t.Fatalf("seq 3 code = %v, want Access-Accept", r3.Code)
	}
	if msg, _ := r3.GetString(AttrReplyMessage); msg != "hook-ok" {
		t.Fatalf("seq 3 Reply-Message = %q, want hook-ok", msg)
	}
	if ps, _ := r3.GetString(AttrProxyState); ps != "ps-hook" {
		t.Fatalf("seq 3 Proxy-State = %q, want ps-hook", ps)
	}

	r4 := verifyResponseWire(t, exchangeUDP(t, srv.Addr, wire), reqAuth, secret, false)
	if r4.Code != CodeAccessReject {
		t.Fatalf("seq 4 code = %v, want Access-Reject", r4.Code)
	}
	if msg, _ := r4.GetString(AttrReplyMessage); msg != "blocked" {
		t.Fatalf("seq 4 Reply-Message = %q, want blocked", msg)
	}

	r5Raw := exchangeUDP(t, srv.Addr, wire)
	if string(r5Raw) != "not-a-radius-packet" {
		t.Fatalf("seq 5 raw = %q, want not-a-radius-packet", r5Raw)
	}

	r6Raw := exchangeUDP(t, srv.Addr, wire)
	_ = verifyResponseWire(t, r6Raw, reqAuth, "mismatched-secret", false)
	h := md5.New()
	h.Write(r6Raw[:4])
	h.Write(reqAuth[:])
	h.Write(r6Raw[HeaderSize:])
	h.Write([]byte(secret))
	if bytes.Equal(r6Raw[4:20], h.Sum(nil)) {
		t.Fatal("seq 6 unexpectedly validated under original secret")
	}

	r7 := verifyResponseWire(t, exchangeUDP(t, srv.Addr, wire), reqAuth, secret, false)
	if r7.Code != CodeAccessChallenge {
		t.Fatalf("seq 7 code = %v, want Access-Challenge", r7.Code)
	}
	if _, hasState := r7.Get(AttrState); hasState {
		t.Fatal("seq 7 Challenge(nil) unexpectedly emitted AttrState")
	}

	r8 := verifyResponseWire(t, exchangeUDP(t, srv.Addr, wire), reqAuth, secret, false)
	if st, ok := r8.GetString(AttrState); r8.Code != CodeAccessChallenge || !ok || st != "only-state" {
		t.Fatalf("seq 8 Challenge(state) = (%v, %q, %v)", r8.Code, st, ok)
	}
}

type recordingTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
	logs   []string
	errCh  chan struct{}
}

func (r *recordingTB) Helper() {}
func (r *recordingTB) Errorf(format string, args ...any) {
	r.mu.Lock()
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
	ch := r.errCh
	r.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
func (r *recordingTB) Logf(format string, args ...any) {
	r.mu.Lock()
	r.logs = append(r.logs, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

func TestOnPacketPanicAndGoexitRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &recordingTB{TB: t}
		srvConn, cliConn := wiretest.NewPacketPair(18121, 18122)
		srv := NewUnstartedServer(t)
		srv.Secret = "secret"
		srv.t = rec
		srv.Conn = srvConn
		srv.Start()
		defer func() {
			srv.Close()
			_ = cliConn.Close()
		}()

		srv.SetOnPacket(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				panic("boom-hook")
			case 2:
				runtime.Goexit()
			}
		})

		reqAuth := [16]byte{1}
		wire := buildPAPWire(t, 1, reqAuth, "secret", "u", "p")
		for range 3 {
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatalf("write: %v", err)
			}
		}
		buf := make([]byte, MaxPacketLength)
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("read seq 3: %v", err)
		}
		_ = verifyResponseWire(t, buf[:n], reqAuth, "secret", false)

		srv.Close()
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.errors) != 2 {
			t.Fatalf("recorded errors = %v, want 2", rec.errors)
		}
		joined := strings.Join(rec.errors, "\n")
		if !strings.Contains(joined, "boom-hook") || !strings.Contains(joined, "runtime.Goexit") {
			t.Fatalf("errors = %v, want panic and Goexit reports", rec.errors)
		}
	})
}

func TestMalformedAndUnsupportedPacketsDiscardedAndCounted(t *testing.T) {
	srv := NewServer(t, "secret")

	var (
		mu      sync.Mutex
		gotRaw  []byte
		gotAddr netip.AddrPort
	)
	srv.SetOnPacket(func(ex *Exchange) {
		mu.Lock()
		gotRaw = append([]byte(nil), ex.RequestRaw...)
		gotAddr = ex.RemoteAddr
		mu.Unlock()
	})

	reqAuth := [16]byte{5, 6, 7}
	validWire := buildPAPWire(t, 1, reqAuth, "secret", "alice", "pw")
	trailing := []byte{0xca, 0xfe, 0xba, 0xbe}
	_ = verifyResponseWire(t, exchangeUDP(t, srv.Addr, append(append([]byte(nil), validWire...), trailing...)), reqAuth, "secret", false)

	mu.Lock()
	if len(gotRaw) != len(validWire)+len(trailing) || !bytes.Equal(gotRaw[len(validWire):], trailing) {
		t.Fatalf("RequestRaw trailing mismatch: got %x", gotRaw)
	}
	if !gotAddr.IsValid() || !gotAddr.Addr().IsLoopback() {
		t.Fatalf("RemoteAddr = %v, want valid loopback", gotAddr)
	}
	mu.Unlock()

	synctest.Test(t, func(t *testing.T) {
		rec := &recordingTB{TB: t}
		srvConn, cliConn := wiretest.NewPacketPair(18121, 18122)
		memSrv := NewUnstartedServer(t)
		memSrv.Secret = "secret"
		memSrv.t = rec
		memSrv.Conn = srvConn
		memSrv.Start()
		defer func() {
			memSrv.Close()
			_ = cliConn.Close()
		}()

		var hookCalls atomic.Int32
		memSrv.SetOnPacket(func(*Exchange) { hookCalls.Add(1) })

		unsupportedCode, _ := (Packet{Code: CodeAccessAccept, Identifier: 1}).MarshalBinary()
		badAcct := signAccountingRequest(t, Packet{Code: CodeAccountingRequest, Identifier: 2}, "wrong")
		badPayloads := [][]byte{
			make([]byte, 10),
			unsupportedCode,
			badAcct,
		}
		for _, p := range badPayloads {
			if _, err := cliConn.Write(p); err != nil {
				t.Fatalf("write bad payload: %v", err)
			}
		}
		if _, err := cliConn.Write(validWire); err != nil {
			t.Fatalf("write valid payload: %v", err)
		}

		buf := make([]byte, MaxPacketLength)
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("read valid reply: %v", err)
		}
		_ = verifyResponseWire(t, buf[:n], reqAuth, "secret", false)

		if hookCalls.Load() != 1 {
			t.Fatalf("hookCalls = %d, want 1", hookCalls.Load())
		}
		if got, want := memSrv.RequestCount(), len(badPayloads)+1; got != want {
			t.Fatalf("RequestCount = %d, want %d", got, want)
		}
		rec.mu.Lock()
		logCount := len(rec.logs)
		rec.mu.Unlock()
		if logCount != len(badPayloads) {
			t.Fatalf("discard logs = %d, want %d", logCount, len(badPayloads))
		}
	})
}

func TestSynctestDelaysAndCloseCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const secret = "sync-secret"
		srv, cli := startMemServer(t, secret)
		srv.SetUser("alice", "pw")
		srv.SetDelay(150 * time.Millisecond)
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Delay = 50 * time.Millisecond
		})

		reqAuth := [16]byte{1, 2, 3, 4}
		wire := buildPAPWire(t, 1, reqAuth, secret, "alice", "pw")

		start := time.Now()
		if _, err := cli.Write(wire); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, MaxPacketLength)
		n, err := cli.Read(buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		elapsed := time.Since(start)
		if elapsed != 200*time.Millisecond {
			t.Fatalf("elapsed = %v, want 200ms (50ms Delay + 150ms server delay)", elapsed)
		}
		resp := verifyResponseWire(t, buf[:n], reqAuth, secret, false)
		if resp.Code != CodeAccessAccept {
			t.Fatalf("code = %v, want Access-Accept", resp.Code)
		}

		srv.SetDelay(-5 * time.Second)
		srv.SetOnPacket(nil)
		start = time.Now()
		if _, err := cli.Write(wire); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := cli.Read(buf); err != nil {
			t.Fatalf("read: %v", err)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("clamped negative delay elapsed = %v, want 0", elapsed)
		}

		srv.SetDelay(10 * time.Second)
		if _, err := cli.Write(wire); err != nil {
			t.Fatalf("write: %v", err)
		}
		synctest.Wait()

		closeStart := time.Now()
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				srv.Close()
			}()
		}
		wg.Wait()
		if elapsed := time.Since(closeStart); elapsed != 0 {
			t.Fatalf("Close took %v, want 0", elapsed)
		}
	})
}

func TestSynctestWireFaultRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const secret = "wire-secret"
		srvConn, cliConn := wiretest.NewPacketPair(18121, 18122)
		defer cliConn.Close()

		faulty := wiretest.WrapPacketConn(srvConn, wiretest.PacketFault{
			DropFirst: 1,
			Delay:     25 * time.Millisecond,
			Direction: wiretest.DirInbound,
		})
		srv := NewUnstartedServer(t)
		srv.Secret = secret
		srv.Conn = faulty
		srv.SetUser("alice", "pw")
		srv.Start()
		defer srv.Close()

		reqAuth := [16]byte{1, 2, 3, 4}
		wire := buildPAPWire(t, 7, reqAuth, secret, "alice", "pw")
		buf := make([]byte, MaxPacketLength)
		const attemptTimeout = 100 * time.Millisecond

		start := time.Now()
		if _, err := cliConn.Write(wire); err != nil {
			t.Fatalf("attempt 1 write: %v", err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(attemptTimeout))
		if _, err := cliConn.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("attempt 1 read err = %v, want os.ErrDeadlineExceeded", err)
		}

		if _, err := cliConn.Write(wire); err != nil {
			t.Fatalf("attempt 2 write: %v", err)
		}
		_ = cliConn.SetReadDeadline(time.Now().Add(attemptTimeout))
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("attempt 2 read: %v", err)
		}
		if elapsed := time.Since(start); elapsed != attemptTimeout+25*time.Millisecond {
			t.Fatalf("total elapsed = %v, want %v", elapsed, attemptTimeout+25*time.Millisecond)
		}
		resp := verifyResponseWire(t, buf[:n], reqAuth, secret, false)
		if resp.Code != CodeAccessAccept || resp.Identifier != 7 {
			t.Fatalf("resp = (%v, id=%d), want (Access-Accept, id=7)", resp.Code, resp.Identifier)
		}
		if got := srv.RequestCount(); got != 1 {
			t.Fatalf("RequestCount = %d, want 1", got)
		}
	})
}

func TestLifecycleAndEdgeCases(t *testing.T) {
	srv := NewServer(t, "secret")
	if srv.Addr == "" {
		t.Fatal("Addr empty after Start")
	}
	reqAuth := [16]byte{7}
	_ = verifyResponseWire(t, exchangeUDP(t, srv.Addr, buildPAPWire(t, 1, reqAuth, "secret", "x", "y")), reqAuth, "secret", false)
	srv.Close()
	srv.Close()

	unstarted := NewUnstartedServer(t)
	unstarted.Secret = "secret"
	unstarted.Close()
	unstarted.Close()

	assertPanics := func(name string, fn func(*testing.T)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s did not panic", name)
				}
			}()
			fn(t)
		})
	}

	assertPanics("empty_secret", func(t *testing.T) { NewServer(t, "") })
	assertPanics("double_start", func(t *testing.T) {
		s := NewServer(t, "secret")
		s.Start()
	})
	assertPanics("start_after_close", func(*testing.T) {
		s := NewUnstartedServer(t)
		s.Secret = "secret"
		s.Close()
		s.Start()
	})
	assertPanics("nil_local_addr", func(*testing.T) {
		s := NewUnstartedServer(t)
		s.Secret = "secret"
		s.Conn = nilAddrConn{}
		s.Start()
	})

	for _, tc := range []struct {
		local *net.UDPAddr
		want  string
	}{
		{&net.UDPAddr{IP: net.IPv4zero, Port: 18120}, "127.0.0.1:18120"},
		{&net.UDPAddr{IP: net.IPv6unspecified, Port: 18121}, "[::1]:18121"},
	} {
		srvConn, cliConn := wiretest.NewPacketPairWithAddrs(tc.local, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 18122})
		s := NewUnstartedServer(t)
		s.Secret = "secret"
		s.Conn = srvConn
		s.Start()
		if s.Addr != tc.want {
			s.Close()
			_ = cliConn.Close()
			t.Fatalf("Addr for %v = %q, want %q", tc.local, s.Addr, tc.want)
		}
		s.Close()
		_ = cliConn.Close()
	}

	rec := &recordingTB{TB: t, errCh: make(chan struct{}, 1)}
	fc := &failingReadConn{err: errors.New("boom read")}
	fs := NewUnstartedServer(t)
	fs.Secret = "secret"
	fs.t = rec
	fs.Conn = fc
	fs.Start()
	<-rec.errCh
	fs.Close()
	if fc.calls.Load() != 1 {
		t.Fatalf("ReadFrom calls = %d, want 1", fc.calls.Load())
	}
	rec.mu.Lock()
	if len(rec.errors) != 1 || !strings.Contains(rec.errors[0], "boom read") {
		t.Fatalf("errors = %v, want 1 error containing 'boom read'", rec.errors)
	}
	rec.mu.Unlock()
}

func TestConcurrentRequestsAndRequestRawIsolation(t *testing.T) {
	const secret = "concurrent-secret"
	srv := NewServer(t, secret)
	srv.SetUser("alice", "pw")

	var mismatches atomic.Int32
	srv.SetOnPacket(func(ex *Exchange) {
		wire, err := ex.Request.MarshalBinary()
		if err != nil || !bytes.Equal(ex.RequestRaw, wire) {
			mismatches.Add(1)
		}
	})

	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range perWorker {
				var reqAuth [16]byte
				reqAuth[0] = byte(id + 1)
				reqAuth[1] = byte(i + 1)
				wire := buildPAPWire(t, byte(i), reqAuth, secret, "alice", "pw")
				resp := verifyResponseWire(t, exchangeUDP(t, srv.Addr, wire), reqAuth, secret, false)
				if resp.Code != CodeAccessAccept || resp.Identifier != byte(i) {
					mismatches.Add(1)
				}
			}
		}(w)
	}
	wg.Wait()
	if mismatches.Load() != 0 {
		t.Fatalf("mismatches = %d, want 0", mismatches.Load())
	}
	if srv.RequestCount() != workers*perWorker {
		t.Fatalf("RequestCount = %d, want %d", srv.RequestCount(), workers*perWorker)
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	runtime.GC()
	base := runtime.NumGoroutine()

	reqAuth := [16]byte{3, 1, 4}
	for range 5 {
		srv := NewServer(t, "secret")
		_ = exchangeUDP(t, srv.Addr, buildPAPWire(t, 1, reqAuth, "secret", "u", "p"))
		srv.Close()
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= base+2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutines = %d, baseline = %d", runtime.NumGoroutine(), base)
}

type nilAddrConn struct{ net.PacketConn }

func (nilAddrConn) LocalAddr() net.Addr { return nil }
func (nilAddrConn) Close() error        { return nil }

type failingReadConn struct {
	err   error
	calls atomic.Int32
}

func (c *failingReadConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.calls.Add(1)
	return 0, nil, c.err
}
func (c *failingReadConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *failingReadConn) Close() error                              { return nil }
func (c *failingReadConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18199}
}
func (c *failingReadConn) SetDeadline(time.Time) error      { return nil }
func (c *failingReadConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingReadConn) SetWriteDeadline(time.Time) error { return nil }

type scriptedRadiusConn struct {
	localAddr  net.Addr
	reads      []scriptedRadiusRead
	readIdx    atomic.Int32
	writeFn    func([]byte, net.Addr) (int, error)
	closeEnter chan struct{}
	closeUnblk chan struct{}
	closedCh   chan struct{}
	closeOnce  sync.Once
}

type scriptedRadiusRead struct {
	wait <-chan struct{}
	data []byte
	addr net.Addr
	err  error
}

func (c *scriptedRadiusConn) LocalAddr() net.Addr              { return c.localAddr }
func (c *scriptedRadiusConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedRadiusConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedRadiusConn) SetWriteDeadline(time.Time) error { return nil }
func (c *scriptedRadiusConn) Close() error {
	c.closeOnce.Do(func() {
		if c.closeEnter != nil {
			close(c.closeEnter)
		}
		if c.closeUnblk != nil {
			<-c.closeUnblk
		}
		if c.closedCh != nil {
			close(c.closedCh)
		}
	})
	return nil
}
func (c *scriptedRadiusConn) ReadFrom(p []byte) (int, net.Addr, error) {
	idx := int(c.readIdx.Add(1)) - 1
	if idx < len(c.reads) {
		r := c.reads[idx]
		if r.wait != nil {
			<-r.wait
		}
		return copy(p, r.data), r.addr, r.err
	}
	if c.closedCh != nil {
		<-c.closedCh
	}
	return 0, nil, net.ErrClosed
}
func (c *scriptedRadiusConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.writeFn != nil {
		return c.writeFn(p, addr)
	}
	return len(p), nil
}

type customRadiusAddr string

func (a customRadiusAddr) Network() string { return "custom" }
func (a customRadiusAddr) String() string  { return string(a) }

func TestAddrBoundariesConcurrentCloseAndTransportErrors(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		want string
	}{
		{&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2).To4(), Port: 18177}, "127.0.0.2:18177"},
		{customRadiusAddr("unix:///tmp/radius.sock"), "unix:///tmp/radius.sock"},
		{customRadiusAddr("127.0.0.3:18178"), "127.0.0.3:18178"},
	} {
		sc := &scriptedRadiusConn{localAddr: tc.addr, closedCh: make(chan struct{})}
		s := NewUnstartedServer(t)
		s.Secret = "secret"
		s.Conn = sc
		s.Start()
		got := s.Addr
		s.Close()
		if got != tc.want {
			t.Fatalf("Addr for %v = %q, want %q", tc.addr, got, tc.want)
		}
	}

	var typedNilUDP *net.UDPAddr
	for _, bad := range []net.Addr{nil, typedNilUDP, &net.UDPAddr{}, customRadiusAddr("invalid-addr")} {
		if ap, ok := addrToAddrPort(bad); ok || ap.IsValid() {
			t.Fatalf("addrToAddrPort(%#v) = (%v, %v), want invalid", bad, ap, ok)
		}
	}
	if ap, ok := addrToAddrPort(customRadiusAddr("127.0.0.1:1812")); !ok || ap.Port() != 1812 {
		t.Fatalf("addrToAddrPort(custom 127.0.0.1:1812) = (%v, %v)", ap, ok)
	}

	enter := make(chan struct{})
	unblk := make(chan struct{})
	slowConn := &scriptedRadiusConn{
		localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18180},
		closeEnter: enter,
		closeUnblk: unblk,
		closedCh:   make(chan struct{}),
	}
	slowSrv := NewUnstartedServer(t)
	slowSrv.Secret = "secret"
	slowSrv.Conn = slowConn
	slowSrv.Start()

	firstDone := make(chan struct{})
	go func() {
		slowSrv.Close()
		close(firstDone)
	}()
	<-enter

	secondDone := make(chan struct{})
	go func() {
		slowSrv.Close()
		close(secondDone)
	}()
	time.Sleep(5 * time.Millisecond)
	select {
	case <-secondDone:
		t.Fatal("second Close returned while first Close was still blocked")
	default:
	}
	close(unblk)
	<-firstDone
	<-secondDone

	reqWire := buildPAPWire(t, 1, [16]byte{1, 2, 3}, "secret", "alice", "pw")
	rec := &recordingTB{TB: t, errCh: make(chan struct{}, 4)}
	seq1Reported := make(chan struct{})
	shortReported := make(chan struct{})
	var errCount atomic.Int32
	var shortWrites atomic.Int32
	sc := &scriptedRadiusConn{
		localAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18181},
		reads: []scriptedRadiusRead{
			{data: reqWire, addr: customRadiusAddr("127.0.0.1:55001"), err: nil},
			{wait: seq1Reported, data: reqWire, addr: customRadiusAddr("127.0.0.1:55002"), err: errors.New("eof after datagram")},
		},
		writeFn: func(p []byte, _ net.Addr) (int, error) {
			shortWrites.Add(1)
			return len(p) - 1, nil
		},
		closedCh: make(chan struct{}),
	}
	errSrv := NewUnstartedServer(t)
	errSrv.Secret = "secret"
	errSrv.t = rec
	errSrv.Conn = sc
	errSrv.SetOnPacket(func(ex *Exchange) {
		if ex.Seq == 1 {
			ex.Response.Attributes = append(ex.Response.Attributes, Attribute{
				Type:  AttrReplyMessage,
				Value: make([]byte, 254),
			})
		}
	})
	errSrv.Start()
	<-rec.errCh
	close(seq1Reported)
	for errCount.Load() < 2 {
		<-rec.errCh
		errCount.Add(1)
	}
	close(shortReported)
	<-shortReported
	errSrv.Close()

	if shortWrites.Load() != 1 {
		t.Fatalf("shortWrites = %d, want 1", shortWrites.Load())
	}
	rec.mu.Lock()
	joined := strings.Join(rec.errors, "\n")
	rec.mu.Unlock()
	if !strings.Contains(joined, "sign response failed") {
		t.Fatalf("missing sign error in %q", joined)
	}
	if !strings.Contains(joined, "short write") {
		t.Fatalf("missing short write error in %q", joined)
	}
}

type radiusSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *radiusSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *radiusSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStandaloneOnPacketPanicAndGoexitRecovery(t *testing.T) {
	origOut := log.Writer()
	var logBuf radiusSyncBuf
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		srvConn, cliConn := wiretest.NewPacketPair(18160, 18161)
		defer cliConn.Close()

		srv := NewUnstartedServer(nil)
		srv.Secret = "secret"
		srv.Conn = srvConn
		srv.SetOnPacket(func(ex *Exchange) {
			switch ex.Seq {
			case 1:
				panic("standalone-radius-panic")
			case 2:
				runtime.Goexit()
			}
		})
		srv.Start()

		reqAuth := [16]byte{7}
		wire := buildPAPWire(t, 1, reqAuth, "secret", "u", "p")
		for range 3 {
			if _, err := cliConn.Write(wire); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		buf := make([]byte, MaxPacketLength)
		n, err := cliConn.Read(buf)
		if err != nil {
			t.Fatalf("read seq 3: %v", err)
		}
		_ = verifyResponseWire(t, buf[:n], reqAuth, "secret", false)
		srv.Close()
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnPacket: standalone-radius-panic") || !strings.Contains(logged, "OnPacket exited via runtime.Goexit") {
		t.Fatalf("missing standalone RADIUS panic/Goexit logs: %q", logged)
	}
}

func TestSynctestRadSecSegmentedStreamAndCoA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		baseLn := wiretest.NewPipeListener()
		faultLn := wiretest.WrapListener(baseLn, wiretest.StreamFault{
			MaxSegment: 3,
			Delay:      2 * time.Millisecond,
			Direction:  wiretest.DirBoth,
		})

		srv := NewUnstartedServer(t)
		srv.Listener = faultLn
		srv.TLS = &tls.Config{}
		srv.SetUser("alice", "pw-sync", StringAttr(AttrReplyMessage, "radsec-synctest"))
		srv.SetDelay(250 * time.Millisecond)
		srv.Start()
		defer srv.Close()

		conn, err := srv.DialTLS(t.Context())
		if err != nil {
			t.Fatalf("DialTLS in synctest: %v", err)
		}
		defer conn.Close()

		reqAuth := [16]byte{7, 7, 7, 7}
		encPW, err := EncryptUserPassword("pw-sync", reqAuth, DefaultRadSecSecret)
		if err != nil {
			t.Fatal(err)
		}
		papReq, err := (Packet{
			Code:          CodeAccessRequest,
			Identifier:    10,
			Authenticator: reqAuth,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				{Type: AttrUserPassword, Value: encPW},
			},
		}).SignRequest(DefaultRadSecSecret, true)
		if err != nil {
			t.Fatal(err)
		}

		coaReq, err := (Packet{
			Code:       CodeCoARequest,
			Identifier: 11,
			Attributes: []Attribute{
				StringAttr(AttrUserName, "alice"),
				Uint32Attr(AttrSessionTimeout, 900),
			},
		}).SignRequest(DefaultRadSecSecret, true)
		if err != nil {
			t.Fatal(err)
		}
		var coaAuth [16]byte
		copy(coaAuth[:], coaReq[4:20])

		if _, err := conn.Write(append(bytes.Clone(papReq), coaReq...)); err != nil {
			t.Fatal(err)
		}

		gotCodes := make(map[uint8]Code, 2)
		for range 2 {
			raw, err := ReadPacketStream(conn)
			if err != nil {
				t.Fatalf("ReadPacketStream: %v", err)
			}
			switch raw[1] {
			case 10:
				p := verifyResponseWire(t, raw, reqAuth, DefaultRadSecSecret, true)
				gotCodes[10] = p.Code
			case 11:
				p := verifyResponseWire(t, raw, coaAuth, DefaultRadSecSecret, true)
				gotCodes[11] = p.Code
			default:
				t.Fatalf("unexpected reply ID %d", raw[1])
			}
		}
		if gotCodes[10] != CodeAccessAccept || gotCodes[11] != CodeCoAACK {
			t.Fatalf("gotCodes = %v", gotCodes)
		}
	})
}

type failingAcceptListener struct {
	err error
}

func (l *failingAcceptListener) Accept() (net.Conn, error) { return nil, l.err }
func (l *failingAcceptListener) Close() error              { return nil }
func (l *failingAcceptListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18198}
}

func TestRequestsResetAndWaitForRequest(t *testing.T) {
	t.Run("nil_predicate_panics", func(t *testing.T) {
		srv := NewUnstartedServer(t)
		srv.Secret = "secret"
		defer func() {
			if recover() == nil {
				t.Fatal("WaitForRequest(ctx, nil) did not panic")
			}
		}()
		_, _ = srv.WaitForRequest(t.Context(), nil)
	})

	t.Run("udp_tcp_tls_networks_hooks_discards_and_deep_copy", func(t *testing.T) {
		const secret = "obs-secret"
		recTB := &recordingTB{TB: t}

		// Dual UDP + RadSec TLS server, plus a separate plaintext TCP server.
		srv := NewUnstartedServer(t)
		srv.Secret = secret
		srv.t = recTB
		srv.Conn = listenLoopbackUDP()
		srv.Listener = listenLoopbackTCP()
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
		srv.SetUser("alice", "pw")
		srv.Start()

		if got := srv.Requests(); got != nil {
			t.Fatalf("initial Requests() = %v, want nil", got)
		}

		reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		validRespWire, err := (Packet{
			Code:       CodeAccessChallenge,
			Identifier: 99,
		}).SignResponse(reqAuth, secret, false)
		if err != nil {
			t.Fatal(err)
		}

		var hookNets sync.Map
		srv.SetOnPacket(func(ex *Exchange) {
			id := ex.Request.Identifier
			hookNets.Store(id, ex.Network)
			// Mutate every pre-hook request field on ex in-place to verify RecordedRequest preserves wire inputs.
			ex.Seq = 999
			ex.RemoteAddr = netip.AddrPort{}
			ex.Network = "mutated-net"
			ex.AuthMethod = AuthMSCHAPv2
			ex.UserName = "mutated-user"
			ex.Authenticated = false
			if len(ex.Request.Attributes) > 0 && len(ex.Request.Attributes[0].Value) > 0 {
				ex.Request.Attributes[0].Value[0] ^= 0xff
			}
			if len(ex.RequestRaw) > 0 {
				ex.RequestRaw[0] ^= 0xff
			}

			switch id {
			case 2:
				panic("radius-hook-panic-not-recorded")
			case 3:
				ex.Drop()
			case 4:
				ex.Challenge([]byte("st-1"))
			case 5:
				ex.SendRaw(validRespWire)
			case 6:
				ex.SendRaw([]byte("not-radius"))
			}
		})

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()

		udpConn, err := net.DialTimeout("udp", srv.Addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer udpConn.Close()

		// Seq 1: malformed short UDP packet (discarded, not recorded).
		if _, err := udpConn.Write([]byte{0x01, 0x02}); err != nil {
			t.Fatal(err)
		}
		// Identifier 2: panics in hook (not recorded).
		if _, err := udpConn.Write(buildPAPWire(t, 2, reqAuth, secret, "alice", "pw")); err != nil {
			t.Fatal(err)
		}
		// Identifier 3: UDP Drop. Wait for ID 3 before opening new UDP sockets via exchangeUDP.
		if _, err := udpConn.Write(buildPAPWire(t, 3, reqAuth, secret, "alice", "pw")); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			return r.Packet.Identifier == 3
		}); err != nil {
			t.Fatalf("WaitForRequest(id=3): %v", err)
		}

		// Identifier 4: UDP Challenge.
		_ = exchangeUDP(t, srv.Addr, buildPAPWire(t, 4, reqAuth, secret, "alice", "pw"))
		// Identifier 5: UDP SendRaw(valid RADIUS packet -> ResponseCode=CodeAccessChallenge).
		_ = exchangeUDP(t, srv.Addr, buildPAPWire(t, 5, reqAuth, secret, "alice", "pw"))
		// Identifier 6: UDP SendRaw(unparseable -> ResponseCode=0).
		_ = exchangeUDP(t, srv.Addr, buildPAPWire(t, 6, reqAuth, secret, "alice", "pw"))

		// Identifier 7: RadSec TLS CoA-Request -> Network="tls", ResponseCode=CodeCoAACK.
		tlsConn, err := srv.DialTLS(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tlsConn.Close()
		coaWire, err := (Packet{
			Code:       CodeCoARequest,
			Identifier: 7,
			Attributes: []Attribute{StringAttr(AttrUserName, "alice")},
		}).SignRequest(secret, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tlsConn.Write(coaWire); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPacketStream(tlsConn); err != nil {
			t.Fatal(err)
		}

		for _, wantID := range []uint8{3, 4, 5, 6, 7} {
			if _, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
				// Re-enter Server mutex via Requests() to verify predicate runs outside s.mu.
				_ = srv.Requests()
				_ = srv.RequestCount()
				return r.Packet.Identifier == wantID
			}); err != nil {
				t.Fatalf("WaitForRequest(id=%d): %v", wantID, err)
			}
		}
		gotTLS, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			return r.Network == "tls"
		})
		if err != nil {
			t.Fatalf("WaitForRequest(tls): %v", err)
		}
		if gotTLS.Seq != 7 || gotTLS.ResponseCode != CodeCoAACK || gotTLS.UserName != "alice" || !gotTLS.RemoteAddr.IsValid() {
			t.Fatalf("gotTLS = %+v", gotTLS)
		}
		if v, ok := hookNets.Load(uint8(7)); !ok || v != "tls" {
			t.Fatalf("Exchange.Network for TLS = %v, want tls", v)
		}

		// Mutate returned RecordedRequest to verify deep-copy isolation of Attributes and Raw.
		gotTLS.Raw[0] ^= 0xaa
		gotTLS.Packet.Attributes[0].Value[0] ^= 0xaa

		reqs := srv.Requests()
		if len(reqs) != 5 {
			t.Fatalf("len(Requests()) = %d, want 5 (ids 3..7)", len(reqs))
		}
		byID := make(map[uint8]RecordedRequest, len(reqs))
		for _, r := range reqs {
			if !r.RemoteAddr.IsValid() || r.UserName != "alice" {
				t.Fatalf("pre-hook metadata corrupted on id=%d: %+v", r.Packet.Identifier, r)
			}
			byID[r.Packet.Identifier] = r
		}
		if r := byID[3]; r.Seq != 3 || r.Network != "udp" || !r.Dropped || r.ResponseCode != 0 || !r.Authenticated || r.AuthMethod != AuthPAP {
			t.Fatalf("id 3 = %+v", r)
		}
		if u, _ := byID[3].Packet.GetString(AttrUserName); u != "alice" {
			t.Fatalf("id 3 Packet User-Name mutated by hook: %q", u)
		}
		if r := byID[4]; r.Seq != 4 || r.Network != "udp" || r.Dropped || r.ResponseCode != CodeAccessChallenge || !r.Authenticated || r.AuthMethod != AuthPAP {
			t.Fatalf("id 4 = %+v", r)
		}
		if r := byID[5]; r.Seq != 5 || r.ResponseCode != CodeAccessChallenge {
			t.Fatalf("id 5 = %+v", r)
		}
		if r := byID[6]; r.Seq != 6 || r.ResponseCode != 0 || r.Dropped {
			t.Fatalf("id 6 = %+v", r)
		}
		if u, _ := byID[7].Packet.GetString(AttrUserName); u != "alice" {
			t.Fatalf("id 7 deep-copy isolation failed: User-Name = %q", u)
		}

		// Plaintext TCP server records Network="tcp".
		tcpSrv := NewTCPServer(t, secret)
		tcpSrv.SetUser("bob", "pw2")
		tcpConn, err := tcpSrv.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer tcpConn.Close()
		if _, err := tcpConn.Write(buildPAPWire(t, 1, reqAuth, secret, "bob", "pw2")); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPacketStream(tcpConn); err != nil {
			t.Fatal(err)
		}
		gotTCP, err := tcpSrv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			return r.UserName == "bob"
		})
		if err != nil || gotTCP.Network != "tcp" || gotTCP.ResponseCode != CodeAccessAccept {
			t.Fatalf("gotTCP = (%+v, %v)", gotTCP, err)
		}
	})

	t.Run("synctest_retransmit_delay_reset_and_close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const secret = "sync-obs-secret"
			srv, cli := startMemServer(t, secret)
			srv.SetUser("alice", "pw")
			srv.SetDelay(5 * time.Second)
			srv.SetOnPacket(func(ex *Exchange) {
				if ex.Seq == 1 {
					ex.Drop()
				}
			})

			t0 := time.Now()
			reqAuth := [16]byte{9, 9, 9, 9}
			wire := buildPAPWire(t, 42, reqAuth, secret, "alice", "pw")

			// Attempt 1 dropped by server hook.
			if _, err := cli.Write(wire); err != nil {
				t.Fatal(err)
			}
			r1, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Seq == 1
			})
			if err != nil || !r1.Dropped || r1.ResponseCode != 0 {
				t.Fatalf("r1 = (%+v, %v)", r1, err)
			}

			// Client times out after 200ms and retransmits identical wire packet.
			time.Sleep(200 * time.Millisecond)
			if _, err := cli.Write(wire); err != nil {
				t.Fatal(err)
			}

			// WaitForRequest must return immediately at t0+200ms before the 5s Server.SetDelay completes.
			r2, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Seq == 2
			})
			if err != nil {
				t.Fatalf("WaitForRequest(seq=2): %v", err)
			}
			if elapsed := time.Since(t0); elapsed != 200*time.Millisecond {
				t.Fatalf("WaitForRequest woke at %v, want 200ms (before 5s SetDelay)", elapsed)
			}
			if r2.Dropped || r2.ResponseCode != CodeAccessAccept {
				t.Fatalf("r2 = %+v", r2)
			}
			if r1.Packet.Identifier != r2.Packet.Identifier || r1.Packet.Authenticator != r2.Packet.Authenticator {
				t.Fatal("expected identical Identifier and Authenticator on UDP retransmission")
			}
			if retryGap := r2.ReceivedAt.Sub(r1.ReceivedAt); retryGap != 200*time.Millisecond {
				t.Fatalf("retryGap = %v, want 200ms", retryGap)
			}

			// Drain delayed reply 2 and clear delay.
			buf := make([]byte, MaxPacketLength)
			if _, err := cli.Read(buf); err != nil {
				t.Fatal(err)
			}
			srv.SetDelay(0)
			srv.SetOnPacket(nil)

			// Verify ResetRequests resets reqGen while WaitForRequest is blocked.
			matchCh := make(chan RecordedRequest, 1)
			go func() {
				r, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
					return r.Packet.Identifier == 77
				})
				if err == nil {
					matchCh <- r
				}
			}()
			synctest.Wait()

			srv.ResetRequests()
			if srv.Requests() != nil {
				t.Fatal("Requests() after ResetRequests() must be nil")
			}
			synctest.Wait()

			wire77 := buildPAPWire(t, 77, reqAuth, secret, "alice", "pw")
			if _, err := cli.Write(wire77); err != nil {
				t.Fatal(err)
			}
			_, _ = cli.Read(buf)
			synctest.Wait()

			select {
			case got := <-matchCh:
				if got.Seq != 3 || got.Packet.Identifier != 77 {
					t.Fatalf("after ResetRequests got %+v, want Seq=3 ID=77", got)
				}
			default:
				t.Fatal("WaitForRequest missed index 0 request after ResetRequests")
			}

			// Context deadline exceeded.
			shortCtx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
			defer cancel()
			if _, err := srv.WaitForRequest(shortCtx, func(RecordedRequest) bool { return false }); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("timeout err = %v, want context.DeadlineExceeded", err)
			}

			// Close wakes blocked WaitForRequest with net.ErrClosed.
			closeErrCh := make(chan error, 1)
			go func() {
				_, err := srv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return false })
				closeErrCh <- err
			}()
			synctest.Wait()
			srv.Close()
			if err := <-closeErrCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Close err = %v, want net.ErrClosed", err)
			}

			// Calling WaitForRequest after Close still returns already-recorded matches
			// and returns net.ErrClosed when no recorded request matches.
			postHit, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Packet.Identifier == 77
			})
			if err != nil || postHit.Seq != 3 {
				t.Fatalf("post-Close hit = (%+v, %v), want Seq=3 nil", postHit, err)
			}
			if _, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
				return r.Packet.Identifier == 88
			}); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("post-Close miss err = %v, want net.ErrClosed", err)
			}

			// External closure of an injected Server.Listener without calling Server.Close
			// must wake blocked WaitForRequest callers immediately instead of hanging.
			pipeLn := wiretest.NewPipeListener()
			streamSrv := NewUnstartedServer(t)
			streamSrv.Secret = secret
			streamSrv.Listener = pipeLn
			streamSrv.Start()
			defer streamSrv.Close()

			extCloseCh := make(chan error, 1)
			go func() {
				_, err := streamSrv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return true })
				extCloseCh <- err
			}()
			synctest.Wait()
			_ = pipeLn.Close()
			if err := <-extCloseCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("external Listener.Close WaitForRequest err = %v, want net.ErrClosed", err)
			}

			// Zero-value unstarted Server Close wakes blocked WaitForRequest.
			var zeroSrv Server
			zeroErrCh := make(chan error, 1)
			go func() {
				_, err := zeroSrv.WaitForRequest(t.Context(), func(RecordedRequest) bool { return true })
				zeroErrCh <- err
			}()
			synctest.Wait()
			zeroSrv.Close()
			if err := <-zeroErrCh; !errors.Is(err, net.ErrClosed) {
				t.Fatalf("zero-value Close err = %v, want net.ErrClosed", err)
			}
		})
	})

	t.Run("transport_failures_wake_waiters", func(t *testing.T) {
		origOut := log.Writer()
		log.SetOutput(&radiusSyncBuf{})
		defer log.SetOutput(origOut)

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		udpBoom := errors.New("radius udp read failure")
		udpSrv := NewUnstartedServer(nil)
		udpSrv.Secret = "secret"
		udpSrv.Conn = &failingReadConn{err: udpBoom}
		udpSrv.Start()
		defer udpSrv.Close()
		if _, err := udpSrv.WaitForRequest(ctx, func(RecordedRequest) bool { return true }); !errors.Is(err, udpBoom) {
			t.Fatalf("UDP failure WaitForRequest = %v, want %v", err, udpBoom)
		}

		acceptBoom := errors.New("radius stream accept failure")
		tcpSrv := NewUnstartedServer(nil)
		tcpSrv.Secret = "secret"
		tcpSrv.Listener = &failingAcceptListener{err: acceptBoom}
		tcpSrv.Start()
		defer tcpSrv.Close()
		if _, err := tcpSrv.WaitForRequest(ctx, func(RecordedRequest) bool { return true }); !errors.Is(err, acceptBoom) {
			t.Fatalf("TCP failure WaitForRequest = %v, want %v", err, acceptBoom)
		}
	})
}

func TestRequestsOrderedByArrivalWhenHooksFinishOutOfOrder(t *testing.T) {
	servers := []struct {
		network string
		start   func(testing.TB) *Server
	}{
		{"udp", func(t testing.TB) *Server { return NewServer(t, DefaultRadSecSecret) }},
		{"tcp", func(t testing.TB) *Server { return NewTCPServer(t, DefaultRadSecSecret) }},
		{"tls", func(t testing.TB) *Server { return NewTLSServer(t) }},
	}
	for _, tc := range servers {
		t.Run(tc.network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			srv := tc.start(t)
			startEntered := make(chan struct{})
			releaseStart := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseStart) }) }
			t.Cleanup(release)
			srv.SetOnPacket(func(ex *Exchange) {
				if ex.Seq == 1 {
					close(startEntered)
					<-releaseStart
				}
			})

			conn, err := srv.Dial(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			send := func(id uint8, status uint32) {
				t.Helper()
				wire, err := (Packet{
					Code:       CodeAccountingRequest,
					Identifier: id,
					Attributes: []Attribute{Uint32Attr(AttrAcctStatusType, status)},
				}).SignRequest(DefaultRadSecSecret, false)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(wire); err != nil {
					t.Fatal(err)
				}
			}

			// The waiter sees Seq 2 first, then Seq 1 inserted before it.
			seq2Seen := make(chan struct{})
			waited := make(chan error, 1)
			go func() {
				_, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
					if r.Seq == 2 {
						close(seq2Seen)
					}
					return r.Seq == 1
				})
				waited <- err
			}()

			send(1, 1) // Start
			select {
			case <-startEntered:
			case <-ctx.Done():
				t.Fatal("hook never saw Seq 1")
			}
			send(2, 2) // Stop
			select {
			case <-seq2Seen:
			case <-ctx.Done():
				t.Fatal("waiter never saw Seq 2")
			}
			release()
			if err := <-waited; err != nil {
				t.Fatalf("WaitForRequest(Seq 1): %v", err)
			}

			reqs := srv.Requests()
			if len(reqs) != 2 || reqs[0].Seq != 1 || reqs[1].Seq != 2 {
				t.Fatalf("Requests() = %d records, first Seq %d, want Seqs [1 2]", len(reqs), reqs[0].Seq)
			}
			if reqs[1].ReceivedAt.Before(reqs[0].ReceivedAt) {
				t.Fatalf("ReceivedAt goes backwards: %v then %v", reqs[0].ReceivedAt, reqs[1].ReceivedAt)
			}
			first, err := srv.WaitForRequest(ctx, func(RecordedRequest) bool { return true })
			if err != nil || first.Seq != 1 {
				t.Fatalf("WaitForRequest(any) = (Seq %d, %v), want Seq 1", first.Seq, err)
			}
		})
	}
}

func TestWaitForRequestPrefersStoredRecordOverContextError(t *testing.T) {
	// Each iteration leaves both the record and the canceled context ready when
	// WaitForRequest selects; repeating covers select's random choice.
	for range 64 {
		srv := NewUnstartedServer(t)
		srv.recordRequest(RecordedRequest{Seq: 1})
		ctx, cancel := context.WithCancel(t.Context())
		got, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
			if r.Seq == 1 {
				srv.recordRequest(RecordedRequest{Seq: 2})
				cancel()
			}
			return r.Seq == 2
		})
		if err != nil || got.Seq != 2 {
			t.Fatalf("WaitForRequest = (Seq %d, %v), want the stored Seq 2", got.Seq, err)
		}
	}
}
