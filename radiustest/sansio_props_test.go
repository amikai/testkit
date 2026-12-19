package radiustest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
)

func TestRadiusCoreStatefulRandomWalk(t *testing.T) {
	t.Parallel()

	const secret = "walk-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.10:18120")
	names := []string{"alice", "bob", "carol"}

	for _, seed := range []uint64{1, 2, 3, 4} {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		core := &serverCore{secret: secret}
		refUsers := make(map[string]string)
		requireMA := false

		for stepIdx := range 150 {
			switch rng.IntN(5) {
			case 0: // SetUser
				name := names[rng.IntN(len(names))]
				pw := fmt.Sprintf("pw-%d", rng.IntN(3))
				core.setUser(name, pw, []Attribute{StringAttr(AttrReplyMessage, "hi-"+name)})
				refUsers[name] = pw

			case 1: // DeleteUser
				name := names[rng.IntN(len(names))]
				delete(core.users, name)
				delete(refUsers, name)

			case 2: // Toggle RequireMessageAuthenticator
				requireMA = rng.IntN(2) == 1
				core.requireMessageAuth = requireMA

			case 3: // Send PAP Access-Request
				name := names[rng.IntN(len(names))]
				pw := fmt.Sprintf("pw-%d", rng.IntN(3))
				withMA := rng.IntN(2) == 1
				var reqAuth [16]byte
				for i := range reqAuth {
					reqAuth[i] = byte(rng.IntN(256))
				}
				enc, err := EncryptUserPassword(pw, reqAuth, secret)
				if err != nil {
					t.Fatal(err)
				}
				raw := makeSignedAccessRequest(t, Packet{
					Code:          CodeAccessRequest,
					Identifier:    byte(stepIdx),
					Authenticator: reqAuth,
					Attributes: []Attribute{
						StringAttr(AttrUserName, name),
						{Type: AttrUserPassword, Value: enc},
					},
				}, secret, withMA)

				res := core.step(peer, raw)
				if requireMA && !withMA {
					if res.send || res.discardReason == "" {
						t.Fatalf("seed=%d step=%d expected missing MA discard, got %+v", seed, stepIdx, res)
					}
					continue
				}
				if !res.send || res.encodeErr != nil {
					t.Fatalf("seed=%d step=%d PAP step failed: %+v", seed, stepIdx, res)
				}
				resp := verifySignedResponse(t, res.wire, reqAuth, secret, withMA || requireMA)
				wantPW, exists := refUsers[name]
				if exists && wantPW == pw {
					if resp.Code != CodeAccessAccept || !res.exchange.Authenticated {
						t.Fatalf("seed=%d step=%d want Accept, got %v", seed, stepIdx, resp.Code)
					}
				} else {
					if resp.Code != CodeAccessReject || res.exchange.Authenticated {
						t.Fatalf("seed=%d step=%d want Reject, got %v", seed, stepIdx, resp.Code)
					}
				}

			case 4: // Send signed Accounting-Request
				name := names[rng.IntN(len(names))]
				raw := makeSignedAccountingRequest(t, Packet{
					Code:       CodeAccountingRequest,
					Identifier: byte(stepIdx),
					Attributes: []Attribute{StringAttr(AttrUserName, name), Uint32Attr(AttrAcctStatusType, 1)},
				}, secret)
				var reqAuth [16]byte
				copy(reqAuth[:], raw[4:20])
				res := core.step(peer, raw)
				if !res.send || res.encodeErr != nil {
					t.Fatalf("seed=%d step=%d Acct step failed: %+v", seed, stepIdx, res)
				}
				resp := verifySignedResponse(t, res.wire, reqAuth, secret, false)
				if resp.Code != CodeAccountingResponse {
					t.Fatalf("seed=%d step=%d Acct resp code=%v, want Accounting-Response", seed, stepIdx, resp.Code)
				}
			}
		}
	}
}

func TestRadiusCoreMetamorphicDeterminismAndProxyStateOrder(t *testing.T) {
	t.Parallel()

	const secret = "meta-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.11:18120")
	reqAuth := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12, 13, 14, 15, 16}

	enc, err := EncryptUserPassword("pw", reqAuth, secret)
	if err != nil {
		t.Fatal(err)
	}

	// Metamorphic property 1: arbitrary Proxy-State permutation is echoed verbatim in order.
	proxyStates := [][]byte{[]byte("edge-1"), []byte("core-9"), []byte("gw-0"), []byte("leaf-7")}
	attrs := []Attribute{
		StringAttr(AttrUserName, "alice"),
		{Type: AttrUserPassword, Value: enc},
	}
	for _, ps := range proxyStates {
		attrs = append(attrs, Attribute{Type: AttrProxyState, Value: ps})
	}
	raw := makeSignedAccessRequest(t, Packet{
		Code: CodeAccessRequest, Identifier: 17, Authenticator: reqAuth, Attributes: attrs,
	}, secret, true)

	c1 := &serverCore{secret: secret}
	c1.setUser("alice", "pw", []Attribute{StringAttr(AttrReplyMessage, "ok")})
	c2 := &serverCore{secret: secret}
	c2.setUser("alice", "pw", []Attribute{StringAttr(AttrReplyMessage, "ok")})

	r1 := c1.step(peer, raw)
	r2 := c2.step(peer, raw)
	if !r1.send || !bytes.Equal(r1.wire, r2.wire) {
		t.Fatalf("identical RADIUS steps were not bit-for-bit deterministic")
	}
	resp := verifySignedResponse(t, r1.wire, reqAuth, secret, true)
	gotPS := resp.GetAll(AttrProxyState)
	if len(gotPS) != len(proxyStates) {
		t.Fatalf("Proxy-State len = %d, want %d", len(gotPS), len(proxyStates))
	}
	for i := range proxyStates {
		if !bytes.Equal(gotPS[i], proxyStates[i]) {
			t.Fatalf("Proxy-State[%d] = %q, want %q", i, gotPS[i], proxyStates[i])
		}
	}
}

func TestRadiusCoreGoldenWireVectors(t *testing.T) {
	t.Parallel()

	const secret = "golden-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.12:18120")
	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	core := &serverCore{secret: secret}
	core.setUser("alice", "pw", []Attribute{StringAttr(AttrReplyMessage, "golden")})

	enc, err := EncryptUserPassword("pw", reqAuth, secret)
	if err != nil {
		t.Fatal(err)
	}
	papWire := makeSignedAccessRequest(t, Packet{
		Code: CodeAccessRequest, Identifier: 1, Authenticator: reqAuth,
		Attributes: []Attribute{StringAttr(AttrUserName, "alice"), {Type: AttrUserPassword, Value: enc}},
	}, secret, true)
	papRes := core.step(peer, papWire)
	if !papRes.send || papRes.encodeErr != nil {
		t.Fatalf("pap golden failed: %+v", papRes)
	}
	papSum := sha256.Sum256(papRes.wire)
	const wantPAPSHA256 = "4115531fe65f44491605b04acd66444e64d72e6d1d9225c8a33c40b4ee496993"
	if got := hex.EncodeToString(papSum[:]); got != wantPAPSHA256 {
		t.Fatalf("PAP golden wire SHA-256 = %s, want %s", got, wantPAPSHA256)
	}

	acctWire := makeSignedAccountingRequest(t, Packet{
		Code: CodeAccountingRequest, Identifier: 2,
		Attributes: []Attribute{StringAttr(AttrUserName, "alice"), Uint32Attr(AttrAcctStatusType, 1)},
	}, secret)
	acctRes := core.step(peer, acctWire)
	if !acctRes.send || acctRes.encodeErr != nil {
		t.Fatalf("acct golden failed: %+v", acctRes)
	}
	acctSum := sha256.Sum256(acctRes.wire)
	const wantAcctSHA256 = "384ce84c6c472ed87715a5d7a17cbfe700ef9db7e503e4e0985dfec3e5e5a59e"
	if got := hex.EncodeToString(acctSum[:]); got != wantAcctSHA256 {
		t.Fatalf("Accounting golden wire SHA-256 = %s, want %s", got, wantAcctSHA256)
	}
}

func TestRadiusCoreStepAllocBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc bound check in short mode")
	}

	const secret = "alloc-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.13:18120")
	reqAuth := [16]byte{1, 2, 3, 4}
	core := &serverCore{secret: secret}
	core.setUser("alice", "pw", []Attribute{StringAttr(AttrReplyMessage, "ok")})

	enc, _ := EncryptUserPassword("pw", reqAuth, secret)
	papWire := makeSignedAccessRequest(t, Packet{
		Code: CodeAccessRequest, Identifier: 1, Authenticator: reqAuth,
		Attributes: []Attribute{StringAttr(AttrUserName, "alice"), {Type: AttrUserPassword, Value: enc}},
	}, secret, true)

	malformedAllocs := testing.AllocsPerRun(200, func() {
		res := core.step(peer, []byte{0x01, 0x02})
		if res.send {
			t.Fatal("malformed sent")
		}
	})
	if malformedAllocs > 8 {
		t.Fatalf("malformed RADIUS step allocs = %.1f, want <= 8", malformedAllocs)
	}

	papAllocs := testing.AllocsPerRun(200, func() {
		res := core.step(peer, papWire)
		if !res.send {
			t.Fatal("PAP did not send")
		}
	})
	if papAllocs > 40 {
		t.Fatalf("PAP RADIUS step allocs = %.1f, want <= 40", papAllocs)
	}
}

func BenchmarkRadiusCoreStepPAP(b *testing.B) {
	const secret = "bench-radius-secret"
	peer := netip.MustParseAddrPort("192.0.2.13:18120")
	reqAuth := [16]byte{1, 2, 3, 4}
	core := &serverCore{secret: secret}
	core.setUser("alice", "pw", []Attribute{StringAttr(AttrReplyMessage, "ok")})
	enc, _ := EncryptUserPassword("pw", reqAuth, secret)
	pkt := Packet{
		Code: CodeAccessRequest, Identifier: 1, Authenticator: reqAuth,
		Attributes: []Attribute{StringAttr(AttrUserName, "alice"), {Type: AttrUserPassword, Value: enc}},
	}
	raw, _ := pkt.MarshalBinary()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = core.step(peer, raw)
	}
}
