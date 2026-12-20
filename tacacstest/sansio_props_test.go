package tacacstest

import (
	"bytes"
	"crypto/md5"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSansIOCoreHasNoIOOrClockDependencies(t *testing.T) {
	t.Parallel()

	coreFiles := []string{
		"packet.go",
		"core.go",
	}

	forbiddenImports := map[string]bool{
		"crypto/rand": true,
		"net":         true,
		"net/http":    true,
		"context":     true,
		"os":          true,
		"io":          true,
		"log":         true,
		"testing":     true,
		"sync":        true,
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
				if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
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
			id, ok := sel.X.(*ast.Ident)
			if !ok || !timeAliases[id.Name] {
				return true
			}
			if forbiddenTimeCalls[sel.Sel.Name] {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d calls forbidden %s.%s", filename, pos.Line, id.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

type shadowSession struct {
	nextSeq uint8
	phase   authenPhase
	service AuthenService
	user    string
}

func TestTACACSCoreStatefulRandomWalk(t *testing.T) {
	t.Parallel()

	for _, seed := range []uint64{1, 42, 20261220, 0xCAFEBABE, 0x89079887} {
		rng := rand.New(rand.NewPCG(seed, seed^0x5A5A))
		isTLS := seed%2 == 1
		cfg := &coreConfig{
			secret:             "walk-secret",
			allowSingleConnect: true,
			enablePassword:     "en-init",
			hasEnablePassword:  true,
			users: map[string]userRecord{
				"alice": {Password: "pw-a", AuthorArgs: []string{"service=shell"}, PrivLevel: 15, HasPrivLevel: true},
				"bob":   {Password: "pw-b", AuthorArgs: []string{"priv-lvl*7", "cmd=show"}, PrivLevel: 15, HasPrivLevel: true},
			},
		}
		conn := newConnState()
		shadow := make(map[uint32]shadowSession)

		baseFlags := FlagSingleConnect
		if isTLS {
			baseFlags |= FlagUnencrypted
		}

		for step := 1; step <= 200; step++ {
			// Periodically mutate user credentials or enable password.
			if rng.IntN(8) == 0 {
				switch rng.IntN(3) {
				case 0:
					newPW := fmt.Sprintf("pw-%d", step)
					cfg.users["alice"] = userRecord{
						Password:     newPW,
						AuthorArgs:   []string{"service=shell", fmt.Sprintf("gen=%d", step)},
						PrivLevel:    15,
						HasPrivLevel: true,
					}
				case 1:
					if _, exists := cfg.users["temp"]; exists {
						delete(cfg.users, "temp")
					} else {
						cfg.users["temp"] = userRecord{Password: "tpw", PrivLevel: 1, HasPrivLevel: true}
					}
				case 2:
					cfg.enablePassword = fmt.Sprintf("en-%d", step)
				}
			}

			sid := uint32(1 + rng.IntN(4))
			sh, active := shadow[sid]

			if active {
				hdr := Header{
					Version:   VersionByte(MajorVersion, MinorVersionDefault),
					Type:      TypeAuthentication,
					SeqNo:     sh.nextSeq,
					Flags:     baseFlags,
					SessionID: sid,
				}
				action := rng.IntN(6)
				switch action {
				case 0: // Client abort
					body, _ := (AuthenContinue{UserMsg: "bye", Flags: AuthenContinueFlagAbort}).Encode()
					plan := cfg.processPacket(step, testRemote(), conn, hdr, nil, body, isTLS)
					wire, _, closeConn, err := cfg.commitPlan(conn, plan, plan.exchange.CloseConn)
					if err != nil || len(wire) != 0 || closeConn {
						t.Fatalf("seed=%d step=%d abort: wire=%d close=%v err=%v", seed, step, len(wire), closeConn, err)
					}
					delete(shadow, sid)

				case 1: // Hook Drop preserves session untouched
					body, _ := (AuthenContinue{UserMsg: "dropped"}).Encode()
					rh, _, closeConn, err := runStep(t, cfg, conn, step, hdr, body, isTLS, func(ex *Exchange) {
						ex.Drop()
					})
					if err != nil || closeConn || rh != (Header{}) {
						t.Fatalf("seed=%d step=%d drop: rh=%+v close=%v err=%v", seed, step, rh, closeConn, err)
					}

				case 2: // Hook GetData keeps session in phaseAwaitPass and advances seq by 2
					body, _ := (AuthenContinue{UserMsg: "challenge"}).Encode()
					rh, rb, closeConn, err := runStep(t, cfg, conn, step, hdr, body, isTLS, func(ex *Exchange) {
						ex.GetData("OTP: ", false)
					})
					if err != nil || closeConn || rh.SeqNo != sh.nextSeq+1 {
						t.Fatalf("seed=%d step=%d GetData: rh=%+v close=%v err=%v", seed, step, rh, closeConn, err)
					}
					rep, _ := DecodeAuthenReply(rb)
					if rep.Status != AuthenStatusGetData || rep.Flags != 0 {
						t.Fatalf("GetData reply = %+v", rep)
					}
					sh.phase = phaseAwaitPass
					sh.nextSeq += 2
					if sh.nextSeq >= 254 {
						delete(shadow, sid)
					} else {
						shadow[sid] = sh
					}

				default: // Normal continue
					if sh.phase == phaseAwaitUser {
						pickedUser := []string{"alice", "bob", "temp", "ghost"}[rng.IntN(4)]
						body, _ := (AuthenContinue{UserMsg: pickedUser}).Encode()
						rh, rb, closeConn, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
						if err != nil || closeConn || rh.SeqNo != sh.nextSeq+1 {
							t.Fatalf("seed=%d step=%d cont user: rh=%+v close=%v err=%v", seed, step, rh, closeConn, err)
						}
						if rep, _ := DecodeAuthenReply(rb); rep.Status != AuthenStatusGetPass {
							t.Fatalf("expected GetPass, got %+v", rep)
						}
						sh.user = pickedUser
						sh.phase = phaseAwaitPass
						sh.nextSeq += 2
						shadow[sid] = sh
					} else {
						var attempt string
						var wantPass bool
						if sh.service == AuthenServiceEnable {
							if rng.IntN(2) == 0 {
								attempt = cfg.enablePassword
								wantPass = true
							} else {
								attempt = "bad-enable"
							}
						} else {
							u, ok := cfg.users[sh.user]
							if ok && rng.IntN(2) == 0 {
								attempt = u.Password
								wantPass = true
							} else {
								attempt = "wrong-pw"
							}
						}
						body, _ := (AuthenContinue{UserMsg: attempt}).Encode()
						_, rb, closeConn, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
						if err != nil || closeConn {
							t.Fatalf("seed=%d step=%d cont pass: close=%v err=%v", seed, step, closeConn, err)
						}
						rep, _ := DecodeAuthenReply(rb)
						wantStatus := AuthenStatusFail
						if wantPass {
							wantStatus = AuthenStatusPass
						}
						if rep.Status != wantStatus {
							t.Fatalf("seed=%d step=%d user=%q status=%d want=%d", seed, step, sh.user, rep.Status, wantStatus)
						}
						delete(shadow, sid)
					}
				}
			} else {
				// Start a fresh session on sid.
				user := []string{"alice", "bob", "temp", "ghost"}[rng.IntN(4)]
				switch rng.IntN(6) {
				case 0: // ASCII empty user (3-step)
					body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin}).Encode()
					hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, Flags: baseFlags, SessionID: sid}
					_, rb, closeConn, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
					if err != nil || closeConn {
						t.Fatalf("ASCII empty start: close=%v err=%v", closeConn, err)
					}
					if rep, _ := DecodeAuthenReply(rb); rep.Status != AuthenStatusGetUser {
						t.Fatalf("want GetUser, got %+v", rep)
					}
					shadow[sid] = shadowSession{nextSeq: 3, phase: phaseAwaitUser, service: AuthenServiceLogin}

				case 1: // ASCII prefilled user or Enable
					svc := AuthenServiceLogin
					if rng.IntN(3) == 0 {
						svc = AuthenServiceEnable
					}
					body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: svc, User: user}).Encode()
					hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthentication, SeqNo: 1, Flags: baseFlags, SessionID: sid}
					_, rb, closeConn, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
					if err != nil || closeConn {
						t.Fatalf("ASCII prefilled start: close=%v err=%v", closeConn, err)
					}
					if rep, _ := DecodeAuthenReply(rb); rep.Status != AuthenStatusGetPass {
						t.Fatalf("want GetPass, got %+v", rep)
					}
					shadow[sid] = shadowSession{nextSeq: 3, phase: phaseAwaitPass, service: svc, user: user}

				case 2: // PAP
					u, ok := cfg.users[user]
					pw := "wrong"
					want := AuthenStatusFail
					if ok && rng.IntN(2) == 0 {
						pw = u.Password
						want = AuthenStatusPass
					}
					body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypePAP, Service: AuthenServiceLogin, User: user, Data: []byte(pw)}).Encode()
					hdr := Header{Version: VersionByte(MajorVersion, MinorVersionOne), Type: TypeAuthentication, SeqNo: 1, Flags: baseFlags, SessionID: sid}
					_, rb, _, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
					if err != nil {
						t.Fatal(err)
					}
					if rep, _ := DecodeAuthenReply(rb); rep.Status != want {
						t.Fatalf("PAP user=%q got %d want %d", user, rep.Status, want)
					}

				case 3: // CHAP
					u, ok := cfg.users[user]
					pw := "wrong"
					want := AuthenStatusFail
					if ok && rng.IntN(2) == 0 {
						pw = u.Password
						want = AuthenStatusPass
					}
					chal := []byte(fmt.Sprintf("ch-%d", step))
					pppID := byte(step)
					sum := md5.Sum(append(append([]byte{pppID}, pw...), chal...))
					data := append(append([]byte{pppID}, chal...), sum[:]...)
					body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeCHAP, Service: AuthenServiceLogin, User: user, Data: data}).Encode()
					hdr := Header{Version: VersionByte(MajorVersion, MinorVersionOne), Type: TypeAuthentication, SeqNo: 1, Flags: baseFlags, SessionID: sid}
					_, rb, _, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
					if err != nil {
						t.Fatal(err)
					}
					if rep, _ := DecodeAuthenReply(rb); rep.Status != want {
						t.Fatalf("CHAP user=%q got %d want %d", user, rep.Status, want)
					}

				case 4: // Authorization
					body, _ := (AuthorRequest{User: user, Args: []string{"service=shell"}}).Encode()
					hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthorization, SeqNo: 1, Flags: baseFlags, SessionID: sid}
					_, rb, _, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
					if err != nil {
						t.Fatal(err)
					}
					resp, _ := DecodeAuthorResponse(rb)
					if u, ok := cfg.users[user]; ok {
						wantArgs := slices.Clone(u.AuthorArgs)
						if u.HasPrivLevel && !hasPrivLvlArg(wantArgs) {
							wantArgs = append(wantArgs, fmt.Sprintf("priv-lvl=%d", u.PrivLevel))
						}
						if resp.Status != AuthorStatusPassAdd || !reflect.DeepEqual(resp.Args, wantArgs) {
							t.Fatalf("Author user=%q got %+v, want args %v", user, resp, wantArgs)
						}
					} else if resp.Status != AuthorStatusFail {
						t.Fatalf("Author unknown user=%q got %+v", user, resp)
					}

				default: // Accounting
					body, _ := (AcctRequest{Flags: AcctFlagStart, User: user, Args: []string{"task_id=1"}}).Encode()
					hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAccounting, SeqNo: 1, Flags: baseFlags, SessionID: sid}
					_, rb, _, err := runStep(t, cfg, conn, step, hdr, body, isTLS, nil)
					if err != nil {
						t.Fatal(err)
					}
					if resp, _ := DecodeAcctReply(rb); resp.Status != AcctStatusSuccess {
						t.Fatalf("Acct got %+v", resp)
					}
				}
			}

			// Verify conn.sessions matches shadow keys 1:1.
			if len(conn.sessions) != len(shadow) {
				t.Fatalf("seed=%d step=%d active sessions=%d, shadow=%d", seed, step, len(conn.sessions), len(shadow))
			}
			for id, shSess := range shadow {
				realSess, ok := conn.sessions[id]
				if !ok || realSess.nextClientSeq != shSess.nextSeq || realSess.phase != shSess.phase {
					t.Fatalf("seed=%d step=%d sid=%d mismatch: real=%+v shadow=%+v", seed, step, id, realSess, shSess)
				}
			}
		}
	}
}

func TestTACACSCoreDefensiveCloneAndBoundaries(t *testing.T) {
	t.Parallel()

	// 1. Encoder field-length overflow guards (> 255 or > 65535).
	s256 := strings.Repeat("a", 256)
	s65536 := strings.Repeat("b", 65536)
	manyArgs := make([]string, 256)

	if _, err := (AuthenStart{User: s256}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AuthenStart >255 user err = %v", err)
	}
	if _, err := (AuthenReply{ServerMsg: s65536}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AuthenReply >65535 msg err = %v", err)
	}
	if _, err := (AuthenContinue{UserMsg: s65536}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AuthenContinue >65535 msg err = %v", err)
	}
	if _, err := (AuthorRequest{Args: manyArgs}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AuthorRequest >255 args err = %v", err)
	}
	if _, err := (AuthorRequest{Args: []string{s256}}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AuthorRequest >255 single arg err = %v", err)
	}
	if _, err := (AuthorResponse{Args: manyArgs}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AuthorResponse >255 args err = %v", err)
	}
	if _, err := (AuthorResponse{Args: []string{s256}}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AuthorResponse >255 single arg err = %v", err)
	}
	if _, err := (AcctRequest{Args: manyArgs}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AcctRequest >255 args err = %v", err)
	}
	if _, err := (AcctRequest{Args: []string{s256}}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AcctRequest >255 single arg err = %v", err)
	}
	if _, err := (AcctReply{ServerMsg: s65536}).Encode(); !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("AcctReply >65535 msg err = %v", err)
	}

	// 2. Authorization & Accounting non-seq-1 guards and defensive slice cloning on Exchange.
	cfg := &coreConfig{
		secret: "clone-key",
		users:  map[string]userRecord{"alice": {Password: "pw", AuthorArgs: []string{"a=1"}}},
	}
	authBody, _ := (AuthorRequest{User: "alice", Args: []string{"cmd=show"}}).Encode()
	hdr := Header{Version: VersionByte(MajorVersion, MinorVersionDefault), Type: TypeAuthorization, SeqNo: 1, SessionID: 77}

	rawBuf := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	plan := cfg.processPacket(1, testRemote(), newConnState(), hdr, []byte("wire"), authBody, false)
	plan.exchange.SendRaw(rawBuf)
	rawBuf[0] = 0x00 // mutating caller buffer must not mutate SendRaw reply
	wire, rec, _, err := cfg.commitPlan(newConnState(), plan, plan.exchange.CloseConn)
	if err != nil || !bytes.Equal(wire, []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("SendRaw clone isolation failed: wire=%x err=%v", wire, err)
	}
	recCp := cloneRecord(rec)
	if len(recCp.Args) > 0 {
		recCp.Args[0] = "mutated"
		if rec.Args[0] == "mutated" {
			t.Fatal("cloneRecord aliased Args slice")
		}
	}

	// Hook mutual override precedence: Drop -> AuthorError -> AuthorPassRepl.
	_, rb, _, err := runStep(t, cfg, newConnState(), 2, hdr, authBody, false, func(ex *Exchange) {
		ex.Drop()
		ex.AuthorError("err")
		args := []string{"priv-lvl=1"}
		ex.AuthorPassRepl(args...)
		args[0] = "tampered"
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp, _ := DecodeAuthorResponse(rb); resp.Status != AuthorStatusPassRepl || !reflect.DeepEqual(resp.Args, []string{"priv-lvl=1"}) {
		t.Fatalf("AuthorPassRepl hook precedence/clone failed: %+v", resp)
	}

	// 3. responseDelay overflow saturation and negative clamping.
	if got := responseDelay(time.Duration(math.MaxInt64), time.Second); got != time.Duration(math.MaxInt64) {
		t.Fatalf("responseDelay overflow = %v, want MaxInt64", got)
	}
	if got := responseDelay(-5*time.Second, 10*time.Millisecond); got != 10*time.Millisecond {
		t.Fatalf("responseDelay negative base = %v, want 10ms", got)
	}
	if got := responseDelay(10*time.Millisecond, -5*time.Second); got != 10*time.Millisecond {
		t.Fatalf("responseDelay negative extra = %v, want 10ms", got)
	}
}

func TestTACACSCoreStepAllocBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping alloc bound check in short mode")
	}
	cfg := &coreConfig{
		secret:             "bench-secret",
		allowSingleConnect: true,
		users: map[string]userRecord{
			"alice": {Password: "pw123", AuthorArgs: []string{"service=shell"}, PrivLevel: 15, HasPrivLevel: true},
		},
	}
	body, err := (AuthenStart{
		Action:  AuthenActionLogin,
		Type:    AuthenTypePAP,
		Service: AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw123"),
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	hdr := Header{
		Version:   VersionByte(MajorVersion, MinorVersionOne),
		Type:      TypeAuthentication,
		SeqNo:     1,
		Flags:     FlagSingleConnect,
		SessionID: 1,
	}
	wire, _ := EncodePacket(hdr, cfg.secret, body)
	conn := newConnState()
	remote := testRemote()

	allocs := testing.AllocsPerRun(200, func() {
		plan := cfg.processPacket(1, remote, conn, hdr, wire, body, false)
		reply, _, _, cerr := cfg.commitPlan(conn, plan, plan.exchange.CloseConn)
		if cerr != nil || len(reply) == 0 {
			t.Fatalf("unexpected commitPlan result: len=%d err=%v", len(reply), cerr)
		}
	})
	if allocs > 25 {
		t.Fatalf("TACACS+ core step allocs = %.1f, want <= 25", allocs)
	}
}
