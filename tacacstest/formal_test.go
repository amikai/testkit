package tacacstest

import (
	"bytes"
	"crypto/md5"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

type formalActionKind uint8

const (
	actStartASCIIEmpty formalActionKind = iota
	actStartASCIIUser
	actStartEnable
	actStartPAPOK
	actStartPAPBad
	actStartCHAPOK
	actStartCHAPBad
	actStartAuthorOK
	actStartAuthorBad
	actStartAcct
	actContinueUser
	actContinuePassOK
	actContinuePassBad
	actContinueEnableOK
	actContinueAbort
	actHookDrop
	actHookShortCircuitPass
	actStartUnencrypted
	actBadSeqEven
	actBadSeqMissing
	actDuplicateStart
	actSeq253WrapGuard
	actTLSMissingUnencrypted
)

type formalStep struct {
	kind     formalActionKind
	sid      uint32
	clientSC bool
}

func (s formalStep) String() string {
	return fmt.Sprintf("sid=%d kind=%d sc=%v", s.sid, s.kind, s.clientSC)
}

func formalCHAP(pppID byte, password string, challenge []byte) []byte {
	h := md5.New()
	_, _ = h.Write([]byte{pppID})
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(challenge)
	sum := h.Sum(nil)
	out := make([]byte, 1+len(challenge)+len(sum))
	out[0] = pppID
	copy(out[1:], challenge)
	copy(out[1+len(challenge):], sum)
	return out
}

func cloneConnState(src *connState) *connState {
	dst := newConnState()
	for sid, sess := range src.sessions {
		cp := *sess
		dst.sessions[sid] = &cp
	}
	return dst
}

// canonicalConnKey builds an exact structural key for BFS deduplication so
// distinct session phase/seq/single-connect combinations are all explored once.
func canonicalConnKey(c *connState) string {
	var b strings.Builder
	for _, sid := range []uint32{1, 2} {
		sess, ok := c.sessions[sid]
		if !ok {
			fmt.Fprintf(&b, "%d:-|", sid)
			continue
		}
		fmt.Fprintf(&b, "%d:%d:%d:%d:%d:%s:%v|",
			sid, sess.typ, sess.nextClientSeq, sess.phase, sess.service, sess.user, sess.singleConnect)
	}
	return b.String()
}

func buildFormalPacket(c *connState, step formalStep, isTLS bool) (Header, []byte, func(*Exchange), bool) {
	var flags uint8
	if step.clientSC {
		flags |= FlagSingleConnect
	}
	if isTLS && step.kind != actTLSMissingUnencrypted {
		flags |= FlagUnencrypted
	}
	ver := VersionByte(MajorVersion, MinorVersionDefault)
	verOne := VersionByte(MajorVersion, MinorVersionOne)

	switch step.kind {
	case actStartASCIIEmpty:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartASCIIUser:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin, User: "alice"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartEnable:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceEnable, User: "alice"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartPAPOK:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypePAP, Service: AuthenServiceLogin, User: "alice", Data: []byte("pw")}).MarshalBinary()
		return Header{Version: verOne, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartPAPBad:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypePAP, Service: AuthenServiceLogin, User: "alice", Data: []byte("bad")}).MarshalBinary()
		return Header{Version: verOne, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartCHAPOK:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeCHAP, Service: AuthenServiceLogin, User: "alice", Data: formalCHAP(1, "pw", []byte("ch"))}).MarshalBinary()
		return Header{Version: verOne, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartCHAPBad:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeCHAP, Service: AuthenServiceLogin, User: "alice", Data: formalCHAP(1, "bad", []byte("ch"))}).MarshalBinary()
		return Header{Version: verOne, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartAuthorOK:
		body, _ := (AuthorRequest{User: "alice", Args: []string{"service=shell"}}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthorization, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartAuthorBad:
		body, _ := (AuthorRequest{User: "nobody", Args: []string{"service=shell"}}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthorization, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartAcct:
		body, _ := (AcctRequest{Flags: AcctFlagStart, User: "alice", Args: []string{"task_id=1"}}).MarshalBinary()
		return Header{Version: ver, Type: TypeAccounting, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actStartUnencrypted:
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypePAP, Service: AuthenServiceLogin, User: "alice", Data: []byte("pw")}).MarshalBinary()
		return Header{Version: verOne, Type: TypeAuthentication, SeqNo: 1, Flags: flags | FlagUnencrypted, SessionID: step.sid}, body, nil, true
	case actTLSMissingUnencrypted:
		if !isTLS {
			return Header{}, nil, nil, false
		}
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypePAP, Service: AuthenServiceLogin, User: "alice", Data: []byte("pw")}).MarshalBinary()
		return Header{Version: verOne, Type: TypeAuthentication, SeqNo: 1, Flags: flags &^ FlagUnencrypted, SessionID: step.sid}, body, nil, true
	case actDuplicateStart:
		if _, ok := c.sessions[step.sid]; !ok {
			return Header{}, nil, nil, false
		}
		body, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin, User: "alice"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: step.sid}, body, nil, true
	case actBadSeqEven:
		body, _ := (AuthenContinue{UserMsg: "x"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: 2, Flags: flags, SessionID: step.sid}, body, nil, true
	case actBadSeqMissing:
		if _, ok := c.sessions[step.sid]; ok {
			return Header{}, nil, nil, false
		}
		body, _ := (AuthenContinue{UserMsg: "x"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: 3, Flags: flags, SessionID: step.sid}, body, nil, true
	case actSeq253WrapGuard:
		sess, ok := c.sessions[step.sid]
		if !ok || sess.typ != TypeAuthentication || sess.phase != phaseAwaitPass {
			return Header{}, nil, nil, false
		}
		// Jump session cursor to the last non-wrapping odd client sequence (253).
		sess.nextClientSeq = 253
		body, _ := (AuthenContinue{UserMsg: "x"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: 253, Flags: flags, SessionID: step.sid}, body, func(ex *Exchange) {
			ex.GetPass("again: ", true)
		}, true
	}

	sess, ok := c.sessions[step.sid]
	if !ok || sess.typ != TypeAuthentication {
		return Header{}, nil, nil, false
	}
	if sess.nextClientSeq >= 253 {
		return Header{}, nil, nil, false
	}
	switch step.kind {
	case actContinueUser:
		if sess.phase != phaseAwaitUser {
			return Header{}, nil, nil, false
		}
		body, _ := (AuthenContinue{UserMsg: "alice"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: sess.nextClientSeq, Flags: flags, SessionID: step.sid}, body, nil, true
	case actContinuePassOK:
		if sess.phase != phaseAwaitPass || sess.service == AuthenServiceEnable {
			return Header{}, nil, nil, false
		}
		body, _ := (AuthenContinue{UserMsg: "pw"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: sess.nextClientSeq, Flags: flags, SessionID: step.sid}, body, nil, true
	case actContinuePassBad:
		if sess.phase != phaseAwaitPass {
			return Header{}, nil, nil, false
		}
		body, _ := (AuthenContinue{UserMsg: "wrong"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: sess.nextClientSeq, Flags: flags, SessionID: step.sid}, body, nil, true
	case actContinueEnableOK:
		if sess.phase != phaseAwaitPass || sess.service != AuthenServiceEnable {
			return Header{}, nil, nil, false
		}
		body, _ := (AuthenContinue{UserMsg: "enpw"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: sess.nextClientSeq, Flags: flags, SessionID: step.sid}, body, nil, true
	case actContinueAbort:
		body, _ := (AuthenContinue{Flags: AuthenContinueFlagAbort}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: sess.nextClientSeq, Flags: flags, SessionID: step.sid}, body, nil, true
	case actHookDrop:
		body, _ := (AuthenContinue{UserMsg: "pw"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: sess.nextClientSeq, Flags: flags, SessionID: step.sid}, body, func(ex *Exchange) {
			ex.Drop()
		}, true
	case actHookShortCircuitPass:
		body, _ := (AuthenContinue{UserMsg: "override"}).MarshalBinary()
		return Header{Version: ver, Type: TypeAuthentication, SeqNo: sess.nextClientSeq, Flags: flags, SessionID: step.sid}, body, func(ex *Exchange) {
			ex.Pass("hook")
		}, true
	}
	return Header{}, nil, nil, false
}

// TestFormalBFSStateMachine explores reachable connState transitions across
// two multiplexed session IDs directly against the real coreConfig.processPacket
// and commitPlan logic (no abstract model drift).
func TestFormalBFSStateMachine(t *testing.T) {
	t.Parallel()

	type coverage struct {
		awaitUser             bool
		awaitPass             bool
		multiSession          bool
		abortCleaned          bool
		hookDropKept          bool
		hookPassClosed        bool
		unencRejected         bool
		tlsMissingUnencReject bool
		badSeqRejected        bool
		missingSession        bool
		seq253Closed          bool
	}

	var cov coverage
	totalStates := 0
	totalTransitions := 0

	allKinds := []formalActionKind{
		actStartASCIIEmpty, actStartASCIIUser, actStartEnable,
		actStartPAPOK, actStartPAPBad, actStartCHAPOK, actStartCHAPBad,
		actStartAuthorOK, actStartAuthorBad, actStartAcct,
		actContinueUser, actContinuePassOK, actContinuePassBad, actContinueEnableOK,
		actContinueAbort, actHookDrop, actHookShortCircuitPass,
		actStartUnencrypted, actBadSeqEven, actBadSeqMissing, actDuplicateStart,
		actSeq253WrapGuard, actTLSMissingUnencrypted,
	}

	for _, allowSC := range []bool{false, true} {
		for _, isTLS := range []bool{false, true} {
			cfg := &coreConfig{
				secret:             "secret",
				allowSingleConnect: allowSC,
				enablePassword:     "enpw",
				hasEnablePassword:  true,
				users: map[string]userRecord{
					"alice": {Password: "pw", AuthorArgs: []string{"service=shell", "priv-lvl=15"}},
				},
			}

			type node struct {
				state *connState
				trace []string
			}
			init := newConnState()
			visited := map[string]bool{canonicalConnKey(init): true}
			queue := []node{{state: init}}
			const maxStates = 800

			for len(queue) > 0 && len(visited) < maxStates {
				cur := queue[0]
				queue = queue[1:]
				totalStates++

				for _, sid := range []uint32{1, 2} {
					for _, clientSC := range []bool{false, true} {
						for _, kind := range allKinds {
							next := cloneConnState(cur.state)
							// Skip starting a duplicate session unless testing actDuplicateStart.
							if _, exists := next.sessions[sid]; exists &&
								kind >= actStartASCIIEmpty && kind <= actStartAcct {
								continue
							}
							if kind == actStartUnencrypted || kind == actTLSMissingUnencrypted {
								if _, exists := next.sessions[sid]; exists {
									continue
								}
							}
							// Skip seq>1 cap blowup on normal continue loops: keep nextClientSeq <= 5.
							if kind != actSeq253WrapGuard {
								if sess, ok := next.sessions[sid]; ok && sess.nextClientSeq > 5 &&
									kind >= actContinueUser && kind <= actHookShortCircuitPass {
									continue
								}
							}

							hdr, body, hook, ok := buildFormalPacket(next, formalStep{kind: kind, sid: sid, clientSC: clientSC}, isTLS)
							if !ok {
								continue
							}
							totalTransitions++
							beforeKey := canonicalConnKey(next)
							beforeSess, hadBefore := next.sessions[sid]
							var beforeSC bool
							if hadBefore {
								beforeSC = beforeSess.singleConnect
							}

							plan := cfg.processPacket(totalTransitions, netip.AddrPort{}, next, hdr, nil, body, isTLS)
							if plan.exchange == nil {
								// Error path invariants.
								if plan.err == nil {
									t.Fatalf("nil exchange without error: step=%v trace=%v", kind, cur.trace)
								}
								if kind == actBadSeqEven || kind == actDuplicateStart {
									if !errors.Is(plan.err, ErrBadSequence) {
										t.Fatalf("expected ErrBadSequence for kind=%d, got %v", kind, plan.err)
									}
									cov.badSeqRejected = true
								}
								if kind == actBadSeqMissing {
									if !errors.Is(plan.err, ErrSessionNotFound) {
										t.Fatalf("expected ErrSessionNotFound, got %v", plan.err)
									}
									cov.missingSession = true
								}
								continue
							}

							defaultClose := plan.exchange.CloseConn
							if hook != nil {
								hook(plan.exchange)
							}
							wire, _, closeConn, err := cfg.commitPlan(next, plan, defaultClose)
							if err != nil {
								t.Fatalf("commitPlan err=%v allowSC=%v tls=%v kind=%d trace=%v",
									err, allowSC, isTLS, kind, cur.trace)
							}

							// Universal invariant: no session in map may ever be in phaseDone.
							for id, s := range next.sessions {
								if s.phase == phaseDone {
									t.Fatalf("phaseDone session %d leaked in conn.sessions", id)
								}
								if s.phase == phaseAwaitUser {
									cov.awaitUser = true
								}
								if s.phase == phaseAwaitPass {
									cov.awaitPass = true
								}
							}
							if len(next.sessions) == 2 {
								cov.multiSession = true
							}

							switch kind {
							case actContinueAbort:
								if len(wire) != 0 {
									t.Fatalf("abort emitted %d reply bytes", len(wire))
								}
								if _, still := next.sessions[sid]; still {
									t.Fatalf("abort left session %d in map", sid)
								}
								wantClose := !(allowSC && (beforeSC || clientSC))
								if closeConn != wantClose {
									t.Fatalf("abort closeConn=%v want %v (allowSC=%v beforeSC=%v clientSC=%v)",
										closeConn, wantClose, allowSC, beforeSC, clientSC)
								}
								cov.abortCleaned = true

							case actHookDrop:
								if len(wire) != 0 {
									t.Fatalf("Drop emitted %d reply bytes", len(wire))
								}
								if closeConn {
									t.Fatalf("Drop unexpectedly requested closeConn=true")
								}
								if canonicalConnKey(next) != beforeKey {
									t.Fatalf("Drop mutated connState: before=%s after=%s", beforeKey, canonicalConnKey(next))
								}
								cov.hookDropKept = true

							case actHookShortCircuitPass:
								if _, still := next.sessions[sid]; still {
									t.Fatalf("short-circuit Pass left session %d in map", sid)
								}
								wantClose := !(allowSC && (beforeSC || clientSC))
								if closeConn != wantClose {
									t.Fatalf("short-circuit Pass closeConn=%v want %v", closeConn, wantClose)
								}
								cov.hookPassClosed = true

							case actSeq253WrapGuard:
								if !closeConn {
									t.Fatalf("seq=253 did not force closeConn=true")
								}
								if _, still := next.sessions[sid]; still {
									t.Fatalf("seq=253 left session %d in map", sid)
								}
								cov.seq253Closed = true

							default:
								rh, _, derr := ParsePacket(wire, cfg.secret, MaxBodyLength)
								if derr != nil {
									t.Fatalf("reply ParsePacket failed: %v (kind=%d tls=%v)", derr, kind, isTLS)
								}
								if rh.SeqNo != hdr.SeqNo+1 || rh.SeqNo%2 != 0 || rh.SeqNo == 0 {
									t.Fatalf("bad reply seq_no=%d for req=%d", rh.SeqNo, hdr.SeqNo)
								}
								if rh.Flags&FlagSingleConnect != 0 && !allowSC {
									t.Fatalf("FlagSingleConnect echoed while allowSingleConnect=false")
								}
								if kind == actStartUnencrypted && !isTLS {
									if rh.Flags&FlagUnencrypted != 0 {
										t.Fatalf("plain TCP unencrypted request got unencrypted reply")
									}
									if !closeConn {
										t.Fatalf("plain TCP unencrypted request did not close connection")
									}
									cov.unencRejected = true
								}
								if kind == actTLSMissingUnencrypted {
									if !errors.Is(plan.err, ErrUnencryptedRequired) {
										t.Fatalf("TLS missing FlagUnencrypted err=%v, want ErrUnencryptedRequired", plan.err)
									}
									if rh.Flags&FlagUnencrypted == 0 {
										t.Fatalf("TLS missing FlagUnencrypted error reply lacked FlagUnencrypted")
									}
									if !closeConn {
										t.Fatalf("TLS missing FlagUnencrypted did not close connection")
									}
									cov.tlsMissingUnencReject = true
								}
							}

							// Keep BFS state space bounded to non-wrap normal transitions.
							if kind != actSeq253WrapGuard && kind != actStartUnencrypted && kind != actTLSMissingUnencrypted {
								k := canonicalConnKey(next)
								if !visited[k] {
									visited[k] = true
									nextTrace := append(append([]string(nil), cur.trace...), fmt.Sprintf("sid=%d,k=%d,sc=%v", sid, kind, clientSC))
									queue = append(queue, node{state: next, trace: nextTrace})
								}
							}
						}
					}
				}
			}
		}
	}

	t.Logf("BFS explored %d states, %d transitions", totalStates, totalTransitions)
	if !cov.awaitUser || !cov.awaitPass || !cov.multiSession ||
		!cov.abortCleaned || !cov.hookDropKept || !cov.hookPassClosed ||
		!cov.unencRejected || !cov.tlsMissingUnencReject || !cov.badSeqRejected || !cov.missingSession || !cov.seq253Closed {
		t.Fatalf("incomplete formal coverage: %+v", cov)
	}
}

func TestFormalTACACSProtocolDecisionTable(t *testing.T) {
	t.Parallel()

	papBody, _ := (AuthenStart{
		Action:  AuthenActionLogin,
		Type:    AuthenTypePAP,
		Service: AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw"),
	}).MarshalBinary()
	authorBody, _ := (AuthorRequest{User: "alice", Args: []string{"service=shell"}}).MarshalBinary()
	acctBody, _ := (AcctRequest{Flags: AcctFlagStart, User: "alice", Args: []string{"task_id=1"}}).MarshalBinary()

	for _, isTLS := range []bool{false, true} {
		for _, allowUnenc := range []bool{false, true} {
			for _, allowSC := range []bool{false, true} {
				cfg := &coreConfig{
					secret:             "matrix-secret",
					allowUnencrypted:   allowUnenc,
					allowSingleConnect: allowSC,
					users: map[string]userRecord{
						"alice": {Password: "pw", AuthorArgs: []string{"service=shell", "priv-lvl=15"}},
					},
				}

				// 1. Header major version & packet type guards.
				badVerHdr := Header{Version: VersionByte(0x0b, 0), Type: TypeAuthentication, SeqNo: 1, SessionID: 1}
				if p := cfg.processPacket(1, netip.AddrPort{}, newConnState(), badVerHdr, nil, papBody, isTLS); p.exchange != nil || !errors.Is(p.err, ErrBadVersion) {
					t.Fatalf("bad major version: ex=%v err=%v", p.exchange, p.err)
				}
				badTypeHdr := Header{Version: VersionByte(MajorVersion, 0), Type: PacketType(0x09), SeqNo: 1, SessionID: 1}
				if p := cfg.processPacket(1, netip.AddrPort{}, newConnState(), badTypeHdr, nil, papBody, isTLS); p.exchange != nil || !errors.Is(p.err, ErrBadPacketType) {
					t.Fatalf("bad type: ex=%v err=%v", p.exchange, p.err)
				}

				// 2. Sequence number boundaries: 0, even (2, 254), and 255 must fail with ErrBadSequence.
				for _, badSeq := range []uint8{0, 2, 4, 254, 255} {
					var flags uint8
					if isTLS {
						flags |= FlagUnencrypted
					}
					h := Header{Version: VersionByte(MajorVersion, MinorVersionOne), Type: TypeAuthentication, SeqNo: badSeq, Flags: flags, SessionID: 2}
					if p := cfg.processPacket(1, netip.AddrPort{}, newConnState(), h, nil, papBody, isTLS); p.exchange != nil || !errors.Is(p.err, ErrBadSequence) {
						t.Fatalf("seq=%d tls=%v: ex=%v err=%v, want ErrBadSequence", badSeq, isTLS, p.exchange, p.err)
					}
				}

				// 3. Transport encryption flag matrix across all 3 packet types.
				for _, pktCase := range []struct {
					typ  PacketType
					body []byte
				}{
					{TypeAuthentication, papBody},
					{TypeAuthorization, authorBody},
					{TypeAccounting, acctBody},
				} {
					for _, reqUnenc := range []bool{false, true} {
						for _, reqSC := range []bool{false, true} {
							var flags uint8
							if reqUnenc {
								flags |= FlagUnencrypted
							}
							if reqSC {
								flags |= FlagSingleConnect
							}
							h := Header{
								Version:   VersionByte(MajorVersion, MinorVersionOne),
								Type:      pktCase.typ,
								SeqNo:     1,
								Flags:     flags,
								SessionID: 99,
							}
							conn := newConnState()
							plan := cfg.processPacket(1, netip.AddrPort{}, conn, h, nil, pktCase.body, isTLS)
							if plan.exchange == nil {
								t.Fatalf("unexpected nil exchange for %+v (tls=%v allowUnenc=%v): %v", h, isTLS, allowUnenc, plan.err)
							}
							wire, _, closeConn, err := cfg.commitPlan(conn, plan, plan.exchange.CloseConn)
							if err != nil {
								t.Fatalf("commitPlan failed: %v", err)
							}
							rh, _, derr := ParsePacket(wire, cfg.secret, MaxBodyLength)
							if derr != nil {
								t.Fatalf("ParsePacket reply failed: %v", derr)
							}

							switch {
							case isTLS && !reqUnenc:
								if !errors.Is(plan.err, ErrUnencryptedRequired) || !closeConn || rh.Flags&FlagUnencrypted == 0 {
									t.Fatalf("RFC 9887 missing unenc violation: err=%v close=%v flags=0x%x", plan.err, closeConn, rh.Flags)
								}
							case !isTLS && reqUnenc && !allowUnenc:
								if !errors.Is(plan.err, ErrUnencryptedDisallowed) || !closeConn || rh.Flags&FlagUnencrypted != 0 {
									t.Fatalf("RFC 8907 unenc disallowed violation: err=%v close=%v flags=0x%x", plan.err, closeConn, rh.Flags)
								}
							default:
								if plan.err != nil {
									t.Fatalf("expected valid AAA packet, got err=%v", plan.err)
								}
								wantSC := allowSC && reqSC
								if (rh.Flags&FlagSingleConnect != 0) != wantSC {
									t.Fatalf("SingleConnect echo = %v, want %v", rh.Flags&FlagSingleConnect != 0, wantSC)
								}
								if closeConn != !wantSC {
									t.Fatalf("terminal closeConn = %v, want %v", closeConn, !wantSC)
								}
							}
						}
					}
				}
			}
		}
	}
}

func FuzzServerCoreStep(f *testing.F) {
	const secret = "fuzz-secret"
	ver := VersionByte(MajorVersion, MinorVersionDefault)
	startBody, _ := (AuthenStart{Action: AuthenActionLogin, Type: AuthenTypeASCII, Service: AuthenServiceLogin}).MarshalBinary()
	f1, _ := MarshalPacket(Header{Version: ver, Type: TypeAuthentication, SeqNo: 1, Flags: FlagSingleConnect, SessionID: 1}, secret, startBody)
	cont1, _ := (AuthenContinue{UserMsg: "alice"}).MarshalBinary()
	f2, _ := MarshalPacket(Header{Version: ver, Type: TypeAuthentication, SeqNo: 3, Flags: FlagSingleConnect, SessionID: 1}, secret, cont1)
	cont2, _ := (AuthenContinue{UserMsg: "pw"}).MarshalBinary()
	f3, _ := MarshalPacket(Header{Version: ver, Type: TypeAuthentication, SeqNo: 5, Flags: FlagSingleConnect, SessionID: 1}, secret, cont2)

	f.Add(append(append(bytes.Clone(f1), f2...), f3...), false, false, true)
	f.Add(f1, true, true, false)
	f.Add([]byte{}, false, false, false)

	f.Fuzz(func(t *testing.T, stream []byte, isTLS, allowUnenc, allowSC bool) {
		cfg := &coreConfig{
			secret:             secret,
			allowUnencrypted:   allowUnenc,
			allowSingleConnect: allowSC,
			enablePassword:     "enpw",
			hasEnablePassword:  true,
			users: map[string]userRecord{
				"alice": {Password: "pw", AuthorArgs: []string{"service=shell", "priv-lvl=15"}},
			},
		}
		state := newConnState()
		r := bytes.NewReader(stream)
		for step := 1; step <= 16; step++ {
			hdr, wireRaw, err := ReadPacketFrame(r, 4096)
			if err != nil {
				return
			}
			bodyRaw := wireRaw[HeaderLength:]
			if !isTLS {
				bodyRaw = CryptBody(hdr, cfg.secret, bodyRaw)
			}
			plan := cfg.processPacket(step, netip.AddrPort{}, state, hdr, wireRaw, bodyRaw, isTLS)
			if plan.exchange == nil {
				if plan.err == nil {
					t.Fatal("nil exchange with nil error")
				}
				return
			}
			replyWire, rec, closeConn, err := cfg.commitPlan(state, plan, plan.exchange.CloseConn)
			if err != nil {
				t.Fatalf("commitPlan unexpected error: %v", err)
			}
			if rec.Seq != step {
				t.Fatalf("rec.Seq = %d, want %d", rec.Seq, step)
			}
			for id, sess := range state.sessions {
				if sess.phase == phaseDone {
					t.Fatalf("session %d remained in state.sessions with phaseDone", id)
				}
			}
			if len(replyWire) > 0 {
				rh, _, derr := ParsePacket(replyWire, cfg.secret, MaxBodyLength)
				if derr != nil {
					t.Fatalf("reply ParsePacket failed: %v", derr)
				}
				if rh.SeqNo != hdr.SeqNo+1 || rh.SeqNo%2 != 0 || rh.SessionID != hdr.SessionID {
					t.Fatalf("invalid reply header %+v for req %+v", rh, hdr)
				}
			}
			if closeConn {
				return
			}
		}
	})
}
