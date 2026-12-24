package tacacs_test

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/nwaples/tacplus"

	"github.com/amikai/testkit/tacacstest"
	"github.com/amikai/testkit/wiretest"
)

type tacFuzzCursor struct {
	b   []byte
	pos int
}

func (c *tacFuzzCursor) u8() byte {
	if len(c.b) == 0 {
		return 0
	}
	v := c.b[c.pos%len(c.b)]
	c.pos++
	return v
}

func (c *tacFuzzCursor) take(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c.u8()
	}
	return out
}

func (c *tacFuzzCursor) asciiStr(maxLen int) string {
	if maxLen <= 0 {
		return ""
	}
	n := int(c.u8()) % (maxLen + 1)
	raw := c.take(n)
	for i, b := range raw {
		raw[i] = 32 + (b % 95)
	}
	return string(raw)
}

// refCryptTACACS implements an independent clean-room RFC 8907 §4.5 MD5
// pseudo-pad XOR transform to cross-check tacacstest.CryptBody and ParsePacket.
func refCryptTACACS(version, seqNo, flags uint8, sessionID uint32, secret string, body []byte) []byte {
	out := bytes.Clone(body)
	if len(out) == 0 || flags&tacacstest.FlagUnencrypted != 0 {
		return out
	}
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], sessionID)

	var pad []byte
	var prev []byte
	for len(pad) < len(out) {
		h := md5.New()
		_, _ = h.Write(sid[:])
		_, _ = h.Write([]byte(secret))
		_, _ = h.Write([]byte{version, seqNo})
		if len(prev) > 0 {
			_, _ = h.Write(prev)
		}
		prev = h.Sum(nil)
		pad = append(pad, prev...)
	}
	for i := range out {
		out[i] ^= pad[i]
	}
	return out
}

func refDecodeTACACSPacket(wire []byte, secret string, maxBody uint32) (tacacstest.Header, []byte, bool) {
	if maxBody == 0 {
		maxBody = tacacstest.MaxBodyLength
	}
	if len(wire) < tacacstest.HeaderLength {
		return tacacstest.Header{}, nil, false
	}
	ver := wire[0]
	if ver>>4 != tacacstest.MajorVersion {
		return tacacstest.Header{}, nil, false
	}
	typ := tacacstest.PacketType(wire[1])
	if typ != tacacstest.TypeAuthentication && typ != tacacstest.TypeAuthorization && typ != tacacstest.TypeAccounting {
		return tacacstest.Header{}, nil, false
	}
	seq := wire[2]
	flags := wire[3]
	sid := binary.BigEndian.Uint32(wire[4:8])
	length := binary.BigEndian.Uint32(wire[8:12])
	if length > maxBody || uint64(len(wire)) < uint64(tacacstest.HeaderLength)+uint64(length) {
		return tacacstest.Header{}, nil, false
	}
	hdr := tacacstest.Header{
		Version:   ver,
		Type:      typ,
		SeqNo:     seq,
		Flags:     flags,
		SessionID: sid,
		Length:    length,
	}
	body := refCryptTACACS(ver, seq, flags, sid, secret, wire[12:12+int(length)])
	return hdr, body, true
}

func runNwaplesBidirectionalRoundtrip(t *testing.T, cur *tacFuzzCursor, secret string) {
	t.Helper()

	nonEmptySecret := secret
	if nonEmptySecret == "" {
		nonEmptySecret = "tacplus-default-key"
	}
	mux := cur.u8()&1 != 0

	srvConns := make(chan *wiretest.PipeConn, 8)
	var allConns []*wiretest.PipeConn
	defer func() {
		for _, c := range allConns {
			_ = c.Close()
		}
	}()

	client := &tacplus.Client{
		Addr: "pipe:49",
		ConnConfig: tacplus.ConnConfig{
			Secret: []byte(nonEmptySecret),
			Mux:    mux,
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			srv, cli := wiretest.NewPipePair()
			allConns = append(allConns, srv, cli)
			srvConns <- srv
			return cli, nil
		},
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Pre-draw deterministic payloads for the 3 protocol families.
	user := cur.asciiStr(32)
	port := cur.asciiStr(16)
	remAddr := cur.asciiStr(20)
	privLvl := cur.u8() & 0x0f
	papData := cur.take(int(cur.u8() % 40))

	wantPromptMsg := cur.asciiStr(28)
	wantPromptData := cur.take(int(cur.u8() % 24))
	wantNoEcho := cur.u8()&1 != 0
	doAbort := cur.u8()&1 != 0
	contMsg := cur.asciiStr(28)
	wantFinalAuthenStatus := tacacstest.AuthenStatusPass
	if cur.u8()&1 != 0 {
		wantFinalAuthenStatus = tacacstest.AuthenStatusFail
	}
	wantFinalAuthenMsg := cur.asciiStr(24)
	wantFinalAuthenData := cur.take(int(cur.u8() % 20))

	argCount := int(cur.u8() % 5)
	reqArgs := make([]string, argCount)
	for i := range argCount {
		reqArgs[i] = fmt.Sprintf("k%d=%s", i, cur.asciiStr(20))
	}
	respArgCount := int(cur.u8() % 5)
	wantRespArgs := make([]string, respArgCount)
	for i := range respArgCount {
		wantRespArgs[i] = fmt.Sprintf("av%d=%s", i, cur.asciiStr(20))
	}
	wantAuthorStatus := tacacstest.AuthorStatusPassAdd
	switch cur.u8() % 3 {
	case 1:
		wantAuthorStatus = tacacstest.AuthorStatusPassRepl
	case 2:
		wantAuthorStatus = tacacstest.AuthorStatusFail
	}
	wantAuthorMsg := cur.asciiStr(24)
	wantAuthorData := cur.asciiStr(16)

	acctFlag := uint8(tacacstest.AcctFlagStart)
	if cur.u8()&1 != 0 {
		acctFlag = uint8(tacacstest.AcctFlagStop)
	}
	wantAcctStatus := tacacstest.AcctStatusSuccess
	if cur.u8()&1 != 0 {
		wantAcctStatus = tacacstest.AcctStatusError
	}
	wantAcctMsg := cur.asciiStr(24)
	wantAcctData := cur.asciiStr(16)

	errCh := make(chan error, 1)
	go func() {
		var activeConn *wiretest.PipeConn
		nextPacket := func() (*wiretest.PipeConn, tacacstest.Header, []byte, []byte, error) {
			for {
				if activeConn == nil {
					select {
					case activeConn = <-srvConns:
					case <-ctx.Done():
						return nil, tacacstest.Header{}, nil, nil, ctx.Err()
					}
				}
				_, wireRaw, err := tacacstest.ReadPacketFrame(activeConn, tacacstest.MaxBodyLength)
				if err != nil {
					_ = activeConn.Close()
					activeConn = nil
					continue
				}
				decHdr, plainBody, err := tacacstest.ParsePacket(wireRaw, nonEmptySecret, tacacstest.MaxBodyLength)
				if err != nil {
					return nil, tacacstest.Header{}, nil, nil, fmt.Errorf("ParsePacket: %w", err)
				}
				refHdr, refBody, ok := refDecodeTACACSPacket(wireRaw, nonEmptySecret, tacacstest.MaxBodyLength)
				if !ok || decHdr != refHdr || !bytes.Equal(plainBody, refBody) {
					return nil, tacacstest.Header{}, nil, nil, fmt.Errorf("ParsePacket vs ref mismatch")
				}
				return activeConn, decHdr, wireRaw, plainBody, nil
			}
		}

		replyFlags := func(reqHdr tacacstest.Header) uint8 {
			if mux && reqHdr.Flags&tacacstest.FlagSingleConnect != 0 {
				return tacacstest.FlagSingleConnect
			}
			return 0
		}

		// 1. ASCII interactive Authentication (Start -> GetPass -> Continue or Abort).
		c, h1, w1, b1, err := nextPacket()
		if err != nil {
			errCh <- err
			return
		}
		s1, err := tacacstest.ParseAuthenStart(b1)
		if err != nil {
			errCh <- fmt.Errorf("ParseAuthenStart: %w", err)
			return
		}
		if s1.User != user || s1.Port != port || s1.RemAddr != remAddr || s1.PrivLevel != privLvl || !bytes.Equal(s1.Data, papData) {
			errCh <- fmt.Errorf("AuthenStart field mismatch: got %+v", s1)
			return
		}
		re1, err := s1.MarshalBinary()
		if err != nil {
			errCh <- err
			return
		}
		reWire1, err := tacacstest.MarshalPacket(h1, nonEmptySecret, re1)
		if err != nil || !bytes.Equal(reWire1, w1) {
			errCh <- fmt.Errorf("AuthenStart wire re-encode diverged from nwaples")
			return
		}

		var promptFlags uint8
		if wantNoEcho {
			promptFlags = tacacstest.AuthenReplyFlagNoEcho
		}
		rep1Body, err := (tacacstest.AuthenReply{
			Status:    tacacstest.AuthenStatusGetPass,
			Flags:     promptFlags,
			ServerMsg: wantPromptMsg,
			Data:      wantPromptData,
		}).MarshalBinary()
		if err != nil {
			errCh <- err
			return
		}
		rep1Wire, _ := tacacstest.MarshalPacket(tacacstest.Header{
			Version:   h1.Version,
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     2,
			Flags:     replyFlags(h1),
			SessionID: h1.SessionID,
		}, nonEmptySecret, rep1Body)
		if _, err := c.Write(rep1Wire); err != nil {
			errCh <- err
			return
		}

		// Read Continue or Abort on the SAME connection.
		h2, w2, err := tacacstest.ReadPacketFrame(c, tacacstest.MaxBodyLength)
		if err != nil {
			errCh <- fmt.Errorf("read AuthenContinue: %w", err)
			return
		}
		_, b2, err := tacacstest.ParsePacket(w2, nonEmptySecret, tacacstest.MaxBodyLength)
		if err != nil {
			errCh <- err
			return
		}
		cont, err := tacacstest.ParseAuthenContinue(b2)
		if err != nil {
			errCh <- fmt.Errorf("ParseAuthenContinue: %w", err)
			return
		}
		re2, err := cont.MarshalBinary()
		if err != nil {
			errCh <- err
			return
		}
		if reWire2, err := tacacstest.MarshalPacket(h2, nonEmptySecret, re2); err != nil || !bytes.Equal(reWire2, w2) {
			errCh <- fmt.Errorf("AuthenContinue wire re-encode diverged from nwaples")
			return
		}
		if doAbort {
			gotAbortMsg := string(cont.Data)
			if gotAbortMsg == "" && cont.UserMsg != "" {
				gotAbortMsg = cont.UserMsg
			}
			if cont.Flags&tacacstest.AuthenContinueFlagAbort == 0 || gotAbortMsg != contMsg {
				errCh <- fmt.Errorf("Abort continue mismatch: %+v want msg=%q", cont, contMsg)
				return
			}
			if !mux {
				_ = c.Close()
				activeConn = nil
			}
		} else {
			if cont.Flags != 0 || cont.UserMsg != contMsg {
				errCh <- fmt.Errorf("Continue mismatch: %+v want msg=%q", cont, contMsg)
				return
			}
			rep2Body, _ := (tacacstest.AuthenReply{
				Status:    wantFinalAuthenStatus,
				ServerMsg: wantFinalAuthenMsg,
				Data:      wantFinalAuthenData,
			}).MarshalBinary()
			rep2Wire, _ := tacacstest.MarshalPacket(tacacstest.Header{
				Version:   h2.Version,
				Type:      tacacstest.TypeAuthentication,
				SeqNo:     4,
				Flags:     replyFlags(h2),
				SessionID: h2.SessionID,
			}, nonEmptySecret, rep2Body)
			if _, err := c.Write(rep2Wire); err != nil {
				errCh <- err
				return
			}
			if !mux {
				_ = c.Close()
				activeConn = nil
			}
		}

		// 2. Authorization Request -> AuthorResponse.
		c, hAuth, wAuth, bAuth, err := nextPacket()
		if err != nil {
			errCh <- err
			return
		}
		ar, err := tacacstest.ParseAuthorRequest(bAuth)
		if err != nil {
			errCh <- fmt.Errorf("ParseAuthorRequest: %w", err)
			return
		}
		if ar.User != user || ar.Port != port || ar.RemAddr != remAddr || ar.PrivLevel != privLvl ||
			(len(ar.Args) != 0 || len(reqArgs) != 0) && !slices.Equal(ar.Args, reqArgs) {
			errCh <- fmt.Errorf("AuthorRequest mismatch: got %+v", ar)
			return
		}
		reAuth, _ := ar.MarshalBinary()
		if reWireAuth, err := tacacstest.MarshalPacket(hAuth, nonEmptySecret, reAuth); err != nil || !bytes.Equal(reWireAuth, wAuth) {
			errCh <- fmt.Errorf("AuthorRequest wire re-encode diverged from nwaples")
			return
		}
		authRespBody, _ := (tacacstest.AuthorResponse{
			Status:    wantAuthorStatus,
			Args:      wantRespArgs,
			ServerMsg: wantAuthorMsg,
			Data:      []byte(wantAuthorData),
		}).MarshalBinary()
		authRespWire, _ := tacacstest.MarshalPacket(tacacstest.Header{
			Version:   hAuth.Version,
			Type:      tacacstest.TypeAuthorization,
			SeqNo:     2,
			Flags:     replyFlags(hAuth),
			SessionID: hAuth.SessionID,
		}, nonEmptySecret, authRespBody)
		if _, err := c.Write(authRespWire); err != nil {
			errCh <- err
			return
		}
		if !mux {
			_ = c.Close()
			activeConn = nil
		}

		// 3. Accounting Request -> AcctReply.
		c, hAcct, wAcct, bAcct, err := nextPacket()
		if err != nil {
			errCh <- err
			return
		}
		acr, err := tacacstest.ParseAcctRequest(bAcct)
		if err != nil {
			errCh <- fmt.Errorf("ParseAcctRequest: %w", err)
			return
		}
		if uint8(acr.Flags) != acctFlag || acr.User != user || acr.Port != port || acr.RemAddr != remAddr ||
			(len(acr.Args) != 0 || len(reqArgs) != 0) && !slices.Equal(acr.Args, reqArgs) {
			errCh <- fmt.Errorf("AcctRequest mismatch: got %+v", acr)
			return
		}
		reAcct, _ := acr.MarshalBinary()
		if reWireAcct, err := tacacstest.MarshalPacket(hAcct, nonEmptySecret, reAcct); err != nil || !bytes.Equal(reWireAcct, wAcct) {
			errCh <- fmt.Errorf("AcctRequest wire re-encode diverged from nwaples")
			return
		}
		acctRespBody, _ := (tacacstest.AcctReply{
			Status:    wantAcctStatus,
			ServerMsg: wantAcctMsg,
			Data:      []byte(wantAcctData),
		}).MarshalBinary()
		acctRespWire, _ := tacacstest.MarshalPacket(tacacstest.Header{
			Version:   hAcct.Version,
			Type:      tacacstest.TypeAccounting,
			SeqNo:     2,
			Flags:     replyFlags(hAcct),
			SessionID: hAcct.SessionID,
		}, nonEmptySecret, acctRespBody)
		if _, err := c.Write(acctRespWire); err != nil {
			errCh <- err
			return
		}
		if !mux {
			_ = c.Close()
		}
		errCh <- nil
	}()

	// Execute client calls against our peer verification goroutine.
	rep1, sess, err := client.SendAuthenStart(ctx, &tacplus.AuthenStart{
		Action:        tacplus.AuthenActionLogin,
		PrivLvl:       privLvl,
		AuthenType:    tacplus.AuthenTypeASCII,
		AuthenService: tacplus.AuthenServiceLogin,
		User:          user,
		Port:          port,
		RemAddr:       remAddr,
		Data:          papData,
	})
	if err != nil {
		t.Fatalf("nwaples SendAuthenStart failed: %v", err)
	}
	if rep1.Status != uint8(tacacstest.AuthenStatusGetPass) || rep1.NoEcho != wantNoEcho ||
		rep1.ServerMsg != wantPromptMsg || !bytes.Equal(rep1.Data, wantPromptData) {
		t.Fatalf("nwaples decoded prompt = %+v, want noEcho=%v msg=%q data=%x",
			rep1, wantNoEcho, wantPromptMsg, wantPromptData)
	}
	if doAbort {
		if err := sess.Abort(ctx, contMsg); err != nil {
			t.Fatalf("nwaples sess.Abort failed: %v", err)
		}
	} else {
		rep2, err := sess.Continue(ctx, contMsg)
		if err != nil {
			t.Fatalf("nwaples sess.Continue failed: %v", err)
		}
		if rep2.Status != uint8(wantFinalAuthenStatus) || rep2.ServerMsg != wantFinalAuthenMsg || !bytes.Equal(rep2.Data, wantFinalAuthenData) {
			t.Fatalf("nwaples decoded final AuthenReply = %+v, want status=%d msg=%q data=%x",
				rep2, wantFinalAuthenStatus, wantFinalAuthenMsg, wantFinalAuthenData)
		}
	}
	sess.Close()

	authResp, err := client.SendAuthorRequest(ctx, &tacplus.AuthorRequest{
		AuthenMethod:  tacplus.AuthenMethodTACACSPlus,
		PrivLvl:       privLvl,
		AuthenType:    tacplus.AuthenTypeASCII,
		AuthenService: tacplus.AuthenServiceLogin,
		User:          user,
		Port:          port,
		RemAddr:       remAddr,
		Arg:           reqArgs,
	})
	if err != nil {
		t.Fatalf("nwaples SendAuthorRequest failed: %v", err)
	}
	if authResp.Status != uint8(wantAuthorStatus) || authResp.ServerMsg != wantAuthorMsg ||
		authResp.Data != wantAuthorData || ((len(authResp.Arg) != 0 || len(wantRespArgs) != 0) && !slices.Equal(authResp.Arg, wantRespArgs)) {
		t.Fatalf("nwaples decoded AuthorResponse = %+v, want status=%d args=%v msg=%q data=%q",
			authResp, wantAuthorStatus, wantRespArgs, wantAuthorMsg, wantAuthorData)
	}

	acctRep, err := client.SendAcctRequest(ctx, &tacplus.AcctRequest{
		Flags:         acctFlag,
		AuthenMethod:  tacplus.AuthenMethodTACACSPlus,
		PrivLvl:       privLvl,
		AuthenType:    tacplus.AuthenTypeASCII,
		AuthenService: tacplus.AuthenServiceLogin,
		User:          user,
		Port:          port,
		RemAddr:       remAddr,
		Arg:           reqArgs,
	})
	if err != nil {
		t.Fatalf("nwaples SendAcctRequest failed: %v", err)
	}
	if acctRep.Status != uint8(wantAcctStatus) || acctRep.ServerMsg != wantAcctMsg || acctRep.Data != wantAcctData {
		t.Fatalf("nwaples decoded AcctReply = %+v, want status=%d msg=%q data=%q",
			acctRep, wantAcctStatus, wantAcctMsg, wantAcctData)
	}

	if peerErr := <-errCh; peerErr != nil {
		t.Fatalf("peer differential check failed: %v", peerErr)
	}
}

func TestDiffTACACSAllPacketTypesWithNwaples(t *testing.T) {
	t.Parallel()
	seeds := [][]byte{
		[]byte("deterministic-seed-mux-abort-0123456789"),
		[]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13},
		bytes.Repeat([]byte{0xA5, 0x5A, 0x03}, 32),
	}
	for i, s := range seeds {
		runNwaplesBidirectionalRoundtrip(t, &tacFuzzCursor{b: s}, fmt.Sprintf("key-%d", i))
	}
}

func FuzzDiffTACACSWireAndNwaples(f *testing.F) {
	hdr := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		SessionID: 0x10203040,
	}
	startBody, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice",
		Port:    "tty0",
		RemAddr: "192.0.2.1",
		Data:    []byte("hunter2"),
	}).MarshalBinary()
	seedWire, _ := tacacstest.MarshalPacket(hdr, "xyzzy", startBody)
	f.Add(seedWire, "xyzzy")
	f.Add(seedWire, "")
	f.Add([]byte{0xc0, 0x02, 0x01, 0x01, 0, 0, 0, 7, 0, 0, 0, 0}, "k")
	f.Add([]byte{}, "secret")

	f.Fuzz(func(t *testing.T, data []byte, secret string) {
		// 1. Raw wire differential check against independent RFC 8907 §4.5 decoder.
		gotHdr, gotBody, gotErr := tacacstest.ParsePacket(data, secret, 16384)
		refHdr, refBody, refOK := refDecodeTACACSPacket(data, secret, 16384)
		if (gotErr == nil) != refOK {
			t.Fatalf("ParsePacket vs ref accept mismatch: err=%v refOK=%v", gotErr, refOK)
		}
		if gotErr == nil {
			if gotHdr != refHdr || !bytes.Equal(gotBody, refBody) {
				t.Fatalf("ParsePacket vs ref output mismatch:\ngot=(%+v, %x)\nref=(%+v, %x)",
					gotHdr, gotBody, refHdr, refBody)
			}
			reWire, err := tacacstest.MarshalPacket(gotHdr, secret, gotBody)
			if err != nil {
				t.Fatalf("MarshalPacket failed: %v", err)
			}
			if !bytes.Equal(reWire, data[:tacacstest.HeaderLength+int(gotHdr.Length)]) {
				t.Fatalf("MarshalPacket did not reproduce exact wire prefix")
			}
		}

		// 2. Bidirectional structured wire & MD5 pseudo-pad exchange with nwaples/tacplus.
		runNwaplesBidirectionalRoundtrip(t, &tacFuzzCursor{b: data}, secret)
	})
}
