package tacacs_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/tacacstest"
	"github.com/amikai/testkit/wiretest"
)

var (
	rapidTACACSTLSOnce sync.Once
	rapidTACACSCert    tls.Certificate
	rapidTACACSPool    *x509.CertPool
)

func getRapidTACACSTLS() (tls.Certificate, *x509.CertPool) {
	rapidTACACSTLSOnce.Do(func() {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(9887),
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			panic(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		rapidTACACSCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
		rapidTACACSPool = x509.NewCertPool()
		rapidTACACSPool.AddCert(leaf)
	})
	return rapidTACACSCert, rapidTACACSPool
}

type tacHookMode uint8

const (
	tacHookNil tacHookMode = iota
	tacHookDelayOnly
	tacHookDrop
	tacHookOverride
	tacHookSendRaw
)

type modelTACACSUser struct {
	password     string
	authorArgs   []string
	privLevel    uint8
	hasPrivLevel bool
}

var rapidTACACSUsers = []string{"alice", "bob", "carol", "ops"}

type tacacsStateMachine struct {
	srv       *tacacstest.Server
	ln        *wiretest.PipeListener
	useTLS    bool
	disableSC bool
	secret    string
	tlsPool   *x509.CertPool

	muxConn net.Conn

	users       map[string]modelTACACSUser
	enablePass  string
	hasEnable   bool
	serverDelay time.Duration
	hookMode    tacHookMode
	hookDelay   time.Duration

	nextSID          uint32
	expectedRequests int
	resetBase        int
	lastValidSeq     int
}

func newTACACSStateMachine(rt *rapid.T) *tacacsStateMachine {
	useTLS := rapid.Bool().Draw(rt, "useTLS")
	disableSC := rapid.Bool().Draw(rt, "disableSC")
	ln := wiretest.NewPipeListener()
	srv := tacacstest.NewUnstartedServer()
	srv.Listener = ln
	srv.DisableSingleConnect = disableSC

	m := &tacacsStateMachine{
		srv:       srv,
		ln:        ln,
		useTLS:    useTLS,
		disableSC: disableSC,
		secret:    "rapid-tacacs-key",
		users:     make(map[string]modelTACACSUser),
		nextSID:   100,
	}

	if useTLS {
		cert, pool := getRapidTACACSTLS()
		srv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
		}
		srv.AllowUnencrypted = true
		m.tlsPool = pool
		m.secret = ""
	} else {
		srv.Secret = m.secret
	}

	// Seed one initial user so early AAA actions hit both known and unknown paths.
	srv.SetUser("alice", "init-pw", tacacstest.WithAuthorArgs("service=shell"), tacacstest.WithPrivLevel(15))
	m.users["alice"] = modelTACACSUser{
		password:     "init-pw",
		authorArgs:   []string{"service=shell"},
		privLevel:    15,
		hasPrivLevel: true,
	}
	srv.Start()
	return m
}

func (m *tacacsStateMachine) closeMuxConn() {
	if m.muxConn != nil {
		_ = m.muxConn.Close()
		m.muxConn = nil
	}
}

func (m *tacacsStateMachine) teardown() {
	m.closeMuxConn()
	m.srv.Close()
	_ = m.ln.Close()
}

func (m *tacacsStateMachine) dialFresh(rt *rapid.T) net.Conn {
	raw, err := m.ln.DialContext(context.Background(), "tcp", m.srv.Addr)
	if err != nil {
		rt.Fatalf("DialContext: %v", err)
	}
	if !m.useTLS {
		return raw
	}
	tlsCli := tls.Client(raw, &tls.Config{
		RootCAs:    m.tlsPool,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS13,
	})
	if err := tlsCli.Handshake(); err != nil {
		_ = raw.Close()
		rt.Fatalf("TLS 1.3 handshake failed: %v", err)
	}
	return tlsCli
}

func (m *tacacsStateMachine) acquireConn(rt *rapid.T, wantMux bool) (conn net.Conn, shared bool) {
	if wantMux && !m.disableSC && m.hookMode != tacHookDrop && m.hookMode != tacHookSendRaw {
		if m.muxConn == nil {
			m.muxConn = m.dialFresh(rt)
		}
		return m.muxConn, true
	}
	return m.dialFresh(rt), false
}

func (m *tacacsStateMachine) baseFlags(wantSC bool) uint8 {
	var f uint8
	if m.useTLS {
		f |= tacacstest.FlagUnencrypted
	}
	if wantSC {
		f |= tacacstest.FlagSingleConnect
	}
	return f
}

func (m *tacacsStateMachine) sendAndRead(rt *rapid.T, conn net.Conn, hdr tacacstest.Header, body []byte) (tacacstest.Header, []byte) {
	wire, err := tacacstest.EncodePacket(hdr, m.secret, body)
	if err != nil {
		rt.Fatalf("EncodePacket: %v", err)
	}
	t0 := time.Now()
	m.expectedRequests++
	m.lastValidSeq = m.expectedRequests

	if _, err := conn.Write(wire); err != nil {
		rt.Fatalf("Write frame: %v", err)
	}

	if m.hookMode == tacHookDrop {
		_ = conn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		var one [1]byte
		n, rerr := conn.Read(one[:])
		_ = conn.SetReadDeadline(time.Time{})
		if n != 0 || !errors.Is(rerr, os.ErrDeadlineExceeded) {
			rt.Fatalf("Drop hook expected read timeout, got (%d, %v)", n, rerr)
		}
		return tacacstest.Header{}, nil
	}

	if m.hookMode == tacHookSendRaw {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 7)
		if _, err := io.ReadFull(conn, buf); err != nil {
			rt.Fatalf("Read SendRaw failed: %v", err)
		}
		_ = conn.SetReadDeadline(time.Time{})
		if string(buf) != "RAW-ACK" {
			rt.Fatalf("SendRaw payload = %q, want RAW-ACK", buf)
		}
		wantDelay := m.serverDelay + m.hookDelay
		if got := time.Since(t0); got != wantDelay {
			rt.Fatalf("SendRaw virtual delay = %v, want %v", got, wantDelay)
		}
		return tacacstest.Header{}, buf
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	rHdr, _, obfBody, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		rt.Fatalf("ReadPacketFrame: %v", err)
	}

	wantDelay := m.serverDelay + m.hookDelay
	if got := time.Since(t0); got != wantDelay {
		rt.Fatalf("virtual elapsed = %v, want %v", got, wantDelay)
	}
	if rHdr.SeqNo != hdr.SeqNo+1 || rHdr.SessionID != hdr.SessionID {
		rt.Fatalf("reply header mismatch: got %+v for req %+v", rHdr, hdr)
	}
	if m.useTLS && rHdr.Flags&tacacstest.FlagUnencrypted == 0 {
		rt.Fatalf("TLS reply missing FlagUnencrypted: 0x%x", rHdr.Flags)
	}
	if m.disableSC && rHdr.Flags&tacacstest.FlagSingleConnect != 0 {
		rt.Fatalf("reply echoed FlagSingleConnect while DisableSingleConnect=true")
	}

	plain := tacacstest.CryptBody(rHdr, m.secret, obfBody)
	return rHdr, plain
}

func (m *tacacsStateMachine) modelAuthorArgs(user string) ([]string, bool) {
	u, ok := m.users[user]
	if !ok {
		return nil, false
	}
	args := slices.Clone(u.authorArgs)
	hasPriv := false
	for _, a := range args {
		if strings.HasPrefix(a, "priv-lvl=") || strings.HasPrefix(a, "priv-lvl*") {
			hasPriv = true
			break
		}
	}
	if u.hasPrivLevel && !hasPriv {
		args = append(args, fmt.Sprintf("priv-lvl=%d", u.privLevel))
	}
	return args, true
}

func (m *tacacsStateMachine) SetOrUpdateUser(rt *rapid.T) {
	user := rapid.SampledFrom(rapidTACACSUsers).Draw(rt, "user")
	pw := rapid.SampledFrom([]string{"pw1", "s3cr3t!", "hunter2", "long-password-value"}).Draw(rt, "pw")
	argSet := rapid.SampledFrom([][]string{
		nil,
		{"service=shell"},
		{"service=shell", "cmd=show"},
		{"priv-lvl=7", "service=ppp"},
		{"priv-lvl*5"},
	}).Draw(rt, "args")
	hasPriv := rapid.Bool().Draw(rt, "hasPriv")
	priv := uint8(rapid.IntRange(0, 15).Draw(rt, "priv"))

	var opts []tacacstest.UserOption
	if len(argSet) > 0 {
		opts = append(opts, tacacstest.WithAuthorArgs(argSet...))
	}
	if hasPriv {
		opts = append(opts, tacacstest.WithPrivLevel(priv))
	}
	m.srv.SetUser(user, pw, opts...)
	m.users[user] = modelTACACSUser{
		password:     pw,
		authorArgs:   slices.Clone(argSet),
		privLevel:    priv,
		hasPrivLevel: hasPriv,
	}
}

func (m *tacacsStateMachine) DeleteUser(rt *rapid.T) {
	user := rapid.SampledFrom(rapidTACACSUsers).Draw(rt, "user")
	m.srv.DeleteUser(user)
	delete(m.users, user)
}

func (m *tacacsStateMachine) SetEnablePassword(rt *rapid.T) {
	pw := rapid.SampledFrom([]string{"", "en-alpha", "en-bravo"}).Draw(rt, "enablePW")
	m.srv.SetEnablePassword(pw)
	m.enablePass = pw
	m.hasEnable = true
}

func (m *tacacsStateMachine) ConfigureDelayAndHook(rt *rapid.T) {
	sd := rapid.SampledFrom([]time.Duration{-5 * time.Millisecond, 0, 10 * time.Millisecond, 20 * time.Millisecond}).Draw(rt, "srvDelay")
	m.srv.SetDelay(sd)
	m.serverDelay = max(sd, 0)

	prevMode := m.hookMode
	m.hookMode = tacHookMode(rapid.IntRange(0, 4).Draw(rt, "hookMode"))
	m.hookDelay = rapid.SampledFrom([]time.Duration{0, 15 * time.Millisecond}).Draw(rt, "hookDelay")
	if m.hookMode != prevMode && (m.hookMode == tacHookDrop || m.hookMode == tacHookSendRaw) {
		m.closeMuxConn()
	}

	switch m.hookMode {
	case tacHookNil:
		m.hookDelay = 0
		m.srv.SetOnPacket(nil)
	case tacHookDelayOnly:
		hd := m.hookDelay
		m.srv.SetOnPacket(func(ex *tacacstest.Exchange) {
			ex.ProcessingDelay = hd
		})
	case tacHookDrop:
		m.hookDelay = 0
		m.srv.SetOnPacket(func(ex *tacacstest.Exchange) {
			ex.ProcessingDelay = time.Hour
			ex.Drop()
		})
	case tacHookOverride:
		hd := m.hookDelay
		m.srv.SetOnPacket(func(ex *tacacstest.Exchange) {
			ex.ProcessingDelay = hd
			switch ex.Header.Type {
			case tacacstest.TypeAuthentication:
				ex.Pass("hook-pass")
			case tacacstest.TypeAuthorization:
				ex.AuthorPassRepl("role=override")
			case tacacstest.TypeAccounting:
				ex.AcctError("hook-acct-err")
			}
		})
	case tacHookSendRaw:
		hd := m.hookDelay
		m.srv.SetOnPacket(func(ex *tacacstest.Exchange) {
			ex.ProcessingDelay = hd
			ex.SendRaw([]byte("RAW-ACK"))
		})
	}
}

func (m *tacacsStateMachine) AuthenASCIISession(rt *rapid.T) {
	wantMux := rapid.Bool().Draw(rt, "wantMux")
	conn, shared := m.acquireConn(rt, wantMux)
	if !shared {
		defer conn.Close()
	}

	m.nextSID++
	sid := m.nextSID
	flags := m.baseFlags(shared || wantMux)

	isEnable := rapid.IntRange(0, 3).Draw(rt, "isEnable") == 0
	prefill := isEnable || rapid.Bool().Draw(rt, "prefill")
	user := rapid.SampledFrom(append(slices.Clone(rapidTACACSUsers), "unknown")).Draw(rt, "user")

	svc := tacacstest.AuthenServiceLogin
	if isEnable {
		svc = tacacstest.AuthenServiceEnable
	}
	startPkt := tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypeASCII,
		Service: svc,
		Port:    "vty0",
		RemAddr: "192.0.2.5",
	}
	if prefill {
		startPkt.User = user
	}
	startBody, err := startPkt.Encode()
	if err != nil {
		rt.Fatal(err)
	}

	seq := uint8(1)
	_, rb := m.sendAndRead(rt, conn, tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     seq,
		Flags:     flags,
		SessionID: sid,
	}, startBody)

	if m.hookMode == tacHookDrop || m.hookMode == tacHookSendRaw {
		return
	}
	rep, err := tacacstest.DecodeAuthenReply(rb)
	if err != nil {
		rt.Fatalf("DecodeAuthenReply step 1: %v", err)
	}
	if m.hookMode == tacHookOverride {
		if rep.Status != tacacstest.AuthenStatusPass || rep.ServerMsg != "hook-pass" {
			rt.Fatalf("hook override ASCII step 1 = %+v", rep)
		}
		return
	}

	if !prefill {
		if rep.Status != tacacstest.AuthenStatusGetUser {
			rt.Fatalf("empty-user ASCII step 1 = %+v, want GetUser", rep)
		}
		if rapid.IntRange(0, 4).Draw(rt, "abortAtUser") == 0 {
			abortBody, _ := (tacacstest.AuthenContinue{UserMsg: "cancel", Flags: tacacstest.AuthenContinueFlagAbort}).Encode()
			abortWire, _ := tacacstest.EncodePacket(tacacstest.Header{
				Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
				Type:      tacacstest.TypeAuthentication,
				SeqNo:     3,
				Flags:     flags,
				SessionID: sid,
			}, m.secret, abortBody)
			m.expectedRequests++
			m.lastValidSeq = m.expectedRequests
			if _, err := conn.Write(abortWire); err != nil {
				rt.Fatalf("write abort: %v", err)
			}
			synctest.Wait()
			return
		}
		seq = 3
		contUser, _ := (tacacstest.AuthenContinue{UserMsg: user}).Encode()
		_, rb = m.sendAndRead(rt, conn, tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     seq,
			Flags:     flags,
			SessionID: sid,
		}, contUser)
		rep, err = tacacstest.DecodeAuthenReply(rb)
		if err != nil {
			rt.Fatal(err)
		}
	}

	if rep.Status != tacacstest.AuthenStatusGetPass || rep.Flags&tacacstest.AuthenReplyFlagNoEcho == 0 {
		rt.Fatalf("expected GetPass+NoEcho, got %+v", rep)
	}

	sendCorrect := rapid.Bool().Draw(rt, "sendCorrect")
	var pwAttempt string
	var wantPass bool
	if isEnable {
		if sendCorrect && m.hasEnable {
			pwAttempt = m.enablePass
			wantPass = true
		} else {
			pwAttempt = "bad-enable-pw"
		}
	} else {
		if u, ok := m.users[user]; ok && sendCorrect {
			pwAttempt = u.password
			wantPass = true
		} else {
			pwAttempt = "wrong-user-pw"
		}
	}

	seq += 2
	contPass, _ := (tacacstest.AuthenContinue{UserMsg: pwAttempt}).Encode()
	_, rb = m.sendAndRead(rt, conn, tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     seq,
		Flags:     flags,
		SessionID: sid,
	}, contPass)
	rep, err = tacacstest.DecodeAuthenReply(rb)
	if err != nil {
		rt.Fatal(err)
	}
	wantStatus := tacacstest.AuthenStatusFail
	if wantPass {
		wantStatus = tacacstest.AuthenStatusPass
	}
	if rep.Status != wantStatus {
		rt.Fatalf("ASCII final status for user=%q enable=%v = %d, want %d", user, isEnable, rep.Status, wantStatus)
	}
}

func (m *tacacsStateMachine) AuthenPAPOrCHAP(rt *rapid.T) {
	wantMux := rapid.Bool().Draw(rt, "wantMux")
	conn, shared := m.acquireConn(rt, wantMux)
	if !shared {
		defer conn.Close()
	}

	m.nextSID++
	sid := m.nextSID
	user := rapid.SampledFrom(append(slices.Clone(rapidTACACSUsers), "nobody")).Draw(rt, "user")
	useCHAP := rapid.Bool().Draw(rt, "useCHAP")
	sendCorrect := rapid.Bool().Draw(rt, "sendCorrect")

	u, exists := m.users[user]
	pw := "bad-secret"
	wantStatus := tacacstest.AuthenStatusFail
	if exists && sendCorrect {
		pw = u.password
		wantStatus = tacacstest.AuthenStatusPass
	}

	authenType := tacacstest.AuthenTypePAP
	data := []byte(pw)
	if useCHAP {
		authenType = tacacstest.AuthenTypeCHAP
		if rapid.IntRange(0, 6).Draw(rt, "shortCHAP") == 0 {
			data = []byte{0x01, 0x02, 0x03}
			wantStatus = tacacstest.AuthenStatusFail
		} else {
			pppID := byte(rapid.IntRange(0, 255).Draw(rt, "pppID"))
			chal := []byte(rapid.SampledFrom([]string{"", "c", "16-byte-challeng"}).Draw(rt, "chal"))
			sum := md5.Sum(append(append([]byte{pppID}, pw...), chal...))
			data = append(append([]byte{pppID}, chal...), sum[:]...)
		}
	}

	body, err := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    authenType,
		Service: tacacstest.AuthenServiceLogin,
		User:    user,
		Data:    data,
	}).Encode()
	if err != nil {
		rt.Fatal(err)
	}
	_, rb := m.sendAndRead(rt, conn, tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		Flags:     m.baseFlags(shared || wantMux),
		SessionID: sid,
	}, body)

	if m.hookMode == tacHookDrop || m.hookMode == tacHookSendRaw {
		return
	}
	rep, err := tacacstest.DecodeAuthenReply(rb)
	if err != nil {
		rt.Fatal(err)
	}
	if m.hookMode == tacHookOverride {
		wantStatus = tacacstest.AuthenStatusPass
	}
	if rep.Status != wantStatus {
		rt.Fatalf("PAP/CHAP (chap=%v user=%q) status = %d, want %d", useCHAP, user, rep.Status, wantStatus)
	}
}

func (m *tacacsStateMachine) AuthorizeAndAccount(rt *rapid.T) {
	wantMux := rapid.Bool().Draw(rt, "wantMux")
	conn, shared := m.acquireConn(rt, wantMux)
	if !shared {
		defer conn.Close()
	}

	user := rapid.SampledFrom(append(slices.Clone(rapidTACACSUsers), "outsider")).Draw(rt, "user")
	doAcct := rapid.Bool().Draw(rt, "doAcct")
	m.nextSID++
	sid := m.nextSID

	if !doAcct {
		body, _ := (tacacstest.AuthorRequest{
			AuthenMethod:  0x06,
			PrivLevel:     15,
			AuthenType:    tacacstest.AuthenTypeASCII,
			AuthenService: tacacstest.AuthenServiceLogin,
			User:          user,
			Args:          []string{"service=shell"},
		}).Encode()
		_, rb := m.sendAndRead(rt, conn, tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
			Type:      tacacstest.TypeAuthorization,
			SeqNo:     1,
			Flags:     m.baseFlags(shared || wantMux),
			SessionID: sid,
		}, body)
		if m.hookMode == tacHookDrop || m.hookMode == tacHookSendRaw {
			return
		}
		resp, err := tacacstest.DecodeAuthorResponse(rb)
		if err != nil {
			rt.Fatal(err)
		}
		if m.hookMode == tacHookOverride {
			if resp.Status != tacacstest.AuthorStatusPassRepl || !slices.Equal(resp.Args, []string{"role=override"}) {
				rt.Fatalf("Author hook override = %+v", resp)
			}
			return
		}
		if wantArgs, ok := m.modelAuthorArgs(user); ok {
			if resp.Status != tacacstest.AuthorStatusPassAdd ||
				((len(resp.Args) != 0 || len(wantArgs) != 0) && !slices.Equal(resp.Args, wantArgs)) {
				rt.Fatalf("Author known user=%q got %+v, want args %v", user, resp, wantArgs)
			}
		} else if resp.Status != tacacstest.AuthorStatusFail {
			rt.Fatalf("Author unknown user=%q got %+v, want Fail", user, resp)
		}
		return
	}

	flag := rapid.SampledFrom([]tacacstest.AcctFlags{
		tacacstest.AcctFlagStart,
		tacacstest.AcctFlagStop,
		tacacstest.AcctFlagWatchdog,
	}).Draw(rt, "acctFlag")
	body, _ := (tacacstest.AcctRequest{
		Flags: flag,
		User:  user,
		Args:  []string{"task_id=99"},
	}).Encode()
	_, rb := m.sendAndRead(rt, conn, tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAccounting,
		SeqNo:     1,
		Flags:     m.baseFlags(shared || wantMux),
		SessionID: sid,
	}, body)
	if m.hookMode == tacHookDrop || m.hookMode == tacHookSendRaw {
		return
	}
	rep, err := tacacstest.DecodeAcctReply(rb)
	if err != nil {
		rt.Fatal(err)
	}
	want := tacacstest.AcctStatusSuccess
	if m.hookMode == tacHookOverride {
		want = tacacstest.AcctStatusError
	}
	if rep.Status != want {
		rt.Fatalf("Acct reply = %+v, want %d", rep, want)
	}
}

func (m *tacacsStateMachine) MultiplexInterleavedASCII(rt *rapid.T) {
	if m.disableSC || m.hookMode == tacHookDrop || m.hookMode == tacHookSendRaw || m.hookMode == tacHookOverride {
		return
	}
	conn, _ := m.acquireConn(rt, true)

	m.nextSID += 2
	sidA, sidB := m.nextSID-1, m.nextSID
	flags := m.baseFlags(true)
	ver := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)

	emptyStart, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin}).Encode()
	prefillStart, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypeASCII, Service: tacacstest.AuthenServiceLogin, User: "alice"}).Encode()

	// Interleave: A(seq1) -> B(seq1) -> A(seq3 user) -> B(seq3 bad-pw) -> A(seq5 alice-pw)
	_, rbA1 := m.sendAndRead(rt, conn, tacacstest.Header{Version: ver, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: sidA}, emptyStart)
	if r, _ := tacacstest.DecodeAuthenReply(rbA1); r.Status != tacacstest.AuthenStatusGetUser {
		rt.Fatalf("mux A1 = %+v", r)
	}

	_, rbB1 := m.sendAndRead(rt, conn, tacacstest.Header{Version: ver, Type: tacacstest.TypeAuthentication, SeqNo: 1, Flags: flags, SessionID: sidB}, prefillStart)
	if r, _ := tacacstest.DecodeAuthenReply(rbB1); r.Status != tacacstest.AuthenStatusGetPass {
		rt.Fatalf("mux B1 = %+v", r)
	}

	cUserA, _ := (tacacstest.AuthenContinue{UserMsg: "alice"}).Encode()
	_, rbA2 := m.sendAndRead(rt, conn, tacacstest.Header{Version: ver, Type: tacacstest.TypeAuthentication, SeqNo: 3, Flags: flags, SessionID: sidA}, cUserA)
	if r, _ := tacacstest.DecodeAuthenReply(rbA2); r.Status != tacacstest.AuthenStatusGetPass {
		rt.Fatalf("mux A2 = %+v", r)
	}

	cBadB, _ := (tacacstest.AuthenContinue{UserMsg: "definitely-wrong"}).Encode()
	_, rbB2 := m.sendAndRead(rt, conn, tacacstest.Header{Version: ver, Type: tacacstest.TypeAuthentication, SeqNo: 3, Flags: flags, SessionID: sidB}, cBadB)
	if r, _ := tacacstest.DecodeAuthenReply(rbB2); r.Status != tacacstest.AuthenStatusFail {
		rt.Fatalf("mux B2 = %+v, want Fail", r)
	}

	aliceU, hasAlice := m.users["alice"]
	pwA := "wrong"
	wantA := tacacstest.AuthenStatusFail
	if hasAlice {
		pwA = aliceU.password
		wantA = tacacstest.AuthenStatusPass
	}
	cPassA, _ := (tacacstest.AuthenContinue{UserMsg: pwA}).Encode()
	_, rbA3 := m.sendAndRead(rt, conn, tacacstest.Header{Version: ver, Type: tacacstest.TypeAuthentication, SeqNo: 5, Flags: flags, SessionID: sidA}, cPassA)
	if r, _ := tacacstest.DecodeAuthenReply(rbA3); r.Status != wantA {
		rt.Fatalf("mux A3 = %+v, want %d", r, wantA)
	}
}

func (m *tacacsStateMachine) InjectProtocolError(rt *rapid.T) {
	conn := m.dialFresh(rt)
	defer conn.Close()

	m.nextSID++
	sid := m.nextSID
	kind := rapid.IntRange(0, 2).Draw(rt, "errKind")
	body, _ := (tacacstest.AuthenStart{Action: tacacstest.AuthenActionLogin, Type: tacacstest.AuthenTypePAP, Service: tacacstest.AuthenServiceLogin, User: "alice", Data: []byte("x")}).Encode()

	switch kind {
	case 0: // Even sequence number -> connection closed without reply
		hdr := tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     2,
			Flags:     m.baseFlags(false),
			SessionID: sid,
		}
		wire, _ := tacacstest.EncodePacket(hdr, m.secret, body)
		m.expectedRequests++
		m.lastValidSeq = m.expectedRequests
		_, _ = conn.Write(wire)
		var one [1]byte
		if _, err := conn.Read(one[:]); !errors.Is(err, io.EOF) {
			rt.Fatalf("even SeqNo expected EOF, got %v", err)
		}

	case 1: // Unknown session SeqNo=3 -> connection closed without reply
		contBody, _ := (tacacstest.AuthenContinue{UserMsg: "orphan"}).Encode()
		hdr := tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     3,
			Flags:     m.baseFlags(false),
			SessionID: sid,
		}
		wire, _ := tacacstest.EncodePacket(hdr, m.secret, contBody)
		m.expectedRequests++
		m.lastValidSeq = m.expectedRequests
		_, _ = conn.Write(wire)
		var one [1]byte
		if _, err := conn.Read(one[:]); !errors.Is(err, io.EOF) {
			rt.Fatalf("unknown session SeqNo=3 expected EOF, got %v", err)
		}

	default: // Flip FlagUnencrypted policy violation (RFC 9887 over TLS or RFC 8907 over plain TCP)
		badFlags := m.baseFlags(false) ^ tacacstest.FlagUnencrypted
		hdr := tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     1,
			Flags:     badFlags,
			SessionID: sid,
		}
		wire, _ := tacacstest.EncodePacket(hdr, m.secret, body)
		m.expectedRequests++
		m.lastValidSeq = m.expectedRequests
		_, _ = conn.Write(wire)
		if m.hookMode == tacHookDrop {
			synctest.Wait()
			return
		}
		if m.hookMode == tacHookSendRaw {
			buf := make([]byte, 7)
			if _, err := io.ReadFull(conn, buf); err != nil || !bytes.Equal(buf, []byte("RAW-ACK")) {
				rt.Fatalf("SendRaw on policy violation = (%q, %v)", buf, err)
			}
			return
		}
		rHdr, _, obf, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
		if err != nil {
			rt.Fatalf("ReadPacketFrame on FlagUnencrypted violation: %v", err)
		}
		plain := tacacstest.CryptBody(rHdr, m.secret, obf)
		rep, err := tacacstest.DecodeAuthenReply(plain)
		if err != nil {
			rt.Fatal(err)
		}
		want := tacacstest.AuthenStatusError
		if m.hookMode == tacHookOverride {
			want = tacacstest.AuthenStatusPass
		}
		if rep.Status != want {
			rt.Fatalf("FlagUnencrypted violation status = %d, want %d", rep.Status, want)
		}
	}
}

func (m *tacacsStateMachine) ResetRecords(rt *rapid.T) {
	synctest.Wait()
	m.srv.ResetRecords()
	m.resetBase = m.expectedRequests
	m.lastValidSeq = 0
}

func (m *tacacsStateMachine) Check(rt *rapid.T) {
	synctest.Wait()
	if got := m.srv.RequestCount(); got != m.expectedRequests {
		rt.Fatalf("RequestCount() = %d, want %d", got, m.expectedRequests)
	}
	wantRecs := m.expectedRequests - m.resetBase
	recs := m.srv.Records()
	if len(recs) != wantRecs || (wantRecs == 0 && recs != nil) {
		rt.Fatalf("Records() len = %d (nil=%v), want %d", len(recs), recs == nil, wantRecs)
	}
	if wantRecs > 0 && (recs[0].Seq != m.resetBase+1 || recs[len(recs)-1].Seq != m.expectedRequests) {
		rt.Fatalf("Records() Seq range = [%d..%d], want [%d..%d]", recs[0].Seq, recs[len(recs)-1].Seq, m.resetBase+1, m.expectedRequests)
	}
	if m.lastValidSeq > 0 {
		target := m.lastValidSeq
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		defer cancel()
		rec, err := m.srv.WaitFor(ctx, func(r tacacstest.Record) bool {
			return r.Seq == target
		})
		if err != nil || rec.Seq != target {
			rt.Fatalf("WaitFor(Seq=%d) = (%+v, %v)", target, rec, err)
		}
	}
}

func runTACACSStateMachineProp(rt *rapid.T) {
	rapid.SyncTest(rt, func(rt *rapid.T) {
		m := newTACACSStateMachine(rt)
		defer m.teardown()
		rt.Repeat(rapid.StateMachineActions(m))
	})
}

func TestRapidTACACSStateMachine(t *testing.T) {
	rapid.Check(t, runTACACSStateMachineProp)
}

func FuzzRapidTACACSStateMachine(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(runTACACSStateMachineProp))
}
