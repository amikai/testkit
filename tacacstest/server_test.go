package tacacstest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/tacacstest"
	"github.com/amikai/antlion/wiretest"
)

func exchangeFrame(t *testing.T, conn net.Conn, secret string, hdr tacacstest.Header, body []byte) (tacacstest.Header, []byte) {
	t.Helper()
	wire, err := tacacstest.MarshalPacket(hdr, secret, body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	rHdr, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
	if err != nil {
		t.Fatal(err)
	}
	return rHdr, tacacstest.CryptBody(rHdr, secret, frame[tacacstest.HeaderLength:])
}

func TestServerTCPASCIIAuthorAcctAndSingleConnect(t *testing.T) {
	t.Parallel()
	const secret = "testing123"
	srv := tacacstest.NewServer(t, secret)
	srv.SetUser("alice", "s3cr3t", "service=shell", "priv-lvl=15")

	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}

	// Session 1: ASCII login with FlagSingleConnect.
	start, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypeASCII,
		Service: tacacstest.AuthenServiceLogin,
	}).MarshalBinary()
	h := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		Flags:     tacacstest.FlagSingleConnect,
		SessionID: 100,
	}
	rh, rb := exchangeFrame(t, conn, secret, h, start)
	if rh.Flags&tacacstest.FlagSingleConnect == 0 {
		t.Fatalf("expected FlagSingleConnect echoed")
	}
	if rep, _ := tacacstest.ParseAuthenReply(rb); rep.Status != tacacstest.AuthenStatusGetUser {
		t.Fatalf("want GetUser, got %+v", rep)
	}

	h.Flags = 0
	h.SeqNo = 3
	c1, _ := (tacacstest.AuthenContinue{UserMsg: "alice"}).MarshalBinary()
	_, rb = exchangeFrame(t, conn, secret, h, c1)
	if rep, _ := tacacstest.ParseAuthenReply(rb); rep.Status != tacacstest.AuthenStatusGetPass {
		t.Fatalf("want GetPass, got %+v", rep)
	}

	// Session 2 while Session 1 waits for the password: Authorization.
	authReq, _ := (tacacstest.AuthorRequest{User: "alice", Args: []string{"service=shell"}}).MarshalBinary()
	ah := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthorization,
		SeqNo:     1,
		SessionID: 101,
	}
	_, rb = exchangeFrame(t, conn, secret, ah, authReq)
	authResp, _ := tacacstest.ParseAuthorResponse(rb)
	wantArgs := []string{"service=shell", "priv-lvl=15"}
	if authResp.Status != tacacstest.AuthorStatusPassAdd || !reflect.DeepEqual(authResp.Args, wantArgs) {
		t.Fatalf("author resp = %+v, want args %v", authResp, wantArgs)
	}

	h.SeqNo = 5
	c2, _ := (tacacstest.AuthenContinue{UserMsg: "s3cr3t"}).MarshalBinary()
	_, rb = exchangeFrame(t, conn, secret, h, c2)
	if rep, _ := tacacstest.ParseAuthenReply(rb); rep.Status != tacacstest.AuthenStatusPass {
		t.Fatalf("want Pass, got %+v", rep)
	}

	// Session 3 on the SAME connection: Accounting Start.
	acctReq, _ := (tacacstest.AcctRequest{Flags: tacacstest.AcctFlagStart, User: "alice", Args: []string{"task_id=7"}}).MarshalBinary()
	ach := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAccounting,
		SeqNo:     1,
		SessionID: 102,
	}
	_, rb = exchangeFrame(t, conn, secret, ach, acctReq)
	if acctResp, _ := tacacstest.ParseAcctReply(rb); acctResp.Status != tacacstest.AcctStatusSuccess {
		t.Fatalf("acct resp = %+v", acctResp)
	}

	// WaitForRequest finds the accounting record deterministically.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rec, err := srv.WaitForRequest(ctx, func(r tacacstest.RecordedRequest) bool {
		return r.Header.Type == tacacstest.TypeAccounting && r.AcctFlags == tacacstest.AcctFlagStart && r.User == "alice"
	})
	if err != nil {
		t.Fatalf("WaitForRequest failed: %v", err)
	}
	if rec.Status != uint8(tacacstest.AcctStatusSuccess) || srv.RequestCount() != 5 {
		t.Fatalf("rec=%+v reqCount=%d", rec, srv.RequestCount())
	}
}

func TestServerTLS13UnencryptedFlag(t *testing.T) {
	t.Parallel()
	srv := tacacstest.NewTLSServer(t)
	srv.SetUser("bob", "hunter2")

	conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}

	if st := conn.ConnectionState(); st.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version = 0x%x, want TLS 1.3", st.Version)
	}

	// RFC 9887: FlagUnencrypted permitted over TLS without a shared secret.
	start, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "bob",
		Data:    []byte("hunter2"),
	}).MarshalBinary()
	h := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		Flags:     tacacstest.FlagUnencrypted,
		SessionID: 200,
	}
	rh, rb := exchangeFrame(t, conn, "", h, start)
	if rh.Flags&tacacstest.FlagUnencrypted == 0 {
		t.Fatalf("expected FlagUnencrypted echoed on TLS")
	}
	if rep, _ := tacacstest.ParseAuthenReply(rb); rep.Status != tacacstest.AuthenStatusPass {
		t.Fatalf("TLS PAP reply = %+v", rep)
	}

	// RFC 9887 §4: TLS packet missing FlagUnencrypted receives unencrypted ERROR and closes.
	conn2, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if err := conn2.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	h.SessionID = 201
	h.Flags = 0
	obfWire, err := tacacstest.MarshalPacket(h, "ignored", start)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn2.Write(obfWire); err != nil {
		t.Fatal(err)
	}
	rh, frame, err := tacacstest.ReadPacketFrame(conn2, tacacstest.MaxBodyLength)
	if err != nil {
		t.Fatal(err)
	}
	if rh.Flags&tacacstest.FlagUnencrypted == 0 {
		t.Fatalf("expected FlagUnencrypted on TLS error reply, got 0x%02x", rh.Flags)
	}
	if rep, err := tacacstest.ParseAuthenReply(frame[tacacstest.HeaderLength:]); err != nil || rep.Status != tacacstest.AuthenStatusError {
		t.Fatalf("TLS missing-flag reply = (%+v, %v), want AuthenStatusError", rep, err)
	}
}

func TestServerTLSMinVersionEnforcesTLS13(t *testing.T) {
	t.Parallel()
	defer func() {
		if r := recover(); r == nil {
			t.Fatalf("expected panic when Server.TLS.MinVersion < TLS 1.3")
		}
	}()
	srv := tacacstest.NewUnstartedServer(t)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.Start()
}

func TestServerHooksDropSendRawAndNonSingleConnectClose(t *testing.T) {
	t.Parallel()
	const secret = "hooksecret"
	srv := tacacstest.NewServer(t, secret)
	srv.DisableSingleConnect = true

	// Non-single-connect closes connection after session completes.
	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	acctReq, _ := (tacacstest.AcctRequest{Flags: tacacstest.AcctFlagStop, User: "alice"}).MarshalBinary()
	ah := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAccounting,
		SeqNo:     1,
		Flags:     tacacstest.FlagSingleConnect, // should be ignored since DisableSingleConnect
		SessionID: 300,
	}
	rh, _ := exchangeFrame(t, conn, secret, ah, acctReq)
	if rh.Flags&tacacstest.FlagSingleConnect != 0 {
		t.Fatalf("FlagSingleConnect should not be echoed when disabled")
	}
	var one [1]byte
	if _, err := conn.Read(one[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after non-single-connect session, got %v", err)
	}

	// Hook: Drop causes client read deadline timeout.
	srv.SetOnRequest(func(ex *tacacstest.Exchange) {
		switch ex.Header.SessionID {
		case 301:
			ex.Drop()
		case 302:
			ex.SendRaw([]byte("RAW"))
		case 303:
			ex.AuthorPassRepl("cmd=ping")
		case 304:
			ex.AcctError("disk full")
		}
	})

	c2, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	ah.SessionID = 301
	wire, _ := tacacstest.MarshalPacket(ah, secret, acctReq)
	if _, err := c2.Write(wire); err != nil {
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := c2.Read(one[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected timeout on Drop, got %v", err)
	}

	// Hook: SendRaw emits verbatim bytes.
	c3, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetDeadline(time.Now().Add(time.Second))
	ah.SessionID = 302
	wire, _ = tacacstest.MarshalPacket(ah, secret, acctReq)
	if _, err := c3.Write(wire); err != nil {
		t.Fatal(err)
	}
	rawBuf := make([]byte, 3)
	if _, err := io.ReadFull(c3, rawBuf); err != nil || string(rawBuf) != "RAW" {
		t.Fatalf("SendRaw got %q err=%v", rawBuf, err)
	}

	// Hook: AuthorPassRepl and AcctError.
	c4, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	_ = c4.SetDeadline(time.Now().Add(time.Second))
	authReq, _ := (tacacstest.AuthorRequest{User: "alice"}).MarshalBinary()
	_, rb := exchangeFrame(t, c4, secret, tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthorization,
		SeqNo:     1,
		SessionID: 303,
	}, authReq)
	if r, _ := tacacstest.ParseAuthorResponse(rb); r.Status != tacacstest.AuthorStatusPassRepl || !reflect.DeepEqual(r.Args, []string{"cmd=ping"}) {
		t.Fatalf("AuthorPassRepl got %+v", r)
	}

	c5, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c5.Close()
	_ = c5.SetDeadline(time.Now().Add(time.Second))
	ah.SessionID = 304
	_, rb = exchangeFrame(t, c5, secret, ah, acctReq)
	if r, _ := tacacstest.ParseAcctReply(rb); r.Status != tacacstest.AcctStatusError || r.ServerMsg != "disk full" {
		t.Fatalf("AcctError got %+v", r)
	}
}

func TestServerStartPanicsWithoutSecretOrTLS(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatalf("expected panic when Secret empty and TLS nil and AllowUnencrypted false")
		}
	}()
	s := tacacstest.NewUnstartedServer(t)
	s.Start()
}

func TestServerSynctestSegmentedDelayAndDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipe := wiretest.NewPipeListener()
		wrapped := wiretest.WrapListener(pipe, wiretest.StreamFault{
			MaxSegment: 3,
			Delay:      5 * time.Millisecond,
			Direction:  wiretest.DirInbound,
		})

		srv := tacacstest.NewUnstartedServer(t)
		srv.Listener = wrapped
		srv.Secret = "synctest-key"
		srv.SetUser("alice", "pw")
		srv.SetDelay(200 * time.Millisecond)
		srv.Start()
		defer srv.Close()

		conn, err := pipe.DialContext(context.Background(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		startTime := time.Now()
		body, _ := (tacacstest.AuthenStart{
			Action:  tacacstest.AuthenActionLogin,
			Type:    tacacstest.AuthenTypePAP,
			Service: tacacstest.AuthenServiceLogin,
			User:    "alice",
			Data:    []byte("pw"),
		}).MarshalBinary()
		hdr := tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     1,
			SessionID: 77,
		}
		_, rb := exchangeFrame(t, conn, srv.Secret, hdr, body)
		rep, err := tacacstest.ParseAuthenReply(rb)
		if err != nil || rep.Status != tacacstest.AuthenStatusPass {
			t.Fatalf("synctest PAP reply=%+v err=%v", rep, err)
		}
		if elapsed := time.Since(startTime); elapsed < 200*time.Millisecond {
			t.Fatalf("expected fake clock to advance >= 200ms, got %v", elapsed)
		}
	})
}

func TestServerSynctestDisconnectAndCloseCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pipe := wiretest.NewPipeListener()
		wrapped := wiretest.WrapListener(pipe, wiretest.StreamFault{
			DisconnectAfterBytes: 8,
			Direction:            wiretest.DirInbound,
		})

		srv := tacacstest.NewUnstartedServer(t)
		srv.Listener = wrapped
		srv.Secret = "k"
		srv.SetUser("alice", "pw")
		srv.SetDelay(10 * time.Second)
		srv.Start()

		conn, err := pipe.DialContext(context.Background(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		body, _ := (tacacstest.AuthenStart{
			Action:  tacacstest.AuthenActionLogin,
			Type:    tacacstest.AuthenTypePAP,
			Service: tacacstest.AuthenServiceLogin,
			User:    "alice",
			Data:    []byte("pw"),
		}).MarshalBinary()
		wire, _ := tacacstest.MarshalPacket(tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     1,
			SessionID: 78,
		}, srv.Secret, body)
		if _, err := conn.Write(wire); err != nil {
			t.Fatal(err)
		}
		var one [1]byte
		if _, err := conn.Read(one[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF on mid-frame disconnect, got %v", err)
		}

		// Close cancels even a 10s server delay immediately without hanging.
		start := time.Now()
		srv.Close()
		srv.Close() // idempotent
		if time.Since(start) > time.Second {
			t.Fatalf("Close took too long: %v", time.Since(start))
		}
	})
}

func TestServerWaitForRequestCanceledOnClose(t *testing.T) {
	t.Parallel()
	srv := tacacstest.NewServer(t, "k")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		_, err := srv.WaitForRequest(ctx, func(tacacstest.RecordedRequest) bool { return false })
		errCh <- err
	}()
	srv.Close()
	if err := <-errCh; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WaitForRequest after Close err = %v, want net.ErrClosed", err)
	}
}

type tacacsFakeTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
	logs   []string
}

func (f *tacacsFakeTB) Helper() {}
func (f *tacacsFakeTB) Cleanup(fn func()) {
	f.TB.Cleanup(fn)
}
func (f *tacacsFakeTB) Errorf(format string, args ...any) {
	f.mu.Lock()
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}
func (f *tacacsFakeTB) Logf(format string, args ...any) {
	f.mu.Lock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}
func (f *tacacsFakeTB) hasError(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.errors {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

type customAddrPipeListener struct {
	*wiretest.PipeListener
	addr net.Addr
}

func (l *customAddrPipeListener) Addr() net.Addr { return l.addr }

func TestOnRequestPanicGoexitAndLifecycleGuards(t *testing.T) {
	t.Parallel()

	// 1. OnRequest panic and runtime.Goexit() recovery without killing accept loop.
	ft := &tacacsFakeTB{TB: t}
	srv := tacacstest.NewServer(ft, "guard-secret")
	srv.SetUser("alice", "pw")
	srv.SetOnRequest(func(ex *tacacstest.Exchange) {
		switch ex.Header.SessionID {
		case 901:
			panic("boom-in-hook")
		case 902:
			runtime.Goexit()
		}
	})

	papBody, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw"),
	}).MarshalBinary()

	for _, sid := range []uint32{901, 902} {
		c, err := net.DialTimeout("tcp", srv.Addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		w, _ := tacacstest.MarshalPacket(tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     1,
			SessionID: sid,
		}, "guard-secret", papBody)
		_, _ = c.Write(w)
		var one [1]byte
		_, _ = c.Read(one[:])
		_ = c.Close()
	}

	// Subsequent healthy connection still succeeds after panic and Goexit.
	cOK, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cOK.Close()
	_ = cOK.SetDeadline(time.Now().Add(time.Second))
	_, rb := exchangeFrame(t, cOK, "guard-secret", tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		SessionID: 903,
	}, papBody)
	if rep, err := tacacstest.ParseAuthenReply(rb); err != nil || rep.Status != tacacstest.AuthenStatusPass {
		t.Fatalf("post-panic reply = (%+v, %v), want Pass", rep, err)
	}
	srv.Close()

	if !ft.hasError("panic in OnRequest: boom-in-hook") {
		t.Fatalf("expected panic reported via Errorf, got %v", ft.errors)
	}
	if !ft.hasError("OnRequest exited via runtime.Goexit") {
		t.Fatalf("expected Goexit reported via Errorf, got %v", ft.errors)
	}

	// 2. TLS constructors (NewTLSServer), Certificate() isolation,
	// DeleteUser, AllowUnencrypted plain TCP, and MaxBodyLength enforcement.
	tlsSrv := tacacstest.NewTLSServer(t)
	cert1 := tlsSrv.Certificate()
	if cert1 == nil || tlsSrv.CertPool() == nil {
		tlsSrv.Close()
		t.Fatal("expected non-nil Certificate and CertPool on NewTLSServer")
	}
	cert1.Raw[0] ^= 0xff // mutating copy must not affect stored DER
	if bytes.Equal(cert1.Raw, tlsSrv.Certificate().Raw) {
		tlsSrv.Close()
		t.Fatal("Certificate() returned aliased Raw slice")
	}
	tlsSrv.Close()

	plainUnenc := tacacstest.NewUnstartedServer(t)
	plainUnenc.AllowUnencrypted = true
	plainUnenc.MaxBodyLength = 32
	plainUnenc.SetUser("temp", "pw")
	plainUnenc.DeleteUser("temp")
	plainUnenc.Start()
	defer plainUnenc.Close()
	if plainUnenc.Certificate() != nil || plainUnenc.CertPool() != nil {
		t.Fatal("expected nil Certificate/CertPool on plain TCP server")
	}

	cu, err := net.DialTimeout("tcp", plainUnenc.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cu.Close()
	_ = cu.SetDeadline(time.Now().Add(time.Second))
	_, rb = exchangeFrame(t, cu, "", tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		Flags:     tacacstest.FlagUnencrypted | tacacstest.FlagSingleConnect,
		SessionID: 910,
	}, papBody)
	if rep, _ := tacacstest.ParseAuthenReply(rb); rep.Status != tacacstest.AuthenStatusFail {
		t.Fatalf("deleted user expected Fail, got %+v", rep)
	}

	// Oversized packet exceeding MaxBodyLength=32 closes the stream.
	bigBody, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice-with-a-very-long-username-exceeding-32-bytes",
		Data:    []byte("pw"),
	}).MarshalBinary()
	bigWire, _ := tacacstest.MarshalPacket(tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		Flags:     tacacstest.FlagUnencrypted,
		SessionID: 911,
	}, "", bigBody)
	_, _ = cu.Write(bigWire)
	var drain [1]byte
	if _, err := cu.Read(drain[:]); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("expected EOF or ECONNRESET on MaxBodyLength violation, got %v", err)
	}

	// 3. Unspecified IPv4 (0.0.0.0) and IPv6 ([::]) listener Addr normalization
	// and lifecycle panic guards (double Start, Start after Close, nil WaitForRequest).
	for _, tc := range []struct {
		addr net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.IPv4zero, Port: 4900}, "127.0.0.1:4900"},
		{&net.TCPAddr{IP: net.IPv6unspecified, Port: 4901}, "[::1]:4901"},
	} {
		s := tacacstest.NewUnstartedServer(t)
		s.Secret = "k"
		s.Listener = &customAddrPipeListener{PipeListener: wiretest.NewPipeListener(), addr: tc.addr}
		s.Start()
		if s.Addr != tc.want {
			s.Close()
			t.Fatalf("Addr for %v = %q, want %q", tc.addr, s.Addr, tc.want)
		}
		s.Close()
	}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic", name)
			}
		}()
		fn()
	}
	assertPanics("double_start", func() {
		s := tacacstest.NewServer(t, "k")
		s.Start()
	})
	assertPanics("start_after_close", func() {
		s := tacacstest.NewUnstartedServer(t)
		s.Secret = "k"
		s.Close()
		s.Start()
	})
	assertPanics("waitforrequest_nil", func() {
		s := tacacstest.NewUnstartedServer(t)
		_, _ = s.WaitForRequest(context.Background(), nil)
	})
}

type tacacsSyncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *tacacsSyncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *tacacsSyncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStandaloneOnRequestPanicAndGoexit(t *testing.T) {
	origOut := log.Writer()
	var logBuf tacacsSyncBuf
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := tacacstest.NewUnstartedServer(nil)
		srv.Listener = ln
		srv.Secret = "standalone-secret"
		srv.SetUser("alice", "pw")
		srv.SetOnRequest(func(ex *tacacstest.Exchange) {
			switch ex.Header.SessionID {
			case 1:
				panic("standalone-tacacs-panic")
			case 2:
				runtime.Goexit()
			}
		})
		srv.Start()

		papBody, _ := (tacacstest.AuthenStart{
			Action:  tacacstest.AuthenActionLogin,
			Type:    tacacstest.AuthenTypePAP,
			Service: tacacstest.AuthenServiceLogin,
			User:    "alice",
			Data:    []byte("pw"),
		}).MarshalBinary()

		for _, sid := range []uint32{1, 2} {
			c, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			w, _ := tacacstest.MarshalPacket(tacacstest.Header{
				Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
				Type:      tacacstest.TypeAuthentication,
				SeqNo:     1,
				SessionID: sid,
			}, srv.Secret, papBody)
			_, _ = c.Write(w)
			var one [1]byte
			_, _ = c.Read(one[:])
			_ = c.Close()
		}

		cOK, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		_, rb := exchangeFrame(t, cOK, srv.Secret, tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     1,
			SessionID: 3,
		}, papBody)
		_ = cOK.Close()
		if rep, err := tacacstest.ParseAuthenReply(rb); err != nil || rep.Status != tacacstest.AuthenStatusPass {
			t.Fatalf("seq 3 reply = (%+v, %v), want Pass", rep, err)
		}
		srv.Close()
	})

	logged := logBuf.String()
	if !strings.Contains(logged, "panic in OnRequest: standalone-tacacs-panic") || !strings.Contains(logged, "OnRequest exited via runtime.Goexit") {
		t.Fatalf("missing standalone TACACS+ panic/Goexit logs: %q", logged)
	}
}

func TestClientTLSConfigIsolationAndCustomCertNil(t *testing.T) {
	t.Parallel()

	// Unstarted server returns nil.
	unstarted := tacacstest.NewUnstartedServer(t)
	if unstarted.ClientTLSConfig() != nil {
		t.Fatal("unstarted server must return nil ClientTLSConfig")
	}

	// Plaintext TCP server returns nil.
	plain := tacacstest.NewServer(t, "plain-secret")
	if plain.ClientTLSConfig() != nil {
		t.Fatal("plaintext server must return nil ClientTLSConfig")
	}

	// Generated loopback TLS server returns fresh defensive TLS 1.3 configs.
	tlsSrv := tacacstest.NewTLSServer(t)
	cfg1 := tlsSrv.ClientTLSConfig()
	cfg2 := tlsSrv.ClientTLSConfig()
	if cfg1 == nil || cfg2 == nil || cfg1 == cfg2 || cfg1.RootCAs == cfg2.RootCAs {
		t.Fatal("ClientTLSConfig() must return fresh non-nil defensive copies")
	}
	if cfg1.MinVersion != tls.VersionTLS13 || cfg1.ServerName != "localhost" {
		t.Fatalf("ClientTLSConfig() = (MinVersion=0x%x, ServerName=%q), want (TLS 1.3, localhost)", cfg1.MinVersion, cfg1.ServerName)
	}
	cfg1.ServerName = "mutated.invalid"
	cfg1.MinVersion = tls.VersionTLS10
	if got := tlsSrv.ClientTLSConfig(); got.ServerName != "localhost" || got.MinVersion != tls.VersionTLS13 {
		t.Fatalf("ClientTLSConfig() mutated internal state: ServerName=%q MinVersion=0x%x", got.ServerName, got.MinVersion)
	}

	// Caller-supplied certificate config (GetCertificate callback) skips loopback
	// cert generation and yields nil Certificate/CertPool/ClientTLSConfig.
	custom := tacacstest.NewUnstartedServer(t)
	custom.AllowUnencrypted = true
	custom.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("custom cert callback")
		},
	}
	custom.Start()
	defer custom.Close()
	if custom.Certificate() != nil || custom.CertPool() != nil || custom.ClientTLSConfig() != nil {
		t.Fatal("caller-supplied TLS config must return nil Certificate, CertPool, and ClientTLSConfig")
	}
}

func TestRequestsResetRequestsAndExternalListenerClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := tacacstest.NewUnstartedServer(t)
		srv.Listener = ln
		srv.TLS = &tls.Config{}
		srv.AllowUnencrypted = true
		srv.SetUser("alice", "pw", "service=shell", "priv-lvl=15")
		srv.SetEnablePassword("enpw")
		srv.Start()
		defer srv.Close()

		if recs := srv.Requests(); recs != nil {
			t.Fatalf("initial Requests() = %+v, want nil", recs)
		}
		var count int = srv.RequestCount()
		if count != 0 {
			t.Fatalf("initial RequestCount() = %d, want 0", count)
		}

		rawConn, err := ln.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		conn := tls.Client(rawConn, srv.ClientTLSConfig())
		if err := conn.HandshakeContext(t.Context()); err != nil {
			_ = rawConn.Close()
			t.Fatalf("TLS 1.3 handshake with ClientTLSConfig() failed: %v", err)
		}
		defer conn.Close()

		ver0 := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)
		flags := tacacstest.FlagSingleConnect | tacacstest.FlagUnencrypted

		// Send 2 authorization frames for alice (Seq=1, Seq=2).
		for i := uint32(1); i <= 2; i++ {
			body, _ := (tacacstest.AuthorRequest{User: "alice", Args: []string{"cmd=show"}}).MarshalBinary()
			_, rb := exchangeFrame(t, conn, "", tacacstest.Header{
				Version:   ver0,
				Type:      tacacstest.TypeAuthorization,
				SeqNo:     1,
				Flags:     flags,
				SessionID: 700 + i,
			}, body)
			if resp, err := tacacstest.ParseAuthorResponse(rb); err != nil || resp.Status != tacacstest.AuthorStatusPassAdd {
				t.Fatalf("AuthorResponse %d = (%+v, %v)", i, resp, err)
			}
		}

		snap := srv.Requests()
		if len(snap) != 2 || snap[0].Seq != 1 || snap[1].Seq != 2 {
			t.Fatalf("Requests() = %+v, want 2 requests with Seq 1..2", snap)
		}
		// Mutating returned slice and Args must not affect stored records.
		snap[0].Args[0] = "tampered"
		snap[0].User = "mallory"
		if fresh := srv.Requests(); fresh[0].Args[0] != "cmd=show" || fresh[0].User != "alice" {
			t.Fatalf("Requests() returned aliased data: %+v", fresh[0])
		}

		// Block WaitForRequest after scanning the 2 existing requests, then ResetRequests.
		waitCh := make(chan tacacstest.RecordedRequest, 1)
		waitErrCh := make(chan error, 1)
		go func() {
			rec, werr := srv.WaitForRequest(t.Context(), func(r tacacstest.RecordedRequest) bool {
				return r.Header.Type == tacacstest.TypeAccounting
			})
			if werr != nil {
				waitErrCh <- werr
				return
			}
			waitCh <- rec
		}()
		synctest.Wait()

		srv.ResetRequests()
		synctest.Wait()
		if recs := srv.Requests(); recs != nil {
			t.Fatalf("Requests() after ResetRequests() = %+v, want nil", recs)
		}
		if got := srv.RequestCount(); got != 2 {
			t.Fatalf("RequestCount() after ResetRequests() = %d, want 2", got)
		}

		// Send 1 accounting frame (index 0 after reset, monotonic Seq=3).
		acctBody, _ := (tacacstest.AcctRequest{Flags: tacacstest.AcctFlagStart, User: "alice", Args: []string{"task_id=3"}}).MarshalBinary()
		_, rb := exchangeFrame(t, conn, "", tacacstest.Header{
			Version:   ver0,
			Type:      tacacstest.TypeAccounting,
			SeqNo:     1,
			Flags:     flags,
			SessionID: 703,
		}, acctBody)
		if rep, err := tacacstest.ParseAcctReply(rb); err != nil || rep.Status != tacacstest.AcctStatusSuccess {
			t.Fatalf("AcctReply = (%+v, %v)", rep, err)
		}

		select {
		case werr := <-waitErrCh:
			t.Fatalf("WaitForRequest failed across ResetRequests: %v", werr)
		case got := <-waitCh:
			if got.Seq != 3 || got.User != "alice" {
				t.Fatalf("WaitForRequest after ResetRequests = %+v, want Seq=3 User=alice", got)
			}
		}
		if post := srv.Requests(); len(post) != 1 || post[0].Seq != 3 || srv.RequestCount() != 3 {
			t.Fatalf("post-reset state: Requests=%+v RequestCount=%d", post, srv.RequestCount())
		}

		// Externally closing Listener wakes blocked WaitForRequest with net.ErrClosed
		// without reporting spurious test errors.
		extErrCh := make(chan error, 1)
		go func() {
			_, werr := srv.WaitForRequest(t.Context(), func(r tacacstest.RecordedRequest) bool {
				return r.Seq == 999
			})
			extErrCh <- werr
		}()
		synctest.Wait()

		_ = ln.Close()
		synctest.Wait()
		if werr := <-extErrCh; !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("external Listener.Close WaitForRequest err = %v, want net.ErrClosed", werr)
		}
		// Future WaitForRequest calls that do not match existing requests also fail immediately.
		if _, werr := srv.WaitForRequest(t.Context(), func(r tacacstest.RecordedRequest) bool { return r.Seq == 999 }); !errors.Is(werr, net.ErrClosed) {
			t.Fatalf("post-Listener.Close WaitForRequest err = %v, want net.ErrClosed", werr)
		}
	})

	// Also verify external Listener.Close on a NewServer does not call t.Errorf.
	ft := &tacacsFakeTB{TB: t}
	realSrv := tacacstest.NewServer(ft, "ext-close-secret")
	waitErrCh := make(chan error, 1)
	go func() {
		_, err := realSrv.WaitForRequest(t.Context(), func(tacacstest.RecordedRequest) bool { return false })
		waitErrCh <- err
	}()
	_ = realSrv.Listener.Close()
	if err := <-waitErrCh; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("OS Listener.Close WaitForRequest err = %v, want net.ErrClosed", err)
	}
	realSrv.Close()
	ft.mu.Lock()
	errs := slices.Clone(ft.errors)
	ft.mu.Unlock()
	if len(errs) != 0 {
		t.Fatalf("external Listener.Close triggered unexpected Errorf: %v", errs)
	}
}

func TestRejectedPacketReasonIsLogged(t *testing.T) {
	t.Parallel()
	ft := &tacacsFakeTB{TB: t}
	srv := tacacstest.NewServer(ft, "log-secret")

	hdr := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, 0),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     3, // continues a session the server never saw
		SessionID: 77,
	}
	body, err := (tacacstest.AuthenContinue{UserMsg: "alice"}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := tacacstest.MarshalPacket(hdr, "log-secret", body)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read = (%d, %v), want EOF after a rejected packet", n, err)
	}
	srv.Close()

	ft.mu.Lock()
	defer ft.mu.Unlock()
	if logs := strings.Join(ft.logs, "\n"); !strings.Contains(logs, tacacstest.ErrSessionNotFound.Error()) {
		t.Fatalf("logs = %q, want the reason %q", logs, tacacstest.ErrSessionNotFound)
	}
}

func TestServerWrongSecretGetsErrorReply(t *testing.T) {
	t.Parallel()
	authen, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw"),
	}).MarshalBinary()
	author, _ := (tacacstest.AuthorRequest{User: "alice", Args: []string{"service=shell"}}).MarshalBinary()
	acct, _ := (tacacstest.AcctRequest{Flags: tacacstest.AcctFlagStart, User: "alice", Args: []string{"task_id=1"}}).MarshalBinary()

	for _, tc := range []struct {
		name   string
		typ    tacacstest.PacketType
		body   []byte
		status func([]byte) (uint8, error)
		want   uint8
	}{
		{"Authentication", tacacstest.TypeAuthentication, authen, func(b []byte) (uint8, error) {
			r, err := tacacstest.ParseAuthenReply(b)
			return uint8(r.Status), err
		}, uint8(tacacstest.AuthenStatusError)},
		{"Authorization", tacacstest.TypeAuthorization, author, func(b []byte) (uint8, error) {
			r, err := tacacstest.ParseAuthorResponse(b)
			return uint8(r.Status), err
		}, uint8(tacacstest.AuthorStatusError)},
		{"Accounting", tacacstest.TypeAccounting, acct, func(b []byte) (uint8, error) {
			r, err := tacacstest.ParseAcctReply(b)
			return uint8(r.Status), err
		}, uint8(tacacstest.AcctStatusError)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := tacacstest.NewServer(t, "server-secret")
			conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

			wire, err := tacacstest.MarshalPacket(tacacstest.Header{
				Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
				Type:      tc.typ,
				SeqNo:     1,
				Flags:     tacacstest.FlagSingleConnect,
				SessionID: 0x5e55,
			}, "client-secret", tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(wire); err != nil {
				t.Fatal(err)
			}
			rh, frame, err := tacacstest.ReadPacketFrame(conn, 0)
			if err != nil {
				t.Fatalf("read reply = %v, want an ERROR reply", err)
			}
			got, err := tc.status(tacacstest.CryptBody(rh, "server-secret", frame[tacacstest.HeaderLength:]))
			if err != nil || got != tc.want {
				t.Fatalf("reply status = (%#x, %v), want %#x", got, err, tc.want)
			}
			// RFC 8907 §10.5.1: no new session may start on this connection.
			if n, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("read after ERROR = (%d, %v), want EOF", n, err)
			}
			reqs := srv.Requests()
			if len(reqs) != 1 || reqs[0].Status != tc.want {
				t.Fatalf("requests = %+v, want one with status %#x", reqs, tc.want)
			}
		})
	}
}

func TestRecordedAuthenticatedFollowsFinalReply(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		password string
		hook     func(*tacacstest.Exchange)
		want     bool
	}{
		{"DefaultPass", "pw", func(*tacacstest.Exchange) {}, true},
		{"DefaultFail", "bad", func(*tacacstest.Exchange) {}, false},
		{"PassTurnedIntoFail", "pw", func(ex *tacacstest.Exchange) { ex.Fail("injected") }, false},
		{"PassTurnedIntoError", "pw", func(ex *tacacstest.Exchange) { ex.AuthenError("injected") }, false},
		{"FailTurnedIntoPass", "bad", func(ex *tacacstest.Exchange) { ex.Pass("injected") }, true},
		{"ReplyWinsOverField", "pw", func(ex *tacacstest.Exchange) {
			ex.Fail("injected")
			ex.Authenticated = true
		}, false},
		{"DropKeepsField", "pw", func(ex *tacacstest.Exchange) {
			ex.Drop()
			ex.SetCloseConn(true)
		}, true},
		{"SendRawKeepsField", "pw", func(ex *tacacstest.Exchange) {
			ex.SendRaw([]byte{0})
			ex.Authenticated = false
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := tacacstest.NewServer(t, "k")
			srv.SetUser("alice", "pw")
			srv.SetOnRequest(tc.hook)
			body, _ := (tacacstest.AuthenStart{
				Action:  tacacstest.AuthenActionLogin,
				Type:    tacacstest.AuthenTypePAP,
				Service: tacacstest.AuthenServiceLogin,
				User:    "alice",
				Data:    []byte(tc.password),
			}).MarshalBinary()
			wire, err := tacacstest.MarshalPacket(tacacstest.Header{
				Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
				Type:      tacacstest.TypeAuthentication,
				SeqNo:     1,
				SessionID: 71,
			}, "k", body)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Write(wire); err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(io.Discard, conn); err != nil {
				t.Fatal(err)
			}
			reqs := srv.Requests()
			if len(reqs) != 1 || reqs[0].Authenticated != tc.want {
				t.Fatalf("requests = %+v, want one with Authenticated=%v", reqs, tc.want)
			}
		})
	}
}

func TestRequestWithoutEncodableReplyIsRecorded(t *testing.T) {
	t.Parallel()
	author, _ := (tacacstest.AuthorRequest{User: "alice", Args: []string{"service=shell"}}).MarshalBinary()
	pap, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw"),
	}).MarshalBinary()

	for _, tc := range []struct {
		name string
		typ  tacacstest.PacketType
		body []byte
		args []string
		hook func(*tacacstest.Exchange)
		want string // reported error
	}{
		{"OversizedAVPair", tacacstest.TypeAuthorization, author, nil, func(ex *tacacstest.Exchange) {
			ex.AuthorPassAdd(strings.Repeat("a", 256))
		}, "encode reply failed"},
		{"OversizedPassMessage", tacacstest.TypeAuthentication, pap, nil, func(ex *tacacstest.Exchange) {
			ex.Pass(strings.Repeat("m", 1<<16))
		}, "encode reply failed"},
		{"HookPanic", tacacstest.TypeAuthentication, pap, nil, func(*tacacstest.Exchange) { panic("boom") }, "panic in OnRequest"},
		{"HookGoexit", tacacstest.TypeAuthentication, pap, nil, func(*tacacstest.Exchange) { runtime.Goexit() }, "runtime.Goexit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ft := &tacacsFakeTB{TB: t}
			srv := tacacstest.NewServer(ft, "k")
			srv.SetUser("alice", "pw", tc.args...)
			srv.SetOnRequest(tc.hook)
			wire, err := tacacstest.MarshalPacket(tacacstest.Header{
				Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
				Type:      tc.typ,
				SeqNo:     1,
				SessionID: 72,
			}, "k", tc.body)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Write(wire); err != nil {
				t.Fatal(err)
			}
			if n, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("Read = (%d, %v), want EOF", n, err)
			}
			reqs := srv.Requests()
			if len(reqs) != 1 {
				t.Fatalf("recorded %d requests, want 1", len(reqs))
			}
			if r := reqs[0]; r.User != "alice" || r.Status != 0 {
				t.Fatalf("request = %+v, want user alice with status 0", r)
			}
			if tc.typ == tacacstest.TypeAuthentication && reqs[0].Authenticated {
				t.Fatal("Authenticated = true, but the client got no reply")
			}
			if !ft.hasError(tc.want) {
				t.Fatalf("errors = %q, want %q", ft.errors, tc.want)
			}
		})
	}
}

// unbufferedListener serves net.Pipe connections, whose writes block until the
// peer reads.
type unbufferedListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *unbufferedListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *unbufferedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (*unbufferedListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 49} }

func TestSynctestCloseDoesNotWaitForIdleTLSPeers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := &unbufferedListener{conns: make(chan net.Conn), done: make(chan struct{})}
		srv := tacacstest.NewUnstartedServer(t)
		srv.Listener = ln
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		srv.SetUser("alice", "pw")
		srv.Start()

		body, _ := (tacacstest.AuthorRequest{User: "alice"}).MarshalBinary()
		for i := range 2 {
			client, server := net.Pipe()
			defer client.Close()
			ln.conns <- server
			// The exchange also reads the session tickets, so the server ends
			// up idle in a read.
			exchangeFrame(t, tls.Client(client, srv.ClientTLSConfig()), "", tacacstest.Header{
				Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
				Type:      tacacstest.TypeAuthorization,
				SeqNo:     1,
				Flags:     tacacstest.FlagUnencrypted | tacacstest.FlagSingleConnect,
				SessionID: uint32(i + 1),
			}, body)
		}
		synctest.Wait()

		start := time.Now()
		srv.Close()
		if d := time.Since(start); d != 0 {
			t.Fatalf("Close took %v with idle TLS peers, want no wait", d)
		}
	})
}

func TestOutOfOrderHooksPreserveSeqOrderUTCAndMisdirectedTraffic(t *testing.T) {
	origLocal := time.Local
	time.Local = time.FixedZone("UTC+8", 8*3600)
	t.Cleanup(func() { time.Local = origLocal })

	t.Run("out_of_order_hooks_preserve_seq_and_utc", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(1)
			defer vnet.Close()

			srv := tacacstest.NewUnstartedServer(t)
			srv.Listener = vnet.MustListen("tcp", "10.0.0.1:49")
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			srv.AllowUnencrypted = true
			srv.SetUser("alice", "pw", "service=shell")

			seq1Entered := make(chan struct{})
			releaseSeq1 := make(chan struct{})
			srv.SetOnRequest(func(ex *tacacstest.Exchange) {
				if ex.Seq == 1 {
					close(seq1Entered)
					<-releaseSeq1
				}
			})
			srv.Start()
			defer srv.Close()

			if srv.Certificate().VerifyHostname("10.0.0.1") != nil {
				t.Fatal("generated server certificate missing 10.0.0.1 IP SAN")
			}

			dialTLS := func() *tls.Conn {
				raw, err := vnet.DialContext(t.Context(), "tcp", srv.Addr)
				if err != nil {
					t.Fatal(err)
				}
				tc := tls.Client(raw, &tls.Config{
					RootCAs:    srv.CertPool(),
					ServerName: "10.0.0.1",
					MinVersion: tls.VersionTLS13,
				})
				if err := tc.HandshakeContext(t.Context()); err != nil {
					_ = raw.Close()
					t.Fatalf("TLS 1.3 handshake against 10.0.0.1 failed: %v", err)
				}
				return tc
			}

			ver := tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault)
			flags := tacacstest.FlagUnencrypted | tacacstest.FlagSingleConnect

			c1 := dialTLS()
			defer c1.Close()
			b1, _ := (tacacstest.AuthorRequest{User: "first-user"}).MarshalBinary()
			w1, _ := tacacstest.MarshalPacket(tacacstest.Header{
				Version:   ver,
				Type:      tacacstest.TypeAuthorization,
				SeqNo:     1,
				Flags:     flags,
				SessionID: 1,
			}, "", b1)
			if _, err := c1.Write(w1); err != nil {
				t.Fatal(err)
			}
			<-seq1Entered

			var waitedRec tacacstest.RecordedRequest
			var waitedErr error
			waitDone := make(chan struct{})
			go func() {
				defer close(waitDone)
				waitedRec, waitedErr = srv.WaitForRequest(t.Context(), func(r tacacstest.RecordedRequest) bool {
					return r.User == "first-user"
				})
			}()
			synctest.Wait()

			c2 := dialTLS()
			defer c2.Close()
			b2, _ := (tacacstest.AuthorRequest{User: "alice"}).MarshalBinary()
			_, rb2 := exchangeFrame(t, c2, "", tacacstest.Header{
				Version:   ver,
				Type:      tacacstest.TypeAuthorization,
				SeqNo:     1,
				Flags:     flags,
				SessionID: 2,
			}, b2)
			if resp, err := tacacstest.ParseAuthorResponse(rb2); err != nil || resp.Status != tacacstest.AuthorStatusPassAdd {
				t.Fatalf("Seq=2 reply = (%+v, %v)", resp, err)
			}
			synctest.Wait()

			close(releaseSeq1)
			if _, _, err := tacacstest.ReadPacketFrame(c1, tacacstest.MaxBodyLength); err != nil {
				t.Fatalf("Seq=1 ReadPacketFrame: %v", err)
			}
			<-waitDone
			if waitedErr != nil || waitedRec.Seq != 1 || waitedRec.User != "first-user" {
				t.Fatalf("WaitForRequest for out-of-order Seq=1 = (%+v, %v)", waitedRec, waitedErr)
			}
			if waitedRec.ReceivedAt.Location() != time.UTC {
				t.Fatalf("WaitForRequest ReceivedAt.Location() = %v, want UTC", waitedRec.ReceivedAt.Location())
			}

			reqs := srv.Requests()
			if len(reqs) != 2 || reqs[0].Seq != 1 || reqs[0].User != "first-user" || reqs[1].Seq != 2 || reqs[1].User != "alice" {
				t.Fatalf("Requests() order = %+v, want [Seq=1 first-user, Seq=2 alice]", reqs)
			}
			for i, r := range reqs {
				if r.ReceivedAt.Location() != time.UTC {
					t.Fatalf("Requests()[%d].ReceivedAt.Location() = %v, want UTC", i, r.ReceivedAt.Location())
				}
			}
		})
	})

	t.Run("misdirected_header_disconnects_in_zero_virtual_time", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vnet := wiretest.NewNet(2)
			defer vnet.Close()

			srv := tacacstest.NewUnstartedServer(t)
			srv.Listener = vnet.MustListen("tcp", "10.0.0.1:49")
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
			srv.AllowUnencrypted = true
			srv.Start()
			defer srv.Close()

			raw, err := vnet.DialContext(t.Context(), "tcp", srv.Addr)
			if err != nil {
				t.Fatal(err)
			}
			tc := tls.Client(raw, &tls.Config{
				RootCAs:    srv.CertPool(),
				ServerName: "10.0.0.1",
				MinVersion: tls.VersionTLS13,
			})
			if err := tc.HandshakeContext(t.Context()); err != nil {
				_ = raw.Close()
				t.Fatal(err)
			}
			defer tc.Close()

			badStart := time.Now()
			if _, err := tc.Write([]byte("GET / HTTP/1.1\r\n")); err != nil {
				t.Fatal(err)
			}
			var one [1]byte
			if _, err := tc.Read(one[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("misdirected HTTP read err = %v, want io.EOF", err)
			}
			if d := time.Since(badStart); d != 0 {
				t.Fatalf("misdirected HTTP rejection took %v, want 0", d)
			}
		})
	})
}

func TestStartPanicsOnTLSMaxVersionBelowTLS13(t *testing.T) {
	t.Parallel()

	assertPanics := func(name string, cfg *tls.Config) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s: expected Start panic", name)
				}
			}()
			srv := tacacstest.NewUnstartedServer(t)
			srv.Listener = wiretest.NewPipeListener()
			defer srv.Listener.Close()
			srv.TLS = cfg
			srv.Start()
		})
	}

	assertPanics("max_tls12_default_min", &tls.Config{MaxVersion: tls.VersionTLS12})
	assertPanics("max_tls12_explicit_min13", &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS12})
	assertPanics("min_exceeds_max_future", &tls.Config{MinVersion: 0x0305, MaxVersion: tls.VersionTLS13})

	// Future TLS 1.4 MaxVersion must remain allowed.
	srv := tacacstest.NewUnstartedServer(t)
	ln := wiretest.NewPipeListener()
	defer ln.Close()
	srv.Listener = ln
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: 0x0305}
	srv.Start()
	srv.Close()
}

func TestSetUserValidatesAuthorArgsLimits(t *testing.T) {
	t.Parallel()

	srv := tacacstest.NewUnstartedServer(t)

	// Maximum valid limits (255 args, each 255 bytes) succeed.
	maxArgs := make([]string, 255)
	for i := range maxArgs {
		maxArgs[i] = strings.Repeat("a", 255)
	}
	srv.SetUser("ok", "pw", maxArgs...)

	assertPanics := func(name string, args []string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s: expected SetUser panic", name)
				}
			}()
			srv.SetUser("bad", "pw", args...)
		})
	}

	assertPanics("too_many_args", make([]string, 256))
	assertPanics("arg_too_long", []string{"ok=1", strings.Repeat("x", 256)})
}

func TestServerDelayPrePopulatedAndOverridable(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		pipeLn := wiretest.NewPipeListener()
		defer pipeLn.Close()

		srv := tacacstest.NewUnstartedServer(t)
		srv.Listener = pipeLn
		srv.Secret = "k"
		srv.SetUser("alice", "pw")
		srv.SetDelay(4 * time.Second)

		var seenPrePopulated []time.Duration
		srv.SetOnRequest(func(ex *tacacstest.Exchange) {
			seenPrePopulated = append(seenPrePopulated, ex.Delay)
			switch ex.Header.SessionID {
			case 1:
				// Leave Delay untouched -> 4s.
			case 2:
				// Additive -> 4s + 3s = 7s.
				ex.Delay += 3 * time.Second
			case 3:
				// Override to 0 -> 0s.
				ex.Delay = 0
			case 4:
				// Negative clamps to 0 -> 0s.
				ex.Delay = -2 * time.Second
			}
		})
		srv.Start()
		defer srv.Close()

		conn, err := pipeLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		body, _ := (tacacstest.AuthenStart{
			Action:  tacacstest.AuthenActionLogin,
			Type:    tacacstest.AuthenTypePAP,
			Service: tacacstest.AuthenServiceLogin,
			User:    "alice",
			Data:    []byte("pw"),
		}).MarshalBinary()

		wantDelays := []time.Duration{4 * time.Second, 7 * time.Second, 0, 0}
		for i, want := range wantDelays {
			start := time.Now()
			_, rb := exchangeFrame(t, conn, "k", tacacstest.Header{
				Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
				Type:      tacacstest.TypeAuthentication,
				SeqNo:     1,
				Flags:     tacacstest.FlagSingleConnect,
				SessionID: uint32(i + 1),
			}, body)
			if got := time.Since(start); got != want {
				t.Fatalf("session %d virtual delay = %v, want %v", i+1, got, want)
			}
			if rep, err := tacacstest.ParseAuthenReply(rb); err != nil || rep.Status != tacacstest.AuthenStatusPass {
				t.Fatalf("session %d reply = (%+v, %v)", i+1, rep, err)
			}
		}
		for i, d := range seenPrePopulated {
			if d != 4*time.Second {
				t.Fatalf("seenPrePopulated[%d] = %v, want 4s", i, d)
			}
		}
	})
}

func TestServerDropThenPassClosesNonSingleConnect(t *testing.T) {
	t.Parallel()

	srv := tacacstest.NewServer(t, "k")
	srv.SetUser("alice", "pw")
	srv.SetOnRequest(func(ex *tacacstest.Exchange) {
		ex.Drop()
		ex.Pass("recovered")
		if !ex.CloseConn() {
			t.Errorf("Drop() then Pass() on non-single-connect: CloseConn() = false, want true")
		}
	})

	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	body, _ := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw"),
	}).MarshalBinary()
	_, rb := exchangeFrame(t, conn, "k", tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		SessionID: 1,
	}, body)
	if rep, err := tacacstest.ParseAuthenReply(rb); err != nil || rep.Status != tacacstest.AuthenStatusPass || rep.ServerMsg != "recovered" {
		t.Fatalf("reply = (%+v, %v)", rep, err)
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after Drop()+Pass() on non-single-connect, got (%d, %v)", n, err)
	}
}

func TestExchangeCrossTypeReplyHelpersPanic(t *testing.T) {
	t.Parallel()

	type helperCase struct {
		name     string
		wantType tacacstest.PacketType
		call     func(*tacacstest.Exchange)
	}
	helpers := []helperCase{
		{"Pass", tacacstest.TypeAuthentication, func(ex *tacacstest.Exchange) { ex.Pass("ok") }},
		{"Fail", tacacstest.TypeAuthentication, func(ex *tacacstest.Exchange) { ex.Fail("no") }},
		{"GetUser", tacacstest.TypeAuthentication, func(ex *tacacstest.Exchange) { ex.GetUser("user:") }},
		{"GetPass", tacacstest.TypeAuthentication, func(ex *tacacstest.Exchange) { ex.GetPass("pass:", true) }},
		{"GetData", tacacstest.TypeAuthentication, func(ex *tacacstest.Exchange) { ex.GetData("otp:", false) }},
		{"AuthenError", tacacstest.TypeAuthentication, func(ex *tacacstest.Exchange) { ex.AuthenError("err") }},
		{"SetAuthenReply", tacacstest.TypeAuthentication, func(ex *tacacstest.Exchange) {
			ex.SetAuthenReply(tacacstest.AuthenReply{Status: tacacstest.AuthenStatusPass})
		}},

		{"AuthorPassAdd", tacacstest.TypeAuthorization, func(ex *tacacstest.Exchange) { ex.AuthorPassAdd("k=v") }},
		{"AuthorPassRepl", tacacstest.TypeAuthorization, func(ex *tacacstest.Exchange) { ex.AuthorPassRepl("k=v") }},
		{"AuthorFail", tacacstest.TypeAuthorization, func(ex *tacacstest.Exchange) { ex.AuthorFail("no") }},
		{"AuthorError", tacacstest.TypeAuthorization, func(ex *tacacstest.Exchange) { ex.AuthorError("err") }},
		{"SetAuthorResponse", tacacstest.TypeAuthorization, func(ex *tacacstest.Exchange) {
			ex.SetAuthorResponse(tacacstest.AuthorResponse{Status: tacacstest.AuthorStatusPassAdd})
		}},

		{"AcctSuccess", tacacstest.TypeAccounting, func(ex *tacacstest.Exchange) { ex.AcctSuccess("ok") }},
		{"AcctError", tacacstest.TypeAccounting, func(ex *tacacstest.Exchange) { ex.AcctError("err") }},
		{"SetAcctReply", tacacstest.TypeAccounting, func(ex *tacacstest.Exchange) {
			ex.SetAcctReply(tacacstest.AcctReply{Status: tacacstest.AcctStatusSuccess})
		}},
	}

	allTypes := []tacacstest.PacketType{
		0,
		tacacstest.TypeAuthentication,
		tacacstest.TypeAuthorization,
		tacacstest.TypeAccounting,
	}

	for _, h := range helpers {
		for _, typ := range allTypes {
			ex := &tacacstest.Exchange{Header: tacacstest.Header{Type: typ}}
			var panicked any
			func() {
				defer func() { panicked = recover() }()
				h.call(ex)
			}()
			if typ == h.wantType && panicked != nil {
				t.Errorf("%s on matching %s panicked: %v", h.name, typ, panicked)
			}
			if typ != h.wantType && panicked == nil {
				t.Errorf("%s on mismatched %s did not panic", h.name, typ)
			}
		}
	}

	// Verify live Server hook recovers and reports cross-type helper panic.
	ft := &tacacsFakeTB{TB: t}
	srv := tacacstest.NewServer(ft, "k")
	srv.SetOnRequest(func(ex *tacacstest.Exchange) {
		ex.Pass("wrong type for authorization")
	})
	authBody, err := (tacacstest.AuthorRequest{User: "alice", Args: []string{"service=shell"}}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := tacacstest.MarshalPacket(tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionDefault),
		Type:      tacacstest.TypeAuthorization,
		SeqNo:     1,
		SessionID: 901,
	}, "k", authBody)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(wire); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after cross-type helper panic, got (%d, %v)", n, err)
	}
	if !ft.hasError("panic in OnRequest") {
		ft.mu.Lock()
		joined := strings.Join(ft.errors, "\n")
		ft.mu.Unlock()
		t.Fatalf("expected reported OnRequest panic, got %q", joined)
	}
}
