package radiustest

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCoADisconnectAndStatusServerRFC5176(t *testing.T) {
	t.Parallel()

	const secret = "coa-secret-5176"
	peer := netip.MustParseAddrPort("192.0.2.50:37990")

	// Verify Code.String() names for new codes.
	wantNames := map[Code]string{
		CodeStatusServer:      "Status-Server",
		CodeDisconnectRequest: "Disconnect-Request",
		CodeDisconnectACK:     "Disconnect-ACK",
		CodeDisconnectNAK:     "Disconnect-NAK",
		CodeCoARequest:        "CoA-Request",
		CodeCoAACK:            "CoA-ACK",
		CodeCoANAK:            "CoA-NAK",
	}
	for c, want := range wantNames {
		if got := c.String(); got != want {
			t.Fatalf("Code(%d).String() = %q, want %q", uint8(c), got, want)
		}
	}

	core := &serverCore{secret: secret}

	// 1. Default Disconnect-Request -> Disconnect-ACK + echoed Proxy-State.
	discWire, err := (Packet{
		Code:       CodeDisconnectRequest,
		Identifier: 11,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			StringAttr(AttrAcctSessionID, "sess-900"),
			{Type: AttrProxyState, Value: []byte("ps-disc")},
		},
	}).SignRequest(secret, true)
	if err != nil {
		t.Fatal(err)
	}
	var discReqAuth [16]byte
	copy(discReqAuth[:], discWire[4:20])

	res := core.step(peer, discWire)
	if !res.send || res.discardReason != "" {
		t.Fatalf("default Disconnect-Request failed: %+v", res)
	}
	discResp := verifySignedResponse(t, res.wire, discReqAuth, secret, true)
	if discResp.Code != CodeDisconnectACK {
		t.Fatalf("Disconnect-Request default reply = %v, want Disconnect-ACK", discResp.Code)
	}
	if ps := discResp.GetAll(AttrProxyState); len(ps) != 1 || string(ps[0]) != "ps-disc" {
		t.Fatalf("Disconnect-ACK Proxy-State = %q", ps)
	}

	// 2. Disconnect-NAK with Error-Cause 503 (Session-Context-Not-Found).
	core.onPacket = func(ex *Exchange) {
		if ex.Request.Code == CodeDisconnectRequest {
			ex.DisconnectNAK(ErrorCauseSessionContextNotFound, StringAttr(AttrReplyMessage, "no such session"))
		}
	}
	resNAK := core.step(peer, discWire)
	if !resNAK.send {
		t.Fatalf("DisconnectNAK step failed: %+v", resNAK)
	}
	nakPkt := verifySignedResponse(t, resNAK.wire, discReqAuth, secret, true)
	if nakPkt.Code != CodeDisconnectNAK {
		t.Fatalf("got %v, want Disconnect-NAK", nakPkt.Code)
	}
	if ec, ok := nakPkt.GetUint32(AttrErrorCause); !ok || ec != ErrorCauseSessionContextNotFound {
		t.Fatalf("Error-Cause = (%d, %v), want %d", ec, ok, ErrorCauseSessionContextNotFound)
	}

	// 3. Default CoA-Request -> CoA-ACK, then CoA-NAK & CoA-ACK hook overrides.
	core.onPacket = nil
	coaWire, err := (Packet{
		Code:       CodeCoARequest,
		Identifier: 22,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			Uint32Attr(AttrSessionTimeout, 7200),
			{Type: AttrProxyState, Value: []byte("ps-coa")},
		},
	}).SignRequest(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	var coaReqAuth [16]byte
	copy(coaReqAuth[:], coaWire[4:20])

	resCoA := core.step(peer, coaWire)
	if !resCoA.send {
		t.Fatalf("default CoA-Request failed: %+v", resCoA)
	}
	coaResp := verifySignedResponse(t, resCoA.wire, coaReqAuth, secret, false)
	if coaResp.Code != CodeCoAACK {
		t.Fatalf("CoA default reply = %v, want CoA-ACK", coaResp.Code)
	}

	core.onPacket = func(ex *Exchange) {
		ex.CoANAK(ErrorCauseAdministrativelyProhibited)
	}
	resCoANAK := core.step(peer, coaWire)
	coaNAKPkt := verifySignedResponse(t, resCoANAK.wire, coaReqAuth, secret, false)
	if coaNAKPkt.Code != CodeCoANAK {
		t.Fatalf("got %v, want CoA-NAK", coaNAKPkt.Code)
	}
	if ec, ok := coaNAKPkt.GetUint32(AttrErrorCause); !ok || ec != ErrorCauseAdministrativelyProhibited {
		t.Fatalf("CoA-NAK Error-Cause = (%d, %v), want %d", ec, ok, ErrorCauseAdministrativelyProhibited)
	}

	core.onPacket = func(ex *Exchange) {
		ex.CoAACK(Uint32Attr(AttrEventTimestamp, 1700000000))
	}
	resCoAACK := core.step(peer, coaWire)
	coaACKPkt := verifySignedResponse(t, resCoAACK.wire, coaReqAuth, secret, false)
	if coaACKPkt.Code != CodeCoAACK {
		t.Fatalf("got %v, want CoA-ACK", coaACKPkt.Code)
	}
	if ts, ok := coaACKPkt.GetUint32(AttrEventTimestamp); !ok || ts != 1700000000 {
		t.Fatalf("Event-Timestamp = (%d, %v)", ts, ok)
	}

	// 4. Tampered CoA Request Authenticator & Message-Authenticator are rejected.
	badCoA := bytes.Clone(coaWire)
	badCoA[4] ^= 0x55
	if err := VerifyRequest(badCoA, secret); !errors.Is(err, ErrBadAuthenticator) {
		t.Fatalf("VerifyRequest(tampered CoA auth) = %v, want ErrBadAuthenticator", err)
	}

	badDiscMA := bytes.Clone(discWire)
	badDiscMA[HeaderSize+2] ^= 0x55
	if err := VerifyRequest(badDiscMA, secret); !errors.Is(err, ErrBadAuthenticator) && !errors.Is(err, ErrBadMessageAuthenticator) {
		t.Fatalf("VerifyRequest(tampered Disconnect MA) = %v, want authenticator error", err)
	}

	// 5. Status-Server (RFC 5997 §3.1 / §4.1) requires Message-Authenticator and signs reply.
	core.onPacket = nil
	statusAuth := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}
	unsignedStatusWire, err := (Packet{
		Code:          CodeStatusServer,
		Identifier:    32,
		Authenticator: statusAuth,
	}).SignRequest(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRequest(unsignedStatusWire, secret); !errors.Is(err, ErrBadMessageAuthenticator) {
		t.Fatalf("VerifyRequest(unsigned Status-Server) = %v, want ErrBadMessageAuthenticator", err)
	}
	if resUnsigned := core.step(peer, unsignedStatusWire); resUnsigned.send || resUnsigned.discardReason == "" {
		t.Fatalf("unsigned Status-Server must be discarded per RFC 5997 §4.1, got %+v", resUnsigned)
	}

	statusWire, err := (Packet{
		Code:          CodeStatusServer,
		Identifier:    33,
		Authenticator: statusAuth,
		Attributes:    []Attribute{{Type: AttrProxyState, Value: []byte("ps-st")}},
	}).SignRequest(secret, true)
	if err != nil {
		t.Fatal(err)
	}
	resStatus := core.step(peer, statusWire)
	if !resStatus.send {
		t.Fatalf("Status-Server step failed: %+v", resStatus)
	}
	statusResp := verifySignedResponse(t, resStatus.wire, statusAuth, secret, true)
	if statusResp.Code != CodeAccessAccept {
		t.Fatalf("Status-Server reply = %v, want Access-Accept", statusResp.Code)
	}
}

func TestRadSecTLSAndTCPTransportsAndDualMode(t *testing.T) {
	t.Parallel()

	// 1. RadSec TLS Server constructors, defensive certificate copies, and bad-frame teardown.
	srv := NewTestTLSServer(t)
	if srv.Secret != DefaultRadSecSecret {
		t.Fatalf("NewTestTLSServer Secret = %q, want %q", srv.Secret, DefaultRadSecSecret)
	}
	cert1 := srv.Certificate()
	if cert1 == nil {
		t.Fatal("Certificate() returned nil on NewTestTLSServer")
	}
	origByte := cert1.Raw[0]
	cert1.Raw[0] ^= 0xff
	if cert2 := srv.Certificate(); cert2 == nil || cert2.Raw[0] != origByte {
		t.Fatal("Certificate() returned aliased DER slice")
	}
	if srv.CertPool() == nil || srv.ClientTLSConfig() == nil {
		t.Fatal("CertPool() or ClientTLSConfig() returned nil")
	}

	srv.SetUser("alice", "radsec-pw", StringAttr(AttrFilterID, "radsec-admins"))
	conn, err := srv.DialTLS(t.Context())
	if err != nil {
		t.Fatalf("DialTLS: %v", err)
	}
	defer conn.Close()

	auth1 := [16]byte{1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4}
	encPW, err := EncryptUserPassword("radsec-pw", auth1, DefaultRadSecSecret)
	if err != nil {
		t.Fatal(err)
	}
	pkt1, err := (Packet{
		Code:          CodeAccessRequest,
		Identifier:    1,
		Authenticator: auth1,
		Attributes: []Attribute{
			StringAttr(AttrUserName, "alice"),
			{Type: AttrUserPassword, Value: encPW},
		},
	}).SignRequest(DefaultRadSecSecret, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(pkt1); err != nil {
		t.Fatalf("write RadSec packet: %v", err)
	}
	rawReply, err := ReadPacketStream(conn)
	if err != nil {
		t.Fatalf("ReadPacketStream: %v", err)
	}
	resp := verifySignedResponse(t, rawReply, auth1, DefaultRadSecSecret, true)
	if resp.Identifier != 1 || resp.Code != CodeAccessAccept {
		t.Fatalf("reply = (id=%d, code=%v), want (1, Access-Accept)", resp.Identifier, resp.Code)
	}
	if flt, _ := resp.GetString(AttrFilterID); flt != "radsec-admins" {
		t.Fatalf("Filter-Id = %q, want radsec-admins", flt)
	}

	// Sending an invalid frame length (< 20) over RadSec closes the TLS stream per RFC 6614 §2.4.
	if _, err := conn.Write([]byte{byte(CodeStatusServer), 99, 0, 10}); err != nil {
		t.Fatalf("write malformed header: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ReadPacketStream(conn); !errors.Is(err, io.EOF) {
		t.Fatalf("expected RadSec TLS connection EOF after invalid frame length, got %v", err)
	}

	// Unsigned Status-Server on RadSec also closes the stream per RFC 5997 §4.1 & RFC 6614 §2.4.
	conn2, err := srv.Dial(t.Context())
	if err != nil {
		t.Fatalf("srv.Dial (TLS): %v", err)
	}
	defer conn2.Close()
	unsignedSt, err := (Packet{
		Code:       CodeStatusServer,
		Identifier: 44,
	}).SignRequest(DefaultRadSecSecret, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn2.Write(unsignedSt); err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := ReadPacketStream(conn2); !errors.Is(err, io.EOF) {
		t.Fatalf("expected RadSec TLS connection EOF after unsigned Status-Server, got %v", err)
	}

	// 2. Plaintext TCP server (NewTCPServer & NewTestTCPServer) + TCP half-close (CloseWrite)
	// and client disconnect without triggering t.Errorf.
	tcpSrv := NewTestTCPServer(t, "tcp-secret")
	if tcpSrv.Certificate() != nil || tcpSrv.ClientTLSConfig() != nil {
		t.Fatal("plaintext TCP server must return nil Certificate and ClientTLSConfig")
	}
	stAuth := [16]byte{5, 5, 5, 5}
	stWire := stWireForSecret(t, "tcp-secret", 77, stAuth)

	tcpSrv.SetOnPacket(func(ex *Exchange) {
		if ex.Request.Identifier == 77 {
			ex.Delay = 25 * time.Millisecond
		}
		if ex.Request.Identifier == 78 {
			ex.Delay = 30 * time.Millisecond
		}
	})

	// Half-close: client sends request and immediately calls CloseWrite(); server must finish reply.
	halfConn, err := tcpSrv.Dial(t.Context())
	if err != nil {
		t.Fatalf("tcpSrv.Dial: %v", err)
	}
	defer halfConn.Close()
	if _, err := halfConn.Write(stWire); err != nil {
		t.Fatal(err)
	}
	if cw, ok := halfConn.(interface{ CloseWrite() error }); !ok {
		t.Fatal("TCP conn does not support CloseWrite")
	} else if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	stReplyRaw, err := ReadPacketStream(halfConn)
	if err != nil {
		t.Fatalf("ReadPacketStream after CloseWrite failed: %v", err)
	}
	stReply := verifySignedResponse(t, stReplyRaw, stAuth, "tcp-secret", true)
	if stReply.Code != CodeAccessAccept || stReply.Identifier != 77 {
		t.Fatalf("TCP half-close Status-Server reply = (%v, id=%d)", stReply.Code, stReply.Identifier)
	}

	// Abrupt client close before reply write must NOT trigger t.Errorf on NewTestTCPServer.
	abruptConn, err := tcpSrv.Dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := abruptConn.Write(stWireForSecret(t, "tcp-secret", 78, stAuth)); err != nil {
		t.Fatal(err)
	}
	if tc, ok := abruptConn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = abruptConn.Close()
	time.Sleep(50 * time.Millisecond)

	// 3. Contradictory Conn != nil && TLS != nil && Listener == nil must panic on Start().
	func() {
		udpOnly, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer udpOnly.Close()
		defer func() {
			if recover() == nil {
				t.Fatal("expected Start() to panic when Conn != nil && TLS != nil && Listener == nil")
			}
		}()
		bad := NewUnstartedServer()
		bad.Conn = udpOnly
		bad.TLS = &tls.Config{}
		bad.Start()
	}()

	// 4. Standalone NewTLSServer + empty-Secret TLS fallback to "radsec".
	standaloneTLS := NewTLSServer()
	standaloneTLS.Close()

	emptySecretTLS := NewUnstartedServer()
	emptySecretTLS.TLS = &tls.Config{}
	emptySecretTLS.Start()
	if emptySecretTLS.Secret != DefaultRadSecSecret {
		emptySecretTLS.Close()
		t.Fatalf("empty Secret with TLS = %q, want %q", emptySecretTLS.Secret, DefaultRadSecSecret)
	}
	emptySecretTLS.Close()

	// 5. Dual UDP + RadSec TLS on the same Server instance using dual.DialTLS & dual.Dial!
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpConn.Close()
		t.Fatal(err)
	}
	dual := NewUnstartedServer()
	dual.Secret = DefaultRadSecSecret
	dual.t = t
	dual.Conn = udpConn
	dual.Listener = tcpLn
	dual.TLS = &tls.Config{}
	dual.Start()
	defer dual.Close()

	udpReply := exchangeUDP(t, dual.Addr, stWireForSecret(t, DefaultRadSecSecret, 88, stAuth))
	if got := verifySignedResponse(t, udpReply, stAuth, DefaultRadSecSecret, true); got.Code != CodeAccessAccept {
		t.Fatalf("dual UDP Status-Server = %v", got.Code)
	}

	dualTLS, err := dual.DialTLS(t.Context())
	if err != nil {
		t.Fatalf("dual.DialTLS failed in dual UDP+TLS mode: %v", err)
	}
	defer dualTLS.Close()
	if _, err := dualTLS.Write(stWireForSecret(t, DefaultRadSecSecret, 89, stAuth)); err != nil {
		t.Fatal(err)
	}
	dualTLSReply, err := ReadPacketStream(dualTLS)
	if err != nil {
		t.Fatal(err)
	}
	if got := verifySignedResponse(t, dualTLSReply, stAuth, DefaultRadSecSecret, true); got.Code != CodeAccessAccept {
		t.Fatalf("dual TLS Status-Server = %v", got.Code)
	}

	// Dual UDP + plaintext TCP mode: dualTCP.Dial must dial the TCP Listener port, not UDP Addr.
	udpConn2, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpLn2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = udpConn2.Close()
		t.Fatal(err)
	}
	dualTCP := NewUnstartedServer()
	dualTCP.Secret = "dual-tcp-secret"
	dualTCP.t = t
	dualTCP.Conn = udpConn2
	dualTCP.Listener = tcpLn2
	dualTCP.Start()
	defer dualTCP.Close()

	dConn, err := dualTCP.Dial(t.Context())
	if err != nil {
		t.Fatalf("dualTCP.Dial: %v", err)
	}
	defer dConn.Close()
	if _, err := dConn.Write(stWireForSecret(t, "dual-tcp-secret", 90, stAuth)); err != nil {
		t.Fatal(err)
	}
	dReply, err := ReadPacketStream(dConn)
	if err != nil {
		t.Fatal(err)
	}
	if got := verifySignedResponse(t, dReply, stAuth, "dual-tcp-secret", true); got.Code != CodeAccessAccept {
		t.Fatalf("dual TCP Status-Server = %v", got.Code)
	}

	// 6. ReadPacketStream partial header / invalid length return nil slice cleanly.
	if b, err := ReadPacketStream(bytes.NewReader(nil)); b != nil || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadPacketStream(empty) = (%v, %v), want (nil, io.EOF)", b, err)
	}
	if b, err := ReadPacketStream(bytes.NewReader([]byte{1, 2})); b != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadPacketStream(2B) = (%v, %v), want (nil, io.ErrUnexpectedEOF)", b, err)
	}
	if b, err := ReadPacketStream(bytes.NewReader([]byte{1, 2, 0, 10})); b != nil || !errors.Is(err, ErrInvalidLength) {
		t.Fatalf("ReadPacketStream(len=10) = (%v, %v), want (nil, ErrInvalidLength)", b, err)
	}
	if b, err := ReadPacketStream(bytes.NewReader([]byte{1, 2, 0, 20})); b != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadPacketStream(4B of 20B) = (%v, %v), want (nil, io.ErrUnexpectedEOF)", b, err)
	}
}

type shortWriteConn struct {
	net.Conn
}

func (c *shortWriteConn) Write(p []byte) (int, error) {
	if len(p) > 3 {
		p = p[:3]
	}
	return c.Conn.Write(p)
}

func TestChanWriterShortWriteLoopAndWriteErrorTeardown(t *testing.T) {
	t.Parallel()

	c1, c2 := net.Pipe()
	defer c2.Close()

	canceled := false
	w := newChanWriter(&shortWriteConn{Conn: c1}, func() { canceled = true })

	pkt, err := (Packet{
		Code:       CodeAccessAccept,
		Identifier: 9,
		Attributes: []Attribute{StringAttr(AttrReplyMessage, "chunked-stream-write")},
	}).SignResponse([16]byte{1, 2, 3, 4}, "sec", true)
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- w.writePacket(t.Context(), pkt)
	}()

	got, err := ReadPacketStream(c2)
	if err != nil {
		t.Fatalf("ReadPacketStream over shortWriteConn: %v", err)
	}
	if !bytes.Equal(got, pkt) {
		t.Fatalf("shortWriteConn payload mismatch")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("writePacket err: %v", err)
	}
	if canceled {
		t.Fatal("cancel must not be called on successful multi-chunk write")
	}

	// Closing reader causes next writePacket to fail, invoking cancel() and closing conn.
	_ = c2.Close()
	if err := w.writePacket(t.Context(), pkt); err == nil {
		t.Fatal("expected writePacket error after peer close")
	}
	if !canceled {
		t.Fatal("expected writePacket failure to invoke connection cancelFunc")
	}
}

func stWireForSecret(t *testing.T, secret string, id uint8, auth [16]byte) []byte {
	t.Helper()
	w, err := (Packet{
		Code:          CodeStatusServer,
		Identifier:    id,
		Authenticator: auth,
	}).SignRequest(secret, true)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestDialAndDialTLSUnstartedAndClosedLifecycle(t *testing.T) {
	t.Parallel()

	// 1. Unstarted UDP, TCP, and RadSec TLS servers return "not started" error.
	uUnstarted := NewUnstartedServer()
	uUnstarted.Secret = "sec"
	if _, err := uUnstarted.Dial(t.Context()); err == nil || err.Error() != "radiustest: Server is not started" {
		t.Fatalf("unstarted UDP Dial err = %v, want not started", err)
	}
	if _, err := uUnstarted.DialTLS(t.Context()); err == nil || err.Error() != "radiustest: Server is not started" {
		t.Fatalf("unstarted UDP DialTLS err = %v, want not started", err)
	}

	tlsUnstarted := NewUnstartedServer()
	tlsUnstarted.TLS = &tls.Config{}
	if _, err := tlsUnstarted.Dial(t.Context()); err == nil || err.Error() != "radiustest: Server is not started" {
		t.Fatalf("unstarted TLS Dial err = %v, want not started", err)
	}
	if _, err := tlsUnstarted.DialTLS(t.Context()); err == nil || err.Error() != "radiustest: Server is not started" {
		t.Fatalf("unstarted TLS DialTLS err = %v, want not started", err)
	}

	// 2. Closed UDP server returns net.ErrClosed instead of opening an unconnected UDP socket.
	uStarted := NewServer("sec")
	uStarted.Close()
	if conn, err := uStarted.Dial(t.Context()); !errors.Is(err, net.ErrClosed) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("closed UDP Dial err = %v, want net.ErrClosed", err)
	}
	if _, err := uStarted.DialTLS(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed UDP DialTLS err = %v, want net.ErrClosed", err)
	}

	// 3. Closed RadSec TLS server returns net.ErrClosed from both Dial and DialTLS.
	tlsStarted := NewTLSServer()
	tlsStarted.Close()
	if _, err := tlsStarted.Dial(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed TLS Dial err = %v, want net.ErrClosed", err)
	}
	if _, err := tlsStarted.DialTLS(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed TLS DialTLS err = %v, want net.ErrClosed", err)
	}
}
