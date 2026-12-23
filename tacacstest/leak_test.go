package tacacstest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestAbruptDisconnectAndCloseInterruptsDelayedPacketsNoLeak(t *testing.T) {
	base := leaktest.Snapshot()

	// 1. Abrupt TLS 1.3 handshake failures (immediate close, plaintext garbage,
	// and TLS 1.2 ClientHello rejected by RFC 9887 server) leak zero goroutines.
	tlsLn := wiretest.NewPipeListener()
	tlsSrv := NewUnstartedServer()
	tlsSrv.t = t
	tlsSrv.Listener = tlsLn
	tlsSrv.TLS = &tls.Config{}
	tlsSrv.AllowUnencrypted = true
	tlsSrv.Start()

	for i := range 4 {
		rawConn, err := tlsLn.DialContext(t.Context(), "tcp", tlsSrv.Addr)
		if err != nil {
			t.Fatalf("tlsLn.DialContext %d: %v", i, err)
		}
		switch i {
		case 1:
			_, _ = rawConn.Write([]byte("not-a-tls-client-hello"))
			_ = rawConn.Close()
		case 2:
			tls12Cli := tls.Client(rawConn, &tls.Config{
				RootCAs:    tlsSrv.CertPool(),
				ServerName: "localhost",
				MaxVersion: tls.VersionTLS12,
			})
			_ = tls12Cli.Handshake()
			_ = tls12Cli.Close()
		default:
			_ = rawConn.Close()
		}
	}
	tlsSrv.Close()

	// 2. Plain TCP server with truncated headers, mid-body disconnects, TCP RST
	// mid-ASCII-session, blocked WaitForRequest callers, and 1-hour delayed replies
	// interrupted by Close().
	tcpLn := wiretest.NewPipeListener()
	srv := NewUnstartedServer()
	srv.t = t
	srv.Listener = tcpLn
	srv.Secret = "leak-secret"
	srv.SetUser("alice", "pw")
	srv.SetDelay(30 * time.Minute)

	entered := make(chan struct{}, 6)
	srv.SetOnRequest(func(ex *Exchange) {
		if ex.Header.SessionID >= 500 {
			ex.Delay = 30 * time.Minute
			entered <- struct{}{}
		}
	})
	srv.Start()

	ver := VersionByte(MajorVersion, MinorVersionDefault)
	claimedHdr := Header{Version: ver, Type: TypeAuthentication, SeqNo: 1, SessionID: 1, Length: 40}
	for i, payload := range [][]byte{
		nil,
		{0xc0, 0x01, 0x01},
		claimedHdr.Encode()[:11],
		append(claimedHdr.Encode(), []byte("short-body")...),
	} {
		c, err := tcpLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("partial dial %d: %v", i, err)
		}
		if len(payload) > 0 {
			_, _ = c.Write(payload)
		}
		if i == 3 {
			if rc, ok := c.(interface{ Reset() error }); ok {
				_ = rc.Reset()
				continue
			}
		}
		_ = c.Close()
	}

	papBody, err := (AuthenStart{
		Action:  AuthenActionLogin,
		Type:    AuthenTypePAP,
		Service: AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("pw"),
	}).Encode()
	if err != nil {
		t.Fatal(err)
	}

	var openConns []io.Closer
	for i := range 6 {
		c, err := tcpLn.DialContext(t.Context(), "tcp", srv.Addr)
		if err != nil {
			t.Fatalf("delayed dial %d: %v", i, err)
		}
		w, err := EncodePacket(Header{
			Version:   VersionByte(MajorVersion, MinorVersionOne),
			Type:      TypeAuthentication,
			SeqNo:     1,
			SessionID: uint32(500 + i),
		}, srv.Secret, papBody)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(w); err != nil {
			t.Fatalf("delayed Write %d: %v", i, err)
		}
		openConns = append(openConns, c)
	}

	for range 6 {
		<-entered
	}

	var waiterWG sync.WaitGroup
	waiterReady := make(chan struct{}, 2)
	for range 2 {
		waiterWG.Add(1)
		go func() {
			defer waiterWG.Done()
			waiterReady <- struct{}{}
			_, werr := srv.WaitForRequest(context.Background(), func(RecordedRequest) bool { return false })
			if werr == nil {
				t.Errorf("WaitForRequest unexpectedly succeeded on Close")
			}
		}()
	}
	for range 2 {
		<-waiterReady
	}

	srv.Close()
	waiterWG.Wait()
	for _, c := range openConns {
		_ = c.Close()
	}

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}

func TestTACACSAllocationBombsBounded(t *testing.T) {
	const runs = 50

	t.Run("frame_header_oversized_length_eof", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			length  uint32
			maxBody uint32
		}{
			{name: "length_65535_default_cap", length: 65535, maxBody: MaxBodyLength},
			{name: "length_1MiB_raised_cap", length: 1 << 20, maxBody: 1 << 20},
		} {
			hdr := Header{
				Version:   VersionByte(MajorVersion, MinorVersionDefault),
				Type:      TypeAuthentication,
				SeqNo:     1,
				SessionID: 0x11223344,
				Length:    tc.length,
			}
			wire := hdr.Encode()
			if _, _, _, err := ReadPacketFrame(bytes.NewReader(wire), tc.maxBody); !errors.Is(err, ErrTruncatedPacket) {
				t.Fatalf("%s: ReadPacketFrame err = %v, want ErrTruncatedPacket", tc.name, err)
			}

			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range runs {
				if _, _, _, err := ReadPacketFrame(bytes.NewReader(wire), tc.maxBody); err == nil {
					t.Fatalf("%s: ReadPacketFrame unexpectedly succeeded", tc.name)
				}
			}
			runtime.ReadMemStats(&after)

			bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
			if bytesPerOp > 8192 {
				t.Fatalf("%s: ReadPacketFrame allocated %d bytes/op, want <= 8192", tc.name, bytesPerOp)
			}
		}
	})

	t.Run("body_decoder_count_and_length_bombs", func(t *testing.T) {
		// AuthorRequest claiming 255 arguments with no argument length bytes.
		authorReqBomb := []byte{0x06, 15, 1, 1, 5, 5, 5, 255, 1, 2}
		// AuthorResponse claiming 255 arguments and 65535-byte ServerMsg/Data.
		authorRespBomb := []byte{0x01, 255, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2}
		// AcctRequest claiming 255 arguments with truncated arg-length table.
		acctReqBomb := []byte{0x02, 0x06, 15, 1, 1, 5, 5, 5, 255, 1}
		// AuthenReply claiming 65535-byte ServerMsg and 65535-byte Data.
		authenReplyBomb := make([]byte, 8)
		authenReplyBomb[0] = uint8(AuthenStatusPass)
		binary.BigEndian.PutUint16(authenReplyBomb[2:4], 0xFFFF)
		binary.BigEndian.PutUint16(authenReplyBomb[4:6], 0xFFFF)

		cases := []struct {
			name string
			fn   func() error
		}{
			{
				name: "author_req_255_args",
				fn: func() error {
					_, err := DecodeAuthorRequest(authorReqBomb)
					return err
				},
			},
			{
				name: "author_resp_65535_fields",
				fn: func() error {
					_, err := DecodeAuthorResponse(authorRespBomb)
					return err
				},
			},
			{
				name: "acct_req_255_args",
				fn: func() error {
					_, err := DecodeAcctRequest(acctReqBomb)
					return err
				},
			},
			{
				name: "authen_reply_65535_fields",
				fn: func() error {
					_, err := DecodeAuthenReply(authenReplyBomb)
					return err
				},
			},
		}

		for _, tc := range cases {
			if err := tc.fn(); err == nil {
				t.Fatalf("%s: unexpectedly succeeded", tc.name)
			}
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range runs {
				_ = tc.fn()
			}
			runtime.ReadMemStats(&after)
			bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / runs
			if bytesPerOp > 1024 {
				t.Fatalf("%s: allocated %d bytes/op, want <= 1024", tc.name, bytesPerOp)
			}
		}
	})
}
