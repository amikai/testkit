package tacacstest_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/amikai/testkit/tacacstest"
)

func Example() {
	const secret = "testing123"
	srv := tacacstest.NewUnstartedServer(nil)
	srv.Secret = secret
	srv.Start()
	defer srv.Close()

	srv.SetUser("alice", "s3cr3t", "service=shell", "priv-lvl=15")

	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}

	body, err := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("s3cr3t"),
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	hdr := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		SessionID: 1,
	}
	wire, err := tacacstest.MarshalPacket(hdr, secret, body)
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(wire); err != nil {
		panic(err)
	}

	rHdr, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
	if err != nil {
		panic(err)
	}
	rep, err := tacacstest.ParseAuthenReply(tacacstest.CryptBody(rHdr, secret, frame[tacacstest.HeaderLength:]))
	if err != nil {
		panic(err)
	}
	fmt.Println(rep.Status == tacacstest.AuthenStatusPass)
	// Output:
	// true
}

func ExampleServer_SetOnRequest() {
	const secret = "testing123"
	srv := tacacstest.NewUnstartedServer(nil)
	srv.Secret = secret
	srv.SetUser("alice", "s3cr3t")
	srv.SetOnRequest(func(ex *tacacstest.Exchange) {
		if ex.Seq == 1 {
			ex.Drop()
		}
	})
	srv.Start()
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", srv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}

	sendPAP := func(sessionID uint32) {
		body, err := (tacacstest.AuthenStart{
			Action:  tacacstest.AuthenActionLogin,
			Type:    tacacstest.AuthenTypePAP,
			Service: tacacstest.AuthenServiceLogin,
			User:    "alice",
			Data:    []byte("s3cr3t"),
		}).MarshalBinary()
		if err != nil {
			panic(err)
		}
		hdr := tacacstest.Header{
			Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
			Type:      tacacstest.TypeAuthentication,
			SeqNo:     1,
			SessionID: sessionID,
		}
		wire, err := tacacstest.MarshalPacket(hdr, secret, body)
		if err != nil {
			panic(err)
		}
		if _, err := conn.Write(wire); err != nil {
			panic(err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	sendPAP(1)
	dropped, err := srv.WaitForRequest(ctx, func(r tacacstest.RecordedRequest) bool {
		return r.Seq == 1
	})
	if err != nil {
		panic(err)
	}

	sendPAP(2)
	rHdr, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
	if err != nil {
		panic(err)
	}
	rep, err := tacacstest.ParseAuthenReply(tacacstest.CryptBody(rHdr, secret, frame[tacacstest.HeaderLength:]))
	if err != nil {
		panic(err)
	}
	authed, err := srv.WaitForRequest(ctx, func(r tacacstest.RecordedRequest) bool {
		return r.Seq == 2
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(dropped.Dropped, rep.Status == tacacstest.AuthenStatusPass, !authed.ReceivedAt.IsZero())
	// Output:
	// true true true
}

func ExampleNewUnstartedServer_tls() {
	srv := tacacstest.NewUnstartedServer(nil)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.SetUser("alice", "s3cr3t")
	srv.Start()
	defer srv.Close()

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}

	body, err := (tacacstest.AuthenStart{
		Action:  tacacstest.AuthenActionLogin,
		Type:    tacacstest.AuthenTypePAP,
		Service: tacacstest.AuthenServiceLogin,
		User:    "alice",
		Data:    []byte("s3cr3t"),
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	hdr := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		Flags:     tacacstest.FlagUnencrypted,
		SessionID: 1,
	}
	wire, err := tacacstest.MarshalPacket(hdr, "", body)
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(wire); err != nil {
		panic(err)
	}

	_, frame, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
	if err != nil {
		panic(err)
	}
	rep, err := tacacstest.ParseAuthenReply(frame[tacacstest.HeaderLength:])
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	req, err := srv.WaitForRequest(ctx, func(r tacacstest.RecordedRequest) bool {
		return r.User == "alice"
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(rep.Status == tacacstest.AuthenStatusPass, req.TLS != nil && req.TLS.Version == tls.VersionTLS13)
	// Output:
	// true true
}
