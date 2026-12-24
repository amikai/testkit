package radiustest_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/amikai/testkit/radiustest"
)

func Example() {
	const secret = "testing123"
	srv := radiustest.NewUnstartedServer(nil)
	srv.Secret = secret
	srv.Start()
	defer srv.Close()

	srv.SetUser("alice", "s3cr3t",
		radiustest.StringAttr(radiustest.AttrFilterID, "admins"),
		radiustest.StringAttr(radiustest.AttrReplyMessage, "welcome"),
	)

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}

	reqAuth := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	encPass, err := radiustest.EncryptUserPassword("s3cr3t", reqAuth, secret)
	if err != nil {
		panic(err)
	}
	req, err := (radiustest.Packet{
		Code:          radiustest.CodeAccessRequest,
		Identifier:    1,
		Authenticator: reqAuth,
		Attributes: []radiustest.Attribute{
			radiustest.StringAttr(radiustest.AttrUserName, "alice"),
			{Type: radiustest.AttrUserPassword, Value: encPass},
		},
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(req); err != nil {
		panic(err)
	}

	buf := make([]byte, radiustest.MaxPacketLength)
	n, err := conn.Read(buf)
	if err != nil {
		panic(err)
	}
	resp, err := radiustest.ParsePacket(buf[:n])
	if err != nil {
		panic(err)
	}
	filter, _ := resp.GetString(radiustest.AttrFilterID)
	msg, _ := resp.GetString(radiustest.AttrReplyMessage)
	fmt.Println(resp.Code, filter, msg)
	// Output:
	// Access-Accept admins welcome
}

func ExampleServer_SetOnPacket() {
	const secret = "testing123"
	srv := radiustest.NewUnstartedServer(nil)
	srv.Secret = secret
	srv.Start()
	defer srv.Close()

	srv.SetOnPacket(func(ex *radiustest.Exchange) {
		switch ex.Seq {
		case 1:
			ex.Drop()
		case 2:
			ex.Challenge([]byte("otp-1"), radiustest.StringAttr(radiustest.AttrReplyMessage, "enter code"))
		default:
			ex.Accept(radiustest.StringAttr(radiustest.AttrReplyMessage, "ok"))
		}
	})

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	reqAuth := [16]byte{9, 8, 7, 6}
	encPass, err := radiustest.EncryptUserPassword("pw", reqAuth, secret)
	if err != nil {
		panic(err)
	}
	req, err := (radiustest.Packet{
		Code:          radiustest.CodeAccessRequest,
		Identifier:    2,
		Authenticator: reqAuth,
		Attributes: []radiustest.Attribute{
			radiustest.StringAttr(radiustest.AttrUserName, "alice"),
			{Type: radiustest.AttrUserPassword, Value: encPass},
		},
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	buf := make([]byte, radiustest.MaxPacketLength)

	// Seq 1: dropped (times out).
	if _, err := conn.Write(req); err != nil {
		panic(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		panic(err)
	}
	_, err = conn.Read(buf)
	fmt.Println("seq1 timeout:", errors.Is(err, os.ErrDeadlineExceeded))

	// Seq 2: Access-Challenge.
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}
	if _, err := conn.Write(req); err != nil {
		panic(err)
	}
	n, err := conn.Read(buf)
	if err != nil {
		panic(err)
	}
	p2, err := radiustest.ParsePacket(buf[:n])
	if err != nil {
		panic(err)
	}
	state, _ := p2.GetString(radiustest.AttrState)
	fmt.Println("seq2:", p2.Code, state)

	// Seq 3: Access-Accept.
	if _, err := conn.Write(req); err != nil {
		panic(err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		panic(err)
	}
	p3, err := radiustest.ParsePacket(buf[:n])
	if err != nil {
		panic(err)
	}
	fmt.Println("seq3:", p3.Code)
	// Output:
	// seq1 timeout: true
	// seq2: Access-Challenge otp-1
	// seq3: Access-Accept
}

func ExampleServer_WaitForRequest() {
	const secret = "testing123"
	srv := radiustest.NewUnstartedServer(nil)
	srv.Secret = secret
	srv.Start()
	defer srv.Close()

	srv.SetUser("alice", "s3cr3t")

	conn, err := srv.Dial(context.Background())
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	reqAuth := [16]byte{1, 2, 3, 4}
	encPass, err := radiustest.EncryptUserPassword("s3cr3t", reqAuth, secret)
	if err != nil {
		panic(err)
	}
	wire, err := (radiustest.Packet{
		Code:          radiustest.CodeAccessRequest,
		Identifier:    7,
		Authenticator: reqAuth,
		Attributes: []radiustest.Attribute{
			radiustest.StringAttr(radiustest.AttrUserName, "alice"),
			{Type: radiustest.AttrUserPassword, Value: encPass},
		},
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(wire); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := srv.WaitForRequest(ctx, func(r radiustest.RecordedRequest) bool {
		return r.UserName == "alice"
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(got.Network, got.Authenticated, got.ResponseCode)
	// Output:
	// udp true Access-Accept
}
