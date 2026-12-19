package tacacstest_test

import (
	"fmt"
	"net"
	"time"

	"github.com/amikai/testkit/tacacstest"
)

func Example() {
	const secret = "testing123"
	srv := tacacstest.NewServer(secret)
	defer srv.Close()

	srv.SetUser("alice", "s3cr3t",
		tacacstest.WithAuthorArgs("service=shell"),
		tacacstest.WithPrivLevel(15),
	)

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
	}).Encode()
	if err != nil {
		panic(err)
	}
	hdr := tacacstest.Header{
		Version:   tacacstest.VersionByte(tacacstest.MajorVersion, tacacstest.MinorVersionOne),
		Type:      tacacstest.TypeAuthentication,
		SeqNo:     1,
		SessionID: 1,
	}
	wire, err := tacacstest.EncodePacket(hdr, secret, body)
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(wire); err != nil {
		panic(err)
	}

	rHdr, _, obfBody, err := tacacstest.ReadPacketFrame(conn, tacacstest.MaxBodyLength)
	if err != nil {
		panic(err)
	}
	rep, err := tacacstest.DecodeAuthenReply(tacacstest.CryptBody(rHdr, secret, obfBody))
	if err != nil {
		panic(err)
	}
	fmt.Println(rep.Status == tacacstest.AuthenStatusPass)
	// Output:
	// true
}
