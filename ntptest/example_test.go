package ntptest_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/amikai/testkit/ntptest"
)

func ExampleServer_SetOffset() {
	srv := ntptest.NewServer()
	defer srv.Close()

	srv.SetOffset(5 * time.Second)

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}

	t1 := time.Now().UTC()
	req, err := (ntptest.Packet{
		Version:      4,
		Mode:         ntptest.ModeClient,
		TransmitTime: ntptest.TimestampFromTime(t1),
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(req); err != nil {
		panic(err)
	}

	buf := make([]byte, ntptest.HeaderSize)
	n, err := conn.Read(buf)
	if err != nil {
		panic(err)
	}
	t4 := time.Now().UTC()

	resp, err := ntptest.ParsePacket(buf[:n])
	if err != nil {
		panic(err)
	}
	t2 := resp.ReceiveTime.Time(t1)
	t3 := resp.TransmitTime.Time(t4)
	offset := (t2.Sub(t1) + t3.Sub(t4)) / 2

	fmt.Println(offset > 4*time.Second && offset < 6*time.Second)
	// Output:
	// true
}

func ExampleServer_SetOnPacket() {
	srvConn, cliConn := ntptest.NewMemoryPacketConnPair()
	defer cliConn.Close()

	srv := ntptest.NewUnstartedServer()
	srv.Conn = srvConn
	srv.SetOnPacket(func(ex *ntptest.Exchange) {
		switch ex.Seq {
		case 1:
			ex.Drop()
		case 2:
			ex.Kiss("RATE")
		default:
			ex.Response.Stratum = 2
		}
	})
	srv.Start()
	defer srv.Close()

	req, err := (ntptest.Packet{Version: 4, Mode: ntptest.ModeClient, TransmitTime: 0x1234}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	buf := make([]byte, ntptest.HeaderSize)

	// Seq 1: dropped (times out).
	if _, err := cliConn.Write(req); err != nil {
		panic(err)
	}
	if err := cliConn.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		panic(err)
	}
	_, err = cliConn.Read(buf)
	fmt.Println("seq1 timeout:", errors.Is(err, os.ErrDeadlineExceeded))

	// Seq 2: Kiss-o'-Death RATE.
	if err := cliConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		panic(err)
	}
	if _, err := cliConn.Write(req); err != nil {
		panic(err)
	}
	n, err := cliConn.Read(buf)
	if err != nil {
		panic(err)
	}
	p2, err := ntptest.ParsePacket(buf[:n])
	if err != nil {
		panic(err)
	}
	fmt.Println("seq2 kiss:", p2.Stratum, p2.ReferenceID)

	// Seq 3: normal reply with Stratum 2.
	if _, err := cliConn.Write(req); err != nil {
		panic(err)
	}
	n, err = cliConn.Read(buf)
	if err != nil {
		panic(err)
	}
	p3, err := ntptest.ParsePacket(buf[:n])
	if err != nil {
		panic(err)
	}
	fmt.Println("seq3 stratum:", p3.Stratum)
	// Output:
	// seq1 timeout: true
	// seq2 kiss: 0 RATE
	// seq3 stratum: 2
}
