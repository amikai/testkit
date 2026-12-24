package ntptest_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/amikai/testkit/ntptest"
)

func Example() {
	srv := ntptest.NewUnstartedServer(nil)
	srv.Start()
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
	srv := ntptest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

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

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	req, err := (ntptest.Packet{
		Version:      4,
		Mode:         ntptest.ModeClient,
		TransmitTime: 0x1234,
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	buf := make([]byte, ntptest.HeaderSize)

	// Seq 1: dropped (times out).
	if _, err := conn.Write(req); err != nil {
		panic(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		panic(err)
	}
	_, err = conn.Read(buf)
	fmt.Println("seq1 timeout:", errors.Is(err, os.ErrDeadlineExceeded))

	// Seq 2: Kiss-o'-Death RATE.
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
	p2, err := ntptest.ParsePacket(buf[:n])
	if err != nil {
		panic(err)
	}
	fmt.Println("seq2 kiss:", p2.Stratum, p2.ReferenceID)

	// Seq 3: normal reply with Stratum 2.
	if _, err := conn.Write(req); err != nil {
		panic(err)
	}
	n, err = conn.Read(buf)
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

func ExampleServer_WaitForRequest() {
	srv := ntptest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

	conn, err := net.DialTimeout("udp", srv.Addr, time.Second)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	wire, err := (ntptest.Packet{
		Version:      4,
		Mode:         ntptest.ModeClient,
		Poll:         6,
		TransmitTime: 0x1234,
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(wire); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := srv.WaitForRequest(ctx, func(r ntptest.RecordedRequest) bool {
		return r.Packet.Poll == 6
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(got.Seq, got.Packet.Version, got.Response.Mode)
	// Output:
	// 1 4 4
}
