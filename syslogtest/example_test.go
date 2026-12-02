package syslogtest_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/amikai/testkit/syslogtest"
)

func ExampleNewUDPServer() {
	srv := syslogtest.NewUDPServer()
	defer srv.Close()

	conn, err := net.Dial("udp", srv.Addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	wire := `<34>1 2026-12-02T19:40:00Z host authd 42 LOGIN [auth@32473 user="alice"] ok`
	if _, err := conn.Write([]byte(wire)); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msg, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
		return m.MsgID == "LOGIN"
	})
	if err != nil {
		panic(err)
	}
	user, _ := msg.SDParam("auth@32473", "user")
	fmt.Println(msg.Facility, msg.Severity, msg.AppName, user, msg.Msg)
	// Output:
	// auth crit authd alice ok
}

func ExampleNewTLSServer() {
	srv := syslogtest.NewTLSServer()
	defer srv.Close()

	conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	payload := `<14>1 2026-12-02T19:40:00Z host app - TLS1 - hello`
	if _, err := fmt.Fprintf(conn, "%d %s", len(payload), payload); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		panic(err)
	}
	fmt.Println(msgs[0].Framing, msgs[0].Msg)
	// Output:
	// octet-counting hello
}
