package syslogtest_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/amikai/testkit/syslogtest"
)

func Example() {
	srv := syslogtest.NewUnstartedServer()
	srv.Start()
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

func ExampleNewUnstartedServer_tls() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	srv := syslogtest.NewUnstartedServer()
	srv.Listener = ln
	srv.TLS = &tls.Config{}
	srv.Start()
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

func ExampleParseMessage() {
	m5424, err := syslogtest.ParseMessage([]byte(`<165>1 2026-12-02T19:40:00Z host app 123 ID47 - started`))
	if err != nil {
		panic(err)
	}
	m3164, err := syslogtest.ParseMessage([]byte(`<34>Oct 11 22:14:15 mymachine su[42]: failed login`))
	if err != nil {
		panic(err)
	}

	fmt.Println(m5424.Format, m5424.AppName, m5424.MsgID, m5424.Msg)
	fmt.Println(m3164.Format, m3164.Timestamp.Year(), m3164.AppName, m3164.ProcID, m3164.Msg)
	// Output:
	// rfc5424 app ID47 started
	// rfc3164 0 su 42 failed login
}
