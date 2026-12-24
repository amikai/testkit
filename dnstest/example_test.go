package dnstest_test

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/wiretest"
)

func Example() {
	srv := dnstest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

	srv.AddRecord(dnstest.RecordA("api.example.com", "192.0.2.10", 60))
	srv.AddRecord(dnstest.RecordTXT("api.example.com", 60, "v=1; region=tw-north"))
	srv.SetUDPSizeLimit(32)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addrs, err := srv.Resolver().LookupHost(ctx, "api.example.com.")
	if err != nil {
		panic(err)
	}
	txts, err := srv.Resolver().LookupTXT(ctx, "api.example.com.")
	if err != nil {
		panic(err)
	}
	tcpQuery, err := srv.WaitForQuery(ctx, func(q dnstest.RecordedQuery) bool {
		return q.Network == "tcp"
	})
	if err != nil {
		panic(err)
	}

	fmt.Println("addrs:", addrs)
	fmt.Println("txt:", txts)
	fmt.Println("tcp fallback:", tcpQuery.Network, !tcpQuery.Truncated)
	// Output:
	// addrs: [192.0.2.10]
	// txt: [v=1; region=tw-north]
	// tcp fallback: tcp true
}

func ExampleServer_SetOnQuery() {
	srv := dnstest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

	srv.AddRecord(dnstest.RecordTXT("dynamic.example.com", 60, "static"))
	srv.SetOnQuery(func(ex *dnstest.Exchange) {
		if ex.Question.Name == "dynamic.example.com." && ex.Question.Type == dnstest.TypeTXT {
			ex.Response.Answers = []dnstest.Record{
				dnstest.RecordTXT("dynamic.example.com", 60, "from-hook"),
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	txts, err := srv.Resolver().LookupTXT(ctx, "dynamic.example.com.")
	if err != nil {
		panic(err)
	}
	queries := srv.Queries()

	fmt.Println("txt:", txts)
	fmt.Println("queries:", len(queries), queries[0].ResponseRCode == dnstest.RCodeNoError)
	// Output:
	// txt: [from-hook]
	// queries: 1 true
}

func ExampleServer_Resolver_wiretestNet() {
	vnet := wiretest.NewNet(42)
	defer vnet.Close()

	dns := dnstest.NewUnstartedServer(nil)
	dns.PacketConn = vnet.MustListenPacket("udp", "127.0.0.1:5300")
	dns.Listener = vnet.MustListen("tcp", "127.0.0.1:5300")
	dns.AddRecord(dnstest.RecordA("svc.internal.test", "10.0.0.10", 60))
	dns.Start()
	defer dns.Close()

	vnet.SetResolver(dns.Resolver())

	ln := vnet.MustListen("tcp", "10.0.0.10:8080")
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "virtual-ok")
	}()

	conn, err := vnet.Dial("tcp", "svc.internal.test.:8080")
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	body, err := io.ReadAll(conn)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(body))
	// Output:
	// virtual-ok
}
