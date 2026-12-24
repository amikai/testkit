package wiretest_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/amikai/testkit/ntptest"
	"github.com/amikai/testkit/syslogtest"
	"github.com/amikai/testkit/wiretest"
)

func Example() {
	ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
		MaxSegment: 8,
	})
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "hello from wiretest")
	}()

	cli, err := ln.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		panic(err)
	}
	defer cli.Close()

	body, err := io.ReadAll(cli)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(body))
	// Output:
	// hello from wiretest
}

func ExampleWrapPacketConn_syslogClient() {
	srvConn, cliConn := wiretest.NewPacketPair(5140, 5141)
	defer cliConn.Close()

	srv := syslogtest.NewUnstartedServer(nil)
	srv.PacketConn = srvConn
	srv.Start()
	defer srv.Close()

	// Drop the first syslog datagram and truncate subsequent ones mid-frame
	// so the collector receives a malformed RFC 5424 message.
	faulty := wiretest.WrapPacketConn(cliConn, wiretest.PacketFault{
		DropFirst:  1,
		TruncateAt: 55,
		Direction:  wiretest.DirOutbound,
	})

	wire := `<34>1 2026-12-02T19:40:00Z host authd 42 LOGIN [auth@32473 user="alice"] ok`
	if _, err := faulty.WriteTo([]byte(wire), srvConn.LocalAddr()); err != nil {
		panic(err)
	}
	if _, err := faulty.WriteTo([]byte(wire), srvConn.LocalAddr()); err != nil {
		panic(err)
	}

	// Clear the fault and resend a clean datagram.
	faulty.SetFault(wiretest.PacketFault{})
	if _, err := faulty.WriteTo([]byte(wire), srvConn.LocalAddr()); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 2)
	if err != nil {
		panic(err)
	}
	fmt.Println("msg1 malformed:", msgs[0].ParseErr != nil, "len:", len(msgs[0].Raw))
	fmt.Println("msg2 malformed:", msgs[1].ParseErr != nil, "msg:", msgs[1].Msg)
	// Output:
	// msg1 malformed: true len: 55
	// msg2 malformed: false msg: ok
}

func ExampleWrapPacketConn_syslogDropRate() {
	srvConn, cliConn := wiretest.NewPacketPair(5142, 5143)
	defer cliConn.Close()

	srv := syslogtest.NewUnstartedServer(nil)
	srv.PacketConn = srvConn
	srv.Start()
	defer srv.Close()

	// Drop 50% of outbound syslog datagrams reproducibly with a fixed Seed.
	faulty := wiretest.WrapPacketConn(cliConn, wiretest.PacketFault{
		DropRate:  0.5,
		Direction: wiretest.DirOutbound,
		Seed:      42,
	})

	for i := range 10 {
		wire := fmt.Sprintf("<14>1 2026-12-02T19:40:00Z host app - MSG%d - event %d", i, i)
		if _, err := faulty.WriteTo([]byte(wire), srvConn.LocalAddr()); err != nil {
			panic(err)
		}
	}

	// Clear faults and send a sentinel so we know all surviving packets arrived.
	faulty.SetFault(wiretest.PacketFault{})
	sentinel := `<14>1 2026-12-02T19:40:01Z host app - DONE - sentinel`
	if _, err := faulty.WriteTo([]byte(sentinel), srvConn.LocalAddr()); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := srv.WaitFor(ctx, func(m syslogtest.Message) bool {
		return m.MsgID == "DONE"
	}); err != nil {
		panic(err)
	}
	fmt.Println("delivered before sentinel:", srv.Count()-1)
	// Output:
	// delivered before sentinel: 7
}

func ExampleWrapPacketConn_ntpTruncatedReply() {
	srvConn, cliConn := wiretest.NewPacketPair(12301, 12302)
	defer cliConn.Close()

	// Truncate outbound NTP server replies to 24 bytes (shorter than the 48-byte header).
	srv := ntptest.NewUnstartedServer(nil)
	srv.Conn = wiretest.WrapPacketConn(srvConn, wiretest.PacketFault{
		TruncateAt: 24,
		Direction:  wiretest.DirOutbound,
	})
	srv.Start()
	defer srv.Close()

	req, err := (ntptest.Packet{
		Version:      4,
		Mode:         ntptest.ModeClient,
		TransmitTime: 0x1234,
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	if _, err := cliConn.Write(req); err != nil {
		panic(err)
	}

	buf := make([]byte, ntptest.HeaderSize)
	n, err := cliConn.Read(buf)
	if err != nil {
		panic(err)
	}
	_, err = ntptest.ParsePacket(buf[:n])
	fmt.Println("bytes:", n, "too short:", errors.Is(err, ntptest.ErrPacketTooShort))
	// Output:
	// bytes: 24 too short: true
}

func ExampleWrapListener_httpTruncatedBody() {
	// Cut off server-to-client writes mid-response so the HTTP client receives
	// headers with Content-Length: 1024 followed by an unexpected EOF.
	ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
		DisconnectAfterBytes: 256,
		Direction:            wiretest.DirOutbound,
	})
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1024")
			_, _ = io.WriteString(w, strings.Repeat("a", 1024))
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: ln.DialContext,
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get("http://pipe/download")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	fmt.Println("status:", resp.StatusCode, "partial:", len(body) > 0 && len(body) < 1024, "unexpected EOF:", errors.Is(err, io.ErrUnexpectedEOF))
	// Output:
	// status: 200 partial: true unexpected EOF: true
}

func ExampleWrapListener_httpResetOnDisconnect() {
	// Abort the connection with a simulated TCP RST (ECONNRESET) while the
	// server is writing the response headers.
	ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
		DisconnectAfterBytes: 16,
		ResetOnDisconnect:    true,
		Direction:            wiretest.DirOutbound,
	})
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1024")
			_, _ = io.WriteString(w, strings.Repeat("b", 1024))
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: ln.DialContext,
		},
	}
	defer client.CloseIdleConnections()

	_, err := client.Get("http://pipe/download")
	fmt.Println("conn reset:", errors.Is(err, syscall.ECONNRESET))
	// Output:
	// conn reset: true
}

func ExampleWrapListener_httpSegmented() {
	// Split every read and write into 7-byte segments across HTTP headers and body.
	ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
		MaxSegment: 7,
	})
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "segmented response payload")
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: ln.DialContext,
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get("http://pipe/health")
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		panic(err)
	}
	fmt.Println(resp.StatusCode, string(body))
	// Output:
	// 200 segmented response payload
}

func ExampleWrapListener_httpTimeout() {
	// Delay server responses long enough to trigger the HTTP client's timeout;
	// FaultConn wakes immediately when the client closes the timed-out conn.
	ln := wiretest.WrapListener(wiretest.NewPipeListener(), wiretest.StreamFault{
		Delay:     5 * time.Second,
		Direction: wiretest.DirOutbound,
	})
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "too late")
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	client := &http.Client{
		Timeout: 20 * time.Millisecond,
		Transport: &http.Transport{
			DialContext: ln.DialContext,
		},
	}
	defer client.CloseIdleConnections()

	_, err := client.Get("http://pipe/slow")
	var netErr net.Error
	fmt.Println("timeout:", errors.As(err, &netErr) && netErr.Timeout())
	// Output:
	// timeout: true
}

func ExampleWrapConn_syslogTCPDisconnect() {
	ln := wiretest.NewPipeListener()
	srv := syslogtest.NewUnstartedServer(nil)
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rawConn, err := ln.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		panic(err)
	}

	payload := `<14>1 2026-12-02T19:40:00Z host app - ID1 - first`
	frame1 := fmt.Sprintf("%d %s", len(payload), payload)
	payload2 := `<14>1 2026-12-02T19:40:01Z host app - ID2 - second`
	frame2 := fmt.Sprintf("%d %s", len(payload2), payload2)

	// Deliver frame1 in 16-byte TCP segments, then disconnect halfway through frame2.
	conn := wiretest.WrapConn(rawConn, wiretest.StreamFault{
		MaxSegment:           16,
		DisconnectAfterBytes: int64(len(frame1) + 20),
		Direction:            wiretest.DirOutbound,
	})
	defer conn.Close()

	if _, err := io.WriteString(conn, frame1); err != nil {
		panic(err)
	}
	_, writeErr := io.WriteString(conn, frame2)

	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		panic(err)
	}
	fmt.Println("frame1:", msgs[0].MsgID, msgs[0].Msg)
	fmt.Println("frame2 disconnected:", errors.Is(writeErr, wiretest.ErrDisconnected))
	// Output:
	// frame1: ID1 first
	// frame2 disconnected: true
}

func ExamplePipeConn_Reset() {
	srv, cli := wiretest.NewPipePair()
	defer srv.Close()
	defer cli.Close()

	// Write unread data into the client's buffer, then abort with Reset.
	if _, err := srv.Write([]byte("unread-bytes")); err != nil {
		panic(err)
	}
	if err := srv.Reset(); err != nil {
		panic(err)
	}

	buf := make([]byte, 32)
	n, err := cli.Read(buf)
	fmt.Println("read bytes:", n, "conn reset:", errors.Is(err, syscall.ECONNRESET))
	// Output:
	// read bytes: 0 conn reset: true
}

func ExampleNet() {
	vnet := wiretest.NewNet(42)
	defer vnet.Close()

	ln := vnet.MustListen("tcp", "127.0.0.1:8080")
	udpSrv := vnet.MustListenPacket("udp", "127.0.0.1:8080")

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(conn, "tcp-ok")
			_ = conn.Close()
		}
	}()

	vnet.Isolate(ln.Addr(), true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	_, blockedErr := vnet.DialContext(ctx, "tcp", "127.0.0.1:8080")
	cancel()

	vnet.HealAll()

	tcpCli, err := vnet.Dial("tcp", "127.0.0.1:8080")
	if err != nil {
		panic(err)
	}
	tcpBody, err := io.ReadAll(tcpCli)
	if err != nil {
		panic(err)
	}
	_ = tcpCli.Close()

	udpCli, err := vnet.Dial("udp", "127.0.0.1:8080")
	if err != nil {
		panic(err)
	}
	defer udpCli.Close()
	if _, err := udpCli.Write([]byte("udp-ok")); err != nil {
		panic(err)
	}
	var pkt [16]byte
	n, _, err := udpSrv.ReadFrom(pkt[:])
	if err != nil {
		panic(err)
	}

	fmt.Println("blocked timeout:", errors.Is(blockedErr, context.DeadlineExceeded))
	fmt.Println("healed:", string(tcpBody), string(pkt[:n]))
	// Output:
	// blocked timeout: true
	// healed: tcp-ok udp-ok
}

func ExampleNet_grayFailureAndHoldRelease() {
	vnet := wiretest.NewNet(7)
	defer vnet.Close()

	primary := vnet.MustListenPacket("udp", "127.0.0.1:9001")
	secondary := vnet.MustListenPacket("udp", "127.0.0.2:9001")
	client := vnet.MustListenPacket("udp", "127.0.0.10:40000")

	// Degrade only the client -> primary path (100% drop), leaving secondary healthy.
	vnet.SetLinkPacketConfig(client.LocalAddr(), primary.LocalAddr(), wiretest.PacketConfig{
		DropRate: 1.0,
	})
	_, _ = client.WriteTo([]byte("req-primary"), primary.LocalAddr())
	_, _ = client.WriteTo([]byte("req-secondary"), secondary.LocalAddr())

	var buf [32]byte
	_, _, primaryOK := primary.TryReadFrom(buf[:])
	n, _, secondaryOK := secondary.TryReadFrom(buf[:])
	firstMsg := string(buf[:n])

	// Hold client -> secondary datagrams in flight, then release them as a burst.
	vnet.Hold(client.LocalAddr(), secondary.LocalAddr())
	_, _ = client.WriteTo([]byte("burst-1"), secondary.LocalAddr())
	_, _ = client.WriteTo([]byte("burst-2"), secondary.LocalAddr())
	heldBefore := vnet.HeldPackets()
	released := vnet.Release(client.LocalAddr(), secondary.LocalAddr())

	n1, _, _ := secondary.TryReadFrom(buf[:])
	m1 := string(buf[:n1])
	n2, _, _ := secondary.TryReadFrom(buf[:])
	m2 := string(buf[:n2])

	fmt.Println("primary:", primaryOK, "secondary:", secondaryOK, firstMsg)
	fmt.Println("held:", heldBefore, "released:", released, "burst:", m1, m2)
	// Output:
	// primary: false secondary: true req-secondary
	// held: 2 released: 2 burst: burst-1 burst-2
}
