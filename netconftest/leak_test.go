package netconftest

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/wiretest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestAbruptDisconnectNoGoroutineLeak(t *testing.T) {
	base := leaktest.Snapshot()

	ln := wiretest.NewPipeListener()
	srv := NewUnstartedServer()
	srv.t = t
	srv.Listener = ln

	delayed := make(chan struct{}, 2)
	srv.SetRPCHandler(func(r *Request) {
		if r.Operation == "get" {
			r.Delay = time.Hour
			delayed <- struct{}{}
		}
	})
	srv.Start()

	cfg := srv.ClientConfig("admin", "admin")
	dialSSH := func() *ssh.Client {
		t.Helper()
		raw, err := ln.DialContext(t.Context(), "pipe", srv.Addr)
		if err != nil {
			t.Fatalf("pipe dial: %v", err)
		}
		sc, chans, reqs, err := ssh.NewClientConn(raw, srv.Addr, cfg)
		if err != nil {
			_ = raw.Close()
			t.Fatalf("ssh client handshake: %v", err)
		}
		return ssh.NewClient(sc, chans, reqs)
	}

	readFrame10 := func(r io.Reader) string {
		t.Helper()
		var buf []byte
		var one [1]byte
		for {
			if _, err := r.Read(one[:]); err != nil {
				t.Fatalf("read base:1.0 frame: %v", err)
			}
			buf = append(buf, one[0])
			if bytes.HasSuffix(buf, []byte("]]>]]>")) {
				return string(buf[:len(buf)-6])
			}
		}
	}

	for i := range 3 {
		raw, err := ln.DialContext(t.Context(), "pipe", srv.Addr)
		if err != nil {
			t.Fatalf("pre-ssh dial %d: %v", i, err)
		}
		if i == 1 {
			_, _ = raw.Write([]byte("SSH-2.0-abrupt"))
		}
		_ = raw.Close()
	}

	for range 3 {
		cli := dialSSH()
		_ = cli.Close()
	}

	var clientWG sync.WaitGroup
	for range 2 {
		cli := dialSSH()
		ch, chReqs, err := cli.OpenChannel("session", nil)
		if err != nil {
			_ = cli.Close()
			t.Fatalf("open session channel: %v", err)
		}
		clientWG.Go(func() { ssh.DiscardRequests(chReqs) })
		_ = ch.Close()
		_ = cli.Close()
	}

	for range 2 {
		cli := dialSSH()
		ch, chReqs, err := cli.OpenChannel("session", nil)
		if err != nil {
			_ = cli.Close()
			t.Fatalf("open session channel: %v", err)
		}
		clientWG.Go(func() { ssh.DiscardRequests(chReqs) })
		ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"}))
		if err != nil || !ok {
			_ = ch.Close()
			_ = cli.Close()
			t.Fatalf("netconf subsystem = (%v, %v)", ok, err)
		}
		_ = ch.Close()
		_ = cli.Close()
	}

	var subscribedClients []*ssh.Client
	for range 2 {
		cli := dialSSH()
		ch, chReqs, err := cli.OpenChannel("session", nil)
		if err != nil {
			_ = cli.Close()
			t.Fatalf("open subscribed channel: %v", err)
		}
		clientWG.Go(func() { ssh.DiscardRequests(chReqs) })
		ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"}))
		if err != nil || !ok {
			_ = ch.Close()
			_ = cli.Close()
			t.Fatalf("netconf subsystem = (%v, %v)", ok, err)
		}
		_ = readFrame10(ch)
		helloMsg := `<hello xmlns="` + baseNS + `"><capabilities><capability>` + CapBase10 + `</capability></capabilities></hello>]]>]]>`
		if _, err := io.WriteString(ch, helloMsg); err != nil {
			t.Fatalf("write client hello: %v", err)
		}
		subMsg := `<rpc xmlns="` + baseNS + `" message-id="1"><create-subscription xmlns="` + notifNS + `"/></rpc>]]>]]>`
		if _, err := io.WriteString(ch, subMsg); err != nil {
			t.Fatalf("write create-subscription: %v", err)
		}
		_ = readFrame10(ch)
		if n := srv.Notify(`<ev xmlns="urn:example:ev"/>`); n < 1 {
			t.Fatalf("Notify delivered to %d sessions, want >= 1", n)
		}
		getMsg := `<rpc xmlns="` + baseNS + `" message-id="2"><get/></rpc>]]>]]>`
		if _, err := io.WriteString(ch, getMsg); err != nil {
			t.Fatalf("write delayed get: %v", err)
		}
		subscribedClients = append(subscribedClients, cli)
	}

	for range 2 {
		<-delayed
	}

	srv.Close()
	for _, cli := range subscribedClients {
		_ = cli.Close()
	}
	clientWG.Wait()

	if leaked := leaktest.Check(base); leaked != "" {
		t.Fatalf("leaked goroutines:\n%s", leaked)
	}
}
