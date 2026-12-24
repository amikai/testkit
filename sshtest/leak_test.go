package sshtest_test

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/internal/leaktest"
	"github.com/amikai/testkit/sshtest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}

func TestCloseEndsEveryKindOfSession(t *testing.T) {
	base := leaktest.Snapshot()
	srv := sshtest.NewUnstartedServer(t)
	srv.Start()
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		switch e.Line {
		case "slow":
			e.Delay = time.Hour
		case "hang":
			e.Drop()
		case "trickle":
			e.SendChunks(sshtest.Chunk{Data: "a"}, sshtest.Chunk{Delay: time.Hour, Data: "b"})
		}
	})

	var clients []*ssh.Client
	for _, line := range []string{"", "slow", "trickle"} {
		sh := openShell(t, dialTCP(t, srv))
		clients = append(clients, sh.conn)
		sh.send(line + "\n")
	}
	conn := dialTCP(t, srv)
	clients = append(clients, conn)
	sess, err := conn.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("hang"); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"slow", "trickle", "hang"} {
		waitForLine(t, srv, line)
	}

	start := time.Now()
	srv.Close()
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("Close took %v", d)
	}
	for _, c := range clients {
		_ = c.Close()
	}
	if leaked := leaktest.Check(base); leaked != "" {
		t.Errorf("leaked goroutines:\n%s", leaked)
	}
}
