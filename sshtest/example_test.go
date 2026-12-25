package sshtest_test

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/sshtest"
)

func Example() {
	srv := sshtest.NewUnstartedServer(nil)
	srv.SetModes([]sshtest.Mode{
		{Name: "exec", Prompt: "r1>", Next: map[string]string{"enable": "privileged"}},
		{Name: "privileged", Prompt: "r1#", Password: "s3cret",
			Next: map[string]string{"configure terminal": "config"}},
		{Name: "config", Prompt: "r1(config)#", Next: map[string]string{"end": "privileged"}},
	})
	srv.SetUser("admin", "admin")
	srv.SetOutput("show version", "Version 17.9")
	srv.SetOutput("hostname r2", "")
	srv.Start()
	defer srv.Close()

	client, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		panic(err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		panic(err)
	}
	defer sess.Close()

	// A real client waits for each prompt. This one types everything at once.
	sess.Stdin = strings.NewReader("show version\nenable\ns3cret\nconfigure terminal\nhostname r2\nend\n")
	stdout, err := sess.StdoutPipe()
	if err != nil {
		panic(err)
	}
	if err := sess.Shell(); err != nil {
		panic(err)
	}
	screen, err := io.ReadAll(stdout)
	if err != nil {
		panic(err)
	}
	fmt.Println(strings.NewReplacer(" \r\n", "\n", "\r\n", "\n").Replace(string(screen)))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd, err := srv.WaitForCommand(ctx, func(c sshtest.Command) bool {
		return c.Mode == "config" && c.Line == "hostname r2"
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("recorded:", cmd.User, cmd.Line)
	// Output:
	// r1>show version
	// Version 17.9
	// r1>enable
	// Password:
	// r1#configure terminal
	// r1(config)#hostname r2
	// r1(config)#end
	// r1#
	// recorded: admin hostname r2
}

func ExampleServer_SetOnCommand() {
	srv := sshtest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	srv.SetOnCommand(func(e *sshtest.Exchange) {
		switch e.Line {
		case "show clock":
			e.Output = "12:00:00 UTC"
		case "reload":
			// Cut the connection in the middle of the output.
			e.SendRaw([]byte("Reload in prog"))
			e.CloseConn = true
		}
	})

	client, err := ssh.Dial("tcp", srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		panic(err)
	}
	defer client.Close()
	for _, line := range []string{"show clock", "reload"} {
		sess, err := client.NewSession()
		if err != nil {
			panic(err)
		}
		out, err := sess.Output(line)
		if line == "show clock" {
			fmt.Printf("%s\n", out)
		} else {
			fmt.Println("reload failed:", err != nil)
		}
	}
	// Output:
	// 12:00:00 UTC
	// reload failed: true
}
