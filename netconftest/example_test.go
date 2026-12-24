package netconftest_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/amikai/testkit/netconftest"
)

func Example() {
	srv := netconftest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	srv.SetUser("admin", "admin")
	srv.SetConfig(netconftest.Running, `<system xmlns="urn:example:sys"><hostname>r1</hostname></system>`)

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

	stdin, err := sess.StdinPipe()
	if err != nil {
		panic(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		panic(err)
	}
	if err := sess.RequestSubsystem("netconf"); err != nil {
		panic(err)
	}

	r := bufio.NewReader(stdout)
	readFrame := func() string {
		var b strings.Builder
		for {
			chunk, err := r.ReadString('>')
			if err != nil {
				panic(err)
			}
			b.WriteString(chunk)
			if strings.HasSuffix(b.String(), "]]>]]>") {
				return strings.TrimSuffix(b.String(), "]]>]]>")
			}
		}
	}

	// Read server hello and send base:1.0 client hello.
	_ = readFrame()
	hello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>]]>` + `]]>`
	if _, err := io.WriteString(stdin, hello); err != nil {
		panic(err)
	}

	req := `<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><get-config><source><running/></source></get-config></rpc>]]>` + `]]>`
	if _, err := io.WriteString(stdin, req); err != nil {
		panic(err)
	}
	reply := readFrame()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rpc, err := srv.WaitForRPC(ctx, func(r netconftest.RPC) bool {
		return r.Operation == "get-config"
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(rpc.Operation, strings.Contains(reply, "<hostname>r1</hostname>"))
	// Output:
	// get-config true
}

func ExampleServer_SetOnRPC() {
	srv := netconftest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	srv.SetUser("admin", "admin")
	srv.SetOnRPC(func(r *netconftest.Request) {
		switch {
		case r.Operation == "edit-config" && strings.Contains(string(r.Body), "<hostname>r2</hostname>"):
			// Model the edit, since the built-in edit-config does not mutate datastore content.
			srv.SetConfig(netconftest.Running, `<system xmlns="urn:example:sys"><hostname>r2</hostname></system>`)
			r.ReplyOK()
		case r.Operation == "commit":
			r.ReplyError(netconftest.RPCError{
				Type:    netconftest.ErrorTypeApplication,
				Tag:     netconftest.ErrorTagOperationFailed,
				Message: "commit rejected by test",
			})
		}
		// Other operations fall through to the built-in behavior.
	})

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

	stdin, err := sess.StdinPipe()
	if err != nil {
		panic(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		panic(err)
	}
	if err := sess.RequestSubsystem("netconf"); err != nil {
		panic(err)
	}

	r := bufio.NewReader(stdout)
	readFrame := func() string {
		var b strings.Builder
		for {
			chunk, err := r.ReadString('>')
			if err != nil {
				panic(err)
			}
			b.WriteString(chunk)
			if strings.HasSuffix(b.String(), "]]>]]>") {
				return strings.TrimSuffix(b.String(), "]]>]]>")
			}
		}
	}

	_ = readFrame()
	hello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>]]>` + `]]>`
	edit := `<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><edit-config><target><running/></target><config><system xmlns="urn:example:sys"><hostname>r2</hostname></system></config></edit-config></rpc>]]>` + `]]>`
	commit := `<rpc message-id="2" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><commit/></rpc>]]>` + `]]>`
	if _, err := io.WriteString(stdin, hello+edit+commit); err != nil {
		panic(err)
	}

	editReply := readFrame()
	commitReply := readFrame()
	fmt.Println("edit ok:", strings.Contains(editReply, "<ok/>"))
	fmt.Println("running:", srv.Config(netconftest.Running))
	fmt.Println("commit rejected:", strings.Contains(commitReply, "<error-tag>operation-failed</error-tag>"))
	// Output:
	// edit ok: true
	// running: <system xmlns="urn:example:sys"><hostname>r2</hostname></system>
	// commit rejected: true
}

func ExampleServer_Notify() {
	srv := netconftest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	srv.SetUser("admin", "admin")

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

	stdin, err := sess.StdinPipe()
	if err != nil {
		panic(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		panic(err)
	}
	if err := sess.RequestSubsystem("netconf"); err != nil {
		panic(err)
	}

	r := bufio.NewReader(stdout)
	readFrame := func() string {
		var b strings.Builder
		for {
			chunk, err := r.ReadString('>')
			if err != nil {
				panic(err)
			}
			b.WriteString(chunk)
			if strings.HasSuffix(b.String(), "]]>]]>") {
				return strings.TrimSuffix(b.String(), "]]>]]>")
			}
		}
	}

	_ = readFrame()
	hello := `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>]]>` + `]]>`
	sub := `<rpc message-id="1" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"/></rpc>]]>` + `]]>`
	if _, err := io.WriteString(stdin, hello+sub); err != nil {
		panic(err)
	}
	_ = readFrame() // <ok/>

	queued := srv.Notify(`<link-down xmlns="urn:example:events"><if>eth0</if></link-down>`)
	notif := readFrame()
	fmt.Println("queued:", queued, "received:", strings.Contains(notif, "<if>eth0</if>"))
	// Output:
	// queued: 1 received: true
}
