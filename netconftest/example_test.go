package netconftest_test

import (
	"fmt"
	"strings"

	"github.com/amikai/testkit/netconftest"
)

func ExampleNewServer() {
	srv := netconftest.NewServer()
	defer srv.Close()
	srv.SetUser("admin", "admin")
	srv.SetConfig(netconftest.Running, `<system xmlns="urn:example:sys"><hostname>r1</hostname></system>`)

	// Point the NETCONF client under test at srv.Addr over SSH, using
	// srv.ClientConfig("admin", "admin") or srv.HostKey to pin the host key.
	_ = srv.ClientConfig("admin", "admin")

	fmt.Println(srv.Config(netconftest.Candidate))
	// Output:
	// <system xmlns="urn:example:sys"><hostname>r1</hostname></system>
}

func ExampleServer_SetRPCHandler() {
	srv := netconftest.NewServer()
	defer srv.Close()
	srv.SetRPCHandler(func(r *netconftest.Request) {
		switch {
		case r.Operation == "edit-config" && strings.Contains(string(r.Body), "<hostname>"):
			// Model the edit, since the built-in edit-config does not apply it.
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
}
