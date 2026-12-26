package jsonrpc_test

import (
	"bufio"
	"fmt"
	"os"
	"testing"
	"testing/synctest"

	"github.com/amikai/testkit/wiretest"
	"github.com/sourcegraph/jsonrpc2"
	"github.com/stretchr/testify/require"
)

// The base protocol that VSCodeObjectCodec names in its documentation says about
// Content-Length: "The length of the content part in bytes." The newline that
// many servers send after the object is part of the content. The codec stops at
// the end of the JSON value and leaves the rest of the content for the header of
// the next message. It works when the newline is already in the buffer of the
// JSON decoder, so it depends on how TCP splits the message.
func TestJSONRPC2ContentWithTrailingNewline(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in sourcegraph/jsonrpc2 v0.2.5, https://github.com/sourcegraph/jsonrpc2/issues/109: a message that ends with a newline breaks the connection, depending on how TCP splits it")
	}
	for _, segment := range []int{0, 1} {
		t.Run(fmt.Sprintf("MaxSegment=%d", segment), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vnet := wiretest.NewNet(1)
				defer vnet.Close()
				ln := vnet.MustListen("tcp", "10.0.0.1:7000")
				go func() {
					conn, _ := ln.Accept()
					for id := range 2 {
						body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":"ok"}`+"\n", id)
						fmt.Fprintf(conn, "Content-Length: %d\r\n\r\n%s", len(body), body)
					}
				}()
				conn, err := vnet.Dial("tcp", "10.0.0.1:7000")
				require.NoError(t, err)
				defer conn.Close()

				r := bufio.NewReader(wiretest.WrapConn(conn, wiretest.StreamFault{MaxSegment: segment}))
				for id := range uint64(2) {
					var resp jsonrpc2.Response
					require.NoError(t, jsonrpc2.VSCodeObjectCodec{}.ReadObject(r, &resp), "message %d", id)
					require.Equal(t, id, resp.ID.Num)
				}
			})
		})
	}
}
