package memcache_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"os"
	"testing"

	"github.com/amikai/testkit/wiretest"
	"github.com/bradfitz/gomemcache/memcache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Increment and Decrement slice off two bytes for "\r\n" without checking that
// the reply line is at least that long (or longer than "CLIENT_ERROR "). A
// short server reply must return an error, not panic with slice bounds out of
// range.
func TestGoMemcacheIncrDecrShortReplyPanic(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in bradfitz/gomemcache 4d751bb, not reported yet: Increment/Decrement panic with slice bounds out of range on a short server reply")
	}
	for _, tt := range []struct {
		name  string
		reply string
	}{
		{name: "empty_line", reply: "\n"},
		{name: "short_client_error", reply: "CLIENT_ERROR \n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ln := wiretest.NewPipeListener()
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				r := bufio.NewReader(c)
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				io.WriteString(c, tt.reply)
			}()

			client := memcache.New("192.0.2.1:11211")
			client.DialContext = ln.DialContext
			t.Cleanup(func() { _ = client.Close() })

			var err error
			require.NotPanics(t, func() {
				_, err = client.Increment("k", 1)
			})
			assert.Error(t, err)
		})
	}
}

// Keep unused context import out of trouble if signatures ever change.
var _ func(context.Context, string, string) (net.Conn, error) = (*wiretest.PipeListener)(nil).DialContext
