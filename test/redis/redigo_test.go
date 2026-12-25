package redis_test

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/gomodule/redigo/redis"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ConnWithContext documents "ctx timeout return err context.DeadlineExceeded"
// for DoContext and ReceiveContext, and os.ErrDeadlineExceeded only for the
// timeout set with DialReadTimeout. Without a DialReadTimeout, a server that
// never answers must therefore always yield context.DeadlineExceeded.
//
// The wrong error comes from a race between the context and the read deadline
// derived from it, so each call is repeated on fresh connections.
func TestRedigoContextDeadlineError(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in gomodule/redigo v1.9.3, not reported yet: DoContext and ReceiveContext return an i/o timeout when the context expires")
	}
	for _, tt := range []struct {
		name string
		call func(ctx context.Context, c redis.Conn) error
	}{
		{name: "DoContext", call: func(ctx context.Context, c redis.Conn) error {
			_, err := redis.DoContext(c, ctx, "GET", "key")
			return err
		}},
		{name: "ReceiveContext", call: func(ctx context.Context, c redis.Conn) error {
			_, err := redis.ReceiveContext(c, ctx)
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ln := wiretest.NewPipeListener()
				defer ln.Close()
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						go func() {
							defer conn.Close()
							io.Copy(io.Discard, conn)
						}()
					}
				}()

				const calls = 100
				wrong := 0
				var last error
				for range calls {
					conn, err := redis.DialContext(t.Context(), "tcp", "redis.test:6379", redis.DialContextFunc(ln.DialContext))
					require.NoError(t, err)
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					err = tt.call(ctx, conn)
					cancel()
					conn.Close()
					require.Error(t, err)
					if !errors.Is(err, context.DeadlineExceeded) {
						wrong, last = wrong+1, err
					}
				}
				assert.Zero(t, wrong, "of %d calls did not return context.DeadlineExceeded, last error: %v", calls, last)
			})
		})
	}
}
