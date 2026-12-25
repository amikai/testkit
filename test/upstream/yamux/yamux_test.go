package yamux_test

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/hashicorp/yamux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Stream.SetWriteDeadline documents "sets the deadline for blocked and future
// Write calls". A Write blocked because the peer stopped reading the underlying
// connection must therefore end at the deadline, not at the session's
// ConnectionWriteTimeout.
//
// yamux keeps timers in a package-level pool, which cannot cross synctest
// bubbles, so this test runs on the real clock.
func TestHashicorpYamuxWriteDeadline(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in hashicorp/yamux v0.1.2, not reported yet: a Write blocked on the connection ignores SetWriteDeadline")
	}
	const (
		deadline     = 200 * time.Millisecond
		writeTimeout = 5 * time.Second
	)
	peer, conn := wiretest.NewPipePair()
	defer peer.Close()

	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = false
	cfg.StreamOpenTimeout = 0
	cfg.ConnectionWriteTimeout = writeTimeout
	session, err := yamux.Client(conn, cfg)
	require.NoError(t, err)
	defer session.Close()
	stream, err := session.OpenStream()
	require.NoError(t, err)

	// The peer never reads, and its receive buffer holds less than one Write.
	require.NoError(t, peer.SetReadBufferSize(64))

	require.NoError(t, stream.SetWriteDeadline(time.Now().Add(deadline)))
	start := time.Now()
	_, err = stream.Write(make([]byte, 64<<10))
	took := time.Since(start)
	require.ErrorIs(t, err, yamux.ErrTimeout)
	assert.Less(t, took, writeTimeout/2, "Write returned %v after a %v deadline", took, deadline)
}
