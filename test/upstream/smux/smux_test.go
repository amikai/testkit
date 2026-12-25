package smux_test

import (
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xtaci/smux"
)

// net.Conn.Close documents: "Any blocked Read or Write operations will be
// unblocked and return errors." Closing a smux Stream does not wake a Write
// that is blocked waiting for the session's sendLoop to flush on the underlying
// connection.
func TestSmuxCloseUnblocksWrite(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in xtaci/smux v1.5.63, not reported yet: Stream.Close does not unblock a blocked Stream.Write")
	}
	peer, conn := wiretest.NewPipePair()
	defer peer.Close()

	cfg := smux.DefaultConfig()
	cfg.Version = 1
	cfg.KeepAliveDisabled = true
	sess, err := smux.Client(conn, cfg)
	require.NoError(t, err)
	defer sess.Close()

	stream, err := sess.OpenStream()
	require.NoError(t, err)

	// Read the SYN frame so sendLoop is idle, then shrink peer buffer so the next write blocks.
	var hdr [8]byte
	_, err = io.ReadFull(peer, hdr[:])
	require.NoError(t, err)
	require.NoError(t, peer.SetReadBufferSize(16))

	writeDone := make(chan error, 1)
	go func() {
		_, err := stream.Write(make([]byte, 32<<10))
		writeDone <- err
	}()

	// Wait briefly so Write enters writeFrameInternal and blocks on sendLoop.
	time.Sleep(50 * time.Millisecond)

	// Closing the stream should unblock Write promptly without closing the whole session.
	go func() { _ = stream.Close() }()

	select {
	case err := <-writeDone:
		assert.Error(t, err)
	case <-time.After(500 * time.Millisecond):
		t.Error("Stream.Write remained blocked after Stream.Close")
	}
}

// io.Writer.Write documents: "It returns the number of bytes written from p
// (0 <= n <= len(p)) and any error encountered that caused the write to stop
// early." In smux v2, writeV2 returns (0, ErrConsumed) even after sending an
// entire initial window of bytes on the wire.
func TestSmuxWriteV2ErrConsumedReportsBytesWritten(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in xtaci/smux v1.5.63, not reported yet: v2 Stream.Write returns 0 instead of bytes already sent on ErrConsumed")
	}
	peer, conn := wiretest.NewPipePair()
	defer peer.Close()

	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveDisabled = true
	sess, err := smux.Client(conn, cfg)
	require.NoError(t, err)
	defer sess.Close()

	stream, err := sess.OpenStream()
	require.NoError(t, err)

	const initialWindow = 262144
	type writeResult struct {
		n   int
		err error
	}
	done := make(chan writeResult, 1)
	go func() {
		n, err := stream.Write(make([]byte, initialWindow+16))
		done <- writeResult{n, err}
	}()

	// Read SYN plus all PSH frames until the full initial window has been sent.
	received := 0
	var sid uint32
	for received < initialWindow {
		var hdr [8]byte
		_, err := io.ReadFull(peer, hdr[:])
		require.NoError(t, err)
		cmd := hdr[1]
		length := binary.LittleEndian.Uint16(hdr[2:4])
		sid = binary.LittleEndian.Uint32(hdr[4:8])
		if length > 0 {
			_, err := io.CopyN(io.Discard, peer, int64(length))
			require.NoError(t, err)
		}
		if cmd == 2 { // cmdPSH
			received += int(length)
		}
	}

	// Send cmdUPD reporting consumed > numWritten to trigger ErrConsumed.
	var upd [16]byte
	upd[0] = 2 // version 2
	upd[1] = 4 // cmdUPD
	binary.LittleEndian.PutUint16(upd[2:4], 8)
	binary.LittleEndian.PutUint32(upd[4:8], sid)
	binary.LittleEndian.PutUint32(upd[8:12], initialWindow+1000)
	binary.LittleEndian.PutUint32(upd[12:16], initialWindow)
	_, err = peer.Write(upd[:])
	require.NoError(t, err)

	res := <-done
	require.ErrorIs(t, res.err, smux.ErrConsumed)
	assert.Equal(t, initialWindow, res.n, "Write sent %d bytes before ErrConsumed but reported %d", initialWindow, res.n)
}

// VerifyConfig documents: "VerifyConfig reports whether config contains valid
// session settings." It checks KeepAliveInterval == 0 instead of <= 0, so a
// negative interval passes VerifyConfig and panics inside time.NewTicker.
func TestSmuxVerifyConfigRejectsNegativeKeepAlive(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in xtaci/smux v1.5.63, not reported yet: VerifyConfig accepts a negative KeepAliveInterval that panics in time.NewTicker")
	}
	cfg := smux.DefaultConfig()
	cfg.KeepAliveInterval = -time.Second
	assert.Error(t, smux.VerifyConfig(cfg))
}
