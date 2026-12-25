package sftp_test

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/pkg/sftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Request.Context documents: "For incoming server requests, the context is
// canceled when the request is complete or the client's connection closes."
// RequestServer builds Fstat, Fsetstat, PosixRename, and StatVFS requests
// directly without setting ctx/cancelCtx, leaving r.Context() as
// context.Background() forever.
func TestPkgSFTPRequestServerContextCanceled(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in pkg/sftp v1.13.13, not reported yet: RequestServer leaves Request.Context uncancelable for PosixRename/Fstat/Fsetstat/StatVFS")
	}
	serverConn, clientConn := wiretest.NewPipePair()
	defer serverConn.Close()
	defer clientConn.Close()

	ctxCh := make(chan context.Context, 1)
	handler := &captureHandler{ctxCh: ctxCh}
	srv := sftp.NewRequestServer(serverConn, sftp.Handlers{
		FileGet:  handler,
		FilePut:  handler,
		FileCmd:  handler,
		FileList: handler,
	})
	go srv.Serve()
	defer srv.Close()

	cli, err := sftp.NewClientPipe(clientConn, clientConn)
	require.NoError(t, err)
	defer cli.Close()

	require.NoError(t, cli.PosixRename("/old", "/new"))
	reqCtx := <-ctxCh
	select {
	case <-reqCtx.Done():
	case <-time.After(500 * time.Millisecond):
		t.Errorf("Request.Context() was never canceled after PosixRename completed (Done() == %v)", reqCtx.Done())
	}
}

// ReadDirContext documents: "The passed context can be used to cancel the
// listing returning all entries listed up to the cancellation." Because
// ReadDirContext runs defer c.close(handle) with context.Background(), a
// stalled server hangs ReadDirContext forever even after ctx expires.
func TestPkgSFTPReadDirContextRespectsCancellation(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in pkg/sftp v1.13.13, not reported yet: ReadDirContext hangs after ctx expires because defer c.close(handle) uses context.Background")
	}
	serverConn, clientConn := wiretest.NewPipePair()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		// 1. SSH_FXP_INIT -> SSH_FXP_VERSION(3)
		pktType, _, err := readSFTPPacket(serverConn)
		if err != nil || pktType != 1 {
			return
		}
		writeSFTPPacket(serverConn, 2, binary.BigEndian.AppendUint32(nil, 3))

		// 2. SSH_FXP_OPENDIR (11) -> SSH_FXP_HANDLE (102)
		pktType, payload, err := readSFTPPacket(serverConn)
		if err != nil || pktType != 11 {
			return
		}
		reqID := binary.BigEndian.Uint32(payload[:4])
		resp := binary.BigEndian.AppendUint32(nil, reqID)
		resp = binary.BigEndian.AppendUint32(resp, 1)
		resp = append(resp, 'h')
		writeSFTPPacket(serverConn, 102, resp)

		// 3. Stall on SSH_FXP_READDIR and SSH_FXP_CLOSE (drain without replying).
		io.Copy(io.Discard, serverConn)
	}()

	cli, err := sftp.NewClientPipe(clientConn, clientConn)
	require.NoError(t, err)
	defer cli.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := cli.ReadDirContext(ctx, "/dir")
		done <- err
	}()

	select {
	case err := <-done:
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(500 * time.Millisecond):
		t.Error("ReadDirContext remained blocked after context deadline exceeded")
	}
}

// Per draft-ietf-secsh-filexfer-02 section 6.8, SSH_FXP_STAT / SSH_FXP_LSTAT
// must be answered with SSH_FXP_ATTRS on success or a non-OK SSH_FXP_STATUS on
// error. Because normaliseError maps SSH_FX_OK to nil, receiving
// SSH_FXP_STATUS(SSH_FX_OK) makes Stat/Lstat return a nil FileStat and causes
// MkdirAll/RemoveAll to panic with a nil pointer dereference.
func TestPkgSFTPStatusOKOnStatDoesNotPanic(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in pkg/sftp v1.13.13, not reported yet: SSH_FXP_STATUS(SSH_FX_OK) on Lstat/Stat returns nil FileInfo and panics in RemoveAll/MkdirAll")
	}
	serverConn, clientConn := wiretest.NewPipePair()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		pktType, _, err := readSFTPPacket(serverConn)
		if err != nil || pktType != 1 {
			return
		}
		writeSFTPPacket(serverConn, 2, binary.BigEndian.AppendUint32(nil, 3))

		for {
			_, payload, err := readSFTPPacket(serverConn)
			if err != nil {
				return
			}
			reqID := binary.BigEndian.Uint32(payload[:4])
			// SSH_FXP_STATUS (101) with Code = SSH_FX_OK (0).
			body := binary.BigEndian.AppendUint32(nil, reqID)
			body = binary.BigEndian.AppendUint32(body, 0)
			body = binary.BigEndian.AppendUint32(body, 0)
			body = binary.BigEndian.AppendUint32(body, 0)
			writeSFTPPacket(serverConn, 101, body)
		}
	}()

	cli, err := sftp.NewClientPipe(clientConn, clientConn)
	require.NoError(t, err)
	defer cli.Close()

	require.NotPanics(t, func() {
		err = cli.RemoveAll("/x")
	})
	assert.Error(t, err)
}

type captureHandler struct {
	ctxCh chan context.Context
}

func (h *captureHandler) Fileread(*sftp.Request) (io.ReaderAt, error)  { return nil, os.ErrNotExist }
func (h *captureHandler) Filewrite(*sftp.Request) (io.WriterAt, error) { return nil, os.ErrPermission }
func (h *captureHandler) Filelist(*sftp.Request) (sftp.ListerAt, error) {
	return nil, os.ErrNotExist
}
func (h *captureHandler) Filecmd(r *sftp.Request) error {
	h.ctxCh <- r.Context()
	return nil
}

func readSFTPPacket(r io.Reader) (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func writeSFTPPacket(w io.Writer, pktType byte, payload []byte) {
	hdr := make([]byte, 5)
	binary.BigEndian.PutUint32(hdr[:4], uint32(1+len(payload)))
	hdr[4] = pktType
	_, _ = w.Write(append(hdr, payload...))
}
