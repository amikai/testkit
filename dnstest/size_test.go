package dnstest

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// exchangeSized makes srv answer with a message of size bytes and returns the
// message that the client reads and the errors that srv reports.
func exchangeSized(t *testing.T, srv *Server, size int, raw bool) (got []byte, clientErr error, reported []string) {
	t.Helper()
	rec := &recordingDNSTB{TB: t}
	srv.t = rec
	srv.SetOnQuery(func(ex *Exchange) {
		if raw {
			ex.SendRaw(make([]byte, size))
			return
		}
		// 12-byte header, 1-byte root name, and 10 bytes up to the RDATA.
		ex.Response = Message{Header: ex.Response.Header, Answers: []Record{{Name: ".", Type: TypeTXT, Class: ClassIN, Data: make([]byte, size-23)}}}
	})

	wire := orderQueryWire(t, 1)
	if srv.DoH {
		resp, err := srv.HTTPClient().Post(srv.URL, MediaTypeDNSMessage, bytes.NewReader(wire))
		clientErr = err
		if err == nil {
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status %d", resp.StatusCode)
			}
			got, clientErr = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
	} else {
		conn, err := net.Dial("tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := writeTCPFrame(conn, wire); err != nil {
			t.Fatal(err)
		}
		got, clientErr = readTCPFrame(conn)
	}
	srv.Close()
	return got, clientErr, rec.errors
}

func TestOversizedStreamReplyIsReported(t *testing.T) {
	t.Parallel()

	const limit = 65535
	for _, tc := range []struct {
		name     string
		start    func(testing.TB) *Server
		size     int
		raw      bool
		wantSent bool
	}{
		{"tcp at limit", NewTCPServer, limit, false, true},
		{"tcp over limit", NewTCPServer, limit + 1, false, false},
		{"tcp raw over limit", NewTCPServer, limit + 1, true, false},
		{"doh at limit", NewDoHServer, limit, false, true},
		{"doh over limit", NewDoHServer, limit + 1, false, false},
		{"doh raw over limit", NewDoHServer, limit + 1, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, clientErr, reported := exchangeSized(t, tc.start(t), tc.size, tc.raw)
			if tc.wantSent {
				if clientErr != nil || len(got) != tc.size || len(reported) != 0 {
					t.Fatalf("client got %d bytes, err %v; server reported %q; want %d bytes and no errors", len(got), clientErr, reported, tc.size)
				}
				return
			}
			if clientErr == nil {
				t.Errorf("client got %d bytes, want an aborted connection", len(got))
			}
			if len(reported) != 1 || !strings.Contains(reported[0], "exceeds 65535") {
				t.Errorf("server reported %q, want one size error", reported)
			}
		})
	}
}
