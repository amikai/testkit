package dnstest

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func orderQueryWire(t *testing.T, id uint16) []byte {
	t.Helper()
	wire, err := (Message{
		Header:    Header{ID: id, Opcode: OpcodeQuery},
		Questions: []Question{{Name: "a.test.", Type: TypeA, Class: ClassIN}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func exchangeStream(conn net.Conn, wire []byte) error {
	defer conn.Close()
	if err := writeTCPFrame(conn, wire); err != nil {
		return err
	}
	_, err := readTCPFrame(conn)
	return err
}

func recordedIDs(srv *Server) (ids, seqs []int) {
	for _, q := range srv.Queries() {
		ids = append(ids, int(q.Message.Header.ID))
		seqs = append(seqs, q.Seq)
	}
	return ids, seqs
}

func TestQueriesKeepArrivalOrderWhenHooksFinishOutOfOrder(t *testing.T) {
	t.Parallel()

	transports := []struct {
		name     string
		start    func(testing.TB) *Server
		exchange func(srv *Server, wire []byte) error
	}{
		{"udp", NewUDPServer, func(srv *Server, wire []byte) error {
			conn, err := net.Dial("udp", srv.Addr)
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(wire); err != nil {
				return err
			}
			_, err = conn.Read(make([]byte, 512))
			return err
		}},
		{"tcp", NewTCPServer, func(srv *Server, wire []byte) error {
			conn, err := net.Dial("tcp", srv.Addr)
			if err != nil {
				return err
			}
			return exchangeStream(conn, wire)
		}},
		{"tls", NewTLSServer, func(srv *Server, wire []byte) error {
			conn, err := tls.Dial("tcp", srv.Addr, srv.ClientTLSConfig())
			if err != nil {
				return err
			}
			return exchangeStream(conn, wire)
		}},
		{"doh", NewDoHServer, func(srv *Server, wire []byte) error {
			resp, err := srv.HTTPClient().Post(srv.URL, MediaTypeDNSMessage, bytes.NewReader(wire))
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("status %d", resp.StatusCode)
			}
			_, err = io.Copy(io.Discard, resp.Body)
			return err
		}},
	}

	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			t.Parallel()
			srv := tr.start(t)
			firstArrived := make(chan struct{})
			releaseFirst := make(chan struct{})
			srv.SetOnQuery(func(ex *Exchange) {
				if ex.Query.Header.ID == 1 {
					close(firstArrived)
					<-releaseFirst
				}
			})

			first, second := orderQueryWire(t, 1), orderQueryWire(t, 2)
			firstDone := make(chan error, 1)
			go func() { firstDone <- tr.exchange(srv, first) }()
			<-firstArrived
			err := tr.exchange(srv, second)
			close(releaseFirst)
			if err != nil {
				t.Fatalf("second query: %v", err)
			}
			if err := <-firstDone; err != nil {
				t.Fatalf("first query: %v", err)
			}

			ids, seqs := recordedIDs(srv)
			if !slices.Equal(ids, []int{1, 2}) || !slices.Equal(seqs, []int{1, 2}) {
				t.Fatalf("recorded IDs = %v Seqs = %v, want [1 2] and [1 2]", ids, seqs)
			}
		})
	}
}

func TestUDPSeqFollowsArrivalOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvUDP, cliUDP := wiretest.NewPacketPair(53050, 53051)
		defer cliUDP.Close()
		srv := NewUnstartedServer(t)
		srv.PacketConn = srvUDP

		// Queue every query before Start so that they are all in flight at once.
		var want []int
		for id := 1; id <= 32; id++ {
			want = append(want, id)
			if _, err := cliUDP.WriteTo(orderQueryWire(t, uint16(id)), srvUDP.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		srv.Start()
		defer srv.Close()
		synctest.Wait()

		ids, seqs := recordedIDs(srv)
		if !slices.Equal(ids, want) || !slices.Equal(seqs, want) {
			t.Fatalf("recorded IDs = %v\nSeqs = %v\nwant both 1..32 ascending", ids, seqs)
		}
	})
}

func TestWaitForQuerySeesQueryInsertedBeforeExaminedOnes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srvUDP, cliUDP := wiretest.NewPacketPair(53052, 53053)
		defer cliUDP.Close()
		srv := NewUnstartedServer(t)
		srv.PacketConn = srvUDP
		release := make(chan struct{})
		srv.SetOnQuery(func(ex *Exchange) {
			if ex.Query.Header.ID == 1 {
				<-release
			}
		})
		srv.Start()
		defer srv.Close()

		for id := uint16(1); id <= 2; id++ {
			if _, err := cliUDP.WriteTo(orderQueryWire(t, id), srvUDP.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}

		var examined []int
		done := make(chan error, 1)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		go func() {
			_, err := srv.WaitForQuery(ctx, func(q RecordedQuery) bool {
				examined = append(examined, q.Seq)
				return q.Seq == 1
			})
			done <- err
		}()
		synctest.Wait()
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("WaitForQuery missed the late first query: %v", err)
		}
		if !slices.Equal(examined, []int{2, 1}) {
			t.Fatalf("examined Seqs = %v, want each once: [2 1]", examined)
		}
	})
}

func TestWaitForQueryReturnsStoredMatchWhenContextIsDone(t *testing.T) {
	// Each round makes both the new-query signal and ctx ready before
	// WaitForQuery selects between them. select then picks either one, so
	// several rounds cover both choices.
	synctest.Test(t, func(t *testing.T) {
		srvUDP, cliUDP := wiretest.NewPacketPair(53054, 53055)
		defer cliUDP.Close()
		srv := NewUnstartedServer(t)
		srv.PacketConn = srvUDP
		srv.Start()
		defer srv.Close()
		send := func(id uint16) {
			if _, err := cliUDP.WriteTo(orderQueryWire(t, id), srvUDP.LocalAddr()); err != nil {
				t.Error(err)
			}
			synctest.Wait()
		}

		for round := range 40 {
			srv.ResetQueries()
			send(1)
			ctx, cancel := context.WithCancel(t.Context())
			got, err := srv.WaitForQuery(ctx, func(q RecordedQuery) bool {
				if q.Message.Header.ID == 1 {
					send(2)
					cancel()
					return false
				}
				return true
			})
			cancel()
			if err != nil || got.Message.Header.ID != 2 {
				t.Fatalf("round %d: WaitForQuery = (ID %d, %v), want the stored query 2", round, got.Message.Header.ID, err)
			}
		}
	})
}
