package smpp_test

import (
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/linxGnu/gosmpp"
	"github.com/linxGnu/gosmpp/pdu"
	"github.com/stretchr/testify/require"
)

// "Session will `non-stop`, automatically rebind (create new and authenticate
// connection with SMSC) when unexpected error happened." A server that accepts
// the new connection and never answers the bind must not end that. ReadTimeout,
// "very important to detect connection failure", is not used there. A Dialer
// that sets a read deadline avoids the problem, but the docs do not ask for one,
// and the README example uses NonTLSDialer, which sets none.
func TestGosmppRebindToSilentServer(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in linxGnu/gosmpp v0.3.1, https://github.com/linxGnu/gosmpp/issues/202: a bind without an answer has no timeout, so the session never rebinds")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:2775")
		silent := make(chan net.Conn, 1)
		rebound := make(chan struct{})
		go func() {
			bind(ln).Close()
			conn, _ := ln.Accept()
			silent <- conn
			if conn := bind(ln); conn != nil {
				close(rebound)
				serve(conn)
			}
		}()

		session := newSession(t, vnet)
		select {
		case <-rebound:
		case <-time.After(24 * time.Hour):
			t.Error("no new bind after a day, although the server has recovered")
		}
		_ = session.Close()
		(<-silent).Close()
		time.Sleep(time.Minute) // the session notices, and ends
	})
}

// Close must also end a session that is rebinding at that moment. Many
// providers limit the number of binds, so a leaked one locks the user out.
func TestGosmppCloseDuringRebind(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in linxGnu/gosmpp v0.3.1, https://github.com/linxGnu/gosmpp/issues/203: Close during a rebind leaves the new connection bound forever")
	}
	synctest.Test(t, func(t *testing.T) {
		vnet := wiretest.NewNet(1)
		defer vnet.Close()
		ln := vnet.MustListen("tcp", "10.0.0.1:2775")
		vnet.SetStreamConfig(wiretest.StreamConfig{MinDelay: 50 * time.Millisecond, MaxDelay: 50 * time.Millisecond})
		connected := make(chan struct{})
		closed := make(chan struct{})
		var second net.Conn
		go func() {
			bind(ln).Close()
			second, _ = ln.Accept()
			close(connected)
			answer(second)
			serve(second)
			close(closed)
		}()

		session := newSession(t, vnet)
		<-connected
		require.NoError(t, session.Close()) // the bind is on its way
		select {
		case <-closed:
		case <-time.After(24 * time.Hour):
			t.Error("the session is still bound a day after Close, and sends enquire_link")
			second.Close()
		}
	})
}

func newSession(t *testing.T, vnet *wiretest.Net) *gosmpp.Session {
	dial := func(addr string) (net.Conn, error) { return vnet.Dial("tcp", addr) }
	session, err := gosmpp.NewSession(
		gosmpp.TRXConnector(dial, gosmpp.Auth{SMSC: "10.0.0.1:2775", SystemID: "user", Password: "secret"}),
		gosmpp.Settings{ReadTimeout: 2 * time.Minute, WriteTimeout: 10 * time.Second, EnquireLink: time.Minute},
		5*time.Second)
	require.NoError(t, err)
	return session
}

// bind accepts a connection and answers its bind request.
func bind(ln net.Listener) net.Conn {
	conn, err := ln.Accept()
	if err != nil {
		return nil
	}
	answer(conn)
	return conn
}

// serve answers all requests until the client has gone.
func serve(conn net.Conn) {
	for answer(conn) {
	}
}

func answer(conn net.Conn) bool {
	request, err := pdu.Parse(conn)
	if err != nil {
		return false
	}
	if request.CanResponse() {
		buf := pdu.NewBuffer(nil)
		request.GetResponse().Marshal(buf)
		_, err = conn.Write(buf.Bytes())
	}
	return err == nil
}
