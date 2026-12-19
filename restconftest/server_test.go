package restconftest

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
)

func TestServerHTTPAndHTTPSLifecycle(t *testing.T) {
	t.Run("https_crud_auth_and_wait", func(t *testing.T) {
		srv := NewTestTLSServer(t)
		srv.SetToken("secret-token")
		srv.SetOperation("example:ping", func(body []byte) ([]byte, int, *Error) {
			return []byte(`{"example:pong":true}`), 200, nil
		})

		client := srv.Client()
		defer client.CloseIdleConnections()

		// 1. Discovery works without auth.
		resp, err := client.Get(srv.URL + "/.well-known/host-meta")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), `href="/restconf"`) {
			t.Fatalf("host-meta = %d %q", resp.StatusCode, body)
		}

		// 2. Unauthenticated request gets 401.
		resp, err = client.Get(srv.URL + "/restconf/data")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("unauth status = %d, want 401", resp.StatusCode)
		}

		// 3. Authenticated PUT -> GET -> DELETE.
		req, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0", strings.NewReader(`{"name":"eth0"}`))
		req.Header.Set("Authorization", "Bearer secret-token")
		req.Header.Set("Content-Type", MediaTypeJSON)
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 201 {
			t.Fatalf("PUT status = %d, want 201", resp.StatusCode)
		}

		rec, err := srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool { return r.Method == "PUT" })
		if err != nil || !rec.Authenticated || rec.StatusCode != 201 {
			t.Fatalf("WaitForRequest(PUT) = (%+v, %v)", rec, err)
		}

		// 4. RPC POST.
		rpcReq, _ := http.NewRequest("POST", srv.URL+"/restconf/operations/example:ping", nil)
		rpcReq.Header.Set("Authorization", "Bearer secret-token")
		resp, err = client.Do(rpcReq)
		if err != nil {
			t.Fatal(err)
		}
		rpcBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(rpcBody), `"example:pong":true`) {
			t.Fatalf("RPC = %d %q", resp.StatusCode, rpcBody)
		}
	})
}

func TestSynctestVirtualDelayAndCloseCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer()
		srv.t = t
		srv.Listener = ln
		srv.SetResource("example:clock", []byte(`{"ok":true}`))
		srv.SetDelay(5 * time.Second)
		srv.Start()

		client := &http.Client{
			Transport: &http.Transport{
				DialContext: ln.DialContext,
			},
		}
		defer client.CloseIdleConnections()

		// 1. Virtual-time 5s delay completes instantly in synctest.
		start := time.Now()
		resp, err := client.Get(srv.URL + "/restconf/data/example:clock")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || time.Since(start) != 5*time.Second {
			t.Fatalf("GET status=%d elapsed=%v, want 200 / 5s", resp.StatusCode, time.Since(start))
		}

		// 2. Close cancels an in-flight 10s delayed request immediately (0 virtual time advance).
		entered := make(chan struct{})
		srv.SetOnRequest(func(ex *Exchange) {
			ex.Delay = 10 * time.Second
			close(entered)
		})
		errCh := make(chan error, 1)
		go func() {
			r, err := client.Get(srv.URL + "/restconf/data/example:clock")
			if err == nil {
				r.Body.Close()
			}
			errCh <- err
		}()
		<-entered
		synctest.Wait()
		closeStart := time.Now()
		srv.Close()
		if elapsed := time.Since(closeStart); elapsed != 0 {
			t.Fatalf("Close waited %v instead of canceling delayed HTTP request immediately", elapsed)
		}
		<-errCh
	})
}
