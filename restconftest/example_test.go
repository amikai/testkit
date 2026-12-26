package restconftest_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

func Example() {
	var mu sync.Mutex
	enabled := false

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && r.URL.Path == "/restconf/data/ietf-interfaces:interfaces/interface=eth0" {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"enabled":true`) {
				mu.Lock()
				enabled = true
				mu.Unlock()
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	srv := restconftest.NewUnstartedServer(nil, handler)
	srv.TLS = &tls.Config{}
	srv.Start()
	defer srv.Close()

	srv.SetToken("secret-token")

	client := srv.Client()

	patchReq, err := http.NewRequest(
		http.MethodPatch,
		srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0",
		strings.NewReader(`{"enabled":true}`),
	)
	if err != nil {
		panic(err)
	}
	patchReq.Header.Set("Authorization", "Bearer secret-token")
	patchReq.Header.Set("Content-Type", restconftest.MediaTypeJSON)

	patchResp, err := client.Do(patchReq)
	if err != nil {
		panic(err)
	}
	patchResp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rec, err := srv.WaitForRequest(ctx, func(r restconftest.RecordedRequest) bool {
		return r.Method == http.MethodPatch
	})
	if err != nil {
		panic(err)
	}

	mu.Lock()
	gotEnabled := enabled
	mu.Unlock()
	fmt.Println("patch status:", rec.StatusCode)
	fmt.Println("enabled:", gotEnabled)
	// Output:
	// patch status: 204
	// enabled: true
}

func ExampleServer_Client_wiretestNet() {
	vnet := wiretest.NewNet(7)
	defer vnet.Close()

	dns := dnstest.NewUnstartedServer(nil)
	dns.PacketConn = vnet.MustListenPacket("udp", "127.0.0.1:5300")
	dns.Listener = vnet.MustListen("tcp", "127.0.0.1:5300")
	dns.AddRecord(dnstest.RecordA("router.internal.test", "10.0.0.10", 60))
	dns.Start()
	defer dns.Close()
	vnet.SetResolver(dns.Resolver())

	rc := restconftest.NewUnstartedServer(nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		_, _ = w.Write([]byte(`{"hostname":"r1"}`))
	}))
	rc.TLS = &tls.Config{}
	rc.Listener = vnet.MustListen("tcp", "10.0.0.10:8443")
	rc.Start()
	defer rc.Close()

	resp, err := rc.Client().Get("https://router.internal.test:8443/restconf/data/ietf-system:system")
	if err != nil {
		panic(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	fmt.Println(resp.StatusCode, string(body))
	// Output:
	// 200 {"hostname":"r1"}
}
