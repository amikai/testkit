package restconftest_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/amikai/testkit/dnstest"
	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

func Example() {
	srv := restconftest.NewUnstartedServer(nil)
	srv.TLS = &tls.Config{}
	srv.Start()
	defer srv.Close()

	srv.SetToken("secret-token")
	etag := srv.SetResource("ietf-interfaces:interfaces/interface=eth0", []byte(`{"name":"eth0","enabled":false}`))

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
	patchReq.Header.Set("If-Match", etag)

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

	updated, _ := srv.Resource("ietf-interfaces:interfaces/interface=eth0")
	fmt.Println("patch status:", rec.StatusCode)
	fmt.Println("resource:", string(updated))
	// Output:
	// patch status: 204
	// resource: {"enabled":true,"name":"eth0"}
}

func ExampleServer_SetDatastoreResource() {
	srv := restconftest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

	srv.SetDatastoreResource(
		restconftest.DatastoreOperational,
		"ietf-system:system-state/clock",
		[]byte(`{"current-datetime":"2026-12-21T00:00:00Z"}`),
	)

	client := srv.Client()
	getResp, err := client.Get(srv.URL + "/restconf/ds/ietf-datastores:operational/ietf-system:system-state/clock")
	if err != nil {
		panic(err)
	}
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()

	putReq, _ := http.NewRequest(
		http.MethodPut,
		srv.URL+"/restconf/ds/ietf-datastores:operational/ietf-system:system-state/clock",
		strings.NewReader(`{"current-datetime":"tampered"}`),
	)
	putReq.Header.Set("Content-Type", restconftest.MediaTypeJSON)
	putResp, err := client.Do(putReq)
	if err != nil {
		panic(err)
	}
	putResp.Body.Close()

	fmt.Println("get:", getResp.StatusCode, string(body))
	fmt.Println("put operational:", putResp.StatusCode)
	// Output:
	// get: 200 {"current-datetime":"2026-12-21T00:00:00Z"}
	// put operational: 405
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

	rc := restconftest.NewUnstartedServer(nil)
	rc.TLS = &tls.Config{}
	rc.Listener = vnet.MustListen("tcp", "10.0.0.10:8443")
	rc.SetResource("ietf-system:system", []byte(`{"hostname":"r1"}`))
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

func ExampleServer_SetHandler() {
	srv := restconftest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

	builtin := srv.DefaultHandler()
	srv.SetHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, srv.RootPath+"/data/example-device:") {
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"example-device:hostname":"edge-1"}`))
			return
		}
		builtin.ServeHTTP(w, r)
	}))

	client := srv.Client()

	metaResp, err := client.Get(srv.URL + "/.well-known/host-meta")
	if err != nil {
		panic(err)
	}
	metaResp.Body.Close()

	dataResp, err := client.Get(srv.URL + "/restconf/data/example-device:hostname")
	if err != nil {
		panic(err)
	}
	dataBody, _ := io.ReadAll(dataResp.Body)
	dataResp.Body.Close()

	fmt.Println("host-meta:", metaResp.StatusCode)
	fmt.Println("data:", dataResp.StatusCode, string(dataBody))
	// Output:
	// host-meta: 200
	// data: 200 {"example-device:hostname":"edge-1"}
}
