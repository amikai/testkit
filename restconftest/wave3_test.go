package restconftest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestYANGPatchAtomicOperationsAndErrors(t *testing.T) {
	t.Parallel()

	srv := NewTestServer(t)
	cli := srv.Client()

	// OPTIONS on writable vs read-only datastore advertises Accept-Patch per RFC 8040 §4.6 & RFC 8072 §2.1.1.
	optReq, _ := http.NewRequest("OPTIONS", srv.URL+"/restconf/data", nil)
	optResp, err := cli.Do(optReq)
	if err != nil {
		t.Fatal(err)
	}
	optResp.Body.Close()
	gotPatchHdr := optResp.Header.Get("Accept-Patch")
	for _, wantMT := range []string{MediaTypeJSON, MediaTypeXML, MediaTypeYANGPatchJSON, MediaTypeYANGPatchXML} {
		if !strings.Contains(gotPatchHdr, wantMT) {
			t.Fatalf("writable OPTIONS Accept-Patch = %q, missing %q", gotPatchHdr, wantMT)
		}
	}

	roOptReq, _ := http.NewRequest("OPTIONS", srv.URL+"/restconf/ds/ietf-datastores:operational", nil)
	roOptResp, err := cli.Do(roOptReq)
	if err != nil {
		t.Fatal(err)
	}
	roOptResp.Body.Close()
	if got := roOptResp.Header.Get("Accept-Patch"); got != "" {
		t.Fatalf("read-only OPTIONS unexpectedly advertised Accept-Patch = %q", got)
	}

	// Seed a nested interfaces container where eth0 has a non-key attribute "backup":"eth2"
	// to verify findListEntryIndex never matches non-key scalar attributes over preferred keys.
	seed := `{"interface":[{"name":"eth0","backup":"eth2","mtu":1500,"enabled":true},{"name":"eth2","mtu":1500,"enabled":false}]}`
	etag0 := srv.SetResource("ietf-interfaces:interfaces", []byte(seed))

	doPatch := func(path, contentType, accept, ifMatch, body string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest("PATCH", srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", contentType)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp, raw
	}

	// 1. Intra-resource multi-edit YANG Patch exercising insert, merge, create, move (both explicit first and default last), replace, remove, and module-prefixed point.
	patch1 := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-intra-1",
			"comment": "configure interfaces",
			"edit": [
				{
					"edit-id": "e1",
					"operation": "insert",
					"target": "/interface=eth1",
					"where": "after",
					"point": "/ietf-interfaces:interfaces/interface=eth0",
					"value": {"interface": [{"name": "eth1", "mtu": 9000, "enabled": true}]}
				},
				{
					"edit-id": "e2",
					"operation": "merge",
					"target": "/interface=eth0",
					"value": {"mtu": 1400, "ipv4": {"forwarding": true}}
				},
				{
					"edit-id": "e3",
					"operation": "move",
					"target": "/interface=eth2",
					"where": "first"
				},
				{
					"edit-id": "e4",
					"operation": "create",
					"target": "/global-mtu",
					"value": 9216
				},
				{
					"edit-id": "e5",
					"operation": "replace",
					"target": "/interface=eth2/enabled",
					"value": true
				},
				{
					"edit-id": "e6",
					"operation": "remove",
					"target": "/interface=nonexistent"
				}
			]
		}
	}`
	resp1, body1 := doPatch("/restconf/data/ietf-interfaces:interfaces", MediaTypeYANGPatchJSON, MediaTypeJSON, etag0, patch1)
	if resp1.StatusCode != 200 {
		t.Fatalf("YANG Patch status = %d, body = %s", resp1.StatusCode, body1)
	}
	etag1 := resp1.Header.Get("ETag")
	if etag1 == "" || etag1 == etag0 {
		t.Fatalf("ETag did not rotate: before=%q after=%q", etag0, etag1)
	}
	if !strings.Contains(string(body1), `"patch-id":"p-intra-1"`) || !strings.Contains(string(body1), `"ok":[null]`) {
		t.Fatalf("unexpected yang-patch-status JSON: %s", body1)
	}

	// Verify move without "where" defaults to "last" per RFC 8072 §3, and creating an interface
	// named "1500" is not blocked by existing interfaces having non-key "mtu": 1500.
	moveDefaultPatch := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-move-default-last",
			"edit": [
				{
					"edit-id": "mv-default",
					"operation": "move",
					"target": "/interface=eth2"
				},
				{
					"edit-id": "create-1500",
					"operation": "create",
					"target": "/interface=1500",
					"value": {"name": "1500", "mtu": 1280, "enabled": true}
				},
				{
					"edit-id": "del-1500",
					"operation": "delete",
					"target": "/interface=1500"
				}
			]
		}
	}`
	mvResp, mvBody := doPatch("/restconf/data/ietf-interfaces:interfaces", MediaTypeYANGPatchJSON, MediaTypeJSON, etag1, moveDefaultPatch)
	if mvResp.StatusCode != 200 {
		t.Fatalf("move default where=last failed: (%d, %s)", mvResp.StatusCode, mvBody)
	}
	etag1 = mvResp.Header.Get("ETag")

	// Verify resulting document structure and list ordering [eth0, eth1, eth2].
	storedRaw, ok := srv.Resource("ietf-interfaces:interfaces")
	if !ok {
		t.Fatal("missing ietf-interfaces:interfaces")
	}
	var doc struct {
		GlobalMTU int `json:"global-mtu"`
		Interface []struct {
			Name    string `json:"name"`
			MTU     int    `json:"mtu"`
			Enabled bool   `json:"enabled"`
			IPv4    struct {
				Forwarding bool `json:"forwarding"`
			} `json:"ipv4"`
		} `json:"interface"`
	}
	if err := json.Unmarshal(storedRaw, &doc); err != nil {
		t.Fatalf("unmarshal patched doc: %v (%s)", err, storedRaw)
	}
	if doc.GlobalMTU != 9216 || len(doc.Interface) != 3 {
		t.Fatalf("unexpected doc: %+v", doc)
	}
	if doc.Interface[0].Name != "eth0" || doc.Interface[0].MTU != 1400 || !doc.Interface[0].IPv4.Forwarding ||
		doc.Interface[1].Name != "eth1" || doc.Interface[1].MTU != 9000 ||
		doc.Interface[2].Name != "eth2" || !doc.Interface[2].Enabled {
		t.Fatalf("unexpected interface list state: %+v", doc.Interface)
	}

	// 2. Atomic rollback on later edit failure: e1 deletes eth2, e2 creates duplicate eth0 -> 409 Conflict.
	snapshotBeforeFail := bytes.Clone(storedRaw)
	failPatch := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-rollback",
			"edit": [
				{
					"edit-id": "del-eth2",
					"operation": "delete",
					"target": "/interface=eth2"
				},
				{
					"edit-id": "dup-eth0",
					"operation": "create",
					"target": "/interface=eth0",
					"value": {"name": "eth0", "mtu": 1280}
				}
			]
		}
	}`
	failResp, failBody := doPatch("/restconf/data/ietf-interfaces:interfaces", MediaTypeYANGPatchJSON, MediaTypeXML, etag1, failPatch)
	if failResp.StatusCode != 409 || failResp.Header.Get("Content-Type") != MediaTypeXML {
		t.Fatalf("failed YANG Patch = (%d, %q, %s), want 409 XML", failResp.StatusCode, failResp.Header.Get("Content-Type"), failBody)
	}
	if !strings.Contains(string(failBody), "<edit-id>dup-eth0</edit-id>") || !strings.Contains(string(failBody), "<error-tag>data-exists</error-tag>") {
		t.Fatalf("unexpected XML yang-patch-status error body: %s", failBody)
	}
	afterFail, _ := srv.Resource("ietf-interfaces:interfaces")
	if !bytes.Equal(afterFail, snapshotBeforeFail) {
		t.Fatalf("datastore mutated despite failed YANG Patch:\ngot:  %s\nwant: %s", afterFail, snapshotBeforeFail)
	}

	// 3. Datastore-root multi-resource transaction (PATCH /restconf/data) + XML YANG Patch input
	// including whole-resource XML merge onto JSON, leading-zero string, >53-bit int64, and repeated XML sibling elements.
	rootPatch := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-root-tx",
			"edit": [
				{
					"edit-id": "create-sys",
					"operation": "create",
					"target": "/ietf-system:system",
					"value": {"hostname": "core-sw1", "contact": "noc"}
				},
				{
					"edit-id": "del-eth1",
					"operation": "delete",
					"target": "/ietf-interfaces:interfaces/interface=eth1"
				}
			]
		}
	}`
	rootResp, rootBody := doPatch("/restconf/data", MediaTypeYANGPatchJSON, MediaTypeJSON, "", rootPatch)
	if rootResp.StatusCode != 200 || !strings.Contains(string(rootBody), `"ok":[null]`) {
		t.Fatalf("root YANG Patch = (%d, %s)", rootResp.StatusCode, rootBody)
	}

	// XML YANG Patch with whole-resource target="/", repeated sibling tags (<ntp>a</ntp><ntp>b</ntp>),
	// leading-zero string ("00123"), and >53-bit integer ("9007199254740993") on existing JSON resource.
	xmlWholeMerge := `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
		`<patch-id>p-xml-merge</patch-id>` +
		`<edit><edit-id>x-merge</edit-id><operation>merge</operation><target>/</target>` +
		`<value><system xmlns="urn:ietf:params:xml:ns:yang:ietf-system"><hostname>core-sw2</hostname><asset-code>00123</asset-code><serial-u64>9007199254740993</serial-u64><ntp>192.0.2.1</ntp><ntp>192.0.2.2</ntp></system></value>` +
		`</edit></yang-patch>`
	xmlResp, xmlBody := doPatch("/restconf/data/ietf-system:system", MediaTypeYANGPatchXML, MediaTypeXML, "", xmlWholeMerge)
	if xmlResp.StatusCode != 200 || !strings.Contains(string(xmlBody), "<ok/>") {
		t.Fatalf("XML whole-resource merge YANG Patch = (%d, %s)", xmlResp.StatusCode, xmlBody)
	}
	sysRaw2, _ := srv.Resource("ietf-system:system")
	if !strings.Contains(string(sysRaw2), `"contact":"noc"`) ||
		!strings.Contains(string(sysRaw2), `"hostname":"core-sw2"`) ||
		!strings.Contains(string(sysRaw2), `"asset-code":"00123"`) ||
		!strings.Contains(string(sysRaw2), `"serial-u64":9007199254740993`) ||
		!strings.Contains(string(sysRaw2), `"ntp":["192.0.2.1","192.0.2.2"]`) {
		t.Fatalf("ietf-system:system after XML merge lost JSON shape or values: %s", sysRaw2)
	}

	// RFC 7951 top-level wrapped JSON resource preserves wrapper on whole-resource YANG Patch merge!
	srv.SetConfigResource("example:wrapped-dev", []byte(`{"example:wrapped-dev":{"hostname":"edge1","mtu":1500}}`))
	wrapMerge := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-wrap-merge",
			"edit": [
				{
					"edit-id": "wm1",
					"operation": "merge",
					"target": "/",
					"value": {"example:wrapped-dev": {"mtu": 9000, "location": "dc1"}}
				}
			]
		}
	}`
	wmResp, wmBody := doPatch("/restconf/data/example:wrapped-dev", MediaTypeYANGPatchJSON, MediaTypeJSON, "", wrapMerge)
	if wmResp.StatusCode != 200 {
		t.Fatalf("wrapped merge failed: (%d, %s)", wmResp.StatusCode, wmBody)
	}
	wrappedRaw, _ := srv.Resource("example:wrapped-dev")
	var wrappedTop map[string]any
	if err := json.Unmarshal(wrappedRaw, &wrappedTop); err != nil {
		t.Fatal(err)
	}
	if len(wrappedTop) != 1 {
		t.Fatalf("RFC 7951 wrapper corrupted into mixed top-level keys: %s", wrappedRaw)
	}
	innerDev, ok := wrappedTop["example:wrapped-dev"].(map[string]any)
	if !ok || innerDev["hostname"] != "edge1" || innerDev["mtu"] != float64(9000) || innerDev["location"] != "dc1" {
		t.Fatalf("unexpected wrapped inner map: %s", wrappedRaw)
	}

	// Also verify PUT and plain PATCH preserve SetConfigResource (content=nonconfig still 404!).
	plainPatchReq, _ := http.NewRequest("PATCH", srv.URL+"/restconf/data/example:wrapped-dev", strings.NewReader(`{"example:wrapped-dev":{"hostname":"edge2","mtu":9000}}`))
	plainPatchReq.Header.Set("Content-Type", MediaTypeJSON)
	ppResp, err := cli.Do(plainPatchReq)
	if err != nil {
		t.Fatal(err)
	}
	ppResp.Body.Close()
	if ppResp.StatusCode != 204 {
		t.Fatalf("plain PATCH status = %d, want 204", ppResp.StatusCode)
	}
	nonCfgResp, err := cli.Get(srv.URL + "/restconf/data/example:wrapped-dev?content=nonconfig")
	if err != nil {
		t.Fatal(err)
	}
	nonCfgResp.Body.Close()
	if nonCfgResp.StatusCode != 404 {
		t.Fatalf("config resource after plain PATCH returned %d on content=nonconfig, want 404", nonCfgResp.StatusCode)
	}

	putKeepCfg, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:wrapped-dev", strings.NewReader(`{"example:wrapped-dev":{"hostname":"edge3","mtu":9000}}`))
	putKeepCfg.Header.Set("Content-Type", MediaTypeJSON)
	pkResp, err := cli.Do(putKeepCfg)
	if err != nil {
		t.Fatal(err)
	}
	pkResp.Body.Close()
	if pkResp.StatusCode != 204 {
		t.Fatalf("PUT overwrite status = %d, want 204", pkResp.StatusCode)
	}
	nonCfgResp2, err := cli.Get(srv.URL + "/restconf/data/example:wrapped-dev?content=nonconfig")
	if err != nil {
		t.Fatal(err)
	}
	nonCfgResp2.Body.Close()
	if nonCfgResp2.StatusCode != 404 {
		t.Fatalf("config resource after PUT returned %d on content=nonconfig, want 404", nonCfgResp2.StatusCode)
	}

	// 4. Protocol validation edge cases:
	// - target "///" must fail with 400 invalid-value (never deleting whole resource!)
	// - duplicate edit-id -> 400 invalid-value
	// - invalid %ZZ escape in target or point -> 400 invalid-value
	// - missing <target> in XML YANG Patch -> 400 malformed-message
	// - empty edits on missing target resource -> 404 global errors (no fabricated edit-id "0")
	badSlashPatch := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-triple-slash",
			"edit": [{"edit-id": "e1", "operation": "delete", "target": "///"}]
		}
	}`
	bsResp, bsBody := doPatch("/restconf/data/ietf-system:system", MediaTypeYANGPatchJSON, MediaTypeJSON, "", badSlashPatch)
	if bsResp.StatusCode != 400 || !strings.Contains(string(bsBody), "invalid-value") {
		t.Fatalf("target '///' = (%d, %s), want 400 invalid-value", bsResp.StatusCode, bsBody)
	}
	if _, stillThere := srv.Resource("ietf-system:system"); !stillThere {
		t.Fatal("target '///' deleted whole resource!")
	}

	dupIDPatch := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-dup-id",
			"edit": [
				{"edit-id": "same", "operation": "remove", "target": "/a"},
				{"edit-id": "same", "operation": "remove", "target": "/b"}
			]
		}
	}`
	dupResp, dupBody := doPatch("/restconf/data/ietf-system:system", MediaTypeYANGPatchJSON, MediaTypeJSON, "", dupIDPatch)
	if dupResp.StatusCode != 400 || !strings.Contains(string(dupBody), "invalid-value") {
		t.Fatalf("duplicate edit-id = (%d, %s), want 400 invalid-value", dupResp.StatusCode, dupBody)
	}

	badEscPatch := `{
		"ietf-yang-patch:yang-patch": {
			"patch-id": "p-bad-esc",
			"edit": [{"edit-id": "e1", "operation": "remove", "target": "/interface=%ZZ"}]
		}
	}`
	beResp, beBody := doPatch("/restconf/data/ietf-interfaces:interfaces", MediaTypeYANGPatchJSON, MediaTypeJSON, "", badEscPatch)
	if beResp.StatusCode != 400 || !strings.Contains(string(beBody), "invalid-value") {
		t.Fatalf("invalid percent-escape target = (%d, %s), want 400 invalid-value", beResp.StatusCode, beBody)
	}

	missingTargetXML := `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
		`<patch-id>p-no-tgt</patch-id>` +
		`<edit><edit-id>e1</edit-id><operation>delete</operation></edit>` +
		`</yang-patch>`
	mtResp, mtBody := doPatch("/restconf/data/ietf-system:system", MediaTypeYANGPatchXML, MediaTypeJSON, "", missingTargetXML)
	if mtResp.StatusCode != 400 || !strings.Contains(string(mtBody), "malformed-message") {
		t.Fatalf("XML edit without <target> = (%d, %s), want 400 malformed-message", mtResp.StatusCode, mtBody)
	}

	emptyEditsMissingTarget := `{"ietf-yang-patch:yang-patch": {"patch-id": "p-missing-res", "edit": []}}`
	mrResp, mrBody := doPatch("/restconf/data/example:does-not-exist", MediaTypeYANGPatchJSON, MediaTypeJSON, "", emptyEditsMissingTarget)
	if mrResp.StatusCode != 404 || strings.Contains(string(mrBody), "edit-status") || !strings.Contains(string(mrBody), "data-missing") {
		t.Fatalf("missing target resource status = (%d, %s), want 404 global errors without edit-status", mrResp.StatusCode, mrBody)
	}

	// Malformed YANG Patch envelope returns 400 with global yang-patch-status errors.
	badResp, badBody := doPatch("/restconf/data/ietf-system:system", MediaTypeYANGPatchJSON, MediaTypeJSON, "", `{"broken":true}`)
	if badResp.StatusCode != 400 || !strings.Contains(string(badBody), `"ietf-yang-patch:yang-patch-status"`) {
		t.Fatalf("malformed YANG Patch = (%d, %s)", badResp.StatusCode, badBody)
	}

	// 5. Concurrent YANG Patch atomicity (both with and without SetOnRequest hook).
	srv.SetResource("example:concurrent", []byte(`{"item":[]}`))
	srv.SetOnRequest(func(ex *Exchange) {
		// Force non-nil onRequest path so writeGen re-evaluation is also exercised.
		ex.ResponseHeaders["X-Hook"] = []string{"1"}
	})
	defer srv.SetOnRequest(nil)

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			body := fmt.Sprintf(`{
				"ietf-yang-patch:yang-patch": {
					"patch-id": "conc-%d",
					"edit": [{
						"edit-id": "add-%d",
						"operation": "create",
						"target": "/item=k%d",
						"value": {"name": "k%d"}
					}]
				}
			}`, id, id, id, id)
			r, b := doPatch("/restconf/data/example:concurrent", MediaTypeYANGPatchJSON, MediaTypeJSON, "", body)
			if r.StatusCode != 200 {
				errs <- fmt.Errorf("worker %d status=%d body=%s", id, r.StatusCode, b)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	concRaw, _ := srv.Resource("example:concurrent")
	var concDoc struct {
		Item []struct {
			Name string `json:"name"`
		} `json:"item"`
	}
	if err := json.Unmarshal(concRaw, &concDoc); err != nil {
		t.Fatal(err)
	}
	if len(concDoc.Item) != workers {
		t.Fatalf("concurrent YANG Patch lost updates: got %d items, want %d (%s)", len(concDoc.Item), workers, concRaw)
	}
}

func TestQueryParametersContentDepthAndFields(t *testing.T) {
	t.Parallel()

	srv := NewTestServer(t)
	cli := srv.Client()

	srv.SetConfigResource("example:cfg", []byte(`{"hostname":"r1","bgp":{"asn":65001,"router-id":"192.0.2.1","timers":{"keepalive":10,"hold":30}}}`))
	srv.SetStateResource("example:state", []byte(`{"uptime":3600}`))
	srv.SetResource("example:ifaces", []byte(`{"ietf-interfaces:interface":[{"name":"eth0","mtu":1500,"enabled":true},{"name":"eth1","mtu":9000,"enabled":false}]}`))
	srv.SetResource("ietf-interfaces:interfaces", []byte(`{"ietf-interfaces:interfaces":{"interface":[{"name":"eth0","mtu":1500,"enabled":true}]}}`))
	srv.SetResource("example:xml-sys", []byte(`<system xmlns="urn:example:sys" xmlns:if="urn:ietf:params:xml:ns:yang:ietf-interfaces" if:role="core"><hostname>r1</hostname><if:port>eth0</if:port><pad>   </pad><clock><timezone>UTC</timezone><ntp><server>192.0.2.10</server></ntp></clock></system>`))

	get := func(pathAndQuery, accept string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest("GET", srv.URL+pathAndQuery, nil)
		if err != nil {
			t.Fatal(err)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, b
	}

	// content=config vs content=nonconfig vs content=all
	if st, _ := get("/restconf/data/example:cfg?content=config", ""); st != 200 {
		t.Fatalf("cfg content=config status=%d, want 200", st)
	}
	if st, _ := get("/restconf/data/example:cfg?content=nonconfig", ""); st != 404 {
		t.Fatalf("cfg content=nonconfig status=%d, want 404", st)
	}
	if st, _ := get("/restconf/data/example:state?content=nonconfig", ""); st != 200 {
		t.Fatalf("state content=nonconfig status=%d, want 200", st)
	}
	if st, _ := get("/restconf/data/example:state?content=config", ""); st != 404 {
		t.Fatalf("state content=config status=%d, want 404", st)
	}
	if st, _ := get("/restconf/data/example:state?content=all", ""); st != 200 {
		t.Fatalf("state content=all status=%d, want 200", st)
	}

	// depth on JSON
	st, d1 := get("/restconf/data/example:cfg?depth=1", "")
	if st != 200 || string(d1) != `{}` {
		t.Fatalf("JSON depth=1 = (%d, %s), want {}", st, d1)
	}
	st, d2 := get("/restconf/data/example:cfg?depth=2", "")
	if st != 200 {
		t.Fatalf("JSON depth=2 status=%d", st)
	}
	var d2Map map[string]any
	if err := json.Unmarshal(d2, &d2Map); err != nil {
		t.Fatal(err)
	}
	bgp2, ok := d2Map["bgp"].(map[string]any)
	if !ok || d2Map["hostname"] != "r1" || len(bgp2) != 0 {
		t.Fatalf("JSON depth=2 unexpected map: %v", d2Map)
	}

	st, d3 := get("/restconf/data/example:cfg?depth=3", "")
	if st != 200 {
		t.Fatalf("JSON depth=3 status=%d", st)
	}
	var d3Map map[string]any
	if err := json.Unmarshal(d3, &d3Map); err != nil {
		t.Fatal(err)
	}
	bgpMap, ok := d3Map["bgp"].(map[string]any)
	if !ok {
		t.Fatalf("JSON depth=3 missing bgp map: %v", d3Map)
	}
	timersMap, ok := bgpMap["timers"].(map[string]any)
	if !ok || bgpMap["router-id"] != "192.0.2.1" || len(timersMap) != 0 {
		t.Fatalf("JSON depth=3 unexpected bgp: %v", bgpMap)
	}

	st, dUnb := get("/restconf/data/example:cfg?depth=unbounded", "")
	if st != 200 || !strings.Contains(string(dUnb), `"keepalive":10`) {
		t.Fatalf("JSON depth=unbounded = (%d, %s)", st, dUnb)
	}

	// depth on XML preserves xmlns:if, prefixed attributes/elements, and whitespace-only leaf text!
	st, xd1 := get("/restconf/data/example:xml-sys?depth=1", MediaTypeXML)
	if st != 200 || strings.Contains(string(xd1), "hostname") || !strings.Contains(string(xd1), `xmlns:if="urn:ietf:params:xml:ns:yang:ietf-interfaces"`) || !strings.Contains(string(xd1), `if:role="core"`) {
		t.Fatalf("XML depth=1 = (%d, %s)", st, xd1)
	}
	st, xd2 := get("/restconf/data/example:xml-sys?depth=2", MediaTypeXML)
	if st != 200 ||
		!strings.Contains(string(xd2), "<hostname>r1</hostname>") ||
		!strings.Contains(string(xd2), "<if:port>eth0</if:port>") ||
		!strings.Contains(string(xd2), "<pad>   </pad>") ||
		strings.Contains(string(xd2), "timezone") {
		t.Fatalf("XML depth=2 lost prefix or whitespace leaf = (%d, %s)", st, xd2)
	}
	var xmlProbe any
	if err := xml.Unmarshal(xd2, &xmlProbe); err != nil {
		t.Fatalf("XML depth=2 produced invalid XML: %v (%s)", err, xd2)
	}

	// fields on JSON:
	// (a) standard nested list
	st, fJSON := get("/restconf/data/example:ifaces?fields=interface(name;mtu)", "")
	if st != 200 || strings.Contains(string(fJSON), "enabled") || !strings.Contains(string(fJSON), `"eth0"`) || !strings.Contains(string(fJSON), `"mtu":9000`) {
		t.Fatalf("JSON fields=interface(name;mtu) = (%d, %s)", st, fJSON)
	}
	// (b) overlapping whole-subtree + sub-selection: fields=interface;interface(name) keeps entire subtree
	st, fOverlapAll := get("/restconf/data/example:ifaces?fields=interface;interface(name)", "")
	if st != 200 || !strings.Contains(string(fOverlapAll), `"enabled":true`) || !strings.Contains(string(fOverlapAll), `"mtu":9000`) {
		t.Fatalf("JSON fields=interface;interface(name) dropped fields = (%d, %s)", st, fOverlapAll)
	}
	// (c) overlapping prefixed + unprefixed tokens merge children: ietf-interfaces:interface(name);interface(mtu)
	st, fOverlapMerge := get("/restconf/data/example:ifaces?fields=ietf-interfaces:interface(name);interface(mtu)", "")
	if st != 200 || !strings.Contains(string(fOverlapMerge), `"eth0"`) || !strings.Contains(string(fOverlapMerge), `"mtu":1500`) || strings.Contains(string(fOverlapMerge), "enabled") {
		t.Fatalf("JSON fields=ietf-interfaces:interface(name);interface(mtu) = (%d, %s)", st, fOverlapMerge)
	}
	// (d) RFC 7951 top-level wrapped resources (both user resource and built-in restconf-state/streams)
	st, fWrapped := get("/restconf/data/ietf-interfaces:interfaces?fields=interface(name)", "")
	if st != 200 || !strings.Contains(string(fWrapped), `"ietf-interfaces:interfaces"`) || !strings.Contains(string(fWrapped), `"eth0"`) || strings.Contains(string(fWrapped), "mtu") {
		t.Fatalf("RFC 7951 wrapped resource fields=interface(name) = (%d, %s)", st, fWrapped)
	}
	st, fStreams := get("/restconf/data/ietf-restconf-monitoring:restconf-state/streams?fields=stream(name)", "")
	if st != 200 || !strings.Contains(string(fStreams), `"NETCONF"`) || strings.Contains(string(fStreams), "replay-support") {
		t.Fatalf("streams monitoring fields=stream(name) = (%d, %s)", st, fStreams)
	}

	st, fXML := get("/restconf/data/example:xml-sys?fields=clock/timezone;pad", MediaTypeXML)
	if st != 200 || strings.Contains(string(fXML), "hostname") || strings.Contains(string(fXML), "ntp") ||
		!strings.Contains(string(fXML), "<timezone>UTC</timezone>") || !strings.Contains(string(fXML), "<pad>   </pad>") {
		t.Fatalf("XML fields=clock/timezone;pad = (%d, %s)", st, fXML)
	}

	// Invalid content, depth, fields, bare key, and unknown query parameters -> 400 Bad Request
	deepFields := strings.Repeat("a(", 70) + "b" + strings.Repeat(")", 70)
	for _, badQ := range []string{
		"content=config&content=all",
		"unknown=1",
		"bareparam",
		"depth=0",
		"depth=65536",
		"depth=-2",
		"depth=abc",
		"depth=1&depth=2",
		"fields=",
		"fields=a()",
		"fields=(a)",
		"fields=a(b",
		"fields=a;;b",
		"fields=a/",
		"fields=1bad",
		"fields=a&fields=b",
		"fields=" + deepFields,
	} {
		st, body := get("/restconf/data/example:cfg?"+badQ, "")
		if st != 400 || !strings.Contains(string(body), "invalid-value") {
			t.Fatalf("query %q -> (%d, %s), want 400 invalid-value", badQ, st, body)
		}
	}
}

func TestSSENotificationsDiscoveryLiveFilterAndReplay(t *testing.T) {
	t.Parallel()

	srv := NewTestTLSServer(t)
	srv.SetToken("sse-token")
	srv.AddStream("alarms", "Critical hardware alarms")
	srv.AddStream("noc/alarms%1", "Escaped slash and percent stream")
	cli := srv.Client()

	authedGet := func(ctx context.Context, pathOrURL, accept string) (*http.Response, error) {
		target := pathOrURL
		if !strings.HasPrefix(target, "http") {
			target = srv.URL + pathOrURL
		}
		req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer sse-token")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		return cli.Do(req)
	}

	// 1. Stream discovery in JSON and XML (RFC 8040 §6.2), including % / stream location round-trip.
	discResp, err := authedGet(t.Context(), "/restconf/data/ietf-restconf-monitoring:restconf-state/streams", MediaTypeJSON)
	if err != nil {
		t.Fatal(err)
	}
	discJSON, _ := io.ReadAll(discResp.Body)
	discResp.Body.Close()
	if discResp.StatusCode != 200 ||
		!strings.Contains(string(discJSON), "/restconf/streams/NETCONF/json") ||
		!strings.Contains(string(discJSON), "/restconf/streams/alarms/xml") ||
		!strings.Contains(string(discJSON), "/restconf/streams/noc%2Falarms%251/json") {
		t.Fatalf("JSON stream discovery = (%d, %s)", discResp.StatusCode, discJSON)
	}

	discXMLResp, err := authedGet(t.Context(), "/restconf/data/ietf-restconf-monitoring:restconf-state/streams", MediaTypeXML)
	if err != nil {
		t.Fatal(err)
	}
	discXML, _ := io.ReadAll(discXMLResp.Body)
	discXMLResp.Body.Close()
	var parsedXML struct {
		XMLName xml.Name `xml:"urn:ietf:params:xml:ns:yang:ietf-restconf-monitoring streams"`
		Streams []struct {
			Name string `xml:"name"`
		} `xml:"stream"`
	}
	if discXMLResp.StatusCode != 200 || xml.Unmarshal(discXML, &parsedXML) != nil || len(parsedXML.Streams) != 3 {
		t.Fatalf("XML stream discovery = (%d, %s)", discXMLResp.StatusCode, discXML)
	}

	// Verify HEAD on escaped stream name with '/' and '%' succeeds (single PathUnescape via EscapedPath).
	escHeadReq, _ := http.NewRequest("HEAD", srv.URL+"/restconf/streams/noc%2Falarms%251/json", nil)
	escHeadReq.Header.Set("Authorization", "Bearer sse-token")
	escHeadResp, err := cli.Do(escHeadReq)
	if err != nil {
		t.Fatal(err)
	}
	escHeadResp.Body.Close()
	if escHeadResp.StatusCode != 200 {
		t.Fatalf("HEAD escaped stream noc%%2Falarms%%251 status = %d, want 200", escHeadResp.StatusCode)
	}

	// 2. Error checks on /streams endpoint (401, 405, 406 including q=0 exclusion, 404, 400).
	unauthResp, err := cli.Get(srv.URL + "/restconf/streams/NETCONF")
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != 401 {
		t.Fatalf("unauth SSE status = %d, want 401", unauthResp.StatusCode)
	}

	postReq, _ := http.NewRequest("POST", srv.URL+"/restconf/streams/NETCONF", nil)
	postReq.Header.Set("Authorization", "Bearer sse-token")
	postResp, err := cli.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != 405 || postResp.Header.Get("Allow") != "GET, HEAD, OPTIONS" {
		t.Fatalf("POST SSE = (%d, Allow=%q), want (405, GET, HEAD, OPTIONS)", postResp.StatusCode, postResp.Header.Get("Allow"))
	}

	// OPTIONS on SSE stream returns 200 OK with Allow: GET, HEAD, OPTIONS (RFC 8040 §4.1 / §6.3).
	optStreamReq, _ := http.NewRequest("OPTIONS", srv.URL+"/restconf/streams/NETCONF", nil)
	optStreamReq.Header.Set("Authorization", "Bearer sse-token")
	optStreamReq.Header.Set("Accept", MediaTypeJSON)
	optStreamResp, err := cli.Do(optStreamReq)
	if err != nil {
		t.Fatal(err)
	}
	optStreamResp.Body.Close()
	if optStreamResp.StatusCode != 200 || optStreamResp.Header.Get("Allow") != "GET, HEAD, OPTIONS" {
		t.Fatalf("OPTIONS SSE = (%d, Allow=%q), want (200, GET, HEAD, OPTIONS)", optStreamResp.StatusCode, optStreamResp.Header.Get("Allow"))
	}

	optStreamQueryReq, _ := http.NewRequest("OPTIONS", srv.URL+"/restconf/streams/NETCONF?filter=eth0", nil)
	optStreamQueryReq.Header.Set("Authorization", "Bearer sse-token")
	optStreamQueryResp, err := cli.Do(optStreamQueryReq)
	if err != nil {
		t.Fatal(err)
	}
	optStreamQueryResp.Body.Close()
	if optStreamQueryResp.StatusCode != 400 {
		t.Fatalf("OPTIONS SSE with query status = %d, want 400", optStreamQueryResp.StatusCode)
	}

	for _, badAcc := range []string{
		MediaTypeJSON,
		"text/event-stream;q=0, */*;q=1",
		"text/*;q=0, */*;q=0.8",
	} {
		badAccResp, err := authedGet(t.Context(), "/restconf/streams/NETCONF", badAcc)
		if err != nil {
			t.Fatal(err)
		}
		badAccResp.Body.Close()
		if badAccResp.StatusCode != 406 {
			t.Fatalf("Accept %q SSE status = %d, want 406", badAcc, badAccResp.StatusCode)
		}
	}

	missingResp, err := authedGet(t.Context(), "/restconf/streams/unknown", MediaTypeEventStream)
	if err != nil {
		t.Fatal(err)
	}
	missingResp.Body.Close()
	if missingResp.StatusCode != 404 {
		t.Fatalf("unknown stream status = %d, want 404", missingResp.StatusCode)
	}

	// stop-time without start-time & unknown SSE query parameter -> 400
	nowStr := url.QueryEscape(time.Now().UTC().Add(-time.Minute).Format(time.RFC3339))
	for _, badStreamQ := range []string{
		"stop-time=" + nowStr,
		"unknown=1",
	} {
		badQResp, err := authedGet(t.Context(), "/restconf/streams/NETCONF?"+badStreamQ, MediaTypeEventStream)
		if err != nil {
			t.Fatal(err)
		}
		badQResp.Body.Close()
		if badQResp.StatusCode != 400 {
			t.Fatalf("SSE query %q status = %d, want 400", badStreamQ, badQResp.StatusCode)
		}
	}

	// HEAD on SSE returns 200 text/event-stream immediately.
	headReq, _ := http.NewRequest("HEAD", srv.URL+"/restconf/streams/NETCONF", nil)
	headReq.Header.Set("Authorization", "Bearer sse-token")
	headResp, err := cli.Do(headReq)
	if err != nil {
		t.Fatal(err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != 200 || headResp.Header.Get("Content-Type") != MediaTypeEventStream {
		t.Fatalf("HEAD SSE = (%d, %q)", headResp.StatusCode, headResp.Header.Get("Content-Type"))
	}

	// 3. Live JSON + filtered XML SSE subscriptions synchronized via WaitForRequest and WaitGroup.
	subCtx, cancelSub := context.WithCancel(t.Context())
	var subWG sync.WaitGroup
	defer func() {
		cancelSub()
		subWG.Wait()
	}()

	jsonEvents := make(chan string, 6)
	xmlEvents := make(chan string, 6)

	readSSEEvents := func(r io.Reader, out chan<- string) {
		sc := bufio.NewScanner(r)
		var dataLines []string
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if len(dataLines) > 0 {
					out <- strings.Join(dataLines, "\n")
					dataLines = nil
				}
				continue
			}
			if after, ok := strings.CutPrefix(line, "data: "); ok {
				dataLines = append(dataLines, after)
			}
		}
	}

	subWG.Add(2)
	go func() {
		defer subWG.Done()
		resp, err := authedGet(subCtx, "/restconf/streams/NETCONF/json", MediaTypeEventStream)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		readSSEEvents(resp.Body, jsonEvents)
	}()

	go func() {
		defer subWG.Done()
		resp, err := authedGet(subCtx, "/restconf/streams/NETCONF/xml?filter=eth0", MediaTypeEventStream)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		readSSEEvents(resp.Body, xmlEvents)
	}()

	_, err = srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
		return r.Path == "/restconf/streams/NETCONF/json" && r.StatusCode == 200
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.WaitForRequest(t.Context(), func(r RecordedRequest) bool {
		return r.Path == "/restconf/streams/NETCONF/xml" && r.StatusCode == 200
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.StreamSubscribers("NETCONF"); got != 2 {
		t.Fatalf("StreamSubscribers(NETCONF) = %d, want 2", got)
	}

	beforeFirst := time.Now().UTC().Add(-time.Second)
	// First event mentions eth1 (matches unfiltered JSON subscriber only).
	if n := srv.Notify([]byte(`{"example:link-down":{"if-name":"eth1"}}`)); n != 1 {
		t.Fatalf("Notify(eth1) delivered to %d subscribers, want 1", n)
	}
	// Second event includes JSON array, invalid XML NCName key, and pre-wrapped ietf-restconf:notification.
	if n := srv.Notify([]byte(`{"ietf-restconf:notification":{"example:link-up":{"if-name":"eth0","ports":[80,443],"bad><tag":"safe"}}}`)); n != 2 {
		t.Fatalf("Notify(eth0) delivered to %d subscribers, want 2", n)
	}
	// Third event exercises XML prolog <?xml ...?> + <notification-custom> + bare '\r' line breaks.
	if n := srv.Notify([]byte("<?xml version=\"1.0\"?>\r<notification-custom><if>eth0</if>\r<note>cr</note></notification-custom>")); n != 2 {
		t.Fatalf("Notify(notification-custom) delivered to %d subscribers, want 2", n)
	}

	ev1 := <-jsonEvents
	ev2 := <-jsonEvents
	ev3 := <-jsonEvents
	if !strings.Contains(ev1, `"ietf-restconf:notification"`) || !strings.Contains(ev1, `"eth1"`) || !strings.Contains(ev1, `"eventTime"`) {
		t.Fatalf("unexpected JSON SSE event 1: %s", ev1)
	}
	if !strings.Contains(ev2, `"eth0"`) || !strings.Contains(ev2, `"eventTime"`) {
		t.Fatalf("unexpected JSON SSE event 2: %s", ev2)
	}
	if !strings.Contains(ev3, "notification-custom") {
		t.Fatalf("unexpected JSON SSE event 3: %s", ev3)
	}

	xev1 := <-xmlEvents
	if !strings.Contains(xev1, `xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"`) ||
		!strings.Contains(xev1, "<if-name>eth0</if-name>") ||
		!strings.Contains(xev1, "<ports>80</ports><ports>443</ports>") ||
		!strings.Contains(xev1, `<field name="bad&gt;&lt;tag">safe</field>`) {
		t.Fatalf("unexpected XML SSE event 1: %s", xev1)
	}
	var xProbe1 any
	if err := xml.Unmarshal([]byte(xev1), &xProbe1); err != nil {
		t.Fatalf("XML SSE event 1 is not well-formed XML: %v\n%s", err, xev1)
	}

	xev2 := <-xmlEvents
	if strings.Contains(xev2, "<?xml") || !strings.Contains(xev2, "<notification-custom>") || strings.Contains(xev2, "\r") {
		t.Fatalf("unexpected XML SSE event 2 (prolog, notification-custom, or bare CR leaked): %q", xev2)
	}
	var xProbe2 any
	if err := xml.Unmarshal([]byte(xev2), &xProbe2); err != nil {
		t.Fatalf("XML SSE event 2 is not well-formed XML: %v\n%s", err, xev2)
	}

	cancelSub()
	subWG.Wait()

	// 4. Bounded historical replay with unencoded '+08:00' timezone offset in query string!
	plus8 := time.FixedZone("CST", 8*3600)
	afterAll := time.Now().UTC()
	replayURL := "/restconf/streams/NETCONF?start-time=" + beforeFirst.In(plus8).Format(time.RFC3339Nano) +
		"&stop-time=" + afterAll.In(plus8).Format(time.RFC3339Nano)
	repResp, err := authedGet(t.Context(), replayURL, MediaTypeEventStream)
	if err != nil {
		t.Fatal(err)
	}
	repRaw, err := io.ReadAll(repResp.Body)
	repResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if repResp.StatusCode != 200 || !strings.Contains(string(repRaw), `"eth1"`) || !strings.Contains(string(repRaw), `"eth0"`) {
		t.Fatalf("bounded replay with +08:00 offset failed (%d):\n%s", repResp.StatusCode, repRaw)
	}
}

func TestWave3Round2EdgeCases(t *testing.T) {
	t.Parallel()

	// 1. High 1: OnRequest hook edits (StatusCode, ResponseBody, lowercase standard headers, custom ETag, custom headers)
	// survive reprepareDatastoreWrite when writeGen advances, and turn into clean error responses on conflict without duplicate headers.
	srv := NewTestServer(t)
	cli := srv.Client()

	srv.SetOnRequest(func(ex *Exchange) {
		if ex.Method == "PUT" && ex.Path == "/restconf/data/example:hooked" {
			// Advance writeGen inside OnRequest while mutating response fields directly.
			srv.SetResource("example:side-effect", []byte(`{"ok":true}`))
			ex.StatusCode = http.StatusAccepted
			ex.ResponseBody = []byte(`{"accepted":true}`)
			ex.ResponseHeaders["Content-Type"] = []string{MediaTypeJSON}
			ex.ResponseHeaders["cache-control"] = []string{"no-store"}
			ex.ResponseHeaders["ETag"] = []string{`"hook-etag"`}
			ex.ResponseHeaders["X-Hook"] = []string{"preserved"}
		}
		if ex.Method == "POST" && ex.Path == "/restconf/data/example:conflict" {
			// Turn a pending 201 POST into a 409 Conflict during OnRequest.
			srv.SetResource("example:conflict", []byte(`{"winner":"hook"}`))
			ex.StatusCode = http.StatusAccepted
			ex.ResponseBody = []byte(`{"stale":true}`)
			ex.ResponseHeaders["cache-control"] = []string{"no-store"}
			ex.ResponseHeaders["X-Hook-Conflict"] = []string{"kept"}
		}
	})

	putReq, _ := http.NewRequest("PUT", srv.URL+"/restconf/data/example:hooked", strings.NewReader(`{"v":1}`))
	putReq.Header.Set("Content-Type", MediaTypeJSON)
	putResp, err := cli.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusAccepted || string(putBody) != `{"accepted":true}` {
		t.Fatalf("hooked PUT = (%d, %s), want 202 accepted", putResp.StatusCode, putBody)
	}
	if gotCC := putResp.Header.Values("Cache-Control"); len(gotCC) != 1 || gotCC[0] != "no-store" {
		t.Fatalf("hooked PUT Cache-Control values = %v, want [no-store]", gotCC)
	}
	if gotETag := putResp.Header.Get("ETag"); gotETag != `"hook-etag"` {
		t.Fatalf("hooked PUT ETag = %q, want hook-etag", gotETag)
	}
	if gotX := putResp.Header.Get("X-Hook"); gotX != "preserved" {
		t.Fatalf("hooked PUT X-Hook = %q, want preserved", gotX)
	}
	if data, ok := srv.Resource("example:hooked"); !ok || string(data) != `{"v":1}` {
		t.Fatalf("hooked PUT resource = (%v, %s)", ok, data)
	}

	postReq, _ := http.NewRequest("POST", srv.URL+"/restconf/data/example:conflict", strings.NewReader(`{"winner":"client"}`))
	postReq.Header.Set("Content-Type", MediaTypeJSON)
	postResp, err := cli.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusConflict || !strings.Contains(string(postBody), "data-exists") {
		t.Fatalf("conflicted POST = (%d, %s), want 409 data-exists", postResp.StatusCode, postBody)
	}
	if gotCC := postResp.Header.Values("Cache-Control"); len(gotCC) != 1 || gotCC[0] != "no-cache" {
		t.Fatalf("conflicted POST Cache-Control values = %v, want [no-cache]", gotCC)
	}
	if gotLoc := postResp.Header.Get("Location"); gotLoc != "" {
		t.Fatalf("conflicted POST leaked Location = %q", gotLoc)
	}
	if gotX := postResp.Header.Get("X-Hook-Conflict"); gotX != "kept" {
		t.Fatalf("conflicted POST X-Hook-Conflict = %q, want kept", gotX)
	}
	srv.SetOnRequest(nil)

	// 2. Medium 3: RFC 7951 list-entry single-element array wrapper unwrapping in intra-JSON YANG Patch.
	srv.SetResource("ietf-interfaces:interfaces/interface=eth0", []byte(`{"ietf-interfaces:interface":[{"name":"eth0","mtu":1500,"enabled":true}]}`))
	listPatch := `{"ietf-yang-patch:yang-patch":{"patch-id":"list-wrap-1","edit":[` +
		`{"edit-id":"e1","operation":"replace","target":"/mtu","value":{"mtu":9000}},` +
		`{"edit-id":"e2","operation":"delete","target":"/enabled"}` +
		`]}}`
	ypReq, _ := http.NewRequest("PATCH", srv.URL+"/restconf/data/ietf-interfaces:interfaces/interface=eth0", strings.NewReader(listPatch))
	ypReq.Header.Set("Content-Type", MediaTypeYANGPatchJSON)
	ypResp, err := cli.Do(ypReq)
	if err != nil {
		t.Fatal(err)
	}
	ypRaw, _ := io.ReadAll(ypResp.Body)
	ypResp.Body.Close()
	if ypResp.StatusCode != 200 {
		t.Fatalf("RFC 7951 list-entry YANG Patch = (%d, %s)", ypResp.StatusCode, ypRaw)
	}
	wrappedData, _ := srv.Resource("ietf-interfaces:interfaces/interface=eth0")
	if !strings.Contains(string(wrappedData), `"ietf-interfaces:interface":[{`) ||
		!strings.Contains(string(wrappedData), `"mtu":9000`) ||
		strings.Contains(string(wrappedData), `"enabled"`) {
		t.Fatalf("unexpected patched list-entry resource: %s", wrappedData)
	}

	// 3. Medium 4: XML element prefix coexistence with default xmlns + xml:lang / xml:space preservation.
	srv.SetResource("example:prefixed-xml", []byte(
		`<a:root xmlns="urn:default" xmlns:a="urn:a" xml:lang="en" xml:space="preserve">`+
			`<a:title xml:lang="zh-TW">路由器</a:title>`+
			`<plain><leaf>v</leaf></plain>`+
			`</a:root>`,
	))
	for _, q := range []string{"depth=2", "fields=title;plain/leaf"} {
		xReq, _ := http.NewRequest("GET", srv.URL+"/restconf/data/example:prefixed-xml?"+q, nil)
		xReq.Header.Set("Accept", MediaTypeXML)
		xResp, err := cli.Do(xReq)
		if err != nil {
			t.Fatal(err)
		}
		xRaw, _ := io.ReadAll(xResp.Body)
		xResp.Body.Close()
		if xResp.StatusCode != 200 {
			t.Fatalf("prefixed XML %s status = %d (%s)", q, xResp.StatusCode, xRaw)
		}
		xStr := string(xRaw)
		if !strings.HasPrefix(xStr, "<a:root ") ||
			!strings.Contains(xStr, `xml:lang="en"`) ||
			!strings.Contains(xStr, `xml:space="preserve"`) ||
			!strings.Contains(xStr, `<a:title xml:lang="zh-TW">路由器</a:title>`) {
			t.Fatalf("prefixed XML %s lost prefix or xml:lang: %s", q, xStr)
		}
		var probe struct {
			XMLName xml.Name
		}
		if err := xml.Unmarshal(xRaw, &probe); err != nil || probe.XMLName.Space != "urn:a" || probe.XMLName.Local != "root" {
			t.Fatalf("prefixed XML %s unmarshal = (%+v, %v)\n%s", q, probe.XMLName, err, xStr)
		}
	}

	// 4. Medium 5: Read-only query parameters (content, depth including depth=unbounded, fields) rejected on writes & OPTIONS.
	srv.SetResource("example:qguard", []byte(`{"a":1}`))
	for _, m := range []string{"OPTIONS", "POST", "PUT", "PATCH", "DELETE"} {
		for _, q := range []string{"content=config", "depth=1", "depth=unbounded", "fields=a"} {
			var body io.Reader
			if m == "POST" || m == "PUT" || m == "PATCH" {
				body = strings.NewReader(`{"a":2}`)
			}
			qReq, _ := http.NewRequest(m, srv.URL+"/restconf/data/example:qguard?"+q, body)
			qReq.Header.Set("Content-Type", MediaTypeJSON)
			qResp, err := cli.Do(qReq)
			if err != nil {
				t.Fatal(err)
			}
			qRaw, _ := io.ReadAll(qResp.Body)
			qResp.Body.Close()
			if qResp.StatusCode != 400 || !strings.Contains(string(qRaw), "invalid-value") {
				t.Fatalf("%s ?%s = (%d, %s), want 400 invalid-value", m, q, qResp.StatusCode, qRaw)
			}
		}
	}

	// 5. Medium 7: /.well-known/host-meta escapes XML special characters in RootPath.
	xrdSrv := NewUnstartedServer()
	xrdSrv.t = t
	xrdSrv.RootPath = `/rest&conf"v1<2>`
	xrdSrv.Start()
	defer xrdSrv.Close()
	xrdResp, err := xrdSrv.Client().Get(xrdSrv.URL + "/.well-known/host-meta")
	if err != nil {
		t.Fatal(err)
	}
	xrdRaw, _ := io.ReadAll(xrdResp.Body)
	xrdResp.Body.Close()
	var parsedXRD struct {
		Link struct {
			Href string `xml:"href,attr"`
		} `xml:"Link"`
	}
	if xrdResp.StatusCode != 200 || xml.Unmarshal(xrdRaw, &parsedXRD) != nil || parsedXRD.Link.Href != `/rest&conf"v1<2>` {
		t.Fatalf("escaped host-meta XRD = (%d, href=%q, raw=%s)", xrdResp.StatusCode, parsedXRD.Link.Href, xrdRaw)
	}

	// 6. Low 1: >53-bit integer precision preserved across secondary YANG Patch, plain JSON PATCH, ?fields, ?depth, SSE, and stringifyJSONScalar.
	if got := stringifyJSONScalar(float64(1 << 63)); got != "9223372036854776000" {
		t.Fatalf("stringifyJSONScalar(2^63) = %q, want 9223372036854776000 (not saturated MaxInt64 or negative MinInt64)", got)
	}
	const big1 = "9007199254740993"
	const big2 = "18446744073709551615"
	srv.SetResource("example:bigints", []byte(`{"id":`+big1+`,"nested":{"counter":`+big2+`,"drop":1}}`))

	// Secondary YANG Patch edit must not lose big1/big2 precision.
	bigYANGPatch := `{"ietf-yang-patch:yang-patch":{"patch-id":"big-1","edit":[` +
		`{"edit-id":"e1","operation":"merge","target":"/","value":{"extra":42}}` +
		`]}}`
	bpReq, _ := http.NewRequest("PATCH", srv.URL+"/restconf/data/example:bigints", strings.NewReader(bigYANGPatch))
	bpReq.Header.Set("Content-Type", MediaTypeYANGPatchJSON)
	bpResp, err := cli.Do(bpReq)
	if err != nil {
		t.Fatal(err)
	}
	bpResp.Body.Close()
	if bpResp.StatusCode != 200 {
		t.Fatalf("bigint YANG Patch status = %d", bpResp.StatusCode)
	}

	// Plain JSON PATCH must also preserve big1/big2 precision.
	pjReq, _ := http.NewRequest("PATCH", srv.URL+"/restconf/data/example:bigints", strings.NewReader(`{"extra":99}`))
	pjReq.Header.Set("Content-Type", MediaTypeJSON)
	pjResp, err := cli.Do(pjReq)
	if err != nil {
		t.Fatal(err)
	}
	pjResp.Body.Close()
	if pjResp.StatusCode != 204 {
		t.Fatalf("bigint plain PATCH status = %d", pjResp.StatusCode)
	}

	for _, q := range []string{"fields=id;nested(counter)", "depth=3"} {
		bGet, err := cli.Get(srv.URL + "/restconf/data/example:bigints?" + q)
		if err != nil {
			t.Fatal(err)
		}
		bRaw, _ := io.ReadAll(bGet.Body)
		bGet.Body.Close()
		if bGet.StatusCode != 200 || !strings.Contains(string(bRaw), big1) || !strings.Contains(string(bRaw), big2) {
			t.Fatalf("bigint GET ?%s lost precision: (%d, %s)", q, bGet.StatusCode, bRaw)
		}
	}

	sseJSON := formatNotificationPayload(formatJSON, time.Unix(0, 0).UTC(), []byte(`{"example:ev":{"seq":`+big1+`}}`))
	sseXML := formatNotificationPayload(formatXML, time.Unix(0, 0).UTC(), []byte(`{"example:ev":{"seq":`+big1+`}}`))
	if !strings.Contains(string(sseJSON), big1) || !strings.Contains(string(sseXML), "<seq>"+big1+"</seq>") {
		t.Fatalf("SSE bigint formatting lost precision:\njson=%s\nxml=%s", sseJSON, sseXML)
	}

	// 7. Low 2: XML whole-resource YANG Patch merge with multiple repeated siblings preserves all new siblings.
	srv.SetResource("example:xml-ntp", []byte(`<system xmlns="urn:sys"><hostname>r1</hostname><ntp>192.0.2.1</ntp></system>`))
	xmlMergePatch := `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
		`<patch-id>xml-multi-sib</patch-id>` +
		`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/</target>` +
		`<value><system xmlns="urn:sys"><ntp>192.0.2.2</ntp><ntp>192.0.2.3</ntp></system></value>` +
		`</edit></yang-patch>`
	xmpReq, _ := http.NewRequest("PATCH", srv.URL+"/restconf/data/example:xml-ntp", strings.NewReader(xmlMergePatch))
	xmpReq.Header.Set("Content-Type", MediaTypeYANGPatchXML)
	xmpReq.Header.Set("Accept", MediaTypeXML)
	xmpResp, err := cli.Do(xmpReq)
	if err != nil {
		t.Fatal(err)
	}
	xmpResp.Body.Close()
	if xmpResp.StatusCode != 200 {
		t.Fatalf("XML multi-sibling YANG Patch status = %d", xmpResp.StatusCode)
	}
	gotNTP, _ := srv.Resource("example:xml-ntp")
	if !strings.Contains(string(gotNTP), "<ntp>192.0.2.1</ntp><ntp>192.0.2.2</ntp><ntp>192.0.2.3</ntp>") {
		t.Fatalf("XML multi-sibling merge result = %s", gotNTP)
	}
}
