package restconftest

import (
	"encoding/xml"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPlainPatch(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	client := srv.Client()
	url := srv.URL + "/restconf/data/example:config"
	do := func(t *testing.T, method, media, body, etag string, wantStatus int) (string, string) {
		t.Helper()
		req, err := http.NewRequest(method, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if method == "GET" {
			req.Header.Set("Accept", media)
		} else {
			req.Header.Set("Content-Type", media)
		}
		if etag != "" {
			req.Header.Set("If-Match", etag)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != wantStatus {
			t.Fatalf("%s %s status = %d, want %d: %s", method, media, resp.StatusCode, wantStatus, data)
		}
		if method == "GET" && resp.Header.Get("Content-Type") != media {
			t.Fatalf("GET Content-Type = %q, want %q", resp.Header.Get("Content-Type"), media)
		}
		return string(data), resp.Header.Get("ETag")
	}

	const base = `<config xmlns="urn:example"><system><name>old</name><mtu>1500</mtu></system></config>`
	t.Run("invalid-post", func(t *testing.T) {
		for _, tail := range []string{"trailing", "<second/>"} {
			do(t, "POST", MediaTypeXML, base+tail, "", 400)
		}
	})
	_, before := do(t, "PUT", MediaTypeXML, base, "", 201)
	_, after := do(t, "PATCH", MediaTypeXML+"; charset=utf-8",
		`<x:config xmlns:x="urn:example"><x:system><x:name>new</x:name><x:up>true</x:up></x:system></x:config>`, before, 204)
	got, tag := do(t, "GET", MediaTypeXML, "", "", 200)
	const want = `<config xmlns="urn:example"><system><name>new</name><mtu>1500</mtu><up>true</up></system></config>`
	if got != want || after == "" || after == before || tag != after {
		t.Fatalf("GET = %s, ETags PUT/PATCH/GET = %q/%q/%q", got, before, after, tag)
	}

	for _, tc := range []struct {
		name, media, patch string
		status             int
	}{
		{"root", MediaTypeXML, `<other xmlns="urn:example"/>`, 400},
		{"namespace", MediaTypeXML, `<config xmlns="urn:other"><name>wrong</name></config>`, 400},
		{"unclosed", MediaTypeXML, `<config xmlns="urn:example">`, 400},
		{"trailing", MediaTypeXML, `<config xmlns="urn:example"/>invalid`, 400},
		{"wrong-format", MediaTypeJSON, `{"name":"wrong"}`, 400},
		{"wrong-body", MediaTypeJSON, base, 400},
		{"stale", MediaTypeXML, base, 412},
	} {
		t.Run(tc.name, func(t *testing.T) {
			match := after
			if tc.status == 412 {
				match = before
			}
			do(t, "PATCH", tc.media, tc.patch, match, tc.status)
			if data, etag := do(t, "GET", MediaTypeXML, "", "", 200); data != want || etag != after {
				t.Fatalf("rejected PATCH changed resource to %s, ETag %q", data, etag)
			}
		})
	}

	t.Run("invalid-put", func(t *testing.T) {
		for _, tail := range []string{"trailing", "<second/>"} {
			do(t, "PUT", MediaTypeXML, base+tail, "", 400)
		}
		if data, etag := do(t, "GET", MediaTypeXML, "", "", 200); data != want || etag != after {
			t.Fatalf("invalid PUT changed resource to %s, ETag %q", data, etag)
		}
	})

	t.Run("cross-document-namespaces", func(t *testing.T) {
		do(t, "PUT", MediaTypeXML, `<config xmlns="urn:example" xmlns:ns1="urn:reserved"><name>old</name></config>`, "", 204)
		patch := `<x:config xmlns:x="urn:example" xmlns:ext="urn:ext">
			<local>1</local>
			<ext:box xmlns="urn:inner"><k>1</k></ext:box>
			<x:up ext:flag="1" ext:other="2">true</x:up>
		</x:config>`
		do(t, "PATCH", MediaTypeXML, patch, "", 204)
		do(t, "PATCH", MediaTypeXML, `<x:config xmlns:x="urn:example"><local>2</local></x:config>`, "", 204)
		data, _ := do(t, "GET", MediaTypeXML, "", "", 200)
		var result struct {
			Locals []struct {
				XMLName xml.Name
				Text    string `xml:",chardata"`
			} `xml:"local"`
			Box struct {
				K string `xml:"urn:inner k"`
			} `xml:"urn:ext box"`
			Up struct {
				Flag  string `xml:"urn:ext flag,attr"`
				Other string `xml:"urn:ext other,attr"`
			} `xml:"urn:example up"`
		}
		if err := xml.Unmarshal([]byte(data), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Locals) != 1 || result.Locals[0].XMLName.Space != "" || result.Locals[0].Text != "2" {
			t.Errorf("lost unqualified child or duplicated it: %s", data)
		}
		if result.Box.K != "1" {
			t.Errorf("lost element namespace or inner default namespace: %s", data)
		}
		if result.Up.Flag != "1" || result.Up.Other != "2" {
			t.Errorf("lost attribute namespace: %s", data)
		}
	})

	t.Run("empty-container", func(t *testing.T) {
		do(t, "PUT", MediaTypeXML, base, "", 204)
		do(t, "PATCH", "application/xml", `<config xmlns="urn:example"><system/></config>`, "", 204)
		if data, _ := do(t, "GET", MediaTypeXML, "", "", 200); data != base {
			t.Fatalf("empty container dropped children: %s", data)
		}
	})
	t.Run("same-local-name", func(t *testing.T) {
		do(t, "PUT", MediaTypeXML, `<config><name xmlns="urn:a">1</name><name xmlns="urn:b">2</name></config>`, "", 204)
		want := `<config><name xmlns="urn:a">3</name><name xmlns="urn:b">4</name></config>`
		do(t, "PATCH", "text/xml", want, "", 204)
		if data, _ := do(t, "GET", MediaTypeXML, "", "", 200); data != want {
			t.Fatalf("wrong namespace merge: %s", data)
		}
	})
	t.Run("nested-json", func(t *testing.T) {
		_, tag := do(t, "PUT", MediaTypeJSON, `{"example:config":{"system":{"name":"old","mtu":1500},"id":18446744073709551615}}`, "", 204)
		do(t, "PATCH", MediaTypeJSON, `{"example:config":{"system":{"name":"new"}}}`, tag, 204)
		data, _ := do(t, "GET", MediaTypeJSON, "", "", 200)
		if data != `{"example:config":{"id":18446744073709551615,"system":{"mtu":1500,"name":"new"}}}` {
			t.Fatalf("GET after nested PATCH = %s", data)
		}
	})

	t.Run("distinct-json-modules", func(t *testing.T) {
		do(t, "PUT", MediaTypeJSON, `{"name":"local"}`, "", 204)
		do(t, "PATCH", MediaTypeJSON, `{"other:name":"foreign"}`, "", 204)
		if data, _ := do(t, "GET", MediaTypeJSON, "", "", 200); data != `{"name":"local","other:name":"foreign"}` {
			t.Fatalf("PATCH overwrote unrelated module: %s", data)
		}
	})

	t.Run("leaf-and-siblings", func(t *testing.T) {
		do(t, "PUT", MediaTypeXML, `<config><name>old</name><ntp>a</ntp><ntp>b</ntp></config>`, "", 204)
		do(t, "PATCH", MediaTypeXML, `<config><name/><ntp>b</ntp><ntp>c</ntp></config>`, "", 204)
		data, _ := do(t, "GET", MediaTypeXML, "", "", 200)
		if data != `<config><name></name><ntp>a</ntp><ntp>b</ntp><ntp>c</ntp></config>` {
			t.Fatalf("GET after empty leaf and repeated siblings = %s", data)
		}
	})
	t.Run("replace-array", func(t *testing.T) {
		const original = `{"list":[1,2],"name":"old"}`
		_, tag := do(t, "PUT", MediaTypeJSON, original, "", 204)
		do(t, "PATCH", MediaTypeXML, base, tag, 400)
		if data, got := do(t, "GET", MediaTypeJSON, "", "", 200); data != original || got != tag {
			t.Fatalf("XML PATCH changed JSON to %s, ETag %q", data, got)
		}
		do(t, "PATCH", MediaTypeJSON, `{"list":[3]}`, tag, 204)
		if data, _ := do(t, "GET", MediaTypeJSON, "", "", 200); data != `{"list":[3],"name":"old"}` {
			t.Fatalf("GET after array replacement = %s", data)
		}
	})
}

func TestYANGPatchXMLMergeEdgeCases(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	const path = "/restconf/data/example:interfaces"
	const base = `<interfaces xmlns="urn:example"><interface><name>eth0</name><mtu>1500</mtu></interface></interfaces>`

	do := func(method, contentType, body string, wantStatus int) string {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("Accept", MediaTypeXML)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != wantStatus {
			t.Fatalf("%s status = %d, want %d: %s", method, resp.StatusCode, wantStatus, raw)
		}
		return string(raw)
	}

	// 1. Merging an empty container in YANG Patch XML preserves existing children.
	do("PUT", MediaTypeXML, base, 201)
	emptyContainerPatch := `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
		`<patch-id>p-empty</patch-id>` +
		`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/</target>` +
		`<value><interfaces xmlns="urn:example"><interface/></interfaces></value>` +
		`</edit></yang-patch>`
	do("PATCH", MediaTypeYANGPatchXML, emptyContainerPatch, 200)
	if got := do("GET", "", "", 200); got != base {
		t.Fatalf("empty container YANG Patch XML merge wiped children: got %s, want %s", got, base)
	}

	// 2. Mismatched root element in YANG Patch XML merge returns 400 malformed-message without overwriting resource.
	mismatchPatch := `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
		`<patch-id>p-mismatch</patch-id>` +
		`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/</target>` +
		`<value><wrong-root xmlns="urn:example"><x>1</x></wrong-root></value>` +
		`</edit></yang-patch>`
	errBody := do("PATCH", MediaTypeYANGPatchXML, mismatchPatch, 400)
	if !strings.Contains(errBody, "<error-tag>malformed-message</error-tag>") {
		t.Fatalf("expected malformed-message on mismatched XML root, got: %s", errBody)
	}
	if got := do("GET", "", "", 200); got != base {
		t.Fatalf("rejected mismatched XML root mutated stored resource: got %s, want %s", got, base)
	}

	// 3. Multi-element <value> in YANG Patch XML merge returns 400 malformed-message (not JSON error).
	multiRootPatch := `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
		`<patch-id>p-multi</patch-id>` +
		`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/</target>` +
		`<value><a xmlns="urn:example">1</a><b xmlns="urn:example">2</b></value>` +
		`</edit></yang-patch>`
	multiErr := do("PATCH", MediaTypeYANGPatchXML, multiRootPatch, 400)
	if !strings.Contains(multiErr, "<error-tag>malformed-message</error-tag>") || strings.Contains(multiErr, "JSON") {
		t.Fatalf("unexpected error for multi-element XML value: %s", multiErr)
	}
}
