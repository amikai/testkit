package restconftest

import (
	"strings"
	"testing"
)

func TestPutRejectsOtherNameOrKey(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, path, media, body string
		status                  int
	}{
		{"wrapped entry, other key", "example:item=a", MediaTypeJSON, `{"example:item":[{"name":"b"}]}`, 400},
		{"unwrapped entry, other key", "example:item=a", MediaTypeJSON, `{"name":"b"}`, 400},
		{"two entries", "example:item=a", MediaTypeJSON, `{"example:item":[{"name":"a"},{"name":"b"}]}`, 400},
		{"leaf-list entry, other value", "example:tag=a", MediaTypeJSON, `{"example:tag":["b"]}`, 400},
		{"configured key differs", "example:route=a,1", MediaTypeJSON, `{"example:route":[{"prefix":"a","metric":2}]}`, 400},
		{"other node of the module", "example:sys", MediaTypeJSON, `{"example:other":{}}`, 400},
		{"XML other root", "example:sys", MediaTypeXML, `<other xmlns="urn:example"/>`, 400},
		{"XML other key", "example:item=a", MediaTypeXML, `<item xmlns="urn:example"><name>b</name></item>`, 400},

		{"wrapped entry", "example:item=a", MediaTypeJSON, `{"example:item":[{"name":"a"}]}`, 201},
		{"unwrapped entry", "example:item=a", MediaTypeJSON, `{"name":"a"}`, 201},
		{"unwrapped entry without a key", "example:item=a", MediaTypeJSON, `{"v":1}`, 201},
		{"key is not the inferred one", "example:item=a", MediaTypeJSON, `{"example:item":[{"name":"Alpha","code":"a"}]}`, 201},
		{"leaf-list entry", "example:tag=a", MediaTypeJSON, `{"example:tag":["a"]}`, 201},
		{"configured keys", "example:route=a,1", MediaTypeJSON, `{"example:route":[{"prefix":"a","metric":1}]}`, 201},
		{"unwrapped sole child", "example:sys", MediaTypeJSON, `{"clock":{}}`, 201},
		{"unwrapped child of another module", "example:sys", MediaTypeJSON, `{"other:clock":{}}`, 201},
		{"XML entry", "example:item=a", MediaTypeXML, `<item xmlns="urn:example"><name>a</name></item>`, 201},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(t)
			srv.SetListKeys("example:route", "prefix", "metric")
			resp, body := doRequest(t, srv, "PUT", "/restconf/data/"+tc.path, tc.media, tc.body)
			if resp.StatusCode != tc.status || tc.status == 400 && !strings.Contains(body, "invalid-value") {
				t.Errorf("PUT = %d %s, want %d", resp.StatusCode, body, tc.status)
			}
			if _, stored := srv.Resource(tc.path); stored != (tc.status == 201) {
				t.Errorf("stored = %v after status %d", stored, resp.StatusCode)
			}
		})
	}
}

func TestPutKeepsSeededFixtureLenient(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetResource("example:sys", []byte(`<system><v>1</v></system>`))
	if resp, body := doRequest(t, srv, "PUT", "/restconf/data/example:sys", MediaTypeXML, `<system><v>2</v></system>`); resp.StatusCode != 204 {
		t.Fatalf("PUT = %d %s, want 204", resp.StatusCode, body)
	}
}

func TestYANGPatchRejectsOtherNameOrKey(t *testing.T) {
	t.Parallel()
	const box = `{"example:box":{"item":[{"name":"a","v":1}],"sys":{"v":1}}}`
	for _, tc := range []struct {
		name, path, seed, op, target, value string
		status                              int
	}{
		{"create entry, other key", "example:box", box, "create", "/item=c", `{"item":[{"name":"b"}]}`, 400},
		{"create entry without a key", "example:box", box, "create", "/item=c", `{"item":[{"v":1}]}`, 400},
		{"insert entry, other key", "example:box", box, "insert", "/item=c", `{"item":[{"name":"b"}]}`, 400},
		{"replace changes the key", "example:box", box, "replace", "/item=a", `{"item":[{"name":"b"}]}`, 400},
		{"merge changes the key", "example:box", box, "merge", "/item=a", `{"name":"b"}`, 400},
		{"create container, other name", "example:box", box, "create", "/new", `{"example:other":{}}`, 400},
		{"merge container, other name", "example:box", box, "merge", "/sys", `{"example:other":{}}`, 400},
		{"whole entry, replace changes the key", "example:item=a", `{"example:item":[{"name":"a"}]}`, "replace", "/", `{"example:item":[{"name":"b"}]}`, 400},
		{"whole entry, merge changes the key", "example:item=a", `{"example:item":[{"name":"a"}]}`, "merge", "/", `{"example:item":[{"name":"b"}]}`, 400},
		{"whole container, merge other name", "example:box", box, "merge", "/", `{"example:other":{}}`, 400},

		{"existing entry wins over its value", "example:box", box, "create", "/item=a", `{"item":[{"name":"b"}]}`, 409},
		{"create entry", "example:box", box, "create", "/item=c", `{"item":[{"name":"c"}]}`, 200},
		{"create entry, custom key", "example:box", box, "create", "/item=c", `{"item":[{"code":"c"}]}`, 200},
		{"merge unwrapped leaf", "example:box", box, "merge", "/item=a", `{"v":2}`, 200},
		{"merge child of another module", "example:box", box, "merge", "/sys", `{"other:clock":{}}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(t)
			srv.SetResource(tc.path, []byte(tc.seed))
			resp, body := doRequest(t, srv, "PATCH", "/restconf/data/"+tc.path, MediaTypeYANGPatchJSON, yangPatchJSON(tc.op, tc.target, tc.value))
			if resp.StatusCode != tc.status {
				t.Errorf("PATCH = %d %s, want %d", resp.StatusCode, body, tc.status)
			}
			if got, _ := srv.Resource(tc.path); (string(got) == tc.seed) != (tc.status != 200) {
				t.Errorf("status %d left %s", resp.StatusCode, got)
			}
		})
	}
}
