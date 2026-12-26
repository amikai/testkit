package restconftest

import (
	"fmt"
	"testing"
)

func yangPatchJSON(op, target, value string) string {
	if value != "" {
		value = `,"value":` + value
	}
	return fmt.Sprintf(`{"ietf-yang-patch:yang-patch":{"patch-id":"p","edit":[{"edit-id":"e1","operation":%q,"target":%q%s}]}}`, op, target, value)
}

func yangPatchXML(op, target, value string) string {
	if value != "" {
		value = "<value>" + value + "</value>"
	}
	return `<yang-patch xmlns="` + yangPatchXMLNS + `"><patch-id>p</patch-id><edit><edit-id>e1</edit-id><operation>` +
		op + `</operation><target>` + target + `</target>` + value + `</edit></yang-patch>`
}

func TestYANGPatchMergeKeepsListEntries(t *testing.T) {
	t.Parallel()
	const path = "example:box"
	const jsonSeed = `{"example:box":{"item":[{"id":1,"name":"eth0","v":1},{"id":2,"name":"eth1","v":2}],"tag":["a","b"]}}`
	for _, tc := range []struct {
		name, seed, media, patch string
		keys                     []string
		want                     string
	}{
		{
			name: "JSON entry with the same key", seed: jsonSeed, media: MediaTypeYANGPatchJSON,
			patch: yangPatchJSON("merge", "/", `{"example:box":{"item":[{"name":"eth0","v":9}]}}`),
			want:  `{"example:box":{"item":[{"id":1,"name":"eth0","v":9},{"id":2,"name":"eth1","v":2}],"tag":["a","b"]}}`,
		},
		{
			name: "JSON new entry and leaf-list value", seed: jsonSeed, media: MediaTypeYANGPatchJSON,
			patch: yangPatchJSON("merge", "/", `{"example:box":{"item":[{"name":"eth2"}],"tag":["b","c"]}}`),
			want:  `{"example:box":{"item":[{"id":1,"name":"eth0","v":1},{"id":2,"name":"eth1","v":2},{"name":"eth2"}],"tag":["a","b","c"]}}`,
		},
		{
			name: "JSON entry named by the only key it carries", seed: jsonSeed, media: MediaTypeYANGPatchJSON,
			patch: yangPatchJSON("merge", "/item", `{"item":[{"id":2,"v":9}]}`),
			want:  `{"example:box":{"item":[{"id":1,"name":"eth0","v":1},{"id":2,"name":"eth1","v":9}],"tag":["a","b"]}}`,
		},
		{
			name: "JSON configured key", seed: jsonSeed, media: MediaTypeYANGPatchJSON, keys: []string{"id"},
			patch: yangPatchJSON("merge", "/", `{"item":[{"id":2,"name":"renamed"}]}`),
			want:  `{"example:box":{"item":[{"id":1,"name":"eth0","v":1},{"id":2,"name":"renamed","v":2}],"tag":["a","b"]}}`,
		},
		{
			name: "XML into a JSON list", seed: jsonSeed, media: MediaTypeYANGPatchXML,
			patch: yangPatchXML("merge", "/", `<box xmlns="urn:example"><item><name>eth0</name><v>9</v></item><tag>b</tag></box>`),
			want:  `{"example:box":{"item":[{"id":1,"name":"eth0","v":9},{"id":2,"name":"eth1","v":2}],"tag":["a","b"]}}`,
		},
		{
			name: "empty XML elements into JSON", media: MediaTypeYANGPatchXML,
			seed:  `{"example:box":{"flag":[null],"item":[{"name":"eth0"}],"sub":{"v":1}}}`,
			patch: yangPatchXML("merge", "/", `<box xmlns="urn:example"><flag/><item/><sub/></box>`),
			want:  `{"example:box":{"flag":[null],"item":[{"name":"eth0"}],"sub":{"v":1}}}`,
		},
		{
			name: "XML sole sibling with another key", media: MediaTypeYANGPatchXML,
			seed:  `<box xmlns="urn:example"><item><name>eth0</name><v>1</v></item></box>`,
			patch: yangPatchXML("merge", "/", `<box xmlns="urn:example"><item><name>eth1</name></item></box>`),
			want:  `<box xmlns="urn:example"><item><name>eth0</name><v>1</v></item><item><name>eth1</name></item></box>`,
		},
		{
			name: "XML repeated siblings", media: MediaTypeYANGPatchXML,
			seed:  `<box xmlns="urn:example"><item><name>eth0</name><v>1</v></item><item><name>eth1</name><v>2</v></item></box>`,
			patch: yangPatchXML("merge", "/", `<box xmlns="urn:example"><item><name>eth1</name><v>9</v></item><item><name>eth2</name></item></box>`),
			want:  `<box xmlns="urn:example"><item><name>eth0</name><v>1</v></item><item><name>eth1</name><v>9</v></item><item><name>eth2</name></item></box>`,
		},
		{
			name: "XML container declared unkeyed", media: MediaTypeYANGPatchXML, keys: []string{},
			seed:  `<box xmlns="urn:example"><item><name>old</name><v>1</v></item></box>`,
			patch: yangPatchXML("merge", "/", `<box xmlns="urn:example"><item><name>new</name></item></box>`),
			want:  `<box xmlns="urn:example"><item><name>new</name><v>1</v></item></box>`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(t)
			if tc.keys != nil {
				srv.SetListKeys("example:item", tc.keys...)
			}
			srv.SetResource(path, []byte(tc.seed))
			resp, body := doRequest(t, srv, "PATCH", "/restconf/data/"+path, tc.media, tc.patch)
			if resp.StatusCode != 200 {
				t.Fatalf("PATCH = %d %s", resp.StatusCode, body)
			}
			if got, _ := srv.Resource(path); string(got) != tc.want {
				t.Errorf("stored\n got %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestChildNamedLikeItsResource(t *testing.T) {
	t.Parallel()
	const url = "/restconf/data/example:g"
	for _, tc := range []struct{ name, seed, want, fields string }{
		{"wrapped", `{"example:g":{"g":1,"other":2}}`, `{"example:g":{"other":2}}`, `{"example:g":{"g":1}}`},
		{"unwrapped", `{"g":1,"other":2}`, `{"other":2}`, `{"g":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(t)
			srv.SetResource("example:g", []byte(tc.seed))
			if _, body := doRequest(t, srv, "GET", url+"?fields=g", "", ""); body != tc.fields {
				t.Errorf("GET ?fields=g = %s, want %s", body, tc.fields)
			}
			resp, body := doRequest(t, srv, "PATCH", url, MediaTypeYANGPatchJSON, yangPatchJSON("delete", "/g", ""))
			if got, _ := srv.Resource("example:g"); resp.StatusCode != 200 || string(got) != tc.want {
				t.Errorf("delete /g = %d %s, stored %s, want %s", resp.StatusCode, body, got, tc.want)
			}
		})
	}
	t.Run("own name without such a child", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetResource("example:g", []byte(`{"example:g":{"other":2}}`))
		if _, body := doRequest(t, srv, "GET", url+"?fields=g", "", ""); body != `{"example:g":{"other":2}}` {
			t.Errorf("GET ?fields=g = %s", body)
		}
	})
}

func TestYANGPatchRemove(t *testing.T) {
	t.Parallel()
	const url = "/restconf/data/example:box"
	const seed = `{"example:box":{"item":[{"name":"a"}],"v":1}}`
	for _, tc := range []struct {
		op, target string
		status     int
		want       string
	}{
		{"remove", "/nope/x", 200, seed},
		{"remove", "/item=nope/x", 200, seed},
		{"delete", "/nope/x", 404, seed},
		{"delete", "/item=nope/x", 404, seed},
		{"remove", "/item=a", 200, `{"example:box":{"v":1}}`},
		{"delete", "/item=a", 200, `{"example:box":{"v":1}}`},
	} {
		t.Run(tc.op+" "+tc.target, func(t *testing.T) {
			srv := NewServer(t)
			before := srv.SetResource("example:box", []byte(seed))
			resp, body := doRequest(t, srv, "PATCH", url, MediaTypeYANGPatchJSON, yangPatchJSON(tc.op, tc.target, ""))
			if resp.StatusCode != tc.status {
				t.Fatalf("PATCH = %d %s, want %d", resp.StatusCode, body, tc.status)
			}
			if got, _ := srv.Resource("example:box"); string(got) != tc.want {
				t.Errorf("stored %s, want %s", got, tc.want)
			}
			get, _ := doRequest(t, srv, "GET", url, "", "")
			if changed := get.Header.Get("ETag") != before; changed != (tc.want != seed) {
				t.Errorf("ETag changed = %v", changed)
			}
		})
	}
}
