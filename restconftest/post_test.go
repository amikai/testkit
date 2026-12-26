package restconftest

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPostCreatesChild(t *testing.T) {
	srv := NewServer(t)
	client := srv.Client()
	const parent = "/restconf/data"
	const body = `{"example-jukebox:jukebox":{}}`
	const child = parent + "/example-jukebox:jukebox"
	resp, err := client.Post(srv.URL+parent, MediaTypeJSON, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Location") != child {
		t.Errorf("POST returned %d Location %q, want 201 %q", resp.StatusCode, resp.Header.Get("Location"), child)
	}
	resp, err = client.Get(srv.URL + child)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(data) != body {
		t.Errorf("GET child = %d %s", resp.StatusCode, data)
	}
}

func datastoreRequest(t *testing.T, srv *Server) func(method, path, media, body string, status int, want string) string {
	return func(method, path, media, body string, status int, want string) string {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", media)
		if media == MediaTypeYANGPatchJSON {
			req.Header.Set("Accept", MediaTypeJSON)
		} else {
			req.Header.Set("Accept", media)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		got := string(data)
		if method == "POST" && status == 201 {
			got = resp.Header.Get("Location")
		}
		if resp.StatusCode != status || !strings.Contains(got, want) || (method == "POST" && status == 201 && got != want) {
			t.Fatalf("%s %s = %d %q, want %d containing %q", method, path, resp.StatusCode, got, status, want)
		}
		return resp.Header.Get("ETag")
	}
}

func TestPostDatastore(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetListKeys("example:route", "prefix", "metric")
	const root = "/restconf/data"
	const box = root + "/example-jukebox:jukebox"
	const library = box + "/library"
	const artist = library + "/artist=Foo%20Fighters"
	do := datastoreRequest(t, srv)
	do("POST", root, MediaTypeJSON, `{"example-jukebox:jukebox":{"library":{}}}`, 201, box)
	do("POST", root, MediaTypeJSON, `{"example:other":{}}`, 201, root+"/example:other")
	do("POST", root, MediaTypeJSON, `{"example:other":{}}`, 409, "data-exists")
	before := do("GET", box, MediaTypeJSON, "", 200, `"library":{}`)
	entry := `{"example-jukebox:artist":[{"name":"Foo Fighters"}]}`
	created := do("POST", library, MediaTypeJSON, entry, 201, artist)
	if got := do("GET", artist, MediaTypeJSON, "", 200, "Foo Fighters"); got != created || got == "" {
		t.Fatalf("created ETag %q, GET %q", created, got)
	}
	do("POST", library, MediaTypeJSON, entry, 409, "data-exists")
	do("POST", library, MediaTypeJSON, `{"artist":[{"name":"B"}]}`, 201, library+"/artist=B")
	if after := do("GET", box, MediaTypeJSON, "", 200, `"artist":[{"name":"Foo Fighters"},{"name":"B"}]`); after == before {
		t.Fatal("parent ETag did not change")
	}
	do("GET", root, MediaTypeJSON, "", 200, "Foo Fighters")
	do("PUT", artist, MediaTypeJSON, `{"example-jukebox:artist":[{"name":"Foo Fighters","active":false}]}`, 204, "")
	do("GET", box, MediaTypeJSON, "", 200, `"active":false`)
	do("PATCH", artist, MediaTypeJSON, `{"active":true}`, 204, "")
	do("GET", library, MediaTypeJSON, "", 200, `"active":true`)
	do("DELETE", artist, MediaTypeJSON, "", 204, "")
	do("GET", artist, MediaTypeJSON, "", 404, "data-missing")
	do("GET", library, MediaTypeJSON, "", 200, `"artist":[{"name":"B"}]`)
	do("POST", library, MediaTypeJSON, `{"example:route":[{"metric":12,"prefix":"a/b,+%"}]}`, 201, library+"/example:route=a%2Fb%2C%2B%25,12")
	do("GET", library+"/example:route=a%2Fb%2C%2B%25,12", MediaTypeJSON, "", 200, "a/b,+%")
	do("GET", library+"/example%3Aroute=a%2fb%2c%2b%25,12", MediaTypeJSON, "", 200, "a/b,+%")
	if !srv.DeleteResource("example-jukebox:jukebox/library/artist=B") {
		t.Fatal("DeleteResource missed nested list entry")
	}
	do("GET", library+"/artist=B", MediaTypeJSON, "", 404, "data-missing")
	do("POST", root+"/missing", MediaTypeJSON, `{"child":{}}`, 404, "data-missing")
	for _, bad := range []string{`{}`, `{"a":{},"b":{}}`, `{"a":1,"a":2}`, `{"a/b":{}}`, `{"list":[]}`, `{"list":[{},{}]}`, `{"list":[{"unknown":1}]}`, `{"example:route":[{"prefix":"a"}]}`} {
		do("POST", root, MediaTypeJSON, bad, 400, "malformed-message")
	}
	const ds = "/restconf/ds/ietf-datastores:candidate"
	const xmlBox = ds + "/example-jukebox:jukebox"
	do("POST", ds, MediaTypeXML, `<jukebox xmlns="http://example.com/ns/example-jukebox"><library/></jukebox>`, 201, xmlBox)
	do("POST", xmlBox+"/library", MediaTypeXML, `<album xmlns="http://example.com/ns/example-jukebox"><name>Wasting Light</name><year>2011</year></album>`, 201, xmlBox+"/library/album=Wasting%20Light")
	do("GET", xmlBox+"/library/album=Wasting%20Light", MediaTypeXML, "", 200, "2011")
	do("GET", xmlBox, MediaTypeXML, "", 200, "Wasting Light")
	do("DELETE", xmlBox+"/library/album=Wasting%20Light", MediaTypeXML, "", 204, "")
	do("GET", xmlBox+"/library/album=Wasting%20Light", MediaTypeXML, "", 404, "data-missing")
}

func TestPostRechecksParent(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	const parent = "example:store"
	const body = `{"child":{"v":1}}`
	original := srv.SetResource(parent, []byte(`{"example:store":{}}`))
	post := func(match string, want int) {
		t.Helper()
		req, err := http.NewRequest("POST", srv.URL+"/restconf/data/"+parent, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", MediaTypeJSON)
		if match != "" {
			req.Header.Set("If-Match", match)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("POST status %d, want %d", resp.StatusCode, want)
		}
		if want != 201 && resp.Header.Get("Location") != "" {
			t.Fatal("stale Location on rejected POST")
		}
	}
	srv.SetOnRequest(func(ex *Exchange) {
		srv.SetResource(parent, []byte(`{"example:store":{"sibling":0.00000}}`))
	})
	post(original, 412)
	if _, ok := srv.Resource(parent + "/child"); ok {
		t.Fatal("stale POST stored a child")
	}
	post("", 201)
	if got, _ := srv.Resource(parent); string(got) != `{"example:store":{"child":{"v":1},"sibling":0.00000}}` {
		t.Fatalf("rebased POST stored %s", got)
	}
	srv.SetOnRequest(nil)
	srv.SetResource(parent, []byte(`{"example:store":{}}`))
	if _, ok := srv.Resource(parent + "/child"); ok {
		t.Fatal("child survived parent replacement")
	}
}

func TestDocumentEdits(t *testing.T) {
	t.Parallel()
	const root = "/restconf/data"
	const box = root + "/example:box"

	t.Run("PUT creates inside the parent", func(t *testing.T) {
		do := datastoreRequest(t, NewServer(t))
		before := do("POST", root, MediaTypeJSON, `{"example:box":{}}`, 201, box)
		created := do("PUT", box+"/player", MediaTypeJSON, `{"example:player":{"gap":"0.5"}}`, 201, "")
		if after := do("GET", box, MediaTypeJSON, "", 200, `"player":{"gap":"0.5"}`); after == before || after != created {
			t.Fatalf("ETags before=%q created=%q after=%q", before, created, after)
		}
		do("PUT", box+"/player/song=1", MediaTypeJSON, `{"song":[{"id":1}]}`, 201, "")
		do("GET", box, MediaTypeJSON, "", 200, `"song":[{"id":1}]`)
		do("DELETE", box, MediaTypeJSON, "", 204, "")
		do("GET", box+"/player", MediaTypeJSON, "", 404, "data-missing")
		do("GET", box+"/player/song=1", MediaTypeJSON, "", 404, "data-missing")
	})
	t.Run("XML PUT creates inside the parent", func(t *testing.T) {
		do := datastoreRequest(t, NewServer(t))
		do("POST", root, MediaTypeXML, `<box xmlns="urn:example"/>`, 201, box)
		do("PUT", box+"/player", MediaTypeXML, `<player xmlns="urn:example"><gap>1</gap></player>`, 201, "")
		do("GET", box, MediaTypeXML, "", 200, "<gap>1</gap>")
		do("DELETE", box, MediaTypeXML, "", 204, "")
		do("GET", box+"/player", MediaTypeXML, "", 404, "data-missing")
	})
	t.Run("PATCH preserves the container wrapper", func(t *testing.T) {
		do := datastoreRequest(t, NewServer(t))
		do("POST", root, MediaTypeJSON, `{"example:box":{"library":{}}}`, 201, box)
		do("PATCH", box, MediaTypeJSON, `{"player":{"gap":"0.5"}}`, 204, "")
		do("GET", box+"/library", MediaTypeJSON, "", 200, `{"example:library":{}}`)
		do("GET", root, MediaTypeJSON, "", 200, `{"example:box":{"library":{},"player":{"gap":"0.5"}}}`)
	})
	t.Run("PATCH merges a list entry", func(t *testing.T) {
		do := datastoreRequest(t, NewServer(t))
		const path = root + "/example:ephem=e1"
		do("POST", root, MediaTypeJSON, `{"example:ephem":[{"id":"e1","client":1,"gen":5}]}`, 201, path)
		do("PATCH", path, MediaTypeJSON, `{"example:ephem":[{"id":"e1","client":2}]}`, 204, "")
		do("GET", path, MediaTypeJSON, "", 200, `{"example:ephem":[{"client":2,"gen":5,"id":"e1"}]}`)
	})
	t.Run("PATCH updates a scalar leaf", func(t *testing.T) {
		do := datastoreRequest(t, NewServer(t))
		const leaf = box + "/player/gap"
		do("POST", root, MediaTypeJSON, `{"example:box":{"player":{"gap":"0.5"}}}`, 201, box)
		do("PATCH", leaf, MediaTypeJSON, `{"example:gap":"1.0"}`, 204, "")
		do("GET", box, MediaTypeJSON, "", 200, `"gap":"1.0"`)
		for _, bad := range []string{`{"wrong":2}`, `{"gap":"2","other":1}`, `{"gap":{"inner":1}}`, `{"gap":[null]}`} {
			do("PATCH", leaf, MediaTypeJSON, bad, 400, "")
		}
		do("GET", leaf, MediaTypeJSON, "", 200, `{"example:gap":"1.0"}`)
	})
	t.Run("qualified leaf cannot contain children", func(t *testing.T) {
		do := datastoreRequest(t, NewServer(t))
		do("PUT", box+"/leaf", MediaTypeJSON, `{"example:leaf":"r1"}`, 201, "")
		do("POST", box+"/leaf", MediaTypeJSON, `{"child":{}}`, 400, "invalid-value")
		do("GET", box+"/leaf", MediaTypeJSON, "", 200, `{"example:leaf":"r1"}`)
	})
}

func TestYANGPatchConfiguredKeys(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetListKeys("example:route", "prefix", "metric")
	do := datastoreRequest(t, srv)
	const root = "/restconf/data"
	const parent = root + "/example:routing"
	do("POST", root, MediaTypeJSON, `{"example:routing":{}}`, 201, parent)
	do("POST", parent, MediaTypeJSON, `{"route":[{"prefix":"10.0.0.0/24","metric":20,"cost":1}]}`, 201, parent+"/route=10.0.0.0%2F24,20")
	do("PATCH", parent, MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"p","edit":[
 {"edit-id":"1","operation":"merge","target":"/route=10.0.0.0%2F24,20","value":{"cost":2}}
 ]}}`, 200, "")
	do("GET", parent, MediaTypeJSON, "", 200, `"route":[{"cost":2,"metric":20,"prefix":"10.0.0.0/24"}]`)
	do("PATCH", parent, MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"q","edit":[
 {"edit-id":"1","operation":"insert","target":"/route=a%2Cb,30","where":"before","point":"/route=10.0.0.0%2f24,20","value":{"prefix":"a,b","metric":30,"cost":3}},
 {"edit-id":"2","operation":"replace","target":"/route=a%2Cb,30/cost","value":4}
 ]}}`, 200, "")
	do("GET", parent, MediaTypeJSON, "", 200, `"route":[{"cost":4,"metric":30,"prefix":"a,b"},{"cost":2,"metric":20,"prefix":"10.0.0.0/24"}]`)
}

func TestYANGPatchEscapedModule(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetListKeys("example:route", "prefix", "metric")
	srv.SetResource("", []byte(`{"example:routing":{"route":[{"prefix":"a,b","metric":20,"cost":1}]}}`))
	do := datastoreRequest(t, srv)
	do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"p","edit":[
 {"edit-id":"1","operation":"replace","target":"/example%3Arouting/route=a%2Cb,20","value":{"prefix":"a,b","metric":20,"cost":4}}
 ]}}`, 200, "")
	do("GET", "/restconf/data", MediaTypeJSON, "", 200, `"route":[{"cost":4,"metric":20,"prefix":"a,b"}]`)
}

func TestYANGPatchNestedPoint(t *testing.T) {
	t.Parallel()
	const rib = "/restconf/data/example:routing/rib"
	const seed = `{"example:routing":{"rib":{"route":[{"prefix":"10.0.0.0/24","metric":20}]}}}`
	for _, owner := range []string{"example:routing", ""} {
		t.Run("owner="+owner, func(t *testing.T) {
			srv := NewServer(t)
			srv.SetListKeys("example:route", "prefix", "metric")
			srv.SetResource(owner, []byte(seed))
			do := datastoreRequest(t, srv)
			do("PATCH", rib, MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"i","edit":[
 {"edit-id":"1","operation":"insert","target":"/route=a%2Cb,30","where":"before","point":"/route=10.0.0.0%2F24,20","value":{"prefix":"a,b","metric":30}}
 ]}}`, 200, "")
			const before = `"route":[{"metric":30,"prefix":"a,b"},{"metric":20,"prefix":"10.0.0.0/24"}]`
			do("GET", rib, MediaTypeJSON, "", 200, before)
			do("PATCH", rib, MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"m","edit":[
 {"edit-id":"1","operation":"move","target":"/route=a%2Cb,30","where":"after","point":"/route=10.0.0.0%2F24,20"}
 ]}}`, 200, "")
			do("GET", rib, MediaTypeJSON, "", 200, `"route":[{"metric":20,"prefix":"10.0.0.0/24"},{"metric":30,"prefix":"a,b"}]`)
			do("PATCH", rib, MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"f","edit":[
 {"edit-id":"1","operation":"move","target":"/route=a%2Cb,30","where":"before","point":"/example:routing/rib/route=10.0.0.0%2F24,20"}
 ]}}`, 200, "")
			do("PATCH", rib, MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"bad","edit":[
 {"edit-id":"1","operation":"move","target":"/route=a%2Cb,30","where":"after","point":"/other/route=10.0.0.0%2F24,20"}
 ]}}`, 400, "invalid point path")
			do("PATCH", rib, MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"module","edit":[
 {"edit-id":"1","operation":"move","target":"/route=a%2Cb,30","where":"after","point":"/other:route=a%2Cb,30"}
 ]}}`, 400, "invalid point path")
			do("GET", rib, MediaTypeJSON, "", 200, before)
		})
	}
}

func TestPathCanonicalizationParity(t *testing.T) {
	t.Parallel()
	const root = "/restconf/data/"
	keys := []struct {
		name, key, escaped string
	}{
		{"ipv6", "2001:db8::1", "2001%3Adb8%3A%3A1"},
		{"subif", "eth0:1", "eth0%3A1"},
		{"email", "ops@example.com", "ops%40example.com"},
		{"plus", "a+b", "a%2Bb"},
		{"tilde", "v~1", "v~1"},
	}
	for _, tc := range keys {
		t.Run("flat/"+tc.name, func(t *testing.T) {
			srv := NewServer(t)
			rawPath := "example:bgp/neighbor=" + tc.key
			body := `{"example:neighbor":[{"ip":"` + tc.key + `","up":true}]}`
			srv.SetResource(rawPath, []byte(body))
			do := datastoreRequest(t, srv)

			do("GET", root+rawPath, MediaTypeJSON, "", 200, tc.key)
			do("GET", root+"example:bgp/neighbor="+tc.escaped, MediaTypeJSON, "", 200, tc.key)
			if got, ok := srv.Resource(rawPath); !ok || !strings.Contains(string(got), tc.key) {
				t.Fatalf("Resource(%q) = (%s, %v)", rawPath, got, ok)
			}
			if got, ok := srv.Resource("example:bgp/neighbor=" + tc.escaped); !ok || !strings.Contains(string(got), tc.key) {
				t.Fatalf("Resource escaped = (%s, %v)", got, ok)
			}

			do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"p","edit":[
 {"edit-id":"1","operation":"merge","target":"/example:bgp/neighbor=`+tc.key+`","value":{"up":false}}
 ]}}`, 200, "")
			do("GET", root+rawPath, MediaTypeJSON, "", 200, `"up":false`)
			if !srv.DeleteResource(rawPath) {
				t.Fatalf("DeleteResource(%q) = false", rawPath)
			}
			do("GET", root+rawPath, MediaTypeJSON, "", 404, "data-missing")
		})
		t.Run("nested/"+tc.name, func(t *testing.T) {
			srv := NewServer(t)
			do := datastoreRequest(t, srv)
			do("POST", "/restconf/data", MediaTypeJSON, `{"example:bgp":{}}`, 201, "/restconf/data/example:bgp")
			rawPath := "example:bgp/neighbor=" + tc.key
			do("POST", "/restconf/data/example:bgp", MediaTypeJSON, `{"neighbor":[{"ip":"`+tc.key+`"}]}`, 201, "/restconf/data/example:bgp/neighbor="+escapeKey(tc.key))
			do("GET", root+rawPath, MediaTypeJSON, "", 200, tc.key)
			if got, ok := srv.Resource(rawPath); !ok || !strings.Contains(string(got), tc.key) {
				t.Fatalf("nested Resource(%q) = (%s, %v)", rawPath, got, ok)
			}
			do("PATCH", root+rawPath, MediaTypeJSON, `{"up":true}`, 204, "")
			do("GET", root+rawPath, MediaTypeJSON, "", 200, `"up":true`)
			if !srv.DeleteResource(rawPath) {
				t.Fatalf("nested DeleteResource(%q) = false", rawPath)
			}
			do("GET", root+rawPath, MediaTypeJSON, "", 404, "data-missing")
		})
	}

	t.Run("sansio matches http", func(t *testing.T) {
		var core serverCore
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		core.setResource(DatastoreRunning, "example:bgp/neighbor=2001:db8::1", []byte(`{"up":true}`), formatJSON, now)
		res := core.step(now, coreRequest{
			Method: "GET",
			Path:   "/restconf/data/example:bgp/neighbor=2001:db8::1",
		})
		if res.StatusCode != 200 {
			t.Fatalf("sansio GET = %d, want 200", res.StatusCode)
		}
		resEsc := core.step(now, coreRequest{
			Method:      "GET",
			Path:        "/restconf/data/example:bgp/neighbor=2001:db8::1",
			EscapedPath: "/restconf/data/example:bgp/neighbor=2001:db8::1",
		})
		if resEsc.StatusCode != 200 {
			t.Fatalf("http-like GET = %d, want 200", resEsc.StatusCode)
		}
	})
}

func TestSameModuleQualifiedChildURI(t *testing.T) {
	t.Parallel()
	const root = "/restconf/data"

	t.Run("JSON", func(t *testing.T) {
		srv := NewServer(t)
		do := datastoreRequest(t, srv)
		do("POST", root, MediaTypeJSON, `{"example-jukebox:jukebox":{"library":{}}}`, 201, root+"/example-jukebox:jukebox")
		const qualLib = root + "/example-jukebox:jukebox/example-jukebox:library"
		const qualArtist = qualLib + "/artist=Foo%20Fighters"
		do("GET", qualLib, MediaTypeJSON, "", 200, `"example-jukebox:library":{}`)
		do("POST", qualLib, MediaTypeJSON, `{"example-jukebox:artist":[{"name":"Foo Fighters"}]}`, 201, qualArtist)
		do("GET", qualLib+"/example-jukebox:artist=Foo%20Fighters", MediaTypeJSON, "", 200, "Foo Fighters")
		do("GET", root+"/example-jukebox:jukebox/library/artist=Foo%20Fighters", MediaTypeJSON, "", 200, "Foo Fighters")
		do("PUT", root+"/example-jukebox:jukebox/example-jukebox:player", MediaTypeJSON, `{"example-jukebox:player":{"gap":"0.5"}}`, 201, "")
		do("PATCH", root+"/example-jukebox:jukebox/example-jukebox:player", MediaTypeJSON, `{"gap":"1.0"}`, 204, "")
		do("GET", root+"/example-jukebox:jukebox/player/example-jukebox:gap", MediaTypeJSON, "", 200, `"1.0"`)
		do("GET", root+"/example-jukebox:jukebox/other:library", MediaTypeJSON, "", 404, "data-missing")
		do("DELETE", qualArtist, MediaTypeJSON, "", 204, "")
		do("GET", qualArtist, MediaTypeJSON, "", 404, "data-missing")
	})

	t.Run("XML", func(t *testing.T) {
		srv := NewServer(t)
		do := datastoreRequest(t, srv)
		const box = root + "/example-jukebox:jukebox"
		do("POST", root, MediaTypeXML, `<jukebox xmlns="http://example.com/ns/example-jukebox"><library/></jukebox>`, 201, box)
		const qualLib = box + "/example-jukebox:library"
		do("GET", qualLib, MediaTypeXML, "", 200, "<library")
		do("POST", qualLib, MediaTypeXML, `<album xmlns="http://example.com/ns/example-jukebox"><name>One</name></album>`, 201, qualLib+"/album=One")
		do("GET", qualLib+"/example-jukebox:album=One", MediaTypeXML, "", 200, "<name>One</name>")
		do("DELETE", qualLib+"/example-jukebox:album=One", MediaTypeXML, "", 204, "")
		do("GET", box+"/library/album=One", MediaTypeXML, "", 404, "data-missing")
	})
}

func TestXMLUnkeyedDoesNotMatchKeyedList(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	do := datastoreRequest(t, srv)
	const root = "/restconf/data"
	const lib = root + "/example:library"
	do("POST", root, MediaTypeXML, `<library xmlns="urn:example"/>`, 201, lib)
	do("POST", lib, MediaTypeXML, `<album xmlns="urn:example"><name>A</name></album>`, 201, lib+"/album=A")
	do("POST", lib, MediaTypeXML, `<album xmlns="urn:example"><name>B</name></album>`, 201, lib+"/album=B")

	do("GET", lib+"/album", MediaTypeXML, "", 404, "data-missing")
	do("DELETE", lib+"/album", MediaTypeXML, "", 404, "data-missing")
	do("GET", lib+"/album=A", MediaTypeXML, "", 200, "<name>A</name>")
	do("GET", lib+"/album=B", MediaTypeXML, "", 200, "<name>B</name>")

	do("POST", lib, MediaTypeXML, `<album xmlns="urn:example"><note>summary</note></album>`, 201, lib+"/album")
	do("GET", lib+"/album", MediaTypeXML, "", 200, "<note>summary</note>")
	do("DELETE", lib+"/album", MediaTypeXML, "", 204, "")
	do("GET", lib+"/album=A", MediaTypeXML, "", 200, "<name>A</name>")
	do("GET", lib+"/album=B", MediaTypeXML, "", 200, "<name>B</name>")
}

func TestPlainPatchRejectsArrayForContainer(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	do := datastoreRequest(t, srv)
	const box = "/restconf/data/example:box"
	do("POST", "/restconf/data", MediaTypeJSON, `{"example:box":{"a":1}}`, 201, box)
	do("PATCH", box, MediaTypeJSON, `{"example:box":[{"a":2}]}`, 400, "malformed-message")
	do("GET", box, MediaTypeJSON, "", 200, `{"example:box":{"a":1}}`)

	do("POST", box, MediaTypeJSON, `{"player":{"gap":"0.5"}}`, 201, box+"/player")
	do("PATCH", box+"/example:player", MediaTypeJSON, `{"other:player":{"gap":"1.0"}}`, 204, "")
	do("GET", box+"/player", MediaTypeJSON, "", 200, `"gap":"0.5"`)
}

func TestEscapedSlashInRoutingPrefixRejected(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetResource("", []byte(`{"example:root":{}}`))
	do := datastoreRequest(t, srv)
	for _, bad := range []string{
		"/restconf/data%2Fexample:box",
		"/restconf%2Fdata/example:box",
		"/restconf/ds/ietf-datastores:running%2Fexample:box",
	} {
		do("GET", bad, MediaTypeJSON, "", 404, "invalid-value")
		do("DELETE", bad, MediaTypeJSON, "", 404, "invalid-value")
	}
	do("GET", "/restconf/data", MediaTypeJSON, "", 200, `{"example:root":{}}`)
}

func TestYANGPatchRootTargetMoveWithPoint(t *testing.T) {
	t.Parallel()
	const seed = `{"example:routing":{"route":[{"name":"a"},{"name":"b"}]}}`
	for _, owner := range []string{"example:routing", ""} {
		t.Run("owner="+owner, func(t *testing.T) {
			srv := NewServer(t)
			srv.SetResource(owner, []byte(seed))
			do := datastoreRequest(t, srv)
			point := "/route=b"
			if owner == "" {
				point = "/example:routing/route=b"
			}
			do("PATCH", "/restconf/data/example:routing/route=a", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"m","edit":[
 {"edit-id":"1","operation":"move","target":"/","where":"after","point":"`+point+`"}
 ]}}`, 200, "")
			do("GET", "/restconf/data/example:routing", MediaTypeJSON, "", 200, `"route":[{"name":"b"},{"name":"a"}]`)
		})
	}
}

func TestPlainPatchUnkeyedArray(t *testing.T) {
	t.Parallel()
	const root = "/restconf/data/"
	for _, tc := range []struct{ name, path, seed string }{
		{"direct", "example:tags", `{"example:tags":["a","b"]}`},
		{"nested", "example:box/tags", `{"example:box":{"tags":["a","b"]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(t)
			owner, _, _ := strings.Cut(tc.path, "/")
			srv.SetResource(owner, []byte(tc.seed))
			do := datastoreRequest(t, srv)
			for _, items := range []string{`["c","d"]`, `[]`, `["e"]`, `[{"id":1,"old":true}]`, `[{"id":1}]`} {
				body := `{"example:tags":` + items + `}`
				do("PATCH", root+tc.path, MediaTypeJSON, body, 204, "")
				do("GET", root+tc.path, MediaTypeJSON, "", 200, body)
			}
			// Unqualified same-module member replaces the wrapped array; unrelated keys fail.
			do("PATCH", root+tc.path, MediaTypeJSON, `{"tags":["u1","u2"]}`, 204, "")
			do("GET", root+tc.path, MediaTypeJSON, "", 200, `{"example:tags":["u1","u2"]}`)
			do("PATCH", root+tc.path, MediaTypeJSON, `{"foo":1}`, 400, "malformed-message")
			do("PATCH", root+tc.path, MediaTypeJSON, `{"other:tags":["bad"]}`, 400, "malformed-message")
			// PUT replaces unkeyed arrays symmetrically on direct and nested targets.
			for _, items := range []string{`["x","y"]`, `["z"]`, `[]`} {
				body := `{"example:tags":` + items + `}`
				do("PUT", root+tc.path, MediaTypeJSON, body, 204, "")
				do("GET", root+tc.path, MediaTypeJSON, "", 200, body)
			}
		})
	}
}

func TestYANGPatchPreservesModuleIdentity(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetResource("", []byte(`{"m:box":{"other:state":1}}`))
	do := datastoreRequest(t, srv)

	do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"mod","edit":[
 {"edit-id":"1","operation":"delete","target":"/m:box/m:state"}
 ]}}`, 404, "data-missing")
	do("GET", "/restconf/data/m:box/other:state", MediaTypeJSON, "", 200, `"other:state":1`)

	do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"mod-ok","edit":[
 {"edit-id":"1","operation":"delete","target":"/m:box/other:state"}
 ]}}`, 200, "")
	do("GET", "/restconf/data/m:box/other:state", MediaTypeJSON, "", 404, "data-missing")
}

func TestInferredListKeyParityBetweenRESTCONFAndYANGPatch(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetResource("example:box", []byte(`{"example:box":{"item":[{"name":"a","id":"b"},{"name":"b","id":"c"}]}}`))
	do := datastoreRequest(t, srv)

	do("GET", "/restconf/data/example:box/item=b", MediaTypeJSON, "", 200, `"id":"c"`)
	do("PATCH", "/restconf/data/example:box/item=b", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"k","edit":[
 {"edit-id":"1","operation":"delete","target":"/"}
 ]}}`, 200, "")
	do("GET", "/restconf/data/example:box/item=a", MediaTypeJSON, "", 200, `"id":"b"`)
	do("GET", "/restconf/data/example:box/item=b", MediaTypeJSON, "", 404, "data-missing")
}

func TestEscapedDelimitersInNodeNamesRejected(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	do := datastoreRequest(t, srv)
	do("POST", "/restconf/data", MediaTypeJSON, `{"example:box":{"library":{"artist":[{"name":"Foo Fighters"},{"name":"a=b"}]}}}`, 201, "/restconf/data/example:box")

	for _, bad := range []string{
		"/restconf/data/example:box%2Flibrary",
		"/restconf/data/example:box/library/artist%3DFoo",
		"/restconf/data/example:box/library/artist%3DFoo%20Fighters",
	} {
		do("GET", bad, MediaTypeJSON, "", 404, "invalid-value")
		do("DELETE", bad, MediaTypeJSON, "", 404, "invalid-value")
	}
	do("GET", "/restconf/data/example:box/library/artist=Foo%20Fighters", MediaTypeJSON, "", 200, "Foo Fighters")
	do("GET", "/restconf/data/example:box/library/artist=a%3Db", MediaTypeJSON, "", 200, `"name":"a=b"`)
}

func TestMalformedColonSegmentsRejected(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	srv.SetResource("", []byte(`{"example:root":{"ok":true}}`))
	do := datastoreRequest(t, srv)

	for _, bad := range []string{
		"/restconf/data/:",
		"/restconf/data/:state",
		"/restconf/data/mod:",
		"/restconf/data/mod:.",
		"/restconf/data/mod:..",
		"/restconf/data/a:b:c",
	} {
		do("GET", bad, MediaTypeJSON, "", 404, "invalid-value")
		do("DELETE", bad, MediaTypeJSON, "", 404, "invalid-value")
	}
	// Explicit root must survive malformed colon DELETE attempts.
	do("GET", "/restconf/data", MediaTypeJSON, "", 200, `{"example:root":{"ok":true}}`)

	for _, badTarget := range []string{"/:", "/:state", "/mod:", "/mod:..", "/a:b:c"} {
		do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"bad","edit":[
 {"edit-id":"1","operation":"delete","target":"`+badTarget+`"}
 ]}}`, 400, "invalid-value")
	}
}

func TestKeyInferenceSkipsEmptyAndNonScalarPreferredKeys(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	do := datastoreRequest(t, srv)

	// Empty preferred-key leaf in XML container falls back to unkeyed container.
	do("POST", "/restconf/data", MediaTypeXML, `<config xmlns="urn:example"><name/></config>`, 201, "/restconf/data/example:config")
	do("GET", "/restconf/data/example:config", MediaTypeXML, "", 200, "<config")

	// Non-scalar preferred key ("name" object) falls through to scalar "id".
	do("POST", "/restconf/data", MediaTypeJSON, `{"example:user":[{"name":{"first":"Alice"},"id":"u1"}]}`, 201, "/restconf/data/example:user=u1")
	do("GET", "/restconf/data/example:user=u1", MediaTypeJSON, "", 200, `"id":"u1"`)
}

func TestExplicitRootAndAncestorPUTInvariants(t *testing.T) {
	t.Parallel()

	t.Run("top-level PUT inserts into explicit root", func(t *testing.T) {
		srv := NewServer(t)
		etag0 := srv.SetResource("", []byte(`{"example:a":{}}`))
		do := datastoreRequest(t, srv)
		do("PUT", "/restconf/data/example:box", MediaTypeJSON, `{"example:box":{"v":1}}`, 201, "")
		etag1 := do("GET", "/restconf/data", MediaTypeJSON, "", 200, `"example:box":{"v":1}`)
		if etag1 == etag0 {
			t.Fatalf("root ETag unchanged %q after top-level PUT", etag0)
		}
	})

	t.Run("PUT under missing intermediate node does not orphan", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetResource("example:box", []byte(`{"example:box":{}}`))
		do := datastoreRequest(t, srv)
		do("PUT", "/restconf/data/example:box/player/song=1", MediaTypeJSON, `{"song":[{"id":1}]}`, 400, "invalid-value")
		do("GET", "/restconf/data/example:box/player/song=1", MediaTypeJSON, "", 404, "data-missing")
	})
}

func TestListKeyMutationInvariants(t *testing.T) {
	t.Parallel()

	t.Run("nested DELETE and PUT cannot invalidate enclosing key", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetListKeys("example:item", "id")
		srv.SetResource("example:box", []byte(`{"example:box":{"item":[{"id":1,"v":"ok"}]}}`))
		do := datastoreRequest(t, srv)

		do("DELETE", "/restconf/data/example:box/item=1/id", MediaTypeJSON, "", 400, "invalid-value")
		do("PUT", "/restconf/data/example:box/item=1/id", MediaTypeJSON, `{"example:id":2}`, 400, "invalid-value")
		do("PUT", "/restconf/data/example:box/item=1/v", MediaTypeJSON, `{"example:v":"updated"}`, 204, "")
		do("GET", "/restconf/data/example:box/item=1", MediaTypeJSON, "", 200, `"v":"updated"`)
	})

	t.Run("plain PATCH cannot mutate key of standalone list entry", func(t *testing.T) {
		srv := NewServer(t)
		do := datastoreRequest(t, srv)
		do("POST", "/restconf/data", MediaTypeJSON, `{"example:item":[{"id":1,"v":"a"}]}`, 201, "/restconf/data/example:item=1")
		do("PATCH", "/restconf/data/example:item=1", MediaTypeJSON, `{"id":2}`, 400, "malformed-message")
		do("PATCH", "/restconf/data/example:item=1", MediaTypeJSON, `{"v":"b"}`, 204, "")
		do("GET", "/restconf/data/example:item=1", MediaTypeJSON, "", 200, `"v":"b"`)
	})

	t.Run("POST cannot shadow inferred enclosing list key", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetResource("example:box", []byte(`{"example:box":{"item":[{"id":1}]}}`))
		do := datastoreRequest(t, srv)

		do("POST", "/restconf/data/example:box/item=1", MediaTypeJSON, `{"name":"x"}`, 400, "invalid-value")
		do("GET", "/restconf/data/example:box/item=1", MediaTypeJSON, "", 200, `"id":1`)
	})

	t.Run("YANG Patch cannot delete or mutate enclosing list key", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetListKeys("example:item", "id")
		srv.SetResource("example:box", []byte(`{"example:box":{"item":[{"id":1,"v":"ok"}]}}`))
		do := datastoreRequest(t, srv)

		do("PATCH", "/restconf/data/example:box/item=1", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"del-key","edit":[
 {"edit-id":"1","operation":"delete","target":"/id"}
 ]}}`, 400, "invalid-value")
		do("PATCH", "/restconf/data/example:box/item=1", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"rep-key","edit":[
 {"edit-id":"1","operation":"replace","target":"/id","value":{"id":2}}
 ]}}`, 400, "invalid-value")
		do("GET", "/restconf/data/example:box/item=1", MediaTypeJSON, "", 200, `"id":1`)
	})

	t.Run("cross-module key does not hijack inferred list key", func(t *testing.T) {
		srv := NewServer(t)
		do := datastoreRequest(t, srv)
		do("POST", "/restconf/data", MediaTypeJSON, `{"example:item":[{"other:name":"hijack","id":"real"}]}`, 201, "/restconf/data/example:item=real")
		do("GET", "/restconf/data/example:item=real", MediaTypeJSON, "", 200, `"id":"real"`)
	})

	t.Run("seeded custom-keyed list entry allows nested edits", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetResource("example:item=custom1", []byte(`{"example:item":[{"code":"custom1","v":"old"}]}`))
		do := datastoreRequest(t, srv)
		do("PUT", "/restconf/data/example:item=custom1/v", MediaTypeJSON, `{"example:v":"new"}`, 204, "")
		do("GET", "/restconf/data/example:item=custom1", MediaTypeJSON, "", 200, `"v":"new"`)
	})
}

func TestYANGPatchRootVisibility(t *testing.T) {
	t.Parallel()

	t.Run("wrapped container create appears in datastore GET", func(t *testing.T) {
		srv := NewServer(t)
		do := datastoreRequest(t, srv)
		do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"c","edit":[
 {"edit-id":"1","operation":"create","target":"/example:box","value":{"example:box":{"a":1}}}
 ]}}`, 200, "")
		do("GET", "/restconf/data/example:box", MediaTypeJSON, "", 200, `{"example:box":{"a":1}}`)
		do("GET", "/restconf/data", MediaTypeJSON, "", 200, `{"example:box":{"a":1}}`)
	})

	t.Run("wrapped leaf and collection create/replace stay wrapped and patchable", func(t *testing.T) {
		srv := NewServer(t)
		do := datastoreRequest(t, srv)
		do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"lc","edit":[
 {"edit-id":"1","operation":"create","target":"/example:enabled","value":{"example:enabled":true}},
 {"edit-id":"2","operation":"create","target":"/example:tags","value":{"example:tags":["a","b"]}}
 ]}}`, 200, "")
		do("GET", "/restconf/data", MediaTypeJSON, "", 200, `"example:enabled":true`)
		do("GET", "/restconf/data", MediaTypeJSON, "", 200, `"example:tags":["a","b"]`)

		do("PATCH", "/restconf/data/example:enabled", MediaTypeJSON, `{"example:enabled":false}`, 204, "")
		do("GET", "/restconf/data/example:enabled", MediaTypeJSON, "", 200, `{"example:enabled":false}`)

		do("PATCH", "/restconf/data/example:tags", MediaTypeJSON, `{"tags":["c"]}`, 204, "")
		do("GET", "/restconf/data/example:tags", MediaTypeJSON, "", 200, `{"example:tags":["c"]}`)

		do("PATCH", "/restconf/data", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"rep","edit":[
 {"edit-id":"1","operation":"replace","target":"/example:tags","value":{"example:tags":["d","e"]}}
 ]}}`, 200, "")
		do("GET", "/restconf/data", MediaTypeJSON, "", 200, `"example:tags":["d","e"]`)

		// Bare scalar/array replace on wrapped leaf/collection preserves the RFC 7951 wrapper.
		do("PATCH", "/restconf/data/example:enabled", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"rep-leaf","edit":[
 {"edit-id":"1","operation":"replace","target":"/","value":false}
 ]}}`, 200, "")
		do("GET", "/restconf/data/example:enabled", MediaTypeJSON, "", 200, `{"example:enabled":false}`)
		do("GET", "/restconf/data", MediaTypeJSON, "", 200, `"example:enabled":false`)
		do("PATCH", "/restconf/data/example:enabled", MediaTypeJSON, `{"example:enabled":true}`, 204, "")

		do("PATCH", "/restconf/data/example:tags", MediaTypeYANGPatchJSON, `{"ietf-yang-patch:yang-patch":{"patch-id":"rep-coll","edit":[
 {"edit-id":"1","operation":"replace","target":"/","value":["f","g"]}
 ]}}`, 200, "")
		do("GET", "/restconf/data/example:tags", MediaTypeJSON, "", 200, `{"example:tags":["f","g"]}`)
		do("GET", "/restconf/data", MediaTypeJSON, "", 200, `"example:tags":["f","g"]`)
	})
}

func TestDepthQueryPreservesRFC7951Wrapper(t *testing.T) {
	t.Parallel()
	srv := NewServer(t)
	do := datastoreRequest(t, srv)

	do("POST", "/restconf/data", MediaTypeJSON, `{"example:box":{"player":{"gap":"0.5"}}}`, 201, "/restconf/data/example:box")
	do("GET", "/restconf/data/example:box?depth=1", MediaTypeJSON, "", 200, `{"example:box":{}}`)
	do("GET", "/restconf/data/example:box?depth=2", MediaTypeJSON, "", 200, `{"example:box":{"player":{}}}`)
	do("GET", "/restconf/data/example:box?depth=3", MediaTypeJSON, "", 200, `{"example:box":{"player":{"gap":"0.5"}}}`)
	do("GET", "/restconf/data/example:box/player/gap?depth=1", MediaTypeJSON, "", 200, `{"example:gap":"0.5"}`)
}

func TestEmptyCompositeKeyValue(t *testing.T) {
	t.Parallel()
	const root = "/restconf/data"
	const box = root + "/example:box"
	for _, tc := range []struct{ media, box, entry, incomplete string }{
		{MediaTypeJSON, `{"example:box":{}}`, `{"list1":[{"a":"foo","b":"","c":"baz"}]}`, `{"list1":[{"a":"foo","c":"baz"}]}`},
		{
			MediaTypeXML, `<box xmlns="urn:example"/>`,
			`<list1 xmlns="urn:example"><a>foo</a><b/><c>baz</c></list1>`, `<list1 xmlns="urn:example"><a>foo</a><c>baz</c></list1>`,
		},
	} {
		t.Run(tc.media, func(t *testing.T) {
			srv := NewServer(t)
			srv.SetListKeys("example:list1", "a", "b", "c")
			do := datastoreRequest(t, srv)
			do("POST", root, tc.media, tc.box, 201, box)
			do("POST", box, tc.media, tc.incomplete, 400, "malformed-message")
			do("POST", box, tc.media, tc.entry, 201, box+"/list1=foo,,baz")
			do("GET", box+"/list1=foo,,baz", tc.media, "", 200, "foo")
			do("DELETE", box+"/list1=foo,,baz", tc.media, "", 204, "")
			do("GET", box+"/list1=foo,,baz", tc.media, "", 404, "data-missing")
		})
	}
}
