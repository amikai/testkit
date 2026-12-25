package restconftest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFormalRestconfCRUDAndPreconditionMatrix(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	const resPath = "example:item=1"

	type precondKind uint8
	const (
		preNone precondKind = iota
		preIfMatchCurrent
		preIfMatchWeakCurrent
		preIfMatchStale
		preIfNoneMatchCurrent
		preIfNoneMatchWildcard
		precondCount
	)

	methods := []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
	datastores := []Datastore{DatastoreRunning, DatastoreOperational}

	tested := 0
	for _, ds := range datastores {
		for _, initiallyExists := range []bool{false, true} {
			for _, method := range methods {
				for pc := precondKind(0); pc < precondCount; pc++ {
					tested++
					core := newServerCore("/restconf")
					var currentETag string
					if initiallyExists {
						currentETag = core.setResource(ds, resPath, []byte(`{"a":1}`), formatJSON, now)
					}

					headers := map[string][]string{"Content-Type": {MediaTypeJSON}}
					switch pc {
					case preIfMatchCurrent:
						if currentETag != "" {
							headers["If-Match"] = []string{currentETag}
						} else {
							headers["If-Match"] = []string{`"999"`}
						}
					case preIfMatchWeakCurrent:
						if currentETag != "" {
							headers["If-Match"] = []string{"W/" + currentETag}
						} else {
							headers["If-Match"] = []string{`W/"999"`}
						}
					case preIfMatchStale:
						headers["If-Match"] = []string{`"stale"`}
					case preIfNoneMatchCurrent:
						if currentETag != "" {
							headers["If-None-Match"] = []string{currentETag}
						} else {
							headers["If-None-Match"] = []string{`"none"`}
						}
					case preIfNoneMatchWildcard:
						headers["If-None-Match"] = []string{"*"}
					}

					var body []byte
					if method == "POST" || method == "PUT" || method == "PATCH" {
						body = []byte(`{"b":2}`)
					}

					req := coreRequest{
						Method:  method,
						Path:    "/restconf/ds/" + string(ds) + "/" + resPath,
						Headers: headers,
						Body:    body,
					}
					res := core.step(now.Add(time.Second), req)
					_, existsAfter := core.getResource(ds, resPath)

					// Invariant 1: operational datastore NEVER mutates.
					if ds.readOnly() && existsAfter != initiallyExists {
						t.Fatalf("ds=%s init=%v m=%s pc=%d: read-only datastore mutated!", ds, initiallyExists, method, pc)
					}
					// Invariant 2: HEAD never returns a body.
					if method == "HEAD" && len(res.Body) != 0 {
						t.Fatalf("HEAD returned %d body bytes", len(res.Body))
					}
					// Invariant 3: error statuses (>= 400) return valid RFC 8040 JSON error envelope (except HEAD).
					if res.StatusCode >= 400 && method != "HEAD" {
						var env jsonErrorEnvelope
						if err := json.Unmarshal(res.Body, &env); err != nil || len(env.Errors.Error) == 0 {
							t.Fatalf("ds=%s init=%v m=%s pc=%d status=%d invalid RFC 8040 error body: %q",
								ds, initiallyExists, method, pc, res.StatusCode, res.Body)
						}
					}

					// Exact status expectations.
					switch {
					case method == "OPTIONS":
						if res.StatusCode != 200 {
							t.Fatalf("OPTIONS status=%d, want 200", res.StatusCode)
						}
					case method == "GET" || method == "HEAD":
						switch {
						case !initiallyExists:
							if res.StatusCode != 404 {
								t.Fatalf("GET absent status=%d, want 404", res.StatusCode)
							}
						case pc == preIfMatchStale || pc == preIfMatchWeakCurrent:
							if res.StatusCode != 412 {
								t.Fatalf("GET failed If-Match (pc=%d) status=%d, want 412", pc, res.StatusCode)
							}
						case pc == preIfNoneMatchCurrent || pc == preIfNoneMatchWildcard:
							if res.StatusCode != 304 {
								t.Fatalf("GET If-None-Match (pc=%d) status=%d, want 304", pc, res.StatusCode)
							}
						default:
							if res.StatusCode != 200 {
								t.Fatalf("GET present status=%d, want 200", res.StatusCode)
							}
						}
					case ds.readOnly():
						if res.StatusCode != 405 {
							t.Fatalf("write %s on %s status=%d, want 405", method, ds, res.StatusCode)
						}
					case pc == preIfMatchStale || pc == preIfMatchWeakCurrent || (pc == preIfMatchCurrent && !initiallyExists):
						if res.StatusCode != 412 || existsAfter != initiallyExists {
							t.Fatalf("write %s failed If-Match (pc=%d): status=%d exists=%v->%v", method, pc, res.StatusCode, initiallyExists, existsAfter)
						}
					case (pc == preIfNoneMatchCurrent || pc == preIfNoneMatchWildcard) && initiallyExists:
						if res.StatusCode != 412 || existsAfter != initiallyExists {
							t.Fatalf("write %s failed If-None-Match (pc=%d): status=%d exists=%v->%v", method, pc, res.StatusCode, initiallyExists, existsAfter)
						}
					case method == "POST":
						_, child := core.getResource(ds, resPath+"/b")
						if initiallyExists && (res.StatusCode != 201 || !child) {
							t.Fatalf("POST to parent status=%d child=%v", res.StatusCode, child)
						}
						if !initiallyExists && (res.StatusCode != 404 || existsAfter || child) {
							t.Fatalf("POST missing parent status=%d existsAfter=%v child=%v", res.StatusCode, existsAfter, child)
						}
					case method == "PUT":
						wantStatus := 201
						if initiallyExists {
							wantStatus = 204
						}
						if res.StatusCode != wantStatus || !existsAfter {
							t.Fatalf("PUT init=%v status=%d want=%d existsAfter=%v", initiallyExists, res.StatusCode, wantStatus, existsAfter)
						}
					case method == "PATCH":
						if !initiallyExists && res.StatusCode != 404 {
							t.Fatalf("PATCH absent status=%d, want 404", res.StatusCode)
						}
						if initiallyExists && (res.StatusCode != 204 || !existsAfter) {
							t.Fatalf("PATCH present status=%d existsAfter=%v", res.StatusCode, existsAfter)
						}
					case method == "DELETE":
						if !initiallyExists && res.StatusCode != 404 {
							t.Fatalf("DELETE absent status=%d, want 404", res.StatusCode)
						}
						if initiallyExists && (res.StatusCode != 204 || existsAfter) {
							t.Fatalf("DELETE present status=%d existsAfter=%v", res.StatusCode, existsAfter)
						}
					}
				}
			}
		}
	}

	if tested != len(datastores)*2*len(methods)*int(precondCount) {
		t.Fatalf("tested %d matrix entries", tested)
	}
}

func FuzzServerCoreStep(f *testing.F) {
	f.Add("GET", "/restconf/data/example:x", "content=config", MediaTypeJSON, []byte{})
	f.Add("POST", "/restconf/data/example:x", "", MediaTypeJSON, []byte(`{"k":1}`))
	f.Add("PATCH", "/restconf/ds/ietf-datastores:operational/example:op", "", MediaTypeJSON, []byte(`{"k":2}`))
	f.Add("DELETE", "/.well-known/host-meta", "", MediaTypeXML, []byte{})

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, method, path, query, accept string, body []byte) {
		core := newServerCore("/restconf")
		core.setResource(DatastoreOperational, "example:op", []byte(`{"ro":true}`), formatJSON, now)

		res := core.step(now, coreRequest{
			Method:   method,
			Path:     path,
			RawQuery: query,
			Headers:  map[string][]string{"Accept": {accept}, "Content-Type": {MediaTypeJSON}},
			Body:     body,
		})
		if res.StatusCode < 200 || res.StatusCode > 599 {
			t.Fatalf("invalid HTTP status %d", res.StatusCode)
		}
		op, ok := core.getResource(DatastoreOperational, "example:op")
		if !ok || string(op.data) != `{"ro":true}` {
			t.Fatalf("operational datastore mutated: (%q, %v)", op.data, ok)
		}
	})
}

func TestFormalRestconfSequenceBFS(t *testing.T) {
	t.Parallel()

	const (
		runPath = "example:item=1"
		opPath  = "example:op=1"
		opBody  = `{"ro":true}`
		val1    = `{"v":1}`
		val2    = `{"v":2}`
	)
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	type stateKey struct {
		exists bool
		data   string
		etag   string
		seq    uint64
	}
	type node struct {
		key   stateKey
		trace []string
	}

	cloneCore := func(k stateKey) *serverCore {
		c := newServerCore("/restconf")
		c.setResource(DatastoreOperational, opPath, []byte(opBody), formatJSON, baseTime)
		if k.exists {
			c.datastores[DatastoreRunning] = map[string]storedResource{
				runPath: {
					data:    []byte(k.data),
					format:  formatJSON,
					etag:    k.etag,
					modTime: baseTime,
				},
			}
			if k.seq > c.etagSeq {
				c.etagSeq = k.seq
			}
		}
		return &c
	}

	readState := func(c *serverCore) stateKey {
		e, ok := c.getResource(DatastoreRunning, runPath)
		if !ok {
			return stateKey{seq: c.etagSeq}
		}
		return stateKey{exists: true, data: string(e.data), etag: e.etag, seq: c.etagSeq}
	}

	type action struct {
		name   string
		ds     Datastore
		method string
		body   string
		pre    string // "", "match-cur", "match-stale", "none-cur", "none-star"
		hook   string // "", "drop", "raw503"
	}

	actions := []action{
		{name: "GET", ds: DatastoreRunning, method: "GET"},
		{name: "GET_ifnone_cur", ds: DatastoreRunning, method: "GET", pre: "none-cur"},
		{name: "GET_ifmatch_stale", ds: DatastoreRunning, method: "GET", pre: "match-stale"},
		{name: "POST_v1", ds: DatastoreRunning, method: "POST", body: `{"example:item":[{"id":1,"v":1}]}`},
		{name: "PUT_v1", ds: DatastoreRunning, method: "PUT", body: val1},
		{name: "PUT_v2_match", ds: DatastoreRunning, method: "PUT", body: val2, pre: "match-cur"},
		{name: "PUT_v2_stale", ds: DatastoreRunning, method: "PUT", body: val2, pre: "match-stale"},
		{name: "PUT_v1_ifnone_star", ds: DatastoreRunning, method: "PUT", body: val1, pre: "none-star"},
		{name: "PATCH_v2", ds: DatastoreRunning, method: "PATCH", body: val2},
		{name: "PATCH_v2_match", ds: DatastoreRunning, method: "PATCH", body: val2, pre: "match-cur"},
		{name: "DELETE", ds: DatastoreRunning, method: "DELETE"},
		{name: "DELETE_match", ds: DatastoreRunning, method: "DELETE", pre: "match-cur"},
		{name: "DELETE_stale", ds: DatastoreRunning, method: "DELETE", pre: "match-stale"},
		{name: "PUT_drop", ds: DatastoreRunning, method: "PUT", body: val2, hook: "drop"},
		{name: "DELETE_raw503", ds: DatastoreRunning, method: "DELETE", hook: "raw503"},
		{name: "OP_PUT", ds: DatastoreOperational, method: "PUT", body: val2},
	}

	// Normalize dynamic ETag counter into semantic labels ("e1", "e2", ...) only
	// when deduplicating visited states, keeping the real ETag for requests.
	start := node{key: stateKey{seq: 1}}
	type visitKey struct {
		exists bool
		data   string
	}
	visited := map[visitKey]bool{{exists: false}: true}
	queue := []node{start}

	var (
		sawPost201, sawPost409, sawPut201, sawPut204, sawPatch204 bool
		sawDel204, saw304, saw412, sawDrop, sawRaw503, sawOp405   bool
		transitions                                               int
	)

	// Cap BFS at 2 steps past each canonical (exists, data) state.
	for stepIdx := 0; len(queue) > 0; stepIdx++ {
		cur := queue[0]
		queue = queue[1:]

		for _, act := range actions {
			transitions++
			c := cloneCore(cur.key)
			if act.hook == "drop" {
				c.onRequest = func(ex *Exchange) { ex.Drop() }
			} else if act.hook == "raw503" {
				c.onRequest = func(ex *Exchange) { ex.SendRaw(503, MediaTypeJSON, []byte(`{"err":true}`)) }
			}

			headers := map[string][]string{"Content-Type": {MediaTypeJSON}}
			curETag := cur.key.etag
			if curETag == "" {
				curETag = `"absent"`
			}
			switch act.pre {
			case "match-cur":
				headers["If-Match"] = []string{curETag}
			case "match-stale":
				headers["If-Match"] = []string{`"stale-etag"`}
			case "none-cur":
				headers["If-None-Match"] = []string{curETag}
			case "none-star":
				headers["If-None-Match"] = []string{"*"}
			}

			path := "/restconf/ds/" + string(act.ds) + "/" + runPath
			if act.method == "POST" {
				path = "/restconf/ds/" + string(act.ds)
			}
			if act.ds == DatastoreOperational {
				path = "/restconf/ds/" + string(act.ds) + "/" + opPath
			}
			var body []byte
			if act.body != "" {
				body = []byte(act.body)
			}
			res := c.step(baseTime.Add(time.Duration(transitions)*time.Second), coreRequest{
				Method:  act.method,
				Path:    path,
				Headers: headers,
				Body:    body,
			})
			after := readState(c)

			// Invariant 1: operational datastore never mutates.
			op, ok := c.getResource(DatastoreOperational, opPath)
			if !ok || string(op.data) != opBody {
				t.Fatalf("op datastore mutated on %s: (%q, %v) trace=%v", act.name, op.data, ok, cur.trace)
			}

			// Invariant 2: Drop / SendRaw / any 4xx-5xx leaves running untouched.
			if act.hook == "drop" {
				if !res.Drop || after != cur.key {
					t.Fatalf("drop invariant broken: drop=%v before=%+v after=%+v", res.Drop, cur.key, after)
				}
				sawDrop = true
				continue
			}
			if act.hook == "raw503" {
				if res.StatusCode != 503 || after != cur.key {
					t.Fatalf("raw503 invariant broken: status=%d before=%+v after=%+v", res.StatusCode, cur.key, after)
				}
				sawRaw503 = true
				continue
			}
			if res.StatusCode >= 300 && after != cur.key {
				t.Fatalf("non-mutating status %d mutated running on %s: before=%+v after=%+v",
					res.StatusCode, act.name, cur.key, after)
			}

			// Invariant 3: ETag consistency and freshness on successful writes.
			if act.ds == DatastoreRunning && (act.method == "POST" || act.method == "PUT" || act.method == "PATCH") &&
				(res.StatusCode == 201 || res.StatusCode == 204) {
				hdrETags := res.Headers["ETag"]
				if len(hdrETags) != 1 || hdrETags[0] == "" || hdrETags[0] != after.etag {
					t.Fatalf("ETag mismatch after %s: hdr=%v stored=%q", act.name, hdrETags, after.etag)
				}
				if after.etag == cur.key.etag {
					t.Fatalf("ETag did not advance after %s: %q", act.name, after.etag)
				}
			}

			switch {
			case act.name == "OP_PUT" && res.StatusCode == 405:
				sawOp405 = true
			case act.method == "POST" && res.StatusCode == 201:
				sawPost201 = true
			case act.method == "POST" && res.StatusCode == 409:
				sawPost409 = true
			case act.method == "PUT" && res.StatusCode == 201:
				sawPut201 = true
			case act.method == "PUT" && res.StatusCode == 204:
				sawPut204 = true
			case act.method == "PATCH" && res.StatusCode == 204:
				sawPatch204 = true
			case act.method == "DELETE" && res.StatusCode == 204:
				sawDel204 = true
			case res.StatusCode == 304:
				saw304 = true
			case res.StatusCode == 412:
				saw412 = true
			}

			vk := visitKey{exists: after.exists, data: after.data}
			if !visited[vk] {
				visited[vk] = true
				nextTrace := append(append([]string(nil), cur.trace...), act.name)
				queue = append(queue, node{key: after, trace: nextTrace})
			}
		}
	}

	t.Logf("RESTCONF BFS explored %d canonical states, %d transitions", len(visited), transitions)
	if !sawPost201 || !sawPost409 || !sawPut201 || !sawPut204 || !sawPatch204 ||
		!sawDel204 || !saw304 || !saw412 || !sawDrop || !sawRaw503 || !sawOp405 {
		t.Fatalf("incomplete BFS coverage: post201=%v post409=%v put201=%v put204=%v patch204=%v del204=%v 304=%v 412=%v drop=%v raw503=%v op405=%v",
			sawPost201, sawPost409, sawPut201, sawPut204, sawPatch204, sawDel204, saw304, saw412, sawDrop, sawRaw503, sawOp405)
	}
}

type itemState uint8

const (
	itemAbsent itemState = iota
	itemV1
	itemV2
)

type hierarchyModel struct {
	top   bool
	item1 itemState
	item2 itemState
}

type hierarchyExpect struct {
	status   int
	location string
	next     hierarchyModel
}

type hierarchyAction struct {
	name        string
	method      string
	path        string
	contentType string
	body        string
	enabled     func(hierarchyModel) bool
	oracle      func(hierarchyModel) hierarchyExpect
}

type runningSnapshot struct {
	resources map[string]storedResource
	etagSeq   uint64
}

func snapshotRunning(c *serverCore) runningSnapshot {
	return runningSnapshot{
		resources: cloneStoredMap(c.datastores[DatastoreRunning]),
		etagSeq:   c.etagSeq,
	}
}

func equalRunningSnapshots(a, b runningSnapshot) bool {
	if a.etagSeq != b.etagSeq || len(a.resources) != len(b.resources) {
		return false
	}
	for k, va := range a.resources {
		vb, ok := b.resources[k]
		if !ok || va.format != vb.format || va.class != vb.class ||
			va.etag != vb.etag || !va.modTime.Equal(vb.modTime) ||
			!bytes.Equal(va.data, vb.data) {
			return false
		}
	}
	return true
}

func runningVisitKey(c *serverCore) string {
	store := c.datastores[DatastoreRunning]
	keys := make([]string, 0, len(store))
	for k := range store {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(0)
		b.Write(store[k].data)
		b.WriteByte(0)
	}
	return b.String()
}

type hierarchyEncoding struct {
	name      string
	format    wireFormat
	dataMedia string
	opBody    string
	actions   []hierarchyAction
}

func decodeHierarchyTopJSON(data []byte) (map[int]int, error) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	rawTop, ok := env["example:top"]
	if !ok || len(env) != 1 {
		return nil, errHierarchyDecode("expected single example:top container")
	}
	var topObj map[string]json.RawMessage
	if err := json.Unmarshal(rawTop, &topObj); err != nil || topObj == nil {
		return nil, errHierarchyDecode("expected object inside example:top")
	}
	items := make(map[int]int)
	if len(topObj) == 0 {
		return items, nil
	}
	rawItems, ok := topObj["item"]
	if !ok {
		rawItems, ok = topObj["example:item"]
	}
	if !ok || len(topObj) != 1 {
		return nil, errHierarchyDecode("unexpected members in example:top")
	}
	dec := json.NewDecoder(bytes.NewReader(rawItems))
	dec.DisallowUnknownFields()
	var list []struct {
		ID int `json:"id"`
		V  int `json:"v"`
	}
	if err := dec.Decode(&list); err != nil {
		return nil, err
	}
	for _, it := range list {
		if _, dup := items[it.ID]; dup {
			return nil, errHierarchyDecode("duplicate item id in example:top")
		}
		items[it.ID] = it.V
	}
	return items, nil
}

func decodeHierarchyItemJSON(data []byte) (int, int, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var env map[string][]struct {
		ID int `json:"id"`
		V  int `json:"v"`
	}
	if err := dec.Decode(&env); err != nil {
		return 0, 0, err
	}
	list, ok := env["example:item"]
	if !ok || len(env) != 1 || len(list) != 1 {
		return 0, 0, errHierarchyDecode("expected single example:item list entry")
	}
	return list[0].ID, list[0].V, nil
}

func decodeHierarchyTopXML(data []byte) (map[int]int, error) {
	type xmlItem struct {
		ID    int `xml:"urn:example id"`
		V     int `xml:"urn:example v"`
		Extra []struct {
			XMLName xml.Name
		} `xml:",any"`
	}
	var top struct {
		XMLName xml.Name  `xml:"urn:example top"`
		Items   []xmlItem `xml:"urn:example item"`
		Extra   []struct {
			XMLName xml.Name
		} `xml:",any"`
	}
	if err := xml.Unmarshal(data, &top); err != nil {
		return nil, err
	}
	if top.XMLName != (xml.Name{Space: "urn:example", Local: "top"}) {
		return nil, errHierarchyDecode("unexpected XML root element")
	}
	if len(top.Extra) != 0 {
		return nil, errHierarchyDecode("unexpected extra child element in XML example:top")
	}
	items := make(map[int]int, len(top.Items))
	for _, it := range top.Items {
		if len(it.Extra) != 0 {
			return nil, errHierarchyDecode("unexpected extra child element in XML item")
		}
		if _, dup := items[it.ID]; dup {
			return nil, errHierarchyDecode("duplicate XML item id in example:top")
		}
		items[it.ID] = it.V
	}
	return items, nil
}

func decodeHierarchyItemXML(data []byte) (int, int, error) {
	var it struct {
		XMLName xml.Name `xml:"urn:example item"`
		ID      int      `xml:"urn:example id"`
		V       int      `xml:"urn:example v"`
		Extra   []struct {
			XMLName xml.Name
		} `xml:",any"`
	}
	if err := xml.Unmarshal(data, &it); err != nil {
		return 0, 0, err
	}
	if it.XMLName != (xml.Name{Space: "urn:example", Local: "item"}) {
		return 0, 0, errHierarchyDecode("unexpected XML item root element")
	}
	if len(it.Extra) != 0 {
		return 0, 0, errHierarchyDecode("unexpected extra child element in XML item")
	}
	return it.ID, it.V, nil
}

type errHierarchyDecode string

func (e errHierarchyDecode) Error() string { return string(e) }

func TestFormalRestconfHierarchyBFS(t *testing.T) {
	t.Parallel()

	const (
		runRoot   = "/restconf/ds/ietf-datastores:running"
		topPath   = runRoot + "/example:top"
		item1Path = topPath + "/item=1"
		item2Path = topPath + "/item=2"
		opResPath = "example:op=1"
		opURI     = "/restconf/ds/ietf-datastores:operational/" + opResPath
	)
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	always := func(hierarchyModel) bool { return true }
	onlyWhenTop := func(m hierarchyModel) bool { return m.top }
	onlyWhenItem1Present := func(m hierarchyModel) bool { return m.top && m.item1 != itemAbsent }
	withoutSiblingItem2 := func(m hierarchyModel) bool { return m.item2 == itemAbsent }

	oraclePostRoot := func(m hierarchyModel) hierarchyExpect {
		if m.top {
			return hierarchyExpect{status: 409, next: m}
		}
		next := m
		next.top = true
		return hierarchyExpect{status: 201, location: topPath, next: next}
	}
	oraclePostItem1 := func(m hierarchyModel) hierarchyExpect {
		if !m.top {
			return hierarchyExpect{status: 404, next: m}
		}
		if m.item1 != itemAbsent {
			return hierarchyExpect{status: 409, next: m}
		}
		next := m
		next.item1 = itemV1
		return hierarchyExpect{status: 201, location: item1Path, next: next}
	}
	oraclePostItem2 := func(m hierarchyModel) hierarchyExpect {
		if !m.top {
			return hierarchyExpect{status: 404, next: m}
		}
		if m.item2 != itemAbsent {
			return hierarchyExpect{status: 409, next: m}
		}
		next := m
		next.item2 = itemV1
		return hierarchyExpect{status: 201, location: item2Path, next: next}
	}
	oraclePostDupItem1 := func(m hierarchyModel) hierarchyExpect {
		return hierarchyExpect{status: 409, next: m}
	}
	oraclePutItem1V2 := func(m hierarchyModel) hierarchyExpect {
		next := m
		next.item1 = itemV2
		if m.item1 == itemAbsent {
			return hierarchyExpect{status: 201, next: next}
		}
		return hierarchyExpect{status: 204, next: next}
	}
	oraclePutBadKey := func(m hierarchyModel) hierarchyExpect {
		return hierarchyExpect{status: 400, next: m}
	}
	oraclePlainPatchItem1V2 := func(m hierarchyModel) hierarchyExpect {
		if !m.top || m.item1 == itemAbsent {
			return hierarchyExpect{status: 404, next: m}
		}
		next := m
		next.item1 = itemV2
		return hierarchyExpect{status: 204, next: next}
	}
	oracleYANGPatchMergeItem1V2 := func(m hierarchyModel) hierarchyExpect {
		if !m.top {
			return hierarchyExpect{status: 404, next: m}
		}
		next := m
		next.item1 = itemV2
		return hierarchyExpect{status: 200, next: next}
	}
	oracleDeleteItem1 := func(m hierarchyModel) hierarchyExpect {
		if !m.top || m.item1 == itemAbsent {
			return hierarchyExpect{status: 404, next: m}
		}
		next := m
		next.item1 = itemAbsent
		return hierarchyExpect{status: 204, next: next}
	}
	oracleDeleteTop := func(m hierarchyModel) hierarchyExpect {
		if !m.top {
			return hierarchyExpect{status: 404, next: m}
		}
		return hierarchyExpect{status: 204, next: hierarchyModel{}}
	}

	encodings := []hierarchyEncoding{
		{
			name:      "json",
			format:    formatJSON,
			dataMedia: MediaTypeJSON,
			opBody:    `{"ro":true}`,
			actions: []hierarchyAction{
				{
					name: "POST_root_top", method: "POST", path: runRoot,
					contentType: MediaTypeJSON, body: `{"example:top":{}}`,
					enabled: always, oracle: oraclePostRoot,
				},
				{
					name: "POST_item1", method: "POST", path: topPath,
					contentType: MediaTypeJSON, body: `{"item":[{"id":1,"v":1}]}`,
					enabled: always, oracle: oraclePostItem1,
				},
				{
					name: "POST_item2", method: "POST", path: topPath,
					contentType: MediaTypeJSON, body: `{"item":[{"id":2,"v":1}]}`,
					enabled: always, oracle: oraclePostItem2,
				},
				{
					name: "POST_dup_item1", method: "POST", path: topPath,
					contentType: MediaTypeJSON, body: `{"item":[{"id":1,"v":2}]}`,
					enabled: onlyWhenItem1Present,
					oracle:  oraclePostDupItem1,
				},
				{
					name: "PUT_item1_v2", method: "PUT", path: item1Path,
					contentType: MediaTypeJSON, body: `{"example:item":[{"id":1,"v":2}]}`,
					enabled: onlyWhenTop, oracle: oraclePutItem1V2,
				},
				{
					name: "PUT_item1_bad_key", method: "PUT", path: item1Path,
					contentType: MediaTypeJSON, body: `{"example:item":[{"id":2,"v":2}]}`,
					enabled: onlyWhenTop, oracle: oraclePutBadKey,
				},
				{
					name: "PATCH_plain_item1_v2", method: "PATCH", path: item1Path,
					contentType: MediaTypeJSON, body: `{"v":2}`,
					enabled: always, oracle: oraclePlainPatchItem1V2,
				},
				{
					name: "YPATCH_merge_item1_v2", method: "PATCH", path: topPath,
					contentType: MediaTypeYANGPatchJSON,
					body: `{"ietf-yang-patch:yang-patch":{"patch-id":"yp-merge","edit":[` +
						`{"edit-id":"e1","operation":"merge","target":"/item=1","value":{"id":1,"v":2}}` +
						`]}}`,
					enabled: always, oracle: oracleYANGPatchMergeItem1V2,
				},
				{
					name: "YPATCH_rollback", method: "PATCH", path: topPath,
					contentType: MediaTypeYANGPatchJSON,
					body: `{"ietf-yang-patch:yang-patch":{"patch-id":"yp-rollback","edit":[` +
						`{"edit-id":"e1","operation":"merge","target":"/item=1","value":{"id":1,"v":2}},` +
						`{"edit-id":"e2","operation":"delete","target":"/item=9"}` +
						`]}}`,
					enabled: always,
					oracle:  func(m hierarchyModel) hierarchyExpect { return hierarchyExpect{status: 404, next: m} },
				},
				{
					name: "DELETE_item1", method: "DELETE", path: item1Path,
					enabled: always, oracle: oracleDeleteItem1,
				},
				{
					name: "DELETE_top", method: "DELETE", path: topPath,
					enabled: always, oracle: oracleDeleteTop,
				},
			},
		},
		{
			name:      "xml",
			format:    formatXML,
			dataMedia: MediaTypeXML,
			opBody:    `<op xmlns="urn:example"><ro>true</ro></op>`,
			actions: []hierarchyAction{
				{
					name: "POST_root_top", method: "POST", path: runRoot,
					contentType: MediaTypeXML, body: `<top xmlns="urn:example"/>`,
					enabled: always, oracle: oraclePostRoot,
				},
				{
					name: "POST_item1", method: "POST", path: topPath,
					contentType: MediaTypeXML, body: `<item xmlns="urn:example"><id>1</id><v>1</v></item>`,
					enabled: always, oracle: oraclePostItem1,
				},
				{
					name: "POST_item2", method: "POST", path: topPath,
					contentType: MediaTypeXML, body: `<item xmlns="urn:example"><id>2</id><v>1</v></item>`,
					enabled: always, oracle: oraclePostItem2,
				},
				{
					name: "POST_dup_item1", method: "POST", path: topPath,
					contentType: MediaTypeXML, body: `<item xmlns="urn:example"><id>1</id><v>2</v></item>`,
					enabled: onlyWhenItem1Present,
					oracle:  oraclePostDupItem1,
				},
				{
					name: "PUT_item1_v2", method: "PUT", path: item1Path,
					contentType: MediaTypeXML, body: `<item xmlns="urn:example"><id>1</id><v>2</v></item>`,
					enabled: onlyWhenTop, oracle: oraclePutItem1V2,
				},
				{
					name: "PUT_item1_bad_key", method: "PUT", path: item1Path,
					contentType: MediaTypeXML, body: `<item xmlns="urn:example"><id>2</id><v>2</v></item>`,
					enabled: onlyWhenTop, oracle: oraclePutBadKey,
				},
				{
					name: "PATCH_plain_item1_v2", method: "PATCH", path: item1Path,
					contentType: MediaTypeXML, body: `<item xmlns="urn:example"><v>2</v></item>`,
					enabled: always, oracle: oraclePlainPatchItem1V2,
				},
				{
					name: "PATCH_plain_empty_top", method: "PATCH", path: topPath,
					contentType: MediaTypeXML, body: `<top xmlns="urn:example"/>`,
					enabled: always,
					oracle: func(m hierarchyModel) hierarchyExpect {
						if !m.top {
							return hierarchyExpect{status: 404, next: m}
						}
						return hierarchyExpect{status: 204, next: m}
					},
				},
				{
					name: "PATCH_plain_bad_root", method: "PATCH", path: item1Path,
					contentType: MediaTypeXML, body: `<wrong xmlns="urn:example"><v>2</v></wrong>`,
					enabled: always,
					oracle: func(m hierarchyModel) hierarchyExpect {
						if !m.top || m.item1 == itemAbsent {
							return hierarchyExpect{status: 404, next: m}
						}
						return hierarchyExpect{status: 400, next: m}
					},
				},
				{
					name: "YPATCH_merge_item1_v2", method: "PATCH", path: topPath,
					contentType: MediaTypeYANGPatchXML,
					body: `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
						`<patch-id>yp-merge-xml</patch-id>` +
						`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/</target>` +
						`<value><top xmlns="urn:example"><item><id>1</id><v>2</v></item></top></value>` +
						`</edit></yang-patch>`,
					enabled: withoutSiblingItem2,
					oracle:  oracleYANGPatchMergeItem1V2,
				},
				{
					name: "YPATCH_empty_top", method: "PATCH", path: topPath,
					contentType: MediaTypeYANGPatchXML,
					body: `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
						`<patch-id>yp-empty-xml</patch-id>` +
						`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/</target>` +
						`<value><top xmlns="urn:example"/></value>` +
						`</edit></yang-patch>`,
					enabled: always,
					oracle: func(m hierarchyModel) hierarchyExpect {
						if !m.top {
							return hierarchyExpect{status: 404, next: m}
						}
						return hierarchyExpect{status: 200, next: m}
					},
				},
				{
					name: "YPATCH_bad_root", method: "PATCH", path: topPath,
					contentType: MediaTypeYANGPatchXML,
					body: `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
						`<patch-id>yp-bad-root-xml</patch-id>` +
						`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/</target>` +
						`<value><wrong xmlns="urn:example"><v>2</v></wrong></value>` +
						`</edit></yang-patch>`,
					enabled: always,
					oracle: func(m hierarchyModel) hierarchyExpect {
						if !m.top {
							return hierarchyExpect{status: 404, next: m}
						}
						return hierarchyExpect{status: 400, next: m}
					},
				},
				{
					name: "YPATCH_rollback", method: "PATCH", path: runRoot,
					contentType: MediaTypeYANGPatchXML,
					body: `<yang-patch xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-patch">` +
						`<patch-id>yp-rollback-xml</patch-id>` +
						`<edit><edit-id>e1</edit-id><operation>merge</operation><target>/example:top</target>` +
						`<value><top xmlns="urn:example"><item><id>1</id><v>2</v></item></top></value></edit>` +
						`<edit><edit-id>e2</edit-id><operation>delete</operation><target>/example:top/item=9</target></edit>` +
						`</yang-patch>`,
					enabled: always,
					oracle:  func(m hierarchyModel) hierarchyExpect { return hierarchyExpect{status: 400, next: m} },
				},
				{
					name: "DELETE_item1", method: "DELETE", path: item1Path,
					enabled: always, oracle: oracleDeleteItem1,
				},
				{
					name: "DELETE_top", method: "DELETE", path: topPath,
					enabled: always, oracle: oracleDeleteTop,
				},
			},
		},
	}

	for _, enc := range encodings {
		t.Run(enc.name, func(t *testing.T) {
			t.Parallel()

			cloneCore := func(snap runningSnapshot) *serverCore {
				c := newServerCore("/restconf")
				c.setListKeys("example:item", "id")
				c.setResource(DatastoreOperational, opResPath, []byte(enc.opBody), enc.format, baseTime)
				if len(snap.resources) > 0 {
					c.datastores[DatastoreRunning] = cloneStoredMap(snap.resources)
				}
				if snap.etagSeq > c.etagSeq {
					c.etagSeq = snap.etagSeq
				}
				return &c
			}

			verifyObservable := func(c *serverCore, want hierarchyModel, wantETag string, ts time.Time, ctx string) {
				t.Helper()

				get := func(uri string) coreResponse {
					return c.step(ts, coreRequest{
						Method:  "GET",
						Path:    uri,
						Headers: map[string][]string{"Accept": {enc.dataMedia}},
					})
				}

				opResp := get(opURI)
				if opResp.StatusCode != 200 || string(opResp.Body) != enc.opBody {
					t.Fatalf("%s: operational sentinel GET = (%d, %q), want (200, %q)", ctx, opResp.StatusCode, opResp.Body, enc.opBody)
				}
				if opRes, ok := c.getResource(DatastoreOperational, opResPath); !ok || string(opRes.data) != enc.opBody {
					t.Fatalf("%s: operational store mutated: (%q, %v)", ctx, opRes.data, ok)
				}

				topResp := get(topPath)
				if !want.top {
					if topResp.StatusCode != 404 {
						t.Fatalf("%s: GET example:top = %d (%q), want 404", ctx, topResp.StatusCode, topResp.Body)
					}
				} else {
					if topResp.StatusCode != 200 {
						t.Fatalf("%s: GET example:top = %d (%q), want 200", ctx, topResp.StatusCode, topResp.Body)
					}
					if ct := firstHeader(topResp.Headers, "Content-Type"); ct != enc.dataMedia {
						t.Fatalf("%s: GET example:top Content-Type = %q, want %q", ctx, ct, enc.dataMedia)
					}
					if wantETag != "" {
						if gotETag := firstHeader(topResp.Headers, "ETag"); gotETag != wantETag {
							t.Fatalf("%s: GET example:top ETag = %q, want %q", ctx, gotETag, wantETag)
						}
					}
					var gotItems map[int]int
					var err error
					if enc.format == formatJSON {
						gotItems, err = decodeHierarchyTopJSON(topResp.Body)
					} else {
						gotItems, err = decodeHierarchyTopXML(topResp.Body)
					}
					if err != nil {
						t.Fatalf("%s: decode GET example:top (%q): %v", ctx, topResp.Body, err)
					}
					wantItems := make(map[int]int)
					if want.item1 != itemAbsent {
						wantItems[1] = int(want.item1)
					}
					if want.item2 != itemAbsent {
						wantItems[2] = int(want.item2)
					}
					if len(gotItems) != len(wantItems) {
						t.Fatalf("%s: GET example:top items = %v, want %v (body=%q)", ctx, gotItems, wantItems, topResp.Body)
					}
					for id, wantV := range wantItems {
						if gotItems[id] != wantV {
							t.Fatalf("%s: GET example:top item %d = %d, want %d (body=%q)", ctx, id, gotItems[id], wantV, topResp.Body)
						}
					}
				}

				checkItem := func(uri string, wantID int, wantState itemState) {
					t.Helper()
					resp := get(uri)
					if !want.top || wantState == itemAbsent {
						if resp.StatusCode != 404 {
							t.Fatalf("%s: GET %s = %d (%q), want 404", ctx, uri, resp.StatusCode, resp.Body)
						}
						return
					}
					if resp.StatusCode != 200 {
						t.Fatalf("%s: GET %s = %d (%q), want 200", ctx, uri, resp.StatusCode, resp.Body)
					}
					if ct := firstHeader(resp.Headers, "Content-Type"); ct != enc.dataMedia {
						t.Fatalf("%s: GET %s Content-Type = %q, want %q", ctx, uri, ct, enc.dataMedia)
					}
					var gotID, gotV int
					var err error
					if enc.format == formatJSON {
						gotID, gotV, err = decodeHierarchyItemJSON(resp.Body)
					} else {
						gotID, gotV, err = decodeHierarchyItemXML(resp.Body)
					}
					if err != nil {
						t.Fatalf("%s: decode GET %s (%q): %v", ctx, uri, resp.Body, err)
					}
					if gotID != wantID || gotV != int(wantState) {
						t.Fatalf("%s: GET %s = (id=%d, v=%d), want (id=%d, v=%d) (body=%q)", ctx, uri, gotID, gotV, wantID, wantState, resp.Body)
					}
				}

				checkItem(item1Path, 1, want.item1)
				checkItem(item2Path, 2, want.item2)
			}

			type bfsNode struct {
				snap  runningSnapshot
				model hierarchyModel
				trace []string
			}

			initCore := cloneCore(runningSnapshot{etagSeq: 1})
			initSnap := snapshotRunning(initCore)
			verifyObservable(initCore, hierarchyModel{}, "", baseTime, "init")

			visited := map[string]bool{runningVisitKey(initCore): true}
			queue := []bfsNode{{snap: initSnap, model: hierarchyModel{}}}

			var (
				transitions          int
				postRoot201          int
				postItem1_201        int
				postItem2_201        int
				postDup409           int
				putChild201          int
				putChild204          int
				putKeyMismatch400    int
				plainPatch204        int
				yangPatchOK200       int
				yangPatchRollbackErr int
				deleteChildSibling   int
				deleteParentChildren int
				xmlPlainEmptyKeep    int
				xmlYANGEmptyKeep     int
				xmlPlainBadRoot400   int
				xmlYANGBadRoot400    int
			)

			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]

				for _, act := range enc.actions {
					if !act.enabled(cur.model) {
						continue
					}
					transitions++
					ts := baseTime.Add(time.Duration(transitions) * time.Second)
					c := cloneCore(cur.snap)
					beforeSnap := snapshotRunning(c)

					headers := map[string][]string{"Accept": {enc.dataMedia}}
					if act.contentType != "" {
						headers["Content-Type"] = []string{act.contentType}
					}
					var body []byte
					if act.body != "" {
						body = []byte(act.body)
					}

					res := c.step(ts, coreRequest{
						Method:  act.method,
						Path:    act.path,
						Headers: headers,
						Body:    body,
					})
					afterSnap := snapshotRunning(c)
					want := act.oracle(cur.model)
					ctx := enc.name + " trace=" + strings.Join(append(append([]string(nil), cur.trace...), act.name), "->")

					if res.StatusCode != want.status {
						t.Fatalf("%s: status = %d, want %d (body=%q)", ctx, res.StatusCode, want.status, res.Body)
					}
					if act.method == "POST" {
						locs := res.Headers["Location"]
						if res.StatusCode == 201 {
							if len(locs) != 1 || locs[0] != want.location {
								t.Fatalf("%s: POST Location = %v, want [%q]", ctx, locs, want.location)
							}
						} else if len(locs) != 0 {
							t.Fatalf("%s: rejected POST returned Location %v", ctx, locs)
						}
					}
					if res.StatusCode >= 400 {
						if !equalRunningSnapshots(beforeSnap, afterSnap) {
							t.Fatalf("%s: error status %d mutated DatastoreRunning or etagSeq (beforeSeq=%d afterSeq=%d)",
								ctx, res.StatusCode, beforeSnap.etagSeq, afterSnap.etagSeq)
						}
						if len(res.Body) == 0 {
							t.Fatalf("%s: error status %d returned empty body", ctx, res.StatusCode)
						}
						if enc.format == formatJSON && !json.Valid(res.Body) {
							t.Fatalf("%s: error status %d returned invalid JSON: %q", ctx, res.StatusCode, res.Body)
						}
						if enc.format == formatXML {
							if _, ok := parseXMLTree(res.Body); !ok {
								t.Fatalf("%s: error status %d returned invalid XML: %q", ctx, res.StatusCode, res.Body)
							}
						}
					}
					if act.name == "YPATCH_rollback" && (cur.model.top || enc.format == formatXML) {
						wantEditID := `"edit-id":"e2"`
						if enc.format == formatXML {
							wantEditID = `<edit-id>e2</edit-id>`
						}
						if !strings.Contains(string(res.Body), wantEditID) {
							t.Fatalf("%s: rollback did not fail on second edit e2 (body=%q)", ctx, res.Body)
						}
					}

					var wantETag string
					if res.StatusCode == 200 || res.StatusCode == 201 || (res.StatusCode == 204 && act.method != "DELETE") {
						etags := res.Headers["ETag"]
						if len(etags) != 1 || etags[0] == "" {
							t.Fatalf("%s: successful write status %d missing ETag header: %v", ctx, res.StatusCode, etags)
						}
						wantETag = etags[0]
					}

					verifyObservable(c, want.next, wantETag, ts, ctx)

					switch act.name {
					case "POST_root_top":
						if res.StatusCode == 201 {
							postRoot201++
						}
					case "POST_item1":
						if res.StatusCode == 201 {
							postItem1_201++
						}
					case "POST_item2":
						if res.StatusCode == 201 {
							postItem2_201++
						}
					case "POST_dup_item1":
						if res.StatusCode == 409 {
							postDup409++
						}
					case "PUT_item1_v2":
						if res.StatusCode == 201 {
							putChild201++
						} else if res.StatusCode == 204 {
							putChild204++
						}
					case "PUT_item1_bad_key":
						if res.StatusCode == 400 {
							putKeyMismatch400++
						}
					case "PATCH_plain_item1_v2":
						if res.StatusCode == 204 && cur.model.item1 == itemV1 {
							plainPatch204++
						}
					case "YPATCH_merge_item1_v2":
						if res.StatusCode == 200 && cur.model.item1 == itemV1 {
							yangPatchOK200++
						}
					case "YPATCH_rollback":
						if res.StatusCode >= 400 && cur.model.top && cur.model.item1 == itemV1 {
							yangPatchRollbackErr++
						}
					case "DELETE_item1":
						if res.StatusCode == 204 && cur.model.item2 != itemAbsent {
							deleteChildSibling++
						}
					case "DELETE_top":
						if res.StatusCode == 204 && (cur.model.item1 != itemAbsent || cur.model.item2 != itemAbsent) {
							deleteParentChildren++
						}
					case "PATCH_plain_empty_top":
						if res.StatusCode == 204 && (cur.model.item1 != itemAbsent || cur.model.item2 != itemAbsent) {
							xmlPlainEmptyKeep++
						}
					case "YPATCH_empty_top":
						if res.StatusCode == 200 && (cur.model.item1 != itemAbsent || cur.model.item2 != itemAbsent) {
							xmlYANGEmptyKeep++
						}
					case "PATCH_plain_bad_root":
						if res.StatusCode == 400 {
							xmlPlainBadRoot400++
						}
					case "YPATCH_bad_root":
						if res.StatusCode == 400 {
							xmlYANGBadRoot400++
						}
					}

					vk := runningVisitKey(c)
					if !visited[vk] {
						visited[vk] = true
						nextTrace := append(append([]string(nil), cur.trace...), act.name)
						queue = append(queue, bfsNode{snap: afterSnap, model: want.next, trace: nextTrace})
					}
				}
			}

			t.Logf("RESTCONF hierarchy BFS (%s) explored %d canonical states, %d transitions", enc.name, len(visited), transitions)

			if postRoot201 == 0 || postItem1_201 == 0 || postItem2_201 == 0 || postDup409 == 0 ||
				putChild201 == 0 || putChild204 == 0 || putKeyMismatch400 == 0 ||
				plainPatch204 == 0 || yangPatchOK200 == 0 || yangPatchRollbackErr == 0 ||
				deleteChildSibling == 0 || deleteParentChildren == 0 {
				t.Fatalf("incomplete %s hierarchy BFS coverage: postRoot201=%d postItem1_201=%d postItem2_201=%d postDup409=%d putChild201=%d putChild204=%d putKeyMismatch400=%d plainPatch204=%d yangPatchOK200=%d yangPatchRollbackErr=%d deleteChildSibling=%d deleteParentChildren=%d",
					enc.name, postRoot201, postItem1_201, postItem2_201, postDup409,
					putChild201, putChild204, putKeyMismatch400, plainPatch204,
					yangPatchOK200, yangPatchRollbackErr, deleteChildSibling, deleteParentChildren)
			}
			if enc.format == formatXML {
				if xmlPlainEmptyKeep == 0 || xmlYANGEmptyKeep == 0 || xmlPlainBadRoot400 == 0 || xmlYANGBadRoot400 == 0 {
					t.Fatalf("incomplete xml edge coverage: plainEmptyKeep=%d yangEmptyKeep=%d plainBadRoot400=%d yangBadRoot400=%d",
						xmlPlainEmptyKeep, xmlYANGEmptyKeep, xmlPlainBadRoot400, xmlYANGBadRoot400)
				}
			}
		})
	}
}
