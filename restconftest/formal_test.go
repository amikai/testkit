package restconftest

import (
	"encoding/json"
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
