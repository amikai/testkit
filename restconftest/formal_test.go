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
						if initiallyExists && res.StatusCode != 409 {
							t.Fatalf("POST existing status=%d, want 409", res.StatusCode)
						}
						if !initiallyExists && (res.StatusCode != 201 || !existsAfter) {
							t.Fatalf("POST create status=%d existsAfter=%v", res.StatusCode, existsAfter)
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
