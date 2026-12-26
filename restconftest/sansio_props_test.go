package restconftest

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

type shadowResource struct {
	data    []byte
	format  wireFormat
	etag    string
	modTime time.Time
}

type shadowNMDA struct {
	stores   map[Datastore]map[string]shadowResource
	etagSeq  uint64
	seq      int
	reqGen   uint64
	retained int
}

func (s *shadowNMDA) put(ds Datastore, path string, data []byte, format wireFormat, now time.Time) string {
	if s.stores == nil {
		s.stores = make(map[Datastore]map[string]shadowResource)
	}
	if s.stores[ds] == nil {
		s.stores[ds] = make(map[string]shadowResource)
	}
	key := normalizeResourcePath(path)
	s.etagSeq++
	etag := fmt.Sprintf(`"%d"`, s.etagSeq)
	s.stores[ds][key] = shadowResource{
		data:    bytes.Clone(data),
		format:  format,
		etag:    etag,
		modTime: now.UTC().Truncate(time.Second),
	}
	return etag
}

func (s *shadowNMDA) get(ds Datastore, path string) (shadowResource, bool) {
	if s.stores == nil {
		return shadowResource{}, false
	}
	r, ok := s.stores[ds][normalizeResourcePath(path)]
	return r, ok
}

func (s *shadowNMDA) del(ds Datastore, path string) {
	if s.stores == nil {
		return
	}
	delete(s.stores[ds], normalizeResourcePath(path))
}

func (s *shadowNMDA) resetRequests() {
	s.reqGen++
	s.retained = 0
}

func (s *shadowNMDA) snapshotDatastore(ds Datastore) map[string]shadowResource {
	src := s.stores[ds]
	out := make(map[string]shadowResource, len(src))
	for k, v := range src {
		v.data = bytes.Clone(v.data)
		out[k] = v
	}
	return out
}

func (s *shadowNMDA) assertInvariants(
	t *testing.T,
	seed uint64,
	stepIdx int,
	core *serverCore,
	frozenRO map[Datastore]map[string]shadowResource,
) {
	t.Helper()

	if core.etagSeq != s.etagSeq {
		t.Fatalf("seed=%d step=%d etagSeq=%d, want %d", seed, stepIdx, core.etagSeq, s.etagSeq)
	}
	if len(core.datastores) != len(s.stores) {
		t.Fatalf("seed=%d step=%d datastore count=%d, want %d", seed, stepIdx, len(core.datastores), len(s.stores))
	}
	for ds, coreStore := range core.datastores {
		wantStore, ok := s.stores[ds]
		if !ok {
			t.Fatalf("seed=%d step=%d unexpected datastore %s in core", seed, stepIdx, ds)
		}
		if len(coreStore) != len(wantStore) {
			t.Fatalf("seed=%d step=%d datastore %s len=%d, want %d", seed, stepIdx, ds, len(coreStore), len(wantStore))
		}
		for key, got := range coreStore {
			want, exists := wantStore[key]
			if !exists {
				t.Fatalf("seed=%d step=%d datastore %s unexpected key %q", seed, stepIdx, ds, key)
			}
			if !bytes.Equal(got.data, want.data) || got.format != want.format || got.etag != want.etag || !got.modTime.Equal(want.modTime) {
				t.Fatalf("seed=%d step=%d datastore %s key %q mismatch: got=(%q,%v,%s,%v) want=(%q,%v,%s,%v)",
					seed, stepIdx, ds, key,
					got.data, got.format, got.etag, got.modTime,
					want.data, want.format, want.etag, want.modTime)
			}
		}
	}

	for _, roDS := range []Datastore{DatastoreIntended, DatastoreOperational} {
		coreRO := core.datastores[roDS]
		wantRO := frozenRO[roDS]
		if len(coreRO) != len(wantRO) {
			t.Fatalf("seed=%d step=%d read-only datastore %s mutated: len=%d, want %d", seed, stepIdx, roDS, len(coreRO), len(wantRO))
		}
		for key, want := range wantRO {
			got, ok := coreRO[key]
			if !ok || !bytes.Equal(got.data, want.data) || got.format != want.format || got.etag != want.etag || !got.modTime.Equal(want.modTime) {
				t.Fatalf("seed=%d step=%d read-only datastore %s key %q mutated", seed, stepIdx, roDS, key)
			}
		}
	}

	snap := core.requestsSnapshot()
	if len(snap) != s.retained {
		t.Fatalf("seed=%d step=%d retained requests=%d, want %d", seed, stepIdx, len(snap), s.retained)
	}
	if core.reqGen != s.reqGen {
		t.Fatalf("seed=%d step=%d reqGen=%d, want %d", seed, stepIdx, core.reqGen, s.reqGen)
	}
	if core.seq != s.seq {
		t.Fatalf("seed=%d step=%d core.seq=%d, want %d", seed, stepIdx, core.seq, s.seq)
	}
	for i, rec := range snap {
		if i > 0 && rec.Seq <= snap[i-1].Seq {
			t.Fatalf("seed=%d step=%d non-monotonic Seq at %d: %d <= %d", seed, stepIdx, i, rec.Seq, snap[i-1].Seq)
		}
	}
	if len(snap) > 0 && snap[len(snap)-1].Seq != s.seq {
		t.Fatalf("seed=%d step=%d last snapshot Seq=%d, want %d", seed, stepIdx, snap[len(snap)-1].Seq, s.seq)
	}
}

func shadowStrongETagMatch(headerVal, currentETag string) bool {
	headerVal = strings.TrimSpace(headerVal)
	if headerVal == "" || currentETag == "" {
		return false
	}
	if headerVal == "*" {
		return true
	}
	if strings.HasPrefix(currentETag, "W/") {
		return false
	}
	for part := range strings.SplitSeq(headerVal, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "W/") && part == currentETag {
			return true
		}
	}
	return false
}

func shadowWeakETagMatch(headerVal, currentETag string) bool {
	headerVal = strings.TrimSpace(headerVal)
	if headerVal == "" || currentETag == "" {
		return false
	}
	if headerVal == "*" {
		return true
	}
	target := strings.TrimPrefix(currentETag, "W/")
	for part := range strings.SplitSeq(headerVal, ",") {
		if strings.TrimPrefix(strings.TrimSpace(part), "W/") == target {
			return true
		}
	}
	return false
}

func shadowCheckAuth(users map[string]string, tokens map[string]struct{}, headers map[string][]string) bool {
	if len(users) == 0 && len(tokens) == 0 {
		return true
	}
	raw := firstHeader(headers, "Authorization")
	scheme, param, ok := strings.Cut(strings.TrimSpace(raw), " ")
	if !ok {
		return false
	}
	param = strings.TrimSpace(param)
	if strings.EqualFold(scheme, "Basic") {
		dec, err := base64.StdEncoding.DecodeString(param)
		if err != nil {
			return false
		}
		u, p, ok := strings.Cut(string(dec), ":")
		if !ok {
			return false
		}
		want, exists := users[u]
		return exists && p == want
	}
	if strings.EqualFold(scheme, "Bearer") {
		_, exists := tokens[param]
		return exists
	}
	return false
}

func shadowJSONMerge(base, patch []byte) ([]byte, bool) {
	var baseObj map[string]any
	var patchObj map[string]any
	if err := json.Unmarshal(base, &baseObj); err != nil || baseObj == nil {
		return nil, false
	}
	if err := json.Unmarshal(patch, &patchObj); err != nil || patchObj == nil {
		return nil, false
	}
	maps.Copy(baseObj, patchObj)
	merged, err := json.Marshal(baseObj)
	if err != nil {
		return nil, false
	}
	return merged, true
}

func TestRestconfCoreStatefulNMDARandomWalk(t *testing.T) {
	t.Parallel()

	allDatastores := []Datastore{
		DatastoreRunning,
		DatastoreCandidate,
		DatastoreStartup,
		DatastoreIntended,
		DatastoreOperational,
	}
	resourceKeys := []string{
		"",
		"ietf-interfaces:interfaces/interface=eth0",
		"ietf-system:system",
		"example:router/bgp",
	}
	acceptChoices := []string{
		"",
		MediaTypeJSON,
		MediaTypeXML,
		"*/*, application/yang-data+xml",
		"application/xml, application/yang-data+json",
		"text/plain",
	}
	queryChoices := []string{
		"",
		"content=config",
		"content=nonconfig",
		"content=all",
		"content=invalid",
	}
	methods := []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
	rpcNames := []string{"example:echo-json", "example:echo-xml", "example:noop", "example:fail", "example:missing"}

	const (
		hookNil = iota
		hookDrop
		hookSendRaw
		hookRespondError
		hookDelay
	)

	seen := make(map[string]int)

	for _, seed := range []uint64{1, 2, 3, 4, 5} {
		rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		core := newServerCore("/restconf")
		var shadow shadowNMDA
		now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

		seedResource := func(ds Datastore, key string, payload string, format wireFormat) {
			coreETag := core.setResource(ds, key, []byte(payload), format, now)
			shadowETag := shadow.put(ds, key, []byte(payload), format, now)
			if coreETag != shadowETag {
				t.Fatalf("seed=%d initial ETag mismatch: %s vs %s", seed, coreETag, shadowETag)
			}
		}
		seedResource(DatastoreIntended, "ietf-interfaces:interfaces/interface=eth0", `{"name":"eth0","enabled":true}`, formatJSON)
		seedResource(DatastoreIntended, "ietf-system:system", `<system xmlns="urn:ietf:params:xml:ns:yang:ietf-system"><hostname>ro-intended</hostname></system>`, formatXML)
		seedResource(DatastoreOperational, "ietf-interfaces:interfaces/interface=eth0", `{"name":"eth0","oper-status":"up"}`, formatJSON)
		seedResource(DatastoreOperational, "example:router/bgp", `<bgp xmlns="urn:example"><as>65001</as></bgp>`, formatXML)

		for _, ds := range []Datastore{DatastoreRunning, DatastoreStartup, DatastoreCandidate} {
			seedResource(ds, "example:store/json", `{}`, formatJSON)
			seedResource(ds, "example:store/xml", `<xml/>`, formatXML)
		}

		frozenRO := map[Datastore]map[string]shadowResource{
			DatastoreIntended:    shadow.snapshotDatastore(DatastoreIntended),
			DatastoreOperational: shadow.snapshotDatastore(DatastoreOperational),
		}

		core.setOperation("example:echo-json", func(body []byte) ([]byte, error) {
			return []byte(`{"example:output":{"ok":true}}`), nil
		})
		core.setOperation("example:echo-xml", func(body []byte) ([]byte, error) {
			return []byte(`<output xmlns="urn:example"><ok>true</ok></output>`), nil
		})
		core.setOperation("example:noop", func(body []byte) ([]byte, error) {
			return nil, nil
		})
		core.setOperation("example:fail", func(body []byte) ([]byte, error) {
			return nil, &Error{
				Status:       409,
				ErrorType:    "application",
				ErrorTag:     "resource-denied",
				ErrorMessage: "operation locked",
			}
		})

		shadowUsers := make(map[string]string)
		shadowTokens := make(map[string]struct{})
		var lastDeletedUser string

		for stepIdx := range 250 {
			now = now.Add(time.Duration(1+rng.IntN(1500)) * time.Millisecond)

			roll := rng.IntN(100)
			if roll < 8 {
				switch rng.IntN(4) {
				case 0:
					u := "admin"
					p := "s3cr3t"
					if rng.IntN(2) == 1 {
						u = "oper"
						p = "op-pass"
					}
					core.setUser(u, p)
					shadowUsers[u] = p
					if lastDeletedUser == u {
						lastDeletedUser = ""
					}
				case 1:
					for u := range shadowUsers {
						delete(core.users, u)
						delete(shadowUsers, u)
						lastDeletedUser = u
						break
					}
				case 2:
					tok := "tok-alpha"
					if rng.IntN(2) == 1 {
						tok = "tok-beta"
					}
					core.setToken(tok)
					shadowTokens[tok] = struct{}{}
				case 3:
					for tok := range shadowTokens {
						delete(core.tokens, tok)
						delete(shadowTokens, tok)
						break
					}
				}
				shadow.assertInvariants(t, seed, stepIdx, &core, frozenRO)
				continue
			}

			if roll < 13 {
				core.resetRequests()
				shadow.resetRequests()
				seen["resetRequests"]++
				shadow.assertInvariants(t, seed, stepIdx, &core, frozenRO)
				continue
			}

			hookKind := hookNil
			core.delay = 0
			switch hRoll := rng.IntN(100); {
			case hRoll < 78:
				core.onRequest = nil
				seen["hook:nil"]++
			case hRoll < 84:
				hookKind = hookDrop
				core.onRequest = func(ex *Exchange) { ex.Drop() }
				seen["hook:drop"]++
			case hRoll < 90:
				hookKind = hookSendRaw
				core.onRequest = func(ex *Exchange) {
					ex.SendRaw(502, "text/plain", []byte("hook-raw"))
				}
				seen["hook:sendRaw"]++
			case hRoll < 95:
				hookKind = hookRespondError
				core.onRequest = func(ex *Exchange) {
					ex.RespondError(503, Error{
						ErrorType:    "protocol",
						ErrorTag:     "in-use",
						ErrorMessage: "injected fault",
					})
				}
				seen["hook:respondError"]++
			default:
				hookKind = hookDelay
				core.delay = 5 * time.Millisecond
				core.onRequest = func(ex *Exchange) {
					ex.Delay = 15 * time.Millisecond
				}
				seen["hook:delay"]++
			}

			headers := make(map[string][]string)
			accept := acceptChoices[rng.IntN(len(acceptChoices))]
			if accept == "text/plain" && rng.IntN(3) != 0 {
				accept = MediaTypeJSON
			}
			if accept != "" {
				headers["Accept"] = []string{accept}
			}

			if len(shadowUsers) > 0 || len(shadowTokens) > 0 {
				if rng.IntN(4) == 0 {
					if lastDeletedUser != "" && rng.IntN(2) == 0 {
						cred := base64.StdEncoding.EncodeToString([]byte(lastDeletedUser + ":s3cr3t"))
						headers["Authorization"] = []string{"Basic " + cred}
					} else if rng.IntN(2) == 0 {
						headers["Authorization"] = []string{"Bearer invalid-token"}
					}
				} else {
					useBearer := len(shadowTokens) > 0 && (len(shadowUsers) == 0 || rng.IntN(2) == 0)
					if useBearer {
						for tok := range shadowTokens {
							headers["Authorization"] = []string{"Bearer " + tok}
							break
						}
					} else {
						for u, p := range shadowUsers {
							cred := base64.StdEncoding.EncodeToString([]byte(u + ":" + p))
							headers["Authorization"] = []string{"Basic " + cred}
							break
						}
					}
				}
			}

			isRPC := rng.IntN(7) == 0
			var (
				req           coreRequest
				targetDS      Datastore
				targetKey     string
				preExists     bool
				preExisting   shadowResource
				payloadKind   string
				payloadFormat wireFormat
				payloadValid  bool
			)

			if isRPC {
				opName := rpcNames[rng.IntN(len(rpcNames))]
				method := "POST"
				if rng.IntN(8) == 0 {
					if rng.IntN(2) == 0 {
						method = "GET"
					} else {
						method = "HEAD"
					}
				}
				req = coreRequest{
					Method:     method,
					Path:       "/restconf/operations/" + opName,
					RemoteAddr: "192.0.2.10:50100",
					Headers:    headers,
					Body:       []byte(`{"input":{"force":true}}`),
				}
			} else {
				targetDS = allDatastores[rng.IntN(len(allDatastores))]
				targetKey = resourceKeys[rng.IntN(len(resourceKeys))]
				var reqPath string
				if targetDS == DatastoreRunning && rng.IntN(2) == 0 {
					if targetKey == "" {
						reqPath = "/restconf/data"
					} else {
						reqPath = "/restconf/data/" + targetKey
					}
					seen["route:/data"]++
				} else {
					if targetKey == "" {
						reqPath = "/restconf/ds/" + string(targetDS)
					} else {
						reqPath = "/restconf/ds/" + string(targetDS) + "/" + targetKey
					}
					seen["route:/ds/"+string(targetDS)]++
				}

				method := methods[rng.IntN(len(methods))]
				rawQuery := ""
				if method == "GET" || method == "HEAD" || rng.IntN(8) == 0 {
					rawQuery = queryChoices[rng.IntN(len(queryChoices))]
					if rawQuery == "content=invalid" && rng.IntN(2) == 0 {
						rawQuery = ""
					}
				}
				// PUT bodies carry the name and key of their target.
				leaf, _ := parseResourcePath(targetKey).leaf()
				entryName := fmt.Sprintf("item-%d", stepIdx%5)
				if leaf.keyed {
					entryName = leaf.keys[0]
				}
				var body []byte
				switch method {
				case "POST", "PUT":
					switch rng.IntN(10) {
					case 0, 1, 2, 3, 4:
						headers["Content-Type"] = []string{MediaTypeJSON}
						body = fmt.Appendf(nil, `{"id":%d,"name":%q,"enabled":true}`, stepIdx, entryName)
						payloadKind, payloadFormat, payloadValid = "json-obj", formatJSON, true
					case 5, 6:
						headers["Content-Type"] = []string{MediaTypeXML}
						body = fmt.Appendf(nil, `<%[1]s xmlns="urn:example"><seq>%[2]d</seq></%[1]s>`, cmp.Or(leaf.name, "data"), stepIdx)
						payloadKind, payloadFormat, payloadValid = "xml", formatXML, true
					case 7:
						headers["Content-Type"] = []string{MediaTypeJSON}
						body = fmt.Appendf(nil, `[%d,%d]`, stepIdx, stepIdx+1)
						payloadKind, payloadFormat, payloadValid = "json-arr", formatJSON, true
					case 8:
						headers["Content-Type"] = []string{MediaTypeJSON}
						body = []byte(`{"broken":`)
						payloadKind, payloadFormat, payloadValid = "bad-json", formatJSON, false
					case 9:
						headers["Content-Type"] = []string{MediaTypeXML}
						body = []byte(`<item><unclosed`)
						payloadKind, payloadFormat, payloadValid = "bad-xml", formatXML, false
					}
				case "PATCH":
					switch rng.IntN(5) {
					case 0, 1, 2:
						headers["Content-Type"] = []string{MediaTypeJSON}
						body = fmt.Appendf(nil, `{"patched":%d,"enabled":false}`, stepIdx)
						payloadKind = "patch-obj"
					case 3:
						headers["Content-Type"] = []string{MediaTypeJSON}
						body = []byte(`[1,2,3]`)
						payloadKind = "patch-arr"
					case 4:
						headers["Content-Type"] = []string{MediaTypeJSON}
						body = []byte(`{"bad-patch":`)
						payloadKind = "patch-bad"
					}
				}

				if method == "POST" {
					reqPath = strings.TrimSuffix(reqPath, "/"+targetKey)
					targetKey = "example:store/json"
					switch payloadKind {
					case "json-obj":
						body = []byte(`{"item":{"enabled":true}}`)
					case "xml":
						targetKey = "example:store/xml"
						body = []byte(`<item><enabled>true</enabled></item>`)
					default:
						payloadValid = false
					}
					reqPath += "/" + targetKey
				}

				existing, exists := shadow.get(targetDS, targetKey)
				preExists, preExisting = exists, existing

				curTag := `"1"`
				if exists {
					curTag = existing.etag
				}
				switch rng.IntN(10) {
				case 0, 1, 2:
					switch rng.IntN(5) {
					case 0:
						headers["If-Match"] = []string{curTag}
					case 1:
						headers["If-Match"] = []string{"W/" + curTag}
					case 2:
						headers["If-Match"] = []string{`"999999"`}
					case 3:
						headers["If-Match"] = []string{"*"}
					case 4:
						headers["If-Match"] = []string{fmt.Sprintf(`"0", W/%s, %s, "999998"`, curTag, curTag)}
					}
				case 3, 4:
					switch rng.IntN(4) {
					case 0:
						headers["If-None-Match"] = []string{curTag}
					case 1:
						headers["If-None-Match"] = []string{"W/" + curTag}
					case 2:
						headers["If-None-Match"] = []string{"*"}
					case 3:
						headers["If-None-Match"] = []string{`"888888"`}
					}
				}
				req = coreRequest{
					Method:     method,
					Path:       reqPath,
					RawQuery:   rawQuery,
					RemoteAddr: "192.0.2.10:50100",
					Headers:    headers,
					Body:       body,
				}
			}

			prevETagSeq := core.etagSeq
			wantStatus, wantHeaders, wantBody, commitFn := predictRestconfStep(
				now,
				req,
				isRPC,
				targetDS,
				targetKey,
				payloadFormat,
				payloadValid,
				&shadow,
				shadowUsers,
				shadowTokens,
			)

			res := core.step(now, req)
			shadow.seq++
			shadow.retained++

			if req.Method == "HEAD" && len(res.Body) != 0 {
				t.Fatalf("seed=%d step=%d HEAD returned %d body bytes, want 0", seed, stepIdx, len(res.Body))
			}

			switch hookKind {
			case hookDrop:
				if !res.Drop || res.StatusCode != 0 || len(res.Body) != 0 {
					t.Fatalf("seed=%d step=%d expected Drop response, got %+v", seed, stepIdx, res)
				}
			case hookSendRaw:
				if res.Drop || res.StatusCode != 502 {
					t.Fatalf("seed=%d step=%d SendRaw got %+v", seed, stepIdx, res)
				}
				if req.Method != "HEAD" && string(res.Body) != "hook-raw" {
					t.Fatalf("seed=%d step=%d SendRaw body=%q, want hook-raw", seed, stepIdx, res.Body)
				}
			case hookRespondError:
				if res.Drop || res.StatusCode != 503 {
					t.Fatalf("seed=%d step=%d RespondError got %+v", seed, stepIdx, res)
				}
			case hookNil, hookDelay:
				if res.Drop {
					t.Fatalf("seed=%d step=%d unexpected Drop", seed, stepIdx)
				}
				wantDelay := time.Duration(0)
				if hookKind == hookDelay {
					wantDelay = 20 * time.Millisecond
				}
				if res.Delay != wantDelay {
					t.Fatalf("seed=%d step=%d delay=%v, want %v", seed, stepIdx, res.Delay, wantDelay)
				}
				if commitFn != nil {
					newETag := commitFn()
					if newETag != "" {
						wantHeaders["ETag"] = newETag
					}
				}
				if res.StatusCode != wantStatus {
					t.Fatalf("seed=%d step=%d %s %s?%s status=%d, want %d (body=%s)",
						seed, stepIdx, req.Method, req.Path, req.RawQuery, res.StatusCode, wantStatus, res.Body)
				}
				for hk, hv := range wantHeaders {
					if got := firstHeader(res.Headers, hk); got != hv {
						t.Fatalf("seed=%d step=%d %s %s header %s=%q, want %q",
							seed, stepIdx, req.Method, req.Path, hk, got, hv)
					}
				}
				if wantBody != nil {
					if req.Method == "HEAD" {
						wantBody = nil
					}
					if !bytes.Equal(res.Body, wantBody) {
						t.Fatalf("seed=%d step=%d %s %s body=%q, want %q",
							seed, stepIdx, req.Method, req.Path, res.Body, wantBody)
					}
				}
				recordCoverage(seen, req, isRPC, targetDS, preExists, preExisting, payloadKind, res.StatusCode, res.Headers)
			}

			isSuccessfulWrite := !res.Drop && (req.Method == "POST" && res.StatusCode == 201 ||
				req.Method == "PUT" && (res.StatusCode == 201 || res.StatusCode == 204) ||
				req.Method == "PATCH" && res.StatusCode == 204)
			if isSuccessfulWrite {
				gotETag := firstHeader(res.Headers, "ETag")
				stored, ok := shadow.get(targetDS, targetKey)
				if !ok || gotETag == "" || gotETag != stored.etag {
					t.Fatalf("seed=%d step=%d write ETag=%q stored=(%v,%q)", seed, stepIdx, gotETag, ok, stored.etag)
				}
				if core.etagSeq <= prevETagSeq {
					t.Fatalf("seed=%d step=%d etagSeq=%d did not advance past %d", seed, stepIdx, core.etagSeq, prevETagSeq)
				}
			} else if core.etagSeq != prevETagSeq {
				t.Fatalf("seed=%d step=%d non-write advanced etagSeq from %d to %d", seed, stepIdx, prevETagSeq, core.etagSeq)
			}

			shadow.assertInvariants(t, seed, stepIdx, &core, frozenRO)
		}
	}

	requiredCoverage := []string{
		"route:/data",
		"route:/ds/" + string(DatastoreRunning),
		"route:/ds/" + string(DatastoreCandidate),
		"route:/ds/" + string(DatastoreStartup),
		"route:/ds/" + string(DatastoreIntended),
		"route:/ds/" + string(DatastoreOperational),
		"post:201:json",
		"post:201:xml",
		"put:201Or204:json",
		"put:201Or204:xml",
		"write:400:bad-json",
		"write:400:bad-xml",
		"patch:204",
		"patch:400:on-xml",
		"patch:400:on-array",
		"patch:404",
		"delete:204",
		"delete:404",
		"get:200",
		"head:200",
		"options:200",
		"ro:405",
		"cond:ok:exact-if-match",
		"cond:ok:star-if-match",
		"cond:ok:list-if-match",
		"cond:412:weak-if-match",
		"cond:412:stale-if-match",
		"cond:304:exact-if-none-match",
		"cond:304:weak-if-none-match",
		"cond:304:star-if-none-match",
		"cond:412:write-if-none-match",
		"query:content-valid",
		"query:content-invalid-400",
		"rpc:200:json",
		"rpc:200:xml",
		"rpc:204",
		"rpc:409",
		"auth:401:basic",
		"auth:401:bearer",
		"resetRequests",
		"hook:nil",
		"hook:drop",
		"hook:sendRaw",
		"hook:respondError",
		"hook:delay",
	}
	for _, key := range requiredCoverage {
		if seen[key] == 0 {
			t.Fatalf("random walk failed to exercise required scenario %q", key)
		}
	}
}

func predictRestconfStep(
	now time.Time,
	req coreRequest,
	isRPC bool,
	ds Datastore,
	resKey string,
	payloadFormat wireFormat,
	payloadValid bool,
	shadow *shadowNMDA,
	users map[string]string,
	tokens map[string]struct{},
) (status int, wantHeaders map[string]string, wantBody []byte, commit func() string) {
	wantHeaders = map[string]string{"Cache-Control": "no-cache"}
	format, acceptOK := negotiateAccept(firstHeader(req.Headers, "Accept"))

	if !shadowCheckAuth(users, tokens, req.Headers) {
		if len(tokens) > 0 && len(users) == 0 {
			wantHeaders["WWW-Authenticate"] = `Bearer realm="restconf"`
		} else {
			wantHeaders["WWW-Authenticate"] = `Basic realm="restconf"`
		}
		wantHeaders["Content-Type"] = format.mediaType()
		return 401, wantHeaders, nil, nil
	}
	if !acceptOK {
		wantHeaders["Content-Type"] = MediaTypeJSON
		return 406, wantHeaders, nil, nil
	}

	if isRPC {
		if req.Method != "POST" {
			wantHeaders["Allow"] = "POST"
			wantHeaders["Content-Type"] = format.mediaType()
			return 405, wantHeaders, nil, nil
		}
		opName := strings.TrimPrefix(req.Path, "/restconf/operations/")
		switch opName {
		case "example:echo-json":
			wantHeaders["Content-Type"] = format.mediaType()
			return 200, wantHeaders, []byte(`{"example:output":{"ok":true}}`), nil
		case "example:echo-xml":
			wantHeaders["Content-Type"] = format.mediaType()
			return 200, wantHeaders, []byte(`<output xmlns="urn:example"><ok>true</ok></output>`), nil
		case "example:noop":
			return 204, wantHeaders, []byte{}, nil
		case "example:fail":
			wantHeaders["Content-Type"] = format.mediaType()
			return 409, wantHeaders, marshalErrors(format, Error{
				ErrorType:    "application",
				ErrorTag:     "resource-denied",
				ErrorMessage: "operation locked",
			}), nil
		default:
			wantHeaders["Content-Type"] = format.mediaType()
			return 501, wantHeaders, nil, nil
		}
	}

	if req.RawQuery == "content=invalid" {
		wantHeaders["Content-Type"] = format.mediaType()
		return 400, wantHeaders, nil, nil
	}
	if req.RawQuery != "" && req.Method != "GET" && req.Method != "HEAD" {
		wantHeaders["Content-Type"] = format.mediaType()
		return 400, wantHeaders, nil, nil
	}

	existing, exists := shadow.get(ds, resKey)
	ifMatch := firstHeader(req.Headers, "If-Match")
	ifNoneMatch := firstHeader(req.Headers, "If-None-Match")

	switch req.Method {
	case "OPTIONS":
		if ds.readOnly() {
			wantHeaders["Allow"] = "GET, HEAD, OPTIONS"
		} else {
			wantHeaders["Allow"] = "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
		}
		return 200, wantHeaders, []byte{}, nil

	case "GET", "HEAD":
		if !exists {
			if resKey == "" {
				wantHeaders["Content-Type"] = format.mediaType()
				if format == formatXML {
					if ds == DatastoreIntended {
						return 200, wantHeaders, []byte(`<data xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf"><system xmlns="urn:ietf:params:xml:ns:yang:ietf-system"><hostname>ro-intended</hostname></system></data>`), nil
					}
					return 200, wantHeaders, []byte(`<data xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf"/>`), nil
				}
				return 200, wantHeaders, []byte(`{}`), nil
			}
			wantHeaders["Content-Type"] = format.mediaType()
			return 404, wantHeaders, nil, nil
		}
		if ifMatch != "" && !shadowStrongETagMatch(ifMatch, existing.etag) {
			wantHeaders["Content-Type"] = format.mediaType()
			return 412, wantHeaders, nil, nil
		}
		if ifNoneMatch != "" && shadowWeakETagMatch(ifNoneMatch, existing.etag) {
			wantHeaders["ETag"] = existing.etag
			return 304, wantHeaders, []byte{}, nil
		}
		wantHeaders["Content-Type"] = existing.format.mediaType()
		wantHeaders["ETag"] = existing.etag
		return 200, wantHeaders, bytes.Clone(existing.data), nil
	}

	if ds.readOnly() {
		wantHeaders["Allow"] = "GET, HEAD, OPTIONS"
		wantHeaders["Content-Type"] = format.mediaType()
		return 405, wantHeaders, nil, nil
	}
	if ifMatch != "" && (!exists || !shadowStrongETagMatch(ifMatch, existing.etag)) {
		wantHeaders["Content-Type"] = format.mediaType()
		return 412, wantHeaders, nil, nil
	}
	if ifNoneMatch != "" && exists && shadowWeakETagMatch(ifNoneMatch, existing.etag) {
		wantHeaders["Content-Type"] = format.mediaType()
		return 412, wantHeaders, nil, nil
	}

	switch req.Method {
	case "DELETE":
		if !exists {
			wantHeaders["Content-Type"] = format.mediaType()
			return 404, wantHeaders, nil, nil
		}
		return 204, wantHeaders, []byte{}, func() string {
			shadow.del(ds, resKey)
			return ""
		}

	case "POST":
		if !payloadValid {
			wantHeaders["Content-Type"] = format.mediaType()
			return 400, wantHeaders, nil, nil
		}
		if bytes.Contains(existing.data, []byte("enabled")) {
			wantHeaders["Content-Type"] = format.mediaType()
			return 409, wantHeaders, nil, nil
		}
		wantHeaders["Location"] = req.Path + "/item"
		updated := req.Body
		if payloadFormat == formatXML {
			updated = []byte("<xml>" + string(req.Body) + "</xml>")
		}
		return 201, wantHeaders, []byte{}, func() string { return shadow.put(ds, resKey, updated, payloadFormat, now) }

	case "PUT":
		if !payloadValid {
			wantHeaders["Content-Type"] = format.mediaType()
			return 400, wantHeaders, nil, nil
		}
		code := 201
		if exists {
			code = 204
		}
		bodyCopy := bytes.Clone(req.Body)
		return code, wantHeaders, []byte{}, func() string {
			return shadow.put(ds, resKey, bodyCopy, payloadFormat, now)
		}

	case "PATCH":
		if !exists {
			wantHeaders["Content-Type"] = format.mediaType()
			return 404, wantHeaders, nil, nil
		}
		merged, ok := shadowJSONMerge(existing.data, req.Body)
		if !ok {
			wantHeaders["Content-Type"] = format.mediaType()
			return 400, wantHeaders, nil, nil
		}
		return 204, wantHeaders, []byte{}, func() string {
			return shadow.put(ds, resKey, merged, formatJSON, now)
		}
	}

	return 405, wantHeaders, nil, nil
}

func recordCoverage(
	seen map[string]int,
	req coreRequest,
	isRPC bool,
	ds Datastore,
	preExists bool,
	preExisting shadowResource,
	payloadKind string,
	status int,
	respHeaders map[string][]string,
) {
	if status == 401 {
		www := firstHeader(respHeaders, "WWW-Authenticate")
		if strings.HasPrefix(www, "Bearer ") {
			seen["auth:401:bearer"]++
		} else if strings.HasPrefix(www, "Basic ") {
			seen["auth:401:basic"]++
		}
		return
	}
	if isRPC {
		switch status {
		case 200:
			if firstHeader(respHeaders, "Content-Type") == MediaTypeXML {
				seen["rpc:200:xml"]++
			} else {
				seen["rpc:200:json"]++
			}
		case 204:
			seen["rpc:204"]++
		case 409:
			seen["rpc:409"]++
		}
		return
	}

	if req.RawQuery == "content=invalid" && status == 400 {
		seen["query:content-invalid-400"]++
		return
	}
	if (req.RawQuery == "content=config" || req.RawQuery == "content=nonconfig" || req.RawQuery == "content=all") && status < 400 {
		seen["query:content-valid"]++
	}
	if ds.readOnly() && status == 405 {
		seen["ro:405"]++
	}

	ifMatch := firstHeader(req.Headers, "If-Match")
	ifNoneMatch := firstHeader(req.Headers, "If-None-Match")
	if status < 400 && preExists && ifMatch != "" {
		switch {
		case ifMatch == preExisting.etag:
			seen["cond:ok:exact-if-match"]++
		case ifMatch == "*":
			seen["cond:ok:star-if-match"]++
		case strings.Contains(ifMatch, ","):
			seen["cond:ok:list-if-match"]++
		}
	}
	if status == 412 {
		if strings.HasPrefix(ifMatch, "W/") {
			seen["cond:412:weak-if-match"]++
		} else if ifMatch == `"999999"` {
			seen["cond:412:stale-if-match"]++
		} else if ifNoneMatch != "" && ifMatch == "" {
			seen["cond:412:write-if-none-match"]++
		}
	}
	if status == 304 && preExists && ifNoneMatch != "" {
		switch {
		case ifNoneMatch == preExisting.etag:
			seen["cond:304:exact-if-none-match"]++
		case strings.HasPrefix(ifNoneMatch, "W/"):
			seen["cond:304:weak-if-none-match"]++
		case ifNoneMatch == "*":
			seen["cond:304:star-if-none-match"]++
		}
	}

	switch req.Method {
	case "GET":
		if status == 200 {
			seen["get:200"]++
		}
	case "HEAD":
		if status == 200 {
			seen["head:200"]++
		}
	case "OPTIONS":
		if status == 200 {
			seen["options:200"]++
		}
	case "POST":
		if status == 201 && payloadKind == "xml" {
			seen["post:201:xml"]++
		} else if status == 201 {
			seen["post:201:json"]++
		}
	case "PUT":
		if status == 201 || status == 204 {
			if payloadKind == "xml" {
				seen["put:201Or204:xml"]++
			} else {
				seen["put:201Or204:json"]++
			}
		}
	case "PATCH":
		switch status {
		case 204:
			seen["patch:204"]++
		case 400:
			if preExists && preExisting.format == formatXML {
				seen["patch:400:on-xml"]++
			}
			if (preExists && len(preExisting.data) > 0 && preExisting.data[0] == '[') || payloadKind == "patch-arr" {
				seen["patch:400:on-array"]++
			}
		case 404:
			seen["patch:404"]++
		}
	case "DELETE":
		switch status {
		case 204:
			seen["delete:204"]++
		case 404:
			seen["delete:404"]++
		}
	}
	if status == 400 && payloadKind == "bad-json" {
		seen["write:400:bad-json"]++
	}
	if status == 400 && payloadKind == "bad-xml" {
		seen["write:400:bad-xml"]++
	}
}

func TestRestconfCoreDefensiveCloneAndAcceptSpecificity(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("defensive_clone_isolation", func(t *testing.T) {
		core := newServerCore("/restconf")

		seedBuf := []byte(`{"hostname":"router-1"}`)
		core.setResource(DatastoreRunning, "ietf-system:system", seedBuf, formatJSON, now)
		seedBuf[2] = 'X'

		gotRes, ok := core.getResource(DatastoreRunning, "ietf-system:system")
		if !ok || string(gotRes.data) != `{"hostname":"router-1"}` {
			t.Fatalf("setResource aliased caller slice: got %q", gotRes.data)
		}
		gotRes.data[2] = 'Y'

		gotAgain, ok := core.getResource(DatastoreRunning, "ietf-system:system")
		if !ok || string(gotAgain.data) != `{"hostname":"router-1"}` {
			t.Fatalf("getResource aliased internal slice: got %q", gotAgain.data)
		}

		reqHeaders := map[string][]string{
			"Content-Type": {MediaTypeJSON},
			"X-Trace":      {"trace-orig"},
		}
		reqBody := []byte(`{"mtu":1500}`)
		var capturedEx *Exchange
		core.onRequest = func(ex *Exchange) {
			capturedEx = ex
			ex.Headers["X-Trace"][0] = "trace-hook-mutated"
			ex.Headers["X-Hook-Added"] = []string{"hook"}
			ex.Body[2] = 'Z'
		}

		putRes := core.step(now, coreRequest{
			Method:  "PUT",
			Path:    "/restconf/data/example:iface",
			Headers: reqHeaders,
			Body:    reqBody,
		})
		if putRes.StatusCode != 201 {
			t.Fatalf("PUT status = %d, want 201", putRes.StatusCode)
		}
		if reqHeaders["X-Trace"][0] != "trace-orig" || len(reqHeaders) != 2 {
			t.Fatalf("Exchange.Headers mutation leaked into caller coreRequest.Headers: %+v", reqHeaders)
		}
		if string(reqBody) != `{"mtu":1500}` {
			t.Fatalf("Exchange.Body mutation leaked into caller coreRequest.Body: %q", reqBody)
		}

		reqHeaders["X-Trace"][0] = "caller-after-step"
		reqHeaders["X-Caller-Added"] = []string{"after"}
		reqBody[0] = '!'
		putRes.Headers["ETag"][0] = `"tampered"`
		putRes.Headers["X-Resp-Tamper"] = []string{"1"}

		capturedEx.Headers["X-Trace"][0] = "post-step-ex-tamper"
		capturedEx.Headers["X-Post-Step"] = []string{"1"}
		capturedEx.Body[0] = '?'

		storedIface, ok := core.getResource(DatastoreRunning, "example:iface")
		if !ok || string(storedIface.data) != `{"mtu":1500}` {
			t.Fatalf("stored resource corrupted by Exchange.Body or coreRequest.Body mutation: %q", storedIface.data)
		}
		if storedIface.etag == `"tampered"` {
			t.Fatalf("coreResponse.Headers mutation corrupted stored ETag: %q", storedIface.etag)
		}

		snap1 := core.requestsSnapshot()
		if len(snap1) != 1 || snap1[0].Headers["X-Trace"][0] != "trace-hook-mutated" || snap1[0].Headers["X-Post-Step"] != nil {
			t.Fatalf("post-step Exchange.Headers mutation leaked into recorded request: %+v", snap1[0].Headers)
		}
		if string(snap1[0].Body) != `{"Ztu":1500}` {
			t.Fatalf("post-step Exchange.Body or coreRequest.Body mutation leaked into recorded body: %q", snap1[0].Body)
		}

		snap1[0].Headers["X-Trace"][0] = "snapshot-tampered"
		snap1[0].Headers["X-Snap-Added"] = []string{"snap"}
		snap1[0].Body[0] = '#'
		snap2 := core.requestsSnapshot()
		if snap2[0].Headers["X-Trace"][0] != "trace-hook-mutated" || snap2[0].Headers["X-Snap-Added"] != nil || string(snap2[0].Body) != `{"Ztu":1500}` {
			t.Fatalf("requestsSnapshot mutation leaked into serverCore: headers=%+v body=%q", snap2[0].Headers, snap2[0].Body)
		}

		core.onRequest = nil
		getRes := core.step(now, coreRequest{
			Method: "GET",
			Path:   "/restconf/data/example:iface",
		})
		if string(getRes.Body) != `{"mtu":1500}` {
			t.Fatalf("GET body = %q, want {\"mtu\":1500}", getRes.Body)
		}
		getRes.Body[2] = 'Q'
		getRes2 := core.step(now, coreRequest{
			Method: "GET",
			Path:   "/restconf/data/example:iface",
		})
		if string(getRes2.Body) != `{"mtu":1500}` {
			t.Fatalf("coreResponse.Body mutation corrupted subsequent GET: %q", getRes2.Body)
		}

		sendRawBuf := []byte(`{"raw":1}`)
		core.onRequest = func(ex *Exchange) {
			ex.SendRaw(200, MediaTypeJSON, sendRawBuf)
			sendRawBuf[2] = 'X'
		}
		rawRes := core.step(now, coreRequest{Method: "GET", Path: "/restconf/data/example:iface"})
		sendRawBuf[3] = 'Y'
		if string(rawRes.Body) != `{"raw":1}` {
			t.Fatalf("Exchange.SendRaw aliased caller slice: got %q", rawRes.Body)
		}

		opOutBuf := []byte(`{"out":"clean"}`)
		core.setOperation("example:clone-check", func(opBody []byte) ([]byte, error) {
			opBody[2] = 'K'
			return opOutBuf, nil
		})
		core.onRequest = func(ex *Exchange) {
			opOutBuf[2] = 'M'
		}
		rpcCallerBody := []byte(`{"in":"orig"}`)
		rpcRes := core.step(now, coreRequest{
			Method:  "POST",
			Path:    "/restconf/operations/example:clone-check",
			Headers: map[string][]string{"Content-Type": {MediaTypeJSON}},
			Body:    rpcCallerBody,
		})
		opOutBuf[3] = 'N'
		if string(rpcCallerBody) != `{"in":"orig"}` {
			t.Fatalf("OperationFunc opBody mutation leaked into caller coreRequest.Body: %q", rpcCallerBody)
		}
		if string(rpcRes.Body) != `{"out":"clean"}` {
			t.Fatalf("OperationFunc output slice aliased response body: %q", rpcRes.Body)
		}
		rpcSnap := core.requestsSnapshot()
		lastRec := rpcSnap[len(rpcSnap)-1]
		if string(lastRec.Body) != `{"in":"orig"}` {
			t.Fatalf("OperationFunc opBody mutation leaked into RecordedRequest.Body: %q", lastRec.Body)
		}
	})

	t.Run("rfc9110_accept_specificity_and_qvalues", func(t *testing.T) {
		// RFC 9110 §12.5.1: more specific media ranges win ties at equal quality weight,
		// and qvalue allows at most three decimal digits in [0.000, 1.000].
		cases := []struct {
			accept  string
			wantFmt wireFormat
			wantOK  bool
		}{
			{accept: "", wantFmt: formatJSON, wantOK: true},
			{accept: "*/*, application/yang-data+xml", wantFmt: formatXML, wantOK: true},
			{accept: "application/yang-data+xml, */*", wantFmt: formatXML, wantOK: true},
			{accept: "application/*, application/yang-data+xml", wantFmt: formatXML, wantOK: true},
			{accept: "application/yang-data+xml, application/*", wantFmt: formatXML, wantOK: true},
			{accept: "application/xml, application/yang-data+json", wantFmt: formatJSON, wantOK: true},
			{accept: "application/json, application/yang-data+xml", wantFmt: formatXML, wantOK: true},
			{accept: "text/xml, application/yang-data+json", wantFmt: formatJSON, wantOK: true},
			{accept: "application/yang-data+json;q=0, application/yang-data+xml", wantFmt: formatXML, wantOK: true},
			{accept: "application/yang-data+json;q=0.000, application/yang-data+xml;q=0.001", wantFmt: formatXML, wantOK: true},
			{accept: "application/yang-data+xml;q=0, */*;q=0.001", wantFmt: formatJSON, wantOK: true},
			{accept: "application/yang-data+json;q=0", wantFmt: formatJSON, wantOK: false},
			{accept: "application/yang-data+json;q=0, application/yang-data+xml;q=0.000", wantFmt: formatJSON, wantOK: false},
			{accept: "application/yang-data+xml;q=0.001", wantFmt: formatXML, wantOK: true},
			{accept: "application/yang-data+json;q=0.999, application/yang-data+xml;q=1.000", wantFmt: formatXML, wantOK: true},
			{accept: "application/yang-data+xml;q=1.0000", wantFmt: formatJSON, wantOK: false},
			{accept: "application/yang-data+xml;q=1.0000, application/yang-data+json;q=0.001", wantFmt: formatJSON, wantOK: true},
			{accept: "application/yang-data+xml;q=0.0001", wantFmt: formatJSON, wantOK: false},
			{accept: "application/yang-data+xml;q=1.001", wantFmt: formatJSON, wantOK: false},
		}

		core := newServerCore("/restconf")
		for _, tc := range cases {
			gotFmt, gotOK := negotiateAccept(tc.accept)
			if gotOK != tc.wantOK || (tc.wantOK && gotFmt != tc.wantFmt) {
				t.Fatalf("negotiateAccept(%q) = (%v, %v), want (%v, %v)",
					tc.accept, gotFmt, gotOK, tc.wantFmt, tc.wantOK)
			}

			res := core.step(now, coreRequest{
				Method:  "GET",
				Path:    "/restconf/yang-library-version",
				Headers: map[string][]string{"Accept": {tc.accept}},
			})
			if !tc.wantOK {
				if res.StatusCode != 406 {
					t.Fatalf("step Accept=%q status=%d, want 406", tc.accept, res.StatusCode)
				}
				continue
			}
			if res.StatusCode != 200 || firstHeader(res.Headers, "Content-Type") != tc.wantFmt.mediaType() {
				t.Fatalf("step Accept=%q -> (%d, %q), want (200, %q)",
					tc.accept, res.StatusCode, firstHeader(res.Headers, "Content-Type"), tc.wantFmt.mediaType())
			}
		}
	})
}
