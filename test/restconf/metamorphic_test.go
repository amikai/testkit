package restconf_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

const metaRestconfResourceXMLNS = "urn:example:restconf:meta"

type metaRestconfStepReply struct {
	status  int
	headers http.Header
	body    []byte
}

type metaRestconfRecordedSummary struct {
	Seq           int
	Method        string
	Path          string
	RawQuery      string
	Authenticated bool
	StatusCode    int
	Body          []byte
}

type metaRestconfSegRunResult struct {
	statuses      []int
	respBodies    [][]byte
	etags         []string
	datastoreSnap map[string][]byte
	requests      []metaRestconfRecordedSummary
}

func metaRestconfDrawLogicalMap(rt *rapid.T, label string) map[string]string {
	keys := []string{"name", "mtu", "descr", "role", "vlan", "metric"}
	vals := []string{
		"eth0",
		"1500",
		"leaf & spine <1>",
		`quote"and'tick`,
		"utf8-介面-ok",
		"",
		"line1\nline2\tend",
	}
	count := rapid.IntRange(1, 4).Draw(rt, label+".len")
	out := make(map[string]string, count)
	for i := range count {
		k := rapid.SampledFrom(keys).Draw(rt, fmt.Sprintf("%s.k%d", label, i))
		v := rapid.SampledFrom(vals).Draw(rt, fmt.Sprintf("%s.v%d", label, i))
		out[k] = v
	}
	return out
}

// metaRestconfNameEntry returns the node name of resource path key, and sets
// the "name" leaf of entry to the list key if there is one.
func metaRestconfNameEntry(key string, entry map[string]string) string {
	node, value, keyed := strings.Cut(key[strings.LastIndexByte(key, '/')+1:], "=")
	if keyed {
		entry["name"] = value
	}
	return node[strings.IndexByte(node, ':')+1:]
}

func metaRestconfEncodeJSONMap(m map[string]string) []byte {
	if m == nil {
		m = map[string]string{}
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

func metaRestconfEncodeXMLMap(rootElem string, m map[string]string) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var buf bytes.Buffer
	buf.WriteByte('<')
	buf.WriteString(rootElem)
	buf.WriteString(` xmlns="`)
	buf.WriteString(metaRestconfResourceXMLNS)
	buf.WriteString(`">`)
	for _, k := range keys {
		buf.WriteByte('<')
		buf.WriteString(k)
		buf.WriteByte('>')
		if err := xml.EscapeText(&buf, []byte(m[k])); err != nil {
			panic(err)
		}
		buf.WriteString("</")
		buf.WriteString(k)
		buf.WriteByte('>')
	}
	buf.WriteString("</")
	buf.WriteString(rootElem)
	buf.WriteByte('>')
	return buf.Bytes()
}

func metaRestconfDecodeJSONLogicalMap(raw []byte) (map[string]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var m map[string]string
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON tokens")
	}
	if m == nil {
		return nil, errors.New("nil JSON object")
	}
	// RFC 7951 module-qualified ietf-restconf:yang-library-version corresponds
	// to <yang-library-version> in the ietf-restconf XML namespace (RFC 8040 §3.3.3).
	if ver, ok := m["ietf-restconf:yang-library-version"]; ok && len(m) == 1 {
		return map[string]string{"yang-library-version": ver}, nil
	}
	return m, nil
}

func metaRestconfDecodeXMLLogicalMap(raw []byte) (map[string]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var root xml.StartElement
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			root = se
			break
		}
		if cd, ok := tok.(xml.CharData); ok && len(bytes.TrimSpace(cd)) == 0 {
			continue
		}
		return nil, fmt.Errorf("unexpected leading XML token %T", tok)
	}

	children := make(map[string]string)
	var rootText strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.CharData:
			rootText.Write(t)
		case xml.StartElement:
			val, err := readRefXMLLeafText(dec, t.Name)
			if err != nil {
				return nil, err
			}
			children[t.Name.Local] = val
		case xml.EndElement:
			if t.Name != root.Name {
				return nil, fmt.Errorf("mismatched root closing tag %v, want %v", t.Name, root.Name)
			}
			if err := expectRefXMLEOF(dec); err != nil {
				return nil, err
			}
			if len(children) > 0 {
				if strings.TrimSpace(rootText.String()) != "" {
					return nil, fmt.Errorf("unexpected mixed text %q in container %v", rootText.String(), root.Name)
				}
				return children, nil
			}
			if root.Name.Space == restconfXMLNS && root.Name.Local == "yang-library-version" {
				return map[string]string{"yang-library-version": rootText.String()}, nil
			}
			if strings.TrimSpace(rootText.String()) != "" {
				return nil, fmt.Errorf("unexpected leaf text %q in empty container %v", rootText.String(), root.Name)
			}
			return map[string]string{}, nil
		}
	}
}

func metaRestconfDoRequest(rt *rapid.T, client *http.Client, method, fullURL string, hdr http.Header, body []byte) metaRestconfStepReply {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		rt.Fatalf("http.NewRequest(%s %s): %v", method, fullURL, err)
	}
	if hdr != nil {
		req.Header = hdr.Clone()
	}
	resp, err := client.Do(req)
	if err != nil {
		rt.Fatalf("client.Do(%s %s): %v", method, fullURL, err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		rt.Fatalf("read response body (%s %s): %v", method, fullURL, err)
	}
	return metaRestconfStepReply{
		status:  resp.StatusCode,
		headers: resp.Header.Clone(),
		body:    raw,
	}
}

func metaRestconfSnapshotDatastores(srv *restconftest.Server, keys []string) map[string][]byte {
	snap := make(map[string][]byte)
	allKeys := append([]string{""}, keys...)
	for _, ds := range allNMDADatastores {
		for _, k := range allKeys {
			if data, ok := srv.DatastoreResource(ds, k); ok {
				snap[string(ds)+"|"+k] = data
			}
		}
	}
	return snap
}

func metaRestconfSummarizeRequests(reqs []restconftest.RecordedRequest) []metaRestconfRecordedSummary {
	out := make([]metaRestconfRecordedSummary, len(reqs))
	for i, r := range reqs {
		out[i] = metaRestconfRecordedSummary{
			Seq:           r.Seq,
			Method:        r.Method,
			Path:          r.Path,
			RawQuery:      r.RawQuery,
			Authenticated: r.Authenticated,
			StatusCode:    r.StatusCode,
			Body:          bytes.Clone(r.Body),
		}
	}
	return out
}

func TestMetamorphicRestconfJSONVsXMLEquivalence(t *testing.T) {
	resourceKeys := []string{
		"ietf-interfaces:interfaces/interface=eth0",
		"example:item=1",
		"example:item=2",
		"ietf-system:system-state",
	}
	queries := []string{"", "content=config", "content=nonconfig", "content=all", "content=invalid"}
	errStatuses := []int{
		http.StatusBadRequest,
		http.StatusForbidden,
		http.StatusConflict,
		http.StatusUnprocessableEntity,
		http.StatusInternalServerError,
		http.StatusServiceUnavailable,
	}

	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			rootPath := rapid.SampledFrom([]string{"/restconf", "/api/restconf", "/"}).Draw(rt, "rootPath")
			authMode := rapid.IntRange(0, 3).Draw(rt, "authMode")
			customErr := restconftest.Error{
				ErrorType:    rapid.SampledFrom([]string{"application", "rpc", "protocol"}).Draw(rt, "errType"),
				ErrorTag:     rapid.SampledFrom([]string{"operation-failed", "invalid-value", "resource-denied"}).Draw(rt, "errTag"),
				ErrorAppTag:  rapid.SampledFrom([]string{"", "hw-busy", "app<tag>&1"}).Draw(rt, "errAppTag"),
				ErrorPath:    rapid.SampledFrom([]string{"", "/example:op/input", `/a/b[k="v'1"]`}).Draw(rt, "errPath"),
				ErrorMessage: rapid.SampledFrom([]string{"", "linecard <busy> & retrying", "錯誤訊息"}).Draw(rt, "errMsg"),
			}
			customErrStatus := rapid.SampledFrom(errStatuses).Draw(rt, "errStatus")

			lnA := wiretest.NewPipeListener()
			defer lnA.Close()
			lnB := wiretest.NewPipeListener()
			defer lnB.Close()

			srvA := restconftest.NewUnstartedServer(nil)
			srvA.RootPath = rootPath
			srvA.Listener = lnA

			srvB := restconftest.NewUnstartedServer(nil)
			srvB.RootPath = rootPath
			srvB.Listener = lnB

			if authMode == 1 || authMode == 3 {
				srvA.SetUser("admin", "s3cret")
				srvB.SetUser("admin", "s3cret")
			}
			if authMode == 2 || authMode == 3 {
				srvA.SetToken("tok-meta")
				srvB.SetToken("tok-meta")
			}

			srvA.SetOperation("example:transform", func(reqBody []byte) ([]byte, error) {
				m := map[string]string{}
				if len(bytes.TrimSpace(reqBody)) > 0 {
					decoded, err := metaRestconfDecodeJSONLogicalMap(reqBody)
					if err != nil {
						return nil, &restconftest.Error{
							Status:       http.StatusBadRequest,
							ErrorType:    "protocol",
							ErrorTag:     "malformed-message",
							ErrorMessage: "bad rpc input",
						}
					}
					maps.Copy(m, decoded)
				}
				m["rpc"] = "ok"
				return metaRestconfEncodeJSONMap(m), nil
			})
			srvB.SetOperation("example:transform", func(reqBody []byte) ([]byte, error) {
				m := map[string]string{}
				if len(bytes.TrimSpace(reqBody)) > 0 {
					decoded, err := metaRestconfDecodeXMLLogicalMap(reqBody)
					if err != nil {
						return nil, &restconftest.Error{
							Status:       http.StatusBadRequest,
							ErrorType:    "protocol",
							ErrorTag:     "malformed-message",
							ErrorMessage: "bad rpc input",
						}
					}
					maps.Copy(m, decoded)
				}
				m["rpc"] = "ok"
				return metaRestconfEncodeXMLMap("output", m), nil
			})

			noopOp := func([]byte) ([]byte, error) {
				return nil, nil
			}
			failOp := func([]byte) ([]byte, error) {
				e := customErr
				e.Status = customErrStatus
				return nil, &e
			}
			srvA.SetOperation("example:noop", noopOp)
			srvB.SetOperation("example:noop", noopOp)
			srvA.SetOperation("example:fail", failOp)
			srvB.SetOperation("example:fail", failOp)

			etagsByTarget := make(map[string]string)
			srvB.SetListKeys("meta:item")
			const postParent = "meta:store/items"
			for _, ds := range allNMDADatastores {
				srvA.SetDatastoreResource(ds, postParent, []byte(`{}`))
				srvB.SetDatastoreResource(ds, postParent, metaRestconfEncodeXMLMap("items", nil))
			}
			lastETag := `"1"`
			seedCount := rapid.IntRange(1, 3).Draw(rt, "seedCount")
			for i := range seedCount {
				ds := rapid.SampledFrom(allNMDADatastores).Draw(rt, fmt.Sprintf("seedDS.%d", i))
				key := rapid.SampledFrom(resourceKeys).Draw(rt, fmt.Sprintf("seedKey.%d", i))
				m := metaRestconfDrawLogicalMap(rt, fmt.Sprintf("seedMap.%d", i))
				etagA := srvA.SetDatastoreResource(ds, key, metaRestconfEncodeJSONMap(m))
				etagB := srvB.SetDatastoreResource(ds, key, metaRestconfEncodeXMLMap("item", m))
				if etagA != etagB {
					rt.Fatalf("seed %d ETag mismatch: json=%q xml=%q", i, etagA, etagB)
				}
				etagsByTarget[string(ds)+"|"+key] = etagA
				lastETag = etagA
			}

			srvA.Start()
			defer srvA.Close()
			srvB.Start()
			defer srvB.Close()

			trA := &http.Transport{DialContext: lnA.DialContext, DisableCompression: true}
			defer trA.CloseIdleConnections()
			trB := &http.Transport{DialContext: lnB.DialContext, DisableCompression: true}
			defer trB.CloseIdleConnections()
			clientA := &http.Client{Transport: trA}
			clientB := &http.Client{Transport: trB}

			steps := rapid.IntRange(6, 14).Draw(rt, "steps")
			for step := range steps {
				if rapid.IntRange(0, 5).Draw(rt, fmt.Sprintf("authFlip.%d", step)) == 0 {
					if rapid.Bool().Draw(rt, fmt.Sprintf("authAdd.%d", step)) {
						srvA.SetUser("ops", "pw-ops")
						srvB.SetUser("ops", "pw-ops")
					} else {
						srvA.DeleteUser("ops")
						srvB.DeleteUser("ops")
					}
				}

				kind := rapid.IntRange(0, 9).Draw(rt, fmt.Sprintf("kind.%d", step))
				var method, path, targetID string
				var logicalPayload map[string]string
				rootElem := "item"
				hasPayload := false

				switch kind {
				case 0:
					method = rapid.SampledFrom([]string{"GET", "POST"}).Draw(rt, fmt.Sprintf("ylvMethod.%d", step))
					path = joinRestconfRoot(rootPath, "/yang-library-version")
				case 1:
					opName := rapid.SampledFrom([]string{"example:transform", "example:noop", "example:fail", "example:unknown"}).Draw(rt, fmt.Sprintf("opName.%d", step))
					method = rapid.SampledFrom([]string{"POST", "POST", "POST", "GET"}).Draw(rt, fmt.Sprintf("opMethod.%d", step))
					path = joinRestconfRoot(rootPath, "/operations/"+opName)
					if method == "POST" && opName == "example:transform" && rapid.Bool().Draw(rt, fmt.Sprintf("opHasBody.%d", step)) {
						logicalPayload = metaRestconfDrawLogicalMap(rt, fmt.Sprintf("opBody.%d", step))
						hasPayload = true
					}
				case 2:
					method = "GET"
					if rapid.Bool().Draw(rt, fmt.Sprintf("rootDataDefault.%d", step)) {
						path = joinRestconfRoot(rootPath, "/data")
						targetID = string(restconftest.DatastoreRunning) + "|"
					} else {
						ds := rapid.SampledFrom(allNMDADatastores).Draw(rt, fmt.Sprintf("rootDS.%d", step))
						path = joinRestconfRoot(rootPath, "/ds/"+string(ds))
						targetID = string(ds) + "|"
					}
				default:
					method = rapid.SampledFrom([]string{"GET", "POST", "PUT", "DELETE"}).Draw(rt, fmt.Sprintf("crudMethod.%d", step))
					key := rapid.SampledFrom(resourceKeys).Draw(rt, fmt.Sprintf("crudKey.%d", step))
					if method == "POST" {
						key = postParent
					}
					if rapid.Bool().Draw(rt, fmt.Sprintf("useDataAlias.%d", step)) {
						path = joinRestconfRoot(rootPath, "/data/"+key)
						targetID = string(restconftest.DatastoreRunning) + "|" + key
					} else {
						ds := rapid.SampledFrom(allNMDADatastores).Draw(rt, fmt.Sprintf("crudDS.%d", step))
						path = joinRestconfRoot(rootPath, "/ds/"+string(ds)+"/"+key)
						targetID = string(ds) + "|" + key
					}
					if method == "POST" || method == "PUT" {
						logicalPayload = metaRestconfDrawLogicalMap(rt, fmt.Sprintf("crudBody.%d", step))
						hasPayload = true
						if method == "PUT" {
							rootElem = metaRestconfNameEntry(key, logicalPayload)
						}
					}
				}

				rawQuery := ""
				if kind >= 2 && rapid.IntRange(0, 3).Draw(rt, fmt.Sprintf("useQuery.%d", step)) == 0 {
					rawQuery = rapid.SampledFrom(queries).Draw(rt, fmt.Sprintf("query.%d", step))
				}

				commonHdr := make(http.Header)
				switch rapid.IntRange(0, 5).Draw(rt, fmt.Sprintf("authHdr.%d", step)) {
				case 0:
					commonHdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:s3cret")))
				case 1:
					commonHdr.Set("Authorization", "Bearer tok-meta")
				case 2:
					commonHdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("ops:pw-ops")))
				case 3:
					commonHdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:wrong")))
				case 4:
					commonHdr.Set("Authorization", "Bearer invalid-token")
				case 5:
				}

				refETag := lastETag
				if targetID != "" {
					if cur, ok := etagsByTarget[targetID]; ok {
						refETag = cur
					}
				}
				switch rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("ifMatch.%d", step)) {
				case 1:
					commonHdr.Set("If-Match", refETag)
				case 2:
					commonHdr.Set("If-Match", `"9999"`)
				case 3:
					commonHdr.Set("If-Match", "W/"+refETag)
				case 4:
					commonHdr.Set("If-Match", "*")
				}
				switch rapid.IntRange(0, 3).Draw(rt, fmt.Sprintf("ifNoneMatch.%d", step)) {
				case 1:
					commonHdr.Set("If-None-Match", refETag)
				case 2:
					commonHdr.Set("If-None-Match", "*")
				case 3:
					commonHdr.Set("If-None-Match", `"9999"`)
				}

				hdrA := commonHdr.Clone()
				hdrA.Set("Accept", restconftest.MediaTypeJSON)
				hdrB := commonHdr.Clone()
				hdrB.Set("Accept", restconftest.MediaTypeXML)

				var bodyA, bodyB []byte
				if hasPayload {
					hdrA.Set("Content-Type", restconftest.MediaTypeJSON)
					hdrB.Set("Content-Type", restconftest.MediaTypeXML)
					bodyA = metaRestconfEncodeJSONMap(logicalPayload)
					bodyB = metaRestconfEncodeXMLMap(rootElem, logicalPayload)
					if kind >= 3 && method == "POST" {
						bodyA = []byte(`{"meta:item":` + string(bodyA) + "}")
					}
				}

				urlA := srvA.URL + path
				urlB := srvB.URL + path
				if rawQuery != "" {
					urlA += "?" + rawQuery
					urlB += "?" + rawQuery
				}

				repA := metaRestconfDoRequest(rt, clientA, method, urlA, hdrA, bodyA)
				repB := metaRestconfDoRequest(rt, clientB, method, urlB, hdrB, bodyB)

				if repA.status != repB.status {
					rt.Fatalf("step %d %s %s status mismatch: json=%d (%q) xml=%d (%q)",
						step, method, path, repA.status, repA.body, repB.status, repB.body)
				}
				etagA := repA.headers.Get("ETag")
				etagB := repB.headers.Get("ETag")
				if etagA != etagB {
					rt.Fatalf("step %d %s %s ETag mismatch: json=%q xml=%q", step, method, path, etagA, etagB)
				}
				for _, hName := range []string{"Allow", "WWW-Authenticate", "Location", "Cache-Control"} {
					if repA.headers.Get(hName) != repB.headers.Get(hName) {
						rt.Fatalf("step %d %s %s %s mismatch: json=%q xml=%q",
							step, method, path, hName, repA.headers.Get(hName), repB.headers.Get(hName))
					}
				}

				if etagA != "" {
					lastETag = etagA
					if targetID != "" {
						etagsByTarget[targetID] = etagA
					}
				} else if method == "DELETE" && repA.status == http.StatusNoContent && targetID != "" {
					delete(etagsByTarget, targetID)
				}

				if repA.status >= 400 {
					if got := repA.headers.Get("Content-Type"); got != restconftest.MediaTypeJSON {
						rt.Fatalf("step %d JSON error Content-Type = %q, want %q", step, got, restconftest.MediaTypeJSON)
					}
					if got := repB.headers.Get("Content-Type"); got != restconftest.MediaTypeXML {
						rt.Fatalf("step %d XML error Content-Type = %q, want %q", step, got, restconftest.MediaTypeXML)
					}
					errsA, errA := parseRefJSONErrors(repA.body)
					if errA != nil {
						rt.Fatalf("step %d decode JSON error %q: %v", step, repA.body, errA)
					}
					errsB, errB := parseRefXMLErrors(repB.body)
					if errB != nil {
						rt.Fatalf("step %d decode XML error %q: %v", step, repB.body, errB)
					}
					if !reflect.DeepEqual(errsA, errsB) {
						rt.Fatalf("step %d decoded restconftest.Error mismatch:\njson=%+v\nxml =%+v", step, errsA, errsB)
					}
				} else if len(repA.body) == 0 || len(repB.body) == 0 {
					if len(repA.body) != 0 || len(repB.body) != 0 {
						rt.Fatalf("step %d empty-body asymmetry: json=%q xml=%q", step, repA.body, repB.body)
					}
				} else {
					if got := repA.headers.Get("Content-Type"); got != restconftest.MediaTypeJSON {
						rt.Fatalf("step %d JSON Content-Type = %q, want %q", step, got, restconftest.MediaTypeJSON)
					}
					if got := repB.headers.Get("Content-Type"); got != restconftest.MediaTypeXML {
						rt.Fatalf("step %d XML Content-Type = %q, want %q", step, got, restconftest.MediaTypeXML)
					}
					mapA, errA := metaRestconfDecodeJSONLogicalMap(repA.body)
					if errA != nil {
						rt.Fatalf("step %d decode JSON payload %q: %v", step, repA.body, errA)
					}
					mapB, errB := metaRestconfDecodeXMLLogicalMap(repB.body)
					if errB != nil {
						rt.Fatalf("step %d decode XML payload %q: %v", step, repB.body, errB)
					}
					if !reflect.DeepEqual(mapA, mapB) {
						rt.Fatalf("step %d logical payload mismatch:\njson=%+v\nxml =%+v", step, mapA, mapB)
					}
				}

				for _, ds := range allNMDADatastores {
					for _, key := range append([]string{"", postParent + "/item"}, resourceKeys...) {
						rawA, okA := srvA.DatastoreResource(ds, key)
						rawB, okB := srvB.DatastoreResource(ds, key)
						if okA != okB {
							rt.Fatalf("step %d datastore %s key %q presence mismatch: json=%v xml=%v", step, ds, key, okA, okB)
						}
						if !okA {
							continue
						}
						if key == postParent+"/item" {
							var wrapper map[string]json.RawMessage
							if err := json.Unmarshal(rawA, &wrapper); err != nil {
								rt.Fatal(err)
							}
							rawA = wrapper["meta:item"]
						}
						storedA, errA := metaRestconfDecodeJSONLogicalMap(rawA)
						if errA != nil {
							rt.Fatalf("step %d decode stored JSON (%s, %q) %q: %v", step, ds, key, rawA, errA)
						}
						storedB, errB := metaRestconfDecodeXMLLogicalMap(rawB)
						if errB != nil {
							rt.Fatalf("step %d decode stored XML (%s, %q) %q: %v", step, ds, key, rawB, errB)
						}
						if !reflect.DeepEqual(storedA, storedB) {
							rt.Fatalf("step %d stored resource (%s, %q) mismatch:\njson=%+v\nxml =%+v",
								step, ds, key, storedA, storedB)
						}
					}
				}
			}
		})
	})
}

func TestMetamorphicRestconfHEADVsGETConsistency(t *testing.T) {
	resourceKeys := []string{
		"ietf-interfaces:interfaces/interface=eth0",
		"example:item=1",
		"ietf-system:system-state",
	}
	seededDatastores := []restconftest.Datastore{
		restconftest.DatastoreRunning,
		restconftest.DatastoreCandidate,
		restconftest.DatastoreOperational,
		restconftest.DatastoreIntended,
	}
	acceptHeaders := []string{
		"",
		restconftest.MediaTypeJSON,
		restconftest.MediaTypeXML,
		"*/*",
		"application/xml;q=0.9, application/yang-data+json;q=0.9",
		"application/yang-data+json;q=0.3, application/yang-data+xml;q=0.8",
		"application/yang-data+xml;q=0, application/json;q=0.7",
		"text/plain",
		"text/plain;q=0.9, application/yang-data+json;q=0",
	}
	comparedHeaders := []string{
		"Content-Type",
		"ETag",
		"Last-Modified",
		"Cache-Control",
		"Allow",
		"WWW-Authenticate",
	}

	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			rootPath := rapid.SampledFrom([]string{"/restconf", "/api/rc", "/"}).Draw(rt, "rootPath")
			authMode := rapid.IntRange(0, 3).Draw(rt, "authMode")

			ln := wiretest.NewPipeListener()
			defer ln.Close()

			srv := restconftest.NewUnstartedServer(nil)
			srv.RootPath = rootPath
			srv.Listener = ln

			if authMode == 1 || authMode == 3 {
				srv.SetUser("admin", "pw-head")
			}
			if authMode == 2 || authMode == 3 {
				srv.SetToken("tok-head")
			}
			srv.SetOperation("example:ping", func([]byte) ([]byte, error) {
				return []byte(`{"example:pong":true}`), nil
			})

			type seededItem struct {
				ds   restconftest.Datastore
				key  string
				etag string
			}
			var seeded []seededItem
			etagsByPath := make(map[string]string)

			for _, ds := range seededDatastores {
				for _, key := range resourceKeys {
					if !rapid.Bool().Draw(rt, fmt.Sprintf("seed.%s.%s", ds, key)) {
						continue
					}
					m := metaRestconfDrawLogicalMap(rt, fmt.Sprintf("map.%s.%s", ds, key))
					var payload []byte
					if rapid.Bool().Draw(rt, fmt.Sprintf("isXML.%s.%s", ds, key)) {
						payload = metaRestconfEncodeXMLMap("entry", m)
					} else {
						payload = metaRestconfEncodeJSONMap(m)
					}
					etag := srv.SetDatastoreResource(ds, key, payload)
					seeded = append(seeded, seededItem{ds: ds, key: key, etag: etag})
					etagsByPath[joinRestconfRoot(rootPath, "/ds/"+string(ds)+"/"+key)] = etag
					if ds == restconftest.DatastoreRunning {
						etagsByPath[joinRestconfRoot(rootPath, "/data/"+key)] = etag
					}
				}
			}

			srv.Start()
			defer srv.Close()

			tr := &http.Transport{
				DialContext:         ln.DialContext,
				DisableCompression:  true,
				MaxConnsPerHost:     1,
				MaxIdleConnsPerHost: 1,
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}

			targets := []string{
				"/.well-known/host-meta",
				joinRestconfRoot(rootPath, "/yang-library-version"),
				joinRestconfRoot(rootPath, "/data"),
				joinRestconfRoot(rootPath, "/ds/"+string(restconftest.DatastoreOperational)),
				joinRestconfRoot(rootPath, "/operations/example:ping"),
			}
			for _, ds := range seededDatastores {
				for _, key := range resourceKeys {
					targets = append(targets, joinRestconfRoot(rootPath, "/ds/"+string(ds)+"/"+key))
					if ds == restconftest.DatastoreRunning {
						targets = append(targets, joinRestconfRoot(rootPath, "/data/"+key))
					}
				}
			}

			baselineSnap := metaRestconfSnapshotDatastores(srv, resourceKeys)
			probeCount := rapid.IntRange(8, 14).Draw(rt, "probeCount")
			for i := range probeCount {
				path := rapid.SampledFrom(targets).Draw(rt, fmt.Sprintf("target.%d", i))
				hdr := make(http.Header)
				if acc := rapid.SampledFrom(acceptHeaders).Draw(rt, fmt.Sprintf("accept.%d", i)); acc != "" {
					hdr.Set("Accept", acc)
				}
				switch rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("auth.%d", i)) {
				case 0:
					hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:pw-head")))
				case 1:
					hdr.Set("Authorization", "Bearer tok-head")
				case 2:
					hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:bad")))
				case 3:
					hdr.Set("Authorization", "Bearer bad-tok")
				case 4:
				}

				knownETag := `"1"`
				if e, ok := etagsByPath[path]; ok {
					knownETag = e
				} else if len(seeded) > 0 {
					knownETag = seeded[0].etag
				}

				switch rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("im.%d", i)) {
				case 1:
					hdr.Set("If-Match", knownETag)
				case 2:
					hdr.Set("If-Match", "W/"+knownETag)
				case 3:
					hdr.Set("If-Match", `"stale-999"`)
				case 4:
					hdr.Set("If-Match", "*")
				}
				switch rapid.IntRange(0, 4).Draw(rt, fmt.Sprintf("inm.%d", i)) {
				case 1:
					hdr.Set("If-None-Match", knownETag)
				case 2:
					hdr.Set("If-None-Match", "W/"+knownETag)
				case 3:
					hdr.Set("If-None-Match", "*")
				case 4:
					hdr.Set("If-None-Match", `"other-999"`)
				}

				fullURL := srv.URL + path
				headBefore := metaRestconfDoRequest(rt, client, "HEAD", fullURL, hdr, nil)
				if len(headBefore.body) != 0 {
					rt.Fatalf("probe %d HEAD %s returned %d body bytes, want 0", i, path, len(headBefore.body))
				}
				if afterHead := metaRestconfSnapshotDatastores(srv, resourceKeys); !reflect.DeepEqual(baselineSnap, afterHead) {
					rt.Fatalf("probe %d HEAD %s mutated datastore state", i, path)
				}

				getRep := metaRestconfDoRequest(rt, client, "GET", fullURL, hdr, nil)
				if afterGet := metaRestconfSnapshotDatastores(srv, resourceKeys); !reflect.DeepEqual(baselineSnap, afterGet) {
					rt.Fatalf("probe %d GET %s mutated datastore state", i, path)
				}

				headAfter := metaRestconfDoRequest(rt, client, "HEAD", fullURL, hdr, nil)
				if len(headAfter.body) != 0 {
					rt.Fatalf("probe %d post-GET HEAD %s returned %d body bytes, want 0", i, path, len(headAfter.body))
				}
				if afterSecondHead := metaRestconfSnapshotDatastores(srv, resourceKeys); !reflect.DeepEqual(baselineSnap, afterSecondHead) {
					rt.Fatalf("probe %d post-GET HEAD %s mutated datastore state", i, path)
				}

				for label, headRep := range map[string]metaRestconfStepReply{
					"HEAD-before-GET": headBefore,
					"HEAD-after-GET":  headAfter,
				} {
					if headRep.status != getRep.status {
						rt.Fatalf("probe %d %s (%s) status = %d, GET status = %d",
							i, path, label, headRep.status, getRep.status)
					}
					for _, hName := range comparedHeaders {
						if headRep.headers.Get(hName) != getRep.headers.Get(hName) {
							rt.Fatalf("probe %d %s (%s) header %s = %q, GET = %q (status=%d)",
								i, path, label, hName, headRep.headers.Get(hName), getRep.headers.Get(hName), getRep.status)
						}
					}
				}
			}

			verifyHdr := make(http.Header)
			if authMode == 1 || authMode == 3 {
				verifyHdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:pw-head")))
			} else if authMode == 2 {
				verifyHdr.Set("Authorization", "Bearer tok-head")
			}
			for _, item := range seeded {
				checkURL := srv.URL + joinRestconfRoot(rootPath, "/ds/"+string(item.ds)+"/"+item.key)
				rep := metaRestconfDoRequest(rt, client, "GET", checkURL, verifyHdr, nil)
				if rep.status != http.StatusOK || rep.headers.Get("ETag") != item.etag {
					rt.Fatalf("seeded resource (%s, %s) ETag after HEAD/GET probes = (%d, %q), want (200, %q)",
						item.ds, item.key, rep.status, rep.headers.Get("ETag"), item.etag)
				}
			}
		})
	})
}

func TestMetamorphicRestconfStreamSegmentationInvariance(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			randSeg := rapid.IntRange(2, 37).Draw(rt, "randSeg")
			rootPath := rapid.SampledFrom([]string{"/restconf", "/api/restconf"}).Draw(rt, "rootPath")
			useBearer := rapid.Bool().Draw(rt, "useBearer")
			jsonKey := rapid.SampledFrom([]string{
				"ietf-interfaces:interfaces/interface=eth0",
				"example:router=core1",
			}).Draw(rt, "jsonKey")
			xmlKey := rapid.SampledFrom([]string{
				"example:acl=100",
				"ietf-system:system",
			}).Draw(rt, "xmlKey")
			xmlDS := rapid.SampledFrom([]restconftest.Datastore{
				restconftest.DatastoreRunning,
				restconftest.DatastoreCandidate,
			}).Draw(rt, "xmlDS")

			parent, child := "", jsonKey
			if i := strings.LastIndexByte(jsonKey, '/'); i >= 0 {
				parent, child = jsonKey[:i], jsonKey[i+1:]
			}
			name, key, _ := strings.Cut(child, "=")
			entry := metaRestconfDrawLogicalMap(rt, "postJSON")
			entry["name"] = key
			postJSONBody, _ := json.Marshal(map[string]any{name: []any{entry}})
			patchJSONBody := metaRestconfEncodeJSONMap(metaRestconfDrawLogicalMap(rt, "patchJSON"))
			putXMLMap := metaRestconfDrawLogicalMap(rt, "putXML")
			putXMLRoot := metaRestconfNameEntry(xmlKey, putXMLMap)
			putXMLBody := metaRestconfEncodeXMLMap(putXMLRoot, putXMLMap)
			echoBody := metaRestconfEncodeJSONMap(metaRestconfDrawLogicalMap(rt, "echoJSON"))
			inmMatches := rapid.Bool().Draw(rt, "inmMatches")
			imMatches := rapid.Bool().Draw(rt, "imMatches")
			deleteXML := rapid.Bool().Draw(rt, "deleteXML")

			trackedKeys := []string{jsonKey, xmlKey}

			runWorkflow := func(label string, fault wiretest.StreamFault) metaRestconfSegRunResult {
				rawLn := wiretest.NewPipeListener()
				var ln net.Listener = rawLn
				dialFn := rawLn.DialContext
				if fault != (wiretest.StreamFault{}) {
					fln := wiretest.WrapListener(rawLn, fault)
					ln = fln
					dialFn = fln.DialContext
				}

				srv := restconftest.NewUnstartedServer(nil)
				srv.RootPath = rootPath
				srv.Listener = ln
				srv.SetUser("admin", "seg-pass")
				srv.SetToken("seg-token")
				srv.SetOperation("example:echo", func(body []byte) ([]byte, error) {
					return bytes.Clone(body), nil
				})
				srv.Start()

				var dials atomic.Int32
				tr := &http.Transport{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						dials.Add(1)
						return dialFn(ctx, network, addr)
					},
					DisableCompression:  true,
					MaxConnsPerHost:     1,
					MaxIdleConnsPerHost: 1,
				}
				client := &http.Client{Transport: tr}
				defer func() {
					tr.CloseIdleConnections()
					srv.Close()
				}()

				authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:seg-pass"))
				if useBearer {
					authHeader = "Bearer seg-token"
				}
				authedHdr := func() http.Header {
					h := make(http.Header)
					h.Set("Authorization", authHeader)
					return h
				}

				var res metaRestconfSegRunResult
				record := func(rep metaRestconfStepReply) {
					res.statuses = append(res.statuses, rep.status)
					res.respBodies = append(res.respBodies, rep.body)
					res.etags = append(res.etags, rep.headers.Get("ETag"))
				}

				postPath := joinRestconfRoot(rootPath, "/data")
				if parent != "" {
					srv.SetResource(parent, []byte(`{}`))
					postPath += "/" + parent
				}
				jsonPath := joinRestconfRoot(rootPath, "/data/"+jsonKey)
				xmlPath := joinRestconfRoot(rootPath, "/ds/"+string(xmlDS)+"/"+xmlKey)
				echoPath := joinRestconfRoot(rootPath, "/operations/example:echo")

				rep1 := metaRestconfDoRequest(rt, client, "GET", srv.URL+"/.well-known/host-meta", nil, nil)
				record(rep1)

				h2 := authedHdr()
				h2.Set("Content-Type", restconftest.MediaTypeJSON)
				h2.Set("Accept", restconftest.MediaTypeJSON)
				rep2 := metaRestconfDoRequest(rt, client, "POST", srv.URL+postPath, h2, postJSONBody)
				record(rep2)
				createdETag := rep2.headers.Get("ETag")
				if rep2.status != http.StatusCreated || createdETag == "" {
					rt.Fatalf("%s: POST create status=%d etag=%q", label, rep2.status, createdETag)
				}

				h3 := authedHdr()
				h3.Set("Accept", restconftest.MediaTypeJSON)
				if inmMatches {
					h3.Set("If-None-Match", createdETag)
				} else {
					h3.Set("If-None-Match", `"9999"`)
				}
				rep3 := metaRestconfDoRequest(rt, client, "GET", srv.URL+jsonPath, h3, nil)
				record(rep3)

				h4 := authedHdr()
				h4.Set("Content-Type", restconftest.MediaTypeJSON)
				h4.Set("Accept", restconftest.MediaTypeJSON)
				if imMatches {
					h4.Set("If-Match", createdETag)
				} else {
					h4.Set("If-Match", `"9999"`)
				}
				rep4 := metaRestconfDoRequest(rt, client, "PATCH", srv.URL+jsonPath, h4, patchJSONBody)
				record(rep4)

				h5 := authedHdr()
				h5.Set("Content-Type", restconftest.MediaTypeXML)
				h5.Set("Accept", restconftest.MediaTypeXML)
				rep5 := metaRestconfDoRequest(rt, client, "PUT", srv.URL+xmlPath, h5, putXMLBody)
				record(rep5)

				h6 := authedHdr()
				h6.Set("Content-Type", restconftest.MediaTypeJSON)
				h6.Set("Accept", restconftest.MediaTypeJSON)
				rep6 := metaRestconfDoRequest(rt, client, "POST", srv.URL+echoPath, h6, echoBody)
				record(rep6)
				if rep6.status != http.StatusOK || !bytes.Equal(rep6.body, echoBody) {
					rt.Fatalf("%s: echo RPC = (%d, %q), want (200, %q)", label, rep6.status, rep6.body, echoBody)
				}

				h7 := authedHdr()
				rep7 := metaRestconfDoRequest(rt, client, "HEAD", srv.URL+jsonPath, h7, nil)
				if len(rep7.body) != 0 {
					rt.Fatalf("%s: HEAD returned %d body bytes, want 0", label, len(rep7.body))
				}
				record(rep7)

				delPath := jsonPath
				if deleteXML {
					delPath = xmlPath
				}
				h8 := authedHdr()
				rep8 := metaRestconfDoRequest(rt, client, "DELETE", srv.URL+delPath, h8, nil)
				record(rep8)

				if gotDials := dials.Load(); gotDials != 1 {
					rt.Fatalf("%s: expected 1 keep-alive connection, dialed %d", label, gotDials)
				}

				res.datastoreSnap = metaRestconfSnapshotDatastores(srv, trackedKeys)
				res.requests = metaRestconfSummarizeRequests(srv.Requests())
				if len(res.requests) != 8 {
					rt.Fatalf("%s: recorded %d requests, want 8", label, len(res.requests))
				}
				return res
			}

			baseRun := runWorkflow("unsegmented", wiretest.StreamFault{})
			oneByteRun := runWorkflow("1-byte", wiretest.StreamFault{
				MaxSegment: 1,
				Direction:  wiretest.DirBoth,
			})
			randSegRun := runWorkflow(fmt.Sprintf("%d-byte-delayed", randSeg), wiretest.StreamFault{
				MaxSegment: randSeg,
				Delay:      time.Millisecond,
				Direction:  wiretest.DirBoth,
			})

			for name, other := range map[string]metaRestconfSegRunResult{
				"1-byte":        oneByteRun,
				"randSeg-delay": randSegRun,
			} {
				if !slices.Equal(baseRun.statuses, other.statuses) {
					rt.Fatalf("%s status sequence = %v, want %v", name, other.statuses, baseRun.statuses)
				}
				if !reflect.DeepEqual(baseRun.respBodies, other.respBodies) {
					rt.Fatalf("%s response bodies diverged from unsegmented run", name)
				}
				if !slices.Equal(baseRun.etags, other.etags) {
					rt.Fatalf("%s ETag sequence = %v, want %v", name, other.etags, baseRun.etags)
				}
				if !reflect.DeepEqual(baseRun.datastoreSnap, other.datastoreSnap) {
					rt.Fatalf("%s final DatastoreResource snapshot diverged:\ngot =%v\nwant=%v",
						name, other.datastoreSnap, baseRun.datastoreSnap)
				}
				if !reflect.DeepEqual(baseRun.requests, other.requests) {
					rt.Fatalf("%s RecordedRequest summary diverged:\ngot =%+v\nwant=%+v",
						name, other.requests, baseRun.requests)
				}
			}
		})
	})
}
