package restconf_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

var (
	rapidRestconfTLSOnce sync.Once
	rapidRestconfTLSCert tls.Certificate
	rapidRestconfTLSPool *x509.CertPool
)

func rapidRestconfGetTLS() (tls.Certificate, *x509.CertPool) {
	rapidRestconfTLSOnce.Do(func() {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		// NotBefore precedes synctest's 2000-01-01 UTC virtual clock epoch.
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(8040),
			Subject:      pkix.Name{CommonName: "localhost"},
			NotBefore:    time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:     time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		if err != nil {
			panic(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		rapidRestconfTLSCert = tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        leaf,
		}
		rapidRestconfTLSPool = x509.NewCertPool()
		rapidRestconfTLSPool.AddCert(leaf)
	})
	return rapidRestconfTLSCert, rapidRestconfTLSPool
}

type rapidRestconfHookMode uint8

const (
	rapidRestconfHookNil rapidRestconfHookMode = iota
	rapidRestconfHookDelay
	rapidRestconfHookDrop
	rapidRestconfHookSendRaw
	rapidRestconfHookRespondError
)

var (
	rapidRestconfWritableDatastores = []restconftest.Datastore{
		restconftest.DatastoreRunning,
		restconftest.DatastoreCandidate,
		restconftest.DatastoreStartup,
	}
	rapidRestconfReadOnlyDatastores = []restconftest.Datastore{
		restconftest.DatastoreIntended,
		restconftest.DatastoreOperational,
	}
	rapidRestconfKeys = []string{
		"ietf-interfaces:interfaces/interface=eth0",
		"ietf-interfaces:interfaces/interface=eth1",
		"example:item=1",
		"example:item=2",
		"ietf-system:system-state",
	}
	rapidRestconfUsers     = []string{"admin", "alice", "ops"}
	rapidRestconfPasswords = []string{"pw-alpha", "pw-bravo", "s3cr3t!"}
	rapidRestconfTokens    = []string{"tok-alpha", "tok-bravo", "tok-charlie"}

	rapidRestconfValidAccepts = []string{
		"",
		restconftest.MediaTypeJSON,
		restconftest.MediaTypeXML,
		"*/*",
		"application/*",
		"application/json",
		"application/xml",
		"text/xml",
		"application/xml;q=0.9, application/yang-data+json;q=0.9",
		"application/yang-data+xml;q=0.8, application/json;q=0.9",
		"application/yang-data+json;q=0.4, text/xml;q=0.8",
		"application/yang-data+xml;q=0, application/yang-data+json;q=0.5",
	}
	rapidRestconfAllAccepts = append(
		slices.Clone(rapidRestconfValidAccepts),
		"text/html, image/png;q=0.8",
		"application/yang-data+json;q=0",
	)
	rapidRestconfJSONContentTypes = []string{
		restconftest.MediaTypeJSON,
		restconftest.MediaTypeJSON + "; charset=utf-8",
		"application/json",
	}
	rapidRestconfXMLContentTypes = []string{
		restconftest.MediaTypeXML,
		"application/xml; charset=utf-8",
		"text/xml",
	}

	rapidRestconfInjectedErr = restconftest.Error{
		ErrorType:    "transport",
		ErrorTag:     "resource-denied",
		ErrorAppTag:  "maint-window",
		ErrorPath:    "/restconf",
		ErrorMessage: "injected hook error",
	}
	rapidRestconfOpCustomErr = restconftest.Error{
		ErrorType:    "application",
		ErrorTag:     "operation-failed",
		ErrorAppTag:  "linecard-busy",
		ErrorPath:    "/example:fail",
		ErrorMessage: "linecard reset in progress",
	}
)

type rapidRestconfResource struct {
	data      []byte
	mediaType string
	etag      string
}

type rapidRestconfModel struct {
	srv       *restconftest.Server
	ln        *wiretest.PipeListener
	transport *http.Transport
	client    *http.Client

	useTLS   bool
	rootPath string

	datastores  map[restconftest.Datastore]map[string]rapidRestconfResource
	etagSeq     uint64
	users       map[string]string
	tokens      map[string]bool
	serverDelay time.Duration
	hookMode    rapidRestconfHookMode
	hookDelay   time.Duration

	lastPingBody     []byte
	expectedRequests int
	expectedSeq      int
	resetBaseSeq     int
}

func rapidRestconfNewModel(rt *rapid.T) *rapidRestconfModel {
	useTLS := rapid.Bool().Draw(rt, "useTLS")
	rootPath := rapid.SampledFrom([]string{"/restconf", "/api/restconf", "/"}).Draw(rt, "rootPath")

	ln := wiretest.NewPipeListener()
	srv := restconftest.NewUnstartedServer(nil)
	srv.RootPath = rootPath
	srv.Listener = ln

	tr := &http.Transport{
		DialContext:        ln.DialContext,
		DisableCompression: true,
	}
	if useTLS {
		cert, pool := rapidRestconfGetTLS()
		srv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
		}
		tr.TLSClientConfig = &tls.Config{
			RootCAs:    pool,
			ServerName: "localhost",
			MinVersion: tls.VersionTLS13,
		}
	}

	datastores := make(map[restconftest.Datastore]map[string]rapidRestconfResource, len(allNMDADatastores))
	for _, ds := range allNMDADatastores {
		datastores[ds] = make(map[string]rapidRestconfResource)
	}

	m := &rapidRestconfModel{
		srv:        srv,
		ln:         ln,
		transport:  tr,
		client:     &http.Client{Transport: tr},
		useTLS:     useTLS,
		rootPath:   rootPath,
		datastores: datastores,
		users:      make(map[string]string),
		tokens:     make(map[string]bool),
	}

	srv.SetOperation("example:ping", func(body []byte) ([]byte, error) {
		m.lastPingBody = bytes.Clone(body)
		return []byte(`{"example:pong":true}`), nil
	})
	srv.SetOperation("example:noop", func(body []byte) ([]byte, error) {
		return nil, nil
	})
	srv.SetOperation("example:fail", func(body []byte) ([]byte, error) {
		e := rapidRestconfOpCustomErr
		e.Status = http.StatusUnprocessableEntity
		return nil, &e
	})

	opSeed := []byte(`{"clock":"utc","uptime":42}`)
	opETag := srv.SetDatastoreResource(restconftest.DatastoreOperational, "ietf-system:system-state", opSeed)
	m.etagSeq++
	m.datastores[restconftest.DatastoreOperational]["ietf-system:system-state"] = rapidRestconfResource{
		data:      bytes.Clone(opSeed),
		mediaType: restconftest.MediaTypeJSON,
		etag:      opETag,
	}

	intSeed := []byte(`<item xmlns="urn:example:item"><id>1</id><origin>intended</origin></item>`)
	intETag := srv.SetDatastoreResource(restconftest.DatastoreIntended, "example:item=1", intSeed)
	m.etagSeq++
	m.datastores[restconftest.DatastoreIntended]["example:item=1"] = rapidRestconfResource{
		data:      bytes.Clone(intSeed),
		mediaType: restconftest.MediaTypeXML,
		etag:      intETag,
	}

	for _, ds := range rapidRestconfWritableDatastores {
		for _, fixture := range []struct{ key, body, media string }{
			{"example:store/json", `{}`, restconftest.MediaTypeJSON},
			{"example:store/xml", `<xml/>`, restconftest.MediaTypeXML},
		} {
			etag := srv.SetDatastoreResource(ds, fixture.key, []byte(fixture.body))
			m.etagSeq++
			m.datastores[ds][fixture.key] = rapidRestconfResource{data: []byte(fixture.body), mediaType: fixture.media, etag: etag}
		}
	}

	if rapid.Bool().Draw(rt, "seedInitialUser") {
		srv.SetUser("admin", "pw-alpha")
		m.users["admin"] = "pw-alpha"
	}

	srv.Start()
	return m
}

func (m *rapidRestconfModel) close() {
	m.transport.CloseIdleConnections()
	m.srv.Close()
	_ = m.ln.Close()
	m.transport.CloseIdleConnections()
	synctest.Wait()
}

func (m *rapidRestconfModel) nextETag() string {
	m.etagSeq++
	return fmt.Sprintf(`"%d"`, m.etagSeq)
}

func (m *rapidRestconfModel) authRequired() bool {
	return len(m.users) > 0 || len(m.tokens) > 0
}

func (m *rapidRestconfModel) expectedWWWAuthenticate() string {
	if len(m.tokens) > 0 && len(m.users) == 0 {
		return `Bearer realm="restconf"`
	}
	return `Basic realm="restconf"`
}

func (m *rapidRestconfModel) applyValidAuth(rt *rapid.T, req *http.Request) {
	if !m.authRequired() {
		return
	}
	var userList []string
	for u := range m.users {
		userList = append(userList, u)
	}
	slices.Sort(userList)

	var tokList []string
	for tok := range m.tokens {
		tokList = append(tokList, tok)
	}
	slices.Sort(tokList)

	useBearer := len(tokList) > 0 && (len(userList) == 0 || rapid.Bool().Draw(rt, "useBearerAuth"))
	if useBearer {
		tok := rapid.SampledFrom(tokList).Draw(rt, "bearerToken")
		req.Header.Set("Authorization", "Bearer "+tok)
		return
	}
	u := rapid.SampledFrom(userList).Draw(rt, "basicUser")
	cred := base64.StdEncoding.EncodeToString([]byte(u + ":" + m.users[u]))
	req.Header.Set("Authorization", "Basic "+cred)
}

func (m *rapidRestconfModel) writableRoute(rt *rapid.T) (restconftest.Datastore, string, string) {
	ds := rapid.SampledFrom(rapidRestconfWritableDatastores).Draw(rt, "writableDS")
	key := rapid.SampledFrom(rapidRestconfKeys).Draw(rt, "resourceKey")
	if ds == restconftest.DatastoreRunning && rapid.Bool().Draw(rt, "useDataAlias") {
		return ds, key, joinRestconfRoot(m.rootPath, "/data/"+key)
	}
	return ds, key, joinRestconfRoot(m.rootPath, "/ds/"+string(ds)+"/"+key)
}

// rapidRestconfNodeName returns the XML element name of the resource at key.
func rapidRestconfNodeName(key string) string {
	node, _, _ := strings.Cut(key[strings.LastIndexByte(key, '/')+1:], "=")
	return node[strings.IndexByte(node, ':')+1:]
}

func (m *rapidRestconfModel) drawWritePayload(rt *rapid.T, xmlName string) (payload []byte, contentType, storedMedia string) {
	tag := rapid.SampledFrom([]string{"eth0", "eth1", "wan0", "mgmt"}).Draw(rt, "payloadTag")
	num := rapid.IntRange(1, 9000).Draw(rt, "payloadNum")
	if rapid.Bool().Draw(rt, "writeXML") {
		ct := rapid.SampledFrom(rapidRestconfXMLContentTypes).Draw(rt, "xmlCT")
		raw := fmt.Sprintf(`<%[1]s xmlns="urn:example:rc"><tag>%[2]s</tag><mtu>%[3]d</mtu><seq>%[4]d</seq></%[1]s>`, xmlName, tag, num, m.expectedSeq+1)
		return []byte(raw), ct, restconftest.MediaTypeXML
	}
	ct := rapid.SampledFrom(rapidRestconfJSONContentTypes).Draw(rt, "jsonCT")
	raw := fmt.Sprintf(`{"tag":%q,"mtu":%d,"seq":%d}`, tag, num, m.expectedSeq+1)
	return []byte(raw), ct, restconftest.MediaTypeJSON
}

func rapidRestconfDecodeError(rt *rapid.T, mediaType string, raw []byte) restconftest.Error {
	var (
		errs []restconftest.Error
		err  error
	)
	if mediaType == restconftest.MediaTypeXML {
		errs, err = parseRefXMLErrors(raw)
	} else {
		errs, err = parseRefJSONErrors(raw)
	}
	if err != nil {
		rt.Fatalf("decode %s error body %q: %v", mediaType, raw, err)
	}
	if len(errs) != 1 {
		rt.Fatalf("decoded %d errors, want 1: %+v", len(errs), errs)
	}
	return errs[0]
}

func (m *rapidRestconfModel) installHook(mode rapidRestconfHookMode, hd time.Duration) {
	m.hookMode = mode
	switch mode {
	case rapidRestconfHookNil:
		m.hookDelay = 0
		m.srv.SetOnRequest(nil)
	case rapidRestconfHookDelay:
		m.hookDelay = hd
		m.srv.SetOnRequest(func(ex *restconftest.Exchange) {
			ex.Delay = hd
		})
	case rapidRestconfHookDrop:
		m.hookDelay = 0
		m.srv.SetOnRequest(func(ex *restconftest.Exchange) {
			ex.Delay = time.Second
			ex.Drop()
		})
	case rapidRestconfHookSendRaw:
		m.hookDelay = hd
		m.srv.SetOnRequest(func(ex *restconftest.Exchange) {
			ex.Delay = hd
			ex.SendRaw(http.StatusAccepted, "text/plain", []byte("rapid-raw-override"))
		})
	case rapidRestconfHookRespondError:
		m.hookDelay = hd
		m.srv.SetOnRequest(func(ex *restconftest.Exchange) {
			ex.Delay = hd
			ex.RespondError(http.StatusServiceUnavailable, rapidRestconfInjectedErr)
		})
	}
}

func (m *rapidRestconfModel) do(rt *rapid.T, req *http.Request) (*http.Response, []byte, bool) {
	if m.hookMode == rapidRestconfHookDrop {
		// net/http.Transport retries idempotent requests on a reused keep-alive connection on EOF.
		m.transport.CloseIdleConnections()
	}

	m.expectedSeq++
	m.expectedRequests++

	start := time.Now()
	resp, err := m.client.Do(req)
	if m.hookMode == rapidRestconfHookDrop {
		synctest.Wait()
		if err == nil {
			resp.Body.Close()
			rt.Fatalf("%s %s unexpectedly returned HTTP %d under Drop hook", req.Method, req.URL, resp.StatusCode)
		}
		if elapsed := time.Since(start); elapsed != 0 {
			rt.Fatalf("%s %s Drop hook elapsed %v, want 0", req.Method, req.URL, elapsed)
		}
		return nil, nil, true
	}
	if err != nil {
		rt.Fatalf("%s %s failed: %v", req.Method, req.URL, err)
	}
	body, rerr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if rerr != nil {
		rt.Fatalf("read response body for %s %s: %v", req.Method, req.URL, rerr)
	}

	wantDelay := m.serverDelay + m.hookDelay
	if elapsed := time.Since(start); elapsed != wantDelay {
		rt.Fatalf("%s %s virtual elapsed = %v, want %v", req.Method, req.URL, elapsed, wantDelay)
	}
	if req.Method == http.MethodHead && len(body) != 0 {
		rt.Fatalf("HEAD %s returned %d body bytes, want 0", req.URL, len(body))
	}

	switch m.hookMode {
	case rapidRestconfHookSendRaw:
		if resp.StatusCode != http.StatusAccepted || resp.Header.Get("Content-Type") != "text/plain" {
			rt.Fatalf("SendRaw = (%d, %q), want (202, text/plain)", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if req.Method != http.MethodHead && string(body) != "rapid-raw-override" {
			rt.Fatalf("SendRaw body = %q, want rapid-raw-override", body)
		}
		return resp, body, true

	case rapidRestconfHookRespondError:
		wantMedia, _ := refNegotiateAccept(req.Header.Get("Accept"))
		if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Content-Type") != wantMedia {
			rt.Fatalf("RespondError = (%d, %q), want (503, %q)", resp.StatusCode, resp.Header.Get("Content-Type"), wantMedia)
		}
		if req.Method != http.MethodHead {
			gotErr := rapidRestconfDecodeError(rt, wantMedia, body)
			if gotErr != rapidRestconfInjectedErr {
				rt.Fatalf("RespondError payload = %+v, want %+v", gotErr, rapidRestconfInjectedErr)
			}
		}
		return resp, body, true
	}

	return resp, body, false
}

func (m *rapidRestconfModel) newRequest(rt *rapid.T, method, pathWithQuery string, body []byte) *http.Request {
	var r io.Reader
	if len(body) > 0 {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, m.srv.URL+pathWithQuery, r)
	if err != nil {
		rt.Fatalf("http.NewRequest(%s, %s): %v", method, pathWithQuery, err)
	}
	return req
}

func (m *rapidRestconfModel) putResource(rt *rapid.T) {
	ds, key, path := m.writableRoute(rt)
	payload, ct, storedMedia := m.drawWritePayload(rt, rapidRestconfNodeName(key))
	prev, existed := m.datastores[ds][key]

	req := m.newRequest(rt, http.MethodPut, path, payload)
	m.applyValidAuth(rt, req)
	req.Header.Set("Content-Type", ct)

	resp, _, intercepted := m.do(rt, req)
	if intercepted {
		return
	}

	wantStatus := http.StatusCreated
	if existed {
		wantStatus = http.StatusNoContent
	}
	if resp.StatusCode != wantStatus {
		rt.Fatalf("PUT %s status = %d, want %d", path, resp.StatusCode, wantStatus)
	}

	wantETag := m.nextETag()
	gotETag := resp.Header.Get("ETag")
	if gotETag != wantETag || (existed && gotETag == prev.etag) {
		rt.Fatalf("PUT %s ETag = %q, want %q (prev=%q)", path, gotETag, wantETag, prev.etag)
	}
	m.datastores[ds][key] = rapidRestconfResource{
		data:      bytes.Clone(payload),
		mediaType: storedMedia,
		etag:      wantETag,
	}
}

func (m *rapidRestconfModel) postCreateAndConflict(rt *rapid.T) {
	ds, original, path := m.writableRoute(rt)
	payload, ct, storedMedia := m.drawWritePayload(rt, "entry")
	key, child := "example:store/json", "entry"
	var updated []byte
	if storedMedia == restconftest.MediaTypeXML {
		key, child = "example:store/xml", "rc:entry"
		updated = []byte("<xml>" + string(payload) + "</xml>")
	} else {
		payload = []byte(`{"entry":` + string(payload) + "}")
		var object map[string]any
		if err := json.Unmarshal(payload, &object); err != nil {
			rt.Fatal(err)
		}
		updated, _ = json.Marshal(object)
	}
	path = strings.TrimSuffix(path, original) + key
	accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "accept")
	errMedia, _ := refNegotiateAccept(accept)
	existed := bytes.Contains(m.datastores[ds][key].data, []byte("entry"))

	req := m.newRequest(rt, http.MethodPost, path, payload)
	m.applyValidAuth(rt, req)
	req.Header.Set("Content-Type", ct)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, body, intercepted := m.do(rt, req)
	if intercepted {
		return
	}

	if existed {
		if resp.StatusCode != http.StatusConflict {
			rt.Fatalf("POST existing %s status = %d, want 409", path, resp.StatusCode)
		}
		gotErr := rapidRestconfDecodeError(rt, errMedia, body)
		if gotErr.ErrorTag != "data-exists" {
			rt.Fatalf("POST conflict error-tag = %q, want data-exists", gotErr.ErrorTag)
		}
		return
	}

	if resp.StatusCode != http.StatusCreated {
		rt.Fatalf("POST new %s status = %d, want 201", path, resp.StatusCode)
	}
	if gotLoc := resp.Header.Get("Location"); gotLoc != path+"/"+child {
		rt.Fatalf("POST %s Location = %q, want %q", path, gotLoc, path+"/"+child)
	}
	wantETag := m.nextETag()
	if gotETag := resp.Header.Get("ETag"); gotETag != wantETag {
		rt.Fatalf("POST %s ETag = %q, want %q", path, gotETag, wantETag)
	}
	m.datastores[ds][key] = rapidRestconfResource{
		data:      updated,
		mediaType: storedMedia,
		etag:      wantETag,
	}
}

func (m *rapidRestconfModel) patchMerge(rt *rapid.T) {
	ds, key, path := m.writableRoute(rt)
	accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "accept")
	errMedia, _ := refNegotiateAccept(accept)

	patchField := rapid.SampledFrom([]string{"descr", "role", "owner"}).Draw(rt, "patchField")
	patchVal := rapid.SampledFrom([]string{"core", "edge", "uplink"}).Draw(rt, "patchVal")
	patchBody := []byte(fmt.Sprintf(`{%q:%q,"patchedSeq":%d}`, patchField, patchVal, m.expectedSeq+1))

	existing, existed := m.datastores[ds][key]

	req := m.newRequest(rt, http.MethodPatch, path, patchBody)
	m.applyValidAuth(rt, req)
	req.Header.Set("Content-Type", restconftest.MediaTypeJSON)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, body, intercepted := m.do(rt, req)
	if intercepted {
		return
	}

	if !existed {
		if resp.StatusCode != http.StatusNotFound {
			rt.Fatalf("PATCH missing %s status = %d, want 404", path, resp.StatusCode)
		}
		if gotErr := rapidRestconfDecodeError(rt, errMedia, body); gotErr.ErrorTag != "data-missing" {
			rt.Fatalf("PATCH missing error-tag = %q, want data-missing", gotErr.ErrorTag)
		}
		return
	}

	if existing.mediaType == restconftest.MediaTypeXML {
		if resp.StatusCode != http.StatusBadRequest {
			rt.Fatalf("PATCH on XML resource %s status = %d, want 400", path, resp.StatusCode)
		}
		if gotErr := rapidRestconfDecodeError(rt, errMedia, body); gotErr.ErrorTag != "malformed-message" {
			rt.Fatalf("PATCH XML error-tag = %q, want malformed-message", gotErr.ErrorTag)
		}
		return
	}

	merged, ok := refJSONMergePatch(existing.data, patchBody)
	if !ok {
		rt.Fatalf("refJSONMergePatch unexpectedly failed on (%q, %q)", existing.data, patchBody)
	}
	if resp.StatusCode != http.StatusNoContent {
		rt.Fatalf("PATCH JSON %s status = %d, want 204", path, resp.StatusCode)
	}
	wantETag := m.nextETag()
	if gotETag := resp.Header.Get("ETag"); gotETag != wantETag || gotETag == existing.etag {
		rt.Fatalf("PATCH %s ETag = %q, want %q (prev=%q)", path, gotETag, wantETag, existing.etag)
	}

	m.datastores[ds][key] = rapidRestconfResource{
		data:      merged,
		mediaType: restconftest.MediaTypeJSON,
		etag:      wantETag,
	}

	storedRaw, storedOK := m.srv.DatastoreResource(ds, key)
	if !storedOK {
		rt.Fatalf("DatastoreResource(%s, %q) missing after 204 PATCH", ds, key)
	}
	var gotMap, wantMap map[string]any
	if err := json.Unmarshal(storedRaw, &gotMap); err != nil {
		rt.Fatalf("unmarshal stored PATCH result: %v", err)
	}
	if err := json.Unmarshal(merged, &wantMap); err != nil {
		rt.Fatalf("unmarshal expected PATCH result: %v", err)
	}
	if !reflect.DeepEqual(gotMap, wantMap) {
		rt.Fatalf("PATCH merged map = %v, want %v", gotMap, wantMap)
	}
}

func (m *rapidRestconfModel) optimisticLockCAS(rt *rapid.T) {
	ds, key, path := m.writableRoute(rt)
	accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "accept")
	errMedia, _ := refNegotiateAccept(accept)
	existing, existed := m.datastores[ds][key]

	if rapid.Bool().Draw(rt, "useIfNoneMatchStar") {
		method := rapid.SampledFrom([]string{http.MethodPut, http.MethodPost}).Draw(rt, "inmMethod")
		payload, ct, storedMedia := m.drawWritePayload(rt, rapidRestconfNodeName(key))

		if method == http.MethodPost && storedMedia == restconftest.MediaTypeJSON {
			payload = []byte(`{"entry":` + string(payload) + "}")
		}
		req := m.newRequest(rt, method, path, payload)
		m.applyValidAuth(rt, req)
		req.Header.Set("Content-Type", ct)
		req.Header.Set("If-None-Match", "*")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}

		resp, body, intercepted := m.do(rt, req)
		if intercepted {
			return
		}
		if method == http.MethodPost && !existed {
			if resp.StatusCode != http.StatusNotFound {
				rt.Fatalf("POST to absent parent = %d", resp.StatusCode)
			}
			return
		}
		if existed {
			if resp.StatusCode != http.StatusPreconditionFailed {
				rt.Fatalf("%s If-None-Match:* on existing %s status = %d, want 412", method, path, resp.StatusCode)
			}
			if gotErr := rapidRestconfDecodeError(rt, errMedia, body); gotErr.ErrorTag != "operation-failed" {
				rt.Fatalf("If-None-Match:* error-tag = %q, want operation-failed", gotErr.ErrorTag)
			}
			return
		}

		if resp.StatusCode != http.StatusCreated {
			rt.Fatalf("%s If-None-Match:* on absent %s status = %d, want 201", method, path, resp.StatusCode)
		}
		wantETag := m.nextETag()
		if gotETag := resp.Header.Get("ETag"); gotETag != wantETag {
			rt.Fatalf("%s If-None-Match:* ETag = %q, want %q", method, gotETag, wantETag)
		}
		m.datastores[ds][key] = rapidRestconfResource{
			data:      bytes.Clone(payload),
			mediaType: storedMedia,
			etag:      wantETag,
		}
		return
	}

	method := rapid.SampledFrom([]string{http.MethodPut, http.MethodPatch, http.MethodDelete}).Draw(rt, "casMethod")
	casKind := rapid.SampledFrom([]string{"matching", "stale", "weak"}).Draw(rt, "casKind")
	if casKind == "matching" && existed && existing.mediaType == restconftest.MediaTypeXML && method == http.MethodPatch {
		method = http.MethodPut
	}

	var ifMatchHdr string
	switch casKind {
	case "matching":
		if existed {
			if rapid.Bool().Draw(rt, "multiTagIfMatch") {
				ifMatchHdr = `"0", ` + existing.etag
			} else {
				ifMatchHdr = existing.etag
			}
		} else {
			ifMatchHdr = "*"
		}
	case "stale":
		ifMatchHdr = `"99999999"`
	case "weak":
		if existed {
			ifMatchHdr = "W/" + existing.etag
		} else {
			ifMatchHdr = `W/"1"`
		}
	}

	var (
		payload     []byte
		ct          string
		storedMedia string
	)
	switch method {
	case http.MethodPut:
		payload, ct, storedMedia = m.drawWritePayload(rt, rapidRestconfNodeName(key))
	case http.MethodPatch:
		payload = []byte(fmt.Sprintf(`{"casSeq":%d}`, m.expectedSeq+1))
		ct = restconftest.MediaTypeJSON
		storedMedia = restconftest.MediaTypeJSON
	}

	req := m.newRequest(rt, method, path, payload)
	m.applyValidAuth(rt, req)
	req.Header.Set("If-Match", ifMatchHdr)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, body, intercepted := m.do(rt, req)
	if intercepted {
		return
	}

	if !existed || casKind != "matching" {
		if resp.StatusCode != http.StatusPreconditionFailed {
			rt.Fatalf("%s If-Match(%s=%q) existed=%v status = %d, want 412", method, casKind, ifMatchHdr, existed, resp.StatusCode)
		}
		if gotErr := rapidRestconfDecodeError(rt, errMedia, body); gotErr.ErrorTag != "operation-failed" {
			rt.Fatalf("%s If-Match 412 error-tag = %q, want operation-failed", method, gotErr.ErrorTag)
		}
		return
	}

	if resp.StatusCode != http.StatusNoContent {
		rt.Fatalf("%s matching If-Match on %s status = %d, want 204", method, path, resp.StatusCode)
	}
	switch method {
	case http.MethodDelete:
		delete(m.datastores[ds], key)
	case http.MethodPut:
		wantETag := m.nextETag()
		if gotETag := resp.Header.Get("ETag"); gotETag != wantETag {
			rt.Fatalf("PUT If-Match ETag = %q, want %q", gotETag, wantETag)
		}
		m.datastores[ds][key] = rapidRestconfResource{
			data:      bytes.Clone(payload),
			mediaType: storedMedia,
			etag:      wantETag,
		}
	case http.MethodPatch:
		merged, ok := refJSONMergePatch(existing.data, payload)
		if !ok {
			rt.Fatalf("refJSONMergePatch failed in CAS PATCH")
		}
		wantETag := m.nextETag()
		if gotETag := resp.Header.Get("ETag"); gotETag != wantETag {
			rt.Fatalf("PATCH If-Match ETag = %q, want %q", gotETag, wantETag)
		}
		m.datastores[ds][key] = rapidRestconfResource{
			data:      merged,
			mediaType: restconftest.MediaTypeJSON,
			etag:      wantETag,
		}
	}
}

func (m *rapidRestconfModel) getAndHeadConditional(rt *rapid.T) {
	ds := rapid.SampledFrom(allNMDADatastores).Draw(rt, "readDS")
	useRootContainer := rapid.IntRange(0, 5).Draw(rt, "rootContainer") == 0
	var key, path string
	if useRootContainer {
		key = ""
		if ds == restconftest.DatastoreRunning && rapid.Bool().Draw(rt, "rootDataAlias") {
			path = joinRestconfRoot(m.rootPath, "/data")
		} else {
			path = joinRestconfRoot(m.rootPath, "/ds/"+string(ds))
		}
	} else {
		key = rapid.SampledFrom(rapidRestconfKeys).Draw(rt, "readKey")
		if ds == restconftest.DatastoreRunning && rapid.Bool().Draw(rt, "keyDataAlias") {
			path = joinRestconfRoot(m.rootPath, "/data/"+key)
		} else {
			path = joinRestconfRoot(m.rootPath, "/ds/"+string(ds)+"/"+key)
		}
	}

	query := rapid.SampledFrom([]string{"", "content=config", "content=nonconfig", "content=all"}).Draw(rt, "contentQuery")
	pathWithQuery := path
	if query != "" {
		pathWithQuery += "?" + query
	}

	accept := rapid.SampledFrom(rapidRestconfAllAccepts).Draw(rt, "accept")
	negotiatedMedia, acceptOK := refNegotiateAccept(accept)
	existing, existed := m.datastores[ds][key]

	var ifMatch, ifNoneMatch string
	switch rapid.IntRange(0, 6).Draw(rt, "condKind") {
	case 1:
		if existed {
			ifNoneMatch = existing.etag
		} else {
			ifNoneMatch = `"1"`
		}
	case 2:
		if existed {
			ifNoneMatch = "W/" + existing.etag
		} else {
			ifNoneMatch = "*"
		}
	case 3:
		ifNoneMatch = `"88888888"`
	case 4:
		if existed {
			ifMatch = existing.etag
		} else {
			ifMatch = `"1"`
		}
	case 5:
		if existed {
			ifMatch = "W/" + existing.etag
		} else {
			ifMatch = `W/"1"`
		}
	case 6:
		ifMatch = `"77777777"`
	}

	var authHeader string
	if m.authRequired() {
		probeReq, _ := http.NewRequest(http.MethodGet, "http://localhost/", nil)
		m.applyValidAuth(rt, probeReq)
		authHeader = probeReq.Header.Get("Authorization")
	}

	sendRead := func(method string) (*http.Response, []byte, bool) {
		req := m.newRequest(rt, method, pathWithQuery, nil)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		return m.do(rt, req)
	}

	getResp, getBody, getIntercepted := sendRead(http.MethodGet)
	headResp, headBody, headIntercepted := sendRead(http.MethodHead)
	if len(headBody) != 0 {
		rt.Fatalf("HEAD %s body len = %d, want 0", pathWithQuery, len(headBody))
	}
	if getIntercepted || headIntercepted {
		return
	}

	if getResp.StatusCode != headResp.StatusCode {
		rt.Fatalf("GET vs HEAD %s status = (%d, %d)", pathWithQuery, getResp.StatusCode, headResp.StatusCode)
	}
	for _, hdrName := range []string{"Content-Type", "ETag", "Cache-Control", "Last-Modified"} {
		if getResp.Header.Get(hdrName) != headResp.Header.Get(hdrName) {
			rt.Fatalf("GET vs HEAD %s header %s = (%q, %q)", pathWithQuery, hdrName, getResp.Header.Get(hdrName), headResp.Header.Get(hdrName))
		}
	}

	if !acceptOK {
		if getResp.StatusCode != http.StatusNotAcceptable || getResp.Header.Get("Content-Type") != restconftest.MediaTypeJSON {
			rt.Fatalf("unsupported Accept %q -> (%d, %q), want (406, %s)", accept, getResp.StatusCode, getResp.Header.Get("Content-Type"), restconftest.MediaTypeJSON)
		}
		if gotErr := rapidRestconfDecodeError(rt, restconftest.MediaTypeJSON, getBody); gotErr.ErrorTag != "operation-not-supported" {
			rt.Fatalf("406 error-tag = %q, want operation-not-supported", gotErr.ErrorTag)
		}
		return
	}

	if !existed {
		if key == "" {
			if getResp.StatusCode != http.StatusOK || getResp.Header.Get("Content-Type") != negotiatedMedia {
				rt.Fatalf("empty root %s = (%d, %q), want (200, %q)", pathWithQuery, getResp.StatusCode, getResp.Header.Get("Content-Type"), negotiatedMedia)
			}
			if negotiatedMedia == restconftest.MediaTypeXML {
				if err := parseRefXMLEmptyData(getBody); err != nil {
					rt.Fatalf("empty XML root %q: %v", getBody, err)
				}
			} else if string(getBody) != "{}" {
				rt.Fatalf("empty JSON root = %q, want {}", getBody)
			}
			return
		}
		if getResp.StatusCode != http.StatusNotFound {
			rt.Fatalf("GET missing %s status = %d, want 404", pathWithQuery, getResp.StatusCode)
		}
		if gotErr := rapidRestconfDecodeError(rt, negotiatedMedia, getBody); gotErr.ErrorTag != "data-missing" {
			rt.Fatalf("404 error-tag = %q, want data-missing", gotErr.ErrorTag)
		}
		return
	}

	if ifMatch != "" && !refStrongETagMatch(ifMatch, existing.etag) {
		if getResp.StatusCode != http.StatusPreconditionFailed {
			rt.Fatalf("GET If-Match=%q against %q status = %d, want 412", ifMatch, existing.etag, getResp.StatusCode)
		}
		if gotErr := rapidRestconfDecodeError(rt, negotiatedMedia, getBody); gotErr.ErrorTag != "operation-failed" {
			rt.Fatalf("GET 412 error-tag = %q, want operation-failed", gotErr.ErrorTag)
		}
		return
	}

	if ifNoneMatch != "" && refWeakETagMatch(ifNoneMatch, existing.etag) {
		if getResp.StatusCode != http.StatusNotModified || getResp.Header.Get("ETag") != existing.etag || len(getBody) != 0 {
			rt.Fatalf("GET If-None-Match=%q -> (%d, etag=%q, body=%q), want 304", ifNoneMatch, getResp.StatusCode, getResp.Header.Get("ETag"), getBody)
		}
		return
	}

	if getResp.StatusCode != http.StatusOK {
		rt.Fatalf("GET existing %s status = %d, want 200", pathWithQuery, getResp.StatusCode)
	}
	if getResp.Header.Get("Content-Type") != existing.mediaType {
		rt.Fatalf("GET %s Content-Type = %q, want %q", pathWithQuery, getResp.Header.Get("Content-Type"), existing.mediaType)
	}
	if getResp.Header.Get("ETag") != existing.etag {
		rt.Fatalf("GET %s ETag = %q, want %q", pathWithQuery, getResp.Header.Get("ETag"), existing.etag)
	}
	if !bytes.Equal(getBody, existing.data) {
		rt.Fatalf("GET %s body = %q, want %q", pathWithQuery, getBody, existing.data)
	}
}

func (m *rapidRestconfModel) deleteResource(rt *rapid.T) {
	ds, key, path := m.writableRoute(rt)
	accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "accept")
	errMedia, _ := refNegotiateAccept(accept)
	_, existed := m.datastores[ds][key]

	req := m.newRequest(rt, http.MethodDelete, path, nil)
	m.applyValidAuth(rt, req)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, body, intercepted := m.do(rt, req)
	if intercepted {
		return
	}

	if !existed {
		if resp.StatusCode != http.StatusNotFound {
			rt.Fatalf("DELETE missing %s status = %d, want 404", path, resp.StatusCode)
		}
		if gotErr := rapidRestconfDecodeError(rt, errMedia, body); gotErr.ErrorTag != "data-missing" {
			rt.Fatalf("DELETE 404 error-tag = %q, want data-missing", gotErr.ErrorTag)
		}
		return
	}

	if resp.StatusCode != http.StatusNoContent || len(body) != 0 {
		rt.Fatalf("DELETE existing %s = (%d, %q), want 204 empty", path, resp.StatusCode, body)
	}
	delete(m.datastores[ds], key)
}

func (m *rapidRestconfModel) readOnlyNMDAGuard(rt *rapid.T) {
	roDS := rapid.SampledFrom(rapidRestconfReadOnlyDatastores).Draw(rt, "readOnlyDS")
	key := rapid.SampledFrom(rapidRestconfKeys).Draw(rt, "roKey")
	roPath := joinRestconfRoot(m.rootPath, "/ds/"+string(roDS)+"/"+key)
	method := rapid.SampledFrom([]string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}).Draw(rt, "roWriteMethod")
	accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "accept")
	errMedia, _ := refNegotiateAccept(accept)

	var body []byte
	if method != http.MethodDelete {
		body = []byte(`{"attempt":"mutate-readonly"}`)
	}
	writeReq := m.newRequest(rt, method, roPath, body)
	m.applyValidAuth(rt, writeReq)
	if body != nil {
		writeReq.Header.Set("Content-Type", restconftest.MediaTypeJSON)
	}
	if accept != "" {
		writeReq.Header.Set("Accept", accept)
	}

	resp, respBody, intercepted := m.do(rt, writeReq)
	if !intercepted {
		if resp.StatusCode != http.StatusMethodNotAllowed {
			rt.Fatalf("%s read-only %s status = %d, want 405", method, roPath, resp.StatusCode)
		}
		if gotAllow := resp.Header.Get("Allow"); gotAllow != "GET, HEAD, OPTIONS" {
			rt.Fatalf("%s read-only %s Allow = %q, want %q", method, roPath, gotAllow, "GET, HEAD, OPTIONS")
		}
		if gotErr := rapidRestconfDecodeError(rt, errMedia, respBody); gotErr.ErrorTag != "operation-not-supported" {
			rt.Fatalf("%s read-only 405 error-tag = %q, want operation-not-supported", method, gotErr.ErrorTag)
		}
	}

	optDS := roDS
	wantAllow := "GET, HEAD, OPTIONS"
	if rapid.Bool().Draw(rt, "optionsOnWritable") {
		optDS = rapid.SampledFrom(rapidRestconfWritableDatastores).Draw(rt, "optWritableDS")
		wantAllow = "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
	}
	optPath := joinRestconfRoot(m.rootPath, "/ds/"+string(optDS)+"/"+key)
	optReq := m.newRequest(rt, http.MethodOptions, optPath, nil)
	m.applyValidAuth(rt, optReq)

	optResp, _, optIntercepted := m.do(rt, optReq)
	if !optIntercepted {
		if optResp.StatusCode != http.StatusOK || optResp.Header.Get("Allow") != wantAllow {
			rt.Fatalf("OPTIONS %s = (%d, Allow=%q), want (200, %q)", optPath, optResp.StatusCode, optResp.Header.Get("Allow"), wantAllow)
		}
	}
}

func (m *rapidRestconfModel) discoveryAndRPC(rt *rapid.T) {
	switch rapid.IntRange(0, 5).Draw(rt, "discoveryKind") {
	case 0:
		req := m.newRequest(rt, http.MethodGet, "/.well-known/host-meta", nil)
		resp, body, intercepted := m.do(rt, req)
		if intercepted {
			return
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != restconftest.MediaTypeHostMeta {
			rt.Fatalf("host-meta = (%d, %q)", resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		href, err := parseRefHostMetaXRD(body)
		if err != nil || href != m.rootPath {
			rt.Fatalf("host-meta XRD = (%q, %v), want href=%q", href, err, m.rootPath)
		}

	case 1:
		accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "ylAccept")
		wantMedia, _ := refNegotiateAccept(accept)
		ylPath := joinRestconfRoot(m.rootPath, "/yang-library-version")
		req := m.newRequest(rt, http.MethodGet, ylPath, nil)
		m.applyValidAuth(rt, req)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, body, intercepted := m.do(rt, req)
		if intercepted {
			return
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != wantMedia {
			rt.Fatalf("yang-library-version = (%d, %q), want (200, %q)", resp.StatusCode, resp.Header.Get("Content-Type"), wantMedia)
		}
		if wantMedia == restconftest.MediaTypeXML {
			ver, err := parseRefXMLYangLibraryVersion(body)
			if err != nil || ver != "2019-01-04" {
				rt.Fatalf("XML yang-library-version = (%q, %v)", ver, err)
			}
		} else {
			var decoded map[string]string
			if err := json.Unmarshal(body, &decoded); err != nil || decoded["ietf-restconf:yang-library-version"] != "2019-01-04" {
				rt.Fatalf("JSON yang-library-version = (%v, %v)", decoded, err)
			}
		}

	case 2:
		accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "pingAccept")
		wantMedia, _ := refNegotiateAccept(accept)
		inBody := []byte(fmt.Sprintf(`{"input":{"seq":%d}}`, m.expectedSeq+1))
		opPath := joinRestconfRoot(m.rootPath, "/operations/example:ping")
		req := m.newRequest(rt, http.MethodPost, opPath, inBody)
		m.applyValidAuth(rt, req)
		req.Header.Set("Content-Type", restconftest.MediaTypeJSON)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, body, intercepted := m.do(rt, req)
		if intercepted {
			return
		}
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != wantMedia || string(body) != `{"example:pong":true}` {
			rt.Fatalf("POST %s = (%d, %q, %q)", opPath, resp.StatusCode, resp.Header.Get("Content-Type"), body)
		}
		if !bytes.Equal(m.lastPingBody, inBody) {
			rt.Fatalf("operation input = %q, want %q", m.lastPingBody, inBody)
		}

	case 3:
		opPath := joinRestconfRoot(m.rootPath, "/operations/example:noop")
		req := m.newRequest(rt, http.MethodPost, opPath, nil)
		m.applyValidAuth(rt, req)
		resp, body, intercepted := m.do(rt, req)
		if intercepted {
			return
		}
		if resp.StatusCode != http.StatusNoContent || len(body) != 0 {
			rt.Fatalf("POST %s = (%d, %q), want 204 empty", opPath, resp.StatusCode, body)
		}

	case 4:
		accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "failAccept")
		wantMedia, _ := refNegotiateAccept(accept)
		opPath := joinRestconfRoot(m.rootPath, "/operations/example:fail")
		req := m.newRequest(rt, http.MethodPost, opPath, nil)
		m.applyValidAuth(rt, req)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, body, intercepted := m.do(rt, req)
		if intercepted {
			return
		}
		if resp.StatusCode != http.StatusUnprocessableEntity || resp.Header.Get("Content-Type") != wantMedia {
			rt.Fatalf("POST %s = (%d, %q), want (422, %q)", opPath, resp.StatusCode, resp.Header.Get("Content-Type"), wantMedia)
		}
		if gotErr := rapidRestconfDecodeError(rt, wantMedia, body); gotErr != rapidRestconfOpCustomErr {
			rt.Fatalf("POST %s error = %+v, want %+v", opPath, gotErr, rapidRestconfOpCustomErr)
		}

	case 5:
		accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "unknownOpAccept")
		wantMedia, _ := refNegotiateAccept(accept)
		opPath := joinRestconfRoot(m.rootPath, "/operations/example:unknown")
		req := m.newRequest(rt, http.MethodPost, opPath, nil)
		m.applyValidAuth(rt, req)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, body, intercepted := m.do(rt, req)
		if intercepted {
			return
		}
		if resp.StatusCode != http.StatusNotImplemented || resp.Header.Get("Content-Type") != wantMedia {
			rt.Fatalf("POST %s = (%d, %q), want (501, %q)", opPath, resp.StatusCode, resp.Header.Get("Content-Type"), wantMedia)
		}
		if gotErr := rapidRestconfDecodeError(rt, wantMedia, body); gotErr.ErrorTag != "operation-not-supported" {
			rt.Fatalf("POST unknown op error-tag = %q, want operation-not-supported", gotErr.ErrorTag)
		}
	}
}

func (m *rapidRestconfModel) rotateAuth(rt *rapid.T) {
	switch rapid.IntRange(0, 2).Draw(rt, "authOp") {
	case 0:
		u := rapid.SampledFrom(rapidRestconfUsers).Draw(rt, "setUser")
		pw := rapid.SampledFrom(rapidRestconfPasswords).Draw(rt, "setPass")
		m.srv.SetUser(u, pw)
		m.users[u] = pw
	case 1:
		u := rapid.SampledFrom(rapidRestconfUsers).Draw(rt, "delUser")
		m.srv.DeleteUser(u)
		delete(m.users, u)
	case 2:
		tok := rapid.SampledFrom(rapidRestconfTokens).Draw(rt, "setToken")
		m.srv.SetToken(tok)
		m.tokens[tok] = true
	}

	probePath := joinRestconfRoot(m.rootPath, "/yang-library-version")
	okReq := m.newRequest(rt, http.MethodGet, probePath, nil)
	m.applyValidAuth(rt, okReq)
	okResp, _, okIntercepted := m.do(rt, okReq)
	if !okIntercepted && okResp.StatusCode != http.StatusOK {
		rt.Fatalf("valid auth probe status = %d, want 200", okResp.StatusCode)
	}

	if !m.authRequired() {
		return
	}

	accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "unauthAccept")
	errMedia, _ := refNegotiateAccept(accept)
	badReq := m.newRequest(rt, http.MethodGet, probePath, nil)
	if accept != "" {
		badReq.Header.Set("Accept", accept)
	}
	switch rapid.IntRange(0, 3).Draw(rt, "badAuthKind") {
	case 0:
	case 1:
		u := rapid.SampledFrom(rapidRestconfUsers).Draw(rt, "badPassUser")
		badReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u+":wrong-password")))
	case 2:
		badReq.Header.Set("Authorization", "Bearer invalid-token-value")
	case 3:
		badReq.Header.Set("Authorization", "Basic %%%not-base64%%%")
	}

	badResp, badBody, badIntercepted := m.do(rt, badReq)
	if badIntercepted {
		return
	}
	if badResp.StatusCode != http.StatusUnauthorized {
		rt.Fatalf("invalid auth probe status = %d, want 401", badResp.StatusCode)
	}
	if gotWWW := badResp.Header.Get("WWW-Authenticate"); gotWWW != m.expectedWWWAuthenticate() {
		rt.Fatalf("WWW-Authenticate = %q, want %q", gotWWW, m.expectedWWWAuthenticate())
	}
	if gotErr := rapidRestconfDecodeError(rt, errMedia, badBody); gotErr.ErrorTag != "access-denied" {
		rt.Fatalf("401 error-tag = %q, want access-denied", gotErr.ErrorTag)
	}
}

func (m *rapidRestconfModel) configureFaultsAndDelay(rt *rapid.T) {
	srvDelay := rapid.SampledFrom([]time.Duration{
		-5 * time.Millisecond,
		0,
		10 * time.Millisecond,
		25 * time.Millisecond,
	}).Draw(rt, "serverDelay")
	m.srv.SetDelay(srvDelay)
	m.serverDelay = max(srvDelay, 0)

	mode := rapidRestconfHookMode(rapid.IntRange(0, 4).Draw(rt, "hookMode"))
	hd := rapid.SampledFrom([]time.Duration{0, 15 * time.Millisecond, 30 * time.Millisecond}).Draw(rt, "hookDelay")
	m.installHook(mode, hd)

	ds, key, path := m.writableRoute(rt)
	accept := rapid.SampledFrom(rapidRestconfValidAccepts).Draw(rt, "faultAccept")
	beforeRes, beforeOK := m.datastores[ds][key]
	probePayload := []byte(fmt.Sprintf(`{"faultProbeSeq":%d}`, m.expectedSeq+1))

	req := m.newRequest(rt, http.MethodPut, path, probePayload)
	m.applyValidAuth(rt, req)
	req.Header.Set("Content-Type", restconftest.MediaTypeJSON)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, _, intercepted := m.do(rt, req)
	if mode == rapidRestconfHookDrop || mode == rapidRestconfHookSendRaw || mode == rapidRestconfHookRespondError {
		if !intercepted {
			rt.Fatalf("fault mode %d was not intercepted", mode)
		}
		gotRaw, gotOK := m.srv.DatastoreResource(ds, key)
		if gotOK != beforeOK || (gotOK && !bytes.Equal(gotRaw, beforeRes.data)) {
			rt.Fatalf("fault mode %d mutated (%s, %q): got (%q, %v), want (%q, %v)",
				mode, ds, key, gotRaw, gotOK, beforeRes.data, beforeOK)
		}
		if rapid.IntRange(0, 3).Draw(rt, "clearDestructiveHook") != 0 {
			m.installHook(rapidRestconfHookNil, 0)
		}
		return
	}

	wantStatus := http.StatusCreated
	if beforeOK {
		wantStatus = http.StatusNoContent
	}
	if resp.StatusCode != wantStatus {
		rt.Fatalf("PUT under delay mode %d status = %d, want %d", mode, resp.StatusCode, wantStatus)
	}
	wantETag := m.nextETag()
	if gotETag := resp.Header.Get("ETag"); gotETag != wantETag {
		rt.Fatalf("PUT under delay ETag = %q, want %q", gotETag, wantETag)
	}
	m.datastores[ds][key] = rapidRestconfResource{
		data:      probePayload,
		mediaType: restconftest.MediaTypeJSON,
		etag:      wantETag,
	}
}

func (m *rapidRestconfModel) resetAndWaitForRequest(rt *rapid.T) {
	prevSeq := m.expectedSeq
	m.srv.ResetRequests()
	m.expectedRequests = 0
	m.resetBaseSeq = prevSeq
	if reqs := m.srv.Requests(); len(reqs) != 0 {
		rt.Fatalf("Requests() after ResetRequests = %d, want 0", len(reqs))
	}

	probeToken := fmt.Sprintf("wait-seq-%d", prevSeq+1)
	probePath := joinRestconfRoot(m.rootPath, "/data")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type waitOutcome struct {
		rec restconftest.RecordedRequest
		err error
	}
	waitCh := make(chan waitOutcome, 1)
	waitBefore := rapid.Bool().Draw(rt, "waitBeforeRequest")
	if waitBefore {
		go func() {
			rec, err := m.srv.WaitForRequest(ctx, func(r restconftest.RecordedRequest) bool {
				return http.Header(r.Headers).Get("X-Rapid-Probe") == probeToken
			})
			waitCh <- waitOutcome{rec: rec, err: err}
		}()
		synctest.Wait()
	}

	req := m.newRequest(rt, http.MethodGet, probePath+"?content=all", nil)
	m.applyValidAuth(rt, req)
	req.Header.Set("X-Rapid-Probe", probeToken)
	_, _, _ = m.do(rt, req)

	var out waitOutcome
	if waitBefore {
		out = <-waitCh
	} else {
		rec, err := m.srv.WaitForRequest(ctx, func(r restconftest.RecordedRequest) bool {
			return http.Header(r.Headers).Get("X-Rapid-Probe") == probeToken
		})
		out = waitOutcome{rec: rec, err: err}
	}
	if out.err != nil {
		rt.Fatalf("WaitForRequest(%s) error: %v", probeToken, out.err)
	}
	if out.rec.Seq <= prevSeq || out.rec.Seq != m.expectedSeq {
		rt.Fatalf("WaitForRequest Seq = %d, want %d (> %d)", out.rec.Seq, m.expectedSeq, prevSeq)
	}
	if out.rec.Method != http.MethodGet || out.rec.Path != probePath || out.rec.RawQuery != "content=all" {
		rt.Fatalf("WaitForRequest record = (%s %s?%s), want GET %s?content=all",
			out.rec.Method, out.rec.Path, out.rec.RawQuery, probePath)
	}
}

func (m *rapidRestconfModel) checkInvariants(rt *rapid.T) {
	synctest.Wait()

	allKeys := append([]string{"", "example:store/json", "example:store/xml"}, rapidRestconfKeys...)
	for _, ds := range allNMDADatastores {
		for _, key := range allKeys {
			gotData, gotOK := m.srv.DatastoreResource(ds, key)
			wantRes, wantOK := m.datastores[ds][key]
			if gotOK != wantOK {
				rt.Fatalf("DatastoreResource(%s, %q) exists = %v, want %v", ds, key, gotOK, wantOK)
			}
			if gotOK && !bytes.Equal(gotData, wantRes.data) {
				rt.Fatalf("DatastoreResource(%s, %q) = %q, want %q", ds, key, gotData, wantRes.data)
			}
			if ds == restconftest.DatastoreRunning {
				runData, runOK := m.srv.Resource(key)
				if runOK != wantOK || (runOK && !bytes.Equal(runData, wantRes.data)) {
					rt.Fatalf("Resource(%q) = (%q, %v), want (%q, %v)", key, runData, runOK, wantRes.data, wantOK)
				}
			}
		}
	}

	reqs := m.srv.Requests()
	if len(reqs) != m.expectedRequests {
		rt.Fatalf("len(Requests()) = %d, want %d", len(reqs), m.expectedRequests)
	}
	prevSeq := m.resetBaseSeq
	for i, rec := range reqs {
		if rec.Seq <= prevSeq {
			rt.Fatalf("Requests()[%d].Seq = %d, not strictly > %d", i, rec.Seq, prevSeq)
		}
		wantSeq := m.resetBaseSeq + i + 1
		if rec.Seq != wantSeq {
			rt.Fatalf("Requests()[%d].Seq = %d, want %d", i, rec.Seq, wantSeq)
		}
		if strings.TrimSpace(rec.RemoteAddr) == "" {
			rt.Fatalf("Requests()[%d].RemoteAddr is empty", i)
		}
		prevSeq = rec.Seq
	}
	if prevSeq != m.expectedSeq {
		rt.Fatalf("Requests() final Seq = %d, want %d", prevSeq, m.expectedSeq)
	}
}

func TestRapidRestconfStateMachine(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := rapidRestconfNewModel(rt)
			defer m.close()

			rt.Repeat(map[string]func(*rapid.T){
				"":                        m.checkInvariants,
				"PutResource":             m.putResource,
				"PostCreateAndConflict":   m.postCreateAndConflict,
				"PatchMerge":              m.patchMerge,
				"OptimisticLockCAS":       m.optimisticLockCAS,
				"GetAndHeadConditional":   m.getAndHeadConditional,
				"DeleteResource":          m.deleteResource,
				"ReadOnlyNMDAGuard":       m.readOnlyNMDAGuard,
				"DiscoveryAndRPC":         m.discoveryAndRPC,
				"RotateAuth":              m.rotateAuth,
				"ConfigureFaultsAndDelay": m.configureFaultsAndDelay,
				"ResetAndWaitForRequest":  m.resetAndWaitForRequest,
			})
		})
	})
}
