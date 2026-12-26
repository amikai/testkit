package restconftest

import (
	"bytes"
	"cmp"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/amikai/testkit/internal/tlstest"
)

const xrdNamespace = "http" + "://docs.oasis-open.org/ns/xri/xrd-1.0"

// Datastore identifies an RFC 8527 NMDA datastore.
type Datastore string

const (
	DatastoreRunning     Datastore = "ietf-datastores:running"
	DatastoreCandidate   Datastore = "ietf-datastores:candidate"
	DatastoreIntended    Datastore = "ietf-datastores:intended"
	DatastoreOperational Datastore = "ietf-datastores:operational"
	DatastoreStartup     Datastore = "ietf-datastores:startup"
)

func (d Datastore) valid() bool {
	switch d {
	case DatastoreRunning, DatastoreCandidate, DatastoreIntended, DatastoreOperational, DatastoreStartup:
		return true
	default:
		return false
	}
}

func (d Datastore) readOnly() bool {
	return d == DatastoreOperational || d == DatastoreIntended
}

// OperationFunc handles a POST {root}/operations/{name} RPC request.
// It receives the raw request body and returns the response payload. The reply
// is 200 OK, or 204 No Content if output is empty.
//
// An [*Error] in err's chain is sent as the ietf-restconf:errors entry with
// [Error.Status]. Any other error is sent as 500 with error-tag
// "operation-failed" and err's text as error-message. This includes a nil
// *Error stored in err, which is not a nil error. To reply with another
// status, use [Server.SetOnRequest].
type OperationFunc func(body []byte) (output []byte, err error)

// RecordedRequest captures one HTTP request received by a [Server].
//
// A request with a body over 10 MiB is answered with 413 before any hook runs.
// Its record has a nil Body.
type RecordedRequest struct {
	Seq           int
	ReceivedAt    time.Time
	RemoteAddr    string
	TLS           *tls.ConnectionState // non-nil on HTTPS requests
	Method        string
	Path          string
	RawQuery      string
	Headers       map[string][]string
	Body          []byte
	Authenticated bool
	StatusCode    int  // zero when Dropped is true
	Dropped       bool // [Exchange.Drop] closed the connection without a response
}

func cloneHeaders(h map[string][]string) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vals := range h {
		out[k] = slices.Clone(vals)
	}
	return out
}

func cloneRecordedRequest(r RecordedRequest) RecordedRequest {
	out := r
	out.TLS = tlstest.CloneConnectionState(r.TLS)
	out.Headers = cloneHeaders(r.Headers)
	out.Body = bytes.Clone(r.Body)
	return out
}

// Exchange describes a received RESTCONF HTTP request and its mutable response
// plan passed to the hook set by [Server.SetOnRequest].
type Exchange struct {
	Seq           int
	RemoteAddr    string
	TLS           *tls.ConnectionState // non-nil on HTTPS requests
	Method        string
	Path          string
	RawQuery      string
	Headers       map[string][]string
	Body          []byte
	Authenticated bool

	StatusCode      int
	ResponseHeaders map[string][]string
	ResponseBody    []byte
	Delay           time.Duration

	origTLS    *tls.ConnectionState
	format     wireFormat
	dropConn   bool
	skipMutate bool
}

// Drop aborts the client connection without writing an HTTP response and skips
// any datastore mutation and response delay.
func (e *Exchange) Drop() {
	e.dropConn = true
	e.skipMutate = true
}

// SendRaw replaces the HTTP response with status, contentType, and a defensive
// copy of body, skipping any datastore mutation.
func (e *Exchange) SendRaw(status int, contentType string, body []byte) {
	e.dropConn = false
	e.skipMutate = true
	e.StatusCode = status
	if e.ResponseHeaders == nil {
		e.ResponseHeaders = make(map[string][]string)
	}
	if contentType != "" {
		e.ResponseHeaders["Content-Type"] = []string{contentType}
	}
	e.ResponseBody = bytes.Clone(body)
}

// RespondError replaces the HTTP response with an RFC 8040 error envelope and
// skips any datastore mutation.
func (e *Exchange) RespondError(status int, err Error) {
	e.dropConn = false
	e.skipMutate = true
	e.StatusCode = status
	if e.ResponseHeaders == nil {
		e.ResponseHeaders = make(map[string][]string)
	}
	e.ResponseHeaders["Content-Type"] = []string{e.format.mediaType()}
	e.ResponseBody = marshalErrors(e.format, err)
}

type storedResource struct {
	data    []byte
	format  wireFormat
	class   resourceClass
	etag    string
	modTime time.Time
}

type coreRequest struct {
	EscapedPath string // Original URI path, preserving delimiters inside list keys.
	Method      string
	Path        string
	RawQuery    string
	RemoteAddr  string
	TLS         *tls.ConnectionState
	BaseURL     string
	Headers     map[string][]string
	Body        []byte
}

type coreResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
	Delay      time.Duration
	Drop       bool
}

type serverCore struct {
	rootPath string
	delay    time.Duration
	etagSeq  uint64
	writeGen uint64

	// datastores[ds][normalizedPath] -> storedResource
	datastores  map[Datastore]map[string]storedResource
	listKeys    map[string][]string
	operations  map[string]OperationFunc
	users       map[string]string
	tokens      map[string]struct{}
	certUsers   map[string]struct{}
	streams     map[string]*streamMeta
	streamOrder []string

	onRequest func(*Exchange)

	seq      int
	reqGen   uint64
	requests []RecordedRequest
}

func newServerCore(rootPath string) serverCore {
	c := serverCore{
		rootPath: normalizeRootPath(rootPath),
	}
	c.ensureDefaultStreams()
	return c
}

func normalizeRootPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/restconf"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	trimmed := strings.TrimRight(p, "/")
	if trimmed == "" {
		return "/"
	}
	return trimmed
}

func (c *serverCore) ensureRoot() {
	if c.rootPath == "" {
		c.rootPath = "/restconf"
	}
}

func (c *serverCore) nextETag() string {
	c.etagSeq++
	return fmt.Sprintf(`"%d"`, c.etagSeq)
}

func (c *serverCore) setResource(ds Datastore, path string, data []byte, format wireFormat, now time.Time) string {
	return c.setResourceWithClass(ds, path, data, format, resourceUnclassified, now)
}

func (c *serverCore) setResourceWithClass(ds Datastore, path string, data []byte, format wireFormat, class resourceClass, now time.Time) string {
	if c.datastores == nil {
		c.datastores = make(map[Datastore]map[string]storedResource)
	}
	if c.datastores[ds] == nil {
		c.datastores[ds] = make(map[string]storedResource)
	}
	key := normalizeResourcePath(path)
	etag := c.nextETag()
	c.writeGen++
	c.datastores[ds][key] = storedResource{
		data:    bytes.Clone(data),
		format:  format,
		class:   class,
		etag:    etag,
		modTime: now.UTC().Truncate(time.Second),
	}
	return etag
}

func (c *serverCore) getResource(ds Datastore, path string) (storedResource, bool) {
	if c.datastores == nil {
		return storedResource{}, false
	}
	path = normalizeResourcePath(path)
	r, ok := c.datastores[ds][path]
	if !ok {
		return c.nestedResource(ds, path)
	}
	r.data = bytes.Clone(r.data)
	return r, true
}

func (c *serverCore) deleteResource(ds Datastore, path string) bool {
	if c.datastores == nil {
		return false
	}
	key := normalizeResourcePath(path)
	if _, ok := c.datastores[ds][key]; !ok {
		return false
	}
	c.writeGen++
	delete(c.datastores[ds], key)
	return true
}

func (c *serverCore) setUser(username, password string) {
	if c.users == nil {
		c.users = make(map[string]string)
	}
	c.users[username] = password
}

func (c *serverCore) setToken(token string) {
	if c.tokens == nil {
		c.tokens = make(map[string]struct{})
	}
	c.tokens[token] = struct{}{}
}

func (c *serverCore) setClientCertUser(commonName string) {
	if c.certUsers == nil {
		c.certUsers = make(map[string]struct{})
	}
	c.certUsers[commonName] = struct{}{}
}

func (c *serverCore) deleteClientCertUser(commonName string) {
	delete(c.certUsers, commonName)
}

func (c *serverCore) setOperation(name string, fn OperationFunc) {
	if c.operations == nil {
		c.operations = make(map[string]OperationFunc)
	}
	c.operations[strings.Trim(name, "/")] = fn
}

func (c *serverCore) requestsSnapshot() []RecordedRequest {
	if len(c.requests) == 0 {
		return nil
	}
	out := make([]RecordedRequest, len(c.requests))
	for i, r := range c.requests {
		out[i] = cloneRecordedRequest(r)
	}
	return out
}

func (c *serverCore) resetRequests() {
	c.requests = nil
	c.reqGen++
}

func (c *serverCore) authRequired() bool {
	return len(c.users) > 0 || len(c.tokens) > 0 || len(c.certUsers) > 0
}

func (c *serverCore) wwwAuthenticateHeader() string {
	if len(c.tokens) > 0 && len(c.users) == 0 {
		return `Bearer realm="restconf"`
	}
	if len(c.users) > 0 {
		return `Basic realm="restconf"`
	}
	return ""
}

func (c *serverCore) checkAuth(headers map[string][]string, tlsState *tls.ConnectionState) bool {
	if !c.authRequired() {
		return true
	}
	if len(c.certUsers) > 0 && tlsState != nil && len(tlsState.VerifiedChains) > 0 && len(tlsState.PeerCertificates) > 0 {
		if _, ok := c.certUsers[tlsState.PeerCertificates[0].Subject.CommonName]; ok {
			return true
		}
	}
	authVal := firstHeader(headers, "Authorization")
	if authVal == "" {
		return false
	}
	scheme, param, ok := strings.Cut(strings.TrimSpace(authVal), " ")
	if !ok {
		return false
	}
	param = strings.TrimSpace(param)
	if strings.EqualFold(scheme, "Basic") {
		decoded, err := base64.StdEncoding.DecodeString(param)
		if err != nil {
			return false
		}
		user, pass, ok := strings.Cut(string(decoded), ":")
		if !ok {
			return false
		}
		wantPass, exists := c.users[user]
		return exists && subtle.ConstantTimeCompare([]byte(pass), []byte(wantPass)) == 1
	}
	if strings.EqualFold(scheme, "Bearer") {
		for want := range c.tokens {
			if subtle.ConstantTimeCompare([]byte(param), []byte(want)) == 1 {
				return true
			}
		}
	}
	return false
}

func firstHeader(headers map[string][]string, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func etagMatchesStrong(headerVal, currentETag string) bool {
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
		if strings.HasPrefix(part, "W/") {
			continue
		}
		if part == currentETag {
			return true
		}
	}
	return false
}

func etagMatchesWeak(headerVal, currentETag string) bool {
	headerVal = strings.TrimSpace(headerVal)
	if headerVal == "" || currentETag == "" {
		return false
	}
	if headerVal == "*" {
		return true
	}
	cur := strings.TrimPrefix(currentETag, "W/")
	for part := range strings.SplitSeq(headerVal, ",") {
		part = strings.TrimPrefix(strings.TrimSpace(part), "W/")
		if part == cur {
			return true
		}
	}
	return false
}

type pendingMutation struct {
	kind            string // "put", "delete", "yang-patch"
	ds              Datastore
	path            string
	data            []byte
	format          wireFormat
	class           resourceClass
	patchChanges    map[string]yangPatchResourceChange
	keepHookETag    bool
	keepHookLastMod bool
}

type preparedRestconf struct {
	ex          *Exchange
	mutation    *pendingMutation
	writeGen    uint64
	isWrite     bool
	writeDS     Datastore
	writePath   string
	writeQuery  restconfQuery
	serverDelay time.Duration
	onRequest   func(*Exchange)
	opFn        OperationFunc
	opBody      []byte
}

func (c *serverCore) prepare(now time.Time, req coreRequest) preparedRestconf {
	c.ensureRoot()
	c.seq++
	seq := c.seq

	accept := firstHeader(req.Headers, "Accept")
	format, acceptOK := negotiateAccept(accept)
	authed := c.checkAuth(req.Headers, req.TLS)

	var exTLS *tls.ConnectionState
	if c.onRequest != nil {
		exTLS = tlstest.CloneConnectionState(req.TLS)
	}
	ex := &Exchange{
		Seq:             seq,
		RemoteAddr:      req.RemoteAddr,
		TLS:             exTLS,
		Method:          req.Method,
		Path:            req.Path,
		RawQuery:        req.RawQuery,
		Headers:         cloneHeaders(req.Headers),
		Body:            bytes.Clone(req.Body),
		Authenticated:   authed,
		ResponseHeaders: map[string][]string{"Cache-Control": {"no-cache"}},
		origTLS:         tlstest.CloneConnectionState(req.TLS),
		format:          format,
	}

	prep := preparedRestconf{
		ex:          ex,
		writeGen:    c.writeGen,
		serverDelay: c.delay,
		onRequest:   c.onRequest,
	}

	// RFC 8040 §3.1 host-meta discovery is always accessible.
	if req.Path == "/.well-known/host-meta" {
		if req.Method != "GET" && req.Method != "HEAD" {
			setErrorResp(ex, 405, format, protocolError("operation-not-supported", "method not allowed"))
			ex.ResponseHeaders["Allow"] = []string{"GET, HEAD"}
			return prep
		}
		var xrdBuf bytes.Buffer
		xrdBuf.WriteString(`<XRD xmlns="`)
		xrdBuf.WriteString(xrdNamespace)
		xrdBuf.WriteString(`"><Link rel="restconf" href="`)
		_ = xml.EscapeText(&xrdBuf, []byte(c.rootPath))
		xrdBuf.WriteString(`"/></XRD>`)
		body := xrdBuf.Bytes()
		ex.StatusCode = 200
		ex.ResponseHeaders["Content-Type"] = []string{MediaTypeHostMeta}
		if req.Method == "GET" {
			ex.ResponseBody = body
		}
		return prep
	}

	if !authed {
		setErrorResp(ex, 401, format, protocolError("access-denied", "authentication required"))
		if hdr := c.wwwAuthenticateHeader(); hdr != "" {
			ex.ResponseHeaders["WWW-Authenticate"] = []string{hdr}
		}
		return prep
	}

	if !acceptOK {
		setErrorResp(ex, 406, formatJSON, protocolError("operation-not-supported", "unsupported Accept media type"))
		return prep
	}

	var sub string
	if c.rootPath == "/" {
		if !strings.HasPrefix(req.Path, "/") {
			setErrorResp(ex, 404, format, protocolError("invalid-value", "unknown RESTCONF root path"))
			return prep
		}
		sub = req.Path
	} else {
		if req.Path != c.rootPath && !strings.HasPrefix(req.Path, c.rootPath+"/") {
			setErrorResp(ex, 404, format, protocolError("invalid-value", "unknown RESTCONF root path"))
			return prep
		}
		sub = strings.TrimPrefix(req.Path, c.rootPath)
	}

	// GET {root}/yang-library-version (RFC 8040 §3.3.3)
	if sub == "/yang-library-version" {
		if req.Method != "GET" && req.Method != "HEAD" {
			setErrorResp(ex, 405, format, protocolError("operation-not-supported", "method not allowed"))
			ex.ResponseHeaders["Allow"] = []string{"GET, HEAD"}
			return prep
		}
		ex.StatusCode = 200
		ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
		if req.Method == "GET" {
			if format == formatXML {
				ex.ResponseBody = []byte(`<yang-library-version xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf">2019-01-04</yang-library-version>`)
			} else {
				ex.ResponseBody = []byte(`{"ietf-restconf:yang-library-version":"2019-01-04"}`)
			}
		}
		return prep
	}

	// POST {root}/operations/{name} (RFC 8040 §3.6)
	if strings.HasPrefix(sub, "/operations/") {
		opName := strings.Trim(strings.TrimPrefix(sub, "/operations/"), "/")
		if req.Method != "POST" {
			setErrorResp(ex, 405, format, protocolError("operation-not-supported", "operations require POST"))
			ex.ResponseHeaders["Allow"] = []string{"POST"}
			return prep
		}
		fn, ok := c.operations[opName]
		if !ok {
			setErrorResp(ex, 501, format, protocolError("operation-not-supported", "unknown operation "+opName))
			return prep
		}
		prep.opFn = fn
		prep.opBody = bytes.Clone(req.Body)
		ex.StatusCode = 200
		return prep
	}

	// Datastore routing: /data[/{path}] or /ds/{datastore}[/{path}]
	var prefix []string
	if trimmedRoot := strings.Trim(c.rootPath, "/"); trimmedRoot != "" {
		prefix = strings.Split(trimmedRoot, "/")
	}
	var ds Datastore
	var resPath string
	switch {
	case sub == "/data" || strings.HasPrefix(sub, "/data/"):
		ds = DatastoreRunning
		if req.EscapedPath != "" {
			parsed, ok := parseEscapedHTTPPath(req.EscapedPath, append(prefix, "data"))
			if !ok {
				setErrorResp(ex, 404, format, protocolError("invalid-value", "unknown RESTCONF resource"))
				return prep
			}
			resPath = parsed.canonical()
		} else {
			resPath = normalizeResourcePath(strings.TrimPrefix(sub, "/data"))
		}
	case strings.HasPrefix(sub, "/ds/"):
		rest := strings.TrimPrefix(sub, "/ds/")
		dsName, tail, _ := strings.Cut(rest, "/")
		ds = Datastore(dsName)
		if !ds.valid() {
			setErrorResp(ex, 404, format, protocolError("invalid-value", "unknown datastore "+dsName))
			return prep
		}
		if req.EscapedPath != "" {
			parsed, ok := parseEscapedHTTPPath(req.EscapedPath, append(prefix, "ds", dsName))
			if !ok {
				setErrorResp(ex, 404, format, protocolError("invalid-value", "unknown RESTCONF resource"))
				return prep
			}
			resPath = parsed.canonical()
		} else {
			resPath = normalizeResourcePath(tail)
		}
	default:
		setErrorResp(ex, 404, format, protocolError("invalid-value", "unknown RESTCONF resource"))
		return prep
	}

	// Validate query parameters (RFC 8040 §4.8 content, depth, fields).
	parsedQuery, qErr := parseDatastoreQuery(req.RawQuery)
	if qErr != nil {
		setErrorResp(ex, 400, format, *qErr)
		return prep
	}
	if parsedQuery.hasAny() && req.Method != "GET" && req.Method != "HEAD" {
		setErrorResp(ex, 400, format, protocolError("invalid-value", "query parameters are only supported on GET and HEAD"))
		return prep
	}

	c.prepareDatastoreOp(now, req, ds, resPath, format, parsedQuery, &prep)
	return prep
}

func (c *serverCore) prepareDatastoreOp(
	now time.Time,
	req coreRequest,
	ds Datastore,
	resPath string,
	format wireFormat,
	query restconfQuery,
	prep *preparedRestconf,
) {
	ex := prep.ex
	existing, exists := c.getResource(ds, resPath)
	ifMatch := firstHeader(req.Headers, "If-Match")
	ifNoneMatch := firstHeader(req.Headers, "If-None-Match")

	allow := "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
	if ds.readOnly() {
		allow = "GET, HEAD, OPTIONS"
	}

	switch req.Method {
	case "OPTIONS":
		ex.StatusCode = 200
		ex.ResponseHeaders["Allow"] = []string{allow}
		if !ds.readOnly() {
			ex.ResponseHeaders["Accept-Patch"] = []string{
				MediaTypeJSON + ", " + MediaTypeXML + ", " + MediaTypeYANGPatchJSON + ", " + MediaTypeYANGPatchXML,
			}
		}
		return

	case "GET", "HEAD":
		if !exists {
			if (ds == DatastoreRunning || ds == DatastoreOperational) &&
				resPath == "ietf-restconf-monitoring:restconf-state/streams" &&
				query.content != "config" {
				ex.StatusCode = 200
				ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
				if req.Method == "GET" {
					rawStreams := c.marshalStreamsMonitoring(format, req.BaseURL)
					ex.ResponseBody = applyQueryTransforms(rawStreams, resPath, format, query)
				}
				return
			}
			if resPath == "" {
				// The datastore has no explicit root document.
				ex.StatusCode = 200
				ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
				if req.Method == "GET" {
					ex.ResponseBody = c.rootData(ds, format, query)
				}
				return
			}
			setErrorResp(ex, 404, format, protocolError("data-missing", "resource not found"))
			return
		}
		if !existing.class.matchesContent(query.content) {
			setErrorResp(ex, 404, format, protocolError("data-missing", "resource not found"))
			return
		}
		if ifMatch != "" && !etagMatchesStrong(ifMatch, existing.etag) {
			setErrorResp(ex, 412, format, protocolError("operation-failed", "If-Match precondition failed"))
			return
		}
		if ifNoneMatch != "" && etagMatchesWeak(ifNoneMatch, existing.etag) {
			ex.StatusCode = 304
			ex.ResponseHeaders["ETag"] = []string{existing.etag}
			return
		}
		ex.StatusCode = 200
		ex.ResponseHeaders["Content-Type"] = []string{existing.format.mediaType()}
		ex.ResponseHeaders["ETag"] = []string{existing.etag}
		if !existing.modTime.IsZero() {
			ex.ResponseHeaders["Last-Modified"] = []string{existing.modTime.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")}
		}
		if req.Method == "GET" {
			ex.ResponseBody = applyQueryTransforms(existing.data, resPath, existing.format, query)
		}
		return

	case "POST", "PUT", "PATCH", "DELETE":
		if ds.readOnly() {
			setErrorResp(ex, 405, format, protocolError("operation-not-supported", "datastore is read-only"))
			ex.ResponseHeaders["Allow"] = []string{allow}
			return
		}
	default:
		setErrorResp(ex, 405, format, protocolError("operation-not-supported", "unsupported HTTP method"))
		ex.ResponseHeaders["Allow"] = []string{allow}
		return
	}

	prep.isWrite = true
	prep.writeDS = ds
	prep.writePath = resPath
	prep.writeQuery = query

	// Write methods on writable datastore (RFC 9110 §13.1.1 & §13.1.2).
	// A datastore is a valid POST target even without an explicit root blob.
	virtualRoot := req.Method == "POST" && resPath == "" && !exists
	if virtualRoot && strings.TrimSpace(ifMatch) == "*" {
		ifMatch = ""
	}
	if virtualRoot && strings.TrimSpace(ifNoneMatch) == "*" {
		setErrorResp(ex, 412, format, protocolError("operation-failed", "If-None-Match precondition failed"))
		return
	}
	if ifMatch != "" && (!exists || !etagMatchesStrong(ifMatch, existing.etag)) {
		setErrorResp(ex, 412, format, protocolError("operation-failed", "If-Match precondition failed"))
		return
	}
	if ifNoneMatch != "" && exists && etagMatchesWeak(ifNoneMatch, existing.etag) {
		setErrorResp(ex, 412, format, protocolError("operation-failed", "If-None-Match precondition failed"))
		return
	}

	switch req.Method {
	case "DELETE":
		if !exists {
			setErrorResp(ex, 404, format, protocolError("data-missing", "resource not found"))
			return
		}
		ex.StatusCode = 204
		prep.mutation = &pendingMutation{kind: "delete", ds: ds, path: resPath}

	case "POST":
		bodyFmt := formatJSON
		if isXMLDataType(parseContentMediaType(firstHeader(req.Headers, "Content-Type"))) {
			bodyFmt = formatXML
		}
		segment, value, ok := c.postChild(resPath, req.Body, bodyFmt)
		if !ok {
			setErrorResp(ex, 400, format, protocolError("malformed-message", "expected one child resource with identifiable keys"))
			return
		}
		child := strings.TrimPrefix(resPath+"/"+segment, "/")
		if !exists && resPath != "" {
			setErrorResp(ex, 404, format, protocolError("data-missing", "parent resource not found"))
			return
		}
		if _, found := c.getResource(ds, child); found {
			setErrorResp(ex, 409, format, protocolError("data-exists", "resource already exists"))
			return
		}
		if resPath == "" && !exists {
			prep.mutation = &pendingMutation{kind: "put", ds: ds, path: child, data: bytes.Clone(req.Body), format: bodyFmt}
		} else {
			doc, valid := c.document(ds, resPath)
			if !valid || doc.format != bodyFmt {
				setErrorResp(ex, 400, format, protocolError("invalid-value", "POST requires a parent with matching encoding"))
				return
			}
			if _, ok := c.accessChild(doc.node, resPath, segment, "create", value); !ok {
				setErrorResp(ex, 400, format, protocolError("invalid-value", "cannot add child to this parent"))
				return
			}
			if !c.verifyAncestors(doc.ancestors) {
				setErrorResp(ex, 400, format, protocolError("invalid-value", "cannot modify enclosing list key"))
				return
			}
			prep.mutation = doc.mutation(ds)
			if prep.mutation == nil {
				setErrorResp(ex, 400, format, protocolError("invalid-value", "resulting document exceeds nesting limit"))
				return
			}
		}
		ex.StatusCode = 201
		ex.ResponseHeaders["Location"] = []string{strings.TrimRight(cmp.Or(req.EscapedPath, req.Path), "/") + "/" + segment}

	case "PUT":
		bodyFmt, ok := validateWritePayload(req.Headers, req.Body)
		if !ok {
			setErrorResp(ex, 400, format, protocolError("malformed-message", "invalid request payload"))
			return
		}
		var cur *storedResource
		if exists {
			cur = &existing
		}
		if c.rejectsPayload(resPath, req.Body, bodyFmt, cur) {
			setErrorResp(ex, 400, format, protocolError("invalid-value", "payload name or list keys do not match the target resource"))
			return
		}
		preservedClass := resourceUnclassified
		if exists {
			ex.StatusCode = 204
			preservedClass = existing.class
		} else {
			ex.StatusCode = 201
		}
		prep.mutation = &pendingMutation{
			kind:   "put",
			ds:     ds,
			path:   resPath,
			data:   bytes.Clone(req.Body),
			format: bodyFmt,
			class:  preservedClass,
		}

	case "PATCH":
		ct := parseContentMediaType(firstHeader(req.Headers, "Content-Type"))
		if isYANGPatchMediaType(ct) {
			yp, ypErr := parseYANGPatch(ct, req.Body)
			if ypErr != nil {
				ex.StatusCode = 400
				ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
				ex.ResponseBody = marshalYANGPatchGlobalError(format, yp.PatchID, *ypErr)
				return
			}
			changes, st, globalErr, editErr := c.executeYANGPatch(ds, resPath, yp)
			if globalErr != nil {
				ex.StatusCode = st
				ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
				ex.ResponseBody = marshalYANGPatchGlobalError(format, yp.PatchID, *globalErr)
				return
			}
			if editErr != nil {
				ex.StatusCode = st
				ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
				ex.ResponseBody = marshalYANGPatchEditErrors(format, yp.PatchID, []yangPatchEditError{*editErr})
				return
			}
			ex.StatusCode = 200
			ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
			ex.ResponseBody = marshalYANGPatchOK(format, yp.PatchID)
			if exists && len(changes) == 0 {
				ex.ResponseHeaders["ETag"] = []string{existing.etag}
				if !existing.modTime.IsZero() {
					ex.ResponseHeaders["Last-Modified"] = []string{existing.modTime.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")}
				}
			}
			prep.mutation = &pendingMutation{
				kind:         "yang-patch",
				ds:           ds,
				path:         resPath,
				patchChanges: changes,
			}
			return
		}

		if !exists {
			setErrorResp(ex, 404, format, protocolError("data-missing", "resource not found"))
			return
		}
		merged, ok := c.mergePlainPatch(existing, resPath, ct, req.Body)
		if !ok {
			setErrorResp(ex, 400, format, protocolError("malformed-message", "PATCH requires matching JSON objects or XML resources"))
			return
		}
		ex.StatusCode = 204
		prep.mutation = &pendingMutation{
			kind:   "put",
			ds:     ds,
			path:   resPath,
			data:   merged,
			format: existing.format,
			class:  existing.class,
		}
	}
	if _, direct := c.datastores[ds][resPath]; !direct && req.Method != "POST" {
		var ok bool
		mode := nestedExisting
		if !exists {
			mode = nestedCreate
		} else if req.Method == "PATCH" {
			mode = nestedMerged
		}
		prep.mutation, ok = c.editNested(prep.mutation, mode)
		if !ok {
			setErrorResp(ex, 400, format, protocolError("invalid-value", "invalid nested resource edit"))
		}
	}
}

var standardDatastoreHeaders = [...]string{
	"Cache-Control",
	"Content-Type",
	"ETag",
	"Last-Modified",
	"Location",
	"Allow",
}

func isStandardDatastoreHeader(k string) bool {
	for _, std := range standardDatastoreHeaders {
		if strings.EqualFold(k, std) {
			return true
		}
	}
	return false
}

func collectHeaderValuesCaseInsensitive(h map[string][]string, name string) ([]string, bool) {
	var keys []string
	for k := range h {
		if strings.EqualFold(k, name) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, false
	}
	slices.Sort(keys)
	var merged []string
	for _, k := range keys {
		merged = append(merged, h[k]...)
	}
	return merged, true
}

func deleteHeaderCaseInsensitive(h map[string][]string, name string) {
	for k := range h {
		if strings.EqualFold(k, name) {
			delete(h, k)
		}
	}
}

type hookExchangeSnapshot struct {
	statusCode int
	body       []byte
	headers    map[string][]string
}

func snapshotExchangeForHook(ex *Exchange) hookExchangeSnapshot {
	return hookExchangeSnapshot{
		statusCode: ex.StatusCode,
		body:       bytes.Clone(ex.ResponseBody),
		headers:    cloneHeaders(ex.ResponseHeaders),
	}
}

func headerChangedByHook(before, after map[string][]string, name string) bool {
	bVals, hadBefore := collectHeaderValuesCaseInsensitive(before, name)
	aVals, hadAfter := collectHeaderValuesCaseInsensitive(after, name)
	return hadBefore != hadAfter || !slices.Equal(bVals, aVals)
}

func restoreHookStandardHeader(dst, snapHeaders, hookHeaders map[string][]string, stdName string) {
	deleteHeaderCaseInsensitive(dst, stdName)
	var matchedKeys []string
	for k := range hookHeaders {
		if strings.EqualFold(k, stdName) {
			matchedKeys = append(matchedKeys, k)
		}
	}
	for _, k := range matchedKeys {
		// If the hook added a differently-cased key (e.g. "cache-control") without
		// deleting the pre-populated canonical key ("Cache-Control"), drop the
		// untouched pre-hook entry so net/http does not emit duplicate headers.
		if len(matchedKeys) > 1 {
			if origVals, existed := snapHeaders[k]; existed && slices.Equal(origVals, hookHeaders[k]) {
				continue
			}
		}
		dst[k] = slices.Clone(hookHeaders[k])
	}
}

func noteHookHeaderOverrides(m *pendingMutation, ex *Exchange, snap hookExchangeSnapshot) {
	if m == nil {
		return
	}
	for _, std := range standardDatastoreHeaders {
		if headerChangedByHook(snap.headers, ex.ResponseHeaders, std) {
			restoreHookStandardHeader(ex.ResponseHeaders, snap.headers, cloneHeaders(ex.ResponseHeaders), std)
		}
	}
	if headerChangedByHook(snap.headers, ex.ResponseHeaders, "ETag") {
		m.keepHookETag = true
	}
	if headerChangedByHook(snap.headers, ex.ResponseHeaders, "Last-Modified") {
		m.keepHookLastMod = true
	}
}

// reprepareDatastoreWrite re-evaluates preconditions and datastore deltas under
// the server lock if c.datastores changed while an OnRequest hook was running.
// If the re-evaluated write still succeeds (prep.mutation != nil), any status,
// body, or header edits made by the hook relative to snap are re-applied. If it
// fails with the error that the hook already saw, the hook's response stands.
// If it turns into another error, the new error response is used while keeping
// custom non-standard headers added by the hook.
func (c *serverCore) reprepareDatastoreWrite(now time.Time, req coreRequest, prep *preparedRestconf, snap hookExchangeSnapshot) {
	ex := prep.ex
	wasError := prep.mutation == nil
	hookResponseHeaders := ex.ResponseHeaders
	hookStatus := ex.StatusCode
	statusChanged := hookStatus != snap.statusCode
	hookBody := bytes.Clone(ex.ResponseBody)
	bodyChanged := !bytes.Equal(hookBody, snap.body)
	hookHeaders := cloneHeaders(ex.ResponseHeaders)

	customHeaders := make(map[string][]string)
	for k, vals := range hookHeaders {
		if !isStandardDatastoreHeader(k) {
			customHeaders[k] = slices.Clone(vals)
		}
	}
	ex.ResponseHeaders = map[string][]string{"Cache-Control": {"no-cache"}}
	for k, vals := range customHeaders {
		ex.ResponseHeaders[k] = vals
	}
	ex.ResponseBody = nil
	prep.mutation = nil
	c.prepareDatastoreOp(now, req, prep.writeDS, prep.writePath, ex.format, prep.writeQuery, prep)

	if prep.mutation == nil {
		if wasError && ex.StatusCode == snap.statusCode && bytes.Equal(ex.ResponseBody, snap.body) {
			ex.StatusCode, ex.ResponseBody, ex.ResponseHeaders = hookStatus, hookBody, hookResponseHeaders
		}
		return
	}
	if statusChanged {
		ex.StatusCode = hookStatus
	}
	if bodyChanged {
		ex.ResponseBody = hookBody
	}
	for _, std := range standardDatastoreHeaders {
		if headerChangedByHook(snap.headers, hookHeaders, std) {
			restoreHookStandardHeader(ex.ResponseHeaders, snap.headers, hookHeaders, std)
		}
	}
	if headerChangedByHook(snap.headers, hookHeaders, "ETag") {
		prep.mutation.keepHookETag = true
	}
	if headerChangedByHook(snap.headers, hookHeaders, "Last-Modified") {
		prep.mutation.keepHookLastMod = true
	}
}

func isXMLDataType(ct string) bool {
	return ct == MediaTypeXML || ct == "application/xml" || ct == "text/xml"
}

func validateWritePayload(headers map[string][]string, body []byte) (wireFormat, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return formatJSON, false
	}
	ct := parseContentMediaType(firstHeader(headers, "Content-Type"))
	if isXMLDataType(ct) {
		_, ok := parseXMLTree(body)
		return formatXML, ok
	}
	return formatJSON, validJSONText(body)
}

// validJSONText reports whether body is well-formed JSON encoded in UTF-8, as
// RFC 8259 §8.1 and RFC 7951 §5 require. encoding/json alone is not enough:
// json.Valid ignores the encoding, and json.Unmarshal replaces invalid bytes
// with U+FFFD.
func validJSONText(body []byte) bool {
	return utf8.Valid(body) && json.Valid(body)
}

func (c *serverCore) mergePlainPatch(existing storedResource, path, ct string, patch []byte) ([]byte, bool) {
	if isXMLDataType(ct) != (existing.format == formatXML) {
		return nil, false
	}
	if existing.format == formatXML {
		return plainPatchMode.mergeXMLResourceBytes(c, existing.data, patch)
	}
	if !validJSONText(patch) {
		return nil, false
	}
	baseMap, ok := unmarshalJSONObjectPreserveNumbers(existing.data)
	if !ok {
		return nil, false
	}
	patchMap, ok := unmarshalJSONObjectPreserveNumbers(patch)
	if !ok {
		return nil, false
	}
	res := classifyJSONResource(baseMap, path)
	switch res.kind {
	case jsonResourceUnwrapped:
		return encodeNode(plainPatchMode.deepMergeJSONValues(c, "", baseMap, patchMap)), true
	case jsonResourceCollection:
		pr := classifyJSONResource(patchMap, path)
		if pr.kind != jsonResourceCollection {
			return nil, false
		}
		baseMap[res.key] = pr.value
		return encodeNode(baseMap), true
	case jsonResourceLeaf:
		return c.patchScalarLeaf(path, patch)
	case jsonResourceListEntry:
		if _, isMap := res.value.(map[string]any); !isMap {
			return c.patchScalarLeaf(path, patch)
		}
		fallthrough
	case jsonResourceContainer:
		if pr := classifyJSONResource(patchMap, path); pr.kind != jsonResourceUnwrapped {
			pm, ok := pr.value.(map[string]any)
			if !ok {
				return nil, false
			}
			patchMap = pm
		}
		merged := plainPatchMode.deepMergeJSONValues(c, "", res.value, patchMap)
		if res.kind == jsonResourceListEntry {
			leaf, _ := parseResourcePath(path).leaf()
			if origKeys, origOK := c.extractListKeys(leaf.qualifiedName(), res.value); origOK && slices.Equal(origKeys, leaf.keys) {
				if newKeys, newOK := c.extractListKeys(leaf.qualifiedName(), merged); !newOK || !slices.Equal(newKeys, leaf.keys) {
					return nil, false
				}
			}
			merged = []any{merged}
		}
		baseMap[res.key] = merged
		return encodeNode(baseMap), true
	default:
		return nil, false
	}
}

func (c *serverCore) patchScalarLeaf(path string, patch []byte) ([]byte, bool) {
	parentPath, leaf := parseResourcePath(path).parent()
	parent := parentPath.canonical()
	segment := leaf.canonical(parentPath.effectiveModule())
	child, value, valid := c.postChild(parent, patch, formatJSON)
	if !valid || child != segment {
		return nil, false
	}
	switch value.(type) {
	case string, bool, json.Number:
		return patch, true
	default:
		return nil, false
	}
}

func setErrorResp(ex *Exchange, status int, format wireFormat, err Error) {
	ex.StatusCode = status
	ex.ResponseHeaders["Content-Type"] = []string{format.mediaType()}
	if ex.Method == "HEAD" {
		ex.ResponseBody = nil
		return
	}
	ex.ResponseBody = marshalErrors(format, err)
}

func applyOperationResult(ex *Exchange, output []byte, err error) {
	if err != nil {
		rpcErr, ok := errors.AsType[*Error](err)
		if !ok {
			rpcErr = &Error{
				ErrorType:    "application",
				ErrorTag:     "operation-failed",
				ErrorMessage: err.Error(),
			}
		} else if rpcErr == nil {
			rpcErr = &Error{
				ErrorType:    "application",
				ErrorTag:     "operation-failed",
				ErrorMessage: "operation returned a nil *restconftest.Error as a non-nil error",
			}
		}
		setErrorResp(ex, cmp.Or(rpcErr.Status, 500), ex.format, *rpcErr)
		return
	}
	if len(output) == 0 {
		ex.StatusCode = 204
		ex.ResponseBody = nil
		return
	}
	ex.StatusCode = 200
	ex.ResponseHeaders["Content-Type"] = []string{ex.format.mediaType()}
	ex.ResponseBody = bytes.Clone(output)
}

func (c *serverCore) commitMutation(now time.Time, m *pendingMutation, ex *Exchange) {
	if m == nil || ex.skipMutate || ex.dropConn {
		return
	}
	if ex.ResponseHeaders == nil {
		// An OnRequest hook may have replaced the map with nil.
		ex.ResponseHeaders = make(map[string][]string)
	}
	setCommitHeaders := func(etag string) {
		if !m.keepHookETag {
			deleteHeaderCaseInsensitive(ex.ResponseHeaders, "ETag")
			ex.ResponseHeaders["ETag"] = []string{etag}
		}
		if !m.keepHookLastMod {
			deleteHeaderCaseInsensitive(ex.ResponseHeaders, "Last-Modified")
			ex.ResponseHeaders["Last-Modified"] = []string{now.UTC().Truncate(time.Second).Format("Mon, 02 Jan 2006 15:04:05 GMT")}
		}
	}

	switch m.kind {
	case "put":
		etag := c.setResourceWithClass(m.ds, m.path, m.data, m.format, m.class, now)
		setCommitHeaders(etag)
	case "delete":
		c.deleteResource(m.ds, m.path)
	case "yang-patch":
		if len(m.patchChanges) == 0 {
			return
		}
		keys := make([]string, 0, len(m.patchChanges))
		for k := range m.patchChanges {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var lastETag, targetETag string
		for _, k := range keys {
			ch := m.patchChanges[k]
			if ch.deleted {
				c.deleteResource(m.ds, k)
				continue
			}
			etag := c.setResourceWithClass(m.ds, k, ch.data, ch.format, ch.class, now)
			lastETag = etag
			if k == m.path {
				targetETag = etag
			}
		}
		chosen := targetETag
		if chosen == "" {
			chosen = lastETag
		}
		if chosen != "" {
			setCommitHeaders(chosen)
		}
	}
}

func (c *serverCore) recordRequest(now time.Time, ex *Exchange) {
	status := ex.StatusCode
	if ex.dropConn {
		status = 0
	}
	c.requests = append(c.requests, RecordedRequest{
		Seq:           ex.Seq,
		ReceivedAt:    now.UTC(),
		RemoteAddr:    ex.RemoteAddr,
		TLS:           ex.origTLS,
		Method:        ex.Method,
		Path:          ex.Path,
		RawQuery:      ex.RawQuery,
		Headers:       cloneHeaders(ex.Headers),
		Body:          bytes.Clone(ex.Body),
		Authenticated: ex.Authenticated,
		StatusCode:    status,
		Dropped:       ex.dropConn,
	})
}

func (c *serverCore) step(now time.Time, req coreRequest) coreResponse {
	prep := c.prepare(now, req)
	if prep.opFn != nil {
		out, err := prep.opFn(prep.opBody)
		applyOperationResult(prep.ex, out, err)
	}
	if prep.onRequest != nil {
		hookSnap := snapshotExchangeForHook(prep.ex)
		prep.onRequest(prep.ex)
		if !prep.ex.dropConn && !prep.ex.skipMutate && prep.isWrite {
			if c.writeGen != prep.writeGen {
				c.reprepareDatastoreWrite(now, req, &prep, hookSnap)
			} else {
				noteHookHeaderOverrides(prep.mutation, prep.ex, hookSnap)
			}
		}
	}
	if !prep.ex.dropConn {
		c.commitMutation(now, prep.mutation, prep.ex)
	}
	c.recordRequest(now, prep.ex)

	delay := responseDelay(prep.serverDelay, prep.ex.Delay)
	if prep.ex.dropConn {
		return coreResponse{Drop: true}
	}
	body := bytes.Clone(prep.ex.ResponseBody)
	if req.Method == "HEAD" {
		body = nil
	}
	return coreResponse{
		StatusCode: prep.ex.StatusCode,
		Headers:    cloneHeaders(prep.ex.ResponseHeaders),
		Body:       body,
		Delay:      delay,
	}
}

func responseDelay(serverDelay, exDelay time.Duration) time.Duration {
	a := max(serverDelay, 0)
	b := max(exDelay, 0)
	if a > time.Duration(math.MaxInt64)-b {
		return time.Duration(math.MaxInt64)
	}
	return a + b
}
