package restconf_test

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

const (
	restconfXMLNS = "urn:ietf:params:xml:ns:yang:ietf-restconf"
	xrdXMLNS      = "http://docs.oasis-open.org/ns/xri/xrd-1.0"
)

var allNMDADatastores = []restconftest.Datastore{
	restconftest.DatastoreRunning,
	restconftest.DatastoreCandidate,
	restconftest.DatastoreStartup,
	restconftest.DatastoreIntended,
	restconftest.DatastoreOperational,
}

func joinRestconfRoot(rootPath, sub string) string {
	if rootPath == "/" {
		return sub
	}
	return rootPath + sub
}

func readRefXMLLeafText(dec *xml.Decoder, end xml.Name) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			if t.Name != end {
				return "", fmt.Errorf("unexpected closing tag %v, want %v", t.Name, end)
			}
			return b.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("unexpected nested element %v inside %v", t.Name, end)
		}
	}
}

func expectRefXMLEOF(dec *xml.Decoder) error {
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if cd, ok := tok.(xml.CharData); ok && len(bytes.TrimSpace(cd)) == 0 {
			continue
		}
		return fmt.Errorf("unexpected trailing XML token %T", tok)
	}
}

func parseRefXMLErrors(raw []byte) ([]restconftest.Error, error) {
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
		return nil, fmt.Errorf("unexpected leading token %T", tok)
	}
	if root.Name.Space != restconfXMLNS || root.Name.Local != "errors" {
		return nil, fmt.Errorf("errors root = {%s}%s, want {%s}errors", root.Name.Space, root.Name.Local, restconfXMLNS)
	}

	var out []restconftest.Error
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, fmt.Errorf("unexpected text %q inside <errors>", t)
			}
		case xml.EndElement:
			if t.Name != root.Name {
				return nil, fmt.Errorf("mismatched root end %v", t.Name)
			}
			if len(out) == 0 {
				return nil, errors.New("empty <errors> list")
			}
			if err := expectRefXMLEOF(dec); err != nil {
				return nil, err
			}
			return out, nil
		case xml.StartElement:
			if t.Name.Space != restconfXMLNS || t.Name.Local != "error" {
				return nil, fmt.Errorf("unexpected child {%s}%s in <errors>", t.Name.Space, t.Name.Local)
			}
			entry, err := parseRefXMLErrorEntry(dec, t.Name)
			if err != nil {
				return nil, err
			}
			out = append(out, entry)
		}
	}
}

func parseRefXMLErrorEntry(dec *xml.Decoder, errEnd xml.Name) (restconftest.Error, error) {
	var e restconftest.Error
	for {
		tok, err := dec.Token()
		if err != nil {
			return restconftest.Error{}, err
		}
		switch t := tok.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return restconftest.Error{}, fmt.Errorf("unexpected text %q inside <error>", t)
			}
		case xml.EndElement:
			if t.Name != errEnd {
				return restconftest.Error{}, fmt.Errorf("mismatched <error> end %v", t.Name)
			}
			return e, nil
		case xml.StartElement:
			if t.Name.Space != restconfXMLNS {
				return restconftest.Error{}, fmt.Errorf("error field %s has namespace %q, want %q", t.Name.Local, t.Name.Space, restconfXMLNS)
			}
			val, err := readRefXMLLeafText(dec, t.Name)
			if err != nil {
				return restconftest.Error{}, err
			}
			switch t.Name.Local {
			case "error-type":
				e.ErrorType = val
			case "error-tag":
				e.ErrorTag = val
			case "error-app-tag":
				e.ErrorAppTag = val
			case "error-path":
				e.ErrorPath = val
			case "error-message":
				e.ErrorMessage = val
			default:
				return restconftest.Error{}, fmt.Errorf("unknown <error> field %q", t.Name.Local)
			}
		}
	}
}

func parseRefXMLYangLibraryVersion(raw []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Space != restconfXMLNS || se.Name.Local != "yang-library-version" {
				return "", fmt.Errorf("got {%s}%s, want {%s}yang-library-version", se.Name.Space, se.Name.Local, restconfXMLNS)
			}
			val, err := readRefXMLLeafText(dec, se.Name)
			if err != nil {
				return "", err
			}
			if err := expectRefXMLEOF(dec); err != nil {
				return "", err
			}
			return val, nil
		}
		if cd, ok := tok.(xml.CharData); ok && len(bytes.TrimSpace(cd)) == 0 {
			continue
		}
		return "", fmt.Errorf("unexpected leading token %T", tok)
	}
}

func parseRefXMLEmptyData(raw []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Space != restconfXMLNS || se.Name.Local != "data" {
				return fmt.Errorf("got {%s}%s, want {%s}data", se.Name.Space, se.Name.Local, restconfXMLNS)
			}
			val, err := readRefXMLLeafText(dec, se.Name)
			if err != nil {
				return err
			}
			if val != "" {
				return fmt.Errorf("expected empty <data/>, got %q", val)
			}
			return expectRefXMLEOF(dec)
		}
		if cd, ok := tok.(xml.CharData); ok && len(bytes.TrimSpace(cd)) == 0 {
			continue
		}
		return fmt.Errorf("unexpected leading token %T", tok)
	}
}

func parseRefHostMetaXRD(raw []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var root xml.StartElement
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		if se, ok := tok.(xml.StartElement); ok {
			root = se
			break
		}
		if cd, ok := tok.(xml.CharData); ok && len(bytes.TrimSpace(cd)) == 0 {
			continue
		}
		return "", fmt.Errorf("unexpected leading token %T", tok)
	}
	if root.Name.Space != xrdXMLNS || root.Name.Local != "XRD" {
		return "", fmt.Errorf("XRD root = {%s}%s, want {%s}XRD", root.Name.Space, root.Name.Local, xrdXMLNS)
	}

	var href string
	foundLink := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return "", fmt.Errorf("unexpected text %q in XRD", t)
			}
		case xml.EndElement:
			if t.Name != root.Name {
				return "", fmt.Errorf("unexpected closing tag %v", t.Name)
			}
			if !foundLink {
				return "", errors.New("missing restconf Link in XRD")
			}
			if err := expectRefXMLEOF(dec); err != nil {
				return "", err
			}
			return href, nil
		case xml.StartElement:
			if t.Name.Space != xrdXMLNS || t.Name.Local != "Link" {
				return "", fmt.Errorf("unexpected XRD child {%s}%s", t.Name.Space, t.Name.Local)
			}
			var rel, linkHref string
			for _, a := range t.Attr {
				if a.Name.Space == "" && a.Name.Local == "rel" {
					rel = a.Value
				}
				if a.Name.Space == "" && a.Name.Local == "href" {
					linkHref = a.Value
				}
			}
			if _, err := readRefXMLLeafText(dec, t.Name); err != nil {
				return "", err
			}
			if rel == "restconf" {
				foundLink = true
				href = linkHref
			}
		}
	}
}

func parseRefJSONErrors(raw []byte) ([]restconftest.Error, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("invalid UTF-8 in JSON error body")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON tokens")
	}
	errsVal, ok := top["ietf-restconf:errors"]
	if !ok {
		return nil, errors.New("missing ietf-restconf:errors key")
	}
	errsObj, ok := errsVal.(map[string]any)
	if !ok {
		return nil, errors.New("ietf-restconf:errors is not an object")
	}
	arrVal, ok := errsObj["error"]
	if !ok {
		return nil, errors.New("missing error list")
	}
	arr, ok := arrVal.([]any)
	if !ok || len(arr) == 0 {
		return nil, errors.New("error list empty or not an array")
	}
	out := make([]restconftest.Error, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("error entry is not an object")
		}
		strField := func(k string) (string, error) {
			v, exists := m[k]
			if !exists {
				return "", nil
			}
			s, ok := v.(string)
			if !ok {
				return "", fmt.Errorf("field %q is %T, want string", k, v)
			}
			return s, nil
		}
		et, err := strField("error-type")
		if err != nil {
			return nil, err
		}
		etag, err := strField("error-tag")
		if err != nil {
			return nil, err
		}
		eat, err := strField("error-app-tag")
		if err != nil {
			return nil, err
		}
		ep, err := strField("error-path")
		if err != nil {
			return nil, err
		}
		em, err := strField("error-message")
		if err != nil {
			return nil, err
		}
		out = append(out, restconftest.Error{
			ErrorType:    et,
			ErrorTag:     etag,
			ErrorAppTag:  eat,
			ErrorPath:    ep,
			ErrorMessage: em,
		})
	}
	return out, nil
}

func refValidateJSONPayload(raw []byte) bool {
	if len(bytes.TrimSpace(raw)) == 0 || !utf8.Valid(raw) {
		return false
	}
	return json.Valid(raw)
}

// refNamesOtherResource reports whether a PUT body carries a node name or list
// key that differs from resKey (RFC 8040 section 4.5). No list keys are
// configured for the fuzzed paths, so a key counts as different only when the
// inferred key differs and no other leaf holds the wanted value.
func refNamesOtherResource(resKey string, body []byte, media string) bool {
	last := resKey[strings.LastIndexByte(resKey, '/')+1:]
	qualified, key, keyed := strings.Cut(last, "=")
	if qualified == "" {
		return false
	}
	mod, name, hasMod := strings.Cut(qualified, ":")
	if !hasMod {
		mod, name = "ietf-interfaces", qualified // The only nested key.
	}
	leaves := make(map[string]string)
	if media == restconftest.MediaTypeXML {
		root := refParseXML(body)
		if root.XMLName.Local != name {
			return true
		}
		for _, ch := range root.Children {
			if len(ch.Children) == 0 && ch.XMLName.Space == root.XMLName.Space {
				leaves[ch.XMLName.Local] = ch.Text
			}
		}
	} else {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var obj map[string]any
		if dec.Decode(&obj) != nil {
			return false
		}
		if len(obj) == 1 {
			for k, v := range obj {
				if m, local, ok := strings.Cut(k, ":"); ok && m == mod && local != name {
					return true
				}
				if k != name && k != mod+":"+name {
					continue
				}
				switch v := v.(type) {
				case map[string]any:
					obj = v
				case []any:
					if keyed && len(v) != 1 {
						return true
					}
				}
			}
		}
		for k, v := range obj {
			switch v := v.(type) {
			case string:
				leaves[k] = v
			case json.Number:
				leaves[k] = v.String()
			}
		}
	}
	if !keyed {
		return false
	}
	for _, v := range leaves {
		if v == key {
			return false
		}
	}
	for _, k := range []string{"name", "id", "index", "key", "ip", "prefix"} {
		if leaves[k] != "" {
			return true
		}
	}
	return false
}

func refIsCanonicalDecimalInt(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
		if s == "" || s == "0" {
			return false
		}
	}
	if s == "0" {
		return true
	}
	if s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func refNormalizeJSONNumbers(v any) (any, bool) {
	switch val := v.(type) {
	case json.Number:
		if refIsCanonicalDecimalInt(val.String()) {
			if iv, err := strconv.ParseInt(val.String(), 10, 64); err == nil && iv >= -(1<<53) && iv <= (1<<53) {
				return float64(iv), true
			}
			return val, true
		}
		fv, err := val.Float64()
		if err != nil {
			return nil, false
		}
		return fv, true
	case map[string]any:
		for k, ch := range val {
			norm, ok := refNormalizeJSONNumbers(ch)
			if !ok {
				return nil, false
			}
			val[k] = norm
		}
		return val, true
	case []any:
		for i, ch := range val {
			norm, ok := refNormalizeJSONNumbers(ch)
			if !ok {
				return nil, false
			}
			val[i] = norm
		}
		return val, true
	default:
		return v, true
	}
}

// The query generator requests either complete resources or depth=2.
// Array entries occupy the same depth as their list.
func refDepthTwoJSON(raw []byte) []byte {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var root any
	if err := d.Decode(&root); err != nil {
		return raw
	}
	root, ok := refNormalizeJSONNumbers(root)
	if !ok {
		return raw
	}
	changed := false
	var visit func(any, int)
	visit = func(v any, depth int) {
		switch node := v.(type) {
		case map[string]any:
			if depth == 2 && len(node) != 0 {
				clear(node)
				changed = true
			}
			for _, child := range node {
				visit(child, depth+1)
			}
		case []any:
			for _, entry := range node {
				visit(entry, depth)
			}
		}
	}
	visit(root, 1)
	if !changed {
		return raw
	}
	out, err := json.Marshal(root)
	if err != nil {
		return raw
	}
	return out
}

func refMergeObjects(base, patch map[string]any) {
	for k, v := range patch {
		prev, prevObj := base[k].(map[string]any)
		next, nextObj := v.(map[string]any)
		if prevObj && nextObj {
			refMergeObjects(prev, next)
		} else {
			base[k] = v
		}
	}
}

func refJSONMergePatch(existing, patch []byte) ([]byte, bool) {
	decodeObj := func(b []byte) (map[string]any, bool) {
		dec := json.NewDecoder(bytes.NewReader(b))
		tok, err := dec.Token()
		if err != nil || tok != json.Delim('{') {
			return nil, false
		}
		dec2 := json.NewDecoder(bytes.NewReader(b))
		dec2.UseNumber()
		var m map[string]any
		if err := dec2.Decode(&m); err != nil || m == nil {
			return nil, false
		}
		if _, err := dec2.Token(); !errors.Is(err, io.EOF) {
			return nil, false
		}
		norm, ok := refNormalizeJSONNumbers(m)
		if !ok {
			return nil, false
		}
		return norm.(map[string]any), true
	}
	baseObj, ok := decodeObj(existing)
	if !ok {
		return nil, false
	}
	patchObj, ok := decodeObj(patch)
	if !ok {
		return nil, false
	}
	refMergeObjects(baseObj, patchObj)
	out, err := json.Marshal(baseObj)
	if err != nil {
		return nil, false
	}
	return out, true
}

// refNegotiateAccept independently evaluates RFC 9110 §12.5.1 q-values and
// media-range specificity with RFC 8040 §5.2 JSON fallback on empty Accept.
func refNegotiateAccept(acceptHeader string) (mediaType string, ok bool) {
	trimmed := strings.TrimSpace(acceptHeader)
	if trimmed == "" {
		return restconftest.MediaTypeJSON, true
	}

	bestMedia := restconftest.MediaTypeJSON
	bestWeight := -1
	bestRank := -1

	for item := range strings.SplitSeq(trimmed, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		segments := strings.Split(item, ";")
		rangeToken := strings.ToLower(strings.TrimSpace(segments[0]))
		weightMillis := 1000
		for _, param := range segments[1:] {
			param = strings.TrimSpace(param)
			if len(param) >= 2 && (param[0] == 'q' || param[0] == 'Q') && param[1] == '=' {
				w, valid := refParseQMillis(strings.TrimSpace(param[2:]))
				if valid {
					weightMillis = w
				} else {
					weightMillis = 0
				}
			}
		}
		if weightMillis <= 0 {
			continue
		}

		var target string
		var rank int
		switch rangeToken {
		case restconftest.MediaTypeJSON:
			target, rank = restconftest.MediaTypeJSON, 3
		case restconftest.MediaTypeXML:
			target, rank = restconftest.MediaTypeXML, 3
		case "application/json":
			target, rank = restconftest.MediaTypeJSON, 2
		case "application/xml", "text/xml":
			target, rank = restconftest.MediaTypeXML, 2
		case "application/*":
			target, rank = restconftest.MediaTypeJSON, 1
		case "*/*":
			target, rank = restconftest.MediaTypeJSON, 0
		default:
			continue
		}

		if weightMillis > bestWeight || (weightMillis == bestWeight && rank > bestRank) {
			bestWeight = weightMillis
			bestRank = rank
			bestMedia = target
		}
	}
	if bestWeight < 0 {
		return restconftest.MediaTypeJSON, false
	}
	return bestMedia, true
}

func refParseQMillis(raw string) (int, bool) {
	if raw == "" || len(raw) > 5 {
		return 0, false
	}
	if raw[0] == '1' {
		if raw == "1" || raw == "1.0" || raw == "1.00" || raw == "1.000" {
			return 1000, true
		}
		return 0, false
	}
	if raw[0] != '0' {
		return 0, false
	}
	if raw == "0" {
		return 0, true
	}
	if len(raw) < 3 || raw[1] != '.' {
		return 0, false
	}
	digits := raw[2:]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	for len(digits) < 3 {
		digits += "0"
	}
	v, err := strconv.Atoi(digits)
	if err != nil {
		return 0, false
	}
	return v, true
}

// refStrongETagMatch implements RFC 9110 §8.8.3.2 strong comparison.
func refStrongETagMatch(header, current string) bool {
	h := strings.TrimSpace(header)
	if h == "" || current == "" {
		return false
	}
	if h == "*" {
		return true
	}
	if strings.HasPrefix(current, "W/") {
		return false
	}
	for cand := range strings.SplitSeq(h, ",") {
		cand = strings.TrimSpace(cand)
		if !strings.HasPrefix(cand, "W/") && cand == current {
			return true
		}
	}
	return false
}

// refWeakETagMatch implements RFC 9110 §8.8.3.2 weak comparison.
func refWeakETagMatch(header, current string) bool {
	h := strings.TrimSpace(header)
	if h == "" || current == "" {
		return false
	}
	if h == "*" {
		return true
	}
	curOpaque := strings.TrimPrefix(current, "W/")
	for cand := range strings.SplitSeq(h, ",") {
		candOpaque := strings.TrimPrefix(strings.TrimSpace(cand), "W/")
		if candOpaque == curOpaque {
			return true
		}
	}
	return false
}

type refResourceEntry struct {
	mergedXML *refXMLNode
	payload   []byte
	mediaType string
	etag      string
}

type refOracle struct {
	rootPath string
	etagSeq  uint64
	users    map[string]string
	tokens   map[string]bool
	ops      map[string]restconftest.OperationFunc
	store    map[restconftest.Datastore]map[string]refResourceEntry
}

func newRefOracle(rootPath string) *refOracle {
	rp := strings.TrimSpace(rootPath)
	if rp == "" {
		rp = "/restconf"
	} else {
		if !strings.HasPrefix(rp, "/") {
			rp = "/" + rp
		}
		rp = strings.TrimRight(rp, "/")
		if rp == "" {
			rp = "/"
		}
	}
	store := make(map[restconftest.Datastore]map[string]refResourceEntry, len(allNMDADatastores))
	for _, ds := range allNMDADatastores {
		store[ds] = make(map[string]refResourceEntry)
	}
	return &refOracle{
		rootPath: rp,
		users:    make(map[string]string),
		tokens:   make(map[string]bool),
		ops:      make(map[string]restconftest.OperationFunc),
		store:    store,
	}
}

func (o *refOracle) putEntry(ds restconftest.Datastore, key string, entry refResourceEntry) string {
	o.etagSeq++
	entry.etag = fmt.Sprintf(`"%d"`, o.etagSeq)
	entry.payload = bytes.Clone(entry.payload)
	o.store[ds][strings.Trim(key, "/")] = entry
	return entry.etag
}

func (o *refOracle) seedResource(ds restconftest.Datastore, key string, data []byte) string {
	media := restconftest.MediaTypeJSON
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && trimmed[0] == '<' {
		media = restconftest.MediaTypeXML
	}
	return o.putEntry(ds, key, refResourceEntry{payload: data, mediaType: media})
}

type refOutcome struct {
	mergedXML       *refXMLNode
	status          int
	contentType     string
	allow           string
	wwwAuth         string
	location        string
	etag            string
	body            []byte
	wantErr         *restconftest.Error
	isHostMeta      bool
	isYangLibVer    bool
	isEmptyRootData bool
}

func (o *refOracle) checkAuth(authHeader string) bool {
	if len(o.users) == 0 && len(o.tokens) == 0 {
		return true
	}
	trimmed := strings.TrimSpace(authHeader)
	scheme, rest, ok := strings.Cut(trimmed, " ")
	if !ok {
		return false
	}
	cred := strings.TrimSpace(rest)
	if strings.EqualFold(scheme, "Basic") {
		raw, err := base64.StdEncoding.DecodeString(cred)
		if err != nil {
			return false
		}
		u, p, hasColon := strings.Cut(string(raw), ":")
		if !hasColon {
			return false
		}
		want, exists := o.users[u]
		return exists && p == want
	}
	if strings.EqualFold(scheme, "Bearer") {
		return o.tokens[cred]
	}
	return false
}

func (o *refOracle) refRootData(ds restconftest.Datastore, outMedia string, depthTwo bool) ([]byte, *refXMLNode, bool) {
	var keys []string
	for k, e := range o.store[ds] {
		if !strings.Contains(k, "/") && e.mediaType == outMedia {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	if outMedia == restconftest.MediaTypeXML {
		root := &refXMLNode{XMLName: xml.Name{Space: restconfXMLNS, Local: "data"}}
		for _, k := range keys {
			name, _, _ := strings.Cut(k, "=")
			e := o.store[ds][k]
			node := e.mergedXML
			if node == nil {
				node = refParseXML(e.payload)
			}
			if node == nil {
				continue
			}
			ns := strings.TrimRight(node.XMLName.Space, "/")
			mod := ns[strings.LastIndexAny(ns, ":/")+1:]
			nodeName := node.XMLName.Local
			if refIsValidYANGIdent(mod) {
				nodeName = mod + ":" + nodeName
			}
			if nodeName == name {
				root.Children = append(root.Children, *node)
			}
		}
		if len(root.Children) == 0 {
			return []byte(`<data xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf"/>`), nil, true
		}
		if depthTwo {
			root = root.depthTwo()
		}
		return nil, root, false
	}
	obj := map[string]any{}
	for _, k := range keys {
		name, _, keyed := strings.Cut(k, "=")
		dec := json.NewDecoder(bytes.NewReader(o.store[ds][k].payload))
		dec.UseNumber()
		var doc map[string]any
		if dec.Decode(&doc) != nil || len(doc) != 1 {
			continue
		}
		val, ok := doc[name]
		if !ok {
			continue
		}
		if keyed {
			list, _ := obj[name].([]any)
			if entry, ok := val.([]any); ok {
				obj[name] = append(list, entry...)
			}
		} else {
			obj[name] = val
		}
	}
	if len(obj) == 0 {
		return []byte(`{}`), nil, true
	}
	out, _ := json.Marshal(obj)
	if depthTwo {
		out = refDepthTwoJSON(out)
	}
	return out, nil, false
}

func refIsValidYANGIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if i == 0 && !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
			return false
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func (o *refOracle) step(method, path, rawQuery string, hdr http.Header, body []byte) refOutcome {
	outMedia, acceptOK := refNegotiateAccept(hdr.Get("Accept"))
	authed := o.checkAuth(hdr.Get("Authorization"))

	errResp := func(status int, media string, tag, msg string) refOutcome {
		return refOutcome{
			status:      status,
			contentType: media,
			wantErr: &restconftest.Error{
				ErrorType:    "protocol",
				ErrorTag:     tag,
				ErrorMessage: msg,
			},
		}
	}

	if path == "/.well-known/host-meta" {
		if method != "GET" && method != "HEAD" {
			res := errResp(http.StatusMethodNotAllowed, outMedia, "operation-not-supported", "method not allowed")
			res.allow = "GET, HEAD"
			return res
		}
		res := refOutcome{
			status:      http.StatusOK,
			contentType: restconftest.MediaTypeHostMeta,
			isHostMeta:  true,
		}
		if method == "GET" {
			res.body = []byte(fmt.Sprintf(`<XRD xmlns="%s"><Link rel="restconf" href="%s"/></XRD>`, xrdXMLNS, o.rootPath))
		}
		return res
	}

	if !authed {
		res := errResp(http.StatusUnauthorized, outMedia, "access-denied", "authentication required")
		if len(o.tokens) > 0 && len(o.users) == 0 {
			res.wwwAuth = `Bearer realm="restconf"`
		} else {
			res.wwwAuth = `Basic realm="restconf"`
		}
		return res
	}

	if !acceptOK {
		return errResp(http.StatusNotAcceptable, restconftest.MediaTypeJSON, "operation-not-supported", "unsupported Accept media type")
	}

	var sub string
	if o.rootPath == "/" {
		if !strings.HasPrefix(path, "/") {
			return errResp(http.StatusNotFound, outMedia, "invalid-value", "unknown RESTCONF root path")
		}
		sub = path
	} else {
		if path != o.rootPath && !strings.HasPrefix(path, o.rootPath+"/") {
			return errResp(http.StatusNotFound, outMedia, "invalid-value", "unknown RESTCONF root path")
		}
		sub = strings.TrimPrefix(path, o.rootPath)
	}

	if sub == "/yang-library-version" {
		if method != "GET" && method != "HEAD" {
			res := errResp(http.StatusMethodNotAllowed, outMedia, "operation-not-supported", "method not allowed")
			res.allow = "GET, HEAD"
			return res
		}
		res := refOutcome{
			status:       http.StatusOK,
			contentType:  outMedia,
			isYangLibVer: true,
		}
		if method == "GET" {
			if outMedia == restconftest.MediaTypeXML {
				res.body = []byte(`<yang-library-version xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf">2019-01-04</yang-library-version>`)
			} else {
				res.body = []byte(`{"ietf-restconf:yang-library-version":"2019-01-04"}`)
			}
		}
		return res
	}

	if strings.HasPrefix(sub, "/operations/") {
		opName := strings.Trim(strings.TrimPrefix(sub, "/operations/"), "/")
		if method != "POST" {
			res := errResp(http.StatusMethodNotAllowed, outMedia, "operation-not-supported", "operations require POST")
			res.allow = "POST"
			return res
		}
		fn, exists := o.ops[opName]
		if !exists {
			return errResp(http.StatusNotImplemented, outMedia, "operation-not-supported", "unknown operation "+opName)
		}
		opOut, err := fn(bytes.Clone(body))
		if err != nil {
			rpcErr, ok := errors.AsType[*restconftest.Error](err)
			if !ok {
				rpcErr = &restconftest.Error{
					ErrorType:    "application",
					ErrorTag:     "operation-failed",
					ErrorMessage: err.Error(),
				}
			}
			eCopy := *rpcErr
			eCopy.Status = 0 // not on the wire
			return refOutcome{
				status:      cmp.Or(rpcErr.Status, http.StatusInternalServerError),
				contentType: outMedia,
				wantErr:     &eCopy,
			}
		}
		if len(opOut) == 0 {
			return refOutcome{status: http.StatusNoContent}
		}
		return refOutcome{
			status:      http.StatusOK,
			contentType: outMedia,
			body:        bytes.Clone(opOut),
		}
	}

	var ds restconftest.Datastore
	var resKey string
	switch {
	case sub == "/data" || strings.HasPrefix(sub, "/data/"):
		ds = restconftest.DatastoreRunning
		resKey = strings.Trim(strings.TrimPrefix(sub, "/data"), "/")
	case strings.HasPrefix(sub, "/ds/"):
		rest := strings.TrimPrefix(sub, "/ds/")
		dsRaw, tail, _ := strings.Cut(rest, "/")
		candDS := restconftest.Datastore(dsRaw)
		if _, ok := o.store[candDS]; !ok {
			return errResp(http.StatusNotFound, outMedia, "invalid-value", "unknown datastore "+dsRaw)
		}
		ds = candDS
		resKey = strings.Trim(tail, "/")
	default:
		return errResp(http.StatusNotFound, outMedia, "invalid-value", "unknown RESTCONF resource")
	}

	var depthTwo bool
	if rawQuery != "" {
		q, err := url.ParseQuery(rawQuery)
		depthTwo = q.Get("depth") == "2"
		if err != nil {
			return errResp(http.StatusBadRequest, outMedia, "invalid-value", "malformed query string")
		}
		for _, cv := range q["content"] {
			if cv != "config" && cv != "nonconfig" && cv != "all" {
				return errResp(http.StatusBadRequest, outMedia, "invalid-value", "invalid content query parameter "+cv)
			}
		}
		if method != "GET" && method != "HEAD" && (len(q["content"]) > 0 || len(q["depth"]) > 0 || len(q["fields"]) > 0) {
			return errResp(http.StatusBadRequest, outMedia, "invalid-value", "query parameters are only supported on GET and HEAD")
		}
	}

	isReadOnly := ds == restconftest.DatastoreIntended || ds == restconftest.DatastoreOperational
	existing, exists := o.store[ds][resKey]
	ifMatch := hdr.Get("If-Match")
	ifNoneMatch := hdr.Get("If-None-Match")

	switch method {
	case "OPTIONS":
		if isReadOnly {
			return refOutcome{status: http.StatusOK, allow: "GET, HEAD, OPTIONS"}
		}
		return refOutcome{status: http.StatusOK, allow: "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"}

	case "GET", "HEAD":
		if !exists {
			if resKey == "" {
				res := refOutcome{
					status:      http.StatusOK,
					contentType: outMedia,
				}
				if method == "GET" {
					body, tree, empty := o.refRootData(ds, outMedia, depthTwo)
					res.body = body
					res.mergedXML = tree
					res.isEmptyRootData = empty
				}
				return res
			}
			return errResp(http.StatusNotFound, outMedia, "data-missing", "resource not found")
		}
		if ifMatch != "" && !refStrongETagMatch(ifMatch, existing.etag) {
			return errResp(http.StatusPreconditionFailed, outMedia, "operation-failed", "If-Match precondition failed")
		}
		if ifNoneMatch != "" && refWeakETagMatch(ifNoneMatch, existing.etag) {
			return refOutcome{
				status: http.StatusNotModified,
				etag:   existing.etag,
			}
		}
		res := refOutcome{
			status:      http.StatusOK,
			contentType: existing.mediaType,
			etag:        existing.etag,
		}
		if method == "GET" {
			res.body = bytes.Clone(existing.payload)
			res.mergedXML = existing.mergedXML
			if depthTwo {
				if existing.mediaType == restconftest.MediaTypeXML {
					tree := existing.mergedXML
					if tree == nil {
						tree = refParseXML(existing.payload)
					}
					res.mergedXML = tree.depthTwo()
				} else {
					res.body = refDepthTwoJSON(res.body)
				}
			}
		}
		return res

	case "POST", "PUT", "PATCH", "DELETE":
		if isReadOnly {
			res := errResp(http.StatusMethodNotAllowed, outMedia, "operation-not-supported", "datastore is read-only")
			res.allow = "GET, HEAD, OPTIONS"
			return res
		}
	default:
		res := errResp(http.StatusMethodNotAllowed, outMedia, "operation-not-supported", "unsupported HTTP method")
		res.allow = "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
		if ds == restconftest.DatastoreOperational || ds == restconftest.DatastoreIntended {
			res.allow = "GET, HEAD, OPTIONS"
		}
		return res
	}

	if ifMatch != "" && (!exists || !refStrongETagMatch(ifMatch, existing.etag)) {
		return errResp(http.StatusPreconditionFailed, outMedia, "operation-failed", "If-Match precondition failed")
	}
	if ifNoneMatch != "" && exists && refWeakETagMatch(ifNoneMatch, existing.etag) {
		return errResp(http.StatusPreconditionFailed, outMedia, "operation-failed", "If-None-Match precondition failed")
	}

	validatePayload := func() (string, bool) {
		ct := strings.TrimSpace(hdr.Get("Content-Type"))
		if semi := strings.IndexByte(ct, ';'); semi >= 0 {
			ct = strings.TrimSpace(ct[:semi])
		}
		ct = strings.ToLower(ct)
		if ct == restconftest.MediaTypeXML || ct == "application/xml" || ct == "text/xml" {
			return restconftest.MediaTypeXML, refParseXML(body) != nil
		}
		return restconftest.MediaTypeJSON, refValidateJSONPayload(body)
	}

	switch method {
	case "DELETE":
		if !exists {
			return errResp(http.StatusNotFound, outMedia, "data-missing", "resource not found")
		}
		delete(o.store[ds], resKey)
		return refOutcome{status: http.StatusNoContent}

	case "POST":
		// The generator wraps the fuzz value in a single "entry" container.
		media, valid := validatePayload()
		if valid && media == restconftest.MediaTypeJSON {
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.UseNumber()
			tok, err := dec.Token()
			if err != nil || tok != json.Delim('{') {
				valid = false
			} else {
				keyTok, err := dec.Token()
				var val any
				if err != nil || keyTok != "entry" || dec.Decode(&val) != nil || dec.More() || val == nil {
					valid = false
				}
			}
		}
		if !valid {
			return errResp(http.StatusBadRequest, outMedia, "malformed-message", "expected one child resource with identifiable keys")
		}
		if !exists {
			return errResp(http.StatusNotFound, outMedia, "data-missing", "parent resource not found")
		}
		if existing.mergedXML != nil || bytes.Contains(existing.payload, []byte(`"entry"`)) {
			return errResp(http.StatusConflict, outMedia, "data-exists", "resource already exists")
		}
		if media == restconftest.MediaTypeXML {
			existing.mergedXML = refParseXML(existing.payload)
			existing.mergedXML.Children = []refXMLNode{*refParseXML(body)}
		} else {
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.UseNumber()
			var entry map[string]any
			_ = dec.Decode(&entry)
			existing.payload, _ = json.Marshal(entry)
		}
		return refOutcome{status: http.StatusCreated, location: path + "/entry", etag: o.putEntry(ds, resKey, existing)}

	case "PUT":
		bodyMedia, ok := validatePayload()
		if !ok {
			return errResp(http.StatusBadRequest, outMedia, "malformed-message", "invalid request payload")
		}
		if refNamesOtherResource(resKey, body, bodyMedia) && !(exists && existing.mergedXML == nil && refNamesOtherResource(resKey, existing.payload, existing.mediaType)) {
			return errResp(http.StatusBadRequest, outMedia, "invalid-value", "payload name or list keys do not match the target resource")
		}
		status := http.StatusCreated
		if exists {
			status = http.StatusNoContent
		}
		etag := o.putEntry(ds, resKey, refResourceEntry{payload: body, mediaType: bodyMedia})
		return refOutcome{
			status: status,
			etag:   etag,
		}

	case "PATCH":
		if !exists {
			return errResp(http.StatusNotFound, outMedia, "data-missing", "resource not found")
		}
		media, valid := validatePayload()
		merged := refResourceEntry{mediaType: media}
		if valid && media == existing.mediaType {
			if media == restconftest.MediaTypeXML {
				base := existing.mergedXML
				if base == nil {
					base = refParseXML(existing.payload)
				}
				patch := refParseXML(body)
				if base != nil && base.XMLName == patch.XMLName {
					base.merge(*patch)
					merged.mergedXML = base
				}
			} else {
				merged.payload, _ = refJSONMergePatch(existing.payload, body)
			}
		}
		if merged.payload == nil && merged.mergedXML == nil {
			return errResp(http.StatusBadRequest, outMedia, "malformed-message", "PATCH requires matching JSON objects or XML resources")
		}
		etag := o.putEntry(ds, resKey, merged)
		return refOutcome{
			status: http.StatusNoContent,
			etag:   etag,
		}
	}

	return errResp(http.StatusMethodNotAllowed, outMedia, "operation-not-supported", "unsupported HTTP method")
}

type restconfFuzzCursor struct {
	b   []byte
	pos int
}

func (c *restconfFuzzCursor) u8() byte {
	if len(c.b) == 0 {
		return 0
	}
	v := c.b[c.pos%len(c.b)]
	c.pos++
	return v
}

func (c *restconfFuzzCursor) pick(n int) int {
	if n <= 0 {
		return 0
	}
	return int(c.u8()) % n
}

func (c *restconfFuzzCursor) take(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c.u8()
	}
	return out
}

func FuzzRestconfDifferentialOracle(f *testing.F) {
	// Seed PUT/PATCH pairs on the same resource. Payload kind 7 supplies
	// literal bytes instead of selecting a generated document.
	pair := func(media, put, patch byte, base, delta string) {
		data := []byte{0, 0, 0}
		for i, kind := range []byte{put, patch} {
			data = append(data, 1, byte(4+i), 4, 0, 0, 1, 0, 0, 0, 0, media, kind)
			if kind == 7 {
				raw := []string{base, delta}[i]
				data = append(data, byte(len(raw)))
				data = append(data, raw...)
			}
		}
		// Read the merged resource at full depth and with depth=2.
		for _, query := range []byte{0, 5} {
			data = append(data, 1, 0, 4, 0, query, 0, 0, 0, 0)
		}
		f.Add(data)
	}
	pair(0, 0, 1, "", "")
	// A rejected array PATCH leaves the PUT's number spelling intact for GET.
	// Only a depth query that prunes a child should re-encode the numbers.
	pair(0, 7, 2, `{"n":1.0,"id":18446744073709551615,"nested":{"x":1}}`, "")
	pair(0, 7, 2, `{"n":1.0,"id":18446744073709551615}`, "")
	pair(2, 3, 3, "", "")
	pair(2, 7, 7, "<interface/>", "<interface/>")
	pair(2, 7, 7, `<interface xmlns="u"><b>1</b><b>2</b></interface>`, `<interface xmlns="u"><s:b xmlns:s="u">2</s:b><b>3</b></interface>`)
	pair(2, 7, 7, `<interface xmlns="u"/>`, `<x:interface xmlns:x="u" xmlns:e="ext"><e:b xmlns="inner" e:id="7"><c>1</c></e:b></x:interface>`)
	pair(2, 7, 7, "<interface><b>1</b><c>2</c></interface>", "<interface><b>3</b></interface>")
	pair(2, 7, 7, `<interface xmlns="urn:example:if"><step>9</step></interface>`, `<interface xmlns="urn:example:if"/>`)
	pair(2, 3, 7, "", `<interface xmlns="urn:example:if"><step>1</step></interface>x`)
	pair(2, 7, 7, "<interface/>trailing", "<interface/>")
	// JSON bodies must be UTF-8, in member names and in string values.
	pair(0, 7, 7, `{"a":1}`, "{\"\x9a\":0}")
	pair(0, 7, 7, `{"a":1}`, "{\"a\":\"\x9a\"}")
	pair(0, 7, 7, "{\"\x9a\":0}", `{"a":1}`)
	f.Add([]byte("0001CA0000010074{\"0\":0.0,\"00\":10000000000000000000,\"000000\":{\"\x9a\":0}}"))
	for op := range byte(6) { // POST to each entry of opNames
		f.Add([]byte{0, 0, 0, 1, 3, 2, op, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	f.Add([]byte("restconf-crud-json-xml-preconditions-seed-alpha"))
	f.Add([]byte{0xFF, 0x00, 0x7F, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99})
	f.Add([]byte("host-meta-yang-library-operations-readonly-nmda-seed"))
	f.Add(bytes.Repeat([]byte{0x05, 0x02, 0x09, 0x01, 0x04}, 10))
	f.Add([]byte{})
	f.Add([]byte("c7")) // TRACE on a datastore.

	methods := []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"}
	rootPaths := []string{"/restconf", "/api/restconf", "/"}
	resourceKeys := []string{
		"ietf-interfaces:interfaces/interface=eth0",
		"example:item=1",
		"example:item=2",
		"ietf-system:system-state",
	}
	queries := []string{
		"",
		"",
		"content=config",
		"content=nonconfig",
		"content=all",
		"depth=2&content=all",
		"content=bogus",
		"malformed=%ZZ",
	}
	acceptHeaders := []string{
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
		"application/yang-data+xml;q=invalid, */*;q=0.1",
		"text/html, image/png;q=0.8",
		"application/yang-data+json;q=0",
	}
	contentTypes := []string{
		restconftest.MediaTypeJSON,
		restconftest.MediaTypeJSON + "; charset=utf-8",
		restconftest.MediaTypeXML,
		"application/xml; charset=utf-8",
		"text/xml",
		"",
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		cur := &restconfFuzzCursor{b: data}

		rootPath := rootPaths[cur.pick(len(rootPaths))]
		ln := wiretest.NewPipeListener()
		defer ln.Close()

		srv := restconftest.NewUnstartedServer(t)
		srv.RootPath = rootPath
		srv.Listener = ln

		oracle := newRefOracle(rootPath)

		authMode := cur.pick(4)
		if authMode == 1 || authMode == 3 {
			srv.SetUser("admin", "s3cret")
			oracle.users["admin"] = "s3cret"
		}
		if authMode == 2 || authMode == 3 {
			srv.SetToken("tok-live")
			oracle.tokens["tok-live"] = true
		}

		pingOp := func(reqBody []byte) ([]byte, error) {
			return []byte(`{"example:pong":true}`), nil
		}
		noopOp := func(reqBody []byte) ([]byte, error) {
			return nil, nil
		}
		failOp := func(reqBody []byte) ([]byte, error) {
			return nil, &restconftest.Error{
				Status:       http.StatusUnprocessableEntity,
				ErrorType:    "application",
				ErrorTag:     "operation-failed",
				ErrorAppTag:  "hw-busy",
				ErrorPath:    "/example:reset",
				ErrorMessage: "linecard busy",
			}
		}
		srv.SetOperation("example:ping", pingOp)
		oracle.ops["example:ping"] = pingOp
		srv.SetOperation("example:noop", noopOp)
		oracle.ops["example:noop"] = noopOp
		srv.SetOperation("example:fail", failOp)
		oracle.ops["example:fail"] = failOp
		plainErrOp := func(reqBody []byte) ([]byte, error) {
			return nil, errors.New("fan tray missing")
		}
		srv.SetOperation("example:plain-error", plainErrOp)
		oracle.ops["example:plain-error"] = plainErrOp
		noStatusOp := func(reqBody []byte) ([]byte, error) {
			return nil, &restconftest.Error{ErrorType: "rpc", ErrorTag: "resource-denied", ErrorMessage: "out of memory"}
		}
		srv.SetOperation("example:no-status", noStatusOp)
		oracle.ops["example:no-status"] = noStatusOp

		roJSON := []byte(`{"clock":"utc"}`)
		roXML := []byte(`<system-state xmlns="urn:example:sys"><clock>utc</clock></system-state>`)
		lastETag := srv.SetDatastoreResource(restconftest.DatastoreOperational, "ietf-system:system-state", roJSON)
		oracle.seedResource(restconftest.DatastoreOperational, "ietf-system:system-state", roJSON)
		srv.SetDatastoreResource(restconftest.DatastoreIntended, "example:item=1", roXML)
		oracle.seedResource(restconftest.DatastoreIntended, "example:item=1", roXML)

		const jsonParent, xmlParent = "example:store/json", "example:store/xml"
		srv.SetListKeys("entry")
		for _, ds := range allNMDADatastores {
			srv.SetDatastoreResource(ds, jsonParent, []byte(`{}`))
			oracle.seedResource(ds, jsonParent, []byte(`{}`))
			srv.SetDatastoreResource(ds, xmlParent, []byte(`<xml/>`))
			oracle.seedResource(ds, xmlParent, []byte(`<xml/>`))
		}

		srv.Start()
		defer srv.Close()

		tr := &http.Transport{
			DialContext:        ln.DialContext,
			DisableCompression: true,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}

		steps := 4 + cur.pick(11)
		for step := range steps {
			if cur.pick(8) == 0 {
				if cur.pick(2) == 0 {
					srv.SetUser("ops", "pw2")
					oracle.users["ops"] = "pw2"
				} else {
					srv.DeleteUser("ops")
					delete(oracle.users, "ops")
				}
			}

			method := methods[cur.pick(len(methods))]
			var path string
			switch cur.pick(12) {
			case 0:
				path = "/.well-known/host-meta"
			case 1:
				path = joinRestconfRoot(rootPath, "/yang-library-version")
			case 2:
				opNames := []string{"example:ping", "example:noop", "example:fail", "example:unknown", "example:plain-error", "example:no-status"}
				path = joinRestconfRoot(rootPath, "/operations/"+opNames[cur.pick(len(opNames))])
			case 3:
				path = joinRestconfRoot(rootPath, "/data")
			case 4, 5, 6:
				path = joinRestconfRoot(rootPath, "/data/"+resourceKeys[cur.pick(len(resourceKeys))])
			case 7, 8, 9:
				ds := allNMDADatastores[cur.pick(len(allNMDADatastores))]
				if cur.pick(5) == 0 {
					path = joinRestconfRoot(rootPath, "/ds/"+string(ds))
				} else {
					path = joinRestconfRoot(rootPath, "/ds/"+string(ds)+"/"+resourceKeys[cur.pick(len(resourceKeys))])
				}
			case 10:
				path = joinRestconfRoot(rootPath, "/ds/ietf-datastores:invalid/example:item=1")
			default:
				badPaths := []string{"/unmapped/outside", joinRestconfRoot(rootPath, "/unknown-branch"), joinRestconfRoot(rootPath, "/operations")}
				path = badPaths[cur.pick(len(badPaths))]
			}

			rawQuery := queries[cur.pick(len(queries))]
			if method != "GET" && method != "HEAD" && cur.pick(4) != 0 {
				rawQuery = ""
			}
			hdr := make(http.Header)
			if acc := acceptHeaders[cur.pick(len(acceptHeaders))]; acc != "" {
				hdr.Set("Accept", acc)
			}

			switch cur.pick(7) {
			case 0:
				hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:s3cret")))
			case 1:
				hdr.Set("Authorization", "Bearer tok-live")
			case 2:
				hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("ops:pw2")))
			case 3:
				hdr.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:wrong")))
			case 4:
				hdr.Set("Authorization", "Basic !!!not-base64!!!")
			case 5:
				hdr.Set("Authorization", "Bearer wrong-token")
			}

			buildETagHeader := func(choice int) string {
				switch choice {
				case 1:
					return "*"
				case 2:
					return lastETag
				case 3:
					return "W/" + lastETag
				case 4:
					return `"9999"`
				case 5:
					return `"9999", ` + lastETag
				case 6:
					return "W/" + lastETag + `, "9999"`
				default:
					return ""
				}
			}
			if im := buildETagHeader(cur.pick(7)); im != "" {
				hdr.Set("If-Match", im)
			}
			if inm := buildETagHeader(cur.pick(7)); inm != "" {
				hdr.Set("If-None-Match", inm)
			}

			var reqBody []byte
			if method == "POST" || method == "PUT" || method == "PATCH" {
				if ct := contentTypes[cur.pick(len(contentTypes))]; ct != "" {
					hdr.Set("Content-Type", ct)
				}
				switch cur.pick(8) {
				case 0:
					reqBody = fmt.Appendf(nil, `{"name":"eth0","step":%d,"config":{"enabled":true,"mtu":1500}}`, step)
				case 1:
					reqBody = fmt.Appendf(nil, `{"config":{"mtu":%d}}`, 1400+step)
				case 2:
					reqBody = []byte(`[1,2,3]`)
				case 3:
					if method == "PATCH" {
						reqBody = fmt.Appendf(nil, `<interface xmlns="urn:example:if"><step>%d</step></interface>`, step)
					} else {
						reqBody = fmt.Appendf(nil, `<interface xmlns="urn:example:if"><name>eth0</name><step>%d</step></interface>`, step)
					}
				case 4:
					reqBody = []byte(`{"broken":`)
				case 5:
					reqBody = []byte(`<broken><unclosed></broken>`)
				case 6:
					reqBody = nil
				default:
					reqBody = cur.take(cur.pick(128))
				}
			}

			if method == "POST" {
				// Give each encoding an existing parent. Keep the datastore,
				// RPC, authentication and precondition selections independent.
				base := path
				for _, key := range resourceKeys {
					base = strings.TrimSuffix(base, "/"+key)
				}
				if strings.HasSuffix(base, "/data") || strings.Contains(base, "/ds/ietf-datastores:") {
					if strings.Contains(hdr.Get("Content-Type"), "xml") {
						path = base + "/" + xmlParent
						reqBody = append(append([]byte("<entry>"), reqBody...), []byte("</entry>")...)
					} else {
						path = base + "/" + jsonParent
						reqBody = append(append([]byte(`{"entry":{"value":`), reqBody...), '}', '}')
					}
				}
			}

			fullURL := srv.URL + path
			if rawQuery != "" {
				fullURL += "?" + rawQuery
			}
			var bodyReader io.Reader
			if len(reqBody) > 0 {
				bodyReader = bytes.NewReader(reqBody)
			}
			req, err := http.NewRequest(method, fullURL, bodyReader)
			if err != nil {
				t.Fatalf("step %d http.NewRequest(%s %s): %v", step, method, fullURL, err)
			}
			req.Header = hdr.Clone()

			want := oracle.step(method, path, rawQuery, hdr, reqBody)

			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("step %d client.Do(%s %s): %v", step, method, fullURL, err)
			}
			gotBody, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("step %d read response body: %v", step, err)
			}

			if resp.StatusCode != want.status {
				t.Fatalf("step %d %s %s status = %d, want %d (accept=%q ct=%q body=%q)",
					step, method, fullURL, resp.StatusCode, want.status, hdr.Get("Accept"), hdr.Get("Content-Type"), gotBody)
			}
			if method == "HEAD" && len(gotBody) != 0 {
				t.Fatalf("step %d HEAD %s returned %d body bytes, want 0", step, fullURL, len(gotBody))
			}
			if got := resp.Header.Get("Content-Type"); got != want.contentType {
				t.Fatalf("step %d %s %s Content-Type = %q, want %q", step, method, fullURL, got, want.contentType)
			}
			if got := resp.Header.Get("Allow"); got != want.allow {
				t.Fatalf("step %d %s %s Allow = %q, want %q", step, method, fullURL, got, want.allow)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != want.wwwAuth {
				t.Fatalf("step %d %s %s WWW-Authenticate = %q, want %q", step, method, fullURL, got, want.wwwAuth)
			}
			if got := resp.Header.Get("Location"); got != want.location {
				t.Fatalf("step %d %s %s Location = %q, want %q", step, method, fullURL, got, want.location)
			}
			if got := resp.Header.Get("ETag"); got != want.etag {
				t.Fatalf("step %d %s %s ETag = %q, want %q", step, method, fullURL, got, want.etag)
			}
			if want.etag != "" {
				lastETag = want.etag
			}

			if method != "HEAD" {
				switch {
				case want.wantErr != nil:
					var gotErrs []restconftest.Error
					var parseErr error
					if want.contentType == restconftest.MediaTypeXML {
						gotErrs, parseErr = parseRefXMLErrors(gotBody)
					} else {
						gotErrs, parseErr = parseRefJSONErrors(gotBody)
					}
					if parseErr != nil {
						t.Fatalf("step %d %s %s failed to decode %s error envelope %q: %v",
							step, method, fullURL, want.contentType, gotBody, parseErr)
					}
					wantSlice := []restconftest.Error{*want.wantErr}
					if !reflect.DeepEqual(gotErrs, wantSlice) {
						t.Fatalf("step %d %s %s decoded errors = %+v, want %+v", step, method, fullURL, gotErrs, wantSlice)
					}
				case want.isHostMeta:
					href, err := parseRefHostMetaXRD(gotBody)
					if err != nil || href != oracle.rootPath {
						t.Fatalf("step %d host-meta XRD = (%q, %v), want href=%q", step, href, err, oracle.rootPath)
					}
				case want.isYangLibVer:
					if want.contentType == restconftest.MediaTypeXML {
						ver, err := parseRefXMLYangLibraryVersion(gotBody)
						if err != nil || ver != "2019-01-04" {
							t.Fatalf("step %d XML yang-library-version = (%q, %v)", step, ver, err)
						}
					} else {
						var m map[string]string
						if err := json.Unmarshal(gotBody, &m); err != nil || m["ietf-restconf:yang-library-version"] != "2019-01-04" {
							t.Fatalf("step %d JSON yang-library-version = (%v, %v)", step, m, err)
						}
					}
				case want.isEmptyRootData:
					if want.contentType == restconftest.MediaTypeXML {
						if err := parseRefXMLEmptyData(gotBody); err != nil {
							t.Fatalf("step %d XML empty <data/> invalid: %v (%q)", step, err, gotBody)
						}
					} else if string(gotBody) != "{}" {
						t.Fatalf("step %d JSON empty /data = %q, want {}", step, gotBody)
					}
				default:
					if err := refCheckBody(gotBody, want.body, want.mergedXML); err != nil {
						t.Fatalf("step %d %s %s: %v", step, method, fullURL, err)
					}
				}
			}

			for _, ds := range allNMDADatastores {
				for _, rk := range append([]string{"", jsonParent, xmlParent}, resourceKeys...) {
					gotRes, gotOK := srv.DatastoreResource(ds, rk)
					wantEntry, wantOK := oracle.store[ds][rk]
					if gotOK != wantOK {
						t.Fatalf("step %d datastore %s key %q exists=%v, want %v", step, ds, rk, gotOK, wantOK)
					}
					if gotOK {
						if err := refCheckBody(gotRes, wantEntry.payload, wantEntry.mergedXML); err != nil {
							t.Fatalf("step %d datastore %s key %q: %v", step, ds, rk, err)
						}
					}
				}
			}
		}
	})
}

// isValidXML10Rune reports whether r satisfies the W3C XML 1.0 §2.2 Char production.
func isValidXML10Rune(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

func sanitizeXML10UTF8(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if isValidXML10Rune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func FuzzRestconfErrorEnvelopeCrossFormat(f *testing.F) {
	f.Add("protocol", "invalid-value", "bad-mtu", "/ietf-interfaces:interfaces/interface[name='eth0']/mtu", "MTU < 68 & > 9000", uint8(0))
	f.Add("application", "operation-failed", "", "", "", uint8(1))
	f.Add("rpc", "missing-attribute", "app-tag-]]>xml", "/a/b\"c'd", "line1\nline2\t\r介面錯誤 🔥", uint8(2))
	f.Add("transport", "access-denied", " ", " ", " ", uint8(3))

	errorStatuses := []int{
		http.StatusBadRequest,
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusNotFound,
		http.StatusMethodNotAllowed,
		http.StatusConflict,
		http.StatusPreconditionFailed,
		http.StatusUnprocessableEntity,
		http.StatusInternalServerError,
		http.StatusNotImplemented,
		http.StatusServiceUnavailable,
	}

	f.Fuzz(func(t *testing.T, errType, errTag, errAppTag, errPath, errMsg string, statusSeed uint8) {
		wantErr := restconftest.Error{
			ErrorType:    sanitizeXML10UTF8(errType),
			ErrorTag:     sanitizeXML10UTF8(errTag),
			ErrorAppTag:  sanitizeXML10UTF8(errAppTag),
			ErrorPath:    sanitizeXML10UTF8(errPath),
			ErrorMessage: sanitizeXML10UTF8(errMsg),
		}
		wantStatus := errorStatuses[int(statusSeed)%len(errorStatuses)]

		ln := wiretest.NewPipeListener()
		defer ln.Close()

		srv := restconftest.NewUnstartedServer(t)
		srv.Listener = ln
		srv.SetOperation("fuzz:err", func(body []byte) ([]byte, error) {
			e := wantErr
			e.Status = wantStatus
			return nil, &e
		})
		srv.Start()
		defer srv.Close()

		tr := &http.Transport{
			DialContext:        ln.DialContext,
			DisableCompression: true,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr}

		fetchDecodedError := func(method, path, accept string) restconftest.Error {
			req, err := http.NewRequest(method, srv.URL+path, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Accept", accept)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("client.Do(%s %s accept=%s): %v", method, path, accept, err)
			}
			raw, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if resp.StatusCode != wantStatus {
				t.Fatalf("%s %s status = %d, want %d", method, path, resp.StatusCode, wantStatus)
			}
			if gotCT := resp.Header.Get("Content-Type"); gotCT != accept {
				t.Fatalf("%s %s Content-Type = %q, want %q", method, path, gotCT, accept)
			}

			var errs []restconftest.Error
			if accept == restconftest.MediaTypeXML {
				errs, err = parseRefXMLErrors(raw)
			} else {
				errs, err = parseRefJSONErrors(raw)
			}
			if err != nil {
				t.Fatalf("decode %s error body %q failed: %v", accept, raw, err)
			}
			if len(errs) != 1 {
				t.Fatalf("decoded %d error entries, want 1", len(errs))
			}
			return errs[0]
		}

		opJSON := fetchDecodedError("POST", "/restconf/operations/fuzz:err", restconftest.MediaTypeJSON)
		opXML := fetchDecodedError("POST", "/restconf/operations/fuzz:err", restconftest.MediaTypeXML)
		if opJSON != wantErr || opXML != wantErr {
			t.Fatalf("SetOperation cross-format mismatch:\nwant=%+v\njson=%+v\nxml =%+v", wantErr, opJSON, opXML)
		}

		srv.SetOnRequest(func(ex *restconftest.Exchange) {
			ex.RespondError(wantStatus, wantErr)
		})
		hookJSON := fetchDecodedError("GET", "/restconf/data/fuzz:probe", restconftest.MediaTypeJSON)
		hookXML := fetchDecodedError("GET", "/restconf/data/fuzz:probe", restconftest.MediaTypeXML)
		if hookJSON != wantErr || hookXML != wantErr || hookJSON != opJSON || hookXML != opXML {
			t.Fatalf("Exchange.RespondError cross-format mismatch:\nwant=%+v\njson=%+v\nxml =%+v", wantErr, hookJSON, hookXML)
		}
	})
}
