package restconftest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxFieldsNestingDepth = 64
	maxXMLNestingDepth    = 256
	xmlBuiltinNS          = "http" + "://www.w3.org/XML/1998/namespace"
)

type resourceClass uint8

const (
	resourceUnclassified resourceClass = iota
	resourceConfigOnly
	resourceNonConfigOnly
)

func (rc resourceClass) matchesContent(content string) bool {
	switch content {
	case "", "all":
		return true
	case "config":
		return rc != resourceNonConfigOnly
	case "nonconfig":
		return rc != resourceConfigOnly
	default:
		return false
	}
}

type restconfQuery struct {
	content    string    // "", "config", "nonconfig", "all"
	hasContent bool      // true when content parameter was explicitly supplied
	depth      int       // 0 = unbounded, 1..65535
	hasDepth   bool      // true when depth parameter was explicitly supplied
	fields     *fieldSel // nil = all fields
}

func (q restconfQuery) hasAny() bool {
	return q.hasContent || q.hasDepth || q.fields != nil
}

type fieldSel struct {
	selectAll bool
	children  map[string]*fieldSel
}

func (f *fieldSel) descend(segments []string) *fieldSel {
	cur := f
	for _, seg := range segments {
		if cur.children == nil {
			cur.children = make(map[string]*fieldSel)
		}
		next, ok := cur.children[seg]
		if !ok {
			next = &fieldSel{}
			cur.children[seg] = next
		}
		cur = next
	}
	return cur
}

// parseAmpersandQuery splits rawQuery on '&' (allowing unescaped ';' inside
// RFC 8040 §4.8.3 fields expressions such as fields=interface(name;mtu), which
// stdlib url.ParseQuery rejects) while validating key=value syntax and
// percent-encoding without turning '+' in RFC 3339 timezone offsets into ' '.
func parseAmpersandQuery(rawQuery string) (url.Values, bool) {
	out := make(url.Values)
	for pair := range strings.SplitSeq(rawQuery, "&") {
		if pair == "" {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(pair, "=")
		if !hasEq || kRaw == "" {
			return nil, false
		}
		k, err1 := url.PathUnescape(kRaw)
		v, err2 := url.PathUnescape(vRaw)
		if err1 != nil || err2 != nil {
			return nil, false
		}
		out[k] = append(out[k], v)
	}
	return out, true
}

func parseDatastoreQuery(rawQuery string) (restconfQuery, *Error) {
	if rawQuery == "" {
		return restconfQuery{}, nil
	}
	q, ok := parseAmpersandQuery(rawQuery)
	if !ok {
		e := protocolError("invalid-value", "malformed query string")
		return restconfQuery{}, &e
	}

	for k := range q {
		switch k {
		case "content", "depth", "fields":
		default:
			e := protocolError("invalid-value", "unknown query parameter "+k)
			return restconfQuery{}, &e
		}
	}

	var out restconfQuery
	if contentVals, ok := q["content"]; ok {
		if len(contentVals) != 1 {
			e := protocolError("invalid-value", "duplicate content query parameter")
			return restconfQuery{}, &e
		}
		cv := contentVals[0]
		if cv != "config" && cv != "nonconfig" && cv != "all" {
			e := protocolError("invalid-value", "invalid content query parameter "+cv)
			return restconfQuery{}, &e
		}
		out.content = cv
		out.hasContent = true
	}

	if depthVals, ok := q["depth"]; ok {
		if len(depthVals) != 1 {
			e := protocolError("invalid-value", "duplicate depth query parameter")
			return restconfQuery{}, &e
		}
		dv := depthVals[0]
		if dv == "unbounded" {
			out.depth = 0
		} else {
			n, ok := parseDepthUint16(dv)
			if !ok {
				e := protocolError("invalid-value", "invalid depth query parameter "+dv)
				return restconfQuery{}, &e
			}
			out.depth = n
		}
		out.hasDepth = true
	}

	if fieldVals, ok := q["fields"]; ok {
		if len(fieldVals) != 1 {
			e := protocolError("invalid-value", "duplicate fields query parameter")
			return restconfQuery{}, &e
		}
		sel, ok := parseFieldsExpr(fieldVals[0])
		if !ok {
			e := protocolError("invalid-value", "invalid fields query parameter "+fieldVals[0])
			return restconfQuery{}, &e
		}
		out.fields = sel
	}

	return out, nil
}

func parseDepthUint16(s string) (int, bool) {
	if s == "" || len(s) > 5 || s[0] < '1' || s[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// parseFieldsExpr parses RFC 8040 §4.8.3 fields expressions:
//
//	fields-expr = path "(" fields-expr ")" / path ";" fields-expr / path
func parseFieldsExpr(expr string) (*fieldSel, bool) {
	if expr == "" {
		return nil, false
	}
	root := &fieldSel{}
	pos, ok := parseFieldsInto(expr, 0, root, false, 1)
	if !ok || pos != len(expr) || len(root.children) == 0 {
		return nil, false
	}
	return root, true
}

func parseFieldsInto(s string, idx int, parent *fieldSel, stopAtCloseParen bool, depth int) (int, bool) {
	if depth > maxFieldsNestingDepth {
		return idx, false
	}
	for {
		var segs []string
		for {
			start := idx
			for idx < len(s) && s[idx] != '/' && s[idx] != '(' && s[idx] != ')' && s[idx] != ';' {
				idx++
			}
			tok := s[start:idx]
			if !isValidYANGFieldToken(tok) {
				return idx, false
			}
			segs = append(segs, tok)
			if idx < len(s) && s[idx] == '/' {
				if depth+len(segs) > maxFieldsNestingDepth {
					return idx, false
				}
				idx++
				continue
			}
			break
		}

		leaf := parent.descend(segs)

		if idx < len(s) && s[idx] == '(' {
			idx++
			nextIdx, ok := parseFieldsInto(s, idx, leaf, true, depth+len(segs))
			if !ok {
				return nextIdx, false
			}
			idx = nextIdx
		} else {
			leaf.selectAll = true
		}

		if idx == len(s) {
			if stopAtCloseParen {
				return idx, false
			}
			return idx, true
		}

		switch s[idx] {
		case ';':
			idx++
			if idx == len(s) || s[idx] == ')' {
				return idx, false
			}
		case ')':
			if !stopAtCloseParen {
				return idx, false
			}
			return idx + 1, true
		default:
			return idx, false
		}
	}
}

func isValidYANGFieldToken(tok string) bool {
	if tok == "" {
		return false
	}
	if prefix, local, hasColon := strings.Cut(tok, ":"); hasColon {
		return isValidYANGIdentifier(prefix) && isValidYANGIdentifier(local)
	}
	return isValidYANGIdentifier(tok)
}

func isValidYANGIdentifier(id string) bool {
	if id == "" {
		return false
	}
	c0 := id[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func yangLocalName(key string) string {
	if _, local, ok := strings.Cut(key, ":"); ok {
		return local
	}
	return key
}

func fieldKeyMatches(dataKey, queryToken string) bool {
	if dataKey == queryToken {
		return true
	}
	dataHasMod := strings.Contains(dataKey, ":")
	queryHasMod := strings.Contains(queryToken, ":")
	if !queryHasMod {
		return yangLocalName(dataKey) == queryToken
	}
	if !dataHasMod {
		return dataKey == yangLocalName(queryToken)
	}
	return false
}

func mergeFieldSels(sels []*fieldSel) *fieldSel {
	for _, s := range sels {
		if s == nil || s.selectAll {
			return &fieldSel{selectAll: true}
		}
	}
	merged := &fieldSel{}
	for _, s := range sels {
		for k, ch := range s.children {
			if merged.children == nil {
				merged.children = make(map[string]*fieldSel)
			}
			if existing, ok := merged.children[k]; ok {
				merged.children[k] = mergeFieldSels([]*fieldSel{existing, ch})
			} else {
				merged.children[k] = ch
			}
		}
	}
	return merged
}

func (f *fieldSel) matchChild(dataKey string) (*fieldSel, bool) {
	if f == nil || f.selectAll {
		return &fieldSel{selectAll: true}, true
	}
	if len(f.children) == 0 {
		return &fieldSel{selectAll: true}, true
	}
	var matches []*fieldSel
	for tok, sub := range f.children {
		if fieldKeyMatches(dataKey, tok) {
			matches = append(matches, sub)
		}
	}
	if len(matches) == 0 {
		return nil, false
	}
	if len(matches) == 1 {
		return matches[0], true
	}
	return mergeFieldSels(matches), true
}

// matchesMember reports whether f selects a member of v or of its entries.
func (f *fieldSel) matchesMember(v any) bool {
	switch node := v.(type) {
	case map[string]any:
		for k := range node {
			if _, ok := f.matchChild(k); ok {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(node, f.matchesMember)
	}
	return false
}

func applyQueryTransforms(raw []byte, resPath string, format wireFormat, q restconfQuery) []byte {
	if q.fields == nil && q.depth == 0 {
		return bytes.Clone(raw)
	}
	out := bytes.Clone(raw)
	if format == formatXML {
		if q.fields != nil {
			out = filterXMLFields(out, q.fields)
		}
		if q.depth > 0 {
			out = trimXMLDepth(out, q.depth)
		}
		return out
	}
	if q.fields != nil {
		out = filterJSONFields(out, resPath, q.fields)
	}
	if q.depth > 0 {
		out = trimJSONDepth(out, resPath, q.depth)
	}
	return out
}

func resourceLeafNodeName(resPath string) string {
	if resPath == "" {
		return ""
	}
	leaf := resPath
	if idx := strings.LastIndexByte(resPath, '/'); idx >= 0 {
		leaf = resPath[idx+1:]
	}
	nodeName, _, _ := strings.Cut(leaf, "=")
	if unesc, err := url.PathUnescape(nodeName); err == nil && unesc != "" {
		return unesc
	}
	return nodeName
}

func filterJSONFields(raw []byte, resPath string, sel *fieldSel) []byte {
	if sel == nil || sel.selectAll || len(sel.children) == 0 {
		return raw
	}
	root, ok := unmarshalJSONPreserveNumbers(raw)
	if !ok {
		return raw
	}
	// If root is a 1-key RFC 7951 top-level container/list wrapper matching the
	// target resource's own node name (e.g. {"ietf-restconf-monitoring:streams": ...}
	// for GET .../restconf-state/streams?fields=stream(name)), apply sel to the
	// inner target resource while preserving the RFC 7951 outer wrapper. The
	// resource's own name is accepted in sel only when it names no child.
	if topMap, isMap := root.(map[string]any); isMap && len(topMap) == 1 {
		resNode := resourceLeafNodeName(resPath)
		if resNode != "" {
			for k, inner := range topMap {
				if fieldKeyMatches(k, resNode) {
					if _, ownName := sel.matchChild(k); !ownName || sel.matchesMember(inner) {
						wrapped := map[string]any{k: filterJSONValue(inner, sel)}
						if b, err := json.Marshal(wrapped); err == nil {
							return b
						}
					}
				}
			}
		}
	}
	filtered := filterJSONValue(root, sel)
	b, err := json.Marshal(filtered)
	if err != nil {
		return raw
	}
	return b
}

func filterJSONValue(v any, sel *fieldSel) any {
	if sel == nil || sel.selectAll || len(sel.children) == 0 {
		return v
	}
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any)
		for k, child := range node {
			if sub, ok := sel.matchChild(k); ok {
				out[k] = filterJSONValue(child, sub)
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(node))
		for _, elem := range node {
			if elemMap, isMap := elem.(map[string]any); isMap {
				filteredElem := filterJSONValue(elemMap, sel).(map[string]any)
				out = append(out, filteredElem)
			} else {
				out = append(out, elem)
			}
		}
		return out
	default:
		return v
	}
}

// trimJSONDepth enforces RFC 8040 §4.8.2 depth pruning while returning raw
// verbatim whenever no node exceeds maxDepth (preserving original key order and
// formatting on shallow documents). For wrapped RFC 7951 resources, depth is
// measured from the target resource rather than counting the outer wrapper key.
func trimJSONDepth(raw []byte, resPath string, maxDepth int) []byte {
	if maxDepth <= 0 {
		return raw
	}
	root, ok := unmarshalJSONPreserveNumbers(raw)
	if !ok {
		return raw
	}
	if topMap, isMap := root.(map[string]any); isMap && resPath != "" {
		if res := classifyJSONResource(topMap, resPath); res.kind != jsonResourceUnwrapped {
			inner := topMap[res.key]
			if jsonMaxDepth(inner, 1) <= maxDepth {
				return raw
			}
			wrapped := map[string]any{res.key: pruneJSONValue(inner, 1, maxDepth)}
			b, err := json.Marshal(wrapped)
			if err != nil {
				return raw
			}
			return b
		}
	}
	if jsonMaxDepth(root, 1) <= maxDepth {
		return raw
	}
	trimmed := pruneJSONValue(root, 1, maxDepth)
	b, err := json.Marshal(trimmed)
	if err != nil {
		return raw
	}
	return b
}

func jsonMaxDepth(v any, curDepth int) int {
	switch node := v.(type) {
	case map[string]any:
		if len(node) == 0 {
			return curDepth
		}
		best := curDepth + 1
		for _, child := range node {
			d := jsonMaxDepth(child, curDepth+1)
			if d > best {
				best = d
			}
		}
		return best
	case []any:
		if len(node) == 0 {
			return curDepth
		}
		best := curDepth
		for _, elem := range node {
			switch elem.(type) {
			case map[string]any, []any:
				// List entries occupy the same YANG list node depth as the array key.
				d := jsonMaxDepth(elem, curDepth)
				if d > best {
					best = d
				}
			default:
				if curDepth > best {
					best = curDepth
				}
			}
		}
		return best
	default:
		return curDepth
	}
}

func pruneJSONValue(v any, curDepth, maxDepth int) any {
	switch node := v.(type) {
	case map[string]any:
		if curDepth >= maxDepth {
			return map[string]any{}
		}
		out := make(map[string]any, len(node))
		for k, child := range node {
			out[k] = pruneJSONValue(child, curDepth+1, maxDepth)
		}
		return out
	case []any:
		out := make([]any, 0, len(node))
		for _, elem := range node {
			switch elem.(type) {
			case map[string]any, []any:
				out = append(out, pruneJSONValue(elem, curDepth, maxDepth))
			default:
				out = append(out, elem)
			}
		}
		return out
	default:
		return v
	}
}

type xmlTreeNode struct {
	start    xml.StartElement
	children []*xmlTreeNode
	text     string
	// textPrefixes holds the bindings of the prefixes that text uses, such as
	// an identityref. They may be declared on an ancestor.
	textPrefixes xmlPrefixes
}

type xmlParseFrame struct {
	node     *xmlTreeNode
	textBuf  strings.Builder
	prefixes xmlPrefixes
}

func parseXMLTree(raw []byte) (*xmlTreeNode, bool) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var stack []*xmlParseFrame
	var root *xmlTreeNode

	for {
		tok, err := dec.Token()
		if err != nil {
			if root != nil && len(stack) == 0 && err.Error() == "EOF" {
				return root, true
			}
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxXMLNestingDepth {
				return nil, false
			}
			se := xml.StartElement{
				Name: t.Name,
			}
			if len(t.Attr) > 0 {
				se.Attr = make([]xml.Attr, len(t.Attr))
				copy(se.Attr, t.Attr)
			}
			n := &xmlTreeNode{start: se}
			if len(stack) == 0 {
				if root != nil {
					return nil, false
				}
				root = n
			} else {
				parent := stack[len(stack)-1].node
				parent.children = append(parent.children, n)
			}
			var prefixes xmlPrefixes
			if len(stack) > 0 {
				prefixes = stack[len(stack)-1].prefixes
			}
			stack = append(stack, &xmlParseFrame{node: n, prefixes: prefixes.declare(se.Attr)})
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, false
			}
			top := stack[len(stack)-1]
			top.node.text = top.textBuf.String()
			top.node.textPrefixes = top.prefixes.usedIn(top.node.text)
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].textBuf.Write(t)
			} else if len(bytes.TrimSpace(t)) != 0 {
				return nil, false
			}
		}
	}
}

func encodeXMLTree(root *xmlTreeNode) []byte {
	var buf bytes.Buffer
	writeXMLTreeNode(&buf, root, "", nil)
	return buf.Bytes()
}

// Prefixes are scoped by their spelling, so a child can shadow a binding
// without changing how its siblings are written.
type xmlPrefixes map[string]string

func (p xmlPrefixes) lookup(uri string) string {
	if uri == xmlBuiltinNS {
		return "xml"
	}
	var best string
	for prefix, ns := range p {
		if ns == uri && (best == "" || prefix < best) {
			best = prefix
		}
	}
	return best
}

// declare returns p with the prefixes that attrs declare.
func (p xmlPrefixes) declare(attrs []xml.Attr) xmlPrefixes {
	out, copied := p, false
	for _, a := range attrs {
		if a.Name.Space != "xmlns" {
			continue
		}
		if !copied {
			out, copied = make(xmlPrefixes, len(p)+1), true
			maps.Copy(out, p)
		}
		out[a.Name.Local] = a.Value
	}
	return out
}

// usedIn returns the bindings in p of each "prefix:" in text. Text is not
// typed, so a plain string that looks like a prefixed name counts too.
func (p xmlPrefixes) usedIn(text string) xmlPrefixes {
	if len(p) == 0 {
		return nil
	}
	var used xmlPrefixes
	parts := strings.Split(text, ":")
	for _, part := range parts[:len(parts)-1] {
		names := strings.FieldsFunc(part, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_-.", r)
		})
		if len(names) == 0 || !strings.HasSuffix(part, names[len(names)-1]) {
			continue
		}
		name := names[len(names)-1]
		if uri, ok := p[name]; ok {
			if used == nil {
				used = make(xmlPrefixes)
			}
			used[name] = uri
		}
	}
	return used
}

func writeXMLAttr(buf *bytes.Buffer, name, value string) {
	buf.WriteByte(' ')
	buf.WriteString(name)
	buf.WriteString(`="`)
	_ = xml.EscapeText(buf, []byte(value))
	buf.WriteByte('"')
}

func writeXMLTreeNode(buf *bytes.Buffer, n *xmlTreeNode, inheritedDefaultNS string, inheritedPrefixes xmlPrefixes) {
	prefixes := inheritedPrefixes
	copiedPrefixes := false
	bind := func(prefix, uri string) {
		if !copiedPrefixes {
			prefixes = make(xmlPrefixes, len(inheritedPrefixes)+1)
			maps.Copy(prefixes, inheritedPrefixes)
			copiedPrefixes = true
		}
		prefixes[prefix] = uri
	}

	curDefaultNS := inheritedDefaultNS
	explicitDefault := false
	for _, a := range n.start.Attr {
		if a.Name.Space == "" && a.Name.Local == "xmlns" {
			explicitDefault = true
			curDefaultNS = a.Value
		} else if a.Name.Space == "xmlns" {
			bind(a.Name.Local, a.Value)
		}
	}

	// A subtree moved by PATCH may have inherited bindings from ancestors
	// that are no longer present. Declare any missing prefixes locally.
	var generated []string
	nextPrefix := 1
	newPrefix := func(uri string) string {
		for {
			prefix := "ns" + strconv.Itoa(nextPrefix)
			nextPrefix++
			if _, taken := prefixes[prefix]; !taken {
				bind(prefix, uri)
				generated = append(generated, prefix)
				return prefix
			}
		}
	}

	if len(n.children) == 0 {
		// Bind these before choosing a prefix for the element itself.
		for _, prefix := range slices.Sorted(maps.Keys(n.textPrefixes)) {
			if uri := n.textPrefixes[prefix]; prefixes[prefix] != uri {
				bind(prefix, uri)
				generated = append(generated, prefix)
			}
		}
	}

	tagName := n.start.Name.Local
	needDefault := false
	if ns := n.start.Name.Space; ns != curDefaultNS {
		prefix := prefixes.lookup(ns)
		switch {
		case ns != "" && prefix != "":
			tagName = prefix + ":" + tagName
		case !explicitDefault:
			// This includes xmlns="" for unqualified children.
			needDefault = true
			curDefaultNS = ns
		default:
			tagName = newPrefix(ns) + ":" + tagName
		}
	}

	buf.WriteByte('<')
	buf.WriteString(tagName)
	for _, a := range n.start.Attr {
		name := a.Name.Local
		switch a.Name.Space {
		case "":
		case "xmlns":
			name = "xmlns:" + name
		case xmlBuiltinNS:
			name = "xml:" + name
		default:
			// Default namespaces never apply to attributes.
			prefix := prefixes.lookup(a.Name.Space)
			if prefix == "" {
				prefix = newPrefix(a.Name.Space)
			}
			name = prefix + ":" + name
		}
		writeXMLAttr(buf, name, a.Value)
	}
	if needDefault {
		writeXMLAttr(buf, "xmlns", curDefaultNS)
	}
	for _, prefix := range generated {
		writeXMLAttr(buf, "xmlns:"+prefix, prefixes[prefix])
	}
	buf.WriteByte('>')
	if len(n.children) > 0 {
		for _, ch := range n.children {
			writeXMLTreeNode(buf, ch, curDefaultNS, prefixes)
		}
	} else if n.text != "" {
		_ = xml.EscapeText(buf, []byte(n.text))
	}
	buf.WriteString("</")
	buf.WriteString(tagName)
	buf.WriteByte('>')
}

func xmlTreeMaxDepth(n *xmlTreeNode, curDepth int) int {
	if len(n.children) == 0 {
		return curDepth
	}
	best := curDepth
	for _, ch := range n.children {
		d := xmlTreeMaxDepth(ch, curDepth+1)
		if d > best {
			best = d
		}
	}
	return best
}

func pruneXMLTreeDepth(n *xmlTreeNode, curDepth, maxDepth int) {
	if curDepth >= maxDepth {
		if len(n.children) > 0 {
			n.children = nil
			n.text = ""
		}
		return
	}
	for _, ch := range n.children {
		pruneXMLTreeDepth(ch, curDepth+1, maxDepth)
	}
}

func trimXMLDepth(raw []byte, maxDepth int) []byte {
	if maxDepth <= 0 {
		return raw
	}
	root, ok := parseXMLTree(raw)
	if !ok {
		return raw
	}
	if xmlTreeMaxDepth(root, 1) <= maxDepth {
		return raw
	}
	pruneXMLTreeDepth(root, 1, maxDepth)
	return encodeXMLTree(root)
}

func filterXMLFields(raw []byte, sel *fieldSel) []byte {
	if sel == nil || sel.selectAll || len(sel.children) == 0 {
		return raw
	}
	root, ok := parseXMLTree(raw)
	if !ok {
		return raw
	}
	filterXMLNodeChildren(root, sel)
	return encodeXMLTree(root)
}

func filterXMLNodeChildren(n *xmlTreeNode, sel *fieldSel) {
	if sel == nil || sel.selectAll || len(sel.children) == 0 {
		return
	}
	hadChildren := len(n.children) > 0
	kept := n.children[:0]
	for _, ch := range n.children {
		if sub, ok := sel.matchChild(ch.start.Name.Local); ok {
			filterXMLNodeChildren(ch, sub)
			kept = append(kept, ch)
		}
	}
	n.children = kept
	if hadChildren && len(n.children) == 0 {
		n.text = ""
	}
}
