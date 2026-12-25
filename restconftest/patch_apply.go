package restconftest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
)

func statusForYANGPatchErrorTag(tag string) int {
	switch tag {
	case "data-exists":
		return 409
	case "data-missing":
		return 404
	case "access-denied":
		return 403
	default:
		return 400
	}
}

type yangPatchResourceChange struct {
	deleted bool
	data    []byte
	format  wireFormat
	class   resourceClass
}

func cloneStoredMap(src map[string]storedResource) map[string]storedResource {
	out := make(map[string]storedResource, len(src))
	for k, v := range src {
		v.data = bytes.Clone(v.data)
		out[k] = v
	}
	return out
}

// executeYANGPatch evaluates all edits atomically against a cloned copy of
// c.datastores[ds] and returns the set of per-key changes (without mutating c).
func (c *serverCore) executeYANGPatch(
	ds Datastore,
	resPath string,
	patch yangPatch,
) (changes map[string]yangPatchResourceChange, status int, globalErr *Error, failEdit *yangPatchEditError) {
	var orig map[string]storedResource
	if c.datastores != nil {
		orig = c.datastores[ds]
	}
	working := cloneStoredMap(orig)
	changes = make(map[string]yangPatchResourceChange)

	if resPath != "" {
		if _, exists := c.getResource(ds, resPath); !exists && !hasPrefixResource(working, resPath) {
			return nil, 404, &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    "/" + resPath,
				ErrorMessage: "target resource does not exist",
			}, nil
		}
	}

	for _, ed := range patch.Edits {
		if err := c.applySingleYANGPatchEdit(working, changes, resPath, ed); err != nil {
			st := statusForYANGPatchErrorTag(err.ErrorTag)
			return nil, st, nil, &yangPatchEditError{
				EditID: ed.EditID,
				Errors: []Error{*err},
			}
		}
	}
	return changes, 200, nil, nil
}

func hasPrefixResource(m map[string]storedResource, prefix string) bool {
	p := prefix + "/"
	for k := range m {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func findLongestContainingResource(m map[string]storedResource, fullPath string) (resKey, subPath string, ok bool) {
	if _, exists := m[fullPath]; exists {
		return fullPath, "", true
	}
	bestLen := -1
	for k := range m {
		if k == "" {
			continue
		}
		if strings.HasPrefix(fullPath, k+"/") && len(k) > bestLen {
			bestLen = len(k)
			resKey = k
			subPath = strings.TrimPrefix(fullPath, k+"/")
			ok = true
		}
	}
	if !ok {
		if _, rootExists := m[""]; rootExists {
			return "", fullPath, true
		}
	}
	return resKey, subPath, ok
}

// validateYANGTargetPath strictly validates an RFC 8072 target-resource-offset
// (or point path when allowRoot is false), rejecting empty paths, paths not
// starting with '/', trailing slashes ("///", "/a/"), empty segments ("//"),
// "." or ".." segments, empty list keys, and invalid percent-escapes.
func validateYANGTargetPath(p string, allowRoot bool) (string, bool) {
	if p == "" || p[0] != '/' {
		return "", false
	}
	if p == "/" {
		if !allowRoot {
			return "", false
		}
		return "", true
	}
	if strings.HasSuffix(p, "/") {
		return "", false
	}
	rel := p[1:]
	for seg := range strings.SplitSeq(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
		name, keyVal, hasKey := strings.Cut(seg, "=")
		unescName, err := url.PathUnescape(name)
		if err != nil || unescName == "" || unescName == "." || unescName == ".." || strings.ContainsRune(unescName, '/') {
			return "", false
		}
		if hasKey {
			unescKey, err := url.PathUnescape(keyVal)
			if err != nil || unescKey == "" {
				return "", false
			}
		}
	}
	return normalizeResourcePath(rel), true
}

func (c *serverCore) applySingleYANGPatchEdit(
	working map[string]storedResource,
	changes map[string]yangPatchResourceChange,
	basePath string,
	ed yangPatchEdit,
) *Error {
	switch ed.Operation {
	case "create", "delete", "insert", "merge", "move", "replace", "remove":
	default:
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    ed.Target,
			ErrorMessage: "unsupported yang-patch operation " + ed.Operation,
		}
	}

	relTarget, targetOK := validateYANGTargetPath(ed.Target, true)
	if !targetOK {
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    ed.Target,
			ErrorMessage: "invalid yang-patch target path",
		}
	}

	if (ed.Where != "" || ed.Point != "") && ed.Operation != "insert" && ed.Operation != "move" {
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    ed.Target,
			ErrorMessage: fmt.Sprintf("operation %q does not accept where or point", ed.Operation),
		}
	}

	switch ed.Operation {
	case "create", "merge", "replace", "insert":
		if !ed.HasValue {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "missing-element",
				ErrorPath:    ed.Target,
				ErrorMessage: fmt.Sprintf("operation %q requires value", ed.Operation),
			}
		}
	case "delete", "remove", "move":
		if ed.HasValue {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "invalid-value",
				ErrorPath:    ed.Target,
				ErrorMessage: fmt.Sprintf("operation %q must not include value", ed.Operation),
			}
		}
	}

	fullTarget := basePath
	if relTarget != "" {
		if basePath == "" {
			fullTarget = relTarget
		} else {
			fullTarget = normalizeResourcePath(basePath + "/" + relTarget)
		}
	}

	// Case 1: basePath itself is a stored resource, and relTarget navigates within it.
	if basePath != "" {
		if baseRes, ok := working[basePath]; ok {
			if relTarget == "" {
				return applyWholeResourceEdit(working, changes, basePath, ed, true, baseRes)
			}
			return c.applyIntraJSONEdit(working, changes, basePath, baseRes, relTarget, basePath, ed)
		}
	}

	// Case 2: root blob "" exists and basePath == "".
	if basePath == "" {
		if rootRes, ok := working[""]; ok {
			if relTarget == "" {
				return applyWholeResourceEdit(working, changes, "", ed, true, rootRes)
			}
			return c.applyIntraJSONEdit(working, changes, "", rootRes, relTarget, "", ed)
		}
	}

	// Case 3: Multi-resource datastore transaction mode.
	if fullTarget == "" {
		return &Error{
			ErrorType:    "application",
			ErrorTag:     "invalid-value",
			ErrorPath:    ed.Target,
			ErrorMessage: "cannot apply datastore-level operation without target path",
		}
	}
	resKey, subPath, found := findLongestContainingResource(working, fullTarget)
	if found && subPath == "" {
		return applyWholeResourceEdit(working, changes, resKey, ed, true, working[resKey])
	}
	if found && subPath != "" {
		// A relative point has the same depth as the edit target. When
		// the request addresses a descendant of the stored document,
		// include that offset for both paths. Leave full points intact.
		if relTarget != "" && strings.HasPrefix(ed.Point, "/") && strings.Count(ed.Point, "/") == strings.Count(ed.Target, "/") {
			var offset string
			if resKey == "" {
				offset = basePath
			} else if rest, ok := strings.CutPrefix(basePath, resKey+"/"); ok {
				offset = rest
			}
			if offset != "" {
				ed.Point = "/" + offset + ed.Point
			}
		}
		return c.applyIntraJSONEdit(working, changes, resKey, working[resKey], subPath, resKey, ed)
	}
	// Target does not match any existing stored resource or prefix container.
	return applyWholeResourceEdit(working, changes, fullTarget, ed, false, storedResource{})
}

func splitResourceLeafNode(key string) (nodeName string, hasKey bool) {
	lastSeg := key
	if idx := strings.LastIndexByte(key, '/'); idx >= 0 {
		lastSeg = key[idx+1:]
	}
	nodeName, _, hasKey = strings.Cut(lastSeg, "=")
	if unesc, err := url.PathUnescape(nodeName); err == nil && unesc != "" {
		nodeName = unesc
	}
	return nodeName, hasKey
}

type jsonResourceKind uint8

const (
	jsonResourceUnwrapped jsonResourceKind = iota
	jsonResourceContainer
	jsonResourceListEntry
	jsonResourceCollection
	jsonResourceLeaf
)

type jsonResource struct {
	kind  jsonResourceKind
	key   string
	value any
}

func classifyJSONResource(top map[string]any, path string) jsonResource {
	nodeName, keyed := splitResourceLeafNode(path)
	if nodeName == "" || len(top) != 1 {
		return jsonResource{kind: jsonResourceUnwrapped, value: top}
	}
	name, val, found := lookupObjectKey(top, qualifiedName(path, nodeName))
	if !found {
		return jsonResource{kind: jsonResourceUnwrapped, value: top}
	}
	switch v := val.(type) {
	case map[string]any:
		return jsonResource{kind: jsonResourceContainer, key: name, value: v}
	case []any:
		if keyed && len(v) == 1 {
			return jsonResource{kind: jsonResourceListEntry, key: name, value: v[0]}
		}
		if !keyed && len(v) == 1 && v[0] == nil {
			return jsonResource{kind: jsonResourceLeaf, key: name, value: v}
		}
		return jsonResource{kind: jsonResourceCollection, key: name, value: v}
	default:
		return jsonResource{kind: jsonResourceLeaf, key: name, value: v}
	}
}

func detectJSONResourceWrapper(raw []byte, key string) (wrapperKey string, inner any, isListArray bool, wrapped bool) {
	top, ok := unmarshalJSONObjectPreserveNumbers(raw)
	if !ok {
		return "", nil, false, false
	}
	res := classifyJSONResource(top, key)
	if res.kind == jsonResourceContainer || res.kind == jsonResourceListEntry {
		if _, isMap := res.value.(map[string]any); isMap {
			return res.key, res.value, res.kind == jsonResourceListEntry, true
		}
	}
	return "", nil, false, false
}

func applyWholeResourceEdit(
	working map[string]storedResource,
	changes map[string]yangPatchResourceChange,
	key string,
	ed yangPatchEdit,
	exists bool,
	cur storedResource,
) *Error {
	errPath := "/" + key
	switch ed.Operation {
	case "create":
		if exists {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-exists",
				ErrorPath:    errPath,
				ErrorMessage: "target resource already exists",
			}
		}
		data, fmtType, ok := encodeEditWholeValue(key, ed, "")
		if !ok {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "malformed-message",
				ErrorPath:    errPath,
				ErrorMessage: "invalid resource value",
			}
		}
		working[key] = storedResource{data: data, format: fmtType}
		changes[key] = yangPatchResourceChange{data: data, format: fmtType}
		return nil

	case "replace":
		preserveWrap := ""
		preserveList := false
		if exists && cur.format == formatJSON && len(ed.RawXML) == 0 {
			if wk, _, isList, wrapped := detectJSONResourceWrapper(cur.data, key); wrapped {
				preserveWrap = wk
				preserveList = isList
			}
		}
		data, fmtType, ok := encodeEditWholeValueWithShape(key, ed, preserveWrap, preserveList)
		if !ok {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "malformed-message",
				ErrorPath:    errPath,
				ErrorMessage: "invalid resource value",
			}
		}
		working[key] = storedResource{data: data, format: fmtType, class: cur.class}
		changes[key] = yangPatchResourceChange{data: data, format: fmtType, class: cur.class}
		return nil

	case "merge":
		if !exists {
			data, fmtType, ok := encodeEditWholeValue(key, ed, "")
			if !ok {
				return &Error{
					ErrorType:    "protocol",
					ErrorTag:     "malformed-message",
					ErrorPath:    errPath,
					ErrorMessage: "invalid resource value",
				}
			}
			working[key] = storedResource{data: data, format: fmtType}
			changes[key] = yangPatchResourceChange{data: data, format: fmtType}
			return nil
		}

		// Merging into an existing JSON resource always merges into JSON (even if
		// the YANG Patch request itself used application/yang-patch+xml) and
		// preserves any RFC 7951 top-level container/list wrapper on cur.data.
		if cur.format == formatJSON {
			merged, ok := mergeWholeJSONResource(cur.data, key, ed.Value)
			if !ok {
				return &Error{
					ErrorType:    "protocol",
					ErrorTag:     "malformed-message",
					ErrorPath:    errPath,
					ErrorMessage: "merge requires JSON objects",
				}
			}
			working[key] = storedResource{data: merged, format: formatJSON, class: cur.class}
			changes[key] = yangPatchResourceChange{data: merged, format: formatJSON, class: cur.class}
			return nil
		}

		// Existing resource is XML.
		if !ed.FromXML {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "operation-not-supported",
				ErrorPath:    errPath,
				ErrorMessage: "cannot merge JSON patch value into an XML stored resource",
			}
		}
		if len(ed.RawXML) == 0 {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "malformed-message",
				ErrorPath:    errPath,
				ErrorMessage: "XML resource merge requires a single root element",
			}
		}
		mergedXML, ok := yangPatchMode.mergeXMLResourceBytes(cur.data, ed.RawXML)
		if !ok {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "malformed-message",
				ErrorPath:    errPath,
				ErrorMessage: "XML patch root does not match target resource",
			}
		}
		working[key] = storedResource{data: mergedXML, format: formatXML, class: cur.class}
		changes[key] = yangPatchResourceChange{data: mergedXML, format: formatXML, class: cur.class}
		return nil

	case "delete":
		if !exists {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    errPath,
				ErrorMessage: "target resource does not exist",
			}
		}
		delete(working, key)
		changes[key] = yangPatchResourceChange{deleted: true}
		return nil

	case "remove":
		if exists {
			delete(working, key)
			changes[key] = yangPatchResourceChange{deleted: true}
		}
		return nil

	default:
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "operation-not-supported",
			ErrorPath:    errPath,
			ErrorMessage: fmt.Sprintf("operation %q requires an inner list target", ed.Operation),
		}
	}
}

func encodeEditWholeValue(key string, ed yangPatchEdit, preserveWrapper string) ([]byte, wireFormat, bool) {
	return encodeEditWholeValueWithShape(key, ed, preserveWrapper, false)
}

func encodeEditWholeValueWithShape(key string, ed yangPatchEdit, preserveWrapper string, preserveList bool) ([]byte, wireFormat, bool) {
	if len(ed.RawXML) > 0 {
		return bytes.Clone(ed.RawXML), formatXML, true
	}
	nodeName, hasKey := splitResourceLeafNode(key)
	val := unwrapYANGPatchValue(ed.Value, nodeName, hasKey)
	if preserveWrapper != "" {
		if preserveList {
			val = map[string]any{preserveWrapper: []any{val}}
		} else {
			val = map[string]any{preserveWrapper: val}
		}
	}
	b, err := json.Marshal(val)
	if err != nil {
		return nil, formatJSON, false
	}
	return b, formatJSON, true
}

func mergeWholeJSONResource(curRaw []byte, key string, editVal any) ([]byte, bool) {
	nodeName, hasKey := splitResourceLeafNode(key)
	patchInner := unwrapYANGPatchValue(editVal, nodeName, hasKey)
	patchMap, ok := patchInner.(map[string]any)
	if !ok || patchMap == nil {
		return nil, false
	}

	if wrapKey, curInner, isList, wrapped := detectJSONResourceWrapper(curRaw, key); wrapped {
		curInnerMap, ok := curInner.(map[string]any)
		if !ok {
			return nil, false
		}
		mergedInner := yangPatchMode.deepMergeJSONValues(curInnerMap, patchMap)
		var outVal any
		if isList {
			outVal = map[string]any{wrapKey: []any{mergedInner}}
		} else {
			outVal = map[string]any{wrapKey: mergedInner}
		}
		b, err := json.Marshal(outVal)
		return b, err == nil
	}

	curMap, ok := unmarshalJSONObjectPreserveNumbers(curRaw)
	if !ok {
		return nil, false
	}
	merged := yangPatchMode.deepMergeJSONValues(curMap, patchMap)
	b, err := json.Marshal(merged)
	return b, err == nil
}

// Plain PATCH matches exact JSON keys and XML qualified names. YANG Patch
// edits retain local-name matching for values inside the edit envelope.
type patchMode uint8

const (
	plainPatchMode patchMode = iota
	yangPatchMode
)

func (mode patchMode) mergeXMLResourceBytes(baseRaw, patchRaw []byte) ([]byte, bool) {
	baseRoot, ok1 := parseXMLTree(baseRaw)
	patchRoot, ok2 := parseXMLTree(patchRaw)
	if !ok1 || !ok2 {
		return nil, false
	}
	if baseRoot.start.Name.Local != patchRoot.start.Name.Local ||
		(mode == plainPatchMode && baseRoot.start.Name.Space != patchRoot.start.Name.Space) {
		return nil, false
	}
	mode.mergeXMLTreeNodes(baseRoot, patchRoot)
	return encodeXMLTree(baseRoot), true
}

func xmlNamespaceCompatible(a, b string) bool {
	return a == "" || b == "" || a == b
}

func (mode patchMode) mergeXMLTreeNodes(dst, src *xmlTreeNode) {
	if len(src.children) == 0 {
		// An empty container in a patch has no children to update.
		if len(dst.children) > 0 && strings.TrimSpace(src.text) == "" {
			return
		}
		dst.children = nil
		dst.text = src.text
		return
	}
	dst.text = ""

	countKey := func(name xml.Name) xml.Name {
		if mode == yangPatchMode {
			name.Space = ""
		}
		return name
	}
	srcCounts := make(map[xml.Name]int, len(src.children))
	for _, sch := range src.children {
		srcCounts[countKey(sch.start.Name)]++
	}

	for _, sch := range src.children {
		matched := -1
		dstCount := 0
		for i, dch := range dst.children {
			d, s := dch.start.Name, sch.start.Name
			if d == s || (mode == yangPatchMode && d.Local == s.Local && xmlNamespaceCompatible(d.Space, s.Space)) {
				matched = i
				dstCount++
			}
		}
		if srcCounts[countKey(sch.start.Name)] == 1 && dstCount == 1 {
			mode.mergeXMLTreeNodes(dst.children[matched], sch)
			continue
		}
		// Multi-element list / leaf-list siblings: preserve existing siblings and
		// append distinct elements rather than overwriting the first sibling.
		if !slices.ContainsFunc(dst.children, func(child *xmlTreeNode) bool {
			return equalXMLValue(child, sch)
		}) {
			dst.children = append(dst.children, sch)
		}
	}
}

// Prefix declarations can move or change spelling when a subtree is
// reparented. Compare expanded element and attribute names instead.
func equalXMLValue(a, b *xmlTreeNode) bool {
	if a.start.Name != b.start.Name || len(a.children) != len(b.children) {
		return false
	}
	if len(a.children) == 0 && a.text != b.text {
		return false
	}
	attrs := func(n *xmlTreeNode) map[xml.Name]string {
		values := make(map[xml.Name]string)
		for _, attr := range n.start.Attr {
			if attr.Name.Space != "xmlns" && attr.Name != (xml.Name{Local: "xmlns"}) {
				values[attr.Name] = attr.Value
			}
		}
		return values
	}
	return maps.Equal(attrs(a), attrs(b)) && slices.EqualFunc(a.children, b.children, equalXMLValue)
}

func (mode patchMode) deepMergeJSONValues(dst, src any) any {
	dstMap, dstOK := dst.(map[string]any)
	srcMap, srcOK := src.(map[string]any)
	if !dstOK || !srcOK {
		return src
	}
	out := make(map[string]any, len(dstMap)+len(srcMap))
	maps.Copy(out, dstMap)
	for k, sv := range srcMap {
		dv, found := out[k]
		if !found && mode == yangPatchMode {
			if key, value, ok := lookupObjectKey(out, k); ok {
				k, dv = key, value
			}
		}
		out[k] = mode.deepMergeJSONValues(dv, sv)
	}
	return out
}

type pathStep struct {
	raw    string
	name   string
	keyVal string // Canonically escaped, with literal commas separating key components.
	hasKey bool
}

func parseTargetSteps(subPath string) ([]pathStep, bool) {
	trimmed := strings.Trim(subPath, "/")
	if trimmed == "" {
		return nil, false
	}
	parts := strings.Split(trimmed, "/")
	steps := make([]pathStep, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, false
		}
		name, keyVal, hasKey := strings.Cut(p, "=")
		unescName, err := url.PathUnescape(name)
		if err != nil || unescName == "" || unescName == "." || unescName == ".." || strings.ContainsRune(unescName, '/') {
			return nil, false
		}
		name = unescName
		if hasKey && keyVal == "" {
			return nil, false
		}
		steps = append(steps, pathStep{
			raw:    p,
			name:   name,
			keyVal: keyVal,
			hasKey: hasKey,
		})
	}
	return steps, len(steps) > 0
}

func pathStepMatches(a, b pathStep) bool {
	return fieldKeyMatches(a.name, b.name) && a.hasKey == b.hasKey && a.keyVal == b.keyVal
}

func pathStepsSliceMatches(a, b []pathStep) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !pathStepMatches(a[i], b[i]) {
			return false
		}
	}
	return true
}

func (c *serverCore) applyIntraJSONEdit(
	working map[string]storedResource,
	changes map[string]yangPatchResourceChange,
	resKey string,
	res storedResource,
	subPath string,
	resPrefix string,
	ed yangPatchEdit,
) *Error {
	errPath := ed.Target
	if res.format == formatXML {
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "operation-not-supported",
			ErrorPath:    errPath,
			ErrorMessage: "sub-resource YANG Patch requires a JSON target resource",
		}
	}

	doc, ok := unmarshalJSONObjectPreserveNumbers(res.data)
	if !ok {
		return &Error{
			ErrorType:    "application",
			ErrorTag:     "operation-failed",
			ErrorPath:    errPath,
			ErrorMessage: "stored resource is not a JSON object",
		}
	}

	steps, ok := parseTargetSteps(subPath)
	if !ok {
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    errPath,
			ErrorMessage: "invalid target path",
		}
	}

	parentObj := doc
	if len(doc) == 1 && resKey != "" {
		resNode, _ := splitResourceLeafNode(resKey)
		for k, v := range doc {
			if !fieldKeyMatches(k, resNode) || fieldKeyMatches(k, steps[0].name) {
				continue
			}
			switch inner := v.(type) {
			case map[string]any:
				parentObj = inner
			case []any:
				if len(inner) == 1 {
					if elemMap, isMap := inner[0].(map[string]any); isMap {
						parentObj = elemMap
					}
				}
			}
		}
	}

	parentPath := resPrefix
	for i := 0; i < len(steps)-1; i++ {
		st := steps[i]
		_, child, exists := lookupObjectKey(parentObj, st.name)
		if !exists {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    errPath,
				ErrorMessage: "missing parent node " + st.raw,
			}
		}
		if st.hasKey {
			arr, isArr := child.([]any)
			if !isArr {
				return &Error{
					ErrorType:    "application",
					ErrorTag:     "invalid-value",
					ErrorPath:    errPath,
					ErrorMessage: st.name + " is not a list",
				}
			}
			idx := c.findListEntryIndex(arr, qualifiedName(parentPath, st.name), st.keyVal)
			if idx < 0 {
				return &Error{
					ErrorType:    "application",
					ErrorTag:     "data-missing",
					ErrorPath:    errPath,
					ErrorMessage: "missing list entry " + st.raw,
				}
			}
			elemMap, isMap := arr[idx].(map[string]any)
			if !isMap {
				return &Error{
					ErrorType:    "application",
					ErrorTag:     "invalid-value",
					ErrorPath:    errPath,
					ErrorMessage: "list entry is not an object",
				}
			}
			parentObj = elemMap
		} else {
			childMap, isMap := child.(map[string]any)
			if !isMap {
				return &Error{
					ErrorType:    "application",
					ErrorTag:     "invalid-value",
					ErrorPath:    errPath,
					ErrorMessage: st.name + " is not a container",
				}
			}
			parentObj = childMap
		}
		parentPath += "/" + st.raw
	}

	last := steps[len(steps)-1]
	if last.hasKey {
		if err := c.applyListEntryEdit(parentObj, last, resPrefix, subPath, ed); err != nil {
			return err
		}
	} else {
		if ed.Operation == "insert" || ed.Operation == "move" {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "invalid-value",
				ErrorPath:    errPath,
				ErrorMessage: ed.Operation + " requires a keyed list or leaf-list entry target",
			}
		}
		if err := applyObjectMemberEdit(parentObj, last.name, ed); err != nil {
			return err
		}
	}

	encoded, err := json.Marshal(doc)
	if err != nil {
		return &Error{
			ErrorType:    "application",
			ErrorTag:     "operation-failed",
			ErrorPath:    errPath,
			ErrorMessage: "failed to encode patched JSON document",
		}
	}
	working[resKey] = storedResource{data: encoded, format: formatJSON, class: res.class}
	changes[resKey] = yangPatchResourceChange{data: encoded, format: formatJSON, class: res.class}
	return nil
}

func applyObjectMemberEdit(parent map[string]any, memberName string, ed yangPatchEdit) *Error {
	actualKey, existingVal, exists := lookupObjectKey(parent, memberName)
	if !exists {
		actualKey = memberName
	}
	val := unwrapYANGPatchValue(ed.Value, memberName, false)

	switch ed.Operation {
	case "create":
		if exists {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-exists",
				ErrorPath:    ed.Target,
				ErrorMessage: "target node already exists",
			}
		}
		parent[actualKey] = val
		return nil

	case "replace":
		parent[actualKey] = val
		return nil

	case "merge":
		if exists {
			parent[actualKey] = yangPatchMode.deepMergeJSONValues(existingVal, val)
		} else {
			parent[actualKey] = val
		}
		return nil

	case "delete":
		if !exists {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    ed.Target,
				ErrorMessage: "target node does not exist",
			}
		}
		delete(parent, actualKey)
		return nil

	case "remove":
		if exists {
			delete(parent, actualKey)
		}
		return nil

	default:
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    ed.Target,
			ErrorMessage: "unsupported operation on container/leaf node",
		}
	}
}

func (c *serverCore) applyListEntryEdit(
	parent map[string]any,
	last pathStep,
	resPrefix string,
	subPath string,
	ed yangPatchEdit,
) *Error {
	actualKey, rawList, listExists := lookupObjectKey(parent, last.name)
	if !listExists {
		actualKey = last.name
	}
	var arr []any
	if listExists {
		var ok bool
		arr, ok = rawList.([]any)
		if !ok {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "invalid-value",
				ErrorPath:    ed.Target,
				ErrorMessage: last.name + " is not a JSON array",
			}
		}
	}
	listName := qualifiedName(resPrefix+"/"+subPath, last.name)
	idx := c.findListEntryIndex(arr, listName, last.keyVal)
	val := unwrapYANGPatchValue(ed.Value, last.name, true)

	switch ed.Operation {
	case "create":
		if idx >= 0 {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-exists",
				ErrorPath:    ed.Target,
				ErrorMessage: "list entry already exists",
			}
		}
		parent[actualKey] = append(arr, val)
		return nil

	case "replace":
		if idx >= 0 {
			arr[idx] = val
			parent[actualKey] = arr
		} else {
			parent[actualKey] = append(arr, val)
		}
		return nil

	case "merge":
		if idx >= 0 {
			arr[idx] = yangPatchMode.deepMergeJSONValues(arr[idx], val)
			parent[actualKey] = arr
		} else {
			parent[actualKey] = append(arr, val)
		}
		return nil

	case "delete":
		if idx < 0 {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    ed.Target,
				ErrorMessage: "list entry does not exist",
			}
		}
		parent[actualKey] = slices.Delete(arr, idx, idx+1)
		return nil

	case "remove":
		if idx >= 0 {
			parent[actualKey] = slices.Delete(arr, idx, idx+1)
		}
		return nil

	case "insert":
		if idx >= 0 {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-exists",
				ErrorPath:    ed.Target,
				ErrorMessage: "list entry already exists",
			}
		}
		where := ed.Where
		if where == "" {
			where = "last"
		}
		insIdx, err := c.resolveListPosition(arr, listName, resPrefix, subPath, where, ed.Point, ed.Target)
		if err != nil {
			return err
		}
		parent[actualKey] = slices.Insert(arr, insIdx, val)
		return nil

	case "move":
		if idx < 0 {
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    ed.Target,
				ErrorMessage: "list entry to move does not exist",
			}
		}
		// Per RFC 8072 §3, leaf where defaults to "last" for both insert and move.
		where := ed.Where
		if where == "" {
			where = "last"
		}
		entry := arr[idx]
		without := slices.Delete(slices.Clone(arr), idx, idx+1)
		if where == "before" || where == "after" {
			if ptKey, ok := extractPointKey(listName, resPrefix, subPath, ed.Point); ok && ptKey == last.keyVal {
				return &Error{
					ErrorType:    "protocol",
					ErrorTag:     "invalid-value",
					ErrorPath:    ed.Target,
					ErrorMessage: "move point cannot reference target itself",
				}
			}
		}
		insIdx, err := c.resolveListPosition(without, listName, resPrefix, subPath, where, ed.Point, ed.Target)
		if err != nil {
			return err
		}
		parent[actualKey] = slices.Insert(without, insIdx, entry)
		return nil
	}

	return &Error{
		ErrorType:    "protocol",
		ErrorTag:     "invalid-value",
		ErrorPath:    ed.Target,
		ErrorMessage: "unsupported list operation",
	}
}

func (c *serverCore) resolveListPosition(
	arr []any,
	listName string,
	resPrefix string,
	subPath string,
	where string,
	point string,
	errTarget string,
) (int, *Error) {
	switch where {
	case "first":
		if point != "" {
			return 0, &Error{
				ErrorType:    "protocol",
				ErrorTag:     "invalid-value",
				ErrorPath:    errTarget,
				ErrorMessage: "point must not be set when where is first",
			}
		}
		return 0, nil
	case "last":
		if point != "" {
			return 0, &Error{
				ErrorType:    "protocol",
				ErrorTag:     "invalid-value",
				ErrorPath:    errTarget,
				ErrorMessage: "point must not be set when where is last",
			}
		}
		return len(arr), nil
	case "before", "after":
		if point == "" {
			return 0, &Error{
				ErrorType:    "protocol",
				ErrorTag:     "missing-element",
				ErrorPath:    errTarget,
				ErrorMessage: "point is required when where is " + where,
			}
		}
		ptKey, ok := extractPointKey(listName, resPrefix, subPath, point)
		if !ok {
			return 0, &Error{
				ErrorType:    "protocol",
				ErrorTag:     "invalid-value",
				ErrorPath:    errTarget,
				ErrorMessage: "invalid point path " + point,
			}
		}
		ptIdx := c.findListEntryIndex(arr, listName, ptKey)
		if ptIdx < 0 {
			return 0, &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    errTarget,
				ErrorMessage: "point list entry not found: " + point,
			}
		}
		if where == "after" {
			return ptIdx + 1, nil
		}
		return ptIdx, nil
	default:
		return 0, &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    errTarget,
			ErrorMessage: "invalid where value " + where,
		}
	}
}

func extractPointKey(listName, resPrefix, targetSubPath, point string) (string, bool) {
	ptRel, ok := validateYANGTargetPath(point, false)
	if !ok {
		return "", false
	}
	targetSteps, okT := parseTargetSteps(targetSubPath)
	ptSteps, okP := parseTargetSteps(ptRel)
	if !okT || !okP {
		return "", false
	}
	if resPrefix != "" {
		if prefixSteps, okPref := parseTargetSteps(resPrefix); okPref {
			if len(ptSteps) == len(prefixSteps)+len(targetSteps) &&
				pathStepsSliceMatches(ptSteps[:len(prefixSteps)], prefixSteps) {
				ptSteps = ptSteps[len(prefixSteps):]
			}
		}
	}
	if len(ptSteps) != len(targetSteps) {
		return "", false
	}
	if !pathStepsSliceMatches(ptSteps[:len(ptSteps)-1], targetSteps[:len(targetSteps)-1]) {
		return "", false
	}
	ptLast := ptSteps[len(ptSteps)-1]
	if !ptLast.hasKey || !fieldKeyMatches(ptLast.name, listName) {
		return "", false
	}
	return ptLast.keyVal, true
}

func lookupObjectKey(obj map[string]any, want string) (string, any, bool) {
	if v, ok := obj[want]; ok {
		return want, v, true
	}
	for k, v := range obj {
		if fieldKeyMatches(k, want) {
			return k, v, true
		}
	}
	return "", nil, false
}

var preferredYANGListKeys = []string{"name", "id", "index", "key", "ip", "prefix"}

func hasAnyPreferredListKey(item map[string]any) bool {
	for _, pk := range preferredYANGListKeys {
		if _, _, ok := lookupObjectKey(item, pk); ok {
			return true
		}
	}
	return false
}

// Compare configured keys before unescaping so an encoded comma in a
// key leaf cannot collide with the separator between two key leaves.
func (c *serverCore) findListEntryIndex(arr []any, name, encodedKey string) int {
	if _, configured := c.configuredListKeys(name); configured {
		return slices.IndexFunc(arr, func(item any) bool {
			suffix, ok := c.keySuffix(name, item)
			return ok && suffix == "="+encodedKey
		})
	}
	keyVal, _ := url.PathUnescape(encodedKey)
	return inferListEntryIndex(arr, keyVal)
}

// inferListEntryIndex locates keyVal in arr using a two-pass search so non-key
// scalar attributes on earlier objects (such as "mtu" or "backup": "eth1" on
// an object keyed by "name": "eth0") never shadow later list entries.
func inferListEntryIndex(arr []any, keyVal string) int {
	// Pass 1: check preferred YANG key names across all object entries and
	// exact values on scalar leaf-list entries.
	for i, elem := range arr {
		switch item := elem.(type) {
		case map[string]any:
			for _, pk := range preferredYANGListKeys {
				if _, v, ok := lookupObjectKey(item, pk); ok && stringifyJSONScalar(v) == keyVal {
					return i
				}
			}
		default:
			if stringifyJSONScalar(item) == keyVal {
				return i
			}
		}
	}

	// Pass 2: only for custom-keyed objects that possess none of the preferred
	// key names, check scalar attributes in deterministic sorted-key order.
	for i, elem := range arr {
		item, ok := elem.(map[string]any)
		if !ok || hasAnyPreferredListKey(item) {
			continue
		}
		keys := make([]string, 0, len(item))
		for k := range item {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if s := stringifyJSONScalar(item[k]); s != "" && s == keyVal {
				return i
			}
		}
	}
	return -1
}

func unwrapYANGPatchValue(v any, targetName string, isListEntry bool) any {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 || targetName == "" {
		return v
	}
	for k, inner := range m {
		if fieldKeyMatches(k, targetName) {
			if isListEntry {
				if arr, isArr := inner.([]any); isArr && len(arr) == 1 {
					return arr[0]
				}
			}
			return inner
		}
	}
	return v
}
