package restconftest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"reflect"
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

	relPath, targetOK := parseYANGPatchPath(ed.Target, true)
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

	base := parseResourcePath(basePath)
	fullPath := base.join(relPath)
	fullTarget := fullPath.canonical()

	// Case 1: basePath itself is a stored resource, and relPath navigates within it.
	if basePath != "" {
		if baseRes, ok := working[basePath]; ok {
			if len(relPath) == 0 {
				return c.applyWholeResourceEdit(working, changes, basePath, ed, true, baseRes)
			}
			return c.applyIntraJSONEdit(working, changes, basePath, baseRes, fullPath[len(base):], base, ed)
		}
	}

	// Case 2: root blob "" exists and basePath == "".
	if basePath == "" {
		if rootRes, ok := working[""]; ok {
			if len(relPath) == 0 {
				return c.applyWholeResourceEdit(working, changes, "", ed, true, rootRes)
			}
			return c.applyIntraJSONEdit(working, changes, "", rootRes, relPath, nil, ed)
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
	resKey, subStr, found := findLongestContainingResource(working, fullTarget)
	if found && subStr == "" {
		return c.applyWholeResourceEdit(working, changes, resKey, ed, true, working[resKey])
	}
	if found && subStr != "" {
		ownerPath := parseResourcePath(resKey)
		subPath := fullPath[len(ownerPath):]
		// A relative point has the same depth as the edit target. When
		// the request addresses a descendant of the stored document,
		// include that offset for both paths. Leave full points intact.
		if len(relPath) > 0 && ed.Point != "" {
			if ptPath, ok := parseYANGPatchPath(ed.Point, false); ok && len(ptPath) == len(relPath) && len(base) > len(ownerPath) {
				ed.Point = "/" + base[len(ownerPath):].join(ptPath).canonical()
			}
		}
		return c.applyIntraJSONEdit(working, changes, resKey, working[resKey], subPath, ownerPath, ed)
	}
	// Target does not match any existing stored resource or prefix container.
	return c.applyWholeResourceEdit(working, changes, fullTarget, ed, false, storedResource{})
}

// namesOtherNode reports whether the edit value is wrapped in a node name that
// is not the name of target.
func (ed yangPatchEdit) namesOtherNode(target pathSegment) bool {
	if root, ok := parseXMLTree(ed.RawXML); ok {
		return root.start.Name.Local != target.name
	}
	return namesSibling(ed.Value, target)
}

func valueMismatchError(target string) *Error {
	return &Error{
		ErrorType:    "protocol",
		ErrorTag:     "invalid-value",
		ErrorPath:    target,
		ErrorMessage: "value name or list keys do not match the target",
	}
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
	parent, leaf := parseResourcePath(path).parent()
	if leaf.name == "" || len(top) != 1 {
		return jsonResource{kind: jsonResourceUnwrapped, value: top}
	}
	name, val, found := lookupJSONMember(top, leaf, parent.effectiveModule())
	if !found {
		return jsonResource{kind: jsonResourceUnwrapped, value: top}
	}
	switch v := val.(type) {
	case map[string]any:
		return jsonResource{kind: jsonResourceContainer, key: name, value: v}
	case []any:
		if leaf.keyed && len(v) == 1 {
			return jsonResource{kind: jsonResourceListEntry, key: name, value: v[0]}
		}
		if !leaf.keyed && len(v) == 1 && v[0] == nil {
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
	if res.kind == jsonResourceUnwrapped {
		return "", nil, false, false
	}
	return res.key, res.value, res.kind == jsonResourceListEntry, true
}

func (c *serverCore) applyWholeResourceEdit(
	working map[string]storedResource,
	changes map[string]yangPatchResourceChange,
	key string,
	ed yangPatchEdit,
	exists bool,
	cur storedResource,
) *Error {
	errPath := "/" + key
	store := func(data []byte, format wireFormat) *Error {
		var old *storedResource
		if exists {
			old = &cur
		}
		if c.rejectsPayload(key, data, format, old) {
			return valueMismatchError(errPath)
		}
		working[key] = storedResource{data: data, format: format, class: cur.class}
		changes[key] = yangPatchResourceChange{data: data, format: format, class: cur.class}
		return nil
	}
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
		return store(data, fmtType)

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
		return store(data, fmtType)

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
			return store(data, fmtType)
		}

		// Merging into an existing JSON resource always merges into JSON (even if
		// the YANG Patch request itself used application/yang-patch+xml) and
		// preserves any RFC 7951 top-level container/list wrapper on cur.data.
		if cur.format == formatJSON {
			if leaf, ok := parseResourcePath(key).leaf(); ok && ed.namesOtherNode(leaf) && !c.contradictsPath(key, cur.data, cur.format) {
				return valueMismatchError(errPath)
			}
			merged, ok := c.mergeWholeJSONResource(cur.data, key, ed.Value)
			if !ok {
				return &Error{
					ErrorType:    "protocol",
					ErrorTag:     "malformed-message",
					ErrorPath:    errPath,
					ErrorMessage: "merge requires JSON objects",
				}
			}
			return store(merged, formatJSON)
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
		mergedXML, ok := yangPatchMode.mergeXMLResourceBytes(c, cur.data, ed.RawXML)
		if !ok {
			return &Error{
				ErrorType:    "protocol",
				ErrorTag:     "malformed-message",
				ErrorPath:    errPath,
				ErrorMessage: "XML patch root does not match target resource",
			}
		}
		return store(mergedXML, formatXML)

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
	leaf, _ := parseResourcePath(key).leaf()
	var val any
	if preserveWrapper == "" {
		if m, ok := ed.Value.(map[string]any); ok {
			if res := classifyJSONResource(m, key); res.kind != jsonResourceUnwrapped {
				val = m
			}
		}
	}
	if val == nil {
		val = unwrapYANGPatchValue(ed.Value, leaf.qualifiedName(), leaf.keyed)
		if preserveWrapper != "" {
			if preserveList {
				val = map[string]any{preserveWrapper: []any{val}}
			} else {
				val = map[string]any{preserveWrapper: val}
			}
		}
	}
	b, err := json.Marshal(val)
	if err != nil {
		return nil, formatJSON, false
	}
	return b, formatJSON, true
}

func (c *serverCore) mergeWholeJSONResource(curRaw []byte, key string, editVal any) ([]byte, bool) {
	leaf, _ := parseResourcePath(key).leaf()
	patchInner := unwrapYANGPatchValue(editVal, leaf.qualifiedName(), leaf.keyed)
	patchMap, ok := patchInner.(map[string]any)
	if !ok || patchMap == nil {
		return nil, false
	}

	if wrapKey, curInner, isList, wrapped := detectJSONResourceWrapper(curRaw, key); wrapped {
		curInnerMap, ok := curInner.(map[string]any)
		if !ok {
			return nil, false
		}
		mergedInner := yangPatchMode.deepMergeJSONValues(c, leaf.qualifiedName(), curInnerMap, patchMap)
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
	merged := yangPatchMode.deepMergeJSONValues(c, leaf.qualifiedName(), curMap, patchMap)
	b, err := json.Marshal(merged)
	return b, err == nil
}

// Plain PATCH matches exact JSON keys and XML qualified names, and replaces
// JSON arrays. YANG Patch edits retain local-name matching for values inside
// the edit envelope, and merge list entries by key.
type patchMode uint8

const (
	plainPatchMode patchMode = iota
	yangPatchMode
)

func (mode patchMode) mergeXMLResourceBytes(c *serverCore, baseRaw, patchRaw []byte) ([]byte, bool) {
	baseRoot, ok1 := parseXMLTree(baseRaw)
	patchRoot, ok2 := parseXMLTree(patchRaw)
	if !ok1 || !ok2 {
		return nil, false
	}
	if baseRoot.start.Name.Local != patchRoot.start.Name.Local ||
		(mode == plainPatchMode && baseRoot.start.Name.Space != patchRoot.start.Name.Space) {
		return nil, false
	}
	mode.mergeXMLTreeNodes(c, xmlNodeName(baseRoot), baseRoot, patchRoot)
	return encodeXMLTree(baseRoot), true
}

func xmlNamespaceCompatible(a, b string) bool {
	return a == "" || b == "" || a == b
}

func (mode patchMode) mergeXMLTreeNodes(c *serverCore, name string, dst, src *xmlTreeNode) {
	if len(src.children) == 0 {
		// An empty container in a patch has no children to update.
		if len(dst.children) > 0 && strings.TrimSpace(src.text) == "" {
			return
		}
		dst.children = nil
		dst.text, dst.textPrefixes = src.text, src.textPrefixes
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
		childName := qualifiedChildName(name, xmlNodeName(sch))
		var keys, want []string
		if mode == yangPatchMode {
			keys = c.listKeyNames(childName, sch)
			want, _ = listKeyValues(childName, sch, keys)
		}
		matched, sameEntry := -1, -1
		dstCount := 0
		for i, dch := range dst.children {
			d, s := dch.start.Name, sch.start.Name
			if d == s || (mode == yangPatchMode && d.Local == s.Local && xmlNamespaceCompatible(d.Space, s.Space)) {
				matched = i
				dstCount++
				if got, ok := listKeyValues(childName, dch, keys); ok && len(want) > 0 && slices.Equal(got, want) {
					sameEntry = i
				}
			}
		}
		if sameEntry < 0 && srcCounts[countKey(sch.start.Name)] == 1 && dstCount == 1 {
			// A sole sibling is the same node unless its key says otherwise.
			if _, keyed := listKeyValues(childName, dst.children[matched], keys); len(want) == 0 || !keyed {
				sameEntry = matched
			}
		}
		if sameEntry >= 0 {
			mode.mergeXMLTreeNodes(c, childName, dst.children[sameEntry], sch)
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

func (mode patchMode) deepMergeJSONValues(c *serverCore, name string, dst, src any) any {
	if mode == yangPatchMode {
		if arr, ok := dst.([]any); ok && src != nil {
			return mode.mergeJSONEntries(c, name, arr, src)
		}
	}
	dstMap, dstOK := dst.(map[string]any)
	srcMap, srcOK := src.(map[string]any)
	if mode == yangPatchMode && dstOK && src == "" {
		// An empty XML container has no children to update.
		return dst
	}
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
		out[k] = mode.deepMergeJSONValues(c, qualifiedChildName(name, k), dv, sv)
	}
	return out
}

// mergeJSONEntries merges list or leaf-list entries into dst. Entries with the
// same key merge; others are appended (RFC 7950 §7.7.9 and §7.8.6).
func (mode patchMode) mergeJSONEntries(c *serverCore, name string, dst []any, src any) []any {
	if len(dst) == 1 && dst[0] == nil {
		return dst // [null] is a leaf of type empty, not a list.
	}
	entries, ok := src.([]any)
	if !ok {
		if src == "" && slices.ContainsFunc(dst, func(e any) bool { return listEntryFields(e) != nil }) {
			return dst // An empty XML list entry has nothing to merge.
		}
		// XML cannot tell a list with one entry from a container or leaf.
		entries = []any{src}
	}
	out := slices.Clone(dst)
	for _, entry := range entries {
		keys := c.listKeyNames(name, entry)
		want, keyed := listKeyValues(name, entry, keys)
		i := slices.IndexFunc(out, func(cur any) bool {
			if !keyed {
				return reflect.DeepEqual(cur, entry)
			}
			got, ok := listKeyValues(name, cur, keys)
			return ok && slices.Equal(got, want)
		})
		if i < 0 {
			out = append(out, entry)
		} else if _, isMap := entry.(map[string]any); isMap {
			out[i] = mode.deepMergeJSONValues(c, name, out[i], entry)
		}
	}
	return out
}

func (c *serverCore) applyIntraJSONEdit(
	working map[string]storedResource,
	changes map[string]yangPatchResourceChange,
	resKey string,
	res storedResource,
	steps resourcePath,
	ownerPath resourcePath,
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

	if len(steps) == 0 {
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    errPath,
			ErrorMessage: "invalid target path",
		}
	}

	parentObj := doc
	var ancestors []keyedAncestor
	stored := classifyJSONResource(doc, resKey)
	switch inner := stored.value.(type) {
	case map[string]any:
		parentObj = inner
	case []any:
		// A list fixture stored without its key: edit the sole entry, unless
		// the target names the list itself.
		if len(inner) == 1 && !fieldKeyMatches(stored.key, steps[0].qualifiedName()) {
			if entry, isMap := inner[0].(map[string]any); isMap {
				parentObj = entry
			}
		}
	}
	if resLeaf, hasLeaf := ownerPath.leaf(); hasLeaf && resLeaf.keyed {
		if origKeys, origOK := c.extractListKeys(resLeaf.qualifiedName(), parentObj); origOK && slices.Equal(origKeys, resLeaf.keys) {
			ancestors = append(ancestors, keyedAncestor{
				listName: resLeaf.qualifiedName(),
				entry:    parentObj,
				wantKeys: resLeaf.keys,
			})
		}
	}

	if ed.HasValue && ed.namesOtherNode(steps[len(steps)-1]) {
		return valueMismatchError(errPath)
	}

	parentMod := ownerPath.effectiveModule()
	for i := 0; i < len(steps)-1; i++ {
		st := steps[i]
		_, child, exists := lookupJSONMember(parentObj, st, parentMod)
		if !exists {
			if ed.Operation == "remove" {
				return nil
			}
			return &Error{
				ErrorType:    "application",
				ErrorTag:     "data-missing",
				ErrorPath:    errPath,
				ErrorMessage: "missing parent node " + st.canonical(parentMod),
			}
		}
		if st.keyed {
			arr, isArr := child.([]any)
			if !isArr {
				return &Error{
					ErrorType:    "application",
					ErrorTag:     "invalid-value",
					ErrorPath:    errPath,
					ErrorMessage: st.name + " is not a list",
				}
			}
			idx := c.matchListEntry(arr, st.qualifiedName(), st.keys, true)
			if idx < 0 {
				if ed.Operation == "remove" {
					return nil
				}
				return &Error{
					ErrorType:    "application",
					ErrorTag:     "data-missing",
					ErrorPath:    errPath,
					ErrorMessage: "missing list entry " + st.canonical(parentMod),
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
			if origKeys, origOK := c.extractListKeys(st.qualifiedName(), elemMap); origOK && slices.Equal(origKeys, st.keys) {
				ancestors = append(ancestors, keyedAncestor{
					listName: st.qualifiedName(),
					entry:    elemMap,
					wantKeys: st.keys,
				})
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
		if st.module != "" {
			parentMod = st.module
		}
	}

	last := steps[len(steps)-1]
	if last.keyed {
		if err := c.applyListEntryEdit(parentObj, last, parentMod, ownerPath, steps, ed); err != nil {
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
		if err := c.applyObjectMemberEdit(parentObj, last, parentMod, ed); err != nil {
			return err
		}
	}

	if !c.verifyAncestors(ancestors) {
		return &Error{
			ErrorType:    "protocol",
			ErrorTag:     "invalid-value",
			ErrorPath:    errPath,
			ErrorMessage: "cannot modify enclosing list key",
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

func (c *serverCore) applyObjectMemberEdit(parent map[string]any, member pathSegment, parentMod string, ed yangPatchEdit) *Error {
	actualKey, existingVal, exists := lookupJSONMember(parent, member, parentMod)
	if !exists {
		actualKey = member.wireName(parentMod)
	}
	val := unwrapYANGPatchValue(ed.Value, member.qualifiedName(), false)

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
			parent[actualKey] = yangPatchMode.deepMergeJSONValues(c, member.qualifiedName(), existingVal, val)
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
	last pathSegment,
	parentMod string,
	ownerPath resourcePath,
	targetSteps resourcePath,
	ed yangPatchEdit,
) *Error {
	actualKey, rawList, listExists := lookupJSONMember(parent, last, parentMod)
	if !listExists {
		actualKey = last.wireName(parentMod)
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
	listName := last.qualifiedName()
	idx := c.matchListEntry(arr, listName, last.keys, true)
	val := unwrapYANGPatchValue(ed.Value, listName, true)
	if ed.Operation == "merge" && idx >= 0 {
		val = yangPatchMode.deepMergeJSONValues(c, listName, arr[idx], val)
	}
	entryExists := idx >= 0 && (ed.Operation == "create" || ed.Operation == "insert")
	if ed.HasValue && !entryExists && !c.identifiesEntry(last, val) {
		return valueMismatchError(ed.Target)
	}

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
			arr[idx] = val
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
		deleteListEntry(parent, actualKey, arr, idx)
		return nil

	case "remove":
		if idx >= 0 {
			deleteListEntry(parent, actualKey, arr, idx)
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
		insIdx, err := c.resolveListPosition(arr, last, ownerPath, targetSteps, where, ed.Point, ed.Target)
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
			if ptKeys, ok := extractPointKeys(last, ownerPath, targetSteps, ed.Point); ok && slices.Equal(ptKeys, last.keys) {
				return &Error{
					ErrorType:    "protocol",
					ErrorTag:     "invalid-value",
					ErrorPath:    ed.Target,
					ErrorMessage: "move point cannot reference target itself",
				}
			}
		}
		insIdx, err := c.resolveListPosition(without, last, ownerPath, targetSteps, where, ed.Point, ed.Target)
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

// identifiesEntry reports whether the keys in seg can find entry in a list.
func (c *serverCore) identifiesEntry(seg pathSegment, entry any) bool {
	if c.matchListEntry([]any{entry}, seg.qualifiedName(), seg.keys, true) == 0 {
		return true
	}
	_, configured := c.configuredListKeys(seg.qualifiedName())
	fields := listEntryFields(entry)
	return !configured && fields != nil && hasLeafValues(fields, seg.keys)
}

func (c *serverCore) resolveListPosition(
	arr []any,
	listSeg pathSegment,
	ownerPath resourcePath,
	targetSteps resourcePath,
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
		ptKeys, ok := extractPointKeys(listSeg, ownerPath, targetSteps, point)
		if !ok {
			return 0, &Error{
				ErrorType:    "protocol",
				ErrorTag:     "invalid-value",
				ErrorPath:    errTarget,
				ErrorMessage: "invalid point path " + point,
			}
		}
		ptIdx := c.matchListEntry(arr, listSeg.qualifiedName(), ptKeys, true)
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

func extractPointKeys(listSeg pathSegment, ownerPath, targetSteps resourcePath, point string) ([]string, bool) {
	ptSteps, ok := parseYANGPatchPath(point, false)
	if !ok {
		return nil, false
	}
	if len(ownerPath) > 0 && len(ptSteps) == len(ownerPath)+len(targetSteps) &&
		ptSteps[:len(ownerPath)].sliceMatches(ownerPath) {
		ptSteps = ptSteps[len(ownerPath):]
	}
	if len(ptSteps) != len(targetSteps) {
		return nil, false
	}
	if !ptSteps[:len(ptSteps)-1].sliceMatches(targetSteps[:len(targetSteps)-1]) {
		return nil, false
	}
	ptLast := ptSteps[len(ptSteps)-1]
	if !ptLast.keyed || !fieldKeyMatches(ptLast.qualifiedName(), listSeg.qualifiedName()) {
		return nil, false
	}
	return ptLast.keys, true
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
