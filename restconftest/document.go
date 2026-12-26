package restconftest

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

type keyedAncestor struct {
	listName string
	entry    any
	wantKeys []string
}

// A document owns one stored resource. Descendants share its validators
// and are read and edited in a private parse tree until the write commits.
type resourceDocument struct {
	path string
	storedResource
	root      any
	node      any
	ancestors []keyedAncestor
}

// Keep numeric spellings intact when adding a sibling or matching a list key.
func decodeDocument(data []byte) (map[string]any, bool) {
	if !validJSONText(data) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	err := dec.Decode(&doc)
	return doc, err == nil && doc != nil
}

func (c *serverCore) document(ds Datastore, path string) (resourceDocument, bool) {
	store := c.datastores[ds]
	owner, tailStr, ok := findLongestContainingResource(store, path)
	if !ok {
		return resourceDocument{}, false
	}
	target := parseResourcePath(path)
	ownerPath := parseResourcePath(owner)
	var tail resourcePath
	if tailStr != "" {
		tail = target[len(ownerPath):]
	}

	d := resourceDocument{path: owner, storedResource: store[owner]}
	if d.format == formatXML {
		d.root, ok = parseXMLTree(d.data)
		if !ok {
			return resourceDocument{}, false
		}
		d.node = d.root
		if leaf, hasLeaf := ownerPath.leaf(); hasLeaf && leaf.keyed {
			if origKeys, origOK := c.extractListKeys(leaf.qualifiedName(), d.node); origOK && slices.Equal(origKeys, leaf.keys) {
				d.ancestors = append(d.ancestors, keyedAncestor{
					listName: leaf.qualifiedName(),
					entry:    d.node,
					wantKeys: leaf.keys,
				})
			}
		}
	} else {
		doc, valid := decodeDocument(d.data)
		if !valid {
			return resourceDocument{}, false
		}
		d.root = doc
		res := classifyJSONResource(doc, owner)
		switch res.kind {
		case jsonResourceUnwrapped, jsonResourceContainer:
			d.node = res.value
		case jsonResourceListEntry:
			if _, isMap := res.value.(map[string]any); !isMap {
				return resourceDocument{}, false
			}
			d.node = res.value
			if leaf, hasLeaf := ownerPath.leaf(); hasLeaf && leaf.keyed {
				if origKeys, origOK := c.extractListKeys(leaf.qualifiedName(), d.node); origOK && slices.Equal(origKeys, leaf.keys) {
					d.ancestors = append(d.ancestors, keyedAncestor{
						listName: leaf.qualifiedName(),
						entry:    d.node,
						wantKeys: leaf.keys,
					})
				}
			}
		default:
			return resourceDocument{}, false
		}
	}

	prefixPath := ownerPath
	for _, seg := range tail {
		parentMod := prefixPath.effectiveModule()
		segStr := seg.canonical(parentMod)
		d.node, ok = c.accessChild(d.node, prefixPath.canonical(), segStr, "get", nil)
		if !ok {
			return resourceDocument{}, false
		}
		if seg.keyed {
			d.ancestors = append(d.ancestors, keyedAncestor{
				listName: seg.qualifiedName(),
				entry:    d.node,
				wantKeys: seg.keys,
			})
		}
		prefixPath = prefixPath.child(seg)
	}
	return d, true
}

func (c *serverCore) verifyAncestors(ancestors []keyedAncestor) bool {
	for _, anc := range ancestors {
		got, ok := c.extractListKeys(anc.listName, anc.entry)
		if !ok || !slices.Equal(got, anc.wantKeys) {
			return false
		}
	}
	return true
}

func encodeNode(node any) []byte {
	if x, ok := node.(*xmlTreeNode); ok {
		return encodeXMLTree(x)
	}
	data, _ := json.Marshal(node)
	return data
}

func (c *serverCore) nestedResource(ds Datastore, path string) (storedResource, bool) {
	d, ok := c.document(ds, path)
	if !ok {
		return storedResource{}, false
	}
	value := d.node
	if d.format == formatJSON {
		leaf, _ := parseResourcePath(path).leaf()
		if leaf.keyed {
			value = []any{value}
		}
		value = map[string]any{leaf.qualifiedName(): value}
	}
	d.data = encodeNode(value)
	return d.storedResource, true
}

// accessChild resolves exactly one URI segment. For edits, it updates
// the containing object or list in place, preserving other siblings.
func (c *serverCore) accessChild(parent any, path, segment, op string, value any) (any, bool) {
	parentMod := parseResourcePath(path).effectiveModule()
	seg, _ := parseSegment(segment, parentMod, false)
	name := seg.wireName(parentMod)
	qualified := seg.qualifiedName()
	switch node := parent.(type) {
	case *xmlTreeNode:
		if strings.TrimSpace(node.text) != "" {
			return nil, false
		}
		for i, ch := range node.children {
			chName := xmlNodeName(ch)
			if parentMod != "" {
				chName = strings.TrimPrefix(chName, parentMod+":")
			}
			if chName != name {
				continue
			}
			got, ok := c.extractListKeys(qualified, ch)
			if seg.keyed {
				if !ok || !slices.Equal(got, seg.keys) {
					continue
				}
			} else if ok && len(got) > 0 {
				continue
			}
			switch op {
			case "create":
				return nil, false
			case "delete":
				node.children = slices.Delete(node.children, i, i+1)
			case "put":
				node.children[i] = value.(*xmlTreeNode)
			}
			return ch, true
		}
		if op == "create" {
			node.children = append(node.children, value.(*xmlTreeNode))
			return value, true
		}
	case map[string]any:
		key, elem, found := lookupJSONMember(node, seg, parentMod)
		if !found {
			key = name
		}
		if !seg.keyed {
			switch op {
			case "create":
				if found {
					return nil, false
				}
				node[key] = value
				return value, true
			case "delete":
				delete(node, key)
			case "put":
				node[key] = value
			}
			return elem, found
		}
		list, ok := elem.([]any)
		if found && !ok {
			return nil, false
		}
		if idx := c.matchListEntry(list, qualified, seg.keys, false); idx >= 0 {
			item := list[idx]
			switch op {
			case "create":
				return nil, false
			case "delete":
				deleteListEntry(node, key, list, idx)
			case "put":
				list[idx] = value
			}
			return item, true
		}
		if op == "create" {
			node[key] = append(list, value)
			return value, true
		}
	}
	return nil, false
}

// deleteListEntry removes list[idx], which is stored in parent[key]. A list
// without entries does not exist in YANG, so the last one takes key with it.
func deleteListEntry(parent map[string]any, key string, list []any, idx int) {
	if len(list) == 1 {
		delete(parent, key)
		return
	}
	parent[key] = slices.Delete(list, idx, idx+1)
}

func (d resourceDocument) mutation(ds Datastore) *pendingMutation {
	// A valid subtree can exceed the decoder's depth limit after insertion.
	if x, ok := d.root.(*xmlTreeNode); ok && xmlTreeMaxDepth(x, 1) > maxXMLNestingDepth {
		return nil
	}
	data := encodeNode(d.root)
	if d.format == formatJSON && !json.Valid(data) {
		return nil
	}
	return &pendingMutation{kind: "put", ds: ds, path: d.path, data: data, format: d.format, class: d.class}
}

// rejectsPayload reports whether a client payload for path names another
// resource (RFC 8040 §4.5). A fixture seeded with a name or key that differs
// from its path keeps accepting such payloads.
func (c *serverCore) rejectsPayload(path string, data []byte, format wireFormat, cur *storedResource) bool {
	return c.contradictsPath(path, data, format) &&
		(cur == nil || !c.contradictsPath(path, cur.data, cur.format))
}

// contradictsPath reports whether data cannot represent the resource at path.
// Unwrapped JSON values and entries without a recognizable key are fine: the
// server has no schema to judge them.
func (c *serverCore) contradictsPath(path string, data []byte, format wireFormat) bool {
	leaf, hasLeaf := parseResourcePath(path).leaf()
	if format == formatXML {
		root, ok := parseXMLTree(data)
		if !ok || !hasLeaf {
			return false
		}
		return root.start.Name.Local != leaf.name || leaf.keyed && c.contradictsKeys(leaf, root)
	}
	doc, ok := decodeDocument(data)
	if !ok || !hasLeaf {
		return false
	}
	if namesSibling(doc, leaf) {
		return true
	}
	if !leaf.keyed {
		return false
	}
	switch res := classifyJSONResource(doc, path); res.kind {
	case jsonResourceCollection:
		return true // Not exactly one entry.
	case jsonResourceLeaf:
		return c.contradictsKeys(leaf, doc)
	default:
		return c.contradictsKeys(leaf, res.value)
	}
}

// namesSibling reports whether value is wrapped in the name of another node of
// seg's module. It is then not an unwrapped seg, because a child from the same
// module has no prefix (RFC 7951 §4).
func namesSibling(value any, seg pathSegment) bool {
	obj, _ := value.(map[string]any)
	if len(obj) != 1 {
		return false
	}
	for k := range obj {
		mod, local, qualified := strings.Cut(k, ":")
		return qualified && mod == seg.module && local != seg.name
	}
	return false
}

// contradictsKeys reports whether entry has key leaves that differ from the
// keys in seg.
func (c *serverCore) contradictsKeys(seg pathSegment, entry any) bool {
	name := seg.qualifiedName()
	fields := listEntryFields(entry)
	if fields == nil {
		return !slices.Equal([]string{stringifyJSONScalar(entry)}, seg.keys)
	}
	if keys, _ := c.configuredListKeys(name); len(keys) > 0 {
		if len(keys) != len(seg.keys) {
			return true
		}
		for i, key := range keys {
			if v, ok := lookupListKey(fields, name, key); ok && stringifyJSONScalar(v) != seg.keys[i] {
				return true
			}
		}
		return false
	}
	got, ok := listKeyValues(name, entry, c.listKeyNames(name, entry))
	return ok && !slices.Equal(got, seg.keys) && !hasLeafValues(fields, seg.keys)
}

// hasLeafValues reports whether each value is the value of some leaf, so that
// values may be the list keys even though key inference picks another leaf.
func hasLeafValues(fields map[string]any, values []string) bool {
	for _, want := range values {
		found := false
		for _, v := range fields {
			found = found || stringifyJSONScalar(v) == want
		}
		if !found {
			return false
		}
	}
	return true
}

type nestedEditMode uint8

const (
	nestedExisting nestedEditMode = iota
	nestedCreate
	nestedMerged // The payload is the result of a plain PATCH.
)

// Redirect writes to the containing document. A new PUT without an enclosing
// document still creates a standalone resource for flat fixtures.
func (c *serverCore) editNested(m *pendingMutation, mode nestedEditMode) (*pendingMutation, bool) {
	target := parseResourcePath(m.path)
	parentPath, lastSeg := target.parent()
	parent := parentPath.canonical()
	segment := lastSeg.canonical(parentPath.effectiveModule())
	op := m.kind
	if mode == nestedCreate {
		op = "create"
	}

	if op == "create" && parent == "" {
		// When an explicit root document exists and the PUT payload is a valid
		// wrapped child matching its encoding, insert into the root document.
		// Unwrapped flat fixtures remain standalone resources.
		if d, hasRoot := c.document(m.ds, ""); hasRoot && d.format == m.format {
			if name, v, valid := c.decodeChild("", m.data, m.format, false); valid && name == segment {
				if _, ok := c.accessChild(d.node, "", segment, "create", v); !ok {
					return nil, false
				}
				updated := d.mutation(m.ds)
				return updated, updated != nil
			}
		}
		return m, true
	}

	d, ok := c.document(m.ds, parent)
	if !ok {
		if op == "create" {
			ownerKey, _, hasOwner := findLongestContainingResource(c.datastores[m.ds], parent)
			if !hasOwner || ownerKey == "" {
				return m, true
			}
		}
		return nil, false
	}

	var value any
	if op != "delete" {
		if d.format != m.format {
			return nil, false
		}
		preserveArray := false
		if !lastSeg.keyed {
			if mode == nestedMerged {
				preserveArray = true
			} else if op == "put" {
				if existingChild, hasExisting := c.accessChild(d.node, parent, segment, "get", nil); hasExisting {
					_, preserveArray = existingChild.([]any)
				}
			}
		}
		name, v, valid := c.decodeChild(parent, m.data, m.format, preserveArray)
		if !valid || name != segment {
			return nil, false
		}
		value = v
	}
	if _, ok := c.accessChild(d.node, parent, segment, op, value); !ok {
		return nil, false
	}
	if !c.verifyAncestors(d.ancestors) {
		return nil, false
	}
	updated := d.mutation(m.ds)
	return updated, updated != nil
}

// Without an explicit root blob, assemble the datastore from top-level
// resources in the requested encoding. Flat, unwrapped fixtures have no
// reliable YANG representation and remain accessible at their own URIs.
func (c *serverCore) rootData(ds Datastore, format wireFormat, query restconfQuery) []byte {
	const emptyXML = `<data xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf"/>`
	var keys []string
	for path, r := range c.datastores[ds] {
		if !strings.Contains(path, "/") && r.format == format && r.class.matchesContent(query.content) {
			keys = append(keys, path)
		}
	}
	slices.Sort(keys)
	if format == formatXML {
		root, _ := parseXMLTree([]byte(emptyXML))
		for _, key := range keys {
			leaf, _ := parseResourcePath(key).leaf()
			if node, ok := parseXMLTree(c.datastores[ds][key].data); ok && xmlNodeName(node) == leaf.qualifiedName() {
				root.children = append(root.children, node)
			}
		}
		if len(root.children) == 0 {
			return []byte(emptyXML)
		}
		return applyQueryTransforms(encodeXMLTree(root), "", format, query)
	}
	obj := map[string]any{}
	for _, key := range keys {
		leaf, _ := parseResourcePath(key).leaf()
		name := leaf.qualifiedName()
		doc, ok := decodeDocument(c.datastores[ds][key].data)
		if !ok || len(doc) != 1 {
			continue
		}
		value, ok := doc[name]
		if !ok {
			continue
		}
		if leaf.keyed {
			list, _ := obj[name].([]any)
			entry, ok := value.([]any)
			if ok {
				obj[name] = append(list, entry...)
			}
		} else {
			obj[name] = value
		}
	}
	return applyQueryTransforms(encodeNode(obj), "", format, query)
}
