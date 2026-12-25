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

// findCollectionOwner resolves a top-level keyed path (e.g. "example:item=1"
// or "example:item=1/cost") against a stored unkeyed top-level collection
// ("example:item").
func (c *serverCore) findCollectionOwner(ds Datastore, target resourcePath) (string, resourcePath, bool) {
	if len(target) == 0 || !target[0].keyed {
		return "", nil, false
	}
	collKey := target[0].unkeyed().canonical("")
	r, ok := c.datastores[ds][collKey]
	if !ok {
		return "", nil, false
	}
	if r.format == formatJSON {
		doc, valid := decodeDocument(r.data)
		if !valid || classifyJSONResource(doc, collKey).kind != jsonResourceCollection {
			return "", nil, false
		}
	}
	return collKey, target, true
}

func (c *serverCore) document(ds Datastore, path string) (resourceDocument, bool) {
	store := c.datastores[ds]
	target := parseResourcePath(path)

	var (
		owner   string
		tail    resourcePath
		wrapped = true
		ok      bool
	)
	if ownerKey, tailStr, found := findLongestContainingResource(store, path); found && ownerKey != "" {
		owner = ownerKey
		tail = target[len(parseResourcePath(ownerKey)):]
		if tailStr == "" {
			tail = nil
		}
		ok = true
	} else if collKey, collTail, collOK := c.findCollectionOwner(ds, target); collOK {
		owner = collKey
		tail = collTail
		wrapped = false // walk starts at the wrapper map so tail[0] indexes its array
		ok = true
	} else if found {
		owner = ownerKey
		tail = target
		ok = true
	}
	if !ok {
		return resourceDocument{}, false
	}

	d := resourceDocument{path: owner, storedResource: store[owner]}
	ownerPath := parseResourcePath(owner)
	if d.format == formatXML {
		d.root, ok = parseXMLTree(d.data)
		if !ok {
			return resourceDocument{}, false
		}
		d.node = d.root
		if leaf, hasLeaf := ownerPath.leaf(); hasLeaf && leaf.keyed {
			d.ancestors = append(d.ancestors, keyedAncestor{
				listName: leaf.qualifiedName(),
				entry:    d.node,
				wantKeys: leaf.keys,
			})
		}
	} else {
		doc, valid := decodeDocument(d.data)
		if !valid {
			return resourceDocument{}, false
		}
		d.root = doc
		if !wrapped {
			d.node = doc
		} else {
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
					d.ancestors = append(d.ancestors, keyedAncestor{
						listName: leaf.qualifiedName(),
						entry:    d.node,
						wantKeys: leaf.keys,
					})
				}
			default:
				return resourceDocument{}, false
			}
		}
	}

	prefixPath := ownerPath
	if !wrapped {
		prefixPath = nil
	}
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

func (c *serverCore) verifyAncestors(d resourceDocument) bool {
	for _, anc := range d.ancestors {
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
				if len(list) == 1 {
					delete(node, key)
				} else {
					node[key] = slices.Delete(list, idx, idx+1)
				}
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

	// Top-level keyed resource backed by an existing top-level collection.
	if len(parentPath) == 0 && lastSeg.keyed {
		if collKey, _, collOK := c.findCollectionOwner(m.ds, target); collOK {
			d, ok := c.openCollectionDoc(m.ds, collKey)
			if !ok {
				return nil, false
			}
			var value any
			if op != "delete" {
				if d.format != m.format {
					return nil, false
				}
				name, v, valid := c.decodeChild("", m.data, m.format, false)
				if !valid || name != segment {
					return nil, false
				}
				value = v
			}
			if _, ok := c.accessChild(d.node, "", segment, op, value); !ok {
				return nil, false
			}
			updated := d.mutation(m.ds)
			return updated, updated != nil
		}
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
	if !c.verifyAncestors(d) {
		return nil, false
	}
	updated := d.mutation(m.ds)
	return updated, updated != nil
}

func (c *serverCore) openCollectionDoc(ds Datastore, collKey string) (resourceDocument, bool) {
	r, ok := c.datastores[ds][collKey]
	if !ok {
		return resourceDocument{}, false
	}
	d := resourceDocument{path: collKey, storedResource: r}
	if d.format == formatXML {
		root, valid := parseXMLTree(d.data)
		if !valid {
			return resourceDocument{}, false
		}
		d.root = root
		d.node = root
		return d, true
	}
	doc, valid := decodeDocument(d.data)
	if !valid {
		return resourceDocument{}, false
	}
	d.root = doc
	d.node = doc
	return d, true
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
