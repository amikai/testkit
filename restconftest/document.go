package restconftest

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// A document owns one stored resource. Descendants share its validators
// and are read and edited in a private parse tree until the write commits.
type resourceDocument struct {
	path string
	storedResource
	root any
	node any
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
	owner, tail, ok := findLongestContainingResource(store, path)
	if !ok {
		return resourceDocument{}, false
	}
	d := resourceDocument{path: owner, storedResource: store[owner]}
	if d.format == formatXML {
		d.root, ok = parseXMLTree(d.data)
		d.node = d.root
	} else {
		var doc map[string]any
		doc, ok = decodeDocument(d.data)
		if !ok {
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
		default:
			return resourceDocument{}, false
		}
	}
	if !ok {
		return resourceDocument{}, false
	}
	prefix := owner
	if tail != "" {
		for segment := range strings.SplitSeq(tail, "/") {
			d.node, ok = c.accessChild(d.node, prefix, segment, "get", nil)
			if !ok {
				return resourceDocument{}, false
			}
			prefix = strings.TrimPrefix(prefix+"/"+segment, "/")
		}
	}
	return d, true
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

// Redirect writes to the containing document. A new PUT without an
// enclosing parent still creates a standalone resource for flat fixtures.
func (c *serverCore) editNested(m *pendingMutation, mode nestedEditMode) (*pendingMutation, bool) {
	parent, segment := splitParent(m.path)
	op := m.kind
	if mode == nestedCreate {
		op = "create"
	}
	if op == "create" && parent == "" {
		return m, true
	}
	d, ok := c.document(m.ds, parent)
	if !ok {
		if _, stored := c.datastores[m.ds][parent]; op == "create" && !stored {
			return m, true
		}
		return nil, false
	}
	var value any
	if op != "delete" {
		if d.format != m.format {
			return nil, false
		}
		// A merged collection must keep its array, even with one entry.
		seg, _ := parseSegment(segment, parseResourcePath(parent).effectiveModule(), false)
		name, v, valid := c.decodeChild(parent, m.data, m.format, mode == nestedMerged && !seg.keyed)
		if !valid || name != segment {
			return nil, false
		}
		value = v
	}
	if _, ok := c.accessChild(d.node, parent, segment, op, value); !ok {
		return nil, false
	}
	updated := d.mutation(m.ds)
	return updated, updated != nil
}

func splitParent(path string) (string, string) {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[:i], path[i+1:]
	}
	return "", path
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
