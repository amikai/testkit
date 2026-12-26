package restconftest

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

func (c *serverCore) setListKeys(name string, keys ...string) {
	if c.listKeys == nil {
		c.listKeys = make(map[string][]string)
	}
	c.listKeys[name] = slices.Clone(keys)
	c.writeGen++
}

// XML carries namespace URIs, so use the last component for common
// urn:...:module and https://.../module namespaces.
func xmlNodeName(n *xmlTreeNode) string {
	ns := strings.TrimRight(n.start.Name.Space, "/")
	if mod := ns[strings.LastIndexAny(ns, ":/")+1:]; isValidYANGIdentifier(mod) {
		return mod + ":" + n.start.Name.Local
	}
	return n.start.Name.Local
}

func (c *serverCore) configuredListKeys(name string) ([]string, bool) {
	keys, configured := c.listKeys[name]
	if !configured {
		keys, configured = c.listKeys[yangLocalName(name)]
	}
	return keys, configured
}

// qualifiedChildName returns the module-qualified name of a member of node,
// where both follow RFC 7951 §4: an unprefixed member inherits node's module.
func qualifiedChildName(node, member string) string {
	if mod, _, ok := strings.Cut(node, ":"); ok && !strings.Contains(member, ":") {
		return mod + ":" + member
	}
	return member
}

// listEntryFields returns the leaves that can serve as list keys of item.
func listEntryFields(item any) map[string]any {
	switch v := item.(type) {
	case map[string]any:
		return v
	case *xmlTreeNode:
		fields := make(map[string]any)
		for _, ch := range v.children {
			if len(ch.children) == 0 && ch.start.Name.Space == v.start.Name.Space {
				fields[ch.start.Name.Local] = ch.text
			}
		}
		return fields
	default:
		return nil
	}
}

func lookupListKey(fields map[string]any, name, key string) (any, bool) {
	listMod, _, ok := strings.Cut(name, ":")
	if !ok {
		listMod = ""
	}
	seg, _ := parseSegment(key, listMod, false)
	_, v, found := lookupJSONMember(fields, seg, listMod)
	return v, found
}

// listKeyNames returns the key leaf names of item under list name: the
// configured ones, or else the first usable preferred key.
func (c *serverCore) listKeyNames(name string, item any) []string {
	if keys, configured := c.configuredListKeys(name); configured {
		return keys
	}
	fields := listEntryFields(item)
	for _, key := range preferredYANGListKeys {
		if v, ok := lookupListKey(fields, name, key); ok && stringifyJSONScalar(v) != "" {
			return []string{key}
		}
	}
	return nil
}

// listKeyValues returns item's values for the key leaves keys. A scalar is a
// leaf-list entry and is its own key. One of several keys may be the empty
// string (RFC 8040 §3.5.3); a sole empty key has no URI that the server
// accepts.
func listKeyValues(name string, item any, keys []string) ([]string, bool) {
	fields := listEntryFields(item)
	if fields == nil {
		value := stringifyJSONScalar(item)
		if value == "" {
			return nil, false
		}
		return []string{value}, true
	}
	if len(keys) == 0 {
		return nil, false
	}
	values := make([]string, len(keys))
	for i, key := range keys {
		v, _ := lookupListKey(fields, name, key)
		values[i] = stringifyJSONScalar(v)
		if values[i] == "" && (v != "" || len(keys) == 1) {
			return nil, false
		}
	}
	return values, true
}

// extractListKeys returns the decoded list key values for item under list name.
// For an XML container with no configured or inferred keys, it returns (nil, true).
// For a JSON object with no usable key (or any item missing a configured key), it
// returns (nil, false).
func (c *serverCore) extractListKeys(name string, item any) ([]string, bool) {
	keys := c.listKeyNames(name, item)
	if _, isXML := item.(*xmlTreeNode); isXML && len(keys) == 0 {
		return nil, true
	}
	return listKeyValues(name, item, keys)
}

// matchListEntry locates the entry matching wantKeys using extractListKeys so
// RESTCONF navigation and YANG Patch resolve the same list entry.
func (c *serverCore) matchListEntry(arr []any, name string, wantKeys []string, allowCustomFallback bool) int {
	for i, elem := range arr {
		if keys, ok := c.extractListKeys(name, elem); ok && len(keys) > 0 && slices.Equal(keys, wantKeys) {
			return i
		}
	}
	if !allowCustomFallback || len(wantKeys) != 1 {
		return -1
	}
	if _, configured := c.configuredListKeys(name); configured {
		return -1
	}
	keyVal := wantKeys[0]
	for i, elem := range arr {
		item, ok := elem.(map[string]any)
		if !ok {
			continue
		}
		if keys, ok := c.extractListKeys(name, item); ok && len(keys) > 0 {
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

func (c *serverCore) postChild(parent string, data []byte, format wireFormat) (string, any, bool) {
	return c.decodeChild(parent, data, format, false)
}

// Decode one member explicitly so duplicate top-level names cannot be
// silently collapsed by unmarshalling into a map.
func (c *serverCore) decodeChild(parent string, data []byte, format wireFormat, preserveArray bool) (string, any, bool) {
	parentMod := parseResourcePath(parent).effectiveModule()
	var name string
	var keys []string
	var value any
	var ok bool
	if format == formatXML {
		node, valid := parseXMLTree(data)
		if !valid {
			return "", nil, false
		}
		name = xmlNodeName(node)
		value = node
		qual := name
		if parentMod != "" && !strings.Contains(name, ":") {
			qual = parentMod + ":" + name
		}
		keys, ok = c.extractListKeys(qual, node)
		if !ok {
			return "", nil, false
		}
	} else {
		if !validJSONText(data) {
			return "", nil, false
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if tok, _ := dec.Token(); tok != json.Delim('{') {
			return "", nil, false
		}
		tok, _ := dec.Token()
		name, _ = tok.(string)
		if dec.Decode(&value) != nil || dec.More() || value == nil {
			return "", nil, false
		}
		if arr, list := value.([]any); list && !preserveArray {
			if len(arr) != 1 {
				return "", nil, false
			}
			if arr[0] != nil {
				value = arr[0]
				qual := name
				if parentMod != "" && !strings.Contains(name, ":") {
					qual = parentMod + ":" + name
				}
				keys, ok = c.extractListKeys(qual, value)
				if !ok {
					return "", nil, false
				}
			}
		}
	}
	if !isValidYANGFieldToken(name) {
		return "", nil, false
	}
	seg := pathSegment{name: name, keys: keys, keyed: len(keys) > 0}
	if mod, local, hasMod := strings.Cut(name, ":"); hasMod {
		seg.module = mod
		seg.name = local
	} else {
		seg.module = parentMod
	}
	return seg.canonical(parentMod), value, true
}
