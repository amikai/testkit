package restconftest

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// SetListKeys specifies ordered key leaf names for a list, e.g.
// SetListKeys("example:route", "prefix", "metric"). The name may be
// module-qualified or local. Datastore URIs and YANG Patch targets and
// points use the same key order. Call before populating the datastore.
// Passing no keys disables XML list inference for a container.
func (s *Server) SetListKeys(name string, keys ...string) {
	if !isValidYANGFieldToken(name) {
		panic("restconftest: invalid list name")
	}
	for _, k := range keys {
		if !isValidYANGFieldToken(k) {
			panic("restconftest: invalid key name")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.core.listKeys == nil {
		s.core.listKeys = make(map[string][]string)
	}
	s.core.listKeys[name] = slices.Clone(keys)
	s.core.writeGen++
}

// A RESTCONF path omits the module on children in the parent's module.
func pathModule(parent string) string {
	var nameModule string
	for s := range strings.SplitSeq(parent, "/") {
		node, _, _ := strings.Cut(s, "=")
		if mod, _, ok := strings.Cut(node, ":"); ok {
			nameModule = mod
		}
	}
	return nameModule
}

func qualifiedName(parent, name string) string {
	if mod := pathModule(parent); mod != "" && !strings.Contains(name, ":") {
		return mod + ":" + name
	}
	return name
}

func childName(parent, name string) string {
	if nameModule := pathModule(parent); nameModule != "" {
		return strings.TrimPrefix(name, nameModule+":")
	}
	return name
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

func escapeKey(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func normalizeResourcePath(p string) string {
	p = strings.Trim(p, "/")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	var curMod string
	for i, part := range parts {
		rawName, rawKeys, keyed := strings.Cut(part, "=")
		name, err := url.PathUnescape(rawName)
		if err != nil {
			name = rawName
		}
		if mod, local, hasMod := strings.Cut(name, ":"); hasMod {
			if curMod != "" && mod == curMod {
				name = local
			} else {
				curMod = mod
			}
		}
		if keyed {
			values := strings.Split(rawKeys, ",")
			for j, v := range values {
				raw, err := url.PathUnescape(v)
				if err != nil {
					raw = v
				}
				values[j] = escapeKey(raw)
			}
			name += "=" + strings.Join(values, ",")
		}
		parts[i] = name
	}
	return strings.Join(parts, "/")
}

func stripEscapedPrefix(escaped string, want []string) (string, bool) {
	s := strings.TrimPrefix(escaped, "/")
	for _, seg := range want {
		head, rest, hasRest := strings.Cut(s, "/")
		unesc, err := url.PathUnescape(head)
		if err != nil || unesc != seg {
			return "", false
		}
		if hasRest {
			s = rest
		} else {
			s = ""
		}
	}
	return s, true
}

func (c *serverCore) configuredListKeys(name string) ([]string, bool) {
	keys, configured := c.listKeys[name]
	if !configured {
		keys, configured = c.listKeys[yangLocalName(name)]
	}
	return keys, configured
}

func (c *serverCore) keySuffix(name string, item any) (string, bool) {
	var fields map[string]any
	switch v := item.(type) {
	case map[string]any:
		fields = v
	case *xmlTreeNode:
		fields = make(map[string]any)
		for _, ch := range v.children {
			if len(ch.children) == 0 && ch.start.Name.Space == v.start.Name.Space {
				fields[ch.start.Name.Local] = ch.text
			}
		}
	default:
		value := stringifyJSONScalar(v)
		return "=" + escapeKey(value), value != ""
	}
	keys, configured := c.configuredListKeys(name)
	if !configured {
		for _, key := range preferredYANGListKeys {
			if _, _, ok := lookupObjectKey(fields, key); ok {
				keys = []string{key}
				break
			}
		}
	}
	if len(keys) == 0 {
		_, xml := item.(*xmlTreeNode)
		return "", xml
	}
	var values []string
	for _, key := range keys {
		_, v, _ := lookupObjectKey(fields, key)
		value := stringifyJSONScalar(v)
		if value == "" {
			return "", false
		}
		values = append(values, escapeKey(value))
	}
	return "=" + strings.Join(values, ","), true
}

func (c *serverCore) postChild(parent string, data []byte, format wireFormat) (string, any, bool) {
	return c.decodeChild(parent, data, format, false)
}

// Decode one member explicitly so duplicate top-level names cannot be
// silently collapsed by unmarshalling into a map.
func (c *serverCore) decodeChild(parent string, data []byte, format wireFormat, preserveArray bool) (string, any, bool) {
	var name, suffix string
	var value any
	var ok bool
	if format == formatXML {
		node, valid := parseXMLTree(data)
		if !valid {
			return "", nil, false
		}
		name = xmlNodeName(node)
		value = node
		suffix, ok = c.keySuffix(qualifiedName(parent, name), node)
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
				suffix, ok = c.keySuffix(qualifiedName(parent, name), value)
				if !ok {
					return "", nil, false
				}
			}
		}
	}
	if !isValidYANGFieldToken(name) {
		return "", nil, false
	}
	return childName(parent, name) + suffix, value, true
}
