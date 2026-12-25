package restconftest

import (
	"net/url"
	"slices"
	"strings"
)

// pathSegment is one parsed RESTCONF or YANG Patch resource path segment.
// module carries the effective YANG module (explicit or inherited from an
// ancestor) so downstream lookups never confuse same-named nodes across modules.
type pathSegment struct {
	module string
	name   string
	keys   []string
	keyed  bool
}

type resourcePath []pathSegment

func (s pathSegment) qualifiedName() string {
	if s.module != "" {
		return s.module + ":" + s.name
	}
	return s.name
}

func (s pathSegment) wireName(parentMod string) string {
	if s.module != "" && s.module != parentMod {
		return s.module + ":" + s.name
	}
	return s.name
}

func (s pathSegment) canonical(parentMod string) string {
	out := s.wireName(parentMod)
	if !s.keyed {
		return out
	}
	encoded := make([]string, len(s.keys))
	for i, k := range s.keys {
		encoded[i] = escapeKey(k)
	}
	return out + "=" + strings.Join(encoded, ",")
}

func (s pathSegment) unkeyed() pathSegment {
	s.keys = nil
	s.keyed = false
	return s
}

func (s pathSegment) matchesStep(other pathSegment) bool {
	return fieldKeyMatches(s.qualifiedName(), other.qualifiedName()) &&
		s.keyed == other.keyed &&
		slices.Equal(s.keys, other.keys)
}

func (p resourcePath) effectiveModule() string {
	if len(p) == 0 {
		return ""
	}
	return p[len(p)-1].module
}

func (p resourcePath) canonical() string {
	if len(p) == 0 {
		return ""
	}
	parts := make([]string, len(p))
	var prevMod string
	for i, seg := range p {
		parts[i] = seg.canonical(prevMod)
		if seg.module != "" {
			prevMod = seg.module
		}
	}
	return strings.Join(parts, "/")
}

func (p resourcePath) parent() (resourcePath, pathSegment) {
	if len(p) == 0 {
		return nil, pathSegment{}
	}
	return p[:len(p)-1], p[len(p)-1]
}

func (p resourcePath) child(seg pathSegment) resourcePath {
	out := make(resourcePath, len(p)+1)
	copy(out, p)
	if seg.module == "" {
		seg.module = p.effectiveModule()
	}
	out[len(p)] = seg
	return out
}

func (p resourcePath) join(rel resourcePath) resourcePath {
	if len(rel) == 0 {
		return p
	}
	out := make(resourcePath, len(p), len(p)+len(rel))
	copy(out, p)
	curMod := p.effectiveModule()
	for _, seg := range rel {
		if seg.module == "" {
			seg.module = curMod
		} else {
			curMod = seg.module
		}
		out = append(out, seg)
	}
	return out
}

func (p resourcePath) leaf() (pathSegment, bool) {
	if len(p) == 0 {
		return pathSegment{}, false
	}
	return p[len(p)-1], true
}

func (p resourcePath) sliceMatches(other resourcePath) bool {
	if len(p) != len(other) {
		return false
	}
	for i := range p {
		if !p[i].matchesStep(other[i]) {
			return false
		}
	}
	return true
}

func escapeKey(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func parseSegment(part, curMod string, strict bool) (pathSegment, bool) {
	rawName, rawKeys, keyed := strings.Cut(part, "=")
	name, err := url.PathUnescape(rawName)
	if err != nil || strings.ContainsAny(name, "/=") {
		if strict {
			return pathSegment{}, false
		}
		name = rawName
	}
	seg := pathSegment{name: name, keyed: keyed}
	if mod, local, hasMod := strings.Cut(name, ":"); hasMod {
		if strict && (mod == "" || mod == "." || mod == ".." || strings.ContainsRune(local, ':')) {
			return pathSegment{}, false
		}
		seg.module = mod
		seg.name = local
	} else {
		seg.module = curMod
	}
	if strict && (seg.name == "" || seg.name == "." || seg.name == "..") {
		return pathSegment{}, false
	}
	if keyed {
		if strict && rawKeys == "" {
			return pathSegment{}, false
		}
		rawVals := strings.Split(rawKeys, ",")
		keys := make([]string, len(rawVals))
		for i, v := range rawVals {
			raw, err := url.PathUnescape(v)
			if err != nil {
				if strict {
					return pathSegment{}, false
				}
				raw = v
			}
			keys[i] = raw
		}
		seg.keys = keys
	}
	return seg, true
}

// parseEscapedHTTPPath validates the routing prefix and parses the escaped
// datastore tail once at the HTTP boundary, rejecting encoded '/' or '=' in
// routing prefixes and resource node names.
func parseEscapedHTTPPath(escaped string, prefix []string) (resourcePath, bool) {
	s := strings.TrimPrefix(escaped, "/")
	for _, want := range prefix {
		head, rest, hasRest := strings.Cut(s, "/")
		unesc, err := url.PathUnescape(head)
		if err != nil || unesc != want {
			return nil, false
		}
		if hasRest {
			s = rest
		} else {
			s = ""
		}
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return nil, true
	}
	parts := strings.Split(s, "/")
	out := make(resourcePath, 0, len(parts))
	var curMod string
	for _, part := range parts {
		if part == "" {
			return nil, false
		}
		seg, ok := parseSegment(part, curMod, true)
		if !ok {
			return nil, false
		}
		if seg.module != "" {
			curMod = seg.module
		}
		out = append(out, seg)
	}
	return out, true
}

// parseResourcePath parses a Go API or sans-IO resource path into segments.
// Percent-encoded '/' or '=' inside node names stay literal so they never
// split into separate segments or key delimiters.
func parseResourcePath(raw string) resourcePath {
	raw = strings.Trim(raw, "/")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "/")
	out := make(resourcePath, 0, len(parts))
	var curMod string
	for _, part := range parts {
		seg, _ := parseSegment(part, curMod, false)
		if seg.module != "" {
			curMod = seg.module
		}
		out = append(out, seg)
	}
	return out
}

func normalizeResourcePath(p string) string {
	return parseResourcePath(p).canonical()
}

// parseYANGPatchPath validates an RFC 8072 target-resource-offset (or point
// path when allowRoot is false) and returns structured segments with module
// identity preserved.
func parseYANGPatchPath(p string, allowRoot bool) (resourcePath, bool) {
	if p == "" || p[0] != '/' {
		return nil, false
	}
	if p == "/" {
		return nil, allowRoot
	}
	if strings.HasSuffix(p, "/") {
		return nil, false
	}
	parts := strings.Split(p[1:], "/")
	out := make(resourcePath, 0, len(parts))
	var curMod string
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, false
		}
		seg, ok := parseSegment(part, curMod, true)
		if !ok {
			return nil, false
		}
		if seg.module != "" {
			curMod = seg.module
		}
		out = append(out, seg)
	}
	return out, len(out) > 0
}

// lookupJSONMember finds seg in a JSON object from parentMod while enforcing
// RFC 7951 §4 namespace encoding: an unqualified member key belongs to
// parentMod, while a member from a different module must carry its prefix.
func lookupJSONMember(obj map[string]any, seg pathSegment, parentMod string) (string, any, bool) {
	if seg.module == "" {
		return lookupObjectKey(obj, seg.name)
	}
	qual := seg.qualifiedName()
	if v, ok := obj[qual]; ok {
		return qual, v, true
	}
	if parentMod == "" || seg.module == parentMod {
		if v, ok := obj[seg.name]; ok {
			return seg.name, v, true
		}
	}
	return "", nil, false
}
