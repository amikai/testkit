package restconftest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"math"
	"strconv"
	"strings"
)

const yangPatchXMLNS = "urn:ietf:params:xml:ns:yang:ietf-yang-patch"

type yangPatch struct {
	PatchID string
	Comment string
	Edits   []yangPatchEdit
}

type yangPatchEdit struct {
	EditID    string
	Operation string
	Target    string
	Point     string
	Where     string
	HasValue  bool
	FromXML   bool
	Value     any
	RawXML    []byte
}

type yangPatchEditError struct {
	EditID string
	Errors []Error
}

func isYANGPatchMediaType(ct string) bool {
	return ct == MediaTypeYANGPatchJSON || ct == MediaTypeYANGPatchXML
}

func parseYANGPatch(ct string, body []byte) (yangPatch, *Error) {
	if len(bytes.TrimSpace(body)) == 0 {
		e := protocolError("malformed-message", "empty YANG Patch request body")
		return yangPatch{}, &e
	}
	var p yangPatch
	var err *Error
	if ct == MediaTypeYANGPatchXML {
		p, err = parseYANGPatchXML(body)
	} else {
		p, err = parseYANGPatchJSON(body)
	}
	if err != nil {
		return p, err
	}
	seenIDs := make(map[string]struct{}, len(p.Edits))
	for _, ed := range p.Edits {
		if _, dup := seenIDs[ed.EditID]; dup {
			e := protocolError("invalid-value", "duplicate yang-patch edit-id "+ed.EditID)
			return p, &e
		}
		seenIDs[ed.EditID] = struct{}{}
	}
	return p, nil
}

func parseYANGPatchJSON(body []byte) (yangPatch, *Error) {
	var top map[string]json.RawMessage
	if !validJSONText(body) || json.Unmarshal(body, &top) != nil || top == nil {
		e := protocolError("malformed-message", "invalid YANG Patch JSON envelope")
		return yangPatch{}, &e
	}
	rawPatch, ok := top["ietf-yang-patch:yang-patch"]
	if !ok {
		rawPatch, ok = top["yang-patch"]
	}
	if !ok || len(top) != 1 {
		e := protocolError("malformed-message", "missing ietf-yang-patch:yang-patch root container")
		return yangPatch{}, &e
	}

	var patchObj map[string]json.RawMessage
	if err := json.Unmarshal(rawPatch, &patchObj); err != nil || patchObj == nil {
		e := protocolError("malformed-message", "yang-patch container must be a JSON object")
		return yangPatch{}, &e
	}

	var p yangPatch
	rawID, hasID := patchObj["patch-id"]
	if !hasID || json.Unmarshal(rawID, &p.PatchID) != nil || p.PatchID == "" {
		e := protocolError("malformed-message", "yang-patch requires non-empty string patch-id")
		return yangPatch{}, &e
	}
	if rawComment, ok := patchObj["comment"]; ok {
		if err := json.Unmarshal(rawComment, &p.Comment); err != nil {
			e := protocolError("malformed-message", "yang-patch comment must be a string")
			return p, &e
		}
	}

	if rawEdits, hasEdits := patchObj["edit"]; hasEdits {
		var editArr []map[string]json.RawMessage
		if err := json.Unmarshal(rawEdits, &editArr); err != nil || editArr == nil {
			e := protocolError("malformed-message", "yang-patch edit must be a JSON array")
			return p, &e
		}
		p.Edits = make([]yangPatchEdit, 0, len(editArr))
		for _, em := range editArr {
			if em == nil {
				e := protocolError("malformed-message", "yang-patch edit entry must be an object")
				return p, &e
			}
			var ed yangPatchEdit
			if rawEID, ok := em["edit-id"]; !ok || json.Unmarshal(rawEID, &ed.EditID) != nil || ed.EditID == "" {
				e := protocolError("malformed-message", "yang-patch edit requires non-empty edit-id")
				return p, &e
			}
			if rawOp, ok := em["operation"]; !ok || json.Unmarshal(rawOp, &ed.Operation) != nil || ed.Operation == "" {
				e := protocolError("malformed-message", "yang-patch edit requires operation")
				return p, &e
			}
			if rawTgt, ok := em["target"]; !ok || json.Unmarshal(rawTgt, &ed.Target) != nil {
				e := protocolError("malformed-message", "yang-patch edit requires target")
				return p, &e
			}
			if rawPt, ok := em["point"]; ok {
				if json.Unmarshal(rawPt, &ed.Point) != nil {
					e := protocolError("malformed-message", "yang-patch edit point must be a string")
					return p, &e
				}
			}
			if rawWh, ok := em["where"]; ok {
				if json.Unmarshal(rawWh, &ed.Where) != nil {
					e := protocolError("malformed-message", "yang-patch edit where must be a string")
					return p, &e
				}
			}
			if rawVal, ok := em["value"]; ok {
				v, ok := unmarshalJSONPreserveNumbers(rawVal)
				if !ok {
					e := protocolError("malformed-message", "invalid yang-patch edit value")
					return p, &e
				}
				ed.HasValue = true
				ed.Value = v
			}
			p.Edits = append(p.Edits, ed)
		}
	}

	return p, nil
}

// unmarshalJSONPreserveNumbers decodes raw JSON while preserving >53-bit
// canonical integers as json.Number so 64-bit YANG integers survive arbitrary
// read/patch/query round-trips without float64 precision loss.
func unmarshalJSONPreserveNumbers(raw []byte) (any, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err == nil || err.Error() != "EOF" {
		return nil, false
	}
	return normalizeJSONNumbers(v)
}

func unmarshalJSONObjectPreserveNumbers(raw []byte) (map[string]any, bool) {
	v, ok := unmarshalJSONPreserveNumbers(raw)
	if !ok {
		return nil, false
	}
	m, isMap := v.(map[string]any)
	if !isMap || m == nil {
		return nil, false
	}
	return m, true
}

func normalizeJSONNumbers(v any) (any, bool) {
	switch val := v.(type) {
	case json.Number:
		if isCanonicalDecimalInt(val.String()) {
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
			norm, ok := normalizeJSONNumbers(ch)
			if !ok {
				return nil, false
			}
			val[k] = norm
		}
		return val, true
	case []any:
		for i, ch := range val {
			norm, ok := normalizeJSONNumbers(ch)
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

func parseYANGPatchXML(body []byte) (yangPatch, *Error) {
	root, ok := parseXMLTree(body)
	if !ok || root.start.Name.Local != "yang-patch" ||
		(root.start.Name.Space != "" && root.start.Name.Space != yangPatchXMLNS) {
		e := protocolError("malformed-message", "invalid YANG Patch XML envelope")
		return yangPatch{}, &e
	}

	var p yangPatch
	hasPatchID := false
	for _, ch := range root.children {
		switch ch.start.Name.Local {
		case "patch-id":
			p.PatchID = strings.TrimSpace(ch.text)
			hasPatchID = true
		case "comment":
			p.Comment = ch.text
		case "edit":
			ed := yangPatchEdit{FromXML: true}
			hasTarget := false
			for _, ech := range ch.children {
				switch ech.start.Name.Local {
				case "edit-id":
					ed.EditID = strings.TrimSpace(ech.text)
				case "operation":
					ed.Operation = strings.TrimSpace(ech.text)
				case "target":
					ed.Target = strings.TrimSpace(ech.text)
					hasTarget = true
				case "point":
					ed.Point = strings.TrimSpace(ech.text)
				case "where":
					ed.Where = strings.TrimSpace(ech.text)
				case "value":
					ed.HasValue = true
					if len(ech.children) == 1 {
						ed.RawXML = encodeXMLTree(ech.children[0])
						ed.Value = map[string]any{
							ech.children[0].start.Name.Local: xmlTreeToJSONValue(ech.children[0]),
						}
					} else if len(ech.children) > 1 {
						ed.Value = xmlChildrenToJSONMap(ech.children)
					} else {
						ed.Value = parseXMLScalar(strings.TrimSpace(ech.text))
					}
				}
			}
			if ed.EditID == "" || ed.Operation == "" || !hasTarget {
				e := protocolError("malformed-message", "yang-patch XML edit requires edit-id, operation, and target")
				return p, &e
			}
			p.Edits = append(p.Edits, ed)
		}
	}
	if !hasPatchID || p.PatchID == "" {
		e := protocolError("malformed-message", "yang-patch XML requires non-empty patch-id")
		return yangPatch{}, &e
	}
	return p, nil
}

func xmlChildrenToJSONMap(children []*xmlTreeNode) map[string]any {
	out := make(map[string]any, len(children))
	for _, ch := range children {
		k := ch.start.Name.Local
		val := xmlTreeToJSONValue(ch)
		if existing, exists := out[k]; exists {
			if arr, isArr := existing.([]any); isArr {
				out[k] = append(arr, val)
			} else {
				out[k] = []any{existing, val}
			}
		} else {
			out[k] = val
		}
	}
	return out
}

func xmlTreeToJSONValue(n *xmlTreeNode) any {
	if len(n.children) == 0 {
		return parseXMLScalar(strings.TrimSpace(n.text))
	}
	return xmlChildrenToJSONMap(n.children)
}

func isCanonicalDecimalInt(s string) bool {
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

func parseXMLScalar(s string) any {
	if s == "true" {
		return true
	}
	if s == "false" {
		return false
	}
	if isCanonicalDecimalInt(s) {
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			if iv >= -(1<<53) && iv <= (1<<53) {
				return float64(iv)
			}
			return json.Number(s)
		}
		if _, err := strconv.ParseUint(s, 10, 64); err == nil {
			return json.Number(s)
		}
	}
	return s
}

func stringifyJSONScalar(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case json.Number:
		return val.String()
	case float64:
		if !math.IsNaN(val) && !math.IsInf(val, 0) &&
			val >= -(1<<53) && val <= (1<<53) && math.Trunc(val) == val {
			return strconv.FormatInt(int64(val), 10)
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case bool:
		if val {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func marshalYANGPatchOK(format wireFormat, patchID string) []byte {
	if format == formatXML {
		var buf bytes.Buffer
		buf.WriteString(`<yang-patch-status xmlns="`)
		buf.WriteString(yangPatchXMLNS)
		buf.WriteString(`"><patch-id>`)
		_ = xml.EscapeText(&buf, []byte(patchID))
		buf.WriteString(`</patch-id><ok/></yang-patch-status>`)
		return buf.Bytes()
	}
	env := map[string]any{
		"ietf-yang-patch:yang-patch-status": map[string]any{
			"patch-id": patchID,
			"ok":       []any{nil},
		},
	}
	b, _ := json.Marshal(env)
	return b
}

func marshalYANGPatchGlobalError(format wireFormat, patchID string, err Error) []byte {
	if format == formatXML {
		var buf bytes.Buffer
		buf.WriteString(`<yang-patch-status xmlns="`)
		buf.WriteString(yangPatchXMLNS)
		buf.WriteString(`"><patch-id>`)
		_ = xml.EscapeText(&buf, []byte(patchID))
		buf.WriteString(`</patch-id>`)
		writeYANGPatchXMLErrors(&buf, []Error{err})
		buf.WriteString(`</yang-patch-status>`)
		return buf.Bytes()
	}
	env := map[string]any{
		"ietf-yang-patch:yang-patch-status": map[string]any{
			"patch-id": patchID,
			"errors": map[string]any{
				"error": []Error{err},
			},
		},
	}
	b, _ := json.Marshal(env)
	return b
}

func marshalYANGPatchEditErrors(format wireFormat, patchID string, editErrs []yangPatchEditError) []byte {
	if format == formatXML {
		var buf bytes.Buffer
		buf.WriteString(`<yang-patch-status xmlns="`)
		buf.WriteString(yangPatchXMLNS)
		buf.WriteString(`"><patch-id>`)
		_ = xml.EscapeText(&buf, []byte(patchID))
		buf.WriteString(`</patch-id><edit-status>`)
		for _, ee := range editErrs {
			buf.WriteString(`<edit><edit-id>`)
			_ = xml.EscapeText(&buf, []byte(ee.EditID))
			buf.WriteString(`</edit-id>`)
			writeYANGPatchXMLErrors(&buf, ee.Errors)
			buf.WriteString(`</edit>`)
		}
		buf.WriteString(`</edit-status></yang-patch-status>`)
		return buf.Bytes()
	}

	type jsonEditStatus struct {
		EditID string `json:"edit-id"`
		Errors struct {
			Error []Error `json:"error"`
		} `json:"errors"`
	}
	edits := make([]jsonEditStatus, 0, len(editErrs))
	for _, ee := range editErrs {
		var item jsonEditStatus
		item.EditID = ee.EditID
		item.Errors.Error = ee.Errors
		edits = append(edits, item)
	}
	env := map[string]any{
		"ietf-yang-patch:yang-patch-status": map[string]any{
			"patch-id": patchID,
			"edit-status": map[string]any{
				"edit": edits,
			},
		},
	}
	b, _ := json.Marshal(env)
	return b
}

func writeYANGPatchXMLErrors(buf *bytes.Buffer, errs []Error) {
	buf.WriteString(`<errors>`)
	for _, e := range errs {
		buf.WriteString(`<error><error-type>`)
		_ = xml.EscapeText(buf, []byte(e.ErrorType))
		buf.WriteString(`</error-type><error-tag>`)
		_ = xml.EscapeText(buf, []byte(e.ErrorTag))
		buf.WriteString(`</error-tag>`)
		if e.ErrorAppTag != "" {
			buf.WriteString(`<error-app-tag>`)
			_ = xml.EscapeText(buf, []byte(e.ErrorAppTag))
			buf.WriteString(`</error-app-tag>`)
		}
		if e.ErrorPath != "" {
			buf.WriteString(`<error-path>`)
			_ = xml.EscapeText(buf, []byte(e.ErrorPath))
			buf.WriteString(`</error-path>`)
		}
		if e.ErrorMessage != "" {
			buf.WriteString(`<error-message>`)
			_ = xml.EscapeText(buf, []byte(e.ErrorMessage))
			buf.WriteString(`</error-message>`)
		}
		buf.WriteString(`</error>`)
	}
	buf.WriteString(`</errors>`)
}
