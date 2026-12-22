package restconftest

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	defaultStreamName        = "NETCONF"
	defaultStreamDescription = "Default NETCONF event stream"
	restconfMonitoringXMLNS  = "urn:ietf:params:xml:ns:yang:ietf-restconf-monitoring"
	netconfNotificationXMLNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	maxStreamReplayEvents    = 256
)

type streamMeta struct {
	Name        string
	Description string
	History     []sseEvent
}

type sseEvent struct {
	EventTime   time.Time
	Payload     []byte
	jsonPayload []byte
	xmlPayload  []byte
}

func newSSEEvent(evTime time.Time, payload []byte) sseEvent {
	rawCopy := bytes.Clone(payload)
	return sseEvent{
		EventTime:   evTime,
		Payload:     rawCopy,
		jsonPayload: formatNotificationPayload(formatJSON, evTime, rawCopy),
		xmlPayload:  formatNotificationPayload(formatXML, evTime, rawCopy),
	}
}

func (ev sseEvent) rendered(format wireFormat) []byte {
	if format == formatXML {
		if len(ev.xmlPayload) > 0 {
			return ev.xmlPayload
		}
		return formatNotificationPayload(formatXML, ev.EventTime, ev.Payload)
	}
	if len(ev.jsonPayload) > 0 {
		return ev.jsonPayload
	}
	return formatNotificationPayload(formatJSON, ev.EventTime, ev.Payload)
}

func (c *serverCore) ensureDefaultStreams() {
	if c.streams == nil {
		c.streams = make(map[string]*streamMeta)
	}
	if _, ok := c.streams[defaultStreamName]; !ok {
		c.streams[defaultStreamName] = &streamMeta{
			Name:        defaultStreamName,
			Description: defaultStreamDescription,
		}
		c.streamOrder = append(c.streamOrder, defaultStreamName)
	}
}

func (c *serverCore) addStream(name, description string) {
	c.ensureDefaultStreams()
	if st, ok := c.streams[name]; ok {
		st.Description = description
		return
	}
	c.streams[name] = &streamMeta{
		Name:        name,
		Description: description,
	}
	c.streamOrder = append(c.streamOrder, name)
}

func (c *serverCore) marshalStreamsMonitoring(format wireFormat, baseURL string) []byte {
	c.ensureDefaultStreams()
	escRoot := escapeRootPath(c.rootPath)
	streamPrefix := escRoot + "/streams/"
	if escRoot == "/" {
		streamPrefix = "/streams/"
	}

	if format == formatXML {
		var buf bytes.Buffer
		buf.WriteString(`<streams xmlns="`)
		buf.WriteString(restconfMonitoringXMLNS)
		buf.WriteString(`">`)
		for _, name := range c.streamOrder {
			st := c.streams[name]
			escName := url.PathEscape(st.Name)
			xmlLoc := baseURL + streamPrefix + escName + "/xml"
			jsonLoc := baseURL + streamPrefix + escName + "/json"
			buf.WriteString(`<stream><name>`)
			_ = xml.EscapeText(&buf, []byte(st.Name))
			buf.WriteString(`</name>`)
			if st.Description != "" {
				buf.WriteString(`<description>`)
				_ = xml.EscapeText(&buf, []byte(st.Description))
				buf.WriteString(`</description>`)
			}
			buf.WriteString(`<replay-support>true</replay-support>`)
			buf.WriteString(`<access><encoding>xml</encoding><location>`)
			_ = xml.EscapeText(&buf, []byte(xmlLoc))
			buf.WriteString(`</location></access>`)
			buf.WriteString(`<access><encoding>json</encoding><location>`)
			_ = xml.EscapeText(&buf, []byte(jsonLoc))
			buf.WriteString(`</location></access></stream>`)
		}
		buf.WriteString(`</streams>`)
		return buf.Bytes()
	}

	type accessItem struct {
		Encoding string `json:"encoding"`
		Location string `json:"location"`
	}
	type streamItem struct {
		Name          string       `json:"name"`
		Description   string       `json:"description,omitempty"`
		ReplaySupport bool         `json:"replay-support"`
		Access        []accessItem `json:"access"`
	}

	list := make([]streamItem, 0, len(c.streamOrder))
	for _, name := range c.streamOrder {
		st := c.streams[name]
		escName := url.PathEscape(st.Name)
		list = append(list, streamItem{
			Name:          st.Name,
			Description:   st.Description,
			ReplaySupport: true,
			Access: []accessItem{
				{Encoding: "xml", Location: baseURL + streamPrefix + escName + "/xml"},
				{Encoding: "json", Location: baseURL + streamPrefix + escName + "/json"},
			},
		})
	}
	env := map[string]any{
		"ietf-restconf-monitoring:streams": map[string]any{
			"stream": list,
		},
	}
	b, _ := json.Marshal(env)
	return b
}

type sseQueryParams struct {
	encoding  wireFormat
	hasEnc    bool
	startTime time.Time
	hasStart  bool
	stopTime  time.Time
	hasStop   bool
	filter    string
}

func parseSSEQuery(rawQuery string, now time.Time) (sseQueryParams, *Error) {
	if rawQuery == "" {
		return sseQueryParams{}, nil
	}
	q, ok := parseAmpersandQuery(rawQuery)
	if !ok {
		e := protocolError("invalid-value", "malformed query string")
		return sseQueryParams{}, &e
	}

	for k := range q {
		switch k {
		case "encoding", "start-time", "stop-time", "filter":
		default:
			e := protocolError("invalid-value", "unknown stream query parameter "+k)
			return sseQueryParams{}, &e
		}
	}

	var out sseQueryParams
	if encVals, ok := q["encoding"]; ok {
		if len(encVals) != 1 {
			e := protocolError("invalid-value", "duplicate encoding query parameter")
			return sseQueryParams{}, &e
		}
		switch encVals[0] {
		case "json":
			out.encoding = formatJSON
			out.hasEnc = true
		case "xml":
			out.encoding = formatXML
			out.hasEnc = true
		default:
			e := protocolError("invalid-value", "invalid encoding query parameter "+encVals[0])
			return sseQueryParams{}, &e
		}
	}

	if stVals, ok := q["start-time"]; ok {
		if len(stVals) != 1 {
			e := protocolError("invalid-value", "duplicate start-time query parameter")
			return sseQueryParams{}, &e
		}
		ts, ok := parseRFC3339Timestamp(stVals[0])
		if !ok {
			e := protocolError("invalid-value", "invalid start-time RFC 3339 timestamp")
			return sseQueryParams{}, &e
		}
		if ts.After(now) {
			e := protocolError("invalid-value", "start-time must not be in the future")
			return sseQueryParams{}, &e
		}
		out.startTime = ts
		out.hasStart = true
	}

	if spVals, ok := q["stop-time"]; ok {
		if len(spVals) != 1 {
			e := protocolError("invalid-value", "duplicate stop-time query parameter")
			return sseQueryParams{}, &e
		}
		if !out.hasStart {
			e := protocolError("invalid-value", "stop-time requires start-time")
			return sseQueryParams{}, &e
		}
		ts, ok := parseRFC3339Timestamp(spVals[0])
		if !ok {
			e := protocolError("invalid-value", "invalid stop-time RFC 3339 timestamp")
			return sseQueryParams{}, &e
		}
		if ts.Before(out.startTime) {
			e := protocolError("invalid-value", "stop-time must not precede start-time")
			return sseQueryParams{}, &e
		}
		out.stopTime = ts
		out.hasStop = true
	}

	if fVals, ok := q["filter"]; ok {
		if len(fVals) != 1 {
			e := protocolError("invalid-value", "duplicate filter query parameter")
			return sseQueryParams{}, &e
		}
		out.filter = fVals[0]
	}

	return out, nil
}

func parseRFC3339Timestamp(s string) (time.Time, bool) {
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), true
	}
	return time.Time{}, false
}

func escapeRootPath(root string) string {
	if root == "" || root == "/" {
		return "/"
	}
	parts := strings.Split(strings.TrimPrefix(root, "/"), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "/" + strings.Join(parts, "/")
}

func matchStreamEscapedPath(rootPath, escapedPath string) (sub string, matched bool) {
	escRoot := escapeRootPath(rootPath)
	if escRoot == "/" {
		if escapedPath == "/streams" || strings.HasPrefix(escapedPath, "/streams/") {
			return escapedPath, true
		}
		return "", false
	}
	if escapedPath == escRoot+"/streams" || strings.HasPrefix(escapedPath, escRoot+"/streams/") {
		return strings.TrimPrefix(escapedPath, escRoot), true
	}
	return "", false
}

func resolveStreamSubPath(sub string) (streamName string, format wireFormat, hasPathEnc bool, ok bool) {
	if !strings.HasPrefix(sub, "/streams/") {
		return "", formatJSON, false, false
	}
	tail := strings.TrimSuffix(strings.TrimPrefix(sub, "/streams/"), "/")
	if tail == "" || strings.HasPrefix(tail, "/") {
		return "", formatJSON, false, false
	}
	parts := strings.Split(tail, "/")
	switch len(parts) {
	case 1:
		name, err := url.PathUnescape(parts[0])
		if err != nil || name == "" {
			return "", formatJSON, false, false
		}
		return name, formatJSON, false, true
	case 2:
		name, err := url.PathUnescape(parts[0])
		if err != nil || name == "" {
			return "", formatJSON, false, false
		}
		switch parts[1] {
		case "json":
			return name, formatJSON, true, true
		case "xml":
			return name, formatXML, true, true
		default:
			return "", formatJSON, false, false
		}
	default:
		return "", formatJSON, false, false
	}
}

func sseMatchesFilter(format wireFormat, ev sseEvent, filter string) bool {
	if filter == "" {
		return true
	}
	if bytes.Contains(ev.Payload, []byte(filter)) {
		return true
	}
	return bytes.Contains(ev.rendered(format), []byte(filter))
}

func formatSSEFrame(format wireFormat, ev sseEvent) []byte {
	payload := ev.rendered(format)
	var buf bytes.Buffer
	start := 0
	for i := 0; i < len(payload); i++ {
		if payload[i] == '\r' || payload[i] == '\n' {
			buf.WriteString("data: ")
			buf.Write(payload[start:i])
			buf.WriteByte('\n')
			if payload[i] == '\r' && i+1 < len(payload) && payload[i+1] == '\n' {
				i++
			}
			start = i + 1
		}
	}
	buf.WriteString("data: ")
	buf.Write(payload[start:])
	buf.WriteString("\n\n")
	return buf.Bytes()
}

func stripLeadingXMLProlog(b []byte) []byte {
	b = bytes.TrimSpace(b)
	for bytes.HasPrefix(b, []byte("<?xml")) {
		if len(b) > 5 {
			c := b[5]
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '?' {
				break
			}
		}
		end := bytes.Index(b, []byte("?>"))
		if end < 0 {
			break
		}
		b = bytes.TrimSpace(b[end+2:])
	}
	return b
}

func isPrewrappedXMLNotification(b []byte) bool {
	const pfx = "<notification"
	if !bytes.HasPrefix(b, []byte(pfx)) || len(b) <= len(pfx) {
		return false
	}
	switch b[len(pfx)] {
	case ' ', '\t', '\r', '\n', '>', '/':
		return true
	default:
		return false
	}
}

func formatNotificationPayload(format wireFormat, evTime time.Time, rawPayload []byte) []byte {
	ts := evTime.UTC().Format(time.RFC3339Nano)
	trimmed := bytes.TrimSpace(rawPayload)

	if format == formatXML {
		xmlBody := stripLeadingXMLProlog(trimmed)
		if isPrewrappedXMLNotification(xmlBody) {
			return xmlBody
		}
		var buf bytes.Buffer
		buf.WriteString(`<notification xmlns="`)
		buf.WriteString(netconfNotificationXMLNS)
		buf.WriteString(`"><eventTime>`)
		if len(xmlBody) > 0 && xmlBody[0] == '<' {
			buf.WriteString(ts)
			buf.WriteString(`</eventTime>`)
			buf.Write(xmlBody)
		} else if len(trimmed) > 0 {
			if obj, ok := unmarshalJSONObjectPreserveNumbers(trimmed); ok {
				xmlTS := ts
				renderMap := obj
				if notifRaw, ok := obj["ietf-restconf:notification"]; ok && len(obj) == 1 {
					if notifMap, isMap := notifRaw.(map[string]any); isMap {
						if et, ok := notifMap["eventTime"].(string); ok && et != "" {
							xmlTS = et
						}
						cleaned := make(map[string]any, len(notifMap))
						for k, v := range notifMap {
							if k != "eventTime" {
								cleaned[k] = v
							}
						}
						renderMap = cleaned
					}
				}
				_ = xml.EscapeText(&buf, []byte(xmlTS))
				buf.WriteString(`</eventTime>`)
				writeJSONMapAsXML(&buf, renderMap)
			} else {
				buf.WriteString(ts)
				buf.WriteString(`</eventTime><event>`)
				_ = xml.EscapeText(&buf, trimmed)
				buf.WriteString(`</event>`)
			}
		} else {
			buf.WriteString(ts)
			buf.WriteString(`</eventTime>`)
		}
		buf.WriteString(`</notification>`)
		return buf.Bytes()
	}

	if obj, ok := unmarshalJSONObjectPreserveNumbers(trimmed); ok {
		if notifRaw, ok := obj["ietf-restconf:notification"]; ok {
			if notifMap, isMap := notifRaw.(map[string]any); isMap {
				if _, hasET := notifMap["eventTime"]; !hasET {
					cloned := make(map[string]any, len(notifMap)+1)
					for k, v := range notifMap {
						cloned[k] = v
					}
					cloned["eventTime"] = ts
					out, _ := json.Marshal(map[string]any{"ietf-restconf:notification": cloned})
					return out
				}
			}
			out, _ := json.Marshal(obj)
			return out
		}
		inner := make(map[string]any, len(obj)+1)
		inner["eventTime"] = ts
		for k, v := range obj {
			inner[k] = v
		}
		out, _ := json.Marshal(map[string]any{
			"ietf-restconf:notification": inner,
		})
		return out
	}

	out, _ := json.Marshal(map[string]any{
		"ietf-restconf:notification": map[string]any{
			"eventTime": ts,
			"data":      string(trimmed),
		},
	})
	return out
}

func isValidXMLNCName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if r == ':' {
			return false
		}
		isStart := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' ||
			(r >= 0xC0 && r <= 0xD6) || (r >= 0xD8 && r <= 0xF6) || (r >= 0xF8 && r <= 0x2FF) ||
			(r >= 0x370 && r <= 0x37D) || (r >= 0x37F && r <= 0x1FFF) || (r >= 0x200C && r <= 0x200D) ||
			(r >= 0x2070 && r <= 0x218F) || (r >= 0x2C00 && r <= 0x2FEF) || (r >= 0x3001 && r <= 0xD7FF) ||
			(r >= 0xF900 && r <= 0xFDCF) || (r >= 0xFDF0 && r <= 0xFFFD) || (r >= 0x10000 && r <= 0xEFFFF)
		if i == 0 {
			if !isStart {
				return false
			}
			continue
		}
		if !isStart && !(r >= '0' && r <= '9') && r != '-' && r != '.' && r != 0xB7 &&
			!(r >= 0x0300 && r <= 0x036F) && !(r >= 0x203F && r <= 0x2040) {
			return false
		}
	}
	return true
}

func writeJSONMapAsXML(buf *bytes.Buffer, m map[string]any) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		writeJSONValueAsXMLElement(buf, k, m[k])
	}
}

func writeJSONValueAsXMLElement(buf *bytes.Buffer, rawKey string, v any) {
	if arr, isArr := v.([]any); isArr {
		for _, elem := range arr {
			writeJSONValueAsXMLElement(buf, rawKey, elem)
		}
		return
	}

	local := yangLocalName(rawKey)
	validTag := isValidXMLNCName(local)
	if validTag {
		buf.WriteByte('<')
		buf.WriteString(local)
		buf.WriteByte('>')
	} else {
		buf.WriteString(`<field name="`)
		_ = xml.EscapeText(buf, []byte(rawKey))
		buf.WriteString(`">`)
	}

	switch child := v.(type) {
	case map[string]any:
		writeJSONMapAsXML(buf, child)
	case nil:
	default:
		_ = xml.EscapeText(buf, []byte(stringifyJSONScalar(child)))
	}

	if validTag {
		buf.WriteString(`</`)
		buf.WriteString(local)
		buf.WriteByte('>')
	} else {
		buf.WriteString(`</field>`)
	}
}
