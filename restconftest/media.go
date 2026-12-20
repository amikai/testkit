package restconftest

import "strings"

// Standard RESTCONF media types (RFC 8040 §5.2, RFC 6415).
const (
	MediaTypeJSON     = "application/yang-data+json"
	MediaTypeXML      = "application/yang-data+xml"
	MediaTypeHostMeta = "application/xrd+xml"
)

type wireFormat uint8

const (
	formatJSON wireFormat = iota
	formatXML
)

func (f wireFormat) mediaType() string {
	if f == formatXML {
		return MediaTypeXML
	}
	return MediaTypeJSON
}

// negotiateAccept selects JSON or XML from an HTTP Accept header value.
// Empty Accept defaults to JSON per RFC 8040 §5.2.
func negotiateAccept(accept string) (wireFormat, bool) {
	accept = strings.TrimSpace(accept)
	if accept == "" {
		return formatJSON, true
	}
	bestFmt := formatJSON
	bestQ := -1.0
	bestSpec := -1
	for part := range strings.SplitSeq(accept, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		media := part
		q := 1.0
		if semi := strings.IndexByte(part, ';'); semi >= 0 {
			media = strings.TrimSpace(part[:semi])
			for param := range strings.SplitSeq(part[semi+1:], ";") {
				param = strings.TrimSpace(param)
				if strings.HasPrefix(strings.ToLower(param), "q=") {
					if parsed, ok := parseQValue(strings.TrimSpace(param[2:])); ok {
						q = parsed
					} else {
						q = 0
					}
				}
			}
		}
		if q <= 0 {
			continue
		}
		var cand wireFormat
		var spec int
		var matched bool
		switch strings.ToLower(media) {
		case MediaTypeJSON:
			cand, spec, matched = formatJSON, 3, true
		case MediaTypeXML:
			cand, spec, matched = formatXML, 3, true
		case "application/json":
			cand, spec, matched = formatJSON, 2, true
		case "application/xml", "text/xml":
			cand, spec, matched = formatXML, 2, true
		case "application/*":
			cand, spec, matched = formatJSON, 1, true
		case "*/*":
			cand, spec, matched = formatJSON, 0, true
		}
		if matched && (q > bestQ || (q == bestQ && spec > bestSpec)) {
			bestFmt = cand
			bestQ = q
			bestSpec = spec
		}
	}
	if bestQ < 0 {
		return formatJSON, false
	}
	return bestFmt, true
}

func parseQValue(s string) (float64, bool) {
	if s == "" || len(s) > 5 {
		return 0, false
	}
	if s == "1" || s == "1.0" || s == "1.00" || s == "1.000" {
		return 1.0, true
	}
	if s == "0" || s == "0.0" || s == "0.00" || s == "0.000" {
		return 0.0, true
	}
	if !strings.HasPrefix(s, "0.") || len(s) < 3 {
		return 0, false
	}
	frac := 0.0
	div := 10.0
	for i := 2; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		frac += float64(c-'0') / div
		div *= 10.0
	}
	return frac, true
}

func parseContentMediaType(ct string) string {
	ct = strings.TrimSpace(ct)
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return strings.ToLower(ct)
}
