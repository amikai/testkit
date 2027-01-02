package netconftest

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	baseNS  = "urn:ietf:params:xml:ns:netconf:base:1.0"
	notifNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"

	// capValidate10 is the RFC 4741 version of CapValidate. It has the same
	// <validate> operation.
	capValidate10 = "urn:ietf:params:netconf:capability:validate:1.0"

	withDefaultsNS  = "urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults"
	capWithDefaults = "urn:ietf:params:netconf:capability:with-defaults:1.0"
)

// ErrorType is the error-type of an rpc-error (RFC 6241 §4.3).
type ErrorType string

// The error-type values defined by RFC 6241 §4.3.
const (
	ErrorTypeTransport   ErrorType = "transport"
	ErrorTypeRPC         ErrorType = "rpc"
	ErrorTypeProtocol    ErrorType = "protocol"
	ErrorTypeApplication ErrorType = "application"
)

// ErrorTag is the error-tag of an rpc-error (RFC 6241 Appendix A).
type ErrorTag string

// The error-tag values defined by RFC 6241 Appendix A.
const (
	ErrorTagInUse                 ErrorTag = "in-use"
	ErrorTagInvalidValue          ErrorTag = "invalid-value"
	ErrorTagTooBig                ErrorTag = "too-big"
	ErrorTagMissingAttribute      ErrorTag = "missing-attribute"
	ErrorTagBadAttribute          ErrorTag = "bad-attribute"
	ErrorTagUnknownAttribute      ErrorTag = "unknown-attribute"
	ErrorTagMissingElement        ErrorTag = "missing-element"
	ErrorTagBadElement            ErrorTag = "bad-element"
	ErrorTagUnknownElement        ErrorTag = "unknown-element"
	ErrorTagUnknownNamespace      ErrorTag = "unknown-namespace"
	ErrorTagAccessDenied          ErrorTag = "access-denied"
	ErrorTagLockDenied            ErrorTag = "lock-denied"
	ErrorTagResourceDenied        ErrorTag = "resource-denied"
	ErrorTagRollbackFailed        ErrorTag = "rollback-failed"
	ErrorTagDataExists            ErrorTag = "data-exists"
	ErrorTagDataMissing           ErrorTag = "data-missing"
	ErrorTagOperationNotSupported ErrorTag = "operation-not-supported"
	ErrorTagOperationFailed       ErrorTag = "operation-failed"
	ErrorTagMalformedMessage      ErrorTag = "malformed-message"
)

// ErrorSeverity is the error-severity of an rpc-error.
type ErrorSeverity string

// The error-severity values defined by RFC 6241 §4.3.
const (
	SeverityError   ErrorSeverity = "error"
	SeverityWarning ErrorSeverity = "warning"
)

// RPCError is one <rpc-error> element of an rpc-reply.
type RPCError struct {
	Type     ErrorType
	Tag      ErrorTag
	Severity ErrorSeverity // empty means SeverityError
	AppTag   string        // error-app-tag, omitted when empty
	Path     string        // error-path, omitted when empty
	Message  string        // error-message, omitted when empty
	Info     string        // raw well-formed XML placed inside error-info, omitted when empty; malformed XML panics in [Request.ReplyError]
}

// Error implements the error interface.
func (e RPCError) Error() string {
	msg := "netconftest: rpc-error " + string(e.Tag)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

func (e RPCError) validate() error {
	if e.Type == "" || e.Tag == "" {
		return errors.New("netconftest: RPCError requires Type and Tag")
	}
	if e.Info != "" {
		if err := checkFragment(e.Info); err != nil {
			return fmt.Errorf("netconftest: RPCError.Info: %w", err)
		}
	}
	return nil
}

func (e RPCError) appendXML(b []byte, nsAttr string) []byte {
	sev := e.Severity
	if sev == "" {
		sev = SeverityError
	}
	b = append(b, "<rpc-error"+nsAttr+">"...)
	b = appendTextElem(b, "error-type", string(e.Type))
	b = appendTextElem(b, "error-tag", string(e.Tag))
	b = appendTextElem(b, "error-severity", string(sev))
	if e.AppTag != "" {
		b = appendTextElem(b, "error-app-tag", e.AppTag)
	}
	if e.Path != "" {
		b = appendTextElem(b, "error-path", e.Path)
	}
	if e.Message != "" {
		b = append(b, `<error-message xml:lang="en">`...)
		b = appendEscaped(b, e.Message)
		b = append(b, "</error-message>"...)
	}
	if e.Info != "" {
		b = append(b, "<error-info>"...)
		b = append(b, e.Info...)
		b = append(b, "</error-info>"...)
	}
	return append(b, "</rpc-error>"...)
}

func appendTextElem(b []byte, name, text string) []byte {
	b = append(b, '<')
	b = append(b, name...)
	b = append(b, '>')
	b = appendEscaped(b, text)
	b = append(b, "</"...)
	b = append(b, name...)
	return append(b, '>')
}

func escapeString(s string) string { return string(appendEscaped(nil, s)) }

func appendEscaped(b []byte, s string) []byte {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return append(b, buf.Bytes()...)
}

// checkFragment reports whether s is well-formed XML content: any mix of
// elements and character data that validateDocument accepts once wrapped in
// a parent element.
func checkFragment(s string) error {
	return validateDocument([]byte("<x>" + s + "</x>"))
}

const (
	xmlNS   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNS = "http://www.w3.org/2000/xmlns/"
)

// validateDocument checks the structural rules encoding/xml skips: exactly
// one root element with matching tags, no DTD or other directive (RFC 6241
// §3.2), no XML declaration after the start, declared prefixes, no duplicate
// attributes, and only XML white space outside the root.
func validateDocument(doc []byte) error {
	d := xml.NewDecoder(bytes.NewReader(doc))
	var stack []string // qualified names of the open elements
	scope := nsScope{uris: map[string]string{"": "", "xml": xmlNS}}
	roots := 0
	for {
		off := d.InputOffset()
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		depth := len(stack)
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				if roots++; roots > 1 {
					return errors.New("more than one root element")
				}
			}
			qname := qualified(t.Name)
			if strings.IndexByte(t.Name.Local, ':') >= 0 {
				return fmt.Errorf("invalid QName <%s>", qname)
			}
			for _, a := range t.Attr {
				if err := validateNamespaceAttr(a); err != nil {
					return fmt.Errorf("on <%s>: %w", qname, err)
				}
			}
			stack = append(stack, qname)
			scope.push(t)
			if _, ok := scope.uris[t.Name.Space]; !ok {
				return fmt.Errorf("undeclared prefix %q on <%s>", t.Name.Space, qname)
			}
			seen := make(map[xml.Name]bool)
			for _, a := range t.Attr {
				if strings.IndexByte(a.Name.Local, ':') >= 0 {
					return fmt.Errorf("invalid attribute QName %s on <%s>", qualified(a.Name), qname)
				}
				key := xml.Name{Local: a.Name.Local}
				switch {
				case a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns"):
					key.Space = xmlnsNS
				case a.Name.Space != "":
					uri, ok := scope.uris[a.Name.Space]
					if !ok {
						return fmt.Errorf("undeclared prefix %q on attribute %s", a.Name.Space, qualified(a.Name))
					}
					key.Space = uri
				}
				if seen[key] {
					return fmt.Errorf("duplicate attribute %s on <%s>", qualified(a.Name), qname)
				}
				seen[key] = true
			}
		case xml.EndElement:
			if depth == 0 || stack[depth-1] != qualified(t.Name) {
				return fmt.Errorf("unexpected end tag </%s>", qualified(t.Name))
			}
			stack = stack[:depth-1]
			scope.pop()
		case xml.CharData:
			if depth == 0 && !isXMLSpace(doc[off:d.InputOffset()]) {
				return errors.New("content outside the root element")
			}
		case xml.Directive:
			return errors.New("DTDs and other directives are not allowed")
		case xml.ProcInst:
			if strings.EqualFold(t.Target, "xml") {
				if off != 0 {
					return errors.New("XML declaration not at the start")
				}
				if t.Target != "xml" {
					return fmt.Errorf("invalid XML declaration target %q", t.Target)
				}
			}
		}
	}
	if len(stack) != 0 {
		return io.ErrUnexpectedEOF
	}
	if roots == 0 {
		return errors.New("no root element")
	}
	return nil
}

func validateNamespaceAttr(a xml.Attr) error {
	switch {
	case a.Name.Space == "" && a.Name.Local == "xmlns":
		switch a.Value {
		case xmlNS:
			return fmt.Errorf("namespace %q cannot be declared as the default namespace", xmlNS)
		case xmlnsNS:
			return fmt.Errorf("namespace %q cannot be declared as the default namespace", xmlnsNS)
		}
	case a.Name.Space == "xmlns":
		prefix := a.Name.Local
		switch {
		case prefix == "" || strings.IndexByte(prefix, ':') >= 0:
			return fmt.Errorf("invalid namespace prefix %q", prefix)
		case prefix == "xmlns":
			return errors.New("prefix \"xmlns\" must not be declared")
		case a.Value == "":
			return fmt.Errorf("prefix %q cannot be bound to an empty namespace name in XML 1.0", prefix)
		case a.Value == xmlnsNS:
			return fmt.Errorf("namespace %q cannot be bound to prefix %q", xmlnsNS, prefix)
		case prefix == "xml" && a.Value != xmlNS:
			return fmt.Errorf("prefix \"xml\" must be bound to %q, got %q", xmlNS, a.Value)
		case prefix != "xml" && a.Value == xmlNS:
			return fmt.Errorf("namespace %q cannot be bound to prefix %q", xmlNS, prefix)
		}
	}
	return nil
}

// nsScope tracks the namespace declarations in scope while walking a
// document. Lookups do not depend on the depth, so deeply nested input stays
// linear.
type nsScope struct {
	uris map[string]string // keyed by prefix, "" for the default namespace
	undo [][]nsBinding     // per open element, what its declarations replaced
}

type nsBinding struct {
	prefix, uri string
	declared    bool
}

func (s *nsScope) push(t xml.StartElement) {
	var undo []nsBinding
	for prefix, uri := range nsDecls(t) {
		old, ok := s.uris[prefix]
		undo = append(undo, nsBinding{prefix, old, ok})
		s.uris[prefix] = uri
	}
	s.undo = append(s.undo, undo)
}

func (s *nsScope) pop() {
	last := len(s.undo) - 1
	for _, b := range s.undo[last] {
		if b.declared {
			s.uris[b.prefix] = b.uri
		} else {
			delete(s.uris, b.prefix)
		}
	}
	s.undo = s.undo[:last]
}

func qualified(n xml.Name) string {
	if n.Space == "" {
		return n.Local
	}
	return n.Space + ":" + n.Local
}

// isXMLSpace reports whether raw holds only the XML S characters. It looks at
// raw bytes, so CDATA sections and character references do not count.
func isXMLSpace(raw []byte) bool {
	for _, c := range raw {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return false
		}
	}
	return true
}

// parsedRPC is one received <rpc> message.
type parsedRPC struct {
	raw       []byte
	env       envelope
	messageID string
	op        xml.Name
	body      []byte // the raw operation element
	params    opParams
	children  []xml.Name // the direct children of the operation element
}

type emptyElem struct {
	Inner []byte `xml:",innerxml"`
}

// opParams collects the parameters of the built-in operations. Names match
// by namespace URI, so prefixed and default-namespace clients both work.
// Look-alike elements from other namespaces are not decoded here;
// checkChildrenLocked refuses them.
type opParams struct {
	Source           []datastoreRef `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 source"`
	Target           []datastoreRef `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 target"`
	SessionID        []string       `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 session-id"`
	Confirmed        []emptyElem    `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 confirmed"`
	ConfirmTimeout   []string       `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 confirm-timeout"`
	Persist          []string       `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 persist"`
	PersistID        []string       `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 persist-id"`
	Stream           *string        `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 stream"`
	StartTime        *string        `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 startTime"`
	StopTime         *string        `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 stopTime"`
	DefaultOperation *string        `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 default-operation"`
	TestOption       *string        `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 test-option"`
	ErrorOption      *string        `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 error-option"`
	URL              *emptyElem     `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 url"`
	Config           *emptyElem     `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 config"`
}

// datastoreRef is a <source> or <target> holding one datastore name element,
// an inline <config>, or a <url>.
type datastoreRef struct {
	Children []struct {
		XMLName xml.Name
		Inner   []byte `xml:",innerxml"`
	} `xml:",any"`
}

// name returns the single child's local name, or "{ns}local" for a child
// outside the base namespace, which matches no datastore.
func (r *datastoreRef) name() (string, []byte, bool) {
	if r == nil || len(r.Children) != 1 {
		return "", nil, false
	}
	c := r.Children[0]
	if c.XMLName.Space != baseNS {
		return "{" + c.XMLName.Space + "}" + c.XMLName.Local, nil, true
	}
	return c.XMLName.Local, c.Inner, true
}

// namespaceScope returns the namespace declarations in scope inside the
// element reached by path, expanded names from the root, keyed by prefix
// with "" for the default namespace.
func namespaceScope(doc []byte, path ...xml.Name) map[string]string {
	d := xml.NewDecoder(bytes.NewReader(doc))
	// An absent default namespace is recorded as "" so lifted elements get
	// xmlns="" instead of inheriting a new default.
	scope := nsScope{uris: map[string]string{"": ""}}
	depth, matched := 0, 0
	for {
		tok, err := d.RawToken()
		if err != nil {
			return nil
		}
		switch t := tok.(type) {
		case xml.StartElement:
			scope.push(t)
			depth++
			name := xml.Name{Space: scope.uris[t.Name.Space], Local: t.Name.Local}
			if matched == depth-1 && matched < len(path) && name == path[matched] {
				matched++
			}
			if matched == len(path) && depth == len(path) {
				return scope.uris
			}
		case xml.EndElement:
			if depth > 0 {
				scope.pop()
				depth--
			}
			matched = min(matched, depth)
		}
	}
}

// nsDecls returns the namespace declarations on start element t, keyed by
// prefix with "" for the default namespace.
func nsDecls(t xml.StartElement) map[string]string {
	decls := make(map[string]string)
	for _, a := range t.Attr {
		switch {
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			decls[""] = a.Value
		case a.Name.Space == "xmlns":
			decls[a.Name.Local] = a.Value
		}
	}
	return decls
}

// withNamespaces adds every declaration in scope to each top-level element
// of fragment that does not declare that prefix itself, so the fragment
// keeps its meaning once lifted out of its document.
func withNamespaces(fragment []byte, scope map[string]string) []byte {
	if len(scope) == 0 {
		return fragment
	}
	prefixes := slices.Sorted(maps.Keys(scope))
	d := xml.NewDecoder(bytes.NewReader(fragment))
	var out []byte
	last, depth := 0, 0
	for {
		off := int(d.InputOffset())
		tok, err := d.RawToken()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				own := make(map[string]bool)
				for _, a := range t.Attr {
					switch {
					case a.Name.Space == "" && a.Name.Local == "xmlns":
						own[""] = true
					case a.Name.Space == "xmlns":
						own[a.Name.Local] = true
					}
				}
				qname := t.Name.Local
				if t.Name.Space != "" {
					qname = t.Name.Space + ":" + qname
				}
				nameEnd := off + 1 + len(qname)
				out = append(out, fragment[last:nameEnd]...)
				for _, p := range prefixes {
					if own[p] {
						continue
					}
					attr := "xmlns"
					if p != "" {
						attr += ":" + p
					}
					out = append(out, ' ')
					out = append(out, attr...)
					out = append(out, `="`...)
					out = appendEscaped(out, scope[p])
					out = append(out, '"')
				}
				last = nameEnd
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
	return append(out, fragment[last:]...)
}

// rpcParseError is a message that is well-framed but not a usable <rpc>.
// rpcErr is sent back in env, the zero envelope when no <rpc> tag was seen.
type rpcParseError struct {
	env    envelope
	rpcErr RPCError
}

func (e *rpcParseError) Error() string { return string(e.rpcErr.Tag) + ": " + e.rpcErr.Message }

func malformed(format string, args ...any) *rpcParseError {
	return &rpcParseError{rpcErr: RPCError{
		Type:    ErrorTypeRPC,
		Tag:     ErrorTagMalformedMessage,
		Message: fmt.Sprintf(format, args...),
	}}
}

func parseRPC(raw []byte) (*parsedRPC, error) {
	// Clients such as scrapligo leave a newline between messages, so XML
	// white space before the document, like a byte order mark, is ignored.
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	raw = bytes.TrimLeft(raw, " \t\r\n")
	if err := validateDocument(raw); err != nil {
		return nil, malformed("%v", err)
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	rpcStart, startOff, endOff, err := nextStart(d, raw)
	if err != nil {
		return nil, malformed("%v", err)
	}
	if rpcStart.Name.Local != "rpc" || rpcStart.Name.Space != baseNS {
		return nil, malformed("root element is {%s}%s, want {%s}rpc", rpcStart.Name.Space, rpcStart.Name.Local, baseNS)
	}
	env := replyEnvelope(raw[startOff:endOff])
	p := &parsedRPC{raw: raw, env: env}
	fail := func(e RPCError) error {
		return &rpcParseError{env: env, rpcErr: e}
	}

	hasID := false
	for _, a := range rpcStart.Attr {
		// RFC 6241 Appendix B: message-id is an unqualified attribute.
		if a.Name.Local == "message-id" && a.Name.Space == "" {
			p.messageID, hasID = a.Value, true
		}
	}
	if !hasID {
		return nil, fail(RPCError{
			Type:    ErrorTypeRPC,
			Tag:     ErrorTagMissingAttribute,
			Message: "rpc has no message-id attribute",
			Info:    "<bad-attribute>message-id</bad-attribute><bad-element>rpc</bad-element>",
		})
	}

	opStart, opOff, _, err := nextStart(d, raw)
	if err != nil {
		if errors.Is(err, errEndElement) {
			return nil, fail(RPCError{
				Type: ErrorTypeProtocol, Tag: ErrorTagMissingElement,
				Message: "rpc has no operation element",
				Info:    "<bad-element>rpc</bad-element>",
			})
		}
		return nil, fail(malformed("%v", err).rpcErr)
	}
	p.op = opStart.Name
	if err := d.DecodeElement(&p.params, &opStart); err != nil {
		return nil, fail(malformed("%v", err).rpcErr)
	}
	p.body = raw[opOff:d.InputOffset()]
	if p.children, err = operationChildren(raw); err != nil {
		return nil, fail(malformed("%v", err).rpcErr)
	}

	// The rest must be </rpc> and then nothing but whitespace, so a request
	// with a second operation or broken trailing XML changes no state.
	extra, _, _, err := nextStart(d, raw)
	switch {
	case err == nil:
		return nil, fail(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagUnknownElement,
			Message: "rpc must contain exactly one operation",
			Info:    badElementInfo(extra.Name),
		})
	case !errors.Is(err, errEndElement):
		return nil, fail(malformed("%v", err).rpcErr)
	}
	return p, nil
}

// operationChildren returns the expanded names of the operation element's
// direct children. opParams cannot report them: it drops elements it has no
// field for and merges the parameters of every operation.
func operationChildren(raw []byte) ([]xml.Name, error) {
	d := xml.NewDecoder(bytes.NewReader(raw))
	if _, _, _, err := nextStart(d, raw); err != nil {
		return nil, err
	}
	op, _, _, err := nextStart(d, raw)
	if err != nil {
		return nil, err
	}
	var v struct {
		Children []struct{ XMLName xml.Name } `xml:",any"`
	}
	if err := d.DecodeElement(&v, &op); err != nil {
		return nil, err
	}
	var names []xml.Name
	for _, c := range v.Children {
		names = append(names, c.XMLName)
	}
	return names, nil
}

// badElementInfo renders error-info naming element n. bad-element is an
// xs:QName, so a name outside the base namespace gets a declared prefix.
// The base namespace is the default inside error-info, the xml prefix is
// predeclared, and a name in no namespace needs the default undeclared, so
// bad-element itself takes a prefix there.
func badElementInfo(n xml.Name) string {
	local := escapeString(n.Local)
	switch n.Space {
	case baseNS:
		return "<bad-element>" + local + "</bad-element>"
	case xmlNS, "xml":
		return "<bad-element>xml:" + local + "</bad-element>"
	case "":
		return `<nc:bad-element xmlns:nc="` + baseNS + `" xmlns="">` + local + "</nc:bad-element>"
	}
	return `<bad-element xmlns:x="` + escapeString(n.Space) + `">x:` + local + "</bad-element>"
}

var errEndElement = errors.New("end element before start element")

// nextStart returns the next start element, skipping whitespace, comments,
// processing instructions, and directives, with the byte range of its tag.
func nextStart(d *xml.Decoder, raw []byte) (xml.StartElement, int64, int64, error) {
	for {
		off := d.InputOffset()
		tok, err := d.Token()
		if err != nil {
			return xml.StartElement{}, 0, 0, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t.Copy(), off, d.InputOffset(), nil
		case xml.EndElement:
			return xml.StartElement{}, 0, 0, errEndElement
		case xml.CharData:
			if !isXMLSpace(raw[off:d.InputOffset()]) {
				return xml.StartElement{}, 0, 0, fmt.Errorf("unexpected text %q", t)
			}
		}
	}
}

// envelope is the rpc-reply wrapper for one request.
type envelope struct {
	open, close []byte
	// childNS is the namespace attribute reply children need: empty when the
	// <rpc> made the base namespace the default, as unprefixed requests do,
	// so children look like a device's reply.
	childNS string
}

func (e envelope) orDefault() envelope {
	if e.open == nil {
		return envelope{open: []byte(`<rpc-reply xmlns="` + baseNS + `">`), close: []byte("</rpc-reply>")}
	}
	return e
}

// replyEnvelope turns the raw <rpc ...> or <prefix:rpc ...> start tag into
// the matching rpc-reply tags, so every rpc attribute, namespace declarations
// included, is echoed as RFC 6241 §4.2 requires.
func replyEnvelope(start []byte) envelope {
	nameEnd := 1
	for nameEnd < len(start) && !isTagNameEnd(start[nameEnd]) {
		nameEnd++
	}
	qname := string(start[1:nameEnd]) + "-reply"
	rest := bytes.TrimSuffix(start[nameEnd:], []byte(">"))
	rest = bytes.TrimSuffix(rest, []byte("/"))
	env := envelope{
		open:  append(append([]byte("<"+qname), rest...), '>'),
		close: []byte("</" + qname + ">"),
	}
	if strings.Contains(qname, ":") {
		env.childNS = ` xmlns="` + baseNS + `"`
	}
	return env
}

func isTagNameEnd(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '>' || c == '/'
}

type replyKind uint8

const (
	replyOK replyKind = iota
	replyData
	replyErrors
	replyBody
)

// reply is the content of one rpc-reply.
type reply struct {
	kind    replyKind
	content string // replyData: inside <data>; replyBody: the whole body
	errors  []RPCError
}

func okReply() reply { return reply{kind: replyOK} }

func dataReply(content string) reply { return reply{kind: replyData, content: content} }

func errorReply(errs ...RPCError) reply { return reply{kind: replyErrors, errors: errs} }

func (r reply) render(env envelope) []byte {
	env = env.orDefault()
	b := append([]byte(nil), env.open...)
	switch r.kind {
	case replyOK:
		b = append(b, "<ok"+env.childNS+"/>"...)
	case replyData:
		b = append(b, "<data"+env.childNS+">"...)
		b = append(b, r.content...)
		b = append(b, "</data>"...)
	case replyErrors:
		for _, e := range r.errors {
			b = e.appendXML(b, env.childNS)
		}
	case replyBody:
		b = append(b, r.content...)
	}
	return append(b, env.close...)
}

func serverHello(caps []string, sessionID uint32) []byte {
	b := []byte(`<?xml version="1.0" encoding="UTF-8"?><hello xmlns="` + baseNS + `"><capabilities>`)
	for _, c := range caps {
		b = appendTextElem(b, "capability", c)
	}
	b = append(b, "</capabilities><session-id>"...)
	b = strconv.AppendUint(b, uint64(sessionID), 10)
	return append(b, "</session-id></hello>"...)
}

type clientHello struct {
	XMLName      xml.Name
	Capabilities []struct {
		List []string `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 capability"`
	} `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 capabilities"`
	SessionID *string `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 session-id"`
}

func parseClientHello(raw []byte) ([]string, error) {
	raw = bytes.TrimLeft(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), " \t\r\n")
	if err := validateDocument(raw); err != nil {
		return nil, fmt.Errorf("netconftest: client hello: %w", err)
	}
	var h clientHello
	if err := xml.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("netconftest: parse client hello: %w", err)
	}
	if h.XMLName.Local != "hello" || h.XMLName.Space != baseNS {
		return nil, fmt.Errorf("netconftest: first client message is {%s}%s, want hello", h.XMLName.Space, h.XMLName.Local)
	}
	if h.SessionID != nil {
		return nil, errors.New("netconftest: client hello contains session-id")
	}
	if len(h.Capabilities) != 1 {
		return nil, fmt.Errorf("netconftest: client hello has %d capabilities elements, want 1", len(h.Capabilities))
	}
	caps := make([]string, 0, len(h.Capabilities[0].List))
	for _, rawCap := range h.Capabilities[0].List {
		if c := strings.Trim(rawCap, " \t\r\n"); c != "" {
			caps = append(caps, c)
		}
	}
	return caps, nil
}

func notification(eventTime time.Time, event string) []byte {
	b := []byte(`<notification xmlns="` + notifNS + `"><eventTime>`)
	b = eventTime.UTC().AppendFormat(b, time.RFC3339Nano)
	b = append(b, "</eventTime>"...)
	b = append(b, event...)
	return append(b, "</notification>"...)
}
