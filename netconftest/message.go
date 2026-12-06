package netconftest

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	baseNS  = "urn:ietf:params:xml:ns:netconf:base:1.0"
	notifNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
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
	Info     string        // raw XML placed inside error-info, omitted when empty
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

// xmlDeclRE matches the XML declaration body; S is only space, tab, CR, LF.
var xmlDeclRE = regexp.MustCompile(`^[ \t\r\n]*version[ \t\r\n]*=[ \t\r\n]*("1\.[0-9]+"|'1\.[0-9]+')` +
	`([ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*("[A-Za-z][A-Za-z0-9._-]*"|'[A-Za-z][A-Za-z0-9._-]*'))?` +
	`([ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*("(yes|no)"|'(yes|no)'))?[ \t\r\n]*$`)

// checkQName rejects names that encoding/xml tokenizes but Namespaces in
// XML forbids, such as ":a" or "p:", which it reports as a local name
// containing a colon.
func checkQName(n xml.Name) error {
	if !isNCName(n.Local) || (n.Space != "" && !isNCName(n.Space)) {
		return fmt.Errorf("invalid qualified name %q", qualified(n))
	}
	return nil
}

// isNCName reports whether s matches the NCName production of Namespaces
// in XML: a Name (XML 1.0 §2.3) without colons.
func isNCName(s string) bool {
	for i, r := range s {
		if !isNameStartChar(r) && (i == 0 || !isNameChar(r)) {
			return false
		}
	}
	return s != ""
}

func isNameStartChar(r rune) bool {
	switch {
	case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z',
		r >= 0xC0 && r <= 0xD6, r >= 0xD8 && r <= 0xF6, r >= 0xF8 && r <= 0x2FF,
		r >= 0x370 && r <= 0x37D, r >= 0x37F && r <= 0x1FFF, r >= 0x200C && r <= 0x200D,
		r >= 0x2070 && r <= 0x218F, r >= 0x2C00 && r <= 0x2FEF, r >= 0x3001 && r <= 0xD7FF,
		r >= 0xF900 && r <= 0xFDCF, r >= 0xFDF0 && r <= 0xFFFD, r >= 0x10000 && r <= 0xEFFFF:
		return true
	}
	return false
}

func isNameChar(r rune) bool {
	switch {
	case isNameStartChar(r), r == '-', r == '.', r >= '0' && r <= '9', r == 0xB7,
		r >= 0x300 && r <= 0x36F, r >= 0x203F && r <= 0x2040:
		return true
	}
	return false
}

func isXMLChar(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD || (r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) || (r >= 0x10000 && r <= 0x10FFFF)
}

// checkCharRefs rejects numeric character references to code points that are
// not XML Chars, such as &#xD800;, which encoding/xml silently replaces. It
// skips comments, CDATA sections, and processing instructions, where "&#"
// is literal text.
func checkCharRefs(doc []byte) error {
	for i := 0; i < len(doc); {
		next := bytes.IndexAny(doc[i:], "<&")
		if next < 0 {
			return nil
		}
		i += next
		rest := doc[i:]
		var end string
		switch {
		case bytes.HasPrefix(rest, []byte("<!--")):
			end = "-->"
		case bytes.HasPrefix(rest, []byte("<![CDATA[")):
			end = "]]>"
		case bytes.HasPrefix(rest, []byte("<?")):
			end = "?>"
		case bytes.HasPrefix(rest, []byte("&#")):
			semi := bytes.IndexByte(rest, ';')
			if semi < 0 {
				return errors.New("unterminated character reference")
			}
			digits, base := string(rest[2:semi]), 10
			if strings.HasPrefix(digits, "x") {
				digits, base = digits[1:], 16
			}
			n, err := strconv.ParseUint(digits, base, 32)
			if err != nil || !isXMLChar(rune(n)) {
				return fmt.Errorf("character reference %s is not an XML Char", rest[:semi+1])
			}
			i += semi + 1
			continue
		default:
			i++
			continue
		}
		j := bytes.Index(rest, []byte(end))
		if j < 0 {
			return nil // the tokenizer reports the unterminated construct
		}
		i += j + len(end)
	}
	return nil
}

// checkChars rejects bytes that are not UTF-8 or not XML Chars anywhere in
// the document, including comments, which encoding/xml does not check.
func checkChars(doc []byte) error {
	for i := 0; i < len(doc); {
		if c := doc[i]; c < utf8.RuneSelf {
			if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
				return fmt.Errorf("character %U is not allowed in XML", rune(c))
			}
			i++
			continue
		}
		r, n := utf8.DecodeRune(doc[i:])
		switch {
		case r == utf8.RuneError && n <= 1:
			return fmt.Errorf("invalid UTF-8 at byte %d", i)
		case !isXMLChar(r):
			return fmt.Errorf("character %U is not allowed in XML", r)
		}
		i += n
	}
	return checkCharRefs(doc)
}

// checkAttrSeparation rejects a start tag where an attribute value is
// followed directly by another name, as in a="1"b="2", which encoding/xml
// accepts.
func checkAttrSeparation(tag []byte) error {
	var quote byte
	for i, c := range tag {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
				if i+1 < len(tag) && !isXMLSpace(tag[i+1:i+2]) && tag[i+1] != '/' && tag[i+1] != '>' {
					return errors.New("attributes must be separated by white space")
				}
			}
		case c == '"' || c == '\'':
			quote = c
		}
	}
	return nil
}

// checkBinding enforces the reserved prefixes and namespaces of Namespaces
// in XML §3.
func checkBinding(prefix, uri string) error {
	switch {
	case prefix == "xmlns":
		return errors.New("the xmlns prefix cannot be declared")
	case uri == xmlnsNS:
		return errors.New("the xmlns namespace cannot be bound")
	case prefix == "xml" && uri != xmlNS, prefix != "xml" && uri == xmlNS:
		return errors.New("the xml prefix and namespace must be bound to each other")
	case prefix != "" && uri == "":
		return fmt.Errorf("prefix %q bound to an empty namespace", prefix)
	}
	return nil
}

// validateDocument checks the well-formedness rules that encoding/xml leaves
// out, so the server never stores or echoes XML that stricter parsers such
// as libxml2 reject: exactly one root element with matching tags, no DTD or
// other directive (RFC 6241 §3.2), an XML declaration only at the start, no
// duplicate attributes, every prefix declared, and only XML white space
// outside the root. Element and attribute names are first tokenized by
// encoding/xml, which uses the XML 1.0 Fourth Edition name characters, so
// names using characters added in the Fifth Edition are rejected.
func validateDocument(doc []byte) error {
	if err := checkChars(doc); err != nil {
		return err
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	type frame struct {
		qname string
		decls map[string]string
	}
	stack := []frame{{decls: map[string]string{"xml": xmlNS}}}
	resolve := func(prefix string) (string, bool) {
		for i := len(stack) - 1; i >= 0; i-- {
			if uri, ok := stack[i].decls[prefix]; ok {
				return uri, true
			}
		}
		return "", prefix == ""
	}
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
		depth := len(stack) - 1
		switch t := tok.(type) {
		case xml.StartElement:
			if err := checkAttrSeparation(doc[off:d.InputOffset()]); err != nil {
				return err
			}
			if depth == 0 {
				if roots++; roots > 1 {
					return errors.New("more than one root element")
				}
			}
			if err := checkQName(t.Name); err != nil {
				return err
			}
			if t.Name.Space == "xmlns" {
				return fmt.Errorf("element <%s> uses the reserved xmlns prefix", qualified(t.Name))
			}
			f := frame{qname: qualified(t.Name), decls: make(map[string]string)}
			for _, a := range t.Attr {
				if err := checkQName(a.Name); err != nil {
					return err
				}
				prefix := ""
				switch {
				case a.Name.Space == "" && a.Name.Local == "xmlns":
				case a.Name.Space == "xmlns":
					prefix = a.Name.Local
				default:
					continue
				}
				// Declarations are compared after attribute-value
				// normalization (XML 1.0 §3.3.3), as strict parsers do.
				uri := normalizedAttr(doc[off:d.InputOffset()], qualified(a.Name), a.Value)
				if err := checkBinding(prefix, uri); err != nil {
					return err
				}
				f.decls[prefix] = uri
			}
			stack = append(stack, f)
			if _, ok := resolve(t.Name.Space); !ok {
				return fmt.Errorf("undeclared prefix %q on <%s>", t.Name.Space, f.qname)
			}
			// Declarations are keyed under the xmlns namespace, which no
			// ordinary prefix may bind, so they cannot collide with
			// attributes.
			seen := make(map[xml.Name]bool)
			for _, a := range t.Attr {
				key := xml.Name{Local: a.Name.Local}
				switch {
				case a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns"):
					key.Space = xmlnsNS
				case a.Name.Space != "":
					uri, ok := resolve(a.Name.Space)
					if !ok {
						return fmt.Errorf("undeclared prefix %q on attribute %s", a.Name.Space, qualified(a.Name))
					}
					key.Space = uri
				}
				if seen[key] {
					return fmt.Errorf("duplicate attribute %s on <%s>", qualified(a.Name), f.qname)
				}
				seen[key] = true
			}
		case xml.EndElement:
			if depth == 0 || stack[depth].qname != qualified(t.Name) {
				return fmt.Errorf("unexpected end tag </%s>", qualified(t.Name))
			}
			stack = stack[:depth]
		case xml.CharData:
			if depth == 0 && !isXMLSpace(doc[off:d.InputOffset()]) {
				return errors.New("content outside the root element")
			}
		case xml.Directive:
			return errors.New("DTDs and other directives are not allowed")
		case xml.ProcInst:
			raw := doc[off:d.InputOffset()]
			if after := raw[2+len(t.Target):]; !bytes.HasPrefix(after, []byte("?>")) && !isXMLSpace(after[:1]) {
				return fmt.Errorf("processing instruction <?%s needs white space after its target", t.Target)
			}
			if !strings.EqualFold(t.Target, "xml") && !isNCName(t.Target) {
				return fmt.Errorf("invalid processing instruction target %q", t.Target)
			}
			if strings.EqualFold(t.Target, "xml") {
				switch {
				case off != 0:
					return errors.New("XML declaration not at the start")
				case t.Target != "xml" || !xmlDeclRE.Match(t.Inst):
					return fmt.Errorf("malformed XML declaration <?%s %s?>", t.Target, t.Inst)
				}
			}
		}
	}
	if len(stack) != 1 {
		return io.ErrUnexpectedEOF
	}
	if roots == 0 {
		return errors.New("no root element")
	}
	return nil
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
	children  []xml.Name // the operation element's child elements, in order
	text      bool       // the operation element holds character data
	body      []byte     // the raw operation element
	params    opParams
}

// opParams collects the parameters of the built-in operations. Names match
// by namespace URI, so prefixed and default-namespace clients both work and
// look-alike elements from other namespaces are ignored.
type opParams struct {
	Source     *datastoreRef `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 source"`
	Target     *datastoreRef `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 target"`
	SessionID  *leaf         `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 session-id"`
	Stream     *leaf         `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 stream"`
	StartTime  *leaf         `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 startTime"`
	StopTime   *leaf         `xml:"urn:ietf:params:xml:ns:netconf:notification:1.0 stopTime"`
	URL        *leaf         `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 url"`
	Config     *struct{}     `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 config"`
	TestOption *leaf         `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 test-option"`
	DefaultOp  *leaf         `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 default-operation"`
	ErrorOpt   *leaf         `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 error-option"`
}

// leaf is a parameter of simple type. encoding/xml would decode a string
// field by concatenating the text of any child elements, so leaf records
// whether the element had children, which a simple type may not.
type leaf struct {
	text   string
	nested bool
}

func (l *leaf) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.CharData:
			l.text += string(t)
		case xml.StartElement:
			l.nested = true
			if err := d.Skip(); err != nil {
				return err
			}
		case xml.EndElement:
			return nil
		}
	}
}

// value returns the leaf's text with XML white space trimmed, or a
// bad-element error naming elem if it had child elements.
func (l *leaf) value(elem xml.Name) (string, *RPCError) {
	if l.nested {
		return "", &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagBadElement,
			Message: elem.Local + " must contain only text",
			Info:    badElementInfo(elem),
		}
	}
	return strings.Trim(l.text, " \t\r\n"), nil
}

// raw returns the leaf's text unchanged, for xs:string values whose white
// space is significant, or a bad-element error if it had child elements.
func (l *leaf) raw(elem xml.Name) (string, *RPCError) {
	if _, rerr := l.value(elem); rerr != nil {
		return "", rerr
	}
	return l.text, nil
}

// enumValue returns the leaf's text if it is exactly one of allowed, or
// an rpc-error: bad-element for child elements, invalid-value otherwise.
func (l *leaf) enumValue(elem xml.Name, allowed ...string) (string, *RPCError) {
	// An enumeration's lexical form is exactly its name (RFC 6020 §9.6.1).
	v, rerr := l.raw(elem)
	if rerr != nil {
		return "", rerr
	}
	if !slices.Contains(allowed, v) {
		return "", &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagInvalidValue,
			Message: strconv.Quote(v) + " is not a valid " + elem.Local,
			Info:    badElementInfo(elem),
		}
	}
	return v, nil
}

func baseName(local string) xml.Name  { return xml.Name{Space: baseNS, Local: local} }
func notifName(local string) xml.Name { return xml.Name{Space: notifNS, Local: local} }

// datastoreRef is a <source> or <target> holding one datastore name element,
// an inline <config>, or a <url>.
type datastoreRef struct {
	Text     string `xml:",chardata"`
	Children []struct {
		XMLName xml.Name
		Inner   []byte `xml:",innerxml"`
	} `xml:",any"`
}

// check rejects text inside <source> or <target> itself, and content inside
// a datastore selector, which RFC 6241 defines as an empty element.
func (r *datastoreRef) check(elem string) *RPCError {
	bad := func(what string) *RPCError {
		return &RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagBadElement,
			Message: what + " must be empty",
			Info:    "<bad-element>" + escapeString(what) + "</bad-element>",
		}
	}
	if r == nil {
		return nil
	}
	if strings.Trim(r.Text, " \t\r\n") != "" || len(r.Children) > 1 {
		return bad(elem)
	}
	if name, inner, ok := r.name(); ok && isDatastoreName(name) && !isEmptyContent(inner) {
		return bad(name)
	}
	return nil
}

// isEmptyContent reports whether raw element content holds nothing but XML
// white space, comments, and processing instructions, which an empty element
// may contain.
func isEmptyContent(inner []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(inner))
	for {
		off := d.InputOffset()
		tok, err := d.RawToken()
		if err != nil {
			return errors.Is(err, io.EOF)
		}
		switch tok.(type) {
		case xml.Comment, xml.ProcInst:
		case xml.CharData:
			if !isXMLSpace(inner[off:d.InputOffset()]) {
				return false
			}
		default:
			return false
		}
	}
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
	var stack []map[string]string
	resolve := func(prefix string) string {
		for i := len(stack) - 1; i >= 0; i-- {
			if uri, ok := stack[i][prefix]; ok {
				return uri
			}
		}
		return ""
	}
	matched := 0
	for {
		off := d.InputOffset()
		tok, err := d.RawToken()
		if err != nil {
			return nil
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, declarations(doc[off:d.InputOffset()], t))
			name := xml.Name{Space: resolve(t.Name.Space), Local: t.Name.Local}
			if matched == len(stack)-1 && matched < len(path) && name == path[matched] {
				matched++
			}
			if matched == len(path) && len(stack) == len(path) {
				// An absent default namespace is recorded as "" so lifted
				// elements get xmlns="" instead of inheriting a new default.
				scope := map[string]string{"": ""}
				for _, m := range stack {
					maps.Copy(scope, m)
				}
				return scope
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			matched = min(matched, len(stack))
		}
	}
}

// declarations returns the namespace declarations of the start element t,
// whose raw bytes are tag, keyed by prefix with "" for the default. Values
// are normalized as XML 1.0 §3.3.3 requires, which encoding/xml does not do,
// so every consumer resolves the same URIs that validateDocument checked.
func declarations(tag []byte, t xml.StartElement) map[string]string {
	decls := make(map[string]string)
	for _, a := range t.Attr {
		switch {
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			decls[""] = normalizedAttr(tag, "xmlns", a.Value)
		case a.Name.Space == "xmlns":
			decls[a.Name.Local] = normalizedAttr(tag, "xmlns:"+a.Name.Local, a.Value)
		}
	}
	return decls
}

// childNames returns the expanded names of the root element's children, in
// order, resolved against normalized declarations.
func childNames(doc []byte) []xml.Name {
	d := xml.NewDecoder(bytes.NewReader(doc))
	var stack []map[string]string
	var names []xml.Name
	for {
		off := d.InputOffset()
		tok, err := d.RawToken()
		if err != nil {
			return names
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, declarations(doc[off:d.InputOffset()], t))
			if len(stack) == 2 {
				uri := ""
				if t.Name.Space == "xml" {
					uri = xmlNS // predeclared, never declared in the document
				}
				for i := len(stack) - 1; i >= 0 && uri == ""; i-- {
					if v, ok := stack[i][t.Name.Space]; ok {
						uri = v
						break
					}
				}
				names = append(names, xml.Name{Space: uri, Local: t.Name.Local})
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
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
	if hasID {
		p.messageID = normalizedAttr(raw[startOff:endOff], "message-id", p.messageID)
	}
	if !hasID {
		return nil, fail(RPCError{
			Type:    ErrorTypeRPC,
			Tag:     ErrorTagMissingAttribute,
			Message: "rpc has no message-id attribute",
			Info:    "<bad-attribute>message-id</bad-attribute><bad-element>rpc</bad-element>",
		})
	}
	// RFC 6241 Appendix B: messageIdType has maxLength 4095.
	if utf8.RuneCountInString(p.messageID) > 4095 {
		return nil, fail(RPCError{
			Type:    ErrorTypeRPC,
			Tag:     ErrorTagBadAttribute,
			Message: "message-id exceeds 4095 characters",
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
	// Operation names come from normalized declarations; encoding/xml's own
	// resolution keeps literal white space in namespace URIs.
	ops := childNames(raw)
	p.op = opStart.Name
	if len(ops) > 0 {
		p.op = ops[0]
	}
	if err := d.DecodeElement(&p.params, &opStart); err != nil {
		return nil, fail(malformed("%v", err).rpcErr)
	}
	p.body = raw[opOff:d.InputOffset()]
	p.children, p.text = inspectParameters(raw, opStart)

	// The rest must be </rpc> and then nothing but whitespace, so a request
	// with a second operation or broken trailing XML changes no state.
	extra, _, _, err := nextStart(d, raw)
	switch {
	case err == nil:
		if len(ops) > 1 {
			extra.Name = ops[1]
		}
		return nil, fail(RPCError{
			Type: ErrorTypeProtocol, Tag: ErrorTagUnknownElement,
			Message: "rpc must contain exactly one operation",
			Info:    badElementInfo(extra.Name),
		})
	case !errors.Is(err, errEndElement):
		return nil, fail(malformed("%v", err).rpcErr)
	}
	if _, _, _, err := nextStart(d, raw); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("content after </rpc>")
		}
		return nil, fail(malformed("%v", err).rpcErr)
	}
	return p, nil
}

// opParameters lists, for each built-in operation, the parameters it accepts
// from its own namespace (RFC 6241 Appendix C, RFC 5277 §2.1.1). Elements
// from other namespaces are extensions and pass through.
var opParameters = map[xml.Name][]string{
	{Space: baseNS, Local: "get"}:                  {"filter"},
	{Space: baseNS, Local: "get-config"}:           {"source", "filter"},
	{Space: baseNS, Local: "edit-config"}:          {"target", "default-operation", "test-option", "error-option", "config", "url"},
	{Space: baseNS, Local: "copy-config"}:          {"target", "source"},
	{Space: baseNS, Local: "delete-config"}:        {"target"},
	{Space: baseNS, Local: "lock"}:                 {"target"},
	{Space: baseNS, Local: "unlock"}:               {"target"},
	{Space: baseNS, Local: "commit"}:               nil, // :confirmed-commit is not implemented
	{Space: baseNS, Local: "discard-changes"}:      nil,
	{Space: baseNS, Local: "validate"}:             {"source"},
	{Space: baseNS, Local: "close-session"}:        nil,
	{Space: baseNS, Local: "kill-session"}:         {"session-id"},
	{Space: notifNS, Local: "create-subscription"}: {"stream", "filter", "startTime", "stopTime"},
}

// inspectParameters returns the names of the operation element's child
// elements in document order, and whether it holds non-white-space text.
// encoding/xml ignores unknown children and merges repeated ones, so the
// built-ins check these against the operation's parameters themselves.
func inspectParameters(raw []byte, op xml.StartElement) (children []xml.Name, text bool) {
	if _, builtin := opParameters[op.Name]; !builtin {
		return nil, false
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	if _, _, _, err := nextStart(d, raw); err != nil {
		return nil, false
	}
	start, _, _, err := nextStart(d, raw)
	if err != nil {
		return nil, false
	}
	var kids struct {
		Text string                       `xml:",chardata"`
		Any  []struct{ XMLName xml.Name } `xml:",any"`
	}
	if d.DecodeElement(&kids, &start) != nil {
		return nil, false
	}
	for _, k := range kids.Any {
		children = append(children, k.XMLName)
	}
	// Operations are element-only content (RFC 6241 Appendix B).
	return children, strings.Trim(kids.Text, " \t\r\n") != ""
}

// checkParameters returns the first child in the operation's namespace that
// is not in allowed, then the first allowed child that repeats.
func checkParameters(op xml.Name, children []xml.Name, allowed []string) (unknown, duplicate xml.Name) {
	seen := make(map[string]bool)
	for _, c := range children {
		if c.Space != op.Space {
			continue // extensions from other namespaces pass through
		}
		switch {
		case !slices.Contains(allowed, c.Local):
			if unknown.Local == "" {
				unknown = c
			}
		case seen[c.Local] && duplicate.Local == "":
			duplicate = c
		}
		seen[c.Local] = true
	}
	return unknown, duplicate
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
	case xmlNS:
		return "<bad-element>xml:" + local + "</bad-element>"
	case "":
		return `<nc:bad-element xmlns:nc="` + baseNS + `" xmlns="">` + local + "</nc:bad-element>"
	}
	return `<bad-element xmlns:x="` + escapeString(n.Space) + `">x:` + local + "</bad-element>"
}

// normalizedAttr returns the value of the unprefixed attribute name in the
// raw start tag after XML 1.0 §3.3.3 normalization: literal white space
// becomes a space (CRLF counts once), while characters from references
// stay. encoding/xml keeps literal tabs and newlines, so the raw text is
// re-read. decoded is returned if the attribute cannot be found.
func normalizedAttr(tag []byte, name, decoded string) string {
	i := 0
	for i < len(tag) && !isTagNameEnd(tag[i]) {
		i++
	}
	for i < len(tag) {
		for i < len(tag) && isXMLSpace(tag[i:i+1]) {
			i++
		}
		start := i
		for i < len(tag) && tag[i] != '=' && !isXMLSpace(tag[i:i+1]) && tag[i] != '>' && tag[i] != '/' {
			i++
		}
		attr := string(tag[start:i])
		for i < len(tag) && (isXMLSpace(tag[i:i+1]) || tag[i] == '=') {
			i++
		}
		if i >= len(tag) || (tag[i] != '"' && tag[i] != '\'') {
			return decoded
		}
		quote := tag[i]
		end := bytes.IndexByte(tag[i+1:], quote)
		if end < 0 {
			return decoded
		}
		value := tag[i+1 : i+1+end]
		i += end + 2
		if attr != name {
			continue
		}
		v := strings.ReplaceAll(string(value), "\r\n", " ")
		v = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(v)
		var holder struct {
			V string `xml:"v,attr"`
		}
		if xml.Unmarshal([]byte("<a v=\""+strings.ReplaceAll(v, "\"", "&quot;")+"\"/>"), &holder) != nil {
			return decoded
		}
		return holder.V
	}
	return decoded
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
	Text         string `xml:",chardata"`
	Capabilities []struct {
		Text string                       `xml:",chardata"`
		List []leaf                       `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 capability"`
		Any  []struct{ XMLName xml.Name } `xml:",any"`
	} `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 capabilities"`
	SessionID *string                      `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 session-id"`
	Any       []struct{ XMLName xml.Name } `xml:",any"`
}

// elementOnly reports whether text is XML white space and no child in the
// base namespace is undefined. Children from other namespaces are
// extensions.
func elementOnly(text string, others []struct{ XMLName xml.Name }) bool {
	if strings.Trim(text, " \t\r\n") != "" {
		return false
	}
	for _, o := range others {
		if o.XMLName.Space == baseNS {
			return false
		}
	}
	return true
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
	// RFC 6241 Appendix B: hello and capabilities have element-only content.
	if !elementOnly(h.Text, h.Any) || !elementOnly(h.Capabilities[0].Text, h.Capabilities[0].Any) {
		return nil, errors.New("netconftest: client hello has unexpected content")
	}
	caps := make([]string, 0, len(h.Capabilities[0].List))
	for _, l := range h.Capabilities[0].List {
		c, rerr := l.value(baseName("capability"))
		if rerr != nil {
			return nil, errors.New("netconftest: client hello capability contains elements")
		}
		if c != "" {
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
