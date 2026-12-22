package restconf_test

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
)

// Compare expanded names, not the choice of prefixes or the spelling of
// empty elements. Use encoding/xml's struct decoder independently of the server.
type refXMLNode struct {
	XMLName  xml.Name
	Attrs    []xml.Attr   `xml:",any,attr"`
	Text     string       `xml:",chardata"`
	Children []refXMLNode `xml:",any"`
}

func refParseXML(raw []byte) *refXMLNode {
	d := xml.NewDecoder(bytes.NewReader(raw))
	var root *refXMLNode
	for {
		token, err := d.Token()
		if err == io.EOF {
			return root
		}
		if err != nil {
			return nil
		}
		switch v := token.(type) {
		case xml.StartElement:
			if root != nil {
				return nil
			}
			root = new(refXMLNode)
			if d.DecodeElement(root, &v) != nil || !root.normalize(1) {
				return nil
			}
		case xml.CharData:
			if len(bytes.TrimSpace(v)) != 0 {
				return nil
			}
		}
	}
}

func (n *refXMLNode) normalize(depth int) bool {
	if depth > 256 {
		return false
	}
	attrs := n.Attrs
	n.Attrs = nil
	for _, a := range attrs {
		if a.Name.Space != "xmlns" && a.Name != (xml.Name{Local: "xmlns"}) {
			n.Attrs = append(n.Attrs, a)
		}
	}
	sort.Slice(n.Attrs, func(i, j int) bool {
		a, b := n.Attrs[i].Name, n.Attrs[j].Name
		if a.Space != b.Space {
			return a.Space < b.Space
		}
		return a.Local < b.Local
	})
	if len(n.Children) > 0 {
		n.Text = ""
	}
	for i := range n.Children {
		if !n.Children[i].normalize(depth + 1) {
			return false
		}
	}
	return true
}

func (n *refXMLNode) merge(p refXMLNode) {
	if len(p.Children) == 0 {
		if len(n.Children) == 0 || strings.TrimSpace(p.Text) != "" {
			n.Children = nil
			n.Text = p.Text
		}
		return
	}
	n.Text = ""
	// A unique child is a field. Repeated children form an ordered union.
	count := make(map[xml.Name]int)
	for _, child := range p.Children {
		count[child.XMLName]++
	}
	indices := make(map[xml.Name][]int)
	for i, child := range n.Children {
		indices[child.XMLName] = append(indices[child.XMLName], i)
	}
nextChild:
	for _, child := range p.Children {
		name := child.XMLName
		matches := indices[name]
		if len(matches) == 1 && count[name] == 1 {
			n.Children[matches[0]].merge(child)
			continue
		}
		for _, i := range matches {
			if reflect.DeepEqual(n.Children[i], child) {
				continue nextChild
			}
		}
		indices[name] = append(matches, len(n.Children))
		n.Children = append(n.Children, child)
	}
}

func (n *refXMLNode) depthTwo() *refXMLNode {
	out := *n
	out.Children = append([]refXMLNode(nil), n.Children...)
	for i := range out.Children {
		out.Children[i].Children = nil
	}
	return &out
}

func refCheckBody(got, raw []byte, merged *refXMLNode) error {
	if merged != nil {
		if !reflect.DeepEqual(refParseXML(got), merged) {
			return fmt.Errorf("XML = %q, want expanded tree %+v", got, merged)
		}
	} else if !bytes.Equal(got, raw) {
		return fmt.Errorf("body = %q, want %q", got, raw)
	}
	return nil
}
