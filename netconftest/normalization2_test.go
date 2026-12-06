package netconftest_test

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestCopyConfigKeepsNormalizedNamespaces(t *testing.T) {
	t.Run("valid_xml_becomes_malformed_duplicate_attr", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)

		// Literal TAB in xmlns:p normalizes to "urn:a " (space), while &#x9; in
		// xmlns:q stays "urn:a\t" (tab). Because the namespaces differ, p:k and
		// q:k are distinct attributes and the input is well-formed XML.
		copyRPC := "<copy-config><target><running/></target><source>" +
			"<config xmlns:p=\"urn:a\t\">" +
			"<p:item xmlns:q=\"urn:a&#x9;\" p:k=\"1\" q:k=\"2\"/>" +
			"</config></source></copy-config>"
		c.rpc(copyRPC).ok(t)

		stored := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)

		// The lifted config now declares both xmlns:p="urn:a&#x9;" and
		// xmlns:q="urn:a&#x9;", making p:k and q:k duplicate attributes.
		// Even netconftest's own SetConfig (checkFragment / validateDocument)
		// rejects it as malformed XML.
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("stored config %q fails well-formedness check: %v", stored, r)
			}
		}()
		srv.SetConfig(netconftest.Startup, stored)
	})

	t.Run("namespace_uri_silently_mutated", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)

		copyRPC := "<copy-config><target><running/></target><source>" +
			"<config xmlns:p=\"urn:a\t\" xmlns:q=\"urn:a\r\nb\">" +
			"<p:item/><q:item2/>" +
			"</config></source></copy-config>"
		c.rpc(copyRPC).ok(t)

		stored := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)
		d := xml.NewDecoder(strings.NewReader("<data>" + stored + "</data>"))
		gotNS := map[string]string{}
		for {
			tok, err := d.Token()
			if err != nil {
				break
			}
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local != "data" {
				gotNS[se.Name.Local] = se.Name.Space
			}
		}
		if gotNS["item"] != "urn:a " {
			t.Errorf("item namespace = %q, want %q (stored=%s)", gotNS["item"], "urn:a ", stored)
		}
		if gotNS["item2"] != "urn:a b" {
			t.Errorf("item2 namespace = %q, want %q (stored=%s)", gotNS["item2"], "urn:a b", stored)
		}
	})
}

func TestOperationNamespaceIsNormalized(t *testing.T) {
	t.Run("bad_element_second_operation", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc("<get/><p:extra xmlns:p=\"urn:a\t\"/>")
		r.err(t, "unknown-element")
		got := badElementQName(t, r.raw)
		want := xml.Name{Space: "urn:a ", Local: "extra"}
		if got != want {
			t.Errorf("bad-element QName = %+v, want %+v (raw=%s)", got, want, r.raw)
		}
	})

	t.Run("recorded_rpc_namespace", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		c.rpc("<p:custom xmlns:p=\"urn:a\t\"/>").err(t, "operation-not-supported")
		if got, want := srv.RPCs()[0].Namespace, "urn:a "; got != want {
			t.Errorf("RPC.Namespace = %q, want %q", got, want)
		}
	})
}

func TestEditConfigEnumKeepsWhitespace(t *testing.T) {
	cases := []struct {
		name string
		opt  string
	}{
		{"default-operation_spaces", `<default-operation> merge </default-operation>`},
		{"test-option_newlines", "<test-option>\nset\n</test-option>"},
		{"error-option_tabs", "<error-option>\tstop-on-error\t</error-option>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			r := c.rpc(`<edit-config><target><running/></target>` + tc.opt + `<config/></edit-config>`)
			if len(r.Errors) != 1 || r.Errors[0].Tag != "invalid-value" {
				t.Errorf("edit-config with padded %s: got %s, want invalid-value", tc.opt, r.raw)
			}
		})
	}
}
