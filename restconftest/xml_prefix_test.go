package restconftest

import (
	"testing"
)

func TestXMLTextPrefixSurvivesMove(t *testing.T) {
	t.Parallel()
	const entry = "example:interfaces/interface=eth0"
	const typeLeaf = `<type xmlns:ianaift="urn:ianaift">ianaift:ethernetCsmacd</type>`

	t.Run("nested GET", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetResource("example:interfaces", []byte(`<interfaces xmlns="urn:example" xmlns:ianaift="urn:ianaift" xmlns:un="urn:un">`+
			`<interface><name>eth0</name><type>ianaift:ethernetCsmacd</type><addr>fe80::1</addr></interface></interfaces>`))
		const want = `<interface xmlns="urn:example"><name>eth0</name>` + typeLeaf + `<addr>fe80::1</addr></interface>`
		if got, _ := srv.Resource(entry); string(got) != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	})

	for _, tc := range []struct{ name, media, body string }{
		{
			"plain PATCH", MediaTypeXML,
			`<e:interfaces xmlns:e="urn:example" xmlns:ianaift="urn:ianaift"><e:type>ianaift:ethernetCsmacd</e:type></e:interfaces>`,
		},
		{
			"YANG Patch", MediaTypeYANGPatchXML,
			`<yang-patch xmlns="` + yangPatchXMLNS + `" xmlns:ianaift="urn:ianaift"><patch-id>p</patch-id><edit><edit-id>e</edit-id>` +
				`<operation>merge</operation><target>/</target><value><interfaces xmlns="urn:example"><type>ianaift:ethernetCsmacd</type></interfaces></value></edit></yang-patch>`,
		},
	} {
		for seedName, seed := range map[string]string{"new leaf": "", "replaced leaf": "<type>old</type>"} {
			t.Run(tc.name+" "+seedName, func(t *testing.T) {
				srv := NewServer(t)
				srv.SetResource("example:interfaces", []byte(`<interfaces xmlns="urn:example">`+seed+`</interfaces>`))
				if resp, body := doRequest(t, srv, "PATCH", "/restconf/data/example:interfaces", tc.media, tc.body); resp.StatusCode/100 != 2 {
					t.Fatalf("PATCH = %d %s", resp.StatusCode, body)
				}
				const want = `<interfaces xmlns="urn:example">` + typeLeaf + `</interfaces>`
				if got, _ := srv.Resource("example:interfaces"); string(got) != want {
					t.Errorf("got  %s\nwant %s", got, want)
				}
			})
		}
	}

	t.Run("prefix bound to another namespace", func(t *testing.T) {
		srv := NewServer(t)
		srv.SetResource("example:box", []byte(`<p:box xmlns:p="urn:example"><p:type>old</p:type></p:box>`))
		if resp, body := doRequest(t, srv, "PATCH", "/restconf/data/example:box", MediaTypeXML,
			`<box xmlns="urn:example" xmlns:p="urn:ianaift"><type>p:up</type></box>`); resp.StatusCode != 204 {
			t.Fatalf("PATCH = %d %s", resp.StatusCode, body)
		}
		const want = `<p:box xmlns:p="urn:example"><type xmlns:p="urn:ianaift" xmlns="urn:example">p:up</type></p:box>`
		got, _ := srv.Resource("example:box")
		root, ok := parseXMLTree(got)
		if !ok || len(root.children) != 1 || root.children[0].start.Name.Space != "urn:example" || root.children[0].textPrefixes["p"] != "urn:ianaift" {
			t.Errorf("got %s, want the meaning of %s", got, want)
		}
	})
}
