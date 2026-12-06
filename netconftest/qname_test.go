package netconftest_test

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestBadElementQNameNamespaces(t *testing.T) {
	const xmlNS = "http://www.w3.org/XML/1998/namespace"
	const notifNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	for _, tc := range []struct {
		name, op, tag string
		want          xml.Name
	}{
		{"second_operation_no_namespace", `<get/><outside xmlns=""/>`, "unknown-element", xml.Name{Local: "outside"}},
		{"second_operation_xml_namespace", `<get/><xml:outside/>`, "unknown-element", xml.Name{Space: xmlNS, Local: "outside"}},
		{"duplicate_notification_parameter", `<create-subscription xmlns="` + notifNS + `"><stream/><stream/></create-subscription>`, "bad-element", xml.Name{Space: notifNS, Local: "stream"}},
		{"nested_notification_leaf", `<create-subscription xmlns="` + notifNS + `"><stream><bad/></stream></create-subscription>`, "bad-element", xml.Name{Space: notifNS, Local: "stream"}},
		{"missing_notification_parameter", `<create-subscription xmlns="` + notifNS + `"><stopTime>2025-01-01T00:00:00Z</stopTime></create-subscription>`, "missing-element", xml.Name{Space: notifNS, Local: "startTime"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			r := c.rpc(tc.op)
			r.err(t, tc.tag)
			if tc.want.Space == xmlNS {
				if !strings.Contains(r.raw, "xml:outside</") || strings.Contains(r.raw, `xmlns:x="`+xmlNS+`"`) {
					t.Errorf("reserved XML namespace requires the implicit xml prefix, reply = %s", r.raw)
				}
				return
			}
			if got := badElementQName(t, r.raw); got != tc.want {
				t.Errorf("bad-element expanded QName = %v, want %v, reply = %s", got, tc.want, r.raw)
			}
		})
	}
}

func TestRepeatedUnadvertisedTestOptionIsUnknown(t *testing.T) {
	s := netconftest.NewUnstartedServer()
	s.Capabilities = []string{netconftest.CapBase11, netconftest.CapWritableRunning}
	s.Start()
	t.Cleanup(s.Close)
	c := open(t, s)
	c.rpc(`<edit-config><target><running/></target><test-option>set</test-option><test-option>set</test-option><config/></edit-config>`).err(t, "unknown-element")
}

func TestHelloIsElementOnly(t *testing.T) {
	const caps = `<capability>` + netconftest.CapBase10 + `</capability>`
	for _, tc := range []struct{ name, body string }{
		{"hello_text", `unexpected<capabilities>` + caps + `</capabilities>`},
		{"capabilities_text", `<capabilities>unexpected` + caps + `</capabilities>`},
		{"unknown_base_element", `<capabilities>` + caps + `</capabilities><unexpected/>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := dial(t, srv)
			c.recv()
			c.send(`<hello xmlns="` + baseNS + `">` + tc.body + `</hello>`)
			c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
			if raw, err := c.recvErr(); err != io.EOF || len(srv.Sessions()) != 0 {
				t.Errorf("reply=%q, err=%v, sessions=%v; want EOF and no accepted session", raw, err, srv.Sessions())
			}
		})
	}
}

func TestTestOptionValueIsChecked(t *testing.T) {
	for _, tc := range []struct{ name, option string }{
		{"invalid_enum", `<test-option>unexpected</test-option>`},
		{"nested_element", `<test-option>set<unexpected/></test-option>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := netconftest.NewTestServer(t)
			c := open(t, s)
			r := c.rpc(`<edit-config><target><running/></target>` + tc.option + `<config/></edit-config>`)
			if len(r.Errors) == 0 {
				t.Errorf("invalid test-option %s returned success: %s", tc.option, r.raw)
			}
		})
	}
}

func TestMessageIDNormalizationKeepsRawEcho(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	const attrs = ` xmlns:nc="` + baseNS + `" nc:message-id="qualified" other='a>b'` +
		" message-id \t= \r\n ' a\t\r\nb&quot;c\"&#x9;&#xD;&#10;&amp;lt; '"
	c.send(`<nc:rpc` + attrs + `><nc:get/></nc:rpc>`)
	raw := c.recv()
	parseReply(t, raw).data(t)
	if !strings.HasPrefix(raw, `<nc:rpc-reply`+attrs+`>`) {
		t.Errorf("attributes changed in reply: %q", raw)
	}
	if got, want := srv.RPCs()[0].MessageID, " a  b\"c\"\t\r\n&lt; "; got != want {
		t.Errorf("MessageID = %q, want %q", got, want)
	}
}
