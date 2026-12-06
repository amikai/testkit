package netconftest_test

import (
	"encoding/xml"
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

func TestReplyEchoesRawAttributes(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	const attrs = ` xmlns:nc="` + baseNS + `" nc:message-id="qualified" other='a>b' message-id='a&quot;b&amp;lt;'`
	c.send(`<nc:rpc` + attrs + `><nc:get/></nc:rpc>`)
	raw := c.recv()
	parseReply(t, raw).data(t)
	if !strings.HasPrefix(raw, `<nc:rpc-reply`+attrs+`>`) {
		t.Errorf("attributes changed in reply: %q", raw)
	}
	if got, want := srv.RPCs()[0].MessageID, `a"b&lt;`; got != want {
		t.Errorf("MessageID = %q, want %q", got, want)
	}
}
