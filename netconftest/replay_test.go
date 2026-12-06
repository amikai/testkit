package netconftest_test

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestReplayDateTimeIsStrictRFC3339(t *testing.T) {
	const ns = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	for _, tc := range []struct{ name, start, stop, tag, leaf string }{
		{"invalid_start", "yesterday", "", "invalid-value", "startTime"},
		{"invalid_stop", "2020-01-01T00:00:00Z", "tomorrow", "invalid-value", "stopTime"},
		{"valid_offsets", "2020-01-01T00:00:00-03:00", "2020-01-01T05:00:00+01:00", "operation-failed", ""},
		{"one_digit_hour", "2020-01-01T1:00:00Z", "", "invalid-value", "startTime"},
		{"comma_fraction", "2020-01-01T00:00:00,5Z", "", "invalid-value", "startTime"},
		{"invalid_offset_hour", "2020-01-01T00:00:00+24:00", "", "invalid-value", "startTime"},
		{"invalid_offset_minute", "2020-01-01T00:00:00+00:60", "", "invalid-value", "startTime"},
		{"same_instant_with_offset", "2020-01-01T00:00:00Z", "2020-01-01T01:00:00+01:00", "bad-element", "stopTime"},
		{"reversed_below_nanosecond", "2020-01-01T00:00:00.1234567892Z", "2020-01-01T00:00:00.1234567891Z", "bad-element", "stopTime"},
		{"leap_second", "2016-12-31T23:59:60Z", "", "operation-failed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			op := `<create-subscription xmlns="` + ns + `"><startTime>` + tc.start + `</startTime>`
			if tc.stop != "" {
				op += `<stopTime>` + tc.stop + `</stopTime>`
			}
			r := c.rpc(op + `</create-subscription>`)
			r.err(t, tc.tag)
			if tc.leaf != "" {
				if got := badElementQName(t, r.raw); got != (xml.Name{Space: ns, Local: tc.leaf}) {
					t.Errorf("bad-element = %v, want {%s}%s", got, ns, tc.leaf)
				}
			}
		})
	}
}

func TestPredeclaredXMLPrefixInSecondOperation(t *testing.T) {
	const ns = "http://www.w3.org/XML/1998/namespace"
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.rpc(`<xml:custom/>`).err(t, "operation-not-supported")
	if got := srv.RPCs()[0].Namespace; got != ns {
		t.Errorf("RPC.Namespace = %q, want %q", got, ns)
	}
	r := c.rpc(`<get/><xml:extra/>`)
	r.err(t, "unknown-element")
	if !strings.Contains(r.raw, "<bad-element>xml:extra</bad-element>") {
		t.Errorf("bad-element must use predeclared XML prefix, reply = %s", r.raw)
	}
}
