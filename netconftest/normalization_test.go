package netconftest_test

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestInlineConfigKeepsNormalizedNamespace(t *testing.T) {
	s := netconftest.NewTestServer(t)
	c := open(t, s)
	c.rpc("<copy-config><target><running/></target><source><config xmlns:p='urn:example:name\t'><item xmlns:q='urn:example:name&#x9;' p:k='1' q:k='2'/></config></source></copy-config>").ok(t)
	r := c.rpc(`<get-config><source><running/></source></get-config>`).data(t)
	if !strings.Contains(r, `xmlns:p="urn:example:name "`) {
		t.Errorf("wrong inherited namespace: got %q, want xmlns:p with a space distinct from q's referenced tab", r)
	}
}

func TestSecondOperationQNameUsesNormalizedNamespace(t *testing.T) {
	s := netconftest.NewTestServer(t)
	c := open(t, s)
	r := c.rpc("<get/><p:extra xmlns:p='urn:example:name\t'/>")
	r.err(t, "unknown-element")
	want := xml.Name{Space: "urn:example:name ", Local: "extra"}
	if name := badElementQName(t, r.raw); name != want {
		t.Errorf("bad-element QName = %q, want %q", name, want)
	}
}

func TestOptionEnumerationWhitespace(t *testing.T) {
	s := netconftest.NewTestServer(t)
	c := open(t, s)
	for _, tc := range []struct{ name, value string }{
		{"default-operation", " merge"},
		{"test-option", "set "},
		{"error-option", "&#x9;stop-on-error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.rpc(`<edit-config><target><running/></target><`+tc.name+`>`+tc.value+`</`+tc.name+`><config/></edit-config>`).err(t, "invalid-value")
		})
	}
}

func TestHelloAndEditOptionsControls(t *testing.T) {
	s := netconftest.NewUnstartedServer()
	s.Capabilities = append(netconftest.DefaultCapabilities(), netconftest.CapRollbackOnError)
	s.Start()
	t.Cleanup(s.Close)
	c := dial(t, s)
	c.recv()
	c.send(`<nc:hello xmlns:nc="` + baseNS + `" xmlns:x="urn:example:ext"><x:extra/><nc:capabilities><x:capability/><nc:capability>` + netconftest.CapBase10 + `</nc:capability></nc:capabilities></nc:hello>`)
	for _, tc := range []struct{ name, def, test, err string }{
		{"one", "merge", "test-then-set", "stop-on-error"},
		{"two", "replace", "test-only", "rollback-on-error"},
		{"three", "none", "set", "continue-on-error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.rpc(`<edit-config><target><running/></target><default-operation>` + tc.def + `</default-operation><test-option>` + tc.test + `</test-option><error-option>` + tc.err + `</error-option><config/></edit-config>`).ok(t)
		})
	}
}

func TestMalformedReplayParameters(t *testing.T) {
	const ns = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	for _, tc := range []struct{ name, params, leaf string }{
		{"future-start", `<startTime>9999-01-01T00:00:00Z</startTime>`, "startTime"},
		{"reversed-range", `<startTime>2021-01-01T00:00:00Z</startTime><stopTime>2020-01-01T00:00:00Z</stopTime>`, "stopTime"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := netconftest.NewTestServer(t)
			c := open(t, s)
			r := c.rpc(`<create-subscription xmlns="` + ns + `">` + tc.params + `</create-subscription>`)
			r.err(t, "bad-element")
			if got := badElementQName(t, r.raw); got != (xml.Name{Space: ns, Local: tc.leaf}) {
				t.Errorf("bad-element = %v, want {%s}%s", got, ns, tc.leaf)
			}
		})
	}
}

func TestEditOptionErrorTags(t *testing.T) {
	for _, tc := range []struct{ name, option, tag string }{
		{"default-bad-value", `<default-operation>bogus</default-operation>`, "invalid-value"},
		{"default-child", `<default-operation><x/>merge</default-operation>`, "bad-element"},
		{"test-bad-value", `<test-option>bogus</test-option>`, "invalid-value"},
		{"test-child", `<test-option><x/>set</test-option>`, "bad-element"},
		{"error-bad-value", `<error-option>bogus</error-option>`, "invalid-value"},
		{"error-child", `<error-option><x/>stop-on-error</error-option>`, "bad-element"},
		{"rollback-unadvertised", `<error-option>rollback-on-error</error-option>`, "invalid-value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := netconftest.NewTestServer(t)
			c := open(t, s)
			c.rpc(`<edit-config><target><running/></target>`+tc.option+`<config/></edit-config>`).err(t, tc.tag)
		})
	}
}

func TestHelloRejectsUndefinedCapabilityChild(t *testing.T) {
	s := netconftest.NewTestServer(t)
	c := dial(t, s)
	c.recv()
	c.send(`<hello xmlns="` + baseNS + `"><capabilities><unexpected/><capability>` + netconftest.CapBase10 + `</capability></capabilities></hello>`)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	if raw, err := c.recvErr(); err != io.EOF || len(s.Sessions()) != 0 {
		t.Fatalf("reply = %q, err = %v, sessions = %v; want EOF and no session", raw, err, s.Sessions())
	}
}
